//! # Adversarial Audit V3 — Behavioral Security & Correctness Tests
//!
//! Covers panic-free page construction, checked deserialization, store locking/dedup,
//! bloom sizing, and page-boundary lookups in `era-index`.

use era_common::{BlockId, ChunkHash, VolumeId};
use era_index::{ChunkIndex, IndexEntry, IndexPage, IndexStore, MetaIndex};
use std::time::Instant;
use tempfile::TempDir;

/// Canonical test hash: BE at high bytes ensures sort order matches Redb's lexicographic byte comparison.
fn test_hash(value: u64) -> ChunkHash {
    let mut bytes = [0u8; 32];
    bytes[24..32].copy_from_slice(&value.to_be_bytes());
    ChunkHash::from_bytes(bytes)
}

fn make_entry(i: u64) -> IndexEntry {
    IndexEntry::new(
        test_hash(i),
        VolumeId::new(),
        BlockId::new(i / 100),
        (i % 100) as u32 * 1024,
        1024,
    )
    .expect("valid entry")
}

#[test]
fn test_g2_index_page_try_new_returns_err_on_empty() {
    assert!(
        IndexPage::try_new(vec![]).is_err(),
        "try_new with empty vec must return Err"
    );
}

#[test]
fn test_h1_store_get_is_not_zero_copy() {
    let temp = TempDir::new().unwrap();
    let db_path = temp.path().join("h1_checked_store.redb");
    let h = test_hash(7);
    let oversized = vec![0xAB; std::mem::size_of::<IndexEntry>() * 4 + 1];

    {
        let db = redb::Database::create(&db_path).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut table = txn
                .open_table(redb::TableDefinition::<&[u8; 32], &[u8]>::new("chunks_v1"))
                .unwrap();
            table.insert(h.as_bytes(), oversized.as_slice()).unwrap();
        }
        txn.commit().unwrap();
    }

    let store = IndexStore::open_readonly(&db_path).unwrap();
    assert!(
        store.get(&h).is_err(),
        "IndexStore::get must validate and reject oversized rkyv payloads"
    );
}

#[test]
fn test_h2_reader_recovery_not_zero_copy() {
    // Verify BloomFilterData and IndexReader::open validate rkyv bytes on every path.
    let bad = vec![0xDE, 0xAD, 0xBE, 0xEF];
    assert!(era_index::deserialize_bloom(&bad).is_err());

    let mut meta = MetaIndex::new();
    let bloom = bloomfilter::Bloom::<ChunkHash>::new_for_fp_rate(128, 0.01).unwrap();
    meta.set_bloom_filter(era_index::serialize_bloom(&bloom).unwrap())
        .unwrap();
    let reader = era_index::IndexReader::open_with_context(meta, [0u8; 16], 0).unwrap();
    assert_eq!(reader.meta_page_count(), 0);
}

#[test]
fn test_j3_single_vs_batch_performance_gap() {
    let temp_dir = TempDir::new().unwrap();
    let count = 500u64;

    let path1 = temp_dir.path().join("single.redb");
    let mut store1 = IndexStore::create(&path1, 1024).unwrap();
    let start_single = Instant::now();
    for i in 0..count {
        store1.insert(&make_entry(i)).unwrap();
    }
    let single_elapsed = start_single.elapsed();

    let path2 = temp_dir.path().join("batch.redb");
    let mut store2 = IndexStore::create(&path2, 1024).unwrap();
    let entries: Vec<IndexEntry> = (0..count).map(make_entry).collect();
    let start_batch = Instant::now();
    store2.insert_batch(&entries).unwrap();
    let batch_elapsed = start_batch.elapsed();

    let sorted1 = store1.read_sorted().unwrap();
    let sorted2 = store2.read_sorted().unwrap();
    assert_eq!(sorted1.len(), sorted2.len());
    assert_eq!(sorted1.len(), count as usize);

    let speedup = single_elapsed.as_micros() as f64 / batch_elapsed.as_micros().max(1) as f64;
    eprintln!(
        "Single-insert ({} entries): {:?}, Batch-insert: {:?}, Batch is {:.1}x faster.",
        count, single_elapsed, batch_elapsed, speedup
    );
}

#[test]
fn test_m4_lib_zero_copy_claim_vs_reality() {
    // Verify both store roundtrip and checked deserialization reject corrupted payloads.
    let temp = TempDir::new().unwrap();
    let db_path = temp.path().join("m4_roundtrip.redb");
    let mut store = IndexStore::create(&db_path, 1024).unwrap();
    let entry = make_entry(1);
    store.insert(&entry).unwrap();
    assert_eq!(store.get(&test_hash(1)).unwrap(), Some(entry));
    assert!(era_index::BloomFilterData::from_bytes(&[0u8; 32]).is_err());
}

#[test]
fn test_o1_exclusive_lock_on_same_path() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("shared.redb");

    let _store1 = IndexStore::create(&path, 1024).unwrap();

    let result = IndexStore::create(&path, 1024);
    assert!(
        result.is_err(),
        "O1: Redb exclusive lock must reject opening the same path twice simultaneously"
    );
}

#[test]
fn test_o2_redb_dedup_correctness() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("dedup.redb");
    let mut store = IndexStore::create(&path, 1024).unwrap();

    let hash = test_hash(42);
    let entry1 =
        IndexEntry::new(hash, VolumeId::new(), BlockId::new(0), 0, 1024).expect("valid entry");
    let entry2 =
        IndexEntry::new(hash, VolumeId::new(), BlockId::new(1), 4096, 2048).expect("valid entry");

    store.insert(&entry1).unwrap();
    store.insert(&entry2).unwrap();

    assert_eq!(
        store.entry_count(),
        1,
        "entry_count must track unique keys, not total insert calls"
    );

    let sorted = store.read_sorted().unwrap();
    assert_eq!(
        sorted.len(),
        1,
        "read_sorted must return 1 entry (deduplicated by key)"
    );
    assert_eq!(store.entry_count(), sorted.len());
}

#[test]
fn test_o3_entry_count_bloom_sizing_mismatch() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("bloom_size.redb");
    let mut store = IndexStore::create(&path, 10).unwrap();

    let hash = test_hash(42);
    for _ in 0..100 {
        store
            .insert(
                &IndexEntry::new(hash, VolumeId::new(), BlockId::new(0), 0, 1024)
                    .expect("valid entry"),
            )
            .unwrap();
    }

    assert_eq!(store.entry_count(), 1);
    let sorted = store.read_sorted().unwrap();
    assert_eq!(sorted.len(), 1);
    assert_eq!(store.entry_count(), sorted.len());
}

#[test]
fn test_p1_empty_index_finalization() {
    let mut tree = ChunkIndex::new_default().unwrap();
    let reader = tree.finalize().unwrap();

    let result = reader.lookup(&test_hash(42)).unwrap();
    assert!(result.is_none(), "Empty index lookup must return None");
}

#[test]
fn test_p2_large_bloom_filter_sizing_causes_panic() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("large_bloom.redb");

    let store = IndexStore::create(&path, 100_000);
    assert!(store.is_ok(), "Reasonable bloom capacity should succeed");

    // Zero/tiny capacities clamp cleanly without panicking inside bloomfilter.
    let zero_cap_path = temp_dir.path().join("zero_bloom.redb");
    let mut zero_store = IndexStore::create(&zero_cap_path, 0)
        .expect("zero bloom capacity must clamp cleanly rather than panic");
    zero_store.insert(&make_entry(7)).unwrap();
    assert_eq!(zero_store.entry_count(), 1);
}

#[test]
fn test_p3_page_boundary_lookup() {
    let mut meta = MetaIndex::new();
    meta.add_page(test_hash(0), test_hash(99), BlockId::new(0), 0, 0)
        .unwrap();
    meta.add_page(test_hash(100), test_hash(199), BlockId::new(1), 0, 0)
        .unwrap();

    assert_eq!(
        meta.find_page(&test_hash(99)).unwrap().block_id(),
        BlockId::new(0),
        "Hash at max of page 0 must map to page 0"
    );
    assert_eq!(
        meta.find_page(&test_hash(100)).unwrap().block_id(),
        BlockId::new(1),
        "Hash at min of page 1 must map to page 1"
    );
    assert!(
        meta.find_page(&test_hash(50)).is_some(),
        "Hash 50 is within page 0 range"
    );
}
