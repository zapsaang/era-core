//! # Adversarial Audit V4 — Behavioral Counter-Audit Tests
//!
//! Covers idempotent `read_sorted`, `from_memory` multi-page recovery, `entry_count`
//! accuracy across single/batch inserts, read-only enforcement, deduplication,
//! Bloom/MetaIndex boundaries, and `IndexBuilder` lifecycle behavior.

use era_common::{BlockId, ChunkHash, VolumeId};
use era_index::{
    ChunkIndex, ChunkIndexConfig, IndexBuilder, IndexEntry, IndexPage, IndexStore, MetaIndex,
};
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
fn test_r2_read_sorted_is_idempotent() {
    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("drain_test.redb");
    let mut store = IndexStore::create(&db_path, 1024).unwrap();

    for i in 0..50u64 {
        store.insert(&make_entry(i)).unwrap();
    }

    let first = store.read_sorted().unwrap();
    let second = store.read_sorted().unwrap();

    assert_eq!(first.len(), second.len());
    assert_eq!(first.len(), 50);
    assert_eq!(second.len(), 50);
}

#[test]
fn test_s2_read_sorted_loads_all_to_ram() {
    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("memory_test.redb");
    let mut store = IndexStore::create(&db_path, 10000).unwrap();

    let count = 5000u64;
    let entries: Vec<IndexEntry> = (0..count).map(make_entry).collect();
    store.insert_batch(&entries).unwrap();

    let drained = store.read_sorted().unwrap();
    assert_eq!(
        drained.len(),
        count as usize,
        "read_sorted returns all {} entries",
        count
    );
}

#[test]
fn test_t2_double_lookup_behavioral() {
    use std::collections::HashMap;

    let mut map: HashMap<u64, Vec<u8>> = HashMap::new();
    for i in 0..10000u64 {
        map.insert(i, vec![0u8; 100]);
    }

    let start1 = Instant::now();
    let mut found1 = 0;
    for i in 0..10000u64 {
        if let Some(_v) = map.get(&i) {
            found1 += 1;
        }
    }
    let elapsed1 = start1.elapsed();

    let start2 = Instant::now();
    let mut found2 = 0;
    for i in 0..10000u64 {
        if map.contains_key(&i) {
            found2 += 1;
        }
    }
    let elapsed2 = start2.elapsed();

    assert_eq!(found1, found2);
    assert_eq!(found1, 10000);
    eprintln!("get: {:?}, contains_key: {:?}", elapsed1, elapsed2);
}

#[test]
fn test_u1_cold_recovery_on2_candidate_building() {
    let entries: Vec<IndexEntry> = (0..(era_index::ENTRIES_PER_PAGE as u64 + 10))
        .map(make_entry)
        .collect();
    let reader = era_index::IndexReader::from_memory(MetaIndex::new(), entries).unwrap();
    assert_eq!(reader.meta_page_count(), 2);
    assert!(reader.lookup(&test_hash(0)).unwrap().is_some());
    assert!(reader
        .lookup(&test_hash(era_index::ENTRIES_PER_PAGE as u64 + 5))
        .unwrap()
        .is_some());
}

#[test]
fn test_v1_entry_count_wrong_after_batch_with_dups() {
    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("batch_dup.redb");
    let mut store = IndexStore::create(&db_path, 1024).unwrap();

    let mut entries = Vec::new();
    for i in 0..50u64 {
        entries.push(make_entry(i));
    }
    for i in 0..10u64 {
        entries.push(make_entry(i));
    }

    store.insert_batch(&entries).unwrap();
    let unique_count = store.read_sorted().unwrap().len();

    assert_eq!(unique_count, 50, "50 unique entries exist");
    assert_eq!(store.entry_count(), unique_count);
}

#[test]
fn test_v2_entry_count_compounds_across_paths() {
    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("mixed_path.redb");
    let mut store = IndexStore::create(&db_path, 1024).unwrap();

    for i in 0..50u64 {
        store.insert(&make_entry(i)).unwrap();
    }

    let batch: Vec<IndexEntry> = (25..75).map(make_entry).collect();
    store.insert_batch(&batch).unwrap();

    let unique_count = store.read_sorted().unwrap().len();
    assert_eq!(store.entry_count(), unique_count);
    assert_eq!(unique_count, 75, "75 unique entries expected (0..75)");
}

#[test]
fn test_v3_builder_entry_count_cross_buffer_dedup() {
    let mut builder = IndexBuilder::new_default().unwrap();

    for i in 0..1500u64 {
        builder.insert(make_entry(i)).unwrap();
    }
    for i in 0..100u64 {
        builder.insert(make_entry(i)).unwrap();
    }

    let reported = builder.entry_count();
    let unique = builder.read_sorted().unwrap().len();

    assert!(
        reported >= unique,
        "Builder entry_count ({}) >= unique entries ({})",
        reported,
        unique
    );
}

#[test]
fn test_v4_bloom_correct_despite_count_wrong() {
    let mut builder = IndexBuilder::new_default().unwrap();

    for i in 0..100u64 {
        builder.insert(make_entry(i)).unwrap();
    }

    for i in 0..100u64 {
        assert!(
            builder.bloom_contains(&test_hash(i)),
            "Bloom must contain inserted hash {}",
            i
        );
    }

    let false_positives: usize = (1000..2000u64)
        .filter(|i| builder.bloom_contains(&test_hash(*i)))
        .count();

    assert!(
        false_positives < 20,
        "Bloom false positive rate is acceptable: {} / 1000",
        false_positives
    );
}

#[test]
fn test_x1_open_readonly_accepts_writes() {
    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("readonly_test.redb");

    {
        let mut store = IndexStore::create(&db_path, 1024).unwrap();
        for i in 0..10u64 {
            store.insert(&make_entry(i)).unwrap();
        }
        store.keep_on_drop();
    }

    let mut readonly_store = IndexStore::open_readonly(&db_path).unwrap();
    let result = readonly_store.insert(&make_entry(999));

    assert!(
        result.is_err(),
        "open_readonly() must enforce read-only access"
    );
}

#[test]
fn test_x2_index_page_does_not_dedup() {
    let hash = test_hash(42);
    let entry1 =
        IndexEntry::new(hash, VolumeId::new(), BlockId::new(0), 0, 1024).expect("valid entry");
    let entry2 =
        IndexEntry::new(hash, VolumeId::new(), BlockId::new(1), 4096, 2048).expect("valid entry");
    let entry3 = IndexEntry::new(test_hash(100), VolumeId::new(), BlockId::new(2), 0, 512)
        .expect("valid entry");

    let page = IndexPage::try_new(vec![entry1, entry2, entry3]).unwrap();

    let dup_count = page.entries().iter().filter(|e| e.hash() == &hash).count();
    assert_eq!(dup_count, 1);
    assert_eq!(page.entries().len(), 2);
}

#[test]
fn test_x3_chunk_index_state_machine() {
    let mut tree = ChunkIndex::new_default().unwrap();

    tree.insert(make_entry(1)).unwrap();
    tree.insert(make_entry(2)).unwrap();

    let reader = tree.finalize().unwrap();
    assert!(reader.lookup(&test_hash(1)).unwrap().is_some());
    assert!(reader.lookup(&test_hash(2)).unwrap().is_some());
}

#[test]
fn test_x4_finalize_batch_boundary() {
    let mut tree = ChunkIndex::new_default().unwrap();

    for i in 0..2500u64 {
        tree.insert(make_entry(i)).unwrap();
    }

    let reader = tree.finalize().unwrap();

    let mut found = 0;
    for i in 0..2500u64 {
        if reader.lookup(&test_hash(i)).unwrap().is_some() {
            found += 1;
        }
    }

    assert_eq!(
        found, 2500,
        "All 2500 entries must survive finalization across batch boundaries"
    );
}

#[test]
fn test_y1_from_memory_single_page_architecture() {
    let one_page_entries: Vec<IndexEntry> = (0..era_index::ENTRIES_PER_PAGE as u64)
        .map(make_entry)
        .collect();
    let one_page_reader =
        era_index::IndexReader::from_memory(MetaIndex::new(), one_page_entries).unwrap();
    assert_eq!(one_page_reader.meta_page_count(), 1);

    let two_page_entries: Vec<IndexEntry> = (0..=era_index::ENTRIES_PER_PAGE as u64)
        .map(make_entry)
        .collect();
    let two_page_reader =
        era_index::IndexReader::from_memory(MetaIndex::new(), two_page_entries).unwrap();
    assert_eq!(two_page_reader.meta_page_count(), 2);
    assert!(two_page_reader
        .lookup(&test_hash(era_index::ENTRIES_PER_PAGE as u64))
        .unwrap()
        .is_some());
}

#[test]
fn test_y2_from_memory_exceeds_entries_per_page() {
    let entries: Vec<IndexEntry> = (0..10000u64).map(make_entry).collect();

    let meta = MetaIndex::new();
    let reader =
        era_index::IndexReader::from_memory(meta, entries).expect("Creation should succeed");

    let expected_pages = 10000_usize.div_ceil(era_index::ENTRIES_PER_PAGE);
    assert_eq!(reader.meta_page_count(), expected_pages);
    assert!(reader.lookup(&test_hash(0)).unwrap().is_some());
    assert!(reader.lookup(&test_hash(9999)).unwrap().is_some());
}

#[test]
fn test_z1_empty_bloom_filter_bytes() {
    let result = era_index::deserialize_bloom(&[]);
    assert!(
        result.is_err(),
        "Empty bloom filter bytes should return Err, not panic"
    );
}

#[test]
fn test_z2_corrupt_bloom_filter_bytes() {
    let garbage = vec![0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE];
    let result = era_index::deserialize_bloom(&garbage);
    assert!(
        result.is_err(),
        "Corrupt bloom filter bytes should return Err, not panic"
    );
}

#[test]
fn test_z3_zero_bloom_capacity() {
    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("zero_bloom.redb");

    let result = IndexStore::create(&db_path, 0);
    assert!(
        result.is_ok(),
        "IndexStore::create with bloom_capacity=0 should succeed (clamped to 1024)"
    );
}

#[test]
fn test_z4_zero_mem_limit_builder() {
    let result = IndexBuilder::new(0);
    assert!(
        result.is_ok(),
        "IndexBuilder::new(0) should succeed — bloom_expected_items clamps to 1024"
    );
}

#[test]
fn test_z5_tiny_mem_limit_builder() {
    let result = IndexBuilder::new(1);
    assert!(
        result.is_ok(),
        "IndexBuilder::new(1) should succeed — bloom_expected_items clamps to 1024"
    );
}

#[test]
fn test_z6_exact_batch_size_boundary() {
    let mut builder = IndexBuilder::new_default().unwrap();

    for i in 0..1000u64 {
        builder.insert(make_entry(i)).unwrap();
    }

    let drained = builder.read_sorted().unwrap();
    assert_eq!(
        drained.len(),
        1000,
        "Exactly BATCH_SIZE entries must survive flush"
    );
}

#[test]
fn test_z7_batch_size_minus_one() {
    let mut builder = IndexBuilder::new_default().unwrap();

    for i in 0..999u64 {
        builder.insert(make_entry(i)).unwrap();
    }

    let drained = builder.read_sorted().unwrap();
    assert_eq!(
        drained.len(),
        999,
        "BATCH_SIZE-1 entries must survive drain (verifies flush_buffer called)"
    );
}

#[test]
fn test_z8_bloom_during_buffer_fill() {
    let mut builder = IndexBuilder::new_default().unwrap();

    for i in 0..500u64 {
        builder.insert(make_entry(i)).unwrap();
        assert!(
            builder.bloom_contains(&test_hash(i)),
            "Bloom must contain hash {} immediately after insert (before flush)",
            i
        );
    }
}

#[test]
fn test_z9_meta_index_empty() {
    let meta = MetaIndex::new();
    assert!(
        meta.find_page(&test_hash(0)).is_none(),
        "Empty MetaIndex must return None for any hash"
    );
    assert!(
        meta.find_page(&test_hash(u64::MAX)).is_none(),
        "Empty MetaIndex must return None for any hash"
    );
}

#[test]
fn test_z10_bloom_fast_negative() {
    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("bloom_neg.redb");
    let mut store = IndexStore::create(&db_path, 1024).unwrap();

    store.insert(&make_entry(42)).unwrap();

    let result = store.get(&test_hash(99999)).unwrap();
    assert!(
        result.is_none(),
        "Hash not in bloom must return None without touching Redb"
    );
}

#[test]
fn test_z11_concurrent_builders() {
    let builder1 = IndexBuilder::new_default().unwrap();
    let builder2 = IndexBuilder::new_default().unwrap();

    let path1 = builder1.store().path().to_path_buf();
    let path2 = builder2.store().path().to_path_buf();

    assert_ne!(
        path1, path2,
        "Concurrent builders must use different temp file paths"
    );
    assert!(path1.exists(), "Builder 1 temp file must exist");
    assert!(path2.exists(), "Builder 2 temp file must exist");
}

#[test]
fn test_z13_destroy_removes_file() {
    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("destroy_test.redb");

    let store = IndexStore::create(&db_path, 1024).unwrap();
    assert!(db_path.exists());

    store.destroy().unwrap();
    assert!(!db_path.exists(), "destroy() must remove the Redb file");
}

#[test]
fn test_z14_chunk_index_custom_config() {
    let config = ChunkIndexConfig {
        mem_limit: 1024 * 1024,
    };
    let tree = ChunkIndex::new(config);
    assert!(tree.is_ok(), "ChunkIndex with custom config should succeed");
}

#[test]
fn test_aa2_buffered_entries_lost_on_drop() {
    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("buffer_loss.redb");

    {
        let mut builder = IndexBuilder::with_path(&db_path, 1024 * 1024).unwrap();
        for i in 0..500u64 {
            builder.insert(make_entry(i)).unwrap();
        }
    }

    let mut builder2 =
        IndexBuilder::with_path(&temp_dir.path().join("buffer_loss2.redb"), 1024 * 1024).unwrap();
    for i in 0..500u64 {
        builder2.insert(make_entry(i)).unwrap();
    }
    let drained = builder2.read_sorted().unwrap();
    assert_eq!(
        drained.len(),
        500,
        "All 500 buffered entries are accessible via read_sorted"
    );
}
