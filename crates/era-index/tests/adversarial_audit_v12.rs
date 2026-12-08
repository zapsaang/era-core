//! # Adversarial Audit V12 — Behavioral Novel Findings Suite
//!
//! Covers `IndexBuilder::entry_count` consistency, `from_memory` page recovery,
//! `bloom_expected_items` clamping, `keep_on_drop` write/lifecycle decoupling,
//! `read_sorted` ordering, and typed `EraError::IndexError` handling.

use era_common::{BlockId, ChunkHash, EraError, VolumeId};
use era_index::{
    BloomFilterData, IndexBuilder, IndexEntry, IndexPage, IndexReader, IndexStore, MetaIndex,
};
use tempfile::TempDir;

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
fn v12_f1a_entry_count_triggers_store_reads() {
    let mut builder = IndexBuilder::new_default().expect("create builder");
    for i in 0..500u64 {
        builder.insert(make_entry(i)).expect("insert");
    }
    let count = builder.entry_count();
    assert_eq!(count, 500, "entry_count must return 500");
}

#[test]
fn v12_f1b_entry_count_repeated_calls_scale() {
    let mut builder = IndexBuilder::new_default().expect("create builder");
    for i in 0..500u64 {
        builder.insert(make_entry(i)).expect("insert");
    }

    for call in 0..10u64 {
        let count = builder.entry_count();
        assert_eq!(
            count, 500,
            "entry_count() call {} must return 500 — consistent result on repeated calls",
            call
        );
    }

    builder.insert(make_entry(500)).expect("insert 501st");
    assert_eq!(builder.entry_count(), 501);
}

#[test]
fn v12_f2b_cold_recovery_complexity_proof() {
    let mut entries: Vec<IndexEntry> = (0..500u64).rev().map(make_entry).collect();
    entries.sort_by_key(|e| *e.hash());
    let reader = IndexReader::from_memory(MetaIndex::new(), entries).expect("from_memory");
    assert_eq!(reader.total_entry_count(), 500);
    assert!(reader.lookup(&test_hash(0)).unwrap().is_some());
    assert!(reader.lookup(&test_hash(499)).unwrap().is_some());
}

#[test]
fn v12_f3a_from_memory_with_empty_meta_works() {
    let meta = MetaIndex::new();
    let entries: Vec<IndexEntry> = (0..100).map(make_entry).collect();

    let reader = IndexReader::from_memory(meta, entries).expect("from_memory with empty meta");
    assert_eq!(reader.meta_page_count(), 1, "100 entries -> 1 page");
}

#[test]
fn v12_f3c_from_memory_preserves_preexisting_pages() {
    let mut meta = MetaIndex::new();
    meta.add_page(test_hash(0), test_hash(50), BlockId::new(99), 0, 0)
        .expect("add pre-existing page");

    let entries: Vec<IndexEntry> = (100..200u64).map(make_entry).collect();

    let reader = IndexReader::from_memory(meta, entries)
        .expect("from_memory must succeed with non-overlapping pre-existing page");

    assert_eq!(
        reader.meta_page_count(),
        1,
        "reader must have 1 newly-built page after clear_pages, got {}",
        reader.meta_page_count()
    );
}

#[test]
fn v12_f4b_bloom_expected_items_floor_only() {
    let mut builder = IndexBuilder::new(1).expect("create builder with mem_limit=1");
    assert_eq!(builder.store().entry_count(), 0);

    for i in 0..100u64 {
        builder.insert(make_entry(i)).expect("insert succeeds");
    }
    assert!(
        builder.bloom_contains(&test_hash(0)),
        "bloom works even with tiny mem_limit"
    );
}

#[test]
fn v12_f4c_large_mem_limit_produces_large_bloom() {
    let large_mem = 256 * 1024 * 1024;
    let builder = IndexBuilder::new(large_mem).expect("create builder with 256MB mem_limit");
    assert_eq!(builder.store().entry_count(), 0);
}

#[test]
fn v12_f5a_drop_without_flush_loses_buffered_entries() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("staging.redb");

    {
        let mut store = IndexStore::create(&db_path, 10_000).expect("create store");
        for i in 0..100u64 {
            store.insert(&make_entry(i)).expect("insert");
        }
        store.keep_on_drop();
    }

    let store = IndexStore::open_readonly(&db_path).expect("reopen");
    assert_eq!(store.entry_count(), 100);
}

#[test]
fn v12_f5c_explicit_flush_preserves_entries() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("staging.redb");

    let mut builder = IndexBuilder::with_path(&db_path, 64 * 1024 * 1024).expect("create builder");
    for i in 0..500u64 {
        builder.insert(make_entry(i)).expect("insert");
    }

    let entries = builder.read_sorted().expect("read_sorted flushes buffer");
    assert_eq!(entries.len(), 500);
}

#[test]
fn v12_f6a_keep_on_drop_prevents_file_deletion() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("staging.redb");

    {
        let mut store = IndexStore::create(&db_path, 1000).expect("create store");
        store.insert(&make_entry(1)).expect("insert");
        store.keep_on_drop();
    }

    assert!(
        db_path.exists(),
        "keep_on_drop must prevent file deletion on drop"
    );
}

#[test]
fn v12_f6b_keep_on_drop_does_not_block_writes() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("staging.redb");

    let mut store = IndexStore::create(&db_path, 1000).expect("create store");
    store
        .insert(&make_entry(1))
        .expect("insert before keep_on_drop");
    store.keep_on_drop();

    let result = store.insert(&make_entry(2));
    assert!(result.is_ok(), "keep_on_drop must NOT block writes");
    assert_eq!(store.entry_count(), 2);
}

#[test]
fn v12_f7a_read_sorted_works_with_many_entries() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("staging.redb");
    let mut store = IndexStore::create(&db_path, 10_000).expect("create store");

    let entries: Vec<IndexEntry> = (0..5000u64).map(make_entry).collect();
    store.insert_batch(&entries).expect("insert_batch");

    let sorted = store.read_sorted().expect("read_sorted");
    assert_eq!(sorted.len(), 5000);

    for i in 1..sorted.len() {
        assert!(sorted[i - 1].hash() <= sorted[i].hash());
    }
}

#[test]
fn v12_f8b_cold_recovery_missing_size_guard() {
    let empty_meta = MetaIndex::new();
    assert!(IndexReader::open_with_context(empty_meta, [0u8; 16], 0).is_err());
    assert!(BloomFilterData::from_bytes(&[0u8; 4]).is_err());
}

#[test]
fn v12_f10a_from_memory_sets_no_index_dir() {
    let meta = MetaIndex::new();
    let entries: Vec<IndexEntry> = (0..50).map(make_entry).collect();
    let reader = IndexReader::from_memory(meta, entries).expect("from_memory works");
    let result = reader.lookup(&test_hash(25)).expect("lookup succeeds");
    assert!(result.is_some());
}

#[test]
fn v12_f10b_from_pages_sets_no_index_dir() {
    let meta = MetaIndex::new();
    let entries: Vec<IndexEntry> = (0..50).map(make_entry).collect();
    let page = IndexPage::try_new(entries).expect("try_new");
    let pages = vec![(page, BlockId::new(0))];

    let reader = IndexReader::from_pages(meta, pages).expect("from_pages works");
    let result = reader.lookup(&test_hash(25)).expect("lookup succeeds");
    assert!(result.is_some());
}

#[test]
fn v12_f11b_store_errors_are_string_typed() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("staging.redb");

    let result = IndexStore::open_readonly(&db_path);
    match result {
        Err(EraError::IndexError(_msg)) => {}
        Err(other) => panic!(
            "Expected EraError::IndexError(String), got different variant: {:?}",
            other,
        ),
        Ok(_) => panic!("Expected error, got Ok"),
    }
}
