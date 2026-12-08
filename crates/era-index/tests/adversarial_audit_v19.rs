//! Adversarial Audit V19 — Behavioral Regression Tests

use era_common::{BlockId, ChunkHash, VolumeId};
use era_index::IndexEntry;

fn test_hash(value: u64) -> ChunkHash {
    let mut bytes = [0u8; 32];
    bytes[24..32].copy_from_slice(&value.to_be_bytes());
    ChunkHash::from_bytes(bytes)
}

fn make_entry(i: u64) -> IndexEntry {
    IndexEntry::new(test_hash(i), VolumeId::new(), BlockId::new(i), 0, 4096).expect("valid entry")
}

#[test]
fn v19_f2b_duplicate_block_id_returns_error() {
    let mut meta = era_index::MetaIndex::new();
    meta.add_page(test_hash(0), test_hash(100), BlockId::new(0), 0, 0)
        .expect("first add should succeed");
    let result = meta.add_page(test_hash(200), test_hash(300), BlockId::new(0), 0, 0);
    assert!(result.is_err());
    let err_msg = result.unwrap_err().to_string();
    assert!(err_msg.contains("duplicate block_id"), "got: {err_msg}");
}

#[test]
fn v19_f2c_unique_block_ids_accepted() {
    let mut meta = era_index::MetaIndex::new();
    meta.add_page(test_hash(0), test_hash(100), BlockId::new(0), 0, 0)
        .unwrap();
    meta.add_page(test_hash(200), test_hash(300), BlockId::new(1), 0, 0)
        .unwrap();
    meta.add_page(test_hash(400), test_hash(500), BlockId::new(2), 0, 0)
        .unwrap();
    assert_eq!(meta.pages().len(), 3);
}

#[test]
fn v19_f3b_zero_length_rejected() {
    let result = IndexEntry::new(test_hash(1), VolumeId::new(), BlockId::new(0), 0, 0);
    assert!(result.is_err());
    let err_msg = result.unwrap_err().to_string();
    assert!(err_msg.contains("length"), "got: {err_msg}");
}

#[test]
fn v19_f3c_offset_length_overflow_rejected() {
    let result = IndexEntry::new(test_hash(1), VolumeId::new(), BlockId::new(0), u32::MAX, 1);
    assert!(result.is_err());
    let err_msg = result.unwrap_err().to_string();
    assert!(err_msg.contains("overflow"), "got: {err_msg}");
}

#[test]
fn v19_f3d_valid_entry_accepted() {
    let entry = IndexEntry::new(test_hash(1), VolumeId::new(), BlockId::new(0), 100, 1024).unwrap();
    assert_eq!(entry.offset(), 100);
    assert_eq!(entry.length(), 1024);
}

#[test]
fn v19_f5c_from_memory_behavioral_bloom_consistency() {
    let meta = era_index::MetaIndex::new();
    let entries: Vec<IndexEntry> = (0..50).map(make_entry).collect();
    let reader =
        era_index::IndexReader::from_memory(meta, entries).expect("from_memory should succeed");

    for i in 0..50u64 {
        assert!(reader.bloom_contains(&test_hash(i)));
    }
}

#[test]
fn v19_regression_v18f9_inverted_range() {
    let mut meta = era_index::MetaIndex::new();
    assert!(meta
        .add_page(test_hash(200), test_hash(100), BlockId::new(0), 0, 0)
        .is_err());
}
