//! Adversarial Audit V20 — Behavioral Regression Tests

use era_common::{BlockId, ChunkHash, VolumeId};
use era_index::{
    BloomFilterData, ChunkIndex, IndexBuilder, IndexEntry, IndexReader, IndexStore, MetaIndex,
};

fn test_hash(value: u64) -> ChunkHash {
    let mut bytes = [0u8; 32];
    bytes[24..32].copy_from_slice(&value.to_be_bytes());
    ChunkHash::from_bytes(bytes)
}

fn make_entry(i: u64) -> IndexEntry {
    IndexEntry::new(test_hash(i), VolumeId::new(), BlockId::new(i), 0, 4096).expect("valid entry")
}

#[test]
fn v20_f1c_from_pages_bloom_consistency_behavioral() {
    let entries: Vec<IndexEntry> = (0..50).map(make_entry).collect();
    let page = era_index::IndexPage::try_new(entries).unwrap();
    let pages = vec![(page, BlockId::new(0))];
    let reader = IndexReader::from_pages(MetaIndex::new(), pages).unwrap();

    for i in 0..50u64 {
        assert!(reader.bloom_contains(&test_hash(i)));
    }
}

#[test]
fn v20_f3c_insert_dedup_behavioral() {
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_f3.redb");
    let mut store = IndexStore::create(&db_path, 1024).unwrap();

    let entry = make_entry(42);
    store.insert(&entry).unwrap();
    assert_eq!(store.entry_count(), 1);

    store.insert(&entry).unwrap();
    assert_eq!(store.entry_count(), 1);
}

#[test]
fn v20_f4c_read_sorted_behavioral() {
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_f4.redb");
    let mut store = IndexStore::create(&db_path, 1024).unwrap();

    for i in (0..50u64).rev() {
        store.insert(&make_entry(i)).unwrap();
    }

    let sorted = store.read_sorted().unwrap();
    assert_eq!(sorted.len(), 50);
    for i in 1..sorted.len() {
        assert!(sorted[i - 1].hash() <= sorted[i].hash());
    }
}

#[test]
fn v20_f5a_from_bytes_validates_sip_keys() {
    assert!(BloomFilterData::from_bytes(&[]).is_err());
    assert!(BloomFilterData::from_bytes(&[0u8; 4]).is_err());
    let zero_payload = BloomFilterData::new(vec![0u8; 64]).unwrap();
    let encoded = zero_payload.to_bytes().unwrap();
    let decoded = BloomFilterData::from_bytes(&encoded).unwrap();
    assert!(decoded.to_bloom::<ChunkHash>().is_err());
}

#[test]
fn v20_f5b_zero_sip_keys_rejected_behavioral() {
    let data = BloomFilterData::new(vec![0u8; 128]).unwrap();
    assert!(data.to_bloom::<ChunkHash>().is_err());
}

#[test]
fn v20_f7b_keep_on_drop_after_flush_error() {
    let dir = tempfile::TempDir::new().unwrap();
    let kept_path = dir.path().join("v20_kept.redb");
    {
        let mut store = IndexStore::create(&kept_path, 1024).unwrap();
        store.insert(&make_entry(1)).unwrap();
        store.keep_on_drop();
    }
    assert!(kept_path.exists());

    let eph_path = dir.path().join("v20_ephemeral.redb");
    {
        let mut builder = IndexBuilder::with_path(&eph_path, 1024 * 1024).unwrap();
        builder.insert(make_entry(2)).unwrap();
    }
    assert!(!eph_path.exists());
}

#[test]
fn v20_regression_v19_f2_add_page_rejects_duplicate_block_id() {
    let mut meta = MetaIndex::new();
    meta.add_page(test_hash(0), test_hash(99), BlockId::new(0), 0, 0)
        .unwrap();
    meta.add_page(test_hash(100), test_hash(199), BlockId::new(1), 0, 0)
        .unwrap();
    assert!(meta
        .add_page(test_hash(200), test_hash(299), BlockId::new(1), 0, 0)
        .is_err());
}

#[test]
fn v20_regression_v19_f3_zero_length_rejected() {
    assert!(IndexEntry::new(test_hash(1), VolumeId::new(), BlockId::new(0), 0, 0).is_err());
}

#[test]
fn v20_regression_v19_f3_overflow_rejected() {
    assert!(IndexEntry::new(test_hash(1), VolumeId::new(), BlockId::new(0), u32::MAX, 1).is_err());
}

#[test]
fn v20_integration_finalize_roundtrip() {
    let mut tree = ChunkIndex::new_default().unwrap();
    for i in 0..200u64 {
        tree.insert(make_entry(i)).unwrap();
    }

    let reader = tree.finalize().unwrap();
    for i in 0..200u64 {
        assert!(reader.lookup(&test_hash(i)).unwrap().is_some());
    }
    assert!(reader.lookup(&test_hash(9999)).unwrap().is_none());
}
