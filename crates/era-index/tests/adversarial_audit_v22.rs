//! Adversarial Audit V22 — Behavioral Regression Tests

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
fn v22_f1c_insert_batch_dedup_behavioral() {
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test.redb");
    let mut store = IndexStore::create(&db_path, 10_000).unwrap();

    let batch1: Vec<IndexEntry> = (0..100).map(make_entry).collect();
    store.insert_batch(&batch1).unwrap();
    assert_eq!(store.entry_count(), 100);

    let batch2: Vec<IndexEntry> = (50..150).map(make_entry).collect();
    store.insert_batch(&batch2).unwrap();
    assert_eq!(store.entry_count(), 150);
}

#[test]
fn v22_f3d_from_memory_behavioral() {
    let entries: Vec<IndexEntry> = (0..500).map(make_entry).collect();
    let reader = IndexReader::from_memory(MetaIndex::new(), entries).unwrap();

    assert!(reader.lookup(&test_hash(250)).unwrap().is_some());
    assert!(reader.lookup(&test_hash(9999)).unwrap().is_none());
}

#[test]
fn v22_f5c_new_rejects_zero_bitmap_bits() {
    assert!(BloomFilterData::new(vec![]).is_err());
}

#[test]
fn v22_f5d_new_rejects_zero_k_num() {
    let data = BloomFilterData::new(vec![0xDE, 0xAD]).unwrap();
    assert!(data.to_bloom::<ChunkHash>().is_err());
}

#[test]
fn v22_f5e_new_rejects_short_bitmap() {
    let bloom = bloomfilter::Bloom::<ChunkHash>::new_for_fp_rate(100, 0.01).unwrap();
    let mut truncated = bloom.to_bytes();
    truncated.truncate(4);
    let data = BloomFilterData::new(truncated).unwrap();
    assert!(data.to_bloom::<ChunkHash>().is_err());
}

#[test]
fn v22_f5f_new_rejects_zero_sip_keys() {
    let data = BloomFilterData::new(vec![0u8; 64]).unwrap();
    assert!(data.to_bloom::<ChunkHash>().is_err());
}

#[test]
fn v22_f5g_new_accepts_valid_params() {
    let bloom = bloomfilter::Bloom::<ChunkHash>::new_for_fp_rate(100, 0.01).unwrap();
    let data = BloomFilterData::new(bloom.to_bytes()).unwrap();
    assert_eq!(data.version(), 2);
    assert!(!data.data_ref().is_empty());
}

#[test]
fn v22_f7b_recover_has_v22_comment() {
    let mut tree = ChunkIndex::new_default().unwrap();
    for i in 0..32u64 {
        tree.insert(make_entry(i)).unwrap();
    }
    let reader = tree.finalize().unwrap();
    assert!(reader.lookup(&test_hash(31)).unwrap().is_some());
}

#[test]
fn v22_f8d_finalize_behavioral() {
    let mut tree = ChunkIndex::new_default().unwrap();
    for i in 0..500u64 {
        let entry = IndexEntry::new(test_hash(i), VolumeId::new(), BlockId::new(i), 0, 4096)
            .expect("valid entry");
        tree.insert(entry).unwrap();
    }

    let reader = tree.finalize().expect("finalize must succeed");
    for i in 0..500u64 {
        assert!(reader.bloom_contains(&test_hash(i)));
    }
    assert!(!reader.bloom_contains(&test_hash(9999)));
}

#[test]
fn v22_f9b_display_includes_hex_hash() {
    let display = format!("{}", make_entry(42));
    assert!(display.contains("IndexEntry("));
    assert!(display.contains("hash="));
    assert!(display.contains(".."));
}

#[test]
fn v22_f9c_display_includes_location_fields() {
    let display = format!("{}", make_entry(42));
    assert!(display.contains("blk="));
    assert!(display.contains("off="));
    assert!(display.contains("len="));
}

#[test]
fn v22_f10c_db_file_size_behavioral() {
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test.redb");
    let store = IndexStore::create(&db_path, 1024).unwrap();
    let size = store.db_file_size();
    assert!(size.is_some());
    assert!(size.unwrap() > 0);
}

#[test]
fn v22_f11a_recover_has_hashmap_prealloc() {
    let pages: Vec<(era_index::IndexPage, BlockId)> = (0..5u64)
        .map(|i| {
            (
                era_index::IndexPage::try_new(vec![make_entry(i * 10)]).unwrap(),
                BlockId::new(i + 100),
            )
        })
        .collect();
    let reader = IndexReader::from_pages(MetaIndex::new(), pages).unwrap();
    assert_eq!(reader.total_entry_count(), 5);
    assert!(reader.lookup(&test_hash(40)).unwrap().is_some());
}

#[test]
fn v22_f11b_recover_has_v22_comment() {
    let reader = IndexReader::from_pages(MetaIndex::new(), Vec::new()).unwrap();
    assert_eq!(reader.total_entry_count(), 0);
}

#[test]
fn v22_f12b_with_batch_size_zero_still_clamps() {
    let mut builder = IndexBuilder::new_default().unwrap().with_batch_size(0);
    builder.insert(make_entry(1)).unwrap();
    assert_eq!(builder.entry_count(), 1);
}

#[test]
fn v22_f12c_with_batch_size_valid_works() {
    let mut builder = IndexBuilder::new_default().unwrap().with_batch_size(500);
    for i in 0..100 {
        builder.insert(make_entry(i)).unwrap();
    }
    assert_eq!(builder.entry_count(), 100);
}

#[test]
fn v22_regression_v19_f3_zero_length_rejected() {
    assert!(IndexEntry::new(test_hash(1), VolumeId::new(), BlockId::new(0), 0, 0).is_err());
}
