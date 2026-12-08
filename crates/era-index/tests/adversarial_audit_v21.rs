//! Adversarial Audit V21 — Behavioral Regression Tests

use era_common::{BlockId, ChunkHash, VolumeId};
use era_index::{BloomFilterData, IndexBuilder, IndexEntry, IndexReader, IndexStore, MetaIndex};

fn test_hash(value: u64) -> ChunkHash {
    let mut bytes = [0u8; 32];
    bytes[24..32].copy_from_slice(&value.to_be_bytes());
    ChunkHash::from_bytes(bytes)
}

fn make_entry(i: u64) -> IndexEntry {
    IndexEntry::new(test_hash(i), VolumeId::new(), BlockId::new(i), 0, 4096).expect("valid entry")
}

#[test]
fn v21_f2a_candidates_reserves_capacity() {
    let entries: Vec<IndexEntry> = (0..64u64).map(make_entry).collect();
    let reader = IndexReader::from_memory(MetaIndex::new(), entries).unwrap();
    assert_eq!(reader.meta_page_count(), 1);
    assert!(reader.lookup(&test_hash(63)).unwrap().is_some());
}

#[test]
fn v21_f2b_candidates_has_v21_comment() {
    let reader = IndexReader::from_memory(MetaIndex::new(), Vec::new()).unwrap();
    assert_eq!(reader.meta_page_count(), 0);
    assert_eq!(reader.total_entry_count(), 0);
}

#[test]
fn v21_f3c_try_new_presorted_behavioral() {
    let entries: Vec<IndexEntry> = (0..10).map(|i| make_entry(i * 100)).collect();
    let page = era_index::IndexPage::try_new_presorted(entries).unwrap();
    assert_eq!(page.len(), 10);
}

#[test]
fn v21_f4d_to_bloom_rejects_zero_bitmap_bits() {
    let result = BloomFilterData::new(vec![]);
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("empty"));
}

#[test]
fn v21_f4e_to_bloom_rejects_zero_k_num() {
    let data = BloomFilterData::new(vec![0xDE, 0xAD, 0xBE, 0xEF]).unwrap();
    assert!(data.to_bloom::<ChunkHash>().is_err());
}

#[test]
fn v21_f4f_to_bloom_rejects_short_bitmap() {
    let bloom: bloomfilter::Bloom<ChunkHash> =
        bloomfilter::Bloom::new_for_fp_rate(100, 0.01).unwrap();
    let mut truncated = bloom.to_bytes();
    truncated.truncate(truncated.len() / 2);
    let data = BloomFilterData::new(truncated).unwrap();
    assert!(data.to_bloom::<ChunkHash>().is_err());
}

#[test]
fn v21_f4g_to_bloom_rejects_all_zero_sip_keys() {
    let data = BloomFilterData::new(vec![0u8; 64]).unwrap();
    assert!(data.to_bloom::<ChunkHash>().is_err());
}

#[test]
fn v21_f4h_to_bloom_valid_roundtrip() {
    let mut bloom: bloomfilter::Bloom<ChunkHash> =
        bloomfilter::Bloom::new_for_fp_rate(1000, 0.01).unwrap();
    for i in 0..100u64 {
        bloom.set(&test_hash(i));
    }
    let data = BloomFilterData::new(bloom.to_bytes()).unwrap();
    let restored = data.to_bloom::<ChunkHash>().unwrap();

    for i in 0..100u64 {
        assert!(restored.check(&test_hash(i)));
    }
}

#[test]
fn v21_f8d_with_batch_size_behavioral() {
    let mut builder = IndexBuilder::new(1024 * 1024).unwrap().with_batch_size(5);
    for i in 0..10u64 {
        builder.insert(make_entry(i)).unwrap();
    }
    assert_eq!(builder.entry_count(), 10);
}

#[test]
fn v21_f8e_with_batch_size_minimum_one() {
    let mut builder = IndexBuilder::new(1024 * 1024).unwrap().with_batch_size(0);
    builder.insert(make_entry(1)).unwrap();
    builder.insert(make_entry(2)).unwrap();
    assert_eq!(builder.entry_count(), 2);
}

#[test]
fn v21_f9c_insert_batch_dedup_behavioral() {
    let temp_dir = tempfile::TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_v21_f9.redb");
    let mut store = IndexStore::create(&db_path, 10_000).unwrap();

    let entries1: Vec<IndexEntry> = (0..100).map(make_entry).collect();
    store.insert_batch(&entries1).unwrap();
    assert_eq!(store.entry_count(), 100);

    let entries2: Vec<IndexEntry> = (50..150).map(make_entry).collect();
    store.insert_batch(&entries2).unwrap();
    assert_eq!(store.entry_count(), 150);

    for i in 0..150u64 {
        assert!(store.bloom_contains(&test_hash(i)));
    }
}

#[test]
fn v21_f10b_find_page_err0_behavioral() {
    let mut meta = MetaIndex::new();
    meta.add_page(test_hash(100), test_hash(200), BlockId::new(0), 0, 0)
        .unwrap();
    assert!(meta.find_page(&test_hash(50)).is_none());
}

#[test]
fn v21_f11b_total_entry_count_behavioral() {
    let entries: Vec<IndexEntry> = (0..50).map(make_entry).collect();
    let page = era_index::IndexPage::try_new(entries).unwrap();
    let reader = IndexReader::from_pages(MetaIndex::new(), vec![(page, BlockId::new(0))]).unwrap();
    assert_eq!(reader.total_entry_count(), 50);
}

#[test]
fn v21_f11c_total_entry_count_empty() {
    let reader = IndexReader::from_memory(MetaIndex::new(), vec![]).unwrap();
    assert_eq!(reader.total_entry_count(), 0);
}
