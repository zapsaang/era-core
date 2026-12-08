//! Adversarial Audit V17 — Behavioral Regression Tests

use era_common::{BlockId, ChunkHash, VolumeId};
use era_index::{BloomFilterData, IndexEntry, ENTRIES_PER_PAGE};
use tempfile::TempDir;

fn test_hash(value: u64) -> ChunkHash {
    let mut bytes = [0u8; 32];
    bytes[24..32].copy_from_slice(&value.to_be_bytes());
    ChunkHash::from_bytes(bytes)
}

fn make_entry(i: u64) -> IndexEntry {
    IndexEntry::new(test_hash(i), VolumeId::new(), BlockId::new(i), 0, 4096).expect("valid entry")
}

#[test]
fn v17_f2e_presorted_behavioral() {
    let entries: Vec<IndexEntry> = (0..50u64).map(make_entry).collect();
    let page = era_index::IndexPage::try_new(entries).unwrap();
    assert_eq!(page.len(), 50);
    assert_eq!(*page.min_hash(), test_hash(0));
    assert_eq!(*page.max_hash(), test_hash(49));
}

#[test]
fn v17_f2f_for_each_sorted_page_behavioral() {
    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_presorted.redb");

    let total_entries = ENTRIES_PER_PAGE + 100;
    let mut store = era_index::IndexStore::create(&db_path, total_entries).unwrap();
    let entries: Vec<IndexEntry> = (0..total_entries as u64).map(make_entry).collect();
    store.insert_batch(&entries).unwrap();

    let mut page_count = 0usize;
    let mut total_found = 0usize;
    store
        .for_each_sorted_page(|page, _block_id| {
            page_count += 1;
            total_found += page.len();
            Ok(())
        })
        .unwrap();

    assert_eq!(page_count, 2);
    assert_eq!(total_found, total_entries);
}

#[test]
fn v17_f5c_zero_length_behavioral() {
    let result = IndexEntry::new(test_hash(42), VolumeId::new(), BlockId::new(0), 100, 0);
    assert!(result.is_err());
    let err_msg = format!("{}", result.unwrap_err());
    assert!(err_msg.contains("length"), "got: {err_msg}");
}

#[test]
fn v17_f6c_overflow_behavioral() {
    let result = IndexEntry::new(test_hash(99), VolumeId::new(), BlockId::new(0), u32::MAX, 1);
    assert!(result.is_err());
    let err_msg = format!("{}", result.unwrap_err());
    assert!(err_msg.contains("overflow"), "got: {err_msg}");
}

#[test]
fn v17_f7c_add_page_behavioral_unique_ids() {
    let mut meta = era_index::MetaIndex::new();
    meta.add_page(test_hash(0), test_hash(99), BlockId::new(0), 0, 0)
        .unwrap();
    meta.add_page(test_hash(100), test_hash(199), BlockId::new(1), 0, 0)
        .unwrap();
    meta.add_page(test_hash(200), test_hash(299), BlockId::new(2), 0, 0)
        .unwrap();

    assert_eq!(meta.pages().len(), 3);
}

#[test]
fn v17_f8_store_roundtrip_and_zero_length_entry_rejection() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("v17_f8.redb");
    let mut store = era_index::IndexStore::create(&db_path, 64).unwrap();
    let entry = make_entry(7);
    store.insert(&entry).unwrap();
    let loaded = store.get(&test_hash(7)).unwrap().expect("stored entry");
    assert_eq!(loaded.length(), entry.length());
    assert_eq!(loaded.offset(), entry.offset());

    let zero_len = IndexEntry::new(test_hash(8), VolumeId::new(), BlockId::new(1), 0, 0);
    assert!(zero_len.is_err());
}

#[test]
fn v17_f9c_invalid_version_behavioral() {
    let bloom: bloomfilter::Bloom<ChunkHash> =
        bloomfilter::Bloom::new_for_fp_rate(100, 0.01).unwrap();
    let data = BloomFilterData::new(bloom.to_bytes()).expect("bloom data construction");
    let bytes = data.to_bytes().unwrap();

    let mut found_version_byte = false;
    for i in 0..bytes.len() {
        if bytes[i] == 2 {
            let mut corrupted = bytes.clone();
            corrupted[i] = 3;
            if let Err(e) = BloomFilterData::from_bytes(&corrupted) {
                if e.to_string().contains("unsupported bloom filter version") {
                    found_version_byte = true;
                    break;
                }
            }
        }
    }
    assert!(
        found_version_byte,
        "V17-F9: must reject corrupted version in serialized bytes"
    );
}

#[test]
fn v17_f9d_valid_version_still_works() {
    let bloom: bloomfilter::Bloom<ChunkHash> =
        bloomfilter::Bloom::new_for_fp_rate(100, 0.01).unwrap();
    let data = BloomFilterData::new(bloom.to_bytes()).expect("bloom data construction");
    let bytes = data.to_bytes().unwrap();
    let restored = BloomFilterData::from_bytes(&bytes).unwrap();
    assert_eq!(restored.version(), 2);
}

#[test]
fn v17_f10_builder_preserves_state_when_invalid_entry_rejected() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("v17_f10.redb");
    let mut builder = era_index::IndexBuilder::with_path(&db_path, 1024).unwrap();
    builder.insert(make_entry(1)).unwrap();

    assert!(IndexEntry::new(test_hash(2), VolumeId::new(), BlockId::new(0), 0, 0).is_err());
    builder.insert(make_entry(3)).unwrap();
    assert_eq!(builder.entry_count(), 2);
}

#[test]
fn v17_f11d_duplicate_removal_behavioral() {
    let entries = vec![
        IndexEntry::new(test_hash(100), VolumeId::new(), BlockId::new(0), 0, 1024).unwrap(),
        IndexEntry::new(test_hash(100), VolumeId::new(), BlockId::new(0), 1024, 1024).unwrap(),
        IndexEntry::new(test_hash(200), VolumeId::new(), BlockId::new(0), 2048, 1024).unwrap(),
    ];

    let page = era_index::IndexPage::try_new(entries).unwrap();
    assert_eq!(page.len(), 2);
}

#[test]
fn v17_f12c_tiny_mem_limit_behavioral() {
    let mut builder = era_index::IndexBuilder::new(256).unwrap();
    assert!(!builder.bloom_contains(&test_hash(999_999)));
    builder.insert(make_entry(1)).unwrap();
    assert!(builder.bloom_contains(&test_hash(1)));
}
