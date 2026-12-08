//! Adversarial Audit V23 — Behavioral Regression Tests

use era_common::{BlockId, ChunkHash, VolumeId};
use era_index::{BloomFilterData, ChunkIndex, IndexEntry, IndexReader, MetaIndex};

fn test_hash(value: u64) -> ChunkHash {
    let mut bytes = [0u8; 32];
    bytes[24..32].copy_from_slice(&value.to_be_bytes());
    ChunkHash::from_bytes(bytes)
}

fn make_entry(i: u64) -> IndexEntry {
    IndexEntry::new(test_hash(i), VolumeId::new(), BlockId::new(i), 0, 4096).expect("valid entry")
}

#[test]
fn v23_f2c_from_bloom_behavioral() {
    let bloom = bloomfilter::Bloom::<ChunkHash>::new_for_fp_rate(1000, 0.01).unwrap();
    let bytes = era_index::serialize_bloom(&bloom).unwrap();
    let restored = era_index::deserialize_bloom(&bytes).unwrap();
    assert_eq!(bloom.len(), restored.len());
    assert_eq!(
        bloom.number_of_hash_functions(),
        restored.number_of_hash_functions()
    );
}

#[test]
fn v23_f3d_from_bytes_delegates_to_validate() {
    #[derive(rkyv::Archive, rkyv::Serialize)]
    struct BadVersionBloom {
        version: u8,
        data: Vec<u8>,
    }

    assert!(BloomFilterData::from_bytes(&[]).is_err());
    let empty_data = rkyv::to_bytes::<rkyv::rancor::Error>(&BadVersionBloom {
        version: 2,
        data: Vec::new(),
    })
    .unwrap();
    assert!(BloomFilterData::from_bytes(&empty_data).is_err());

    let bad_ver = rkyv::to_bytes::<rkyv::rancor::Error>(&BadVersionBloom {
        version: 99,
        data: vec![1u8; 32],
    })
    .unwrap();
    assert!(BloomFilterData::from_bytes(&bad_ver).is_err());
}

#[test]
fn v23_f3f_validate_behavioral_bitmap_bits_zero() {
    assert!(BloomFilterData::new(vec![]).is_err());
}

#[test]
fn v23_f3g_validate_behavioral_k_num_zero() {
    let data = BloomFilterData::new(vec![0xDE, 0xAD]).unwrap();
    assert!(data.to_bloom::<ChunkHash>().is_err());
}

#[test]
fn v23_f3h_validate_behavioral_bitmap_too_short() {
    let bloom = bloomfilter::Bloom::<ChunkHash>::new_for_fp_rate(100, 0.01).unwrap();
    let mut truncated = bloom.to_bytes();
    truncated.truncate(4);
    let data = BloomFilterData::new(truncated).unwrap();
    assert!(data.to_bloom::<ChunkHash>().is_err());
}

#[test]
fn v23_f3i_validate_behavioral_sip_keys_zero() {
    let data = BloomFilterData::new(vec![0u8; 64]).unwrap();
    assert!(data.to_bloom::<ChunkHash>().is_err());
}

#[test]
fn v23_f3j_validate_behavioral_valid_construction() {
    let bloom = bloomfilter::Bloom::<ChunkHash>::new_for_fp_rate(100, 0.01).unwrap();
    assert!(BloomFilterData::new(bloom.to_bytes()).is_ok());
}

#[test]
fn v23_f7e_from_memory_behavioral() {
    let entries: Vec<IndexEntry> = (0..50).map(make_entry).collect();
    let reader = IndexReader::from_memory(MetaIndex::new(), entries).unwrap();
    assert!(reader.bloom_contains(&test_hash(25)));
    assert!(reader.lookup(&test_hash(25)).unwrap().is_some());
}

#[test]
fn v23_f7f_from_pages_behavioral() {
    let entries: Vec<IndexEntry> = (0..100).map(make_entry).collect();
    let page = era_index::IndexPage::try_new(entries).unwrap();
    let reader = IndexReader::from_pages(MetaIndex::new(), vec![(page, BlockId::new(0))]).unwrap();
    assert!(reader.bloom_contains(&test_hash(50)));
    assert!(reader.lookup(&test_hash(50)).unwrap().is_some());
}

#[test]
fn v23_f10c_set_bloom_filter_behavioral() {
    let bloom = bloomfilter::Bloom::<ChunkHash>::new_for_fp_rate(1000, 0.01).unwrap();
    let bytes = era_index::serialize_bloom(&bloom).unwrap();
    let mut meta = MetaIndex::new();
    assert!(meta.set_bloom_filter(bytes).is_ok());
}

#[test]
fn v23_f10d_set_bloom_filter_rejects_invalid() {
    let mut meta = MetaIndex::new();
    assert!(meta.set_bloom_filter(vec![0xDE, 0xAD, 0xBE, 0xEF]).is_err());
}

#[test]
fn v23_e2e_chunk_index_lifecycle() {
    let mut tree = ChunkIndex::new_default().unwrap();
    for i in 0..200u64 {
        tree.insert(make_entry(i)).unwrap();
    }

    assert!(tree.bloom_contains(&test_hash(100)));
    assert!(!tree.bloom_contains(&test_hash(9999)));

    let reader = tree.finalize().expect("finalize should succeed");
    assert!(reader.bloom_contains(&test_hash(100)));
    assert!(!reader.bloom_contains(&test_hash(9999)));

    for i in 0..200u64 {
        assert!(reader.lookup(&test_hash(i)).unwrap().is_some());
    }
    assert!(reader.lookup(&test_hash(9999)).unwrap().is_none());
}
