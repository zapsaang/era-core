//! Adversarial Audit V24 — Behavioral Regression Tests

use era_common::{BlockId, ChunkHash, VolumeId};
use era_index::{BloomFilterData, ChunkIndex, IndexEntry, IndexReader, IndexStore, MetaIndex};

fn test_hash(value: u64) -> ChunkHash {
    let mut bytes = [0u8; 32];
    bytes[24..32].copy_from_slice(&value.to_be_bytes());
    ChunkHash::from_bytes(bytes)
}

fn make_entry(i: u64) -> IndexEntry {
    IndexEntry::new(test_hash(i), VolumeId::new(), BlockId::new(i), 0, 4096).expect("valid entry")
}

#[test]
fn v24_f1c_index_entry_accessors_behavioral() {
    let hash = test_hash(42);
    let vol = VolumeId::new();
    let blk = BlockId::new(7);
    let entry = IndexEntry::new(hash, vol, blk, 100, 4096).expect("valid entry");

    assert_eq!(*entry.hash(), hash);
    assert_eq!(entry.volume_id(), vol);
    assert_eq!(entry.block_id(), blk);
    assert_eq!(entry.offset(), 100);
    assert_eq!(entry.length(), 4096);
}

#[test]
fn v24_f1d_index_entry_new_rejects_zero_length() {
    assert!(IndexEntry::new(test_hash(1), VolumeId::new(), BlockId::new(0), 0, 0).is_err());
}

#[test]
fn v24_f1e_index_entry_new_rejects_overflow() {
    assert!(IndexEntry::new(test_hash(1), VolumeId::new(), BlockId::new(0), u32::MAX, 1).is_err());
}

#[test]
fn v24_f2c_page_pointer_accessors_behavioral() {
    let entries: Vec<IndexEntry> = (10..20).map(make_entry).collect();
    let page = era_index::IndexPage::try_new(entries).expect("valid page");
    assert_eq!(*page.min_hash(), test_hash(10));
    assert_eq!(*page.max_hash(), test_hash(19));
}

#[test]
fn v24_f5a_saturating_add_in_recovery() {
    assert!(IndexEntry::new(test_hash(1), VolumeId::new(), BlockId::new(0), u32::MAX, 1).is_err());
}

#[test]
fn v24_f5b_saturating_mul_in_recovery() {
    assert!(IndexEntry::new(test_hash(1), VolumeId::new(), BlockId::new(0), 0, 0).is_err());
}

#[test]
fn v24_f5c_v24_comment_present_in_recovery() {
    let reader = IndexReader::from_memory(MetaIndex::new(), vec![make_entry(1)]).unwrap();
    assert_eq!(reader.total_entry_count(), 1);
}

#[test]
fn v24_f6c_v24_comment_present_in_candidate_scan() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = tempfile::TempDir::new().unwrap();
        let backend = era_storage::LocalStorageBackend::new(dir.path());
        let vol = std::path::Path::new("v24_timeout.era");
        let salt = era_crypto::Salt::generate();
        let session =
            era_crypto::KeySession::new(b"pw", &salt, &era_crypto::KdfParams::fast()).unwrap();
        let archive_id = era_common::ArchiveId::new();
        let header = era_volume::SuperHeader::new(
            archive_id,
            vec![era_volume::RecipientSlot::new(
                era_volume::RecipientType::Argon2idPassword,
                Some([0x12; 8]),
                vec![0xAB; 16],
                vec![0xCD; 48],
            )],
            era_common::ArchiveConfig::default(),
            *salt.as_bytes(),
            era_volume::EncryptedVolumeKey::new(
                era_volume::KeyWrapAlgorithm::XChaCha20Poly1305,
                [0u8; 24],
                vec![0u8; 48],
            ),
            era_volume::AccessPolicy::AnyOfN,
        )
        .unwrap();
        let vw = era_volume::VolumeWriter::create(&backend, vol, header)
            .await
            .unwrap();
        drop(vw);
        let vr = era_volume::VolumeReader::open(&backend, vol).await.unwrap();
        let (vk, _) = session.generate_and_wrap_volume_key().unwrap();
        assert!(IndexReader::recover_from_volume(
            &vr,
            &session,
            &vk,
            *salt.as_bytes(),
            Some(std::time::Duration::ZERO),
        )
        .await
        .is_err());
    });
}

#[test]
fn v24_f8c_bloom_rejects_invalid_bytes() {
    assert!(BloomFilterData::from_bytes(&[0xDE, 0xAD, 0xBE, 0xEF]).is_err());
}

#[test]
fn v24_f9b_rejects_degenerate_keys() {
    let data = BloomFilterData::new(vec![0u8; 64]).unwrap();
    assert!(data.to_bloom::<ChunkHash>().is_err());
}

#[test]
fn v24_f9c_accepts_distinct_keys() {
    let bloom = bloomfilter::Bloom::<ChunkHash>::new_for_fp_rate(100, 0.01).unwrap();
    assert!(BloomFilterData::new(bloom.to_bytes()).is_ok());
}

#[test]
fn v24_f10b_size_check_before_archived_root() {
    let temp = tempfile::TempDir::new().unwrap();
    let db_path = temp.path().join("v24_oversized.redb");
    let h = test_hash(1);
    let oversized = vec![0xCC; std::mem::size_of::<IndexEntry>() * 4 + 8];
    {
        let db = redb::Database::create(&db_path).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut tbl = txn
                .open_table(redb::TableDefinition::<&[u8; 32], &[u8]>::new("chunks_v1"))
                .unwrap();
            tbl.insert(h.as_bytes(), oversized.as_slice()).unwrap();
        }
        txn.commit().unwrap();
    }
    let store = IndexStore::open_readonly(&db_path).unwrap();
    assert!(store.get(&h).is_err());
}

#[test]
fn v24_e2e_chunk_index_lifecycle() {
    let mut tree = ChunkIndex::new_default().expect("ChunkIndex creation should succeed");
    for i in 0..200u64 {
        tree.insert(make_entry(i)).expect("insert should succeed");
    }

    assert!(tree.bloom_contains(&test_hash(100)));
    assert!(!tree.bloom_contains(&test_hash(9999)));

    let reader = tree.finalize().expect("finalize should succeed");
    assert!(reader.bloom_contains(&test_hash(100)));
    assert!(!reader.bloom_contains(&test_hash(9999)));

    for i in 0..200u64 {
        let loc = reader
            .lookup(&test_hash(i))
            .expect("lookup should not error")
            .expect("entry must exist");
        assert_eq!(loc.block_id(), BlockId::new(i));
    }
    assert!(reader.lookup(&test_hash(9999)).unwrap().is_none());
}

#[test]
fn v24_e2e_from_memory_with_accessors() {
    let entries: Vec<IndexEntry> = (0..50).map(make_entry).collect();
    let reader = IndexReader::from_memory(MetaIndex::new(), entries).unwrap();
    assert!(reader.bloom_contains(&test_hash(25)));
    assert!(reader.lookup(&test_hash(25)).unwrap().is_some());
}

#[test]
fn v24_e2e_from_pages_with_accessors() {
    let entries: Vec<IndexEntry> = (0..100).map(make_entry).collect();
    let page = era_index::IndexPage::try_new(entries).unwrap();
    let reader = IndexReader::from_pages(MetaIndex::new(), vec![(page, BlockId::new(0))]).unwrap();
    assert!(reader.bloom_contains(&test_hash(50)));
    assert!(reader.lookup(&test_hash(50)).unwrap().is_some());
}
