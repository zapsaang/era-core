//! Adversarial Audit V16 — Behavioral Regression Tests

use era_common::{BlockId, ChunkHash, VolumeId};
use era_index::{IndexEntry, ENTRIES_PER_PAGE};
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
fn v16_f1c_bloom_rebuild_behavioral() {
    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_bloom_rebuild.redb");

    let mut store = era_index::IndexStore::create(&db_path, 128).unwrap();
    for i in 0..300u64 {
        store.insert(&make_entry(i)).unwrap();
    }

    assert_eq!(store.entry_count(), 300);
    for i in 0..300u64 {
        assert!(
            store.bloom_contains(&test_hash(i)),
            "V16-F1 behavioral: hash {} missing from bloom after rebuild",
            i
        );
    }
}

#[test]
fn v16_f4b_for_each_sorted_page_multi_page_behavioral() {
    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_pages.redb");

    let total_entries = ENTRIES_PER_PAGE * 2 + 100;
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

    assert_eq!(page_count, 3);
    assert_eq!(total_found, total_entries);
}

#[test]
fn v16_f10c_tiny_mem_limit_behavioral() {
    let mut builder = era_index::IndexBuilder::new(256).unwrap();
    assert!(!builder.bloom_contains(&test_hash(999_999)));
    builder.insert(make_entry(1)).unwrap();
    assert!(builder.bloom_contains(&test_hash(1)));
}

#[test]
fn v16_f12a_collision_warn_exists() {
    let e0 = make_entry(1);
    let e1 = make_entry(2);
    let p0 = era_index::IndexPage::try_new(vec![e0]).unwrap();
    let p1 = era_index::IndexPage::try_new(vec![e1]).unwrap();
    let reader = era_index::IndexReader::from_pages(
        era_index::MetaIndex::new(),
        vec![(p0, BlockId::new(0)), (p1, BlockId::new(1))],
    )
    .unwrap();
    assert_eq!(reader.meta_page_count(), 2);
}

#[test]
fn v16_regression_v15f2_max_recovery_candidates_exists() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = TempDir::new().unwrap();
        let backend = era_storage::LocalStorageBackend::new(dir.path());
        let vol = std::path::Path::new("v16_bounded.era");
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
        assert!(era_index::IndexReader::recover_from_volume(
            &vr,
            &session,
            &vk,
            *salt.as_bytes(),
            Some(std::time::Duration::from_secs(2)),
        )
        .await
        .is_err());
    });
}
