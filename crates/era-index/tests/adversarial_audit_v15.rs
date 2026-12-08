//! Adversarial Audit V15 — Behavioral Regression Tests

use era_common::{BlockId, ChunkHash, VolumeId};
use era_index::{ChunkIndexConfig, IndexEntry};

fn test_hash(value: u64) -> ChunkHash {
    let mut bytes = [0u8; 32];
    bytes[24..32].copy_from_slice(&value.to_be_bytes());
    ChunkHash::from_bytes(bytes)
}

fn make_entry(i: u64) -> IndexEntry {
    IndexEntry::new(test_hash(i), VolumeId::new(), BlockId::new(i), 0, 4096).expect("valid entry")
}

#[test]
fn v15_f2c_upper_bound_capped_by_max_recovery_candidates() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = tempfile::TempDir::new().unwrap();
        let backend = era_storage::LocalStorageBackend::new(dir.path());
        let vol = std::path::Path::new("empty_bounded.era");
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
        let (vk, _wrapped) = session.generate_and_wrap_volume_key().unwrap();
        let err = era_index::IndexReader::recover_from_volume(
            &vr,
            &session,
            &vk,
            *salt.as_bytes(),
            Some(std::time::Duration::from_secs(2)),
        )
        .await;
        assert!(err.is_err());
    });
}

#[test]
fn v15_f9a_chunk_index_config_compiles_without_temp_dir() {
    let config = ChunkIndexConfig {
        mem_limit: 32 * 1024 * 1024,
    };
    assert_eq!(config.mem_limit, 32 * 1024 * 1024);
}

#[test]
fn v15_f9c_default_config_has_expected_mem_limit() {
    let config = ChunkIndexConfig::default();
    assert_eq!(
        config.mem_limit,
        64 * 1024 * 1024,
        "Default mem_limit must be 64MB"
    );
}

#[test]
fn v15_f2d_upper_bound_calculation_pattern() {
    let entries: Vec<IndexEntry> = (0..16u64).map(make_entry).collect();
    let reader = era_index::IndexReader::from_memory(era_index::MetaIndex::new(), entries).unwrap();
    assert_eq!(reader.total_entry_count(), 16);
}
