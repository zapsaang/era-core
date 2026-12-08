use bytes::Bytes;
use era_common::{ArchiveConfig, ArchiveId, BlockId, BlockType, EncryptedMacroBlock};
use era_storage::LocalStorageBackend;
use era_volume::{SuperHeader, VolumePool, VolumePoolConfig};
use std::fs;
use tempfile::TempDir;

#[tokio::test]
async fn test_multi_volume_padding_and_atomicity() {
    let temp_dir = TempDir::new().unwrap();
    let backend = LocalStorageBackend::new(temp_dir.path());
    let base_name = "atomicity_test";
    let max_volume_size = 128 * 1024; // 128 KB

    let config = VolumePoolConfig::new(base_name, 1).with_max_size(max_volume_size);

    let header = SuperHeader::new(
        ArchiveId::new(),
        vec![era_volume::RecipientSlot::new(
            era_volume::RecipientType::Argon2idPassword,
            Some([0x12; 8]),
            vec![0xAB; 16],
            vec![0xCD; 48],
        )],
        ArchiveConfig::default(),
        [0u8; 16],
        era_volume::EncryptedVolumeKey::new(
            era_volume::KeyWrapAlgorithm::XChaCha20Poly1305,
            [0u8; 24],
            vec![0u8; 48],
        ),
        era_volume::AccessPolicy::AnyOfN,
    )
    .unwrap();

    let mut pool = VolumePool::create(backend, config.clone(), header)
        .await
        .unwrap();

    let block_data = Bytes::from(vec![0xAAu8; 10 * 1024]);
    let mut locations = Vec::new();

    for i in 0..20 {
        let block = EncryptedMacroBlock {
            block_id: BlockId::new(i),
            data: block_data.clone(),
            original_size: 10 * 1024,
            compressed_size: 10 * 1024,
            chunk_count: 1,
        };
        let (loc, _) = pool
            .write_canonical_block(&block, BlockType::Data)
            .await
            .unwrap();
        locations.push(loc);
    }

    let stats = pool.finalize().await.unwrap();
    assert!(
        stats.volume_count > 1,
        "Should have split into multiple volumes"
    );
    assert_eq!(locations.len(), 20);

    for seq in 0..stats.volume_count {
        let vol_path = temp_dir.path().join(config.volume_path(seq as u16));
        let metadata = fs::metadata(&vol_path).expect("Volume should exist");
        assert!(
            metadata.len() > 0 && metadata.len() <= max_volume_size,
            "Volume {seq} size {} out of bounds (max {max_volume_size})",
            metadata.len()
        );
    }
}
