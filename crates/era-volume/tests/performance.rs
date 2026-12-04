use bytes::Bytes;
use era_common::{ArchiveConfig, ArchiveId, BlockId, EncryptedMacroBlock};
use era_storage::LocalStorageBackend;
use era_volume::{MultiVolumeConfig, MultiVolumeWriter, RecipientSlot, SuperHeader};
use std::time::Instant;
use tempfile::tempdir;

#[tokio::test]
async fn test_rotation_latency_under_load() {
    let dir = tempdir().unwrap();
    let base_path = dir.path().join("bench_volume");

    // Set a very small volume size to force frequent rotations
    // 64KB volume size
    let max_vol_size = 64 * 1024;
    let config = MultiVolumeConfig::new(&base_path, max_vol_size).unwrap();
    let backend = LocalStorageBackend::new(dir.path());

    // Construct SuperHeader
    let recipients = vec![RecipientSlot::new(
        era_volume::RecipientType::Argon2idPassword,
        Some([0x12; 8]),
        vec![0xAB; 16],
        vec![0xCD; 48],
    )];
    let archive_config = ArchiveConfig::default();
    let salt = [0u8; 16];

    let template_header = SuperHeader::new(
        ArchiveId::new(),
        recipients,
        archive_config,
        salt,
        era_volume::EncryptedVolumeKey::new(
            era_volume::KeyWrapAlgorithm::XChaCha20Poly1305,
            [0u8; 24],
            vec![0u8; 48],
        ),
        era_volume::AccessPolicy::AnyOfN,
    )
    .unwrap();

    let mut writer = MultiVolumeWriter::create(&backend, config, template_header)
        .await
        .expect("Failed to create writer");

    let block_size = ((era_volume::MIN_VOLUME_SIZE / 32) as usize).max(4096);
    let dummy_data = Bytes::from(vec![0u8; block_size]);

    println!("Benchmarking rotation latency...");

    let mut max_latency_us = 0;
    let mut total_latency_us = 0;

    let mut locations = Vec::with_capacity(100);
    for i in 0..100 {
        let block = EncryptedMacroBlock {
            block_id: BlockId::new(i as u64),
            data: dummy_data.clone(),
            original_size: block_size as u32,
            compressed_size: block_size as u32,
            chunk_count: 1,
        };

        let start = Instant::now();
        let loc = writer
            .write_block(&backend, &block)
            .await
            .expect("Failed to append block");
        let duration = start.elapsed();
        locations.push(loc);

        let latency_us = duration.as_micros();
        max_latency_us = max_latency_us.max(latency_us);
        total_latency_us += latency_us;
    }

    let stats = writer.finalize().await.expect("Failed to finalize");
    assert!(
        stats.volume_count > 1,
        "100x4KB blocks in 64KB volumes must span multiple volumes"
    );

    let first_vol = era_volume::volume_path(&base_path, 0);
    let reader = era_volume::MultiVolumeReader::open(&backend, &first_vol)
        .await
        .expect("Failed to open multi-volume reader");
    for loc in &locations {
        let read_back = reader
            .read_block(loc)
            .await
            .expect("Failed to read written block after rotation");
        assert_eq!(read_back.data.as_ref(), dummy_data.as_ref());
    }

    println!("Max Latency: {} us", max_latency_us);
    println!("Avg Latency: {} us", total_latency_us / 100);

    // Bounded latency guard generous enough for shared CI runners
    assert!(
        max_latency_us < 100_000,
        "Latency exceeded 100ms constraint, measured: {} us",
        max_latency_us
    );
}
