//! Debug catalog recovery

use era_common::{ArchiveConfig, CompressionAlgorithm, CompressionConfig, ErasureCodeConfig};
use era_engine::{ArchiveReader, ArchiveWriterBuilder};
use std::fs;
use tempfile::TempDir;

#[tokio::test]
async fn test_catalog_recovery_debug() {
    println!("\n=== CATALOG RECOVERY DEBUG ===\n");

    let erasure_config = ErasureCodeConfig {
        data_shards: 4,
        parity_shards: 2,
    };

    let temp_dir = TempDir::new().unwrap();
    let base_path = temp_dir.path().join("archive.era");

    let config = ArchiveConfig {
        compression: CompressionConfig {
            algorithm: CompressionAlgorithm::None,
            level: 0,
        },
        ..Default::default()
    };

    println!("Creating archive with 3 volumes");
    let mut writer = ArchiveWriterBuilder::new(&base_path)
        .config(config)
        .enable_erasure(true)
        .erasure_config(erasure_config)
        .volume_count(3)
        .build()
        .await
        .expect("Failed to create writer");

    let data = vec![0xAB; 256 * 1024]; // 256KB
    writer
        .add_bytes("test.bin", &data)
        .await
        .expect("Failed to add file");
    writer.finalize().await.expect("Failed to finalize");

    let expected_vol0 = temp_dir.path().join("archive.era");
    let expected_vol1 = era_volume::volume_path(&base_path, 1);
    let expected_vol2 = era_volume::volume_path(&base_path, 2);
    assert!(expected_vol0.exists(), "volume 0 must exist");
    assert!(expected_vol1.exists(), "volume 1 must exist");
    assert!(expected_vol2.exists(), "volume 2 must exist");

    fs::remove_file(&expected_vol1).expect("deleting volume 1 should succeed");

    let mut reader_v0 = ArchiveReader::open(&expected_vol0, "")
        .await
        .expect("opening via volume 0 with 1 missing volume must succeed");
    let verify_v0 = reader_v0.verify().await.expect("verify via vol 0");
    assert!(
        !verify_v0.is_healthy() && verify_v0.blocks_failed == 0,
        "missing volume should report Degraded without failed blocks: {verify_v0:?}"
    );
    let extract_vol0 = temp_dir.path().join("extract_vol0");
    reader_v0
        .extract_all(&era_engine::ExtractOptions::new(&extract_vol0))
        .await
        .expect("extracting via volume 0 must recover missing volume 1 via RS");
    assert_eq!(
        fs::read(extract_vol0.join("test.bin")).unwrap(),
        data,
        "recovered payload via vol 0 must match original"
    );

    let mut reader_v2 = ArchiveReader::open(&expected_vol2, "")
        .await
        .expect("opening via volume 2 with missing volume 1 must succeed");
    let extract_vol2 = temp_dir.path().join("extract_vol2");
    reader_v2
        .extract_all(&era_engine::ExtractOptions::new(&extract_vol2))
        .await
        .expect("extracting via volume 2 must recover missing volume 1 via RS");
    assert_eq!(
        fs::read(extract_vol2.join("test.bin")).unwrap(),
        data,
        "recovered payload via vol 2 must match original"
    );
}
