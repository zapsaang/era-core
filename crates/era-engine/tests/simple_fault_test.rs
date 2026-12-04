//! Simple fault tolerance test

use era_common::{ArchiveConfig, CompressionAlgorithm, CompressionConfig, ErasureCodeConfig};
use era_engine::{ArchiveReader, ArchiveWriterBuilder};
use std::fs;
use tempfile::TempDir;

#[tokio::test]
async fn test_simple_multivolume_read() {
    println!("\n=== SIMPLE MULTIVOLUME READ TEST ===\n");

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

    // Create archive with 3 volumes
    println!("Creating archive at: {}", base_path.display());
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

    // Check created files
    println!("\nFiles created:");
    if let Ok(entries) = fs::read_dir(temp_dir.path()) {
        for entry in entries.flatten() {
            let path = entry.path();
            let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            println!("  {:?} ({} bytes)", path.file_name(), size);
        }
    }

    // Test 1: Reading and verifying with all 3 volumes intact
    let mut reader = ArchiveReader::open(&base_path, "")
        .await
        .expect("opening intact 3-volume archive must succeed");
    let verify_full = reader.verify().await.expect("verify intact archive");
    assert!(
        verify_full.is_healthy(),
        "intact archive must be healthy: {verify_full:?}"
    );
    let extract1 = temp_dir.path().join("extract1");
    reader
        .extract_all(&era_engine::ExtractOptions::new(&extract1))
        .await
        .expect("extracting intact 3-volume archive must succeed");
    assert_eq!(fs::read(extract1.join("test.bin")).unwrap(), data);

    // Test 2: Reading with 2 volumes (delete volume 0, recover from volume 1)
    let vol0_path = temp_dir.path().join("archive.era");
    fs::remove_file(&vol0_path).expect("Failed to delete volume 0");

    let vol1_path = temp_dir.path().join("archive.era.001");
    let mut reader_degraded = ArchiveReader::open(&vol1_path, "")
        .await
        .expect("opening via volume 1 after deleting volume 0 must succeed");
    let extract2 = temp_dir.path().join("extract2");
    reader_degraded
        .extract_all(&era_engine::ExtractOptions::new(&extract2))
        .await
        .expect("extracting via volume 1 must recover data from remaining 2 volumes");
    assert_eq!(fs::read(extract2.join("test.bin")).unwrap(), data);
}
