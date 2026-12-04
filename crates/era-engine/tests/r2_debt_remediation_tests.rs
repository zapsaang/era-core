use era_common::{ArchiveConfig, CompressionAlgorithm, EncryptionAlgorithm, EncryptionConfig};
use era_crypto::KdfParams;
use era_engine::auth::{AuthProvider, PasswordProvider};
use era_engine::{
    collect_archive_volume_paths, ArchiveReader, ArchiveWriter, ExtractOptions,
    MIN_ARCHIVE_VOLUME_SIZE,
};
use std::fs;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

const PASSWORD: &str = "r2-debt-remediation-password";

fn fast_multi_vol_config(max_volume_size: u64) -> ArchiveConfig {
    let mut cfg = ArchiveConfig {
        erasure: None,
        ..Default::default()
    };
    cfg.encryption.kdf_memory_cost = 1024;
    cfg.encryption.kdf_time_cost = 1;
    cfg.compression.algorithm = CompressionAlgorithm::None;
    cfg.volume.max_size = max_volume_size;
    cfg
}

fn deterministic_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut x = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    while out.len() < len {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        let v = x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
        let take = (len - out.len()).min(8);
        out.extend_from_slice(&v[..take]);
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_014_append_multi_volume_non_ec_without_and_with_rotation() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("multi_non_ec.era");
    let cfg = fast_multi_vol_config(MIN_ARCHIVE_VOLUME_SIZE);

    let vol0_payload = deterministic_bytes(0x1111, 600 * 1024);
    let vol1_payload = deterministic_bytes(0x2222, 600 * 1024);
    let append_no_rot_payload = deterministic_bytes(0x3333, 4 * 1024);
    let append_rot_payload = deterministic_bytes(0x4444, 600 * 1024);

    // Epoch 1: create 2-volume non-EC archive.
    {
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg.clone())
            .enable_erasure(false)
            .enable_cdc(false)
            .enable_small_file_packing(false)
            .target_block_size(600 * 1024)
            .build()
            .await
            .unwrap();
        writer
            .add_bytes("e1_vol0.bin", &vol0_payload)
            .await
            .unwrap();
        writer
            .add_bytes("e1_vol1.bin", &vol1_payload)
            .await
            .unwrap();
        writer.finalize().await.unwrap();
    }

    let vols_e1 = collect_archive_volume_paths(&archive_path, None);
    assert_eq!(
        vols_e1.len(),
        2,
        "initial archive must span 2 non-EC volumes: {vols_e1:?}"
    );
    let vol0_path = era_volume::volume_path(&archive_path, 0);
    let vol0_snapshot_after_e1 = fs::read(&vol0_path).unwrap();

    // Epoch 2: append small file WITHOUT rotating beyond volume 1.
    {
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg.clone())
            .append_existing(true)
            .enable_erasure(false)
            .enable_cdc(false)
            .enable_small_file_packing(false)
            .target_block_size(600 * 1024)
            .build()
            .await
            .unwrap();
        writer
            .add_bytes("e2_small.bin", &append_no_rot_payload)
            .await
            .unwrap();
        writer.finalize().await.unwrap();
    }

    let vols_e2 = collect_archive_volume_paths(&archive_path, None);
    assert_eq!(vols_e2.len(), 2, "epoch 2 append must stay at 2 volumes");
    assert_eq!(
        fs::read(&vol0_path).unwrap(),
        vol0_snapshot_after_e1,
        "retired vol0 must stay byte-identical when append does not rotate total_volumes"
    );

    {
        let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
        let verify = reader.verify().await.unwrap();
        assert!(verify.is_healthy() && verify.is_ok(), "{verify:?}");
        let out = temp.path().join("extract_e2");
        reader
            .extract_all(&ExtractOptions::new(&out))
            .await
            .unwrap();
        assert_eq!(fs::read(out.join("e1_vol0.bin")).unwrap(), vol0_payload);
        assert_eq!(fs::read(out.join("e1_vol1.bin")).unwrap(), vol1_payload);
        assert_eq!(
            fs::read(out.join("e2_small.bin")).unwrap(),
            append_no_rot_payload
        );
    }

    // Epoch 3: append new payload + duplicate chunk from vol0, forcing rotation to volume 2+.
    {
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg)
            .append_existing(true)
            .enable_erasure(false)
            .enable_cdc(false)
            .enable_small_file_packing(false)
            .target_block_size(600 * 1024)
            .build()
            .await
            .unwrap();
        writer
            .add_bytes("e3_dedup_from_vol0.bin", &vol0_payload)
            .await
            .unwrap();
        writer
            .add_bytes("e3_rotated.bin", &append_rot_payload)
            .await
            .unwrap();
        writer.finalize().await.unwrap();
    }

    let vols_e3 = collect_archive_volume_paths(&archive_path, None);
    assert!(
        vols_e3.len() >= 3,
        "epoch 3 append must rotate to >= 3 volumes, got {vols_e3:?}"
    );

    let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    assert_eq!(
        usize::from(reader.header().total_volumes()),
        vols_e3.len(),
        "total_volumes header must match all volumes after rotation"
    );
    let verify = reader.verify().await.unwrap();
    assert!(verify.is_healthy() && verify.is_ok(), "{verify:?}");
    let out = temp.path().join("extract_e3");
    reader
        .extract_all(&ExtractOptions::new(&out))
        .await
        .unwrap();
    assert_eq!(fs::read(out.join("e1_vol0.bin")).unwrap(), vol0_payload);
    assert_eq!(fs::read(out.join("e1_vol1.bin")).unwrap(), vol1_payload);
    assert_eq!(
        fs::read(out.join("e2_small.bin")).unwrap(),
        append_no_rot_payload
    );
    assert_eq!(
        fs::read(out.join("e3_dedup_from_vol0.bin")).unwrap(),
        vol0_payload
    );
    assert_eq!(
        fs::read(out.join("e3_rotated.bin")).unwrap(),
        append_rot_payload
    );
}

#[test]
fn r2_02_kdf_config_validate_enforces_crypto_bounds() {
    let mem_too_high = EncryptionConfig {
        kdf_memory_cost: 1024 * 1024 + 1,
        ..EncryptionConfig::default()
    };
    assert!(
        mem_too_high.validate().is_err(),
        "EncryptionConfig must reject memory_cost > 1 Mi KiB"
    );

    let time_too_high = EncryptionConfig {
        kdf_time_cost: 65,
        ..EncryptionConfig::default()
    };
    assert!(
        time_too_high.validate().is_err(),
        "EncryptionConfig must reject time_cost > 64"
    );

    let algo_none = EncryptionConfig {
        algorithm: EncryptionAlgorithm::None,
        ..EncryptionConfig::default()
    };
    assert!(
        algo_none.validate().is_err(),
        "EncryptionConfig must reject EncryptionAlgorithm::None"
    );

    let parallelism_too_high = KdfParams {
        memory_cost: 1024,
        time_cost: 1,
        parallelism: 17,
    };
    assert!(
        parallelism_too_high.validate().is_err(),
        "parallelism > 16 must be rejected"
    );

    let insufficient_mem_per_lane = KdfParams {
        memory_cost: 16,
        time_cost: 1,
        parallelism: 4,
    };
    assert!(
        insufficient_mem_per_lane.validate().is_err(),
        "memory_cost < 8 * parallelism (16 < 32) must be rejected"
    );

    let valid_custom = KdfParams {
        memory_cost: 1024,
        time_cost: 1,
        parallelism: 16,
    };
    assert!(
        valid_custom.validate().is_ok(),
        "valid bounded KdfParams must pass: {:?}",
        valid_custom.validate()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn r2_02_unlock_header_session_async_offloads_to_blocking_pool() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("async_kdf.era");

    // Heavy enough Argon2id (>= 150ms) so synchronous execution stalls a current-thread Tokio runtime.
    let mut cfg = ArchiveConfig {
        erasure: None,
        ..Default::default()
    };
    cfg.encryption.kdf_memory_cost = 131_072;
    cfg.encryption.kdf_time_cost = 6;
    cfg.compression.algorithm = CompressionAlgorithm::None;

    {
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg)
            .enable_erasure(false)
            .enable_cdc(false)
            .enable_small_file_packing(false)
            .build()
            .await
            .unwrap();
        writer
            .add_bytes("hello.txt", b"async kdf check")
            .await
            .unwrap();
        writer.finalize().await.unwrap();
    }

    let stop = Arc::new(AtomicBool::new(false));
    let ticks = Arc::new(AtomicUsize::new(0));
    let max_gap_ms = Arc::new(AtomicUsize::new(0));
    let stop_bg = Arc::clone(&stop);
    let ticks_bg = Arc::clone(&ticks);
    let max_gap_bg = Arc::clone(&max_gap_ms);
    let ticker = tokio::spawn(async move {
        let mut last = std::time::Instant::now();
        while !stop_bg.load(Ordering::Relaxed) {
            tokio::time::sleep(Duration::from_millis(5)).await;
            let now = std::time::Instant::now();
            let gap = now.duration_since(last).as_millis() as usize;
            last = now;
            max_gap_bg.fetch_max(gap, Ordering::AcqRel);
            ticks_bg.fetch_add(1, Ordering::Relaxed);
        }
    });

    // Yield once so ticker task enters its timer loop before unlock starts.
    tokio::time::sleep(Duration::from_millis(10)).await;
    let ticks_before_open = ticks.load(Ordering::Acquire);
    max_gap_ms.store(0, Ordering::Release);

    let providers: Vec<Box<dyn AuthProvider>> =
        vec![Box::new(PasswordProvider::new(PASSWORD.to_string()))];
    let mut reader = ArchiveReader::open_with_providers(&archive_path, providers)
        .await
        .expect("valid credentials must unlock cleanly");
    let ticks_during_open = ticks.load(Ordering::Acquire) - ticks_before_open;
    let observed_gap_ms = max_gap_ms.load(Ordering::Acquire);

    stop.store(true, Ordering::Release);
    ticker.await.unwrap();

    assert!(
        observed_gap_ms < 100 && ticks_during_open >= 5,
        "Argon2id KDF blocked Tokio runtime thread (max_gap_ms={observed_gap_ms}, ticks={ticks_during_open})"
    );
    let verify = reader.verify().await.unwrap();
    assert!(verify.is_healthy() && verify.is_ok(), "{verify:?}");

    let wrong_providers: Vec<Box<dyn AuthProvider>> = vec![Box::new(PasswordProvider::new(
        "wrong-password".to_string(),
    ))];
    let err = ArchiveReader::open_with_providers(&archive_path, wrong_providers).await;
    assert!(err.is_err(), "wrong password must be rejected");
}
