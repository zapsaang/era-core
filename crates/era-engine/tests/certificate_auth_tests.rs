//! Tests for certificate-based authentication mode.
//!
//! These tests verify that X25519 key exchange works correctly as an alternative
//! to Argon2 password-based key derivation.

use era_common::ArchiveConfig;
use era_common::EraError;
use era_engine::auth::{AuthProvider, CertificateProvider};
use era_engine::{ArchiveReader, ArchiveWriterBuilder, EraKeyPair};
use era_volume::{RecipientSlot, RecipientType};
use std::fs;
use tempfile::TempDir;

/// Helper: Create a config with EC disabled for single-volume tests
fn test_config_no_ec() -> ArchiveConfig {
    ArchiveConfig {
        erasure: None,
        ..Default::default()
    }
}

/// Test that certificate mode creates an archive successfully.
#[tokio::test]
async fn test_certificate_mode_creates_archive() {
    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("test.era");
    let test_file = temp_dir.path().join("test.txt");

    // Create a test file
    fs::write(&test_file, "Hello, certificate mode!").unwrap();

    // Generate a keypair for the recipient
    let keypair = EraKeyPair::generate().unwrap();
    let cert = keypair.certificate();

    // Create archive using certificate mode (EC disabled for single-volume test)
    let mut writer = ArchiveWriterBuilder::new(&archive_path)
        .certificate(cert)
        .config(test_config_no_ec())
        .build()
        .await
        .expect("Failed to create writer with certificate mode");

    // Verify certificate mode is active
    assert!(writer.is_certificate_mode());
    assert!(writer.key_encapsulation().is_some());

    // Add a file
    writer
        .add_file(&test_file)
        .await
        .expect("Failed to add file");

    // Finalize
    writer.finalize().await.expect("Failed to finalize");

    // Verify archive was created
    assert!(archive_path.exists());
}

/// Test full roundtrip: create with certificate, extract with keypair
#[tokio::test]
async fn test_certificate_mode_roundtrip() {
    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("roundtrip.era");
    let input_dir = temp_dir.path().join("input");
    let output_dir = temp_dir.path().join("output");

    fs::create_dir(&input_dir).unwrap();
    fs::create_dir(&output_dir).unwrap();

    // Create test files
    let test_file1 = input_dir.join("file1.txt");
    let test_file2 = input_dir.join("file2.txt");
    fs::write(&test_file1, b"Content of file 1").unwrap();
    fs::write(&test_file2, b"Content of file 2 - larger content here").unwrap();

    // Generate keypair
    let keypair = EraKeyPair::generate().unwrap();
    let cert = keypair.certificate();

    // Create archive (EC disabled for single-volume test)
    {
        let mut writer = ArchiveWriterBuilder::new(&archive_path)
            .certificate(cert)
            .config(test_config_no_ec())
            .build()
            .await
            .unwrap();

        writer.add_file(&test_file1).await.unwrap();
        writer.add_file(&test_file2).await.unwrap();
        writer.finalize().await.unwrap();
    }

    println!(
        "Archive created, size: {} bytes",
        fs::metadata(&archive_path).unwrap().len()
    );

    // Extract with keypair
    {
        let mut reader = ArchiveReader::open_with_keypair(&archive_path, &keypair)
            .await
            .expect("Failed to open archive with keypair");

        reader.load_catalog().await.expect("Failed to load catalog");

        let options = era_engine::ExtractOptions::new(&output_dir);
        let stats = reader
            .extract_all(&options)
            .await
            .expect("Failed to extract");

        assert_eq!(stats.extracted, 2);
        assert!(stats.bytes_written > 0);
    }

    // Verify extracted files
    let extracted1 = output_dir.join("file1.txt");
    let extracted2 = output_dir.join("file2.txt");

    assert!(extracted1.exists(), "file1.txt not extracted");
    assert!(extracted2.exists(), "file2.txt not extracted");

    assert_eq!(
        fs::read(&extracted1).unwrap(),
        b"Content of file 1",
        "file1.txt content mismatch"
    );
    assert_eq!(
        fs::read(&extracted2).unwrap(),
        b"Content of file 2 - larger content here",
        "file2.txt content mismatch"
    );
}

/// Test that password-mode archive rejects keypair authentication
#[tokio::test]
async fn test_password_archive_rejects_keypair() {
    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("password.era");
    let test_file = temp_dir.path().join("test.txt");

    fs::write(&test_file, "password protected").unwrap();

    // Create with password mode (EC disabled for single-volume test)
    {
        let mut writer = ArchiveWriterBuilder::new(&archive_path)
            .password("test123")
            .config(test_config_no_ec())
            .build()
            .await
            .unwrap();

        writer.add_file(&test_file).await.unwrap();
        writer.finalize().await.unwrap();
    }

    // Try to open with keypair - should fail
    let keypair = EraKeyPair::generate().unwrap();
    let result = ArchiveReader::open_with_keypair(&archive_path, &keypair).await;

    assert!(
        result.is_err(),
        "Should reject keypair for password-mode archive"
    );
    let err_msg = match result {
        Err(e) => e.to_string(),
        Ok(_) => panic!("Expected error"),
    };
    assert!(
        err_msg.contains("password authentication")
            || err_msg.contains("No valid credentials found"),
        "Error should mention password authentication or no creds: {}",
        err_msg
    );
}

/// Test that wrong keypair is rejected
#[tokio::test]
async fn test_wrong_keypair_rejected() {
    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("test.era");
    let test_file = temp_dir.path().join("test.txt");

    fs::write(&test_file, "secret data").unwrap();

    // Create with one keypair (EC disabled for single-volume test)
    let correct_keypair = EraKeyPair::generate().unwrap();
    let cert = correct_keypair.certificate();

    {
        let mut writer = ArchiveWriterBuilder::new(&archive_path)
            .certificate(cert)
            .config(test_config_no_ec())
            .build()
            .await
            .unwrap();

        writer.add_file(&test_file).await.unwrap();
        writer.finalize().await.unwrap();
    }

    // Try to open with different keypair - should fail
    let wrong_keypair = EraKeyPair::generate().unwrap();
    let result = ArchiveReader::open_with_keypair(&archive_path, &wrong_keypair).await;

    assert!(result.is_err(), "Should reject wrong keypair");
    let err_msg = match result {
        Err(e) => e.to_string(),
        Ok(_) => panic!("Expected error"),
    };
    assert!(
        err_msg.contains("Decryption error")
            || err_msg.contains("does not match")
            || err_msg.contains("No valid credentials found"),
        "Error should indicate keypair mismatch or no creds: {}",
        err_msg
    );
}

#[test]
fn test_certificate_provider_wrong_key_decapsulation_returns_none() {
    let correct_keypair = EraKeyPair::generate().unwrap();
    let wrong_keypair = EraKeyPair::generate().unwrap();
    let provider = CertificateProvider::new(wrong_keypair);

    let encapsulation =
        EraKeyPair::encapsulate_for(&correct_keypair.certificate(), &[0x55; 32]).unwrap();
    let slot = RecipientSlot::new(
        RecipientType::X25519PubKey,
        None,
        encapsulation.ephemeral_public.to_vec(),
        encapsulation.encrypted_master_key,
    );

    let unlocked = provider.try_unlock(&slot).unwrap();
    assert!(
        unlocked.is_none(),
        "wrong-key decapsulation should short-circuit to Ok(None)"
    );
}

#[test]
fn test_certificate_provider_malformed_params_error_is_not_swallowed() {
    let keypair = EraKeyPair::generate().unwrap();
    let provider = CertificateProvider::new(keypair.clone());

    let mut slot_kid = [0u8; 8];
    slot_kid.copy_from_slice(&keypair.key_id()[..8]);

    let slot = RecipientSlot::new(
        RecipientType::X25519PubKey,
        Some(slot_kid),
        vec![0xAA; 31],
        vec![0xBB; 48],
    );

    let result = provider.try_unlock(&slot);
    match result {
        Err(EraError::InvalidKey(msg)) => {
            assert!(msg.contains("Invalid ephemeral public"));
        }
        other => panic!(
            "expected InvalidKey for malformed slot params, got: {:?}",
            other
        ),
    }
}

/// Test that certificate mode is significantly faster than password mode.
#[tokio::test]
async fn test_certificate_mode_performance() {
    use std::time::Instant;

    let temp_dir = TempDir::new().unwrap();

    // Generate keypair
    let keypair = EraKeyPair::generate().unwrap();
    let cert = keypair.certificate();

    // Measure certificate mode (EC disabled for single-volume test)
    let mut cert_times = Vec::new();
    for i in 0..5 {
        let archive_path = temp_dir.path().join(format!("cert_{}.era", i));
        let start = Instant::now();
        let _writer = ArchiveWriterBuilder::new(&archive_path)
            .certificate(cert.clone())
            .config(test_config_no_ec())
            .build()
            .await
            .unwrap();
        cert_times.push(start.elapsed());
    }

    // Measure password mode (with fast KDF params to not wait forever) (EC disabled for single-volume test)
    let mut password_times = Vec::new();
    for i in 0..5 {
        let archive_path = temp_dir.path().join(format!("pass_{}.era", i));
        let start = Instant::now();
        let _writer = ArchiveWriterBuilder::new(&archive_path)
            .password("test_password")
            .config(test_config_no_ec())
            .build()
            .await
            .unwrap();
        password_times.push(start.elapsed());
    }

    let cert_avg = cert_times.iter().sum::<std::time::Duration>() / cert_times.len() as u32;
    let pass_avg = password_times.iter().sum::<std::time::Duration>() / password_times.len() as u32;

    println!("Certificate mode average: {:?}", cert_avg);
    println!("Password mode average: {:?}", pass_avg);

    // Certificate mode should be at least 10x faster (typically 100-1000x)
    assert!(
        cert_avg < pass_avg / 10,
        "Certificate mode ({:?}) should be at least 10x faster than password mode ({:?})",
        cert_avg,
        pass_avg
    );
}

/// Test that key encapsulation contains valid data.
#[tokio::test]
async fn test_key_encapsulation_roundtrip() {
    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("test.era");
    let test_file = temp_dir.path().join("test.txt");

    // Create test file
    fs::write(&test_file, "Secret data").unwrap();

    // Generate keypair
    let keypair = EraKeyPair::generate().unwrap();
    let cert = keypair.certificate();

    // Create archive (EC disabled for single-volume test)
    let mut writer = ArchiveWriterBuilder::new(&archive_path)
        .certificate(cert)
        .config(test_config_no_ec())
        .build()
        .await
        .unwrap();

    // Get the key encapsulation
    let encapsulation = writer
        .key_encapsulation()
        .expect("Should have key encapsulation");

    // Verify we can decapsulate the key
    let decapsulated = keypair
        .decapsulate(encapsulation)
        .expect("Should be able to decapsulate");

    // The master key should be 32 bytes
    assert_eq!(
        decapsulated.as_bytes().len(),
        32,
        "Master key should be 32 bytes"
    );

    writer.add_file(&test_file).await.unwrap();
    writer.finalize().await.unwrap();
}

/// Test full roundtrip with hybrid KEM certificate mode.
#[tokio::test]
async fn test_hybrid_kem_certificate_mode_roundtrip() {
    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("hybrid.era");
    let input_dir = temp_dir.path().join("input");
    let output_dir = temp_dir.path().join("output");

    fs::create_dir(&input_dir).unwrap();
    fs::create_dir(&output_dir).unwrap();

    let test_file = input_dir.join("file.txt");
    fs::write(&test_file, b"Hybrid PQ content").unwrap();

    let keypair = era_engine::HybridKeyPair::generate();
    let cert = keypair.certificate();

    // Create archive with hybrid certificate
    {
        let mut writer = ArchiveWriterBuilder::new(&archive_path)
            .hybrid_certificate(cert)
            .config(test_config_no_ec())
            .build()
            .await
            .unwrap();

        writer.add_file(&test_file).await.unwrap();
        writer.finalize().await.unwrap();
    }

    // Extract with hybrid keypair
    {
        let mut reader = ArchiveReader::open_with_hybrid_keypair(&archive_path, &keypair)
            .await
            .expect("Failed to open hybrid archive");

        reader.load_catalog().await.unwrap();
        let options = era_engine::ExtractOptions::new(&output_dir);
        let stats = reader.extract_all(&options).await.unwrap();
        assert_eq!(stats.extracted, 1);
    }

    let extracted = output_dir.join("file.txt");
    assert!(extracted.exists());
    assert_eq!(fs::read(&extracted).unwrap(), b"Hybrid PQ content");
}

/// Test that hybrid provider returns None for wrong key.
#[test]
fn test_hybrid_provider_wrong_key_returns_none() {
    use era_engine::auth::{AuthProvider, HybridCertificateProvider};
    use era_volume::RecipientSlot;

    let keypair1 = era_engine::HybridKeyPair::generate();
    let cert1 = keypair1.certificate();
    let keypair2 = era_engine::HybridKeyPair::generate();

    let master_key = [0xABu8; 32];
    let (params, encrypted_mk) =
        era_engine::HybridKeyPair::encapsulate_for(&cert1, &master_key).unwrap();

    let slot = RecipientSlot::new(RecipientType::HybridKem, None, params, encrypted_mk);

    let provider = HybridCertificateProvider::new(keypair2);
    let result = provider.try_unlock(&slot);
    assert!(
        result.is_err() || result.unwrap().is_none(),
        "Wrong hybrid key should fail to unlock"
    );
}

/// Test that legacy X25519 archives still open after hybrid support lands.
#[tokio::test]
async fn test_legacy_x25519_archive_still_opens_after_hybrid_support() {
    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("legacy.era");
    let output_dir = temp_dir.path().join("output");
    fs::create_dir(&output_dir).unwrap();

    let test_file = temp_dir.path().join("legacy.txt");
    fs::write(&test_file, b"Legacy content").unwrap();

    let keypair = EraKeyPair::generate().unwrap();
    let cert = keypair.certificate();

    {
        let mut writer = ArchiveWriterBuilder::new(&archive_path)
            .certificate(cert)
            .config(test_config_no_ec())
            .build()
            .await
            .unwrap();
        writer.add_file(&test_file).await.unwrap();
        writer.finalize().await.unwrap();
    }

    let mut reader = ArchiveReader::open_with_keypair(&archive_path, &keypair)
        .await
        .unwrap();
    reader.load_catalog().await.unwrap();
    let options = era_engine::ExtractOptions::new(&output_dir);
    let stats = reader.extract_all(&options).await.unwrap();
    assert_eq!(stats.extracted, 1);
    assert_eq!(
        fs::read(output_dir.join("legacy.txt")).unwrap(),
        b"Legacy content"
    );
}

/// Test that repair with private key unlocks hybrid archive.
#[tokio::test]
async fn test_repair_archive_with_private_key_unlocks_hybrid_archive() {
    // Skip if no erasure coding (repair requires EC)
    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("hybrid_ec.era");

    let kp = era_engine::HybridKeyPair::generate();
    let cert = kp.certificate();

    let mut config = test_config_no_ec();
    config.erasure = Some(era_common::ErasureCodeConfig {
        data_shards: 2,
        parity_shards: 1,
    });

    {
        let mut writer = ArchiveWriterBuilder::new(&archive_path)
            .hybrid_certificate(cert)
            .config(config)
            .build()
            .await
            .unwrap();
        let test_file = temp_dir.path().join("data.txt");
        fs::write(&test_file, b"repair me").unwrap();
        writer.add_file(&test_file).await.unwrap();
        writer.finalize().await.unwrap();
    }

    let keypairs = vec![era_crypto::EitherKeyPair::Hybrid(Box::new(kp))];
    let options = era_engine::RepairOptions::default();
    let result =
        era_engine::repair_archive_with_private_keys(&archive_path, &keypairs, options).await;
    assert!(
        result.is_ok(),
        "Hybrid key repair should succeed: {:?}",
        result
    );
}

/// Test that repack with private keys preserves hybrid access.
#[tokio::test]
async fn test_repack_archive_with_private_keys_preserves_hybrid_access() {
    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("hybrid_src.era");
    let repacked_path = temp_dir.path().join("hybrid_repacked.era");
    let output_dir = temp_dir.path().join("output");
    fs::create_dir(&output_dir).unwrap();

    let kp = era_engine::HybridKeyPair::generate();

    {
        let mut writer = ArchiveWriterBuilder::new(&archive_path)
            .hybrid_certificate(kp.certificate())
            .config(test_config_no_ec())
            .build()
            .await
            .unwrap();
        let test_file = temp_dir.path().join("data.txt");
        fs::write(&test_file, b"repack me").unwrap();
        writer.add_file(&test_file).await.unwrap();
        writer.finalize().await.unwrap();
    }

    let keypairs = vec![era_crypto::EitherKeyPair::Hybrid(Box::new(kp.clone()))];
    let result = era_engine::repack_archive_with_private_keys(
        &archive_path,
        &repacked_path,
        &keypairs,
        test_config_no_ec(),
    )
    .await;
    assert!(
        result.is_ok(),
        "Repack with hybrid key should succeed: {:?}",
        result
    );

    let mut reader = ArchiveReader::open_with_hybrid_keypair(&repacked_path, &kp)
        .await
        .unwrap();
    reader.load_catalog().await.unwrap();
    let stats = reader
        .extract_all(&era_engine::ExtractOptions::new(&output_dir))
        .await
        .unwrap();
    assert_eq!(stats.extracted, 1);
    assert_eq!(fs::read(output_dir.join("data.txt")).unwrap(), b"repack me");
}

/// Test that repack with private keys preserves threshold hybrid certificate access.
#[tokio::test]
async fn test_repack_archive_with_private_keys_preserves_threshold_hybrid_access() {
    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("hybrid_thresh_src.era");
    let repacked_path = temp_dir.path().join("hybrid_thresh_repacked.era");
    let output_dir = temp_dir.path().join("output");
    fs::create_dir(&output_dir).unwrap();

    let kp1 = era_engine::HybridKeyPair::generate();
    let kp2 = era_engine::HybridKeyPair::generate();

    {
        let mut writer = ArchiveWriterBuilder::new(&archive_path)
            .hybrid_certificate(kp1.certificate())
            .add_hybrid_certificate(kp2.certificate())
            .access_policy(era_volume::AccessPolicy::Threshold(2))
            .config(test_config_no_ec())
            .build()
            .await
            .unwrap();
        let test_file = temp_dir.path().join("data.txt");
        fs::write(&test_file, b"repack threshold hybrid").unwrap();
        writer.add_file(&test_file).await.unwrap();
        writer.finalize().await.unwrap();
    }

    let keypairs = vec![
        era_crypto::EitherKeyPair::Hybrid(Box::new(kp1.clone())),
        era_crypto::EitherKeyPair::Hybrid(Box::new(kp2.clone())),
    ];
    let result = era_engine::repack_archive_with_private_keys(
        &archive_path,
        &repacked_path,
        &keypairs,
        test_config_no_ec(),
    )
    .await;
    assert!(
        result.is_ok(),
        "Repack with threshold hybrid keys should succeed: {:?}",
        result
    );

    let providers: Vec<Box<dyn era_engine::auth::AuthProvider>> = vec![
        Box::new(era_engine::auth::HybridCertificateProvider::new(
            kp1.clone(),
        )),
        Box::new(era_engine::auth::HybridCertificateProvider::new(
            kp2.clone(),
        )),
    ];
    let mut reader = ArchiveReader::open_with_providers(&repacked_path, providers)
        .await
        .unwrap();
    reader.load_catalog().await.unwrap();
    let stats = reader
        .extract_all(&era_engine::ExtractOptions::new(&output_dir))
        .await
        .unwrap();
    assert_eq!(stats.extracted, 1);
    assert_eq!(
        fs::read(output_dir.join("data.txt")).unwrap(),
        b"repack threshold hybrid"
    );
}

async fn read_header_recipients(archive_path: &std::path::Path) -> Vec<RecipientSlot> {
    let backend = era_storage::LocalStorageBackend::new(archive_path.parent().unwrap());
    let volume =
        era_volume::VolumeReader::open(&backend, archive_path.file_name().unwrap().as_ref())
            .await
            .unwrap();
    volume.header().recipients().to_vec()
}

/// New hybrid archives must carry the certificate's key_id in every hybrid slot.
#[tokio::test]
async fn test_hybrid_slot_carries_key_id() {
    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("anyofn.era");
    let kp = era_engine::HybridKeyPair::generate();

    let mut writer = ArchiveWriterBuilder::new(&archive_path)
        .hybrid_certificate(kp.certificate())
        .config(test_config_no_ec())
        .build()
        .await
        .unwrap();
    let test_file = temp_dir.path().join("data.txt");
    fs::write(&test_file, b"key_id anyofn").unwrap();
    writer.add_file(&test_file).await.unwrap();
    writer.finalize().await.unwrap();

    let recipients = read_header_recipients(&archive_path).await;
    let hybrid_slots: Vec<_> = recipients
        .iter()
        .filter(|s| s.r_type() == RecipientType::HybridKem)
        .collect();
    assert_eq!(hybrid_slots.len(), 1);
    assert_eq!(
        hybrid_slots[0].key_id(),
        Some(&kp.key_id()),
        "hybrid slot must carry the certificate key_id"
    );

    let thresh_path = temp_dir.path().join("threshold.era");
    let kp1 = era_engine::HybridKeyPair::generate();
    let kp2 = era_engine::HybridKeyPair::generate();

    let mut writer = ArchiveWriterBuilder::new(&thresh_path)
        .hybrid_certificate(kp1.certificate())
        .add_hybrid_certificate(kp2.certificate())
        .access_policy(era_volume::AccessPolicy::Threshold(2))
        .config(test_config_no_ec())
        .build()
        .await
        .unwrap();
    writer.add_file(&test_file).await.unwrap();
    writer.finalize().await.unwrap();

    let recipients = read_header_recipients(&thresh_path).await;
    let hybrid_slots: Vec<_> = recipients
        .iter()
        .filter(|s| s.r_type() == RecipientType::HybridKem)
        .collect();
    assert_eq!(hybrid_slots.len(), 2);
    let slot_kids: Vec<_> = hybrid_slots.iter().filter_map(|s| s.key_id()).collect();
    assert_eq!(slot_kids.len(), 2, "every threshold hybrid slot has key_id");
    assert!(slot_kids.contains(&&kp1.key_id()));
    assert!(slot_kids.contains(&&kp2.key_id()));
}

/// A hybrid slot whose key_id mismatches must be rejected in O(1) without
/// attempting decapsulation. Garbage params prove the fast path was taken:
/// without it, decapsulation would fail with InvalidKey instead of Ok(None).
#[test]
fn test_hybrid_provider_fast_rejects_mismatched_key_id() {
    use era_engine::auth::{AuthProvider, HybridCertificateProvider};

    let keypair = era_engine::HybridKeyPair::generate();
    let other = era_engine::HybridKeyPair::generate();

    let slot = RecipientSlot::new(
        RecipientType::HybridKem,
        Some(other.key_id()),
        vec![0xAA; 16],
        vec![0xBB; 16],
    );

    let provider = HybridCertificateProvider::new(keypair);
    let result = provider.try_unlock(&slot);
    match result {
        Ok(None) => {}
        other => panic!(
            "mismatched key_id must fast-reject to Ok(None), got: {:?}",
            other.map(|o| o.map(|mk| mk.len()))
        ),
    }
}

/// Old hybrid archives whose slots carry no key_id must still unlock via full
/// decapsulation (read-side backward compatibility).
#[test]
fn test_legacy_hybrid_archive_without_key_id_still_unlocks() {
    use era_engine::auth::{AuthProvider, HybridCertificateProvider};

    let keypair = era_engine::HybridKeyPair::generate();
    let cert = keypair.certificate();

    let master_key = [0x5Au8; 32];
    let (params, encrypted_mk) =
        era_engine::HybridKeyPair::encapsulate_for(&cert, &master_key).unwrap();

    let slot = RecipientSlot::new(RecipientType::HybridKem, None, params, encrypted_mk);

    let provider = HybridCertificateProvider::new(keypair);
    let unlocked = provider
        .try_unlock(&slot)
        .expect("decapsulation must succeed");
    assert_eq!(
        unlocked.as_deref().map(|v| v.as_slice()),
        Some(&master_key[..]),
        "key_id=None slot must fall back to full decapsulation"
    );
}

fn fast_test_config_no_ec() -> ArchiveConfig {
    let mut cfg = test_config_no_ec();
    cfg.encryption.kdf_memory_cost = 1024;
    cfg.encryption.kdf_time_cost = 1;
    cfg
}

#[tokio::test]
async fn test_mixed_threshold_2of2_hybrid_cert_and_password_roundtrip() {
    use era_engine::auth::{HybridCertificateProvider, PasswordProvider};
    use era_engine::AuthMode;

    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("mixed_2of2.era");
    let test_file = temp_dir.path().join("secret.bin");
    let payload = b"mixed threshold 2-of-2 post-quantum payload";
    fs::write(&test_file, payload).unwrap();

    let kp = era_engine::HybridKeyPair::generate();

    let mut writer = ArchiveWriterBuilder::new(&archive_path)
        .auth_mode(AuthMode::HybridKemWithPassword {
            password: zeroize::Zeroizing::new("archive-secret-2of2".into()),
            certificate: kp.certificate(),
        })
        .access_policy(era_volume::AccessPolicy::Threshold(2))
        .config(fast_test_config_no_ec())
        .build()
        .await
        .expect("mixed 2-of-2 Threshold(2) with HybridKemWithPassword must succeed");
    writer.add_file(&test_file).await.unwrap();
    writer.finalize().await.unwrap();

    // Only HybridCertificateProvider -> ThresholdNotMet(2, 1)
    let err_cert_only = match ArchiveReader::open_with_providers(
        &archive_path,
        vec![Box::new(HybridCertificateProvider::new(kp.clone()))],
    )
    .await
    {
        Err(e) => e,
        Ok(_) => panic!("cert alone must not unlock 2-of-2 mixed threshold"),
    };
    assert!(
        matches!(
            err_cert_only,
            EraError::ThresholdNotMet {
                required: 2,
                provided: 1
            }
        ),
        "expected ThresholdNotMet(2, 1), got: {err_cert_only:?}"
    );

    // Only PasswordProvider -> ThresholdNotMet(2, 1)
    let err_pw_only = match ArchiveReader::open_with_providers(
        &archive_path,
        vec![Box::new(PasswordProvider::new(
            "archive-secret-2of2".to_string(),
        ))],
    )
    .await
    {
        Err(e) => e,
        Ok(_) => panic!("password alone must not unlock 2-of-2 mixed threshold"),
    };
    assert!(
        matches!(
            err_pw_only,
            EraError::ThresholdNotMet {
                required: 2,
                provided: 1
            }
        ),
        "expected ThresholdNotMet(2, 1), got: {err_pw_only:?}"
    );

    // Duplicate PasswordProviders must still count as only 1 share
    let err_dup_pw = match ArchiveReader::open_with_providers(
        &archive_path,
        vec![
            Box::new(PasswordProvider::new("archive-secret-2of2".to_string())),
            Box::new(PasswordProvider::new("archive-secret-2of2".to_string())),
        ],
    )
    .await
    {
        Err(e) => e,
        Ok(_) => panic!("duplicate passwords must not satisfy threshold 2"),
    };
    assert!(
        matches!(
            err_dup_pw,
            EraError::ThresholdNotMet {
                required: 2,
                provided: 1
            }
        ),
        "expected ThresholdNotMet(2, 1) for duplicate passwords, got: {err_dup_pw:?}"
    );

    // Combined HybridCertificateProvider + PasswordProvider -> extracts exact content
    let mut reader = ArchiveReader::open_with_providers(
        &archive_path,
        vec![
            Box::new(HybridCertificateProvider::new(kp)),
            Box::new(PasswordProvider::new("archive-secret-2of2".to_string())),
        ],
    )
    .await
    .expect("both hybrid keypair and password must unlock mixed 2-of-2 archive");
    reader.load_catalog().await.unwrap();
    let out_dir = temp_dir.path().join("out");
    let stats = reader
        .extract_all(&era_engine::ExtractOptions::new(&out_dir))
        .await
        .unwrap();
    assert_eq!(stats.extracted, 1);
    assert_eq!(fs::read(out_dir.join("secret.bin")).unwrap(), payload);
}

#[tokio::test]
async fn test_mixed_threshold_2of3_two_hybrid_certs_one_password() {
    use era_engine::auth::{HybridCertificateProvider, PasswordProvider};
    use era_engine::AuthMode;

    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("mixed_2of3.era");
    let test_file = temp_dir.path().join("data.bin");
    let payload = b"mixed threshold 2-of-3 pq payload";
    fs::write(&test_file, payload).unwrap();

    let kp1 = era_engine::HybridKeyPair::generate();
    let kp2 = era_engine::HybridKeyPair::generate();
    let pw = "mixed-2of3-password";

    let mut writer = ArchiveWriterBuilder::new(&archive_path)
        .auth_mode(AuthMode::HybridKemWithPassword {
            password: zeroize::Zeroizing::new(pw.into()),
            certificate: kp1.certificate(),
        })
        .add_hybrid_certificate(kp2.certificate())
        .access_policy(era_volume::AccessPolicy::Threshold(2))
        .config(fast_test_config_no_ec())
        .build()
        .await
        .expect("mixed 2-of-3 Threshold(2) must succeed");
    writer.add_file(&test_file).await.unwrap();
    writer.finalize().await.unwrap();

    // Any single credential must fail with ThresholdNotMet(2, 1)
    let singles: Vec<Vec<Box<dyn AuthProvider>>> = vec![
        vec![Box::new(HybridCertificateProvider::new(kp1.clone()))],
        vec![Box::new(HybridCertificateProvider::new(kp2.clone()))],
        vec![Box::new(PasswordProvider::new(pw.to_string()))],
    ];
    for providers in singles {
        let err = match ArchiveReader::open_with_providers(&archive_path, providers).await {
            Err(e) => e,
            Ok(_) => panic!("single credential must not unlock 2-of-3 threshold"),
        };
        assert!(
            matches!(
                err,
                EraError::ThresholdNotMet {
                    required: 2,
                    provided: 1
                }
            ),
            "expected ThresholdNotMet(2, 1), got: {err:?}"
        );
    }

    // All three 2-of-3 pairs must succeed and extract identically
    let pairs: Vec<(&str, Vec<Box<dyn AuthProvider>>)> = vec![
        (
            "c1_c2",
            vec![
                Box::new(HybridCertificateProvider::new(kp1.clone())),
                Box::new(HybridCertificateProvider::new(kp2.clone())),
            ],
        ),
        (
            "c1_pw",
            vec![
                Box::new(HybridCertificateProvider::new(kp1)),
                Box::new(PasswordProvider::new(pw.to_string())),
            ],
        ),
        (
            "c2_pw",
            vec![
                Box::new(HybridCertificateProvider::new(kp2)),
                Box::new(PasswordProvider::new(pw.to_string())),
            ],
        ),
    ];
    for (label, providers) in pairs {
        let mut reader = ArchiveReader::open_with_providers(&archive_path, providers)
            .await
            .unwrap_or_else(|e| panic!("pair {label} must unlock: {e:?}"));
        reader.load_catalog().await.unwrap();
        let out_dir = temp_dir.path().join(format!("out_{label}"));
        reader
            .extract_all(&era_engine::ExtractOptions::new(&out_dir))
            .await
            .unwrap();
        assert_eq!(fs::read(out_dir.join("data.bin")).unwrap(), payload);
    }
}

#[tokio::test]
async fn test_threshold_rejects_duplicate_credentials_in_engine() {
    let temp_dir = TempDir::new().unwrap();
    let kp1 = era_engine::HybridKeyPair::generate();

    let dup_pw_res = ArchiveWriterBuilder::new(temp_dir.path().join("dup_pw.era"))
        .password("duplicate-secret")
        .add_password("duplicate-secret")
        .access_policy(era_volume::AccessPolicy::Threshold(2))
        .config(fast_test_config_no_ec())
        .build()
        .await;
    assert!(
        matches!(dup_pw_res, Err(EraError::InvalidConfig(_))),
        "duplicate threshold passwords must be rejected in engine"
    );

    let dup_cert_res = ArchiveWriterBuilder::new(temp_dir.path().join("dup_cert.era"))
        .hybrid_certificate(kp1.certificate())
        .add_hybrid_certificate(kp1.certificate())
        .access_policy(era_volume::AccessPolicy::Threshold(2))
        .config(fast_test_config_no_ec())
        .build()
        .await;
    assert!(
        matches!(dup_cert_res, Err(EraError::InvalidConfig(_))),
        "duplicate threshold hybrid certificates must be rejected in engine"
    );
}

#[tokio::test]
async fn test_anyofn_rejects_stray_additional_credentials() {
    let temp_dir = TempDir::new().unwrap();
    let kp1 = era_engine::HybridKeyPair::generate();
    let kp2 = era_engine::HybridKeyPair::generate();

    let stray_pw_res = ArchiveWriterBuilder::new(temp_dir.path().join("stray_pw.era"))
        .password("primary-pw")
        .add_password("extra-pw")
        .config(fast_test_config_no_ec())
        .build()
        .await;
    assert!(
        matches!(stray_pw_res, Err(EraError::InvalidConfig(_))),
        "AnyOfN must reject stray add_password"
    );

    let stray_cert_res = ArchiveWriterBuilder::new(temp_dir.path().join("stray_cert.era"))
        .hybrid_certificate(kp1.certificate())
        .add_hybrid_certificate(kp2.certificate())
        .config(fast_test_config_no_ec())
        .build()
        .await;
    assert!(
        matches!(stray_cert_res, Err(EraError::InvalidConfig(_))),
        "AnyOfN must reject stray add_hybrid_certificate"
    );

    // Also verify append_existing rejects stray additional credentials instead of ignoring them
    let append_archive = temp_dir.path().join("append_base.era");
    let src_file = temp_dir.path().join("base.txt");
    fs::write(&src_file, b"base payload").unwrap();
    let mut writer = ArchiveWriterBuilder::new(&append_archive)
        .password("base-pw")
        .config(fast_test_config_no_ec())
        .build()
        .await
        .unwrap();
    writer.add_file(&src_file).await.unwrap();
    writer.finalize().await.unwrap();

    let append_stray_pw = ArchiveWriterBuilder::new(&append_archive)
        .password("base-pw")
        .add_password("ignored-pw")
        .append_existing(true)
        .config(fast_test_config_no_ec())
        .build()
        .await;
    assert!(
        matches!(append_stray_pw, Err(EraError::InvalidConfig(_))),
        "append_existing must reject stray add_password"
    );

    let append_stray_cert = ArchiveWriterBuilder::new(&append_archive)
        .password("base-pw")
        .add_hybrid_certificate(kp1.certificate())
        .append_existing(true)
        .config(fast_test_config_no_ec())
        .build()
        .await;
    assert!(
        matches!(append_stray_cert, Err(EraError::InvalidConfig(_))),
        "append_existing must reject stray add_hybrid_certificate"
    );
}

#[tokio::test]
async fn test_oversized_threshold_header_fails_without_creating_orphan_volume() {
    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("oversized.era");
    let kp1 = era_engine::HybridKeyPair::generate();
    let kp2 = era_engine::HybridKeyPair::generate();
    let kp3 = era_engine::HybridKeyPair::generate();
    let kp4 = era_engine::HybridKeyPair::generate();

    // 4 HybridKem slots (~4 * 1189B = 4756B) exceed SuperHeader's 4096B HEADER_SIZE.
    let res = ArchiveWriterBuilder::new(&archive_path)
        .hybrid_certificate(kp1.certificate())
        .add_hybrid_certificate(kp2.certificate())
        .add_hybrid_certificate(kp3.certificate())
        .add_hybrid_certificate(kp4.certificate())
        .access_policy(era_volume::AccessPolicy::Threshold(2))
        .config(fast_test_config_no_ec())
        .build()
        .await;

    assert!(
        matches!(res, Err(EraError::Serialization(_))),
        "oversized header must fail with Serialization error"
    );
    assert!(
        !archive_path.exists(),
        "oversized header failure must not leave a 0-byte orphan volume on disk"
    );
    assert_eq!(
        fs::read_dir(temp_dir.path()).unwrap().count(),
        0,
        "output directory must remain empty when header size preflight fails"
    );
}

#[tokio::test]
async fn test_threshold_rejects_implicit_default_empty_password() {
    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("implicit_default_pw.era");
    let kp = era_engine::HybridKeyPair::generate();

    // Omit primary .password()/.hybrid_certificate() setter; builder must NOT inject empty AuthMode::default().
    let res_pw_only =
        ArchiveWriterBuilder::new(temp_dir.path().join("implicit_default_pw_only.era"))
            .add_password("pw1")
            .access_policy(era_volume::AccessPolicy::Threshold(2))
            .config(fast_test_config_no_ec())
            .build()
            .await;
    assert!(
        matches!(res_pw_only, Err(EraError::InvalidConfig(_))),
        "Threshold with only add_password (omitting primary setter) must be rejected"
    );

    let res = ArchiveWriterBuilder::new(&archive_path)
        .add_password("pw1")
        .add_hybrid_certificate(kp.certificate())
        .access_policy(era_volume::AccessPolicy::Threshold(2))
        .config(fast_test_config_no_ec())
        .build()
        .await;

    assert!(
        matches!(res, Err(EraError::InvalidConfig(_))),
        "Threshold without explicit primary credential must be rejected"
    );
    assert!(!archive_path.exists());
}

#[tokio::test]
async fn test_start_fresh_invalid_threshold_preserves_existing_sibling_volumes() {
    use era_engine::auth::PasswordProvider;
    use era_engine::{AuthMode, RecoveryOptions};

    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("multi_vol_startfresh.era");
    let big_file = temp_dir.path().join("big.bin");
    // 1.5 MiB xorshift64 payload forces volume rotation once max_volume_size is 1 MiB.
    let mut payload = vec![0u8; 1_572_864];
    let mut rng_state: u64 = 0x9E37_79B9_7F4A_7C15;
    for chunk in payload.chunks_mut(8) {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        let bytes = rng_state.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    fs::write(&big_file, &payload).unwrap();

    let mut cfg = fast_test_config_no_ec();
    cfg.compression.algorithm = era_common::CompressionAlgorithm::None;
    cfg.erasure = None;

    let mut writer = ArchiveWriterBuilder::new(&archive_path)
        .password("preserve-secret")
        .config(cfg.clone())
        .enable_erasure(false)
        .enable_cdc(false)
        .enable_small_file_packing(false)
        .max_volume_size(1_048_576)
        .build()
        .await
        .unwrap();
    writer.add_file(&big_file).await.unwrap();
    writer.finalize().await.unwrap();

    let sib_path = era_volume::volume_path(&archive_path, 1);
    assert!(
        sib_path.exists(),
        "test setup must produce sibling volume .001"
    );

    // 1. StartFresh with invalid Threshold (missing primary auth) must fail AND preserve `.001`.
    let res_invalid = ArchiveWriterBuilder::new(&archive_path)
        .enable_checkpoint(true)
        .recovery_options(RecoveryOptions::start_fresh())
        .access_policy(era_volume::AccessPolicy::Threshold(2))
        .config(cfg.clone())
        .build()
        .await;
    assert!(
        matches!(res_invalid, Err(EraError::InvalidConfig(_))),
        "StartFresh with invalid threshold config must return InvalidConfig"
    );
    assert!(
        sib_path.exists(),
        "StartFresh validation failure must NOT delete existing sibling volume .001"
    );

    // 2. StartFresh with oversized 4-hybrid-cert header must fail preflight AND preserve `.001`.
    let kps: Vec<_> = (0..4)
        .map(|_| era_engine::HybridKeyPair::generate())
        .collect();
    let res_oversized = ArchiveWriterBuilder::new(&archive_path)
        .enable_checkpoint(true)
        .recovery_options(RecoveryOptions::start_fresh())
        .auth_mode(AuthMode::HybridKemCertificate(kps[0].certificate()))
        .add_hybrid_certificate(kps[1].certificate())
        .add_hybrid_certificate(kps[2].certificate())
        .add_hybrid_certificate(kps[3].certificate())
        .access_policy(era_volume::AccessPolicy::Threshold(2))
        .config(cfg)
        .build()
        .await;
    assert!(
        matches!(res_oversized, Err(EraError::Serialization(_))),
        "StartFresh with oversized 4-hybrid-cert header must return Serialization"
    );
    assert!(
        sib_path.exists(),
        "StartFresh oversized header failure must NOT delete existing sibling volume .001"
    );

    // Original archive must still be completely readable.
    let mut reader = ArchiveReader::open_with_providers(
        &archive_path,
        vec![Box::new(PasswordProvider::new(
            "preserve-secret".to_string(),
        ))],
    )
    .await
    .expect("existing multi-volume archive must remain intact after failed StartFresh");
    reader.load_catalog().await.unwrap();
    let extract_dir = temp_dir.path().join("extracted");
    reader
        .extract_all(&era_engine::ExtractOptions::new(&extract_dir))
        .await
        .unwrap();
    assert_eq!(fs::read(extract_dir.join("big.bin")).unwrap(), payload);
}

#[tokio::test]
async fn test_append_hybrid_keypair_does_not_unlock_empty_password_slot() {
    use era_engine::AuthMode;

    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("empty_pw_slot_append.era");
    let file_a = temp_dir.path().join("a.txt");
    fs::write(&file_a, b"initial data").unwrap();

    let real_kp = era_engine::HybridKeyPair::generate();
    let wrong_kp = era_engine::HybridKeyPair::generate();

    // Archive has AnyOfN: HybridKem(real_kp) OR Argon2idPassword("").
    let mut writer = ArchiveWriterBuilder::new(&archive_path)
        .auth_mode(AuthMode::HybridKemWithPassword {
            password: zeroize::Zeroizing::new(String::new()),
            certificate: real_kp.certificate(),
        })
        .config(fast_test_config_no_ec())
        .build()
        .await
        .unwrap();
    writer.add_file(&file_a).await.unwrap();
    writer.finalize().await.unwrap();

    // Appending with wrong hybrid keypair and NO explicit password setter must fail,
    // NOT implicitly authenticate via AuthMode::default() empty password.
    let res = ArchiveWriterBuilder::new(&archive_path)
        .append_existing(true)
        .append_hybrid_keypair(wrong_kp)
        .config(fast_test_config_no_ec())
        .build()
        .await;
    assert!(
        res.is_err(),
        "append_hybrid_keypair with wrong key must NOT unlock an empty-password slot implicitly"
    );

    // Explicitly passing .password("") still succeeds if caller actually provided it.
    let mut ok_append = ArchiveWriterBuilder::new(&archive_path)
        .append_existing(true)
        .password("")
        .config(fast_test_config_no_ec())
        .build()
        .await
        .expect("explicit .password(\"\") must still unlock the empty-password slot");
    let file_b = temp_dir.path().join("b.txt");
    fs::write(&file_b, b"appended").unwrap();
    ok_append.add_file(&file_b).await.unwrap();
    ok_append.finalize().await.unwrap();
}

#[tokio::test]
async fn test_start_fresh_volume_count_exceeding_max_preserves_existing_sibling_volumes() {
    use era_engine::auth::PasswordProvider;
    use era_engine::RecoveryOptions;

    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("max_vol_startfresh.era");
    let big_file = temp_dir.path().join("big.bin");
    let mut payload = vec![0u8; 1_572_864];
    let mut rng_state: u64 = 0x517C_C1B7_2722_0A95;
    for chunk in payload.chunks_mut(8) {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        let bytes = rng_state.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    fs::write(&big_file, &payload).unwrap();

    let mut cfg = fast_test_config_no_ec();
    cfg.compression.algorithm = era_common::CompressionAlgorithm::None;
    cfg.erasure = None;

    let mut writer = ArchiveWriterBuilder::new(&archive_path)
        .password("preserve-1025")
        .config(cfg.clone())
        .enable_erasure(false)
        .enable_cdc(false)
        .enable_small_file_packing(false)
        .max_volume_size(1_048_576)
        .build()
        .await
        .unwrap();
    writer.add_file(&big_file).await.unwrap();
    writer.finalize().await.unwrap();

    let sib_path = era_volume::volume_path(&archive_path, 1);
    assert!(sib_path.exists(), "setup must produce sibling .001");

    let res = ArchiveWriterBuilder::new(&archive_path)
        .password("overwrite-1025")
        .recovery_options(RecoveryOptions::start_fresh())
        .enable_erasure(false)
        .volume_count(1025)
        .config(cfg)
        .build()
        .await;
    assert!(
        matches!(res, Err(EraError::InvalidConfig(_))),
        "volume_count(1025) must fail with InvalidConfig"
    );
    assert!(
        sib_path.exists(),
        "StartFresh failing at volume_count > MAX_VOLUMES must NOT delete sibling .001"
    );

    let mut reader = ArchiveReader::open_with_providers(
        &archive_path,
        vec![Box::new(PasswordProvider::new("preserve-1025".to_string()))],
    )
    .await
    .unwrap();
    reader.load_catalog().await.unwrap();
    let out_dir = temp_dir.path().join("extracted");
    reader
        .extract_all(&era_engine::ExtractOptions::new(&out_dir))
        .await
        .unwrap();
    assert_eq!(fs::read(out_dir.join("big.bin")).unwrap(), payload);
}

#[tokio::test]
async fn test_start_fresh_discovers_and_cleans_rotated_siblings_beyond_stale_vol0_total() {
    use era_engine::RecoveryOptions;
    use era_storage::LocalStorageBackend;
    use era_volume::{VolumeReader, VolumeWriter};

    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("stale_vol0_rot.era");
    let cfg = fast_test_config_no_ec();

    let mut initial = ArchiveWriterBuilder::new(&archive_path)
        .password("rot-pw")
        .config(cfg.clone())
        .enable_erasure(false)
        .enable_checkpoint(true)
        .build()
        .await
        .unwrap();
    initial.add_bytes("a.txt", b"initial").await.unwrap();
    initial.finalize().await.unwrap();

    // Plant 3 matching-archive_id siblings (.001, .002, .003) while vol0 still has total_volumes=1.
    let backend = LocalStorageBackend::new(temp_dir.path());
    let vol0 = VolumeReader::open(&backend, "stale_vol0_rot.era".as_ref())
        .await
        .unwrap();
    let base_hdr = vol0.header().clone();
    assert_eq!(base_hdr.total_volumes(), 1);
    drop(vol0);

    let mut siblings = Vec::new();
    for seq in 1u16..=3 {
        let mut hdr = base_hdr.clone();
        hdr.set_volume_sequence(seq);
        hdr.set_total_volumes(seq + 1);
        let sib = era_volume::volume_path(&archive_path, seq);
        let sib_name = sib.file_name().unwrap().to_str().unwrap().to_string();
        let w = VolumeWriter::create(&backend, sib_name.as_ref(), hdr)
            .await
            .unwrap();
        w.finalize().await.unwrap();
        assert!(sib.exists());
        siblings.push(sib);
    }

    let mut fresh = ArchiveWriterBuilder::new(&archive_path)
        .password("rot-pw-new")
        .config(cfg)
        .enable_erasure(false)
        .recovery_options(RecoveryOptions::start_fresh())
        .build()
        .await
        .unwrap();
    fresh.add_bytes("b.txt", b"fresh").await.unwrap();
    fresh.finalize().await.unwrap();

    for (idx, sib) in siblings.iter().enumerate() {
        assert!(
            !sib.exists(),
            "StartFresh must remove rotated sibling .00{} even when vol0 total_volumes is stale",
            idx + 1
        );
    }
}

#[tokio::test]
async fn test_start_fresh_with_explicit_checkpoint_disabled_still_cleans_stale_siblings() {
    use era_engine::RecoveryOptions;
    use era_storage::LocalStorageBackend;
    use era_volume::{VolumeReader, VolumeWriter};

    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("no_ckpt_startfresh.era");
    let cfg = fast_test_config_no_ec();

    let mut initial = ArchiveWriterBuilder::new(&archive_path)
        .password("init-pw")
        .config(cfg.clone())
        .enable_erasure(false)
        .build()
        .await
        .unwrap();
    initial.add_bytes("a.txt", b"initial").await.unwrap();
    initial.finalize().await.unwrap();

    let backend = LocalStorageBackend::new(temp_dir.path());
    let vol0 = VolumeReader::open(&backend, "no_ckpt_startfresh.era".as_ref())
        .await
        .unwrap();
    let mut sib_hdr = vol0.header().clone();
    drop(vol0);
    sib_hdr.set_volume_sequence(1);
    sib_hdr.set_total_volumes(2);
    let sib = era_volume::volume_path(&archive_path, 1);
    let sib_name = sib.file_name().unwrap().to_str().unwrap().to_string();
    VolumeWriter::create(&backend, sib_name.as_ref(), sib_hdr)
        .await
        .unwrap()
        .finalize()
        .await
        .unwrap();
    assert!(sib.exists());

    let mut fresh = ArchiveWriterBuilder::new(&archive_path)
        .password("new-pw")
        .config(cfg)
        .enable_erasure(false)
        .recovery_options(RecoveryOptions::start_fresh())
        .enable_checkpoint(false)
        .build()
        .await
        .unwrap();
    fresh.add_bytes("b.txt", b"new").await.unwrap();
    fresh.finalize().await.unwrap();

    assert!(
        !sib.exists(),
        "explicit RecoveryOptions::start_fresh() with enable_checkpoint(false) must still remove stale sibling .001"
    );
}

#[tokio::test]
async fn test_resume_rejects_stray_additional_credentials() {
    use era_engine::RecoveryOptions;

    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("resume_stray.era");
    let kp = era_engine::HybridKeyPair::generate();
    let cfg = fast_test_config_no_ec();

    let mut initial = ArchiveWriterBuilder::new(&archive_path)
        .password("resume-pw")
        .config(cfg.clone())
        .enable_erasure(false)
        .enable_checkpoint(true)
        .build()
        .await
        .unwrap();
    initial
        .add_bytes("chunk.bin", b"checkpointed payload")
        .await
        .unwrap();
    initial.commit_checkpoint().await.unwrap();
    drop(initial);

    let res_cert = ArchiveWriterBuilder::new(&archive_path)
        .password("resume-pw")
        .add_hybrid_certificate(kp.certificate())
        .recovery_options(RecoveryOptions::resume())
        .config(cfg.clone())
        .build()
        .await;
    assert!(
        matches!(res_cert, Err(EraError::InvalidConfig(_))),
        "Resume with stray add_hybrid_certificate must fail with InvalidConfig"
    );

    let res_pw = ArchiveWriterBuilder::new(&archive_path)
        .password("resume-pw")
        .add_password("stray-pw")
        .recovery_options(RecoveryOptions::resume())
        .config(cfg)
        .build()
        .await;
    assert!(
        matches!(res_pw, Err(EraError::InvalidConfig(_))),
        "AnyOfN Resume with stray add_password must fail with InvalidConfig"
    );
}
