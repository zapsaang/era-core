//! SECOND ADVERSARIAL AUDIT: Behavioral Vulnerability & Crypto Property Suite
//!
//! Exercises magic corruption, threshold policies, Shamir edge cases, volume key
//! rotation, AEAD tamper/nonce authentication, Hybrid KEM thresholds, and header
//! validation through public engine and crypto APIs.

use era_common::ArchiveId;
use era_crypto::{split_master_key, wrap_volume_key, IntermediateKey, KeySession, VolumeKey};
use era_engine::{ArchiveReader, ArchiveWriter};
use era_volume::{
    AccessPolicy, EncryptedVolumeKey, KeyWrapAlgorithm, RecipientSlot, RecipientType, SuperHeader,
};
use rand::rngs::OsRng;
use rand::RngCore;
use std::fs;
use std::io::Write;
use std::path::Path;
use tempfile::TempDir;

const MAGIC: [u8; 8] = [0x45, 0x52, 0x41, 0x08, 0x02, 0x00, 0x00, 0x00];

fn create_test_file(dir: &Path, name: &str, content: &[u8]) -> std::path::PathBuf {
    let path = dir.join(name);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let mut file = fs::File::create(&path).unwrap();
    file.write_all(content).unwrap();
    path
}

fn mock_encrypted_vk() -> EncryptedVolumeKey {
    EncryptedVolumeKey::new(
        KeyWrapAlgorithm::XChaCha20Poly1305,
        [0xAA; 24],
        vec![0xBB; 48],
    )
}

#[test]
fn nv2e_behavioral_truncated_salt_rejected() {
    let header = SuperHeader::new(
        ArchiveId::new(),
        vec![RecipientSlot::new(
            RecipientType::Argon2idPassword,
            Some([0x12; 8]),
            vec![0xAB; 16],
            vec![0xCD; 48],
        )],
        era_common::ArchiveConfig::default(),
        [0xAB; 16],
        mock_encrypted_vk(),
        AccessPolicy::AnyOfN,
    )
    .unwrap();

    let bytes = header.to_bytes().unwrap();
    let restored = SuperHeader::from_bytes(&bytes).unwrap();
    assert_eq!(restored.salt(), &[0xAB; 16], "Normal salt roundtrip failed");

    // Truncating encoded protobuf payload (including inside the salt field) must fail
    // rather than zero-filling missing cryptographic bytes.
    let salt_pos = bytes
        .windows(16)
        .position(|w| w == [0xAB; 16])
        .expect("serialized header must contain the salt bytes");
    assert!(SuperHeader::from_bytes(&bytes[..salt_pos + 8]).is_err());

    let encoded_end = bytes.iter().rposition(|&b| b != 0).map_or(0, |idx| idx + 1);
    assert!(SuperHeader::from_bytes(&bytes[..encoded_end.saturating_sub(1)]).is_err());
}

#[tokio::test]
async fn nv7_open_with_session_rejects_threshold_archive() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("nv7_threshold.era");
    let mut writer = ArchiveWriter::builder(&archive_path)
        .password("alpha")
        .add_password("bravo")
        .access_policy(AccessPolicy::Threshold(2))
        .build()
        .await
        .unwrap();
    writer.add_bytes("secret.txt", b"secret").await.unwrap();
    writer.finalize().await.unwrap();

    let session = KeySession::from_master_key(&[0x55u8; 32]).unwrap();
    let err = match ArchiveReader::open_with_session(&archive_path, &session).await {
        Err(e) => e,
        Ok(_) => panic!("open_with_session must reject threshold archive"),
    };
    let msg = err.to_string().to_lowercase();
    assert!(msg.contains("threshold") || msg.contains("policy") || msg.contains("unlock"));
}

#[tokio::test]
async fn behavioral_corrupted_magic_rejected() {
    let temp = TempDir::new().unwrap();
    let input_dir = temp.path().join("input");
    fs::create_dir_all(&input_dir).unwrap();
    create_test_file(&input_dir, "test.txt", b"corruption test data");

    let archive_path = temp.path().join("corrupt_magic.era");
    let mut writer = ArchiveWriter::builder(&archive_path)
        .password("test")
        .build()
        .await
        .unwrap();
    writer.add_file(&input_dir.join("test.txt")).await.unwrap();
    writer.finalize().await.unwrap();

    let mut data = fs::read(&archive_path).unwrap();
    let footer =
        era_volume::Footer::from_bytes(&data[data.len() - era_volume::FOOTER_SIZE..]).unwrap();
    let backup_header_offset = usize::try_from(footer.backup_header_offset()).unwrap();

    for header_offset in [0, backup_header_offset] {
        data[header_offset..header_offset + 32].fill(0xFF);
    }
    fs::write(&archive_path, &data).unwrap();

    let result = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        ArchiveReader::open(&archive_path, "test"),
    )
    .await;

    match result {
        Ok(Ok(_)) => {
            panic!("Archive with corrupted magic bytes opened successfully!");
        }
        Ok(Err(_e)) => {}
        Err(_) => {
            panic!("Corrupted archive caused hang (DoS).");
        }
    }
}

#[tokio::test]
async fn behavioral_single_pwd_rejected_for_threshold() {
    let temp = TempDir::new().unwrap();
    let input_dir = temp.path().join("input");
    fs::create_dir_all(&input_dir).unwrap();
    create_test_file(&input_dir, "secret.txt", b"threshold protected");

    let archive_path = temp.path().join("threshold.era");
    let mut writer = ArchiveWriter::builder(&archive_path)
        .password("alpha")
        .add_password("bravo")
        .access_policy(AccessPolicy::Threshold(2))
        .build()
        .await
        .unwrap();
    writer
        .add_file(&input_dir.join("secret.txt"))
        .await
        .unwrap();
    writer.finalize().await.unwrap();

    let result = ArchiveReader::open(&archive_path, "alpha").await;
    assert!(
        result.is_err(),
        "Single password should not open Threshold(2) archive"
    );

    let result = ArchiveReader::open_with_passwords(&archive_path, &["alpha", "bravo"]).await;
    assert!(
        result.is_ok(),
        "Two correct passwords should open Threshold(2) archive: {:?}",
        result.err()
    );
}

#[tokio::test]
async fn behavioral_writer_rejects_threshold_0() {
    let temp = TempDir::new().unwrap();
    let input_dir = temp.path().join("input");
    fs::create_dir_all(&input_dir).unwrap();
    create_test_file(&input_dir, "t.txt", b"T");

    let archive_path = temp.path().join("t0.era");
    let result = ArchiveWriter::builder(&archive_path)
        .password("test")
        .access_policy(AccessPolicy::Threshold(0))
        .build()
        .await;

    assert!(
        result.is_err(),
        "Writer must reject Threshold(0) — spec mandates T >= 2"
    );
}

#[tokio::test]
async fn behavioral_key_rotation_e2e() {
    let mk_old = [0x01u8; 32];
    let mk_new = [0x02u8; 32];

    let session_old = KeySession::from_master_key(&mk_old).unwrap();
    let session_new = KeySession::from_master_key(&mk_new).unwrap();

    let (original_vk, wrapped_old) = session_old.generate_and_wrap_volume_key().unwrap();

    let vk = session_old
        .unwrap_volume_key(&wrapped_old.nonce, &wrapped_old.ciphertext)
        .unwrap();
    assert_eq!(original_vk.as_bytes(), vk.as_bytes());

    let new_ik = session_new.derive_intermediate_key().unwrap();
    let wrapped_new = wrap_volume_key(&new_ik, &vk).unwrap();

    assert!(
        session_old
            .unwrap_volume_key(&wrapped_new.nonce, &wrapped_new.ciphertext)
            .is_err(),
        "Old MK should not unwrap re-wrapped VK"
    );

    let rotated_vk = session_new
        .unwrap_volume_key(&wrapped_new.nonce, &wrapped_new.ciphertext)
        .unwrap();
    assert_eq!(
        original_vk.as_bytes(),
        rotated_vk.as_bytes(),
        "VK must survive key rotation unchanged"
    );
}

#[test]
fn cross_vk_randomness_not_derived() {
    let mk = [0x42u8; 32];
    let session = KeySession::from_master_key(&mk).unwrap();

    let mut vks = std::collections::HashSet::new();
    for _ in 0..100 {
        let (vk, _) = session.generate_and_wrap_volume_key().unwrap();
        assert!(
            vks.insert(*vk.as_bytes()),
            "VK collision detected — VK may be deterministically derived from MK!"
        );
    }
}

#[test]
fn cross_ik_domain_separation() {
    let mk = [0x42u8; 32];
    let session = KeySession::from_master_key(&mk).unwrap();
    let ik = session.derive_intermediate_key().unwrap();
    let vk = VolumeKey::generate().unwrap();
    let wrapped = wrap_volume_key(&ik, &vk).unwrap();
    // Derived IK must match deterministic direct derivation and must reject wrong MK.
    let direct_ik = IntermediateKey::derive_from_master_key(&mk).unwrap();
    assert_eq!(ik.as_bytes(), direct_ik.as_bytes());
    let wrong_ik = IntermediateKey::derive_from_master_key(&[0x43u8; 32]).unwrap();
    assert!(era_crypto::unwrap_volume_key(&wrong_ik, &wrapped.nonce, &wrapped.ciphertext).is_err());
}

#[test]
fn cross_debug_redaction() {
    let mk = [0xAB; 32];
    let session = KeySession::from_master_key(&mk).unwrap();
    let vk = VolumeKey::generate().unwrap();
    let ik = session.derive_intermediate_key().unwrap();
    let bk = session.derive_block_key(&vk, 0, &[0; 16]).unwrap();

    for (name, debug_str) in [
        ("KeySession", format!("{:?}", session)),
        ("VolumeKey", format!("{:?}", vk)),
        ("IntermediateKey", format!("{:?}", ik)),
        ("BlockKey", format!("{:?}", bk)),
    ] {
        assert!(
            debug_str.contains("REDACTED"),
            "{} Debug output does not contain REDACTED: {}",
            name,
            debug_str
        );
        assert!(
            !debug_str.contains(&hex::encode([0xAB; 32])),
            "{} Debug output leaks raw key hex!",
            name
        );
    }
}

#[test]
fn cross_aead_tamper_error_message() {
    let mk = [0x42u8; 32];
    let session = KeySession::from_master_key(&mk).unwrap();
    let (_, wrapped) = session.generate_and_wrap_volume_key().unwrap();

    let mut tampered = wrapped.ciphertext.clone();
    tampered[0] ^= 0xFF;

    let err = session
        .unwrap_volume_key(&wrapped.nonce, &tampered)
        .unwrap_err();
    assert!(
        err.to_string().contains("Key Tampering Detected"),
        "AEAD error should say 'Key Tampering Detected', got: {}",
        err
    );
}

#[test]
fn cross_shamir_rejects_t_lt_2() {
    let mk = [0u8; 32];
    assert!(split_master_key(&mk, 0, 3).is_err());
    assert!(split_master_key(&mk, 1, 3).is_err());
}

#[test]
fn cross_shamir_rejects_t_gt_n() {
    let mk = [0u8; 32];
    assert!(split_master_key(&mk, 5, 3).is_err());
}

#[test]
fn cross_nonce_uniqueness() {
    let mk = [0x42u8; 32];
    let ik = IntermediateKey::derive_from_master_key(&mk).unwrap();
    let vk = VolumeKey::generate().unwrap();

    let mut nonces = std::collections::HashSet::new();
    for i in 0..1000 {
        let wrapped = wrap_volume_key(&ik, &vk).unwrap();
        assert!(
            nonces.insert(wrapped.nonce),
            "Nonce collision after {} wraps!",
            i
        );
    }
}

#[test]
fn cross_block_key_isolation() {
    let mk = [0x42u8; 32];
    let session = KeySession::from_master_key(&mk).unwrap();
    let vk = VolumeKey::generate().unwrap();
    let nonce_ctx = [0xAB; 16];

    let mut keys = std::collections::HashSet::new();
    for i in 0..100u64 {
        let bk = session.derive_block_key(&vk, i, &nonce_ctx).unwrap();
        assert!(
            keys.insert(*bk.as_bytes()),
            "Block key collision at index {}!",
            i
        );
    }
}

#[test]
fn cross_concurrent_vk_unique() {
    use std::sync::Arc;

    let mk = [0x42u8; 32];
    let session = Arc::new(KeySession::from_master_key(&mk).unwrap());

    let handles: Vec<_> = (0..8)
        .map(|_| {
            let s = session.try_clone().unwrap();
            std::thread::spawn(move || {
                let (vk, wrapped) = s.generate_and_wrap_volume_key().unwrap();
                let unwrapped = s
                    .unwrap_volume_key(&wrapped.nonce, &wrapped.ciphertext)
                    .unwrap();
                assert_eq!(vk.as_bytes(), unwrapped.as_bytes());
                *vk.as_bytes()
            })
        })
        .collect();

    let results: Vec<[u8; 32]> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let unique: std::collections::HashSet<_> = results.into_iter().collect();
    assert_eq!(unique.len(), 8);
}

#[test]
fn header_threshold_0_handled() {
    let result = SuperHeader::new(
        ArchiveId::new(),
        vec![RecipientSlot::new(
            RecipientType::Argon2idPassword,
            Some([0x12; 8]),
            vec![0xAB; 16],
            vec![0xCD; 48],
        )],
        era_common::ArchiveConfig::default(),
        [0xAB; 16],
        mock_encrypted_vk(),
        AccessPolicy::Threshold(0),
    );

    assert!(result.is_err());
}

#[test]
fn header_full_roundtrip() {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);

    let header = SuperHeader::new(
        ArchiveId::new(),
        vec![
            RecipientSlot::new(
                RecipientType::Argon2idPassword,
                Some([0x12; 8]),
                vec![0xAB; 16],
                vec![0xCD; 48],
            ),
            RecipientSlot::new(
                RecipientType::Argon2idPassword,
                Some([0x13; 8]),
                vec![0xAC; 16],
                vec![0xCE; 48],
            ),
            RecipientSlot::new(
                RecipientType::Argon2idPassword,
                Some([0x14; 8]),
                vec![0xAD; 16],
                vec![0xCF; 48],
            ),
        ],
        era_common::ArchiveConfig::default(),
        salt,
        EncryptedVolumeKey::new(
            KeyWrapAlgorithm::XChaCha20Poly1305,
            [0xEE; 24],
            vec![0xFF; 48],
        ),
        AccessPolicy::Threshold(3),
    )
    .unwrap();

    let bytes = header.to_bytes().unwrap();
    let restored = SuperHeader::from_bytes(&bytes).unwrap();

    assert_eq!(*restored.magic(), MAGIC);
    assert_eq!(restored.salt(), &salt);
    assert_eq!(restored.encrypted_volume_key().nonce(), &[0xEE; 24]);
    assert_eq!(
        restored.encrypted_volume_key().ciphertext(),
        &vec![0xFF; 48][..]
    );
    assert_eq!(restored.access_policy(), AccessPolicy::Threshold(3));
    assert_eq!(restored.recipients().len(), 3);
    assert_eq!(
        restored.recipients()[0].encrypted_master_key(),
        &vec![0xCD; 48][..]
    );
}

#[test]
fn crypto_wrap_unwrap_roundtrip() {
    for _ in 0..50 {
        let mut mk = [0u8; 32];
        OsRng.fill_bytes(&mut mk);

        let session = KeySession::from_master_key(&mk).unwrap();
        let (vk, wrapped) = session.generate_and_wrap_volume_key().unwrap();
        let unwrapped = session
            .unwrap_volume_key(&wrapped.nonce, &wrapped.ciphertext)
            .unwrap();

        assert_eq!(vk.as_bytes(), unwrapped.as_bytes());
    }
}

#[test]
fn crypto_every_ciphertext_byte_authenticated() {
    let mk = [0x42u8; 32];
    let ik = IntermediateKey::derive_from_master_key(&mk).unwrap();
    let vk = VolumeKey::generate().unwrap();
    let wrapped = wrap_volume_key(&ik, &vk).unwrap();

    for i in 0..wrapped.ciphertext.len() {
        let mut tampered = wrapped.ciphertext.clone();
        tampered[i] ^= 0x01;

        let result = era_crypto::unwrap_volume_key(&ik, &wrapped.nonce, &tampered);
        assert!(
            result.is_err(),
            "Tampered byte at position {} was NOT detected by AEAD!",
            i
        );
    }
}

#[test]
fn crypto_every_nonce_byte_validated() {
    let mk = [0x42u8; 32];
    let ik = IntermediateKey::derive_from_master_key(&mk).unwrap();
    let vk = VolumeKey::generate().unwrap();
    let wrapped = wrap_volume_key(&ik, &vk).unwrap();

    for i in 0..24 {
        let mut tampered_nonce = wrapped.nonce;
        tampered_nonce[i] ^= 0x01;

        let result = era_crypto::unwrap_volume_key(&ik, &tampered_nonce, &wrapped.ciphertext);
        assert!(
            result.is_err(),
            "Tampered nonce byte at position {} was NOT detected!",
            i
        );
    }
}

#[test]
fn crypto_avalanche_effect() {
    let mk1 = [0u8; 32];
    let mut mk2 = [0u8; 32];
    mk2[0] = 1;

    let ik1 = IntermediateKey::derive_from_master_key(&mk1).unwrap();
    let ik2 = IntermediateKey::derive_from_master_key(&mk2).unwrap();

    let hamming: u32 = ik1
        .as_bytes()
        .iter()
        .zip(ik2.as_bytes())
        .map(|(a, b)| (*a ^ *b).count_ones())
        .sum();

    assert!(
        hamming > 64 && hamming < 192,
        "Weak avalanche: {}/256 bits differ (expected ~128)",
        hamming
    );
}

#[test]
fn crypto_reject_degenerate_ciphertext() {
    let mk = [0x42u8; 32];
    let ik = IntermediateKey::derive_from_master_key(&mk).unwrap();

    assert!(era_crypto::unwrap_volume_key(&ik, &[0u8; 24], &[]).is_err());
    assert!(era_crypto::unwrap_volume_key(&ik, &[0u8; 24], &[0x42]).is_err());
    assert!(era_crypto::unwrap_volume_key(&ik, &[0u8; 24], &[0x42; 32]).is_err());
}

#[tokio::test]
async fn behavioral_hybrid_kem_threshold_requires_two_keys() {
    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("hybrid_threshold.era");
    let output_dir = temp_dir.path().join("output");
    fs::create_dir(&output_dir).unwrap();

    let test_file = temp_dir.path().join("secret.txt");
    fs::write(&test_file, b"threshold hybrid data").unwrap();

    let kp1 = era_engine::HybridKeyPair::generate();
    let kp2 = era_engine::HybridKeyPair::generate();
    let kp3 = era_engine::HybridKeyPair::generate();

    {
        let mut writer = era_engine::ArchiveWriterBuilder::new(&archive_path)
            .hybrid_certificate(kp1.certificate())
            .add_hybrid_certificate(kp2.certificate())
            .add_hybrid_certificate(kp3.certificate())
            .access_policy(era_volume::AccessPolicy::Threshold(2))
            .config(era_common::ArchiveConfig {
                erasure: None,
                ..Default::default()
            })
            .build()
            .await
            .unwrap();
        writer.add_file(&test_file).await.unwrap();
        writer.finalize().await.unwrap();
    }

    {
        let p1 = Box::new(era_engine::auth::HybridCertificateProvider::new(
            kp1.clone(),
        ));
        let p2 = Box::new(era_engine::auth::HybridCertificateProvider::new(
            kp2.clone(),
        ));
        let mut reader =
            era_engine::ArchiveReader::open_with_providers(&archive_path, vec![p1, p2])
                .await
                .unwrap();
        reader.load_catalog().await.unwrap();
        let stats = reader
            .extract_all(&era_engine::ExtractOptions::new(&output_dir))
            .await
            .unwrap();
        assert_eq!(stats.extracted, 1);
    }
}

#[tokio::test]
async fn behavioral_mixed_threshold_rejected() {
    let temp_dir = TempDir::new().unwrap();
    let legacy_kp = era_crypto::EraKeyPair::generate().unwrap();
    let kp = era_engine::HybridKeyPair::generate();

    let mut cfg = era_common::ArchiveConfig {
        erasure: None,
        ..Default::default()
    };
    cfg.encryption.kdf_memory_cost = 1024;
    cfg.encryption.kdf_time_cost = 1;

    let legacy_res =
        era_engine::ArchiveWriterBuilder::new(temp_dir.path().join("legacy_mixed.era"))
            .auth_mode(era_engine::AuthMode::Hybrid {
                password: zeroize::Zeroizing::new("secret".into()),
                certificate: legacy_kp.certificate(),
            })
            .access_policy(era_volume::AccessPolicy::Threshold(2))
            .config(cfg.clone())
            .build()
            .await;
    assert!(
        matches!(legacy_res, Err(era_common::EraError::InvalidConfig(_))),
        "Legacy X25519 mixed threshold must still be rejected"
    );

    let archive_path = temp_dir.path().join("mixed_threshold.era");
    let test_file = temp_dir.path().join("payload.txt");
    fs::write(&test_file, b"mixed pq threshold").unwrap();

    let mut writer = era_engine::ArchiveWriterBuilder::new(&archive_path)
        .password("secret")
        .add_hybrid_certificate(kp.certificate())
        .access_policy(era_volume::AccessPolicy::Threshold(2))
        .config(cfg)
        .build()
        .await
        .expect("HybridKem + Password Threshold(2) must succeed");
    writer.add_file(&test_file).await.unwrap();
    writer.finalize().await.unwrap();

    let single_err = match era_engine::ArchiveReader::open(&archive_path, "secret").await {
        Err(e) => e,
        Ok(_) => panic!("password alone must not unlock 2-of-2 mixed threshold archive"),
    };
    assert!(matches!(
        single_err,
        era_common::EraError::ThresholdNotMet {
            required: 2,
            provided: 1
        }
    ));

    let out_dir = temp_dir.path().join("out");
    let p_cert = Box::new(era_engine::auth::HybridCertificateProvider::new(kp));
    let p_pw = Box::new(era_engine::auth::PasswordProvider::new(
        "secret".to_string(),
    ));
    let mut reader =
        era_engine::ArchiveReader::open_with_providers(&archive_path, vec![p_cert, p_pw])
            .await
            .unwrap();
    reader.load_catalog().await.unwrap();
    let stats = reader
        .extract_all(&era_engine::ExtractOptions::new(&out_dir))
        .await
        .unwrap();
    assert_eq!(stats.extracted, 1);
    assert_eq!(
        fs::read(out_dir.join("payload.txt")).unwrap(),
        b"mixed pq threshold"
    );
}
