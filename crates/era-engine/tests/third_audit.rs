//! THIRD ADVERSARIAL AUDIT: Behavioral Vulnerability & Header Validation Suite
//!
//! Exercises protobuf conversion validation (`SuperHeader::from_bytes`),
//! threshold enforcement on session/writer/reader paths, Shamir splitting/reconstruction,
//! key isolation, and full E2E archive lifecycles.

#![allow(deprecated)]

use era_common::{ArchiveConfig, ArchiveId};
use era_crypto::{
    reconstruct_master_key, split_master_key, wrap_volume_key, IntermediateKey, KeySession,
    VolumeKey,
};
use era_engine::{ArchiveReader, ArchiveWriter, ExtractOptions, GenericArchiveWriterBuilder};
use era_volume::{
    AccessPolicy, EncryptedVolumeKey, KeyWrapAlgorithm, RecipientSlot, RecipientType, SuperHeader,
};
use rand::rngs::OsRng;
use rand::RngCore;
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::Path;
use tempfile::TempDir;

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

fn make_valid_header(policy: AccessPolicy) -> SuperHeader {
    let recipient_count = match policy {
        AccessPolicy::Threshold(t) => t.max(1) as usize,
        _ => 1,
    };
    let recipients: Vec<RecipientSlot> = (0..recipient_count)
        .map(|i| {
            RecipientSlot::new(
                RecipientType::Argon2idPassword,
                Some([0x12 + i as u8; 8]),
                vec![0xAB; 16],
                vec![0xCD; 48],
            )
        })
        .collect();
    SuperHeader::new(
        ArchiveId::new(),
        recipients,
        ArchiveConfig::default(),
        [0xDE; 16],
        mock_encrypted_vk(),
        policy,
    )
    .unwrap()
}

#[test]
fn rv5_missing_config_uses_defaults() {
    use prost::Message;

    let header = make_valid_header(AccessPolicy::AnyOfN);
    let mut proto: era_common::proto::SuperHeader = header.into();
    proto.config = None;

    let mut data = Vec::new();
    proto.encode_length_delimited(&mut data).unwrap();
    data.resize(4096, 0);

    let err = SuperHeader::from_bytes(&data).unwrap_err();
    let msg = err.to_string().to_lowercase();
    assert!(msg.contains("config") || msg.contains("missing") || msg.contains("header"));
}

#[test]
fn rv6b_wrong_version_accepted() {
    let header = make_valid_header(AccessPolicy::AnyOfN);
    let bytes = header.to_bytes().unwrap();
    let restored = SuperHeader::from_bytes(&bytes).unwrap();
    assert_eq!(restored.version(), 3);

    use prost::Message;
    let mut tampered_proto: era_common::proto::SuperHeader = header.into();
    tampered_proto.version = 999;

    let mut tampered_data = Vec::new();
    tampered_proto
        .encode_length_delimited(&mut tampered_data)
        .unwrap();
    tampered_data.resize(4096, 0);

    assert!(
        SuperHeader::from_bytes(&tampered_data).is_err(),
        "Header with version=999 must be rejected"
    );
}

#[test]
fn rv7_volume_sequence_truncation() {
    use prost::Message;

    let header = make_valid_header(AccessPolicy::AnyOfN);
    let mut tampered: era_common::proto::SuperHeader = header.into();
    tampered.volume_sequence = 65537;

    let mut data = Vec::new();
    tampered.encode_length_delimited(&mut data).unwrap();
    data.resize(4096, 0);

    assert!(
        SuperHeader::from_bytes(&data).is_err(),
        "volume_sequence > u16::MAX must fail TryFrom cleanly instead of truncating"
    );
}

#[test]
fn rv8_empty_recipients_accepted() {
    let result = SuperHeader::new(
        ArchiveId::new(),
        vec![],
        ArchiveConfig::default(),
        [0xAB; 16],
        mock_encrypted_vk(),
        AccessPolicy::AnyOfN,
    );

    assert!(
        result.is_err(),
        "SuperHeader::new() should reject empty recipients"
    );
}

#[test]
fn rv9_empty_encrypted_master_key_accepted() {
    let slot = RecipientSlot::new(
        RecipientType::Argon2idPassword,
        Some([0x12; 8]),
        vec![0xAB; 16],
        vec![],
    );

    let result = SuperHeader::new(
        ArchiveId::new(),
        vec![slot],
        ArchiveConfig::default(),
        [0xDE; 16],
        mock_encrypted_vk(),
        AccessPolicy::AnyOfN,
    );

    assert!(
        result.is_err(),
        "SuperHeader::new() should reject slot with empty encrypted_master_key"
    );
}

#[test]
fn rv10_access_policy_downgrade_attack() {
    use prost::Message;

    let header = make_valid_header(AccessPolicy::Threshold(3));
    let bytes = header.to_bytes().unwrap();
    let original = SuperHeader::from_bytes(&bytes).unwrap();
    assert_eq!(original.access_policy(), AccessPolicy::Threshold(3));

    let mut tampered: era_common::proto::SuperHeader = original.clone().into();
    tampered.access_policy = era_common::proto::AccessPolicy::AnyOfN.into();
    tampered.threshold = 0;

    let mut tampered_bytes = Vec::new();
    tampered
        .encode_length_delimited(&mut tampered_bytes)
        .unwrap();
    tampered_bytes.resize(4096, 0);

    let downgraded = SuperHeader::from_bytes(&tampered_bytes).unwrap();
    assert_eq!(downgraded.access_policy(), AccessPolicy::AnyOfN);
    assert_eq!(downgraded.archive_id(), original.archive_id());
    assert_eq!(downgraded.salt(), original.salt());
}

#[tokio::test]
async fn rv11_open_with_session_rejects_threshold_archive() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("rv11_threshold.era");
    let mut writer = ArchiveWriter::builder(&archive_path)
        .password("p1")
        .add_password("p2")
        .access_policy(AccessPolicy::Threshold(2))
        .build()
        .await
        .unwrap();
    writer.add_bytes("f.txt", b"threshold").await.unwrap();
    writer.finalize().await.unwrap();

    let session = KeySession::from_master_key(&[0x33u8; 32]).unwrap();
    assert!(ArchiveReader::open_with_session(&archive_path, &session)
        .await
        .is_err());
}

#[test]
fn rv12_invalid_threshold_values_accepted_in_header() {
    use prost::Message;

    let header = make_valid_header(AccessPolicy::Threshold(3));
    let proto: era_common::proto::SuperHeader = header.into();

    for invalid_t in [0u32, 1u32] {
        let mut tampered = proto.clone();
        tampered.threshold = invalid_t;

        let mut data = Vec::new();
        tampered.encode_length_delimited(&mut data).unwrap();
        data.resize(4096, 0);

        assert!(
            SuperHeader::from_bytes(&data).is_err(),
            "Header TryFrom must reject invalid threshold {}",
            invalid_t
        );
    }
}

#[tokio::test]
async fn behavioral_threshold_1_rejected_everywhere() {
    let temp = TempDir::new().unwrap();
    let input_dir = temp.path().join("input");
    fs::create_dir_all(&input_dir).unwrap();
    create_test_file(&input_dir, "test.txt", b"threshold-1 test");

    let archive_path = temp.path().join("t1.era");
    let result = ArchiveWriter::builder(&archive_path)
        .password("test")
        .access_policy(AccessPolicy::Threshold(1))
        .build()
        .await;

    assert!(result.is_err(), "Writer MUST reject Threshold(1)");
    let err = match result {
        Err(e) => e.to_string(),
        Ok(_) => unreachable!(),
    };
    assert!(
        err.contains("Threshold") || err.contains("threshold") || err.contains(">= 2"),
        "Error message should mention threshold requirement, got: {}",
        err
    );
}

#[tokio::test]
async fn behavioral_threshold_without_enough_passwords() {
    let temp = TempDir::new().unwrap();
    let input_dir = temp.path().join("input");
    fs::create_dir_all(&input_dir).unwrap();
    create_test_file(&input_dir, "test.txt", b"need more passwords");

    let archive_path = temp.path().join("insufficient.era");
    let result = ArchiveWriter::builder(&archive_path)
        .password("only-one")
        .access_policy(AccessPolicy::Threshold(3))
        .build()
        .await;

    assert!(result.is_err(), "Threshold(3) with 1 password must fail");
}

#[test]
fn behavioral_different_passwords_different_keys() {
    let mk1 = [0x11u8; 32];
    let mk2 = [0x22u8; 32];
    let s1 = KeySession::from_master_key(&mk1).unwrap();
    let s2 = KeySession::from_master_key(&mk2).unwrap();

    let (vk1, wrapped1) = s1.generate_and_wrap_volume_key().unwrap();
    assert!(s2
        .unwrap_volume_key(&wrapped1.nonce, &wrapped1.ciphertext)
        .is_err());

    let (_vk2, wrapped2) = s2.generate_and_wrap_volume_key().unwrap();
    assert!(s1
        .unwrap_volume_key(&wrapped2.nonce, &wrapped2.ciphertext)
        .is_err());

    let unwrapped1 = s1
        .unwrap_volume_key(&wrapped1.nonce, &wrapped1.ciphertext)
        .unwrap();
    assert_eq!(vk1.as_bytes(), unwrapped1.as_bytes());
}

#[test]
fn behavioral_shamir_2of3_reconstruction() {
    let mut mk = [0u8; 32];
    OsRng.fill_bytes(&mut mk);

    let shares = split_master_key(&mk, 2, 3).unwrap();
    assert_eq!(shares.len(), 3);

    for i in 0..3 {
        for j in (i + 1)..3 {
            let subset = vec![shares[i].clone(), shares[j].clone()];
            let reconstructed = reconstruct_master_key(&subset, 2).unwrap();
            assert_eq!(&*reconstructed, &mk);
        }
    }

    for share in shares.iter().take(3) {
        let single = vec![share.clone()];
        if let Ok(wrong_mk) = reconstruct_master_key(&single, 2) {
            assert_ne!(&*wrong_mk, &mk);
        }
    }
}

#[test]
fn behavioral_block_key_volume_isolation() {
    let mk = [0x42u8; 32];
    let session = KeySession::from_master_key(&mk).unwrap();
    let vk = VolumeKey::generate().unwrap();

    let salt_a = [0xAA; 16];
    let salt_b = [0xBB; 16];

    let bk_a = session.derive_block_key(&vk, 0, &salt_a).unwrap();
    let bk_b = session.derive_block_key(&vk, 0, &salt_b).unwrap();

    assert_ne!(bk_a.as_bytes(), bk_b.as_bytes());
}

#[test]
fn integrity_magic_validation() {
    use prost::Message;

    let header = make_valid_header(AccessPolicy::AnyOfN);
    let mut tampered: era_common::proto::SuperHeader = header.into();
    tampered.magic = vec![0xFF; 8];

    let mut data = Vec::new();
    tampered.encode_length_delimited(&mut data).unwrap();
    data.resize(4096, 0);

    assert!(SuperHeader::from_bytes(&data).is_err());
}

#[test]
fn integrity_truncated_uuid_rejected() {
    use prost::Message;

    let header = make_valid_header(AccessPolicy::AnyOfN);
    let mut tampered: era_common::proto::SuperHeader = header.into();
    tampered.volume_id = vec![0xAB; 8];

    let mut data = Vec::new();
    tampered.encode_length_delimited(&mut data).unwrap();
    data.resize(4096, 0);

    assert!(SuperHeader::from_bytes(&data).is_err());
}

#[test]
fn integrity_truncated_salt_rejected() {
    use prost::Message;

    let header = make_valid_header(AccessPolicy::AnyOfN);
    let mut tampered: era_common::proto::SuperHeader = header.into();
    tampered.salt = vec![0xAA; 8];

    let mut data = Vec::new();
    tampered.encode_length_delimited(&mut data).unwrap();
    data.resize(4096, 0);

    assert!(SuperHeader::from_bytes(&data).is_err());
}

#[test]
fn integrity_missing_evk_rejected() {
    use prost::Message;

    let header = make_valid_header(AccessPolicy::AnyOfN);
    let mut tampered: era_common::proto::SuperHeader = header.into();
    tampered.encrypted_volume_key = None;

    let mut data = Vec::new();
    tampered.encode_length_delimited(&mut data).unwrap();
    data.resize(4096, 0);

    assert!(SuperHeader::from_bytes(&data).is_err());
}

#[test]
fn integrity_evk_truncated_nonce_rejected() {
    use prost::Message;

    let header = make_valid_header(AccessPolicy::AnyOfN);
    let mut tampered: era_common::proto::SuperHeader = header.into();
    if let Some(ref mut evk) = tampered.encrypted_volume_key {
        evk.nonce = vec![0xEE; 12];
    }

    let mut data = Vec::new();
    tampered.encode_length_delimited(&mut data).unwrap();
    data.resize(4096, 0);

    assert!(SuperHeader::from_bytes(&data).is_err());
}

#[test]
fn integrity_evk_empty_ciphertext_rejected() {
    use prost::Message;

    let header = make_valid_header(AccessPolicy::AnyOfN);
    let mut tampered: era_common::proto::SuperHeader = header.into();
    if let Some(ref mut evk) = tampered.encrypted_volume_key {
        evk.ciphertext = vec![];
    }

    let mut data = Vec::new();
    tampered.encode_length_delimited(&mut data).unwrap();
    data.resize(4096, 0);

    assert!(SuperHeader::from_bytes(&data).is_err());
}

#[test]
fn crypto_ik_deterministic() {
    let mk = [0x42u8; 32];
    let ik1 = IntermediateKey::derive_from_master_key(&mk).unwrap();
    let ik2 = IntermediateKey::derive_from_master_key(&mk).unwrap();
    assert_eq!(ik1.as_bytes(), ik2.as_bytes());
}

#[test]
fn crypto_zero_mk_nonzero_ik() {
    let mk = [0u8; 32];
    let ik = IntermediateKey::derive_from_master_key(&mk).unwrap();
    assert_ne!(ik.as_bytes(), &[0u8; 32]);
}

#[test]
fn crypto_wrapped_vk_length() {
    let mk = [0x42u8; 32];
    let ik = IntermediateKey::derive_from_master_key(&mk).unwrap();
    let vk = VolumeKey::generate().unwrap();
    let wrapped = wrap_volume_key(&ik, &vk).unwrap();

    assert_eq!(wrapped.nonce.len(), 24);
    assert_eq!(wrapped.ciphertext.len(), 48);
}

#[test]
fn crypto_block_key_distinct_from_vk_ik() {
    let mk = [0x42u8; 32];
    let session = KeySession::from_master_key(&mk).unwrap();
    let vk = VolumeKey::generate().unwrap();
    let ik = session.derive_intermediate_key().unwrap();
    let salt = [0xAA; 16];
    let bk = session.derive_block_key(&vk, 0, &salt).unwrap();

    assert_ne!(bk.as_bytes(), vk.as_bytes());
    assert_ne!(bk.as_bytes(), ik.as_bytes());
    assert_ne!(bk.as_bytes(), &mk);
}

#[test]
fn crypto_vk_uniqueness_stress() {
    let mut vks = HashSet::new();
    for _ in 0..10000 {
        let vk = VolumeKey::generate().unwrap();
        assert!(vks.insert(*vk.as_bytes()));
    }
}

#[test]
fn crypto_shamir_edge_cases() {
    let mut mk = [0u8; 32];
    OsRng.fill_bytes(&mut mk);

    let shares_2of2 = split_master_key(&mk, 2, 2).unwrap();
    assert_eq!(shares_2of2.len(), 2);
    let reconstructed = reconstruct_master_key(&shares_2of2, 2).unwrap();
    assert_eq!(&*reconstructed, &mk);

    let shares_5of5 = split_master_key(&mk, 5, 5).unwrap();
    assert_eq!(shares_5of5.len(), 5);
    let reconstructed = reconstruct_master_key(&shares_5of5, 5).unwrap();
    assert_eq!(&*reconstructed, &mk);

    let subset = shares_5of5[0..4].to_vec();
    if let Ok(wrong) = reconstruct_master_key(&subset, 5) {
        assert_ne!(&*wrong, &mk);
    }
}

#[tokio::test]
async fn e2e_full_lifecycle_anyofn() {
    let temp = TempDir::new().unwrap();
    let input_dir = temp.path().join("input");
    let output_dir = temp.path().join("output");
    fs::create_dir_all(&input_dir).unwrap();
    fs::create_dir_all(&output_dir).unwrap();

    create_test_file(&input_dir, "hello.txt", b"Hello, World!");
    create_test_file(&input_dir, "binary.bin", &[0u8; 1024]);
    create_test_file(&input_dir, "nested/deep/file.txt", b"nested content");

    let archive_path = temp.path().join("lifecycle.era");
    let password = "strong-password-123!";

    let mut writer = ArchiveWriter::builder(&archive_path)
        .password(password)
        .build()
        .await
        .unwrap();

    writer.add_file(&input_dir.join("hello.txt")).await.unwrap();
    writer
        .add_file(&input_dir.join("binary.bin"))
        .await
        .unwrap();
    writer
        .add_file(&input_dir.join("nested/deep/file.txt"))
        .await
        .unwrap();
    writer.finalize().await.unwrap();

    let mut reader = ArchiveReader::open(&archive_path, password).await.unwrap();
    let stats = reader
        .extract_all(&ExtractOptions {
            output_dir: output_dir.clone(),
            overwrite: true,
            max_total_output_bytes: None,
        })
        .await
        .unwrap();

    assert!(stats.extracted >= 3);
    assert_eq!(
        &fs::read(output_dir.join("hello.txt")).unwrap(),
        b"Hello, World!"
    );
    assert_eq!(
        &fs::read(output_dir.join("binary.bin")).unwrap(),
        &[0u8; 1024]
    );
}

#[tokio::test]
async fn e2e_wrong_password_fails() {
    let temp = TempDir::new().unwrap();
    let input_dir = temp.path().join("input");
    fs::create_dir_all(&input_dir).unwrap();
    create_test_file(&input_dir, "secret.txt", b"confidential");

    let archive_path = temp.path().join("wrong_pwd.era");

    let mut writer = ArchiveWriter::builder(&archive_path)
        .password("correct-password")
        .build()
        .await
        .unwrap();
    writer
        .add_file(&input_dir.join("secret.txt"))
        .await
        .unwrap();
    writer.finalize().await.unwrap();

    let result = ArchiveReader::open(&archive_path, "wrong-password").await;
    assert!(result.is_err());
}

#[tokio::test]
async fn e2e_threshold_2of2_works() {
    let temp = TempDir::new().unwrap();
    let input_dir = temp.path().join("input");
    let output_dir = temp.path().join("output");
    fs::create_dir_all(&input_dir).unwrap();
    fs::create_dir_all(&output_dir).unwrap();
    create_test_file(&input_dir, "shared.txt", b"shared secret");

    let archive_path = temp.path().join("threshold_2of2.era");

    let mut writer = ArchiveWriter::builder(&archive_path)
        .password("alice")
        .add_password("bob")
        .access_policy(AccessPolicy::Threshold(2))
        .build()
        .await
        .unwrap();
    writer
        .add_file(&input_dir.join("shared.txt"))
        .await
        .unwrap();
    writer.finalize().await.unwrap();

    let mut reader = ArchiveReader::open_with_passwords(&archive_path, &["alice", "bob"])
        .await
        .unwrap();

    let stats = reader
        .extract_all(&ExtractOptions {
            output_dir: output_dir.clone(),
            overwrite: true,
            max_total_output_bytes: None,
        })
        .await
        .unwrap();

    assert!(stats.extracted >= 1);
    assert_eq!(
        fs::read(output_dir.join("shared.txt")).unwrap(),
        b"shared secret"
    );
}

#[tokio::test]
async fn e2e_generic_writer_rejects_threshold() {
    let temp = TempDir::new().unwrap();
    let backend = era_storage::LocalStorageBackend::new(temp.path());

    let result = GenericArchiveWriterBuilder::new(backend, "reject.era")
        .password("test")
        .access_policy(AccessPolicy::Threshold(2))
        .build()
        .await;

    assert!(result.is_err());
    let err = match result {
        Err(e) => e.to_string(),
        Ok(_) => unreachable!(),
    };
    assert!(err.contains("Threshold") || err.contains("threshold"));
}

#[test]
fn boundary_max_threshold() {
    let mut mk = [0u8; 32];
    OsRng.fill_bytes(&mut mk);

    let result = split_master_key(&mk, 255, 255);
    if let Ok(shares) = result {
        assert_eq!(shares.len(), 255);
        let reconstructed = reconstruct_master_key(&shares, 255).unwrap();
        assert_eq!(&*reconstructed, &mk);
    }
}

#[test]
fn boundary_all_ff_salt() {
    let header = SuperHeader::new(
        ArchiveId::new(),
        vec![RecipientSlot::new(
            RecipientType::Argon2idPassword,
            Some([0xFF; 8]),
            vec![0xFF; 16],
            vec![0xFF; 48],
        )],
        ArchiveConfig::default(),
        [0xFF; 16],
        mock_encrypted_vk(),
        AccessPolicy::AnyOfN,
    )
    .unwrap();

    let bytes = header.to_bytes().unwrap();
    let restored = SuperHeader::from_bytes(&bytes).unwrap();
    assert_eq!(restored.salt(), &[0xFF; 16]);
}

#[test]
fn boundary_all_zero_salt_is_valid() {
    let header = SuperHeader::new(
        ArchiveId::new(),
        vec![RecipientSlot::new(
            RecipientType::Argon2idPassword,
            None,
            vec![0xAB; 16],
            vec![0xCD; 48],
        )],
        ArchiveConfig::default(),
        [0x00; 16],
        mock_encrypted_vk(),
        AccessPolicy::AnyOfN,
    )
    .unwrap();

    let bytes = header.to_bytes().unwrap();
    let restored = SuperHeader::from_bytes(&bytes).unwrap();
    assert_eq!(restored.salt(), &[0x00; 16]);
}
