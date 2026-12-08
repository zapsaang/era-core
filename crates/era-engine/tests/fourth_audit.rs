//! FOURTH ADVERSARIAL AUDIT: Behavioral Security & Integrity Suite
//!
//! Covers cross-session VK wrapping, protobuf TryFrom validation/overflow checks,
//! deterministic nonce behavior, AEAD tampering, header validation, constant-time
//! tag verification, debug redaction, E2E roundtrips, and Shamir edge cases.

use era_common::{ArchiveConfig, ArchiveId};
use era_crypto::{KeySession, VolumeKey};
use era_engine::{ArchiveReader, ArchiveWriter, ExtractOptions};
use era_volume::{
    AccessPolicy, EncryptedVolumeKey, KeyWrapAlgorithm, RecipientSlot, RecipientType, SuperHeader,
    HEADER_VERSION,
};
use rand::rngs::OsRng;
use rand::RngCore;
use std::fs;
use std::io::Write;
use std::path::Path;
use tempfile::TempDir;

const TEST_ARCHIVE_ID: [u8; 16] = [0x42u8; 16];
const TEST_EPOCH_ID: u32 = 1;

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
    SuperHeader::new(
        ArchiveId::new(),
        vec![RecipientSlot::new(
            RecipientType::Argon2idPassword,
            Some([0x12; 8]),
            vec![0xAB; 16],
            vec![0xCD; 48],
        )],
        ArchiveConfig::default(),
        [0xDE; 16],
        mock_encrypted_vk(),
        policy,
    )
    .unwrap()
}

#[test]
fn h1b_vk_cross_session_unwrap_same_mk() {
    let mk = [0x42u8; 32];

    let session_a = KeySession::from_master_key(&mk).unwrap();
    let session_b = KeySession::from_master_key(&mk).unwrap();

    let (vk_a, wrapped_a) = session_a.generate_and_wrap_volume_key().unwrap();
    let unwrapped_by_b = session_b
        .unwrap_volume_key(&wrapped_a.nonce, &wrapped_a.ciphertext)
        .unwrap();

    assert_eq!(vk_a.as_bytes(), unwrapped_by_b.as_bytes());
}

#[test]
fn h2_hybrid_certificate_encapsulation_tamper_rejected() {
    let kp = era_engine::HybridKeyPair::generate();
    let cert = kp.certificate();
    let mk = [0x77u8; 32];
    let (kem_ct, enc) = era_engine::HybridKeyPair::encapsulate_for(&cert, &mk).unwrap();

    let mut tampered = enc.clone();
    if let Some(b) = tampered.last_mut() {
        *b ^= 0xFF;
    }
    assert!(kp.decapsulate(&kem_ct, &tampered).is_err());

    let recovered = kp.decapsulate(&kem_ct, &enc).unwrap();
    assert_eq!(recovered.as_slice(), &mk);
}

#[test]
fn h5b_missing_encryption_config_defaults() {
    let config = ArchiveConfig::default();
    let mut tampered: era_common::proto::ArchiveConfig = config.into();
    tampered.encryption = None;

    let result: Result<ArchiveConfig, _> = tampered.try_into();
    assert!(
        result.is_err(),
        "TryFrom must reject missing encryption config, got: {result:?}"
    );
}

#[test]
fn h6_erasure_config_truncation() {
    let proto_overflow = era_common::proto::ErasureCodeConfig {
        data_shards: 256,
        parity_shards: 2,
    };
    let result: Result<era_common::ErasureCodeConfig, _> = proto_overflow.try_into();
    assert!(
        result.is_err(),
        "TryFrom must reject data_shards=256 (exceeds u8 range)"
    );
}

#[test]
fn d1_deterministic_nonce_reuse_risk() {
    let mk = [0x42u8; 32];
    let session = KeySession::from_master_key(&mk).unwrap();
    let vk = VolumeKey::generate().unwrap();
    let salt = [0xAA; 16];
    let bk = session.derive_block_key(&vk, 0, &salt).unwrap();

    let plaintext = b"test data for nonce reuse check";
    let ct1 = era_crypto::encrypt_with_context(
        &bk.to_derived_key().unwrap(),
        &salt,
        &TEST_ARCHIVE_ID,
        TEST_EPOCH_ID,
        0,
        era_common::BlockId::new(1),
        plaintext,
    )
    .unwrap();
    let ct2 = era_crypto::encrypt_with_context(
        &bk.to_derived_key().unwrap(),
        &salt,
        &TEST_ARCHIVE_ID,
        TEST_EPOCH_ID,
        0,
        era_common::BlockId::new(1),
        plaintext,
    )
    .unwrap();

    assert_eq!(ct1.as_ref(), ct2.as_ref());
}

#[test]
fn t1_block_chunk_index_truncation() {
    let proto = era_common::proto::BlockChunkIndex {
        count: 65536,
        entries: vec![],
    };
    let result: Result<era_common::BlockChunkIndex, _> = proto.try_into();
    assert!(result.is_err(), "chunk count > u16::MAX must be rejected");
}

#[test]
fn t2_shard_volumes_truncation() {
    let proto = era_common::proto::BlockLocation {
        volume_id: vec![0x11; 16],
        slot_index: 0,
        physical_offset: 0,
        encrypted_size: 100,
        erasure_info: Some(era_common::proto::ErasureBlockInfo {
            data_shards: 4,
            parity_shards: 2,
            shard_size: 100,
            original_len: 100,
        }),
        shard_offsets: vec![0],
        shard_volumes: vec![65536],
    };
    let result: Result<era_common::BlockLocation, _> = proto.try_into();
    assert!(result.is_err(), "shard volume > u16::MAX must be rejected");
}

#[test]
fn behavioral_vk_ciphertext_tamper_detected() {
    let mk = [0x42u8; 32];
    let session = KeySession::from_master_key(&mk).unwrap();
    let (_, mut wrapped) = session.generate_and_wrap_volume_key().unwrap();

    wrapped.ciphertext[0] ^= 0xFF;
    let result = session.unwrap_volume_key(&wrapped.nonce, &wrapped.ciphertext);
    assert!(result.is_err(), "Tampered VK ciphertext MUST be detected");
}

#[test]
fn behavioral_vk_nonce_tamper_detected() {
    let mk = [0x42u8; 32];
    let session = KeySession::from_master_key(&mk).unwrap();
    let (_, mut wrapped) = session.generate_and_wrap_volume_key().unwrap();

    wrapped.nonce[0] ^= 0xFF;
    let result = session.unwrap_volume_key(&wrapped.nonce, &wrapped.ciphertext);
    assert!(result.is_err(), "Tampered VK nonce MUST be detected");
}

#[test]
fn behavioral_key_id_wrong_length_rejected() {
    use prost::Message;

    let header = make_valid_header(AccessPolicy::AnyOfN);
    let mut proto: era_common::proto::SuperHeader = header.into();
    if let Some(r) = proto.recipients.first_mut() {
        r.key_id = vec![0xAB; 5];
    }

    let mut data = Vec::new();
    proto.encode_length_delimited(&mut data).unwrap();
    data.resize(4096, 0);

    assert!(SuperHeader::from_bytes(&data).is_err());
}

#[test]
fn behavioral_short_encrypted_master_key_rejected() {
    use prost::Message;

    let header = make_valid_header(AccessPolicy::AnyOfN);
    let mut proto: era_common::proto::SuperHeader = header.into();
    if let Some(r) = proto.recipients.first_mut() {
        r.encrypted_master_key = vec![0xDE; 10];
    }

    let mut data = Vec::new();
    proto.encode_length_delimited(&mut data).unwrap();
    data.resize(4096, 0);

    assert!(SuperHeader::from_bytes(&data).is_err());
}

#[test]
fn behavioral_threshold_0_header_rejected() {
    use prost::Message;

    let header = make_valid_header(AccessPolicy::AnyOfN);
    let mut proto: era_common::proto::SuperHeader = header.into();
    proto.threshold = 0;
    proto.access_policy = 1;

    let mut data = Vec::new();
    proto.encode_length_delimited(&mut data).unwrap();
    data.resize(4096, 0);

    assert!(SuperHeader::from_bytes(&data).is_err());
}

#[test]
fn behavioral_threshold_1_header_rejected() {
    use prost::Message;

    let header = make_valid_header(AccessPolicy::AnyOfN);
    let mut proto: era_common::proto::SuperHeader = header.into();
    proto.threshold = 1;
    proto.access_policy = 1;

    let mut data = Vec::new();
    proto.encode_length_delimited(&mut data).unwrap();
    data.resize(4096, 0);

    assert!(SuperHeader::from_bytes(&data).is_err());
}

#[test]
fn behavioral_wrong_version_rejected() {
    use prost::Message;

    let header = make_valid_header(AccessPolicy::AnyOfN);
    let mut proto: era_common::proto::SuperHeader = header.into();
    proto.version = 999;

    let mut data = Vec::new();
    proto.encode_length_delimited(&mut data).unwrap();
    data.resize(4096, 0);

    assert!(
        SuperHeader::from_bytes(&data).is_err(),
        "Header with version=999 MUST be rejected (HEADER_VERSION={})",
        HEADER_VERSION
    );
}

#[test]
fn behavioral_empty_recipients_rejected() {
    use prost::Message;

    let header = make_valid_header(AccessPolicy::AnyOfN);
    let mut proto: era_common::proto::SuperHeader = header.into();
    proto.recipients.clear();

    let mut data = Vec::new();
    proto.encode_length_delimited(&mut data).unwrap();
    data.resize(4096, 0);

    assert!(SuperHeader::from_bytes(&data).is_err());
}

#[test]
fn behavioral_constant_time_password_verify() {
    let mk = [0x42u8; 32];
    let session = KeySession::from_master_key(&mk).unwrap();
    let tag = session.password_verification_tag();
    assert!(session.verify_password(&tag), "Correct tag must verify");

    let mut wrong_tag = tag;
    wrong_tag[0] ^= 0xFF;
    assert!(
        !session.verify_password(&wrong_tag),
        "Wrong tag must NOT verify"
    );
}

#[test]
fn behavioral_debug_redaction() {
    let mk = [0x42u8; 32];
    let session = KeySession::from_master_key(&mk).unwrap();
    let vk = VolumeKey::generate().unwrap();
    let ik = session.derive_intermediate_key().unwrap();

    let session_debug = format!("{:?}", session);
    let vk_debug = format!("{:?}", vk);
    let ik_debug = format!("{:?}", ik);

    assert!(session_debug.contains("REDACTED"));
    assert!(vk_debug.contains("REDACTED"));
    assert!(ik_debug.contains("REDACTED"));
    assert!(!session_debug.contains("66"));
    assert!(!vk_debug.contains("[66,"));
}

#[tokio::test]
async fn e2e_roundtrip_integrity() {
    let temp = TempDir::new().unwrap();
    let input_dir = temp.path().join("input");
    let output_dir = temp.path().join("output");
    fs::create_dir_all(&input_dir).unwrap();

    let content1 = b"Hello, World! This is a test of ERA archive integrity.";
    let content2 = vec![0xAB; 4096];
    let content3 = vec![0u8; 0];

    create_test_file(&input_dir, "text.txt", content1);
    create_test_file(&input_dir, "binary.dat", &content2);
    create_test_file(&input_dir, "empty.bin", &content3);

    let archive_path = temp.path().join("integrity.era");
    let password = "test-password-e2e!";

    let mut writer = ArchiveWriter::builder(&archive_path)
        .password(password)
        .build()
        .await
        .unwrap();

    writer.add_file(&input_dir.join("text.txt")).await.unwrap();
    writer
        .add_file(&input_dir.join("binary.dat"))
        .await
        .unwrap();
    writer.add_file(&input_dir.join("empty.bin")).await.unwrap();
    writer.finalize().await.unwrap();

    let mut reader = ArchiveReader::open(&archive_path, password).await.unwrap();
    reader
        .extract_all(&ExtractOptions::new(&output_dir).overwrite(true))
        .await
        .unwrap();

    assert_eq!(fs::read(output_dir.join("text.txt")).unwrap(), content1);
    assert_eq!(fs::read(output_dir.join("binary.dat")).unwrap(), content2);
    assert_eq!(fs::read(output_dir.join("empty.bin")).unwrap(), content3);
}

#[tokio::test]
async fn e2e_wrong_password_rejected() {
    let temp = TempDir::new().unwrap();
    let input_dir = temp.path().join("input");
    fs::create_dir_all(&input_dir).unwrap();
    create_test_file(&input_dir, "secret.txt", b"classified");

    let archive_path = temp.path().join("wrong_pwd.era");

    let mut writer = ArchiveWriter::builder(&archive_path)
        .password("correct-horse-battery-staple")
        .build()
        .await
        .unwrap();
    writer
        .add_file(&input_dir.join("secret.txt"))
        .await
        .unwrap();
    writer.finalize().await.unwrap();

    let result = ArchiveReader::open(&archive_path, "wrong-password-123").await;
    assert!(result.is_err());
}

#[tokio::test]
async fn e2e_threshold_2of2_correct() {
    let temp = TempDir::new().unwrap();
    let input_dir = temp.path().join("input");
    let output_dir = temp.path().join("output");
    fs::create_dir_all(&input_dir).unwrap();
    create_test_file(&input_dir, "shared.txt", b"multi-party secret");

    let archive_path = temp.path().join("t2.era");

    let mut writer = ArchiveWriter::builder(&archive_path)
        .password("alice-password")
        .add_password("bob-password")
        .access_policy(AccessPolicy::Threshold(2))
        .build()
        .await
        .unwrap();
    writer
        .add_file(&input_dir.join("shared.txt"))
        .await
        .unwrap();
    writer.finalize().await.unwrap();

    let mut reader =
        ArchiveReader::open_with_passwords(&archive_path, &["alice-password", "bob-password"])
            .await
            .unwrap();
    reader
        .extract_all(&ExtractOptions::new(&output_dir).overwrite(true))
        .await
        .unwrap();

    assert_eq!(
        fs::read(output_dir.join("shared.txt")).unwrap(),
        b"multi-party secret"
    );
}

#[tokio::test]
async fn e2e_threshold_insufficient_passwords() {
    let temp = TempDir::new().unwrap();
    let input_dir = temp.path().join("input");
    fs::create_dir_all(&input_dir).unwrap();
    create_test_file(&input_dir, "guarded.txt", b"needs two keys");

    let archive_path = temp.path().join("t2_fail.era");

    let mut writer = ArchiveWriter::builder(&archive_path)
        .password("alice")
        .add_password("bob")
        .access_policy(AccessPolicy::Threshold(2))
        .build()
        .await
        .unwrap();
    writer
        .add_file(&input_dir.join("guarded.txt"))
        .await
        .unwrap();
    writer.finalize().await.unwrap();

    let result = ArchiveReader::open_with_passwords(&archive_path, &["alice"]).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn e2e_truncated_archive_detected() {
    let temp = TempDir::new().unwrap();
    let input_dir = temp.path().join("input");
    fs::create_dir_all(&input_dir).unwrap();
    create_test_file(&input_dir, "data.txt", b"archive data");

    let archive_path = temp.path().join("truncated.era");

    let mut writer = ArchiveWriter::builder(&archive_path)
        .password("test")
        .build()
        .await
        .unwrap();
    writer.add_file(&input_dir.join("data.txt")).await.unwrap();
    writer.finalize().await.unwrap();

    let data = fs::read(&archive_path).unwrap();
    fs::write(&archive_path, &data[..100]).unwrap();

    let result = ArchiveReader::open(&archive_path, "test").await;
    assert!(result.is_err());
}

#[test]
fn shamir_minimum_threshold_works() {
    let mut mk = [0u8; 32];
    OsRng.fill_bytes(&mut mk);

    let shares = era_crypto::split_master_key(&mk, 2, 2).unwrap();
    assert_eq!(shares.len(), 2);

    let reconstructed = era_crypto::reconstruct_master_key(&shares, 2).unwrap();
    assert_eq!(&*reconstructed, &mk);
}

#[test]
fn shamir_threshold_0_rejected() {
    let mk = [0x42u8; 32];
    assert!(era_crypto::split_master_key(&mk, 0, 3).is_err());
}

#[test]
fn shamir_threshold_1_rejected() {
    let mk = [0x42u8; 32];
    assert!(era_crypto::split_master_key(&mk, 1, 3).is_err());
}

#[test]
fn shamir_n_less_than_t_rejected() {
    let mk = [0x42u8; 32];
    assert!(era_crypto::split_master_key(&mk, 5, 3).is_err());
}

#[test]
fn shamir_insufficient_shares_wrong_key() {
    let mut mk = [0u8; 32];
    OsRng.fill_bytes(&mut mk);

    let shares = era_crypto::split_master_key(&mk, 3, 5).unwrap();
    let subset = vec![shares[0].clone(), shares[1].clone()];
    if let Ok(wrong_mk) = era_crypto::reconstruct_master_key(&subset, 3) {
        assert_ne!(&*wrong_mk, &mk);
    }
}
