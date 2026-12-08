//! ADVERSARIAL AUDIT V2: Behavioral Verification of V2 Audit Fixes
//!
//! Exercises AEAD domain-context isolation, extraction output budgets, threshold
//! append rejection, async checkpoint existence, AuthMode Debug redaction, and
//! path/block-index boundaries through public engine/crypto APIs.

use era_common::{BlockId, BlockType, EraError};
use era_crypto::{
    decrypt_with_context_for_type, encrypt_with_context_for_type, KdfParams, KeySession, Salt,
};
use era_engine::{ArchiveReader, ArchiveWriter, AuthMode, CheckpointManager, ExtractOptions};
use era_volume::AccessPolicy;
use std::fs;
use tempfile::TempDir;
use zeroize::Zeroizing;

#[test]
fn v2_sec_01_aead_aad_binds_archive_epoch_volume_block() {
    let salt = Salt::generate();
    let session = KeySession::new(b"v2-aad", &salt, &KdfParams::fast()).unwrap();
    let (vk, _) = session.generate_and_wrap_volume_key().unwrap();
    let dk = session
        .derive_block_key(&vk, 0, salt.as_bytes())
        .unwrap()
        .to_derived_key()
        .unwrap();
    let archive_id = [0x11u8; 16];
    let bid = BlockId::new(0);

    let ct = encrypt_with_context_for_type(
        &dk,
        salt.as_bytes(),
        &archive_id,
        1,
        2,
        BlockType::Data,
        bid,
        b"secret-block",
    )
    .unwrap();

    assert!(decrypt_with_context_for_type(
        &dk,
        salt.as_bytes(),
        &archive_id,
        1,
        2,
        BlockType::Data,
        bid,
        &ct
    )
    .is_ok());

    // Any change to archive_id, epoch_id, volume_index, block_type, or block_id must fail AAD check.
    assert!(decrypt_with_context_for_type(
        &dk,
        salt.as_bytes(),
        &[0x22u8; 16],
        1,
        2,
        BlockType::Data,
        bid,
        &ct
    )
    .is_err());
    assert!(decrypt_with_context_for_type(
        &dk,
        salt.as_bytes(),
        &archive_id,
        2,
        2,
        BlockType::Data,
        bid,
        &ct
    )
    .is_err());
    assert!(decrypt_with_context_for_type(
        &dk,
        salt.as_bytes(),
        &archive_id,
        1,
        3,
        BlockType::Data,
        bid,
        &ct
    )
    .is_err());
    assert!(decrypt_with_context_for_type(
        &dk,
        salt.as_bytes(),
        &archive_id,
        1,
        2,
        BlockType::Catalog,
        bid,
        &ct
    )
    .is_err());
    assert!(decrypt_with_context_for_type(
        &dk,
        salt.as_bytes(),
        &archive_id,
        1,
        2,
        BlockType::Data,
        BlockId::new(1),
        &ct
    )
    .is_err());
}

#[tokio::test]
async fn v2_sec_11_extraction_output_budget_is_opt_in_and_enforced() {
    let temp_dir = TempDir::new().expect("temp dir");
    let archive = temp_dir.path().join("budget.era");
    let mut writer = ArchiveWriter::builder(&archive)
        .password("v2-sec-11")
        .enable_erasure(false)
        .build()
        .await
        .expect("writer");
    writer
        .add_bytes("payload.bin", &vec![0x5Au8; 256 * 1024])
        .await
        .expect("add bytes");
    writer.finalize().await.expect("finalize");

    let default_options = ExtractOptions::new(temp_dir.path().join("out_default"));
    assert!(
        default_options.max_total_output_bytes.is_none(),
        "default extraction options must not install a hidden global output cap"
    );
    let mut reader = ArchiveReader::open(&archive, "v2-sec-11")
        .await
        .expect("open archive");
    let stats = reader
        .extract_all(&default_options)
        .await
        .expect("default extraction must succeed");
    assert_eq!(stats.extracted, 1);

    let budget_dir = temp_dir.path().join("out_budget");
    let budget_options = ExtractOptions::new(&budget_dir).max_total_output_bytes(Some(1024));
    let mut reader = ArchiveReader::open(&archive, "v2-sec-11")
        .await
        .expect("open archive");
    let err = reader
        .extract_all(&budget_options)
        .await
        .expect_err("explicit output budget must abort extraction");
    match err {
        EraError::Security(message) => {
            assert!(
                message.contains("budget"),
                "unexpected security error message: {message}"
            );
        }
        other => panic!("expected Security error, got {other:?}"),
    }
    assert!(
        !budget_dir.join("payload.bin").exists(),
        "failed extraction must not leave output files behind"
    );
}

#[tokio::test]
async fn v2_log_01_threshold_append_rejected_e2e() {
    let temp_dir = TempDir::new().expect("temp dir");
    let input = temp_dir.path().join("in.txt");
    fs::write(&input, b"hello").expect("write input");

    let archive = temp_dir.path().join("threshold.era");
    let mut writer = ArchiveWriter::builder(&archive)
        .password("p1")
        .add_password("p2")
        .access_policy(AccessPolicy::Threshold(2))
        .build()
        .await
        .expect("create threshold archive");
    writer.add_file(&input).await.expect("add file");
    writer.finalize().await.expect("finalize archive");

    let result = ArchiveWriter::builder(&archive)
        .password("p1")
        .append_existing(true)
        .build()
        .await;
    assert!(result.is_err());
    let err = match result {
        Err(e) => format!("{}", e),
        Ok(_) => panic!("append with threshold archive must fail"),
    };
    assert!(err.contains("Threshold") || err.contains("append"));
}

#[tokio::test]
async fn v2_rob_08_checkpoint_exists_is_async_behavior() {
    let temp_dir = TempDir::new().expect("temp dir");
    let missing = temp_dir.path().join("missing.era");
    let exists = CheckpointManager::exists(&missing).await;
    assert!(!exists.unwrap());
}

#[test]
fn v2_qual_01_auth_mode_debug_redacts_sensitive_data() {
    let mode = AuthMode::Password(Zeroizing::new("super-secret".to_string()));
    let dbg = format!("{:?}", mode);
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("super-secret"));
}
