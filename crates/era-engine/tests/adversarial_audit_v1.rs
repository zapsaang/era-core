//! ADVERSARIAL AUDIT V1: Behavioral Verification of Tasks 11-20 Audit Fixes
//!
//! Covers RecoveryOptions clean API (no HMAC key), Checkpoint version validation
//! and corrupted-payload rejection, and lightweight footer-based checkpoint detection.

use era_engine::{
    ArchiveWriter, Checkpoint, CheckpointManager, RecoveryOptions, RecoveryStrategy,
    CHECKPOINT_VERSION,
};
use std::collections::HashMap;
use tempfile::TempDir;

#[test]
fn test_audit_v1_recovery_options_no_hmac() {
    let opts = RecoveryOptions::default();
    assert!(
        matches!(opts.strategy, RecoveryStrategy::Resume),
        "Default RecoveryOptions should use Resume strategy"
    );

    let fresh = RecoveryOptions::start_fresh();
    assert!(
        matches!(fresh.strategy, RecoveryStrategy::StartFresh),
        "start_fresh() should use StartFresh strategy"
    );

    let resume = RecoveryOptions::resume_with_verification();
    assert!(
        resume.verify_existing_chunks,
        "resume_with_verification() should enable chunk verification"
    );
}

#[test]
fn test_audit_v1_checkpoint_version_validated() {
    let checkpoint = Checkpoint::new(0, 0, 0, 0, 0, HashMap::new());
    let mut bytes = checkpoint.to_bytes().unwrap();

    let restored = Checkpoint::from_bytes(&bytes);
    assert!(
        restored.is_ok(),
        "Valid checkpoint should deserialize successfully"
    );
    assert_eq!(
        restored.unwrap().version,
        CHECKPOINT_VERSION,
        "Restored checkpoint version must match CHECKPOINT_VERSION ({})",
        CHECKPOINT_VERSION
    );

    // Corrupted / truncated bytes must fail cleanly rather than succeeding.
    assert!(Checkpoint::from_bytes(&[]).is_err());
    if let Some(last) = bytes.last_mut() {
        *last ^= 0xFF;
    }
    assert!(Checkpoint::from_bytes(&bytes).is_err());
}

#[test]
fn test_audit_v1_checkpoint_version_constant() {
    assert_eq!(
        CHECKPOINT_VERSION, 3,
        "CHECKPOINT_VERSION must be 3 for rkyv-based v2.2+ format"
    );
}

#[tokio::test]
async fn test_audit_v1_volume_has_checkpoint_lightweight_behavioral() {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("no_ckpt.era");

    let mut writer = ArchiveWriter::builder(&archive)
        .password("v1-ckpt-check")
        .enable_erasure(false)
        .build()
        .await
        .unwrap();
    writer.add_bytes("hello.txt", b"hello world").await.unwrap();
    writer.finalize().await.unwrap();

    assert!(
        !CheckpointManager::exists(&archive).await.unwrap(),
        "finalized archive with no checkpoint must report exists() == false"
    );
}
