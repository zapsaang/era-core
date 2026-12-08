//! Behavioral checks for V3 engine remediation invariants.

#[tokio::test]
async fn test_v3_rob_02_recovery_volume_has_checkpoint_returns_result() {
    let temp = tempfile::TempDir::new().unwrap();
    let file = temp.path().join("blocker");
    std::fs::write(&file, b"not a directory").unwrap();
    let child = file.join("archive.era");
    let err = era_engine::RecoveryManager::analyze(&child)
        .await
        .expect_err("non-NotFound I/O error (ENOTDIR) must propagate");
    assert!(matches!(err, era_common::EraError::Io(_)), "{err:?}");
}

#[tokio::test]
async fn test_v3_perf_03_writer_uses_async_path_exists() {
    let temp = tempfile::TempDir::new().unwrap();
    let existing_archive = temp.path().join("preexisting.era");
    std::fs::write(&existing_archive, b"not-an-era-archive").unwrap();
    let err = era_engine::ArchiveWriter::builder(&existing_archive)
        .password("test-password")
        .enable_erasure(false)
        .append_existing(true)
        .build()
        .await
        .err()
        .expect("building with append against corrupt preexisting archive must fail cleanly");
    assert!(!format!("{err}").is_empty());
}

#[tokio::test]
async fn test_v3_perf_04_recovery_uses_async_path_exists() {
    let temp = tempfile::TempDir::new().unwrap();
    let status = era_engine::RecoveryManager::analyze(&temp.path().join("missing.era"))
        .await
        .expect("missing archive path should cleanly return status");
    assert!(!status.archive_exists);
    assert!(!status.checkpoint_exists);
}

#[tokio::test]
async fn test_v3_sec_03_writer_rejects_whitespace_only_password() {
    let temp = tempfile::TempDir::new().unwrap();
    let archive = temp.path().join("ws_pwd.era");
    let err = era_engine::ArchiveWriter::builder(&archive)
        .password("   ")
        .enable_erasure(false)
        .build()
        .await
        .err()
        .expect("whitespace-only password must be rejected");
    let msg = err.to_string().to_lowercase();
    assert!(msg.contains("password") || msg.contains("whitespace") || msg.contains("empty"));
}
