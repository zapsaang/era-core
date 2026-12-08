use era_common::{ArchiveConfig, CompressionAlgorithm, EraError};
use era_engine::{
    repack_archive, repack_archive_from_reader, repack_archive_with_builder,
    repack_archive_with_builder_options, repack_archive_with_options,
    repack_archive_with_passwords_options, ArchiveReader, ArchiveWriter, ExtractOptions,
    RepackOptions,
};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

const PASSWORD: &str = "r4-repack-secret";

fn fast_non_ec_config() -> ArchiveConfig {
    let mut cfg = ArchiveConfig {
        erasure: None,
        ..Default::default()
    };
    cfg.encryption.kdf_memory_cost = 1024;
    cfg.encryption.kdf_time_cost = 1;
    cfg.compression.algorithm = CompressionAlgorithm::None;
    cfg
}

fn fast_ec_config() -> ArchiveConfig {
    let mut cfg = ArchiveConfig::default();
    cfg.encryption.kdf_memory_cost = 1024;
    cfg.encryption.kdf_time_cost = 1;
    cfg.compression.algorithm = CompressionAlgorithm::None;
    cfg
}

async fn create_archive(path: &Path, file_name: &str, data: &[u8], cfg: ArchiveConfig) {
    let mut builder = ArchiveWriter::builder(path)
        .password(PASSWORD)
        .config(cfg.clone())
        .enable_cdc(false)
        .enable_small_file_packing(false);
    if cfg.erasure.is_none() {
        builder = builder.enable_erasure(false);
    } else if let Some(ec) = cfg.erasure {
        builder = builder
            .enable_erasure(true)
            .erasure_config(ec)
            .volume_count(usize::from(ec.data_shards) + usize::from(ec.parity_shards));
    }
    let mut writer = builder.build().await.unwrap();
    writer.add_bytes(file_name, data).await.unwrap();
    writer.finalize().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn r4_h19_repack_rejects_secondary_volume_symlink_without_deleting_victim() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new().unwrap();
    let src_base = temp.path().join("src.era");
    create_archive(
        &src_base,
        "src.txt",
        b"repack source payload",
        fast_non_ec_config(),
    )
    .await;

    let victim = temp.path().join("victim.txt");
    fs::write(&victim, b"precious victim data").unwrap();

    // Plant a symlink on secondary volume `.001` alongside an output base.
    let dst_base = temp.path().join("dst.era");
    let dst_vol1 = era_volume::volume_path(&dst_base, 1);
    symlink(&victim, &dst_vol1).unwrap();

    // Trigger failure even if EC/multi-volume is requested: symlink pre-check MUST reject
    // without following the symlink and MUST preserve victim.txt intact.
    let dest_builder = ArchiveWriter::builder(&dst_base)
        .password(PASSWORD)
        .config(fast_ec_config())
        .enable_erasure(true)
        .volume_count(6);
    let providers = vec![Box::new(era_engine::auth::PasswordProvider::new(
        PASSWORD.to_string(),
    )) as _];
    let err = repack_archive_with_builder(&src_base, &dst_base, providers, dest_builder)
        .await
        .expect_err("repack must reject secondary volume symlink");

    assert!(
        matches!(err, EraError::Security(_)),
        "expected EraError::Security for secondary volume symlink, got {err:?}"
    );
    assert_eq!(
        fs::read(&victim).unwrap(),
        b"precious victim data",
        "victim file referenced by secondary volume symlink must stay intact"
    );
    assert!(
        !dst_base.exists(),
        "primary output volume must not be left behind after symlink refusal"
    );
}

#[tokio::test]
async fn r4_h20_repack_refuses_overwrite_without_force_and_preserves_target() {
    let temp = TempDir::new().unwrap();
    let src_base = temp.path().join("src.era");
    create_archive(
        &src_base,
        "new.txt",
        b"replacement payload",
        fast_non_ec_config(),
    )
    .await;

    let dst_base = temp.path().join("existing_dst.era");
    create_archive(
        &dst_base,
        "old.txt",
        b"precious original payload",
        fast_ec_config(),
    )
    .await;
    let dst_vol0_before = fs::read(&dst_base).unwrap();
    let dst_vol1 = era_volume::volume_path(&dst_base, 1);
    let dst_vol2 = era_volume::volume_path(&dst_base, 2);
    assert!(dst_vol1.exists() && dst_vol2.exists());
    let dst_vol1_before = fs::read(&dst_vol1).unwrap();
    let dst_vol2_before = fs::read(&dst_vol2).unwrap();

    let err = repack_archive(&src_base, &dst_base, PASSWORD, fast_non_ec_config())
        .await
        .expect_err("repack without force must refuse overwriting distinct pre-existing target");

    assert!(
        matches!(err, EraError::InvalidConfig(_)),
        "expected InvalidConfig refusal, got {err:?}"
    );
    assert_eq!(fs::read(&dst_base).unwrap(), dst_vol0_before);
    assert_eq!(fs::read(&dst_vol1).unwrap(), dst_vol1_before);
    assert_eq!(fs::read(&dst_vol2).unwrap(), dst_vol2_before);
}

#[tokio::test]
async fn r4_h20_repack_force_stages_swaps_cleans_tail_and_preserves_target_on_failure() {
    let temp = TempDir::new().unwrap();
    let src_base = temp.path().join("src.era");
    create_archive(
        &src_base,
        "new.txt",
        b"repacked single-vol content",
        fast_non_ec_config(),
    )
    .await;

    // 1. Pre-existing 6-volume EC destination archive.
    let dst_base = temp.path().join("dst.era");
    create_archive(
        &dst_base,
        "old.txt",
        &vec![0x77; 128 * 1024],
        fast_ec_config(),
    )
    .await;
    for seq in 0..6u16 {
        assert!(era_volume::volume_path(&dst_base, seq).exists());
    }
    let dst_vol0_before = fs::read(&dst_base).unwrap();
    let dst_vol5 = era_volume::volume_path(&dst_base, 5);
    let dst_vol5_before = fs::read(&dst_vol5).unwrap();

    // 2. A repack failure under force=true (e.g. tight max_output_bytes) must leave ALL original
    // volumes intact and leave no staging remnants.
    let err = repack_archive_with_options(
        &src_base,
        &dst_base,
        PASSWORD,
        fast_non_ec_config(),
        &RepackOptions::new().force(true).max_output_bytes(Some(8)),
    )
    .await
    .expect_err("over-budget repack with force must fail");
    assert!(
        matches!(err, EraError::Security(_)),
        "expected Security budget error, got {err:?}"
    );
    assert_eq!(fs::read(&dst_base).unwrap(), dst_vol0_before);
    assert_eq!(fs::read(&dst_vol5).unwrap(), dst_vol5_before);

    // Also test failure AFTER extraction during staged write (e.g. unsatisfiable Threshold(5)
    // fails inside build_and_write_repacked after extraction succeeds).
    let bad_builder = ArchiveWriter::builder(&dst_base)
        .password(PASSWORD)
        .access_policy(era_volume::AccessPolicy::Threshold(5))
        .config(fast_non_ec_config());
    let providers = vec![Box::new(era_engine::auth::PasswordProvider::new(
        PASSWORD.to_string(),
    )) as _];
    let write_fail = repack_archive_with_builder_options(
        &src_base,
        &dst_base,
        providers,
        bad_builder,
        &RepackOptions::new().force(true),
    )
    .await;
    assert!(
        write_fail.is_err(),
        "Threshold(5) with 1 password must fail"
    );
    assert_eq!(fs::read(&dst_base).unwrap(), dst_vol0_before);
    assert_eq!(fs::read(&dst_vol5).unwrap(), dst_vol5_before);
    for entry in fs::read_dir(temp.path()).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        assert!(
            !name.contains(".era-repack.") && !name.contains(".era-bak."),
            "failed repack must not leave staging or backup artifacts: {name}"
        );
    }

    // 3. Successful repack with force=true replacing 6-vol EC archive with 1-vol non-EC archive
    // must atomically replace vol0, verify cleanly, and delete stale .001..005 tail volumes.
    let stats = repack_archive_with_options(
        &src_base,
        &dst_base,
        PASSWORD,
        fast_non_ec_config(),
        &RepackOptions::new().force(true),
    )
    .await
    .expect("repack with force must replace existing archive cleanly");
    assert_eq!(stats.files_repacked, 1);

    for seq in 1..6u16 {
        let sib = era_volume::volume_path(&dst_base, seq);
        assert!(
            !sib.exists(),
            "stale tail volume {} must be removed after repack --force",
            sib.display()
        );
    }

    let mut reader = ArchiveReader::open(&dst_base, PASSWORD).await.unwrap();
    let verify = reader.verify().await.unwrap();
    assert!(verify.is_healthy(), "{verify:?}");
    let out = temp.path().join("out_repacked");
    reader
        .extract_all(&ExtractOptions::new(&out))
        .await
        .unwrap();
    assert_eq!(
        fs::read(out.join("new.txt")).unwrap(),
        b"repacked single-vol content"
    );
}

#[tokio::test]
async fn r4_h20_repack_enforces_max_output_bytes() {
    let temp = TempDir::new().unwrap();
    let src_base = temp.path().join("big_src.era");
    create_archive(
        &src_base,
        "large.bin",
        &vec![0x5A; 128 * 1024],
        fast_non_ec_config(),
    )
    .await;

    let dst_base = temp.path().join("budget_dst.era");
    let err = repack_archive_with_options(
        &src_base,
        &dst_base,
        PASSWORD,
        fast_non_ec_config(),
        &RepackOptions::new().max_output_bytes(Some(1024)),
    )
    .await
    .expect_err("repack must enforce max_output_bytes");

    assert!(
        matches!(err, EraError::Security(ref m) if m.contains("budget")),
        "expected Security budget error, got {err:?}"
    );
    assert!(!dst_base.exists());
}

#[tokio::test]
async fn r5_m29_repack_convenience_options_enforce_force_and_budget() {
    let temp = TempDir::new().unwrap();
    let src_base = temp.path().join("src.era");
    create_archive(
        &src_base,
        "payload.txt",
        b"0123456789abcdef0123456789abcdef",
        fast_non_ec_config(),
    )
    .await;

    let dst_base = temp.path().join("dst.era");
    fs::write(&dst_base, b"existing target").unwrap();

    // Without force, existing output must be preserved and rejected.
    let err = repack_archive_with_passwords_options(
        &src_base,
        &dst_base,
        &[PASSWORD],
        fast_non_ec_config(),
        &RepackOptions::new().force(false),
    )
    .await
    .expect_err("repack_archive_with_passwords_options must refuse overwrite without force");
    assert!(
        matches!(
            err,
            EraError::InvalidConfig(ref m) if m.contains("refusing to overwrite")
        ),
        "unexpected error for force=false: {err:?}"
    );
    assert_eq!(fs::read(&dst_base).unwrap(), b"existing target");

    // With force=true and insufficient budget, output is rejected and target remains intact.
    let err = repack_archive_with_passwords_options(
        &src_base,
        &dst_base,
        &[PASSWORD],
        fast_non_ec_config(),
        &RepackOptions::new().force(true).max_output_bytes(Some(8)),
    )
    .await
    .expect_err("repack_archive_with_passwords_options must enforce max_output_bytes");
    assert!(
        matches!(err, EraError::Security(ref m) if m.contains("budget")),
        "expected Security budget error, got {err:?}"
    );
    assert_eq!(fs::read(&dst_base).unwrap(), b"existing target");

    // With force=true and ample budget, convenience helper succeeds.
    let stats = repack_archive_with_passwords_options(
        &src_base,
        &dst_base,
        &[PASSWORD],
        fast_non_ec_config(),
        &RepackOptions::new()
            .force(true)
            .max_output_bytes(Some(1024 * 1024)),
    )
    .await
    .expect(
        "repack_archive_with_passwords_options with force=true and ample budget should succeed",
    );
    assert_eq!(stats.files_repacked, 1);

    let mut reader = ArchiveReader::open(&dst_base, PASSWORD)
        .await
        .expect("repacked archive should open");
    let out_dir = temp.path().join("out");
    reader
        .extract_all(&ExtractOptions::new(&out_dir))
        .await
        .unwrap();
    assert_eq!(
        fs::read(out_dir.join("payload.txt")).unwrap(),
        b"0123456789abcdef0123456789abcdef"
    );
}

#[tokio::test]
async fn r5_m33_repack_archive_from_reader_avoids_second_unlock() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    struct CountingPasswordProvider {
        password: String,
        unlock_calls: Arc<AtomicUsize>,
    }

    impl era_engine::auth::AuthProvider for CountingPasswordProvider {
        fn try_unlock(
            &self,
            slot: &era_engine::RecipientSlot,
        ) -> era_common::Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
            self.unlock_calls.fetch_add(1, Ordering::SeqCst);
            era_engine::auth::PasswordProvider::new(self.password.clone()).try_unlock(slot)
        }
    }

    let temp = TempDir::new().unwrap();
    let src_base = temp.path().join("src.era");
    create_archive(
        &src_base,
        "hello.txt",
        b"single open repack test",
        fast_non_ec_config(),
    )
    .await;

    let unlock_calls = Arc::new(AtomicUsize::new(0));
    let reader = ArchiveReader::open_with_providers(
        &src_base,
        vec![Box::new(CountingPasswordProvider {
            password: PASSWORD.to_string(),
            unlock_calls: Arc::clone(&unlock_calls),
        })],
    )
    .await
    .expect("source archive should open once");
    assert_eq!(unlock_calls.load(Ordering::SeqCst), 1);

    let dst_base = temp.path().join("dst_single_open.era");
    let writer_builder = ArchiveWriter::builder(&dst_base)
        .password("new-pass")
        .config(fast_non_ec_config())
        .enable_erasure(false);
    let stats =
        repack_archive_from_reader(reader, &dst_base, writer_builder, &RepackOptions::default())
            .await
            .expect("repack_archive_from_reader should succeed without re-opening");

    assert_eq!(stats.files_repacked, 1);
    assert_eq!(
        unlock_calls.load(Ordering::SeqCst),
        1,
        "repack_archive_from_reader must reuse opened reader without a second KDF/auth unlock"
    );

    let mut dst_reader = ArchiveReader::open(&dst_base, "new-pass")
        .await
        .expect("repacked archive should open with new password");
    let out_dir = temp.path().join("out");
    dst_reader
        .extract_all(&ExtractOptions::new(&out_dir))
        .await
        .unwrap();
    assert_eq!(
        fs::read(out_dir.join("hello.txt")).unwrap(),
        b"single open repack test"
    );
}
