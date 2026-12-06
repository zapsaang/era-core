mod common;

use common::{
    corrupt_archive_shard, create_ec_archive, create_test_config, create_test_file, era_cmd,
};
use era_common::ArchiveConfig;
use era_engine::ArchiveWriter;
use std::fs;
use tempfile::TempDir;

#[test]
fn r1_12_r3_024_repair_dry_run_exits_2_for_repairable_and_checkpoint_recovery() {
    let temp = TempDir::new().unwrap();
    let archive = create_ec_archive(&temp, "dry_run_exit", &vec![0xAB; 256 * 1024]);

    // 1. Healthy archive stays exit code 0.
    era_cmd()
        .args(["repair", archive.to_str().unwrap(), "--password", "pwd"])
        .assert()
        .code(0);

    // 2. Corrupted repairable archive without --force returns exit code 2 without anyhow Error banner.
    corrupt_archive_shard(&archive, 5000);
    let before = fs::read(&archive).unwrap();
    let dry_assert = era_cmd()
        .args(["repair", archive.to_str().unwrap(), "--password", "pwd"])
        .assert()
        .code(2);
    let dry_stderr = String::from_utf8_lossy(&dry_assert.get_output().stderr);
    assert!(
        !dry_stderr.contains("\nError:") && !dry_stderr.starts_with("Error:"),
        "dry-run pending repair must exit 2 cleanly without anyhow Error banner, got:\n{dry_stderr}"
    );
    assert_eq!(fs::read(&archive).unwrap(), before);

    // 3. Running with --force completes repair and exits 0.
    era_cmd()
        .args([
            "repair",
            archive.to_str().unwrap(),
            "--password",
            "pwd",
            "--force",
        ])
        .assert()
        .code(0);
    era_cmd()
        .args(["verify", archive.to_str().unwrap(), "--password", "pwd"])
        .assert()
        .code(0);

    // 4. Uncommitted durable checkpoint without --force returns exit code 2; --force exits 0.
    let ckpt_archive = temp.path().join("ckpt_pending.era");
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let mut cfg = ArchiveConfig {
            erasure: None,
            ..Default::default()
        };
        cfg.encryption.kdf_memory_cost = 1024;
        cfg.encryption.kdf_time_cost = 1;
        let mut writer = ArchiveWriter::builder(&ckpt_archive)
            .password("pwd")
            .config(cfg)
            .enable_erasure(false)
            .enable_checkpoint(true)
            .build()
            .await
            .unwrap();
        writer
            .add_bytes("partial.bin", &vec![0x55; 64 * 1024])
            .await
            .unwrap();
        writer.commit_checkpoint().await.unwrap();
    });

    era_cmd()
        .args([
            "repair",
            ckpt_archive.to_str().unwrap(),
            "--password",
            "pwd",
        ])
        .assert()
        .code(2);
    era_cmd()
        .args([
            "repair",
            ckpt_archive.to_str().unwrap(),
            "--password",
            "pwd",
            "--force",
        ])
        .assert()
        .code(0);

    // 5. Missing archive exits 1.
    let missing = temp.path().join("missing.era");
    era_cmd()
        .args(["repair", missing.to_str().unwrap(), "--password", "pwd"])
        .assert()
        .code(1);
}

#[cfg(unix)]
#[test]
fn r1_12_keygen_rejects_symlinks_and_enforces_0600_mode() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let temp = TempDir::new().unwrap();
    let victim_priv = temp.path().join("victim_priv.txt");
    fs::write(&victim_priv, b"precious private target").unwrap();

    // 1. Existing symlink at private key output must be refused even with --force.
    let link_priv = temp.path().join("link_key");
    symlink(&victim_priv, &link_priv).unwrap();
    era_cmd()
        .args([
            "keygen",
            "--no-passphrase",
            "--force",
            "-f",
            link_priv.to_str().unwrap(),
        ])
        .assert()
        .failure();
    assert_eq!(fs::read(&victim_priv).unwrap(), b"precious private target");

    // 2. Dangling symlink at private key output must be refused even with --force.
    let dangling_target = temp.path().join("dangling_priv_target");
    let dangling_link = temp.path().join("dangling_key");
    symlink(&dangling_target, &dangling_link).unwrap();
    era_cmd()
        .args([
            "keygen",
            "--no-passphrase",
            "--force",
            "-f",
            dangling_link.to_str().unwrap(),
        ])
        .assert()
        .failure();
    assert!(!dangling_target.exists());

    // 3. Symlink at <base>.pub must be refused even with --force and leave victim untouched.
    let victim_pub = temp.path().join("victim_pub.txt");
    fs::write(&victim_pub, b"precious public target").unwrap();
    let base_with_pub_link = temp.path().join("key_with_pub_link");
    let pub_link = temp.path().join("key_with_pub_link.pub");
    symlink(&victim_pub, &pub_link).unwrap();
    era_cmd()
        .args([
            "keygen",
            "--no-passphrase",
            "--force",
            "-f",
            base_with_pub_link.to_str().unwrap(),
        ])
        .assert()
        .failure();
    assert_eq!(fs::read(&victim_pub).unwrap(), b"precious public target");
    assert!(!base_with_pub_link.exists());

    // 4. Normal keygen writes private key with strict 0o600 permissions.
    let valid_key = temp.path().join("valid_key");
    era_cmd()
        .args([
            "keygen",
            "--no-passphrase",
            "-t",
            "x25519",
            "--allow-legacy-x25519",
            "-f",
            valid_key.to_str().unwrap(),
        ])
        .assert()
        .success();
    let mode = fs::metadata(&valid_key).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o600,
        "private key must have 0o600 mode, got {mode:o}"
    );
    assert!(temp.path().join("valid_key.pub").exists());
}

#[cfg(unix)]
#[test]
fn r1_12_create_rejects_symlink_output_even_with_force() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new().unwrap();
    let input = create_test_file(temp.path(), "payload.txt", b"secret create input");
    let victim = temp.path().join("victim.bin");
    fs::write(&victim, b"untouched victim").unwrap();

    // Symlink on primary output path, even with --force.
    let output_link = temp.path().join("archive_link.era");
    symlink(&victim, &output_link).unwrap();
    era_cmd()
        .args([
            "create",
            input.to_str().unwrap(),
            "--output",
            output_link.to_str().unwrap(),
            "--password",
            "pwd",
            "--force",
        ])
        .assert()
        .failure();
    assert_eq!(fs::read(&victim).unwrap(), b"untouched victim");

    // Dangling symlink on primary output path without --force must fail upfront without creating target.
    let dangling_target = temp.path().join("dangling_arc_target.era");
    let dangling_out = temp.path().join("dangling_arc.era");
    symlink(&dangling_target, &dangling_out).unwrap();
    era_cmd()
        .args([
            "create",
            input.to_str().unwrap(),
            "--output",
            dangling_out.to_str().unwrap(),
            "--password",
            "pwd",
        ])
        .assert()
        .failure();
    assert!(!dangling_target.exists());

    // Symlink on rotated sibling volume path (.era.001), even with --force.
    let base_out = temp.path().join("multi.era");
    let vol1_link = temp.path().join("multi.era.001");
    symlink(&victim, &vol1_link).unwrap();
    era_cmd()
        .args([
            "create",
            input.to_str().unwrap(),
            "--output",
            base_out.to_str().unwrap(),
            "--password",
            "pwd",
            "--erasure",
            "4:2",
            "--volumes",
            "2",
            "--force",
        ])
        .assert()
        .failure();
    assert_eq!(fs::read(&victim).unwrap(), b"untouched victim");
    assert!(
        !base_out.exists(),
        "symlink pre-check must fail before creating volume 0"
    );
}

#[test]
fn r1_12_repack_rejects_empty_dest_password_and_create_validates_config_toml() {
    let temp = TempDir::new().unwrap();
    let input = create_test_file(temp.path(), "data.txt", b"hello repack and config");
    let archive = temp.path().join("src.era");

    era_cmd()
        .args([
            "create",
            input.to_str().unwrap(),
            "--output",
            archive.to_str().unwrap(),
            "--password",
            "pwd",
        ])
        .assert()
        .success();

    // 1. Repack must reject empty --dest-password.
    let repacked = temp.path().join("dst.era");
    era_cmd()
        .args([
            "repack",
            "--input",
            archive.to_str().unwrap(),
            "--output",
            repacked.to_str().unwrap(),
            "--password",
            "pwd",
            "--dest-password",
            "",
        ])
        .assert()
        .failure();
    assert!(!repacked.exists());

    // 2. Create must reject invalid config TOML (e.g. Zstd with level 0) via ArchiveConfig::validate().
    let bad_cfg = create_test_config(
        temp.path(),
        "[compression]\nalgorithm = \"Zstd\"\nlevel = 0\n",
    );
    let bad_out = temp.path().join("bad_cfg.era");
    era_cmd()
        .args([
            "create",
            input.to_str().unwrap(),
            "--output",
            bad_out.to_str().unwrap(),
            "--config",
            bad_cfg.to_str().unwrap(),
            "--password",
            "pwd",
        ])
        .assert()
        .failure();
    assert!(!bad_out.exists());
}
