mod common;

use common::{create_test_config, create_test_file, era_cmd};
use era_common::CompressionAlgorithm;
use era_engine::ArchiveReader;
use std::fs;
use tempfile::TempDir;

#[test]
fn r4_h18_create_force_stages_atomically_and_cleans_stale_tail_volumes() {
    let temp = TempDir::new().unwrap();
    let input_old = create_test_file(temp.path(), "old.bin", &vec![0x11; 64 * 1024]);
    let input_new = create_test_file(temp.path(), "new.bin", b"fresh small content");
    let archive = temp.path().join("replaced.era");

    // 1. Create a 6-volume EC archive first.
    era_cmd()
        .args([
            "create",
            input_old.to_str().unwrap(),
            "--output",
            archive.to_str().unwrap(),
            "--password",
            "pwd",
            "--erasure",
            "4:2",
            "--volumes",
            "6",
        ])
        .assert()
        .success();

    for seq in 1..6u16 {
        let sib = era_volume::volume_path(&archive, seq);
        assert!(
            sib.exists(),
            "expected initial volume {} to exist",
            sib.display()
        );
    }

    // 2. Replace with a 1-volume non-EC archive via --force.
    era_cmd()
        .args([
            "create",
            input_new.to_str().unwrap(),
            "--output",
            archive.to_str().unwrap(),
            "--password",
            "pwd",
            "--erasure",
            "none",
            "--force",
        ])
        .assert()
        .success();

    for seq in 1..6u16 {
        let sib = era_volume::volume_path(&archive, seq);
        assert!(
            !sib.exists(),
            "stale tail volume {} must be deleted after create --force shrinks volume count",
            sib.display()
        );
    }

    era_cmd()
        .args(["verify", archive.to_str().unwrap(), "--password", "pwd"])
        .assert()
        .success();

    let out_dir = temp.path().join("extracted");
    era_cmd()
        .args([
            "extract",
            "--input",
            archive.to_str().unwrap(),
            "--output",
            out_dir.to_str().unwrap(),
            "--password",
            "pwd",
        ])
        .assert()
        .success();
    assert_eq!(
        fs::read(out_dir.join("new.bin")).unwrap(),
        b"fresh small content"
    );

    // 3. Failure mid-create under --force must preserve the pre-existing archive completely intact.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let bad_dir = temp.path().join("bad_inputs");
        fs::create_dir_all(&bad_dir).unwrap();
        let target = create_test_file(&bad_dir, "real.txt", b"real");
        symlink(&target, bad_dir.join("forbidden_link")).unwrap();

        era_cmd()
            .args([
                "create",
                bad_dir.to_str().unwrap(),
                "--output",
                archive.to_str().unwrap(),
                "--password",
                "pwd",
                "--force",
            ])
            .assert()
            .failure();

        era_cmd()
            .args(["verify", archive.to_str().unwrap(), "--password", "pwd"])
            .assert()
            .success();

        // Also test a failure that happens AFTER writer.build() has opened the output writer
        // (unreadable file triggers failure during add_file_with_path when running non-root).
        let unreadable_dir = temp.path().join("unreadable_inputs");
        fs::create_dir_all(&unreadable_dir).unwrap();
        let unreadable_file = create_test_file(&unreadable_dir, "secret.bin", b"cannot read");
        fs::set_permissions(&unreadable_file, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::File::open(&unreadable_file).is_err() {
            era_cmd()
                .args([
                    "create",
                    unreadable_file.to_str().unwrap(),
                    "--output",
                    archive.to_str().unwrap(),
                    "--password",
                    "pwd",
                    "--force",
                ])
                .assert()
                .failure();

            era_cmd()
                .args(["verify", archive.to_str().unwrap(), "--password", "pwd"])
                .assert()
                .success();

            let verify_out = temp.path().join("verify_preserved");
            era_cmd()
                .args([
                    "extract",
                    "--input",
                    archive.to_str().unwrap(),
                    "--output",
                    verify_out.to_str().unwrap(),
                    "--password",
                    "pwd",
                ])
                .assert()
                .success();
            assert_eq!(
                fs::read(verify_out.join("new.bin")).unwrap(),
                b"fresh small content"
            );
        }
        let _ = fs::set_permissions(&unreadable_file, fs::Permissions::from_mode(0o644));
    }
}

#[test]
fn r4_h20_cli_repack_requires_force_supports_max_output_bytes_and_cleans_tail_volumes() {
    let temp = TempDir::new().unwrap();
    let src_in = create_test_file(temp.path(), "src.bin", &vec![0x3C; 64 * 1024]);
    let dst_in = create_test_file(temp.path(), "dst.txt", b"precious existing target");
    let src_era = temp.path().join("src.era");
    let dst_era = temp.path().join("dst.era");

    era_cmd()
        .args([
            "create",
            src_in.to_str().unwrap(),
            "-o",
            src_era.to_str().unwrap(),
            "-p",
            "pwd",
            "--erasure",
            "none",
        ])
        .assert()
        .success();

    // Pre-existing 6-volume EC destination archive.
    era_cmd()
        .args([
            "create",
            dst_in.to_str().unwrap(),
            "-o",
            dst_era.to_str().unwrap(),
            "-p",
            "pwd",
            "--erasure",
            "4:2",
            "--volumes",
            "6",
        ])
        .assert()
        .success();

    let before_v0 = fs::read(&dst_era).unwrap();
    let before_v5 = fs::read(era_volume::volume_path(&dst_era, 5)).unwrap();

    // 1. Refuses without --force.
    era_cmd()
        .args([
            "repack",
            "-i",
            src_era.to_str().unwrap(),
            "-o",
            dst_era.to_str().unwrap(),
            "-p",
            "pwd",
        ])
        .assert()
        .failure();
    assert_eq!(fs::read(&dst_era).unwrap(), before_v0);
    assert_eq!(
        fs::read(era_volume::volume_path(&dst_era, 5)).unwrap(),
        before_v5
    );

    // 2. Rejects extraction exceeding --max-output-bytes even under --force, preserving target.
    era_cmd()
        .args([
            "repack",
            "-i",
            src_era.to_str().unwrap(),
            "-o",
            dst_era.to_str().unwrap(),
            "-p",
            "pwd",
            "--force",
            "--max-output-bytes",
            "1024",
            "--erasure",
            "none",
        ])
        .assert()
        .failure();
    assert_eq!(fs::read(&dst_era).unwrap(), before_v0);
    assert_eq!(
        fs::read(era_volume::volume_path(&dst_era, 5)).unwrap(),
        before_v5
    );

    // 3. Succeeds with --force, replaces archive atomically, and deletes stale tail .001..005.
    era_cmd()
        .args([
            "repack",
            "-i",
            src_era.to_str().unwrap(),
            "-o",
            dst_era.to_str().unwrap(),
            "-p",
            "pwd",
            "--force",
            "--erasure",
            "none",
        ])
        .assert()
        .success();

    for seq in 1..6u16 {
        assert!(
            !era_volume::volume_path(&dst_era, seq).exists(),
            "stale tail volume .{seq:03} must be removed by repack --force"
        );
    }

    era_cmd()
        .args(["verify", dst_era.to_str().unwrap(), "-p", "pwd"])
        .assert()
        .success();
    let out = temp.path().join("repack_out");
    era_cmd()
        .args([
            "extract",
            "-i",
            dst_era.to_str().unwrap(),
            "-o",
            out.to_str().unwrap(),
            "-p",
            "pwd",
        ])
        .assert()
        .success();
    assert_eq!(
        fs::read(out.join("src.bin")).unwrap(),
        vec![0x3C; 64 * 1024]
    );
}

#[test]
fn r4_m42_create_config_conflicts_with_compact_and_level_overrides_none() {
    let temp = TempDir::new().unwrap();
    let input = create_test_file(temp.path(), "payload.bin", &vec![b'A'; 32 * 1024]);

    let none_cfg = create_test_config(
        temp.path(),
        "[compression]\nalgorithm = \"None\"\nlevel = 0\n",
    );
    let compact_conflict_out = temp.path().join("conflict.era");
    era_cmd()
        .args([
            "create",
            input.to_str().unwrap(),
            "-o",
            compact_conflict_out.to_str().unwrap(),
            "-C",
            none_cfg.to_str().unwrap(),
            "--compact",
            "-p",
            "pwd",
        ])
        .assert()
        .failure();
    assert!(!compact_conflict_out.exists());

    let level_override_out = temp.path().join("level_override.era");
    era_cmd()
        .args([
            "create",
            input.to_str().unwrap(),
            "-o",
            level_override_out.to_str().unwrap(),
            "-C",
            none_cfg.to_str().unwrap(),
            "--level",
            "6",
            "-p",
            "pwd",
        ])
        .assert()
        .success();

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let reader = ArchiveReader::open(&level_override_out, "pwd")
            .await
            .unwrap();
        assert_eq!(
            reader.header().config().compression.algorithm,
            CompressionAlgorithm::Zstd
        );
        assert_eq!(reader.header().config().compression.level, 6);
    });

    let lz4_cfg = create_test_config(
        temp.path(),
        "[compression]\nalgorithm = \"LZ4\"\nlevel = 1\n",
    );
    let lz4_out = temp.path().join("lz4_conflict.era");
    let lz4_assert = era_cmd()
        .args([
            "create",
            input.to_str().unwrap(),
            "-o",
            lz4_out.to_str().unwrap(),
            "-C",
            lz4_cfg.to_str().unwrap(),
            "--level",
            "6",
            "-p",
            "pwd",
        ])
        .assert()
        .failure();
    let lz4_stderr = String::from_utf8_lossy(&lz4_assert.get_output().stderr);
    assert!(
        lz4_stderr.contains("LZ4"),
        "expected LZ4 incompatibility message, got:\n{lz4_stderr}"
    );
    assert!(!lz4_out.exists());
}

#[test]
fn r4_l09_repair_help_documents_force_and_exit_code_2() {
    let output = era_cmd().args(["repair", "--help"]).output().unwrap();
    assert!(output.status.success());
    let help = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        help.contains("2") && help.contains("--force"),
        "repair --help must document exit code 2 and --force:\n{help}"
    );
    for line in help.lines() {
        if line.trim_start().starts_with("era repair") && line.contains("Apply repairs") {
            assert!(
                line.contains("--force"),
                "Apply repairs example must include --force: {line}"
            );
        }
    }
}

#[test]
fn r1_audit_repack_rejects_underpopulated_threshold_before_unlocking_source() {
    let temp = TempDir::new().unwrap();
    let key_base = temp.path().join("src_key");
    era_cmd()
        .args([
            "keygen",
            "--no-passphrase",
            "-f",
            key_base.to_str().unwrap(),
        ])
        .assert()
        .success();

    let non_archive = temp.path().join("not_an_archive.era");
    std::fs::write(&non_archive, b"definitely-not-a-valid-archive").unwrap();
    let out_archive = temp.path().join("out.era");

    // Passing -k with --threshold 2 --shares 2 and no --dest-* credentials leaves 0 threshold
    // destination credentials; repack must fail early on threshold validation BEFORE opening source.
    let assert = era_cmd()
        .args([
            "repack",
            "--input",
            non_archive.to_str().unwrap(),
            "--output",
            out_archive.to_str().unwrap(),
            "-k",
            key_base.to_str().unwrap(),
            "--threshold",
            "2",
            "--shares",
            "2",
        ])
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
    assert!(
        stderr.contains("Threshold") || stderr.contains("requires"),
        "expected early threshold validation error before reading archive, got:\n{stderr}"
    );
}
