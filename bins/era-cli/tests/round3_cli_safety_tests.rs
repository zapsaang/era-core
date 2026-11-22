//! Round-3 CLI safety regression tests.
//!
//! Covers independent-audit findings:
//! - empty password silently produced an unprotected archive;
//! - `--packing-k` accepted absurd values and aborted with SIGABRT;
//! - `create` silently replaced an existing archive in place (no backup,
//!   prompt or atomic replace).

mod common;

use common::{create_test_file, era_binary_path};
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::TempDir;

const PASSWORD: &str = "round3-cli-safety-password";

fn run_era(args: &[&str]) -> Output {
    Command::new(era_binary_path())
        .args(args)
        .output()
        .expect("failed to launch era binary")
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

fn create_archive(src: &Path, archive: &Path, extra: &[&str]) -> Output {
    let mut args = vec![
        "create",
        src.to_str().unwrap(),
        "--output",
        archive.to_str().unwrap(),
        "--password",
        PASSWORD,
    ];
    args.extend_from_slice(extra);
    run_era(&args)
}

fn extract_archive(archive: &Path, out_dir: &Path) -> Output {
    fs::create_dir_all(out_dir).unwrap();
    run_era(&[
        "extract",
        "--input",
        archive.to_str().unwrap(),
        "--output",
        out_dir.to_str().unwrap(),
        "--password",
        PASSWORD,
    ])
}

#[test]
fn create_rejects_empty_password() {
    let temp = TempDir::new().unwrap();
    let src = create_test_file(temp.path(), "input.bin", b"data");
    let archive = temp.path().join("empty-password.era");

    let output = Command::new(era_binary_path())
        .args([
            "create",
            src.to_str().unwrap(),
            "--output",
            archive.to_str().unwrap(),
            "--password",
            "",
        ])
        .output()
        .expect("failed to launch era binary");

    assert!(!output.status.success(), "empty password must be rejected");
    assert!(
        stderr_of(&output).contains("empty"),
        "error must explain the empty password, got: {}",
        stderr_of(&output)
    );
    assert!(
        !archive.exists(),
        "no archive may be created for an empty password"
    );
}

#[test]
fn create_rejects_out_of_range_packing_k_without_aborting() {
    let temp = TempDir::new().unwrap();
    let src = create_test_file(temp.path(), "input.bin", b"data");
    let archive = temp.path().join("huge-k.era");

    let output = create_archive(&src, &archive, &["--packing-k", "1000000000000000"]);

    assert!(!output.status.success(), "huge k-factor must be rejected");
    assert!(
        output.status.code().is_some(),
        "the process must exit cleanly, not die from an allocation abort: {output:?}"
    );
    assert!(
        stderr_of(&output).contains("k-factor"),
        "error must mention the k-factor bound, got: {}",
        stderr_of(&output)
    );
    assert!(!archive.exists(), "rejected create must not create volumes");
}

#[test]
fn create_refuses_to_overwrite_existing_archive_without_force() {
    let temp = TempDir::new().unwrap();
    let src = create_test_file(temp.path(), "data.bin", b"original-content");
    let archive = temp.path().join("existing.era");

    let first = create_archive(&src, &archive, &[]);
    assert!(
        first.status.success(),
        "initial create failed: {}",
        stderr_of(&first)
    );

    let replacement = create_test_file(temp.path(), "replacement.bin", b"new-content");
    let second = create_archive(&replacement, &archive, &[]);
    assert!(
        !second.status.success(),
        "second create over an existing archive must be refused"
    );
    assert!(
        stderr_of(&second).contains("already exists"),
        "error must explain the refusal, got: {}",
        stderr_of(&second)
    );

    // The original archive must still be intact and extractable with its data.
    let out = temp.path().join("out-original");
    let extracted = extract_archive(&archive, &out);
    assert!(
        extracted.status.success(),
        "original archive must remain readable: {}",
        stderr_of(&extracted)
    );
    assert_eq!(
        fs::read(out.join("data.bin")).unwrap(),
        b"original-content",
        "original archive content must be untouched"
    );
    assert!(
        !out.join("replacement.bin").exists(),
        "refused create must not leak replacement data into the archive"
    );
}

#[test]
fn create_force_replaces_existing_archive() {
    let temp = TempDir::new().unwrap();
    let src = create_test_file(temp.path(), "data.bin", b"original-content");
    let archive = temp.path().join("forced.era");
    assert!(create_archive(&src, &archive, &[]).status.success());

    let replacement = create_test_file(temp.path(), "replacement.bin", b"new-content");
    let forced = create_archive(&replacement, &archive, &["--force"]);
    assert!(
        forced.status.success(),
        "--force create failed: {}",
        stderr_of(&forced)
    );

    let out = temp.path().join("out-forced");
    assert!(extract_archive(&archive, &out).status.success());
    assert_eq!(
        fs::read(out.join("replacement.bin")).unwrap(),
        b"new-content"
    );
}
