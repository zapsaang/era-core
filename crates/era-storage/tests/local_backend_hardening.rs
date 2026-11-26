//! Regression tests for LL-06 (symlink-safe local `create`) and LL-07
//! (`read_all_from` past EOF must not underflow).
//!
//! LL-06: `LocalStorageBackend::create` used a truncating `File::create`, which
//! follows symlinks. A symlink planted in the storage directory would redirect
//! the truncating open to an arbitrary file. The backend must refuse symlink
//! final components while keeping the historical overwrite-of-regular-file
//! semantics (volume rotation and crash-retry rely on it).
//!
//! LL-07: `read_all_from(offset)` with `offset > size` underflowed `size - offset`;
//! in release builds it then attempted a huge allocation. It must return an
//! empty buffer instead.

use era_storage::{LocalStorageBackend, StorageBackend, StorageReader, StorageWriter};
use std::path::Path;
use tempfile::TempDir;

#[cfg(unix)]
#[tokio::test]
async fn create_refuses_symlink_target() {
    use std::os::unix::fs::symlink;

    let temp_dir = TempDir::new().expect("temp dir");
    let backend = LocalStorageBackend::new(temp_dir.path());
    let victim = temp_dir.path().join("victim.txt");
    std::fs::write(&victim, b"do not truncate me").expect("write victim");
    let link = temp_dir.path().join("archive.era");
    symlink(&victim, &link).expect("create symlink");

    let result = backend.create(Path::new("archive.era")).await;
    assert!(
        result.is_err(),
        "create must refuse to follow a symlink, but it succeeded"
    );
    assert_eq!(
        std::fs::read(&victim).expect("read victim"),
        b"do not truncate me",
        "create must not truncate the symlink target"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn create_refuses_dangling_symlink() {
    use std::os::unix::fs::symlink;

    let temp_dir = TempDir::new().expect("temp dir");
    let backend = LocalStorageBackend::new(temp_dir.path());
    let missing_target = temp_dir.path().join("outside-target.bin");
    let link = temp_dir.path().join("archive.era");
    symlink(&missing_target, &link).expect("create symlink");

    let result = backend.create(Path::new("archive.era")).await;
    assert!(
        result.is_err(),
        "create must refuse to follow a dangling symlink, but it succeeded"
    );
    assert!(
        !missing_target.exists(),
        "create must not materialise the symlink target"
    );
}

#[tokio::test]
async fn create_still_truncates_existing_regular_file() {
    let temp_dir = TempDir::new().expect("temp dir");
    let backend = LocalStorageBackend::new(temp_dir.path());
    let path = Path::new("volume.era");

    let mut writer = backend.create(path).await.expect("first create");
    writer.append(b"stale volume bytes").await.expect("append");
    writer.close().await.expect("close");

    let mut writer = backend.create(path).await.expect("overwrite create");
    assert_eq!(
        writer.current_size(),
        0,
        "create must truncate regular files"
    );
    writer.append(b"fresh").await.expect("append fresh");
    writer.close().await.expect("close");

    let reader = backend.open_read(path).await.expect("open read");
    assert_eq!(reader.size(), 5);
    assert_eq!(
        reader.read_all_from(0).await.expect("read").as_ref(),
        b"fresh"
    );
}

#[tokio::test]
async fn read_all_from_past_end_returns_empty() {
    let temp_dir = TempDir::new().expect("temp dir");
    let backend = LocalStorageBackend::new(temp_dir.path());
    let path = Path::new("small.dat");

    let mut writer = backend.create(path).await.expect("create");
    writer.append(b"12345").await.expect("append");
    writer.close().await.expect("close");

    let reader = backend.open_read(path).await.expect("open read");
    assert_eq!(reader.size(), 5);
    let bytes = reader
        .read_all_from(reader.size() + 1)
        .await
        .expect("read_all_from past EOF must not underflow");
    assert!(
        bytes.is_empty(),
        "read_all_from past EOF must return an empty buffer, got {} bytes",
        bytes.len()
    );
}

#[tokio::test]
async fn read_all_from_at_end_returns_empty() {
    let temp_dir = TempDir::new().expect("temp dir");
    let backend = LocalStorageBackend::new(temp_dir.path());
    let path = Path::new("small.dat");

    let mut writer = backend.create(path).await.expect("create");
    writer.append(b"12345").await.expect("append");
    writer.close().await.expect("close");

    let reader = backend.open_read(path).await.expect("open read");
    let bytes = reader
        .read_all_from(reader.size())
        .await
        .expect("read_all_from at EOF must succeed");
    assert!(bytes.is_empty());
}

#[tokio::test]
async fn concurrent_read_at_same_reader_is_offset_safe() {
    use std::sync::Arc;
    use tokio::sync::Barrier;

    let temp_dir = TempDir::new().expect("temp dir");
    let backend = LocalStorageBackend::new(temp_dir.path());
    let path = Path::new("concurrent_reads.bin");

    let chunk_size = 256usize;
    let num_tasks = 16usize;
    let total_size = chunk_size * num_tasks;
    let mut expected = vec![0u8; total_size];
    for (idx, byte) in expected.iter_mut().enumerate() {
        *byte = ((idx / chunk_size) as u8)
            .wrapping_mul(17)
            .wrapping_add((idx % 251) as u8);
    }

    let mut writer = backend.create(path).await.expect("create");
    writer.append(&expected).await.expect("append");
    writer.close().await.expect("close");

    let reader = Arc::new(backend.open_read(path).await.expect("open read"));
    for round in 0..40 {
        let barrier = Arc::new(Barrier::new(num_tasks));
        let mut handles = Vec::with_capacity(num_tasks);
        for task_id in 0..num_tasks {
            let slot = (task_id + round) % num_tasks;
            let offset = (slot * chunk_size) as u64;
            let r = Arc::clone(&reader);
            let bar = Arc::clone(&barrier);
            let want = expected[slot * chunk_size..(slot + 1) * chunk_size].to_vec();
            handles.push(tokio::spawn(async move {
                bar.wait().await;
                let got = r
                    .read_at(offset, chunk_size)
                    .await
                    .expect("concurrent read_at on shared reader must not fail");
                assert_eq!(
                    got.as_ref(),
                    want.as_slice(),
                    "concurrent read_at on shared reader corrupted offset at round {round}, slot {slot}"
                );
            }));
        }
        for handle in handles {
            handle.await.expect("join read_at task");
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn open_append_open_read_and_stat_refuse_symlink() {
    use std::os::unix::fs::symlink;

    let temp_dir = TempDir::new().expect("temp dir");
    let backend = LocalStorageBackend::new(temp_dir.path());
    let victim = temp_dir.path().join("victim.bin");
    std::fs::write(&victim, b"secret-target-bytes").expect("write victim");
    let link = temp_dir.path().join("archive.era");
    symlink(&victim, &link).expect("create symlink");

    assert!(
        backend.open_read(Path::new("archive.era")).await.is_err(),
        "open_read must refuse symlink targets"
    );
    assert!(
        backend.open_append(Path::new("archive.era")).await.is_err(),
        "open_append must refuse symlink targets"
    );
    assert!(
        backend.stat(Path::new("archive.era")).await.is_err(),
        "stat must refuse symlink targets"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn create_open_append_and_open_read_reject_fifo_without_blocking() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::time::Duration;

    let temp_dir = TempDir::new().expect("temp dir");
    let backend = LocalStorageBackend::new(temp_dir.path());
    let fifo_path = temp_dir.path().join("pipe.era");
    let c_path = CString::new(fifo_path.as_os_str().as_bytes()).expect("c_path");
    let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    assert_eq!(
        rc,
        0,
        "mkfifo failed: {:?}",
        std::io::Error::last_os_error()
    );

    let res_read = tokio::time::timeout(
        Duration::from_millis(300),
        backend.open_read(Path::new("pipe.era")),
    )
    .await
    .expect("open_read on FIFO must not block");
    assert!(res_read.is_err(), "open_read must reject FIFO");

    let res_append = tokio::time::timeout(
        Duration::from_millis(300),
        backend.open_append(Path::new("pipe.era")),
    )
    .await
    .expect("open_append on FIFO must not block");
    assert!(res_append.is_err(), "open_append must reject FIFO");

    let res_create = tokio::time::timeout(
        Duration::from_millis(300),
        backend.create(Path::new("pipe.era")),
    )
    .await
    .expect("create on FIFO must not block");
    assert!(res_create.is_err(), "create must reject FIFO");
}

#[tokio::test]
async fn create_exclusive_rename_replace_and_staged_replace_lifecycle() {
    let temp_dir = TempDir::new().expect("temp dir");
    let backend = LocalStorageBackend::new(temp_dir.path());
    let target = Path::new("archive.era");

    // create_exclusive creates fresh file and rejects existing file
    let mut w = backend.create_exclusive(target).await.expect("exclusive");
    w.append(b"original-payload").await.expect("append");
    w.close().await.expect("close");
    assert!(
        backend.create_exclusive(target).await.is_err(),
        "create_exclusive must fail when target exists"
    );

    // Dropping an uncommitted staged writer leaves target intact and cleans up temp file
    {
        let mut staged = backend
            .create_staged_replace(target)
            .await
            .expect("staged replace");
        staged.append(b"aborted-payload").await.expect("append");
        drop(staged);
    }
    let reader = backend.open_read(target).await.expect("open target");
    assert_eq!(
        reader.read_all_from(0).await.unwrap().as_ref(),
        b"original-payload"
    );
    let leftover_entries: Vec<_> = std::fs::read_dir(temp_dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        leftover_entries.len(),
        1,
        "dropped staged file leaked: {leftover_entries:?}"
    );

    // close_without_commit preserves staged file and lets rename_replace commit later
    let mut staged = backend
        .create_staged_replace(target)
        .await
        .expect("staged 2");
    staged.append(b"phase2-payload").await.expect("append");
    let staged_rel = staged
        .close_without_commit()
        .await
        .expect("close_without_commit")
        .expect("staged path returned");
    assert_eq!(
        backend
            .open_read(target)
            .await
            .unwrap()
            .read_all_from(0)
            .await
            .unwrap()
            .as_ref(),
        b"original-payload",
        "target must remain untouched until rename_replace"
    );
    backend
        .rename_replace(&staged_rel, target)
        .await
        .expect("rename_replace");
    assert_eq!(
        backend
            .open_read(target)
            .await
            .unwrap()
            .read_all_from(0)
            .await
            .unwrap()
            .as_ref(),
        b"phase2-payload"
    );

    // close() on create_staged_replace atomically commits directly
    let mut staged3 = backend
        .create_staged_replace(target)
        .await
        .expect("staged 3");
    staged3.append(b"direct-commit").await.expect("append");
    staged3.close().await.expect("commit");
    assert_eq!(
        backend
            .open_read(target)
            .await
            .unwrap()
            .read_all_from(0)
            .await
            .unwrap()
            .as_ref(),
        b"direct-commit"
    );
}
