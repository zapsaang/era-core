//! Local filesystem storage backend (async).
//!
//! Provides non-blocking I/O operations using tokio::fs.

use async_trait::async_trait;
use bytes::Bytes;
use era_common::{EraError, Result};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};

use crate::traits::{StorageBackend, StorageMetadata, StorageReader, StorageWriter};

static STAGED_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
fn apply_safe_open_flags(options: &mut OpenOptions) {
    // O_NOFOLLOW refuses symlink final components; O_NONBLOCK avoids blocking on
    // planted FIFOs before fstat validates that the opened node is a regular file.
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
}

#[cfg(not(unix))]
fn apply_safe_open_flags(_options: &mut OpenOptions) {}

fn map_open_error(err: std::io::Error, path: &Path) -> EraError {
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::ELOOP) {
        return EraError::PermissionDenied {
            path: path.to_path_buf(),
        };
    }
    EraError::Io(err)
}

async fn ensure_parent_dir(full_path: &Path) -> Result<()> {
    if let Some(parent) = full_path.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(EraError::Io)?;
        }
    }
    Ok(())
}

async fn reject_existing_non_regular(full_path: &Path) -> Result<()> {
    if let Ok(metadata) = tokio::fs::symlink_metadata(full_path).await {
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(EraError::PermissionDenied {
                path: full_path.to_path_buf(),
            });
        }
    }
    Ok(())
}

async fn verify_opened_regular_file(file: &File, full_path: &Path) -> Result<u64> {
    let metadata = file.metadata().await.map_err(EraError::Io)?;
    if !metadata.is_file() {
        return Err(EraError::PermissionDenied {
            path: full_path.to_path_buf(),
        });
    }
    Ok(metadata.len())
}

fn make_staged_path(target: &Path) -> Result<PathBuf> {
    use rand::RngCore;

    let file_name = target.file_name().ok_or_else(|| {
        EraError::InvalidConfig(format!(
            "staged replacement target has no file name: {}",
            target.display()
        ))
    })?;
    let seq = STAGED_COUNTER.fetch_add(1, Ordering::Relaxed);
    let rand_suffix = rand::rngs::OsRng.next_u64();
    let pid = std::process::id();
    let mut staged_name = OsString::from(".");
    staged_name.push(file_name);
    staged_name.push(format!(".era-tmp.{pid}.{seq}.{rand_suffix:016x}"));
    Ok(match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(staged_name),
        _ => PathBuf::from(staged_name),
    })
}

#[cfg(unix)]
async fn link_no_follow(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_src = CString::new(src.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "interior NUL in src path")
    })?;
    let c_dst = CString::new(dst.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "interior NUL in dst path")
    })?;

    tokio::task::spawn_blocking(move || {
        // SAFETY: `c_src` and `c_dst` are valid NUL-terminated CStrings alive for this
        // blocking call, `AT_FDCWD` resolves paths relative to cwd, and flag `0` forbids
        // following symlinks at either endpoint.
        let rc = unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                c_src.as_ptr(),
                libc::AT_FDCWD,
                c_dst.as_ptr(),
                0,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    })
    .await
    .map_err(std::io::Error::other)?
}

#[cfg(not(unix))]
async fn link_no_follow(src: &Path, dst: &Path) -> std::io::Result<()> {
    tokio::fs::hard_link(src, dst).await
}

/// Build the open options used by StorageBackend::create.
///
/// create() keeps its historical truncate-and-overwrite semantics for regular
/// files (volume rotation and crash-retry rely on it) while refusing symlinks
/// and non-regular files via O_NOFOLLOW | O_NONBLOCK.
fn create_open_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    apply_safe_open_flags(&mut options);
    options
}

/// Directory whose entry must be made durable after creating `path`.
///
/// `Path::parent` is not a usable answer on its own: a bare relative file name
/// such as `backup.era` has `Some("")` as its parent, and `File::open("")` fails
/// with ENOENT, which silently disabled the directory fsync for the most common
/// CLI invocation (`era create -o backup.era ...`). The parent of a bare name is
/// the current directory, and a path without any parent (e.g. `/`) is handled
/// through the same fallback so the helper never returns an unopenable path.
#[cfg(unix)]
fn parent_directory_for_fsync(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Best-effort fsync of the directory that holds a newly created storage object.
///
/// A power loss right after create() would otherwise be allowed to drop the new
/// directory entry even though create() returned success. Failure is logged, not
/// propagated: some platforms and filesystems reject directory fsync, and this is
/// a hardening measure on top of the writer's explicit sync()/close().
#[cfg(unix)]
async fn sync_parent_directory(path: &Path) {
    let parent = parent_directory_for_fsync(path);
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK);
    match options.open(parent).await {
        Ok(directory) => {
            if let Err(error) = directory.sync_all().await {
                tracing::warn!(
                    parent = %parent.display(),
                    %error,
                    "failed to fsync storage parent directory after mutation (best-effort)"
                );
            }
        }
        Err(error) => {
            tracing::warn!(
                parent = %parent.display(),
                %error,
                "failed to open storage parent directory for fsync (best-effort)"
            );
        }
    }
}

/// Directory fsync has no portable non-unix equivalent; do not warn about it.
#[cfg(not(unix))]
async fn sync_parent_directory(_path: &Path) {}

/// Local filesystem storage backend
#[derive(Debug, Clone)]
pub struct LocalStorageBackend {
    /// Base directory for storage
    base_path: PathBuf,
}

impl LocalStorageBackend {
    /// Create a new local storage backend
    pub fn new(base_path: impl Into<PathBuf>) -> Self {
        Self {
            base_path: base_path.into(),
        }
    }

    /// Resolve a path relative to the base directory
    fn resolve_path(&self, path: &Path) -> PathBuf {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.base_path.join(path)
        }
    }

    async fn snapshot_copy_fallback(
        &self,
        full_src: &Path,
        full_dst: &Path,
        dst: &Path,
    ) -> Result<()> {
        let mut reader_opts = OpenOptions::new();
        reader_opts.read(true);
        apply_safe_open_flags(&mut reader_opts);
        let src_file = reader_opts
            .open(full_src)
            .await
            .map_err(|e| map_open_error(e, full_src))?;
        let src_len = verify_opened_regular_file(&src_file, full_src).await?;

        // Declare cleanup guard before opening `writer` so `writer` always drops and
        // closes its OS handle before `StagedCleanupGuard` removes the temp file.
        let mut guard = StagedCleanupGuard(None);
        let (tmp_rel, mut writer) = {
            let mut last_err = None;
            let mut created = None;
            for _ in 0..16u8 {
                let candidate = make_staged_path(dst)?;
                match self.create_exclusive(&candidate).await {
                    Ok(w) => {
                        created = Some((candidate, w));
                        break;
                    }
                    Err(EraError::Io(ref e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        last_err = Some(EraError::Io(std::io::Error::new(
                            std::io::ErrorKind::AlreadyExists,
                            e.to_string(),
                        )));
                    }
                    Err(e @ EraError::PermissionDenied { .. }) => {
                        last_err = Some(e);
                    }
                    Err(e) => return Err(e),
                }
            }
            match created {
                Some(pair) => pair,
                None => {
                    return Err(last_err.unwrap_or_else(|| {
                        EraError::Io(std::io::Error::new(
                            std::io::ErrorKind::AlreadyExists,
                            "exhausted attempts creating rollback snapshot temp file",
                        ))
                    }));
                }
            }
        };

        let full_tmp = self.resolve_path(&tmp_rel);
        guard.0 = Some(full_tmp.clone());

        let mut src_reader = tokio::io::BufReader::new(src_file);
        let mut buf = vec![0u8; 256 * 1024];
        let mut copied = 0u64;
        loop {
            let n = tokio::io::AsyncReadExt::read(&mut src_reader, &mut buf)
                .await
                .map_err(EraError::Io)?;
            if n == 0 {
                break;
            }
            writer.append(&buf[..n]).await?;
            copied += n as u64;
        }
        if copied < src_len {
            return Err(EraError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("source file truncated during rollback copy ({copied}/{src_len})"),
            )));
        }
        writer.sync().await?;
        writer.close().await?;

        if tokio::fs::symlink_metadata(full_dst).await.is_ok() {
            return Err(EraError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("rollback snapshot already exists: {}", full_dst.display()),
            )));
        }

        match link_no_follow(&full_tmp, full_dst).await {
            Ok(()) => {
                sync_parent_directory(full_dst).await;
                if let Err(e) = tokio::fs::remove_file(&full_tmp).await {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        return Err(EraError::Io(e));
                    }
                }
                guard.disarm();
                sync_parent_directory(&full_tmp).await;
                Ok(())
            }
            Err(err) if is_hardlink_fallback_error(&err) => {
                if tokio::fs::symlink_metadata(full_dst).await.is_ok() {
                    return Err(EraError::Io(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!("rollback snapshot already exists: {}", full_dst.display()),
                    )));
                }
                self.rename_replace(&tmp_rel, dst).await?;
                guard.disarm();
                Ok(())
            }
            Err(err) => Err(EraError::Io(err)),
        }
    }
}

#[async_trait]
impl StorageBackend for LocalStorageBackend {
    type Writer = LocalStorageWriter;
    type Reader = LocalStorageReader;

    async fn create(&self, path: &Path) -> Result<Self::Writer> {
        let full_path = self.resolve_path(path);
        ensure_parent_dir(&full_path).await?;

        // Reject an explicit symlink or non-regular file before opening with truncate.
        reject_existing_non_regular(&full_path).await?;

        let options = create_open_options();
        let file = options
            .open(&full_path)
            .await
            .map_err(|err| map_open_error(err, &full_path))?;
        verify_opened_regular_file(&file, &full_path).await?;

        // Make the new directory entry durable before callers treat the volume as
        // created; failures are logged inside the helper (best-effort).
        sync_parent_directory(&full_path).await;

        Ok(LocalStorageWriter {
            file: Some(file),
            size: 0,
            staging: None,
        })
    }

    async fn create_exclusive(&self, path: &Path) -> Result<Self::Writer> {
        let full_path = self.resolve_path(path);
        ensure_parent_dir(&full_path).await?;
        reject_existing_non_regular(&full_path).await?;

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        apply_safe_open_flags(&mut options);

        let file = options
            .open(&full_path)
            .await
            .map_err(|err| map_open_error(err, &full_path))?;
        verify_opened_regular_file(&file, &full_path).await?;
        sync_parent_directory(&full_path).await;

        Ok(LocalStorageWriter {
            file: Some(file),
            size: 0,
            staging: None,
        })
    }

    async fn rename_replace(&self, from: &Path, to: &Path) -> Result<()> {
        let full_from = self.resolve_path(from);
        let full_to = self.resolve_path(to);
        ensure_parent_dir(&full_to).await?;

        let from_meta = tokio::fs::symlink_metadata(&full_from)
            .await
            .map_err(EraError::Io)?;
        if from_meta.file_type().is_symlink() || !from_meta.is_file() {
            return Err(EraError::PermissionDenied { path: full_from });
        }
        reject_existing_non_regular(&full_to).await?;

        tokio::fs::rename(&full_from, &full_to)
            .await
            .map_err(EraError::Io)?;
        sync_parent_directory(&full_to).await;
        if full_from.parent() != full_to.parent() {
            sync_parent_directory(&full_from).await;
        }
        Ok(())
    }

    async fn create_staged_replace(&self, target: &Path) -> Result<Self::Writer> {
        let full_target_path = self.resolve_path(target);
        ensure_parent_dir(&full_target_path).await?;
        reject_existing_non_regular(&full_target_path).await?;

        for attempt in 0..16u8 {
            let staged_rel = make_staged_path(target)?;
            match self.create_exclusive(&staged_rel).await {
                Ok(mut writer) => {
                    let full_staged_path = self.resolve_path(&staged_rel);
                    writer.staging = Some(LocalStagedTarget {
                        staged_path: staged_rel,
                        full_staged_path,
                        full_target_path,
                        committed: false,
                    });
                    return Ok(writer);
                }
                Err(EraError::Io(ref err))
                    if err.kind() == std::io::ErrorKind::AlreadyExists && attempt < 15 =>
                {
                    continue;
                }
                Err(EraError::PermissionDenied { .. }) if attempt < 15 => {
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
        Err(EraError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "exhausted attempts creating unique staged file",
        )))
    }

    async fn open_append(&self, path: &Path) -> Result<Self::Writer> {
        let full_path = self.resolve_path(path);

        // O_APPEND would override write_at's seek; append already seeks to the tracked end.
        let mut options = OpenOptions::new();
        options.write(true);
        apply_safe_open_flags(&mut options);
        let file = options
            .open(&full_path)
            .await
            .map_err(|err| map_open_error(err, &full_path))?;

        let size = verify_opened_regular_file(&file, &full_path).await?;

        Ok(LocalStorageWriter {
            file: Some(file),
            size,
            staging: None,
        })
    }

    async fn open_read(&self, path: &Path) -> Result<Self::Reader> {
        let full_path = self.resolve_path(path);

        let mut options = OpenOptions::new();
        options.read(true);
        apply_safe_open_flags(&mut options);
        let file = options
            .open(&full_path)
            .await
            .map_err(|err| map_open_error(err, &full_path))?;

        let size = verify_opened_regular_file(&file, &full_path).await?;
        let std_file = file.into_std().await;

        Ok(LocalStorageReader {
            file: wrap_reader_file(std_file),
            size,
        })
    }

    async fn exists(&self, path: &Path) -> bool {
        let full_path = self.resolve_path(path);
        matches!(
            tokio::fs::symlink_metadata(&full_path).await,
            Ok(meta) if meta.file_type().is_file()
        )
    }

    async fn delete(&self, path: &Path) -> Result<()> {
        let full_path = self.resolve_path(path);
        tokio::fs::remove_file(&full_path)
            .await
            .map_err(EraError::Io)?;
        sync_parent_directory(&full_path).await;
        Ok(())
    }

    async fn snapshot_for_rollback(&self, src: &Path, dst: &Path) -> Result<()> {
        let full_src = self.resolve_path(src);
        let full_dst = self.resolve_path(dst);

        let src_meta = tokio::fs::symlink_metadata(&full_src)
            .await
            .map_err(EraError::Io)?;
        if src_meta.file_type().is_symlink() || !src_meta.is_file() {
            return Err(EraError::PermissionDenied { path: full_src });
        }

        ensure_parent_dir(&full_dst).await?;
        if tokio::fs::symlink_metadata(&full_dst).await.is_ok() {
            return Err(EraError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("rollback snapshot already exists: {}", full_dst.display()),
            )));
        }

        match link_no_follow(&full_src, &full_dst).await {
            Ok(()) => {
                sync_parent_directory(&full_dst).await;
                Ok(())
            }
            Err(err) if is_hardlink_fallback_error(&err) => {
                self.snapshot_copy_fallback(&full_src, &full_dst, dst).await
            }
            Err(err) => Err(EraError::Io(err)),
        }
    }

    async fn stat(&self, path: &Path) -> Result<StorageMetadata> {
        let full_path = self.resolve_path(path);
        let metadata = tokio::fs::symlink_metadata(&full_path)
            .await
            .map_err(EraError::Io)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(EraError::PermissionDenied { path: full_path });
        }

        Ok(StorageMetadata {
            size: metadata.len(),
            created: metadata
                .created()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs()),
            modified: metadata
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs()),
        })
    }

    fn remove_sync_on_drop(&self, path: &Path) {
        let full_path = self.resolve_path(path);
        let _ = std::fs::remove_file(full_path);
    }
}

struct LocalStagedTarget {
    staged_path: PathBuf,
    full_staged_path: PathBuf,
    full_target_path: PathBuf,
    committed: bool,
}

struct StagedCleanupGuard(Option<PathBuf>);

impl StagedCleanupGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for StagedCleanupGuard {
    fn drop(&mut self) {
        if let Some(ref path) = self.0 {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Writer for local filesystem storage
pub struct LocalStorageWriter {
    file: Option<File>,
    size: u64,
    staging: Option<LocalStagedTarget>,
}

impl LocalStorageWriter {
    fn file_mut(&mut self) -> Result<&mut File> {
        self.file
            .as_mut()
            .ok_or_else(|| EraError::Io(std::io::Error::other("storage writer already closed")))
    }

    async fn write_all_at(&mut self, offset: u64, data: &[u8]) -> Result<u64> {
        if data.is_empty() {
            return Ok(offset);
        }
        let len_u64 = u64::try_from(data.len())
            .map_err(|_| EraError::InvalidFormat("write length exceeds u64".into()))?;
        let new_pos = offset
            .checked_add(len_u64)
            .ok_or_else(|| EraError::InvalidFormat("write offset overflow".into()))?;
        let file = self.file_mut()?;
        file.seek(std::io::SeekFrom::Start(offset))
            .await
            .map_err(EraError::Io)?;
        if let Err(err) = file.write_all(data).await {
            if let Ok(meta) = file.metadata().await {
                self.size = meta.len();
            }
            return Err(EraError::Io(err));
        }
        if new_pos > self.size {
            self.size = new_pos;
        }
        Ok(offset)
    }
}

impl Drop for LocalStorageWriter {
    fn drop(&mut self) {
        drop(self.file.take());
        if let Some(ref staged) = self.staging {
            if !staged.committed {
                let _ = std::fs::remove_file(&staged.full_staged_path);
            }
        }
    }
}

#[async_trait]
impl StorageWriter for LocalStorageWriter {
    async fn append(&mut self, data: &[u8]) -> Result<u64> {
        let offset = self.size;
        self.write_all_at(offset, data).await
    }

    async fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        self.write_all_at(offset, data).await.map(|_| ())
    }

    async fn sync(&mut self) -> Result<()> {
        self.file_mut()?.sync_all().await.map_err(EraError::Io)
    }

    async fn sync_data(&mut self) -> Result<()> {
        self.file_mut()?.sync_data().await.map_err(EraError::Io)
    }

    fn current_size(&self) -> u64 {
        self.size
    }

    async fn truncate(&mut self, size: u64) -> Result<()> {
        self.file_mut()?.set_len(size).await.map_err(EraError::Io)?;
        self.size = size;
        Ok(())
    }

    async fn close(mut self) -> Result<()> {
        let file = self
            .file
            .take()
            .ok_or_else(|| EraError::Io(std::io::Error::other("storage writer already closed")))?;
        let sync_res = file.sync_all().await.map_err(EraError::Io);
        drop(file);
        sync_res?;

        if let Some(mut staged) = self.staging.take() {
            staged.committed = true;
            // Guard ensures that async future cancellation between sync and rename
            // cleans up the uncommitted staged temporary file.
            let mut guard = StagedCleanupGuard(Some(staged.full_staged_path.clone()));
            reject_existing_non_regular(&staged.full_target_path).await?;
            tokio::fs::rename(&staged.full_staged_path, &staged.full_target_path)
                .await
                .map_err(EraError::Io)?;
            guard.disarm();
            sync_parent_directory(&staged.full_target_path).await;
            return Ok(());
        }
        Ok(())
    }

    async fn close_without_commit(mut self) -> Result<Option<PathBuf>> {
        let file = self
            .file
            .take()
            .ok_or_else(|| EraError::Io(std::io::Error::other("storage writer already closed")))?;
        let sync_res = file.sync_all().await.map_err(EraError::Io);
        drop(file);
        sync_res?;

        if let Some(mut staged) = self.staging.take() {
            staged.committed = true;
            return Ok(Some(staged.staged_path.clone()));
        }
        Ok(None)
    }

    fn staged_path(&self) -> Option<&Path> {
        self.staging.as_ref().map(|s| s.staged_path.as_path())
    }
}

fn is_hardlink_fallback_error(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    if matches!(
        err.raw_os_error(),
        Some(libc::EXDEV) | Some(libc::EPERM) | Some(libc::EOPNOTSUPP)
    ) {
        return true;
    }
    err.kind() == std::io::ErrorKind::Unsupported
}

#[cfg(any(unix, windows))]
type ReaderFileHandle = Arc<std::fs::File>;
#[cfg(not(any(unix, windows)))]
type ReaderFileHandle = Arc<parking_lot::Mutex<std::fs::File>>;

#[cfg(any(unix, windows))]
fn wrap_reader_file(file: std::fs::File) -> ReaderFileHandle {
    Arc::new(file)
}

#[cfg(not(any(unix, windows)))]
fn wrap_reader_file(file: std::fs::File) -> ReaderFileHandle {
    Arc::new(parking_lot::Mutex::new(file))
}

#[cfg(unix)]
fn file_len(file: &ReaderFileHandle) -> std::io::Result<u64> {
    file.metadata().map(|m| m.len())
}

#[cfg(windows)]
fn file_len(file: &ReaderFileHandle) -> std::io::Result<u64> {
    file.metadata().map(|m| m.len())
}

#[cfg(not(any(unix, windows)))]
fn file_len(file: &ReaderFileHandle) -> std::io::Result<u64> {
    file.lock().metadata().map(|m| m.len())
}

#[cfg(unix)]
fn read_exact_at_file(file: &ReaderFileHandle, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

#[cfg(windows)]
fn read_exact_at_file(file: &ReaderFileHandle, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    let mut read = 0usize;
    while read < buf.len() {
        let pos = offset.checked_add(read as u64).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "read_at offset overflow")
        })?;
        let n = file.seek_read(&mut buf[read..], pos)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "failed to fill whole buffer",
            ));
        }
        read += n;
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn read_exact_at_file(file: &ReaderFileHandle, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    use std::io::{Read, Seek};
    let mut guard = file.lock();
    guard.seek(std::io::SeekFrom::Start(offset))?;
    guard.read_exact(buf)
}

/// Reader for local filesystem storage
pub struct LocalStorageReader {
    file: ReaderFileHandle,
    size: u64,
}

#[async_trait]
impl StorageReader for LocalStorageReader {
    async fn read_at(&self, offset: u64, len: usize) -> Result<Bytes> {
        if len == 0 {
            return Ok(Bytes::new());
        }
        let len_u64 = u64::try_from(len)
            .map_err(|_| EraError::InvalidFormat("read_at length exceeds u64".into()))?;
        let snap_size = self.size;
        let file = Arc::clone(&self.file);
        tokio::task::spawn_blocking(move || {
            if offset
                .checked_add(len_u64)
                .is_none_or(|end| end > snap_size)
            {
                let actual_size = file_len(&file)?;
                if offset
                    .checked_add(len_u64)
                    .is_none_or(|end| end > actual_size)
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "read_at past EOF",
                    ));
                }
            }
            let mut buffer = vec![0u8; len];
            read_exact_at_file(&file, &mut buffer, offset)?;
            Ok(Bytes::from(buffer))
        })
        .await
        .map_err(|err| EraError::AsyncError(format!("read_at task join error: {err}")))?
        .map_err(EraError::Io)
    }

    async fn read_all_from(&self, offset: u64) -> Result<Bytes> {
        // At or past EOF there is nothing left to read; return an empty buffer
        // instead of underflowing size - offset (debug panic / release capacity
        // overflow in the old code).
        if offset >= self.size {
            return Ok(Bytes::new());
        }
        let len = usize::try_from(self.size - offset)
            .map_err(|_| EraError::InvalidFormat("read_all_from length exceeds usize".into()))?;
        self.read_at(offset, len).await
    }

    fn size(&self) -> u64 {
        self.size
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_local_storage_create_and_write() {
        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());

        let mut writer = backend.create(Path::new("test.dat")).await.unwrap();

        let data = b"Hello, async world!";
        let offset = writer.append(data).await.unwrap();

        assert_eq!(offset, 0);
        assert_eq!(writer.current_size(), data.len() as u64);

        writer.sync().await.unwrap();
        writer.close().await.unwrap();
    }

    #[tokio::test]
    async fn test_local_storage_read() {
        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());

        // Write data
        let mut writer = backend.create(Path::new("test.dat")).await.unwrap();
        let data = b"Hello, async world!";
        writer.append(data).await.unwrap();
        writer.close().await.unwrap();

        // Read data
        let reader = backend.open_read(Path::new("test.dat")).await.unwrap();
        let read_data = reader.read_all_from(0).await.unwrap();

        assert_eq!(read_data.as_ref(), data);
    }

    #[tokio::test]
    async fn test_local_storage_write_at() {
        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());

        let mut writer = backend.create(Path::new("test.dat")).await.unwrap();

        writer.append(b"0000000000").await.unwrap();
        writer.write_at(5, b"HELLO").await.unwrap();
        writer.close().await.unwrap();

        let reader = backend.open_read(Path::new("test.dat")).await.unwrap();
        let data = reader.read_all_from(0).await.unwrap();

        assert_eq!(data.as_ref(), b"00000HELLO");
    }

    #[tokio::test]
    async fn test_local_storage_open_append_write_at_then_append() {
        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());
        let path = Path::new("test.dat");

        let mut writer = backend.create(path).await.unwrap();
        writer.append(b"0123456789").await.unwrap();
        writer.close().await.unwrap();

        let mut writer = backend.open_append(path).await.unwrap();
        writer.write_at(2, b"abc").await.unwrap();
        let offset = writer.append(b"XYZ").await.unwrap();
        assert_eq!(offset, 10);
        assert_eq!(writer.current_size(), 13);
        writer.close().await.unwrap();

        let reader = backend.open_read(path).await.unwrap();
        assert_eq!(reader.size(), 13);
        assert_eq!(
            reader.read_all_from(0).await.unwrap().as_ref(),
            b"01abc56789XYZ"
        );
    }

    #[tokio::test]
    async fn test_local_storage_truncate() {
        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());

        let mut writer = backend.create(Path::new("test.dat")).await.unwrap();
        writer.append(b"0123456789").await.unwrap();
        writer.truncate(5).await.unwrap();
        writer.close().await.unwrap();

        let reader = backend.open_read(Path::new("test.dat")).await.unwrap();
        assert_eq!(reader.size(), 5);
    }

    #[tokio::test]
    async fn test_local_storage_exists() {
        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());

        assert!(!backend.exists(Path::new("nonexistent.dat")).await);

        let writer = backend.create(Path::new("test.dat")).await.unwrap();
        writer.close().await.unwrap();

        assert!(backend.exists(Path::new("test.dat")).await);
    }

    #[cfg(unix)]
    #[test]
    fn parent_directory_for_fsync_normalizes_empty_and_missing_parents() {
        // R2-STOR-01: the parent of a bare relative file name is the current
        // directory, not the empty path (File::open("") is ENOENT).
        assert_eq!(
            parent_directory_for_fsync(Path::new("backup.era")),
            Path::new(".")
        );
        assert_eq!(
            parent_directory_for_fsync(Path::new("./backup.era")),
            Path::new(".")
        );
        assert_eq!(
            parent_directory_for_fsync(Path::new("out/backup.era")),
            Path::new("out")
        );
        assert_eq!(
            parent_directory_for_fsync(Path::new("/tmp/backup.era")),
            Path::new("/tmp")
        );
        // A path with no parent at all still maps to an openable directory.
        assert_eq!(parent_directory_for_fsync(Path::new("/")), Path::new("."));
    }

    #[tokio::test]
    async fn test_local_storage_delete() {
        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());

        let writer = backend.create(Path::new("test.dat")).await.unwrap();
        writer.close().await.unwrap();

        assert!(backend.exists(Path::new("test.dat")).await);

        backend.delete(Path::new("test.dat")).await.unwrap();

        assert!(!backend.exists(Path::new("test.dat")).await);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exists_returns_false_for_symlink_to_regular_file() {
        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());

        let writer = backend.create(Path::new("real.dat")).await.unwrap();
        writer.close().await.unwrap();

        let link_path = temp_dir.path().join("link.dat");
        std::os::unix::fs::symlink(temp_dir.path().join("real.dat"), &link_path).unwrap();

        assert!(
            !backend.exists(Path::new("link.dat")).await,
            "StorageBackend::exists must reject symlinks consistently with stat/open_read"
        );
    }

    #[tokio::test]
    async fn cancel_staged_close_mid_flight_removes_temp_file() {
        use std::future::Future;
        use std::pin::Pin;
        use std::task::{Context, Poll, Waker};

        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());
        let mut writer = backend
            .create_staged_replace(Path::new("target.dat"))
            .await
            .unwrap();
        writer.append(b"partial-staged-payload").await.unwrap();
        let staged_rel = writer.staged_path().unwrap().to_path_buf();
        assert!(temp_dir.path().join(&staged_rel).exists());

        // Drive close() across polls until Pending, then cancel (drop) the future
        // right before completion — must not leak the `.era-tmp` file when poll yields.
        let mut fut = Box::pin(writer.close());
        let mut cx = Context::from_waker(Waker::noop());
        let poll1 = Pin::as_mut(&mut fut).poll(&mut cx);
        if matches!(poll1, Poll::Pending) {
            drop(fut);
            assert!(
                !temp_dir.path().join(&staged_rel).exists(),
                "cancelling close() must delete the uncommitted staged temp file"
            );
        }
    }

    #[tokio::test]
    async fn snapshot_for_rollback_preserves_independent_copy_across_rename_replace() {
        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());

        let live = Path::new("vol.era");
        let rollback = Path::new("vol.era.era-rollback");
        let staged = Path::new("vol.era.staged");

        let mut w = backend.create(live).await.unwrap();
        w.append(b"original-volume-bytes").await.unwrap();
        w.sync_data().await.unwrap();
        w.close().await.unwrap();

        backend.snapshot_for_rollback(live, rollback).await.unwrap();
        assert!(backend.exists(rollback).await);

        let mut sw = backend.create(staged).await.unwrap();
        sw.append(b"new-replaced-bytes").await.unwrap();
        sw.close().await.unwrap();
        backend.rename_replace(staged, live).await.unwrap();

        let rb_data = backend
            .open_read(rollback)
            .await
            .unwrap()
            .read_all_from(0)
            .await
            .unwrap();
        assert_eq!(rb_data.as_ref(), b"original-volume-bytes");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn create_staged_replace_ignores_predictable_legacy_symlink_and_empty_write_preserves_size(
    ) {
        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());

        let seq = STAGED_COUNTER.load(Ordering::Relaxed);
        let pid = std::process::id();
        let planted = temp_dir
            .path()
            .join(format!(".target.era.era-tmp.{pid}.{seq}"));
        std::os::unix::fs::symlink(temp_dir.path().join("victim.dat"), &planted).unwrap();

        let mut writer = backend
            .create_staged_replace(Path::new("target.era"))
            .await
            .expect(
                "create_staged_replace must use randomized path immune to predictable symlinks",
            );
        assert!(
            std::fs::symlink_metadata(&planted).is_ok(),
            "predictable symlink must remain untouched"
        );
        writer.write_at(1000, &[]).await.unwrap();
        assert_eq!(
            writer.current_size(),
            0,
            "empty write_at(1000, &[]) must not inflate current_size()"
        );
        writer.close().await.unwrap();
    }

    #[tokio::test]
    async fn local_snapshot_copy_fallback_is_atomic_on_cancel_and_preserves_existing_dst() {
        use std::future::Future;
        use std::pin::Pin;
        use std::task::{Context, Poll, Waker};

        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());
        let src = Path::new("src.era");
        let dst = Path::new("dst.era");

        let mut w = backend.create(src).await.unwrap();
        let payload = vec![0x5Au8; 1024 * 1024];
        w.append(&payload).await.unwrap();
        w.close().await.unwrap();

        let full_src = temp_dir.path().join(src);
        let full_dst = temp_dir.path().join(dst);

        // Cancel mid-flight: if Pending, must leave neither dst nor temp file behind.
        {
            let mut fut = Box::pin(backend.snapshot_copy_fallback(&full_src, &full_dst, dst));
            let mut cx = Context::from_waker(Waker::noop());
            if matches!(Pin::as_mut(&mut fut).poll(&mut cx), Poll::Pending) {
                drop(fut);
                let entries: Vec<_> = std::fs::read_dir(temp_dir.path())
                    .unwrap()
                    .filter_map(|e| e.ok())
                    .map(|e| e.file_name())
                    .collect();
                assert_eq!(entries, vec![std::ffi::OsString::from("src.era")]);
            }
        }

        // Full completion creates exact copy and deletes temp file.
        backend
            .snapshot_copy_fallback(&full_src, &full_dst, dst)
            .await
            .unwrap();
        assert_eq!(std::fs::read(&full_dst).unwrap(), payload);
        let entries: Vec<_> = std::fs::read_dir(temp_dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(entries.len(), 2);

        // Existing dst must return AlreadyExists.
        let err = backend
            .snapshot_copy_fallback(&full_src, &full_dst, dst)
            .await
            .expect_err("existing dst must fail with AlreadyExists");
        assert!(matches!(
            err,
            EraError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::AlreadyExists
        ));
    }
}
