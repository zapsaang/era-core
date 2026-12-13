//! Storage backend traits (async-only).

use async_trait::async_trait;
use bytes::Bytes;
use era_common::Result;
use std::path::{Path, PathBuf};

/// Metadata about a storage object
#[derive(Debug, Clone)]
pub struct StorageMetadata {
    /// Size in bytes
    pub size: u64,
    /// Creation time (Unix timestamp)
    pub created: Option<u64>,
    /// Modification time (Unix timestamp)
    pub modified: Option<u64>,
}

/// Writer for storage objects (async, non-blocking I/O)
// async_trait emits #[must_use] on Pin<Box<dyn Future>> trait methods (clippy::double_must_use on Rust 1.99+).
#[allow(clippy::double_must_use)]
#[async_trait]
pub trait StorageWriter: Send {
    /// Append data to the end of the storage object
    /// Returns the offset where the data was written
    async fn append(&mut self, data: &[u8]) -> Result<u64>;

    /// Write data at a specific offset
    async fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()>;

    /// Force data to be written to persistent storage (sync_all)
    async fn sync(&mut self) -> Result<()>;

    /// Force data to be written to persistent storage without metadata (fdatasync)
    /// More efficient than sync() when metadata changes are not critical.
    /// Default implementation falls back to sync().
    async fn sync_data(&mut self) -> Result<()> {
        self.sync().await
    }

    /// Get the current size of the storage object
    fn current_size(&self) -> u64;

    /// Return the temporary staged sibling path when backed by `create_staged_replace`.
    fn staged_path(&self) -> Option<&Path> {
        None
    }

    /// Truncate storage to a specific size
    async fn truncate(&mut self, size: u64) -> Result<()>;

    /// Close the writer
    async fn close(self) -> Result<()>;

    /// Close a writer after syncing without committing a staged replacement.
    ///
    /// Staged writers created via [`StorageBackend::create_staged_replace`] flush
    /// to disk, disarm drop deletion, and return `Some(staged_path)` so a caller
    /// can finish multi-file atomic commit via [`StorageBackend::rename_replace`].
    async fn close_without_commit(self) -> Result<Option<PathBuf>>
    where
        Self: Sized,
    {
        self.close().await?;
        Ok(None)
    }
}

/// Reader for storage objects (async, non-blocking I/O)
// async_trait emits #[must_use] on Pin<Box<dyn Future>> trait methods (clippy::double_must_use on Rust 1.99+).
#[allow(clippy::double_must_use)]
#[async_trait]
pub trait StorageReader: Send {
    /// Read data at the specified offset
    async fn read_at(&self, offset: u64, len: usize) -> Result<Bytes>;

    /// Read all remaining data from the specified offset
    async fn read_all_from(&self, offset: u64) -> Result<Bytes>;

    /// Get the total size of the storage object
    fn size(&self) -> u64;
}

/// Storage backend abstraction (async, non-blocking I/O)
// async_trait emits #[must_use] on Pin<Box<dyn Future>> trait methods (clippy::double_must_use on Rust 1.99+).
#[allow(clippy::double_must_use)]
#[async_trait]
pub trait StorageBackend: Send + Sync {
    /// The writer type for this backend
    type Writer: StorageWriter;
    /// The reader type for this backend
    type Reader: StorageReader;

    /// Create a new storage object
    async fn create(&self, path: &Path) -> Result<Self::Writer>;

    /// Create a new storage object exclusively (fails if it already exists)
    async fn create_exclusive(&self, path: &Path) -> Result<Self::Writer>;

    /// Atomically rename `from` to replace `to`
    async fn rename_replace(&self, from: &Path, to: &Path) -> Result<()>;

    /// Create a temporary sibling writer that atomically replaces `target` on `close()`
    async fn create_staged_replace(&self, target: &Path) -> Result<Self::Writer>;

    /// Open an existing storage object for appending
    async fn open_append(&self, path: &Path) -> Result<Self::Writer>;

    /// Open a storage object for reading
    async fn open_read(&self, path: &Path) -> Result<Self::Reader>;

    /// Check if a storage object exists
    async fn exists(&self, path: &Path) -> bool;

    /// Delete a storage object
    async fn delete(&self, path: &Path) -> Result<()>;

    /// Get metadata for a storage object
    async fn stat(&self, path: &Path) -> Result<StorageMetadata>;

    /// Create an independent durable snapshot of `src` at `dst` before an in-place overwrite.
    ///
    /// Local filesystems hardlink when possible (falling back to streaming copy across
    /// filesystems); the default implementation copies via `open_read` / `create_exclusive`.
    async fn snapshot_for_rollback(&self, src: &Path, dst: &Path) -> Result<()> {
        const CHUNK: usize = 1024 * 1024;
        struct SnapshotDropGuard<'a, B: StorageBackend + ?Sized> {
            backend: &'a B,
            path: Option<PathBuf>,
        }
        impl<B: StorageBackend + ?Sized> SnapshotDropGuard<'_, B> {
            fn disarm(&mut self) {
                self.path = None;
            }
        }
        impl<B: StorageBackend + ?Sized> Drop for SnapshotDropGuard<'_, B> {
            fn drop(&mut self) {
                if let Some(ref path) = self.path {
                    self.backend.remove_sync_on_drop(path);
                }
            }
        }

        let reader = self.open_read(src).await?;
        let total = reader.size();
        if self.exists(dst).await {
            return Err(era_common::EraError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("rollback snapshot already exists: {}", dst.display()),
            )));
        }

        let tmp_dst = {
            use rand::RngCore;
            let file_name = dst.file_name().ok_or_else(|| {
                era_common::EraError::InvalidConfig(format!(
                    "rollback snapshot destination has no file name: {}",
                    dst.display()
                ))
            })?;
            let rand_suffix = rand::rngs::OsRng.next_u64();
            let mut staged_name = std::ffi::OsString::from(".");
            staged_name.push(file_name);
            staged_name.push(format!(
                ".era-snap-tmp.{}.{rand_suffix:016x}",
                std::process::id()
            ));
            match dst.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent.join(staged_name),
                _ => PathBuf::from(staged_name),
            }
        };

        // Declare drop guard before opening `writer` so `writer` closes before delete on error.
        let mut guard = SnapshotDropGuard {
            backend: self,
            path: None,
        };
        let mut writer = self.create_exclusive(&tmp_dst).await?;
        guard.path = Some(tmp_dst.clone());

        let mut offset = 0u64;
        while offset < total {
            let len = usize::try_from((total - offset).min(CHUNK as u64)).unwrap_or(CHUNK);
            let bytes = reader.read_at(offset, len).await?;
            if bytes.is_empty() {
                drop(writer);
                return Err(era_common::EraError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!("unexpected EOF copying rollback snapshot at {offset}/{total} bytes"),
                )));
            }
            writer.append(&bytes).await?;
            offset += bytes.len() as u64;
        }
        writer.close().await?;
        if self.exists(dst).await {
            return Err(era_common::EraError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("rollback snapshot already exists: {}", dst.display()),
            )));
        }
        self.rename_replace(&tmp_dst, dst).await?;
        guard.disarm();
        Ok(())
    }

    /// Best-effort synchronous deletion used during `Drop` cleanup of uncommitted files.
    fn remove_sync_on_drop(&self, _path: &Path) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::{MemoryStorageBackend, MemoryStorageReader, MemoryStorageWriter};
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};

    struct FaultyReadBackend {
        inner: MemoryStorageBackend,
        return_empty_read: AtomicBool,
        pend_second_read: AtomicBool,
    }

    struct FaultyReader {
        inner: MemoryStorageReader,
        return_empty_read: bool,
        pend_second_read: bool,
        reads: std::sync::atomic::AtomicUsize,
    }

    #[async_trait]
    impl StorageReader for FaultyReader {
        async fn read_at(&self, offset: u64, len: usize) -> Result<Bytes> {
            let idx = self.reads.fetch_add(1, Ordering::SeqCst);
            if self.return_empty_read {
                return Ok(Bytes::new());
            }
            if self.pend_second_read && idx >= 1 {
                std::future::pending::<()>().await;
            }
            self.inner.read_at(offset, len).await
        }

        async fn read_all_from(&self, offset: u64) -> Result<Bytes> {
            self.inner.read_all_from(offset).await
        }

        fn size(&self) -> u64 {
            self.inner.size()
        }
    }

    #[async_trait]
    impl StorageBackend for FaultyReadBackend {
        type Writer = MemoryStorageWriter;
        type Reader = FaultyReader;

        async fn create(&self, path: &Path) -> Result<Self::Writer> {
            self.inner.create(path).await
        }

        async fn create_exclusive(&self, path: &Path) -> Result<Self::Writer> {
            self.inner.create_exclusive(path).await
        }

        async fn rename_replace(&self, from: &Path, to: &Path) -> Result<()> {
            self.inner.rename_replace(from, to).await
        }

        async fn create_staged_replace(&self, target: &Path) -> Result<Self::Writer> {
            self.inner.create_staged_replace(target).await
        }

        async fn open_append(&self, path: &Path) -> Result<Self::Writer> {
            self.inner.open_append(path).await
        }

        async fn open_read(&self, path: &Path) -> Result<Self::Reader> {
            Ok(FaultyReader {
                inner: self.inner.open_read(path).await?,
                return_empty_read: self.return_empty_read.load(Ordering::SeqCst),
                pend_second_read: self.pend_second_read.load(Ordering::SeqCst),
                reads: std::sync::atomic::AtomicUsize::new(0),
            })
        }

        async fn exists(&self, path: &Path) -> bool {
            self.inner.exists(path).await
        }

        async fn delete(&self, path: &Path) -> Result<()> {
            self.inner.delete(path).await
        }

        async fn stat(&self, path: &Path) -> Result<StorageMetadata> {
            self.inner.stat(path).await
        }

        fn remove_sync_on_drop(&self, path: &Path) {
            self.inner.remove_sync_on_drop(path);
        }
    }

    #[tokio::test]
    async fn trait_snapshot_for_rollback_rejects_short_read_and_cleans_up_on_cancel() {
        let mem = MemoryStorageBackend::new();
        let mut w = mem.create(Path::new("src.era")).await.unwrap();
        // >1 MiB so snapshot loop makes multiple read_at calls.
        w.append(&vec![0xAB; 1024 * 1024 + 64]).await.unwrap();
        w.close().await.unwrap();

        let backend = Arc::new(FaultyReadBackend {
            inner: mem.clone(),
            return_empty_read: AtomicBool::new(true),
            pend_second_read: AtomicBool::new(false),
        });
        let err = backend
            .snapshot_for_rollback(Path::new("src.era"), Path::new("dst_short.era"))
            .await
            .expect_err("short/empty read before total must return UnexpectedEof");
        assert!(
            matches!(err, era_common::EraError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::UnexpectedEof),
            "expected UnexpectedEof, got: {err:?}"
        );
        assert!(
            !mem.exists(Path::new("dst_short.era")).await,
            "failed short-read snapshot must leave no dst file"
        );

        backend.return_empty_read.store(false, Ordering::SeqCst);
        backend.pend_second_read.store(true, Ordering::SeqCst);
        let mut fut = Box::pin(
            backend.snapshot_for_rollback(Path::new("src.era"), Path::new("dst_cancel.era")),
        );
        let mut cx = Context::from_waker(Waker::noop());
        let poll = Pin::as_mut(&mut fut).poll(&mut cx);
        assert!(matches!(poll, Poll::Pending));
        drop(fut);
        assert_eq!(
            mem.list_paths().unwrap(),
            vec![PathBuf::from("src.era")],
            "cancelling snapshot_for_rollback must leave zero partial dst or temp files"
        );
    }
}
