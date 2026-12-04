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
        let reader = self.open_read(src).await?;
        let total = reader.size();
        let mut writer = self.create_exclusive(dst).await?;
        let mut offset = 0u64;
        while offset < total {
            let len = usize::try_from((total - offset).min(CHUNK as u64)).unwrap_or(CHUNK);
            let bytes = match reader.read_at(offset, len).await {
                Ok(b) => b,
                Err(err) => {
                    drop(writer);
                    let _ = self.delete(dst).await;
                    return Err(err);
                }
            };
            if bytes.is_empty() {
                break;
            }
            if let Err(err) = writer.append(&bytes).await {
                drop(writer);
                let _ = self.delete(dst).await;
                return Err(err);
            }
            offset += bytes.len() as u64;
        }
        if let Err(err) = writer.close().await {
            let _ = self.delete(dst).await;
            return Err(err);
        }
        Ok(())
    }

    /// Best-effort synchronous deletion used during `Drop` cleanup of uncommitted files.
    fn remove_sync_on_drop(&self, _path: &Path) {}
}
