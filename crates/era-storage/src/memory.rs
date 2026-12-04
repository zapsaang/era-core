//! In-memory storage backend for testing.

use async_trait::async_trait;
use bytes::Bytes;
use era_common::{EraError, Result};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crate::{StorageBackend, StorageMetadata, StorageReader, StorageWriter};

static MEMORY_STAGED_COUNTER: AtomicU64 = AtomicU64::new(0);

fn make_memory_staged_path(target: &Path) -> Result<PathBuf> {
    let file_name = target.file_name().ok_or_else(|| {
        EraError::InvalidConfig(format!(
            "staged replacement target has no file name: {}",
            target.display()
        ))
    })?;
    let seq = MEMORY_STAGED_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut staged_name = OsString::from(".");
    staged_name.push(file_name);
    staged_name.push(format!(".era-mem-tmp.{seq}"));
    Ok(match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(staged_name),
        _ => PathBuf::from(staged_name),
    })
}

/// Shared storage state
type StorageState = Arc<RwLock<HashMap<PathBuf, Vec<u8>>>>;

/// In-memory storage backend for testing
#[derive(Debug, Clone)]
pub struct MemoryStorageBackend {
    storage: StorageState,
}

impl Default for MemoryStorageBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryStorageBackend {
    /// Create a new in-memory storage backend
    pub fn new() -> Self {
        Self {
            storage: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Get all stored data (for testing)
    pub fn get_data(&self, path: &Path) -> Result<Option<Vec<u8>>> {
        Ok(self.storage.read().get(path).cloned())
    }

    /// List all stored paths (for testing)
    pub fn list_paths(&self) -> Result<Vec<PathBuf>> {
        Ok(self.storage.read().keys().cloned().collect())
    }
}

#[async_trait]
impl StorageBackend for MemoryStorageBackend {
    type Writer = MemoryStorageWriter;
    type Reader = MemoryStorageReader;

    async fn create(&self, path: &Path) -> Result<Self::Writer> {
        // Initialize with empty data
        self.storage.write().insert(path.to_path_buf(), Vec::new());

        Ok(MemoryStorageWriter {
            storage: self.storage.clone(),
            path: path.to_path_buf(),
            buffer: Vec::new(),
            staging: None,
        })
    }

    async fn create_exclusive(&self, path: &Path) -> Result<Self::Writer> {
        let mut guard = self.storage.write();
        if guard.contains_key(path) {
            return Err(EraError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("storage object already exists: {}", path.display()),
            )));
        }
        guard.insert(path.to_path_buf(), Vec::new());
        drop(guard);

        Ok(MemoryStorageWriter {
            storage: self.storage.clone(),
            path: path.to_path_buf(),
            buffer: Vec::new(),
            staging: None,
        })
    }

    async fn rename_replace(&self, from: &Path, to: &Path) -> Result<()> {
        let mut guard = self.storage.write();
        let data = guard.remove(from).ok_or_else(|| EraError::FileNotFound {
            path: from.to_path_buf(),
        })?;
        guard.insert(to.to_path_buf(), data);
        Ok(())
    }

    async fn create_staged_replace(&self, target: &Path) -> Result<Self::Writer> {
        for attempt in 0..16u8 {
            let staged_path = make_memory_staged_path(target)?;
            match self.create_exclusive(&staged_path).await {
                Ok(mut writer) => {
                    writer.staging = Some(MemoryStagedTarget {
                        staged_path,
                        target_path: target.to_path_buf(),
                        committed: false,
                    });
                    return Ok(writer);
                }
                Err(EraError::Io(ref err))
                    if err.kind() == std::io::ErrorKind::AlreadyExists && attempt < 15 =>
                {
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
        Err(EraError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "exhausted attempts creating unique staged memory object",
        )))
    }

    async fn open_append(&self, path: &Path) -> Result<Self::Writer> {
        let buffer =
            self.storage
                .read()
                .get(path)
                .cloned()
                .ok_or_else(|| EraError::FileNotFound {
                    path: path.to_path_buf(),
                })?;

        Ok(MemoryStorageWriter {
            storage: self.storage.clone(),
            path: path.to_path_buf(),
            buffer,
            staging: None,
        })
    }

    async fn open_read(&self, path: &Path) -> Result<Self::Reader> {
        let data =
            self.storage
                .read()
                .get(path)
                .cloned()
                .ok_or_else(|| EraError::FileNotFound {
                    path: path.to_path_buf(),
                })?;

        Ok(MemoryStorageReader {
            data: Bytes::from(data),
        })
    }

    async fn exists(&self, path: &Path) -> bool {
        self.storage.read().contains_key(path)
    }

    async fn delete(&self, path: &Path) -> Result<()> {
        self.storage
            .write()
            .remove(path)
            .ok_or_else(|| EraError::FileNotFound {
                path: path.to_path_buf(),
            })?;
        Ok(())
    }

    async fn stat(&self, path: &Path) -> Result<StorageMetadata> {
        let data =
            self.storage
                .read()
                .get(path)
                .cloned()
                .ok_or_else(|| EraError::FileNotFound {
                    path: path.to_path_buf(),
                })?;

        Ok(StorageMetadata {
            size: data.len() as u64,
            created: None,
            modified: None,
        })
    }

    fn remove_sync_on_drop(&self, path: &Path) {
        self.storage.write().remove(path);
    }

    async fn snapshot_for_rollback(&self, src: &Path, dst: &Path) -> Result<()> {
        let mut guard = self.storage.write();
        if guard.contains_key(dst) {
            return Err(EraError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("rollback snapshot already exists: {}", dst.display()),
            )));
        }
        let data = guard
            .get(src)
            .cloned()
            .ok_or_else(|| EraError::FileNotFound {
                path: src.to_path_buf(),
            })?;
        guard.insert(dst.to_path_buf(), data);
        Ok(())
    }
}

struct MemoryStagedTarget {
    staged_path: PathBuf,
    target_path: PathBuf,
    committed: bool,
}

/// In-memory storage writer
pub struct MemoryStorageWriter {
    storage: StorageState,
    path: PathBuf,
    buffer: Vec<u8>,
    staging: Option<MemoryStagedTarget>,
}

impl Drop for MemoryStorageWriter {
    fn drop(&mut self) {
        if let Some(ref staged) = self.staging {
            if !staged.committed {
                self.storage.write().remove(&staged.staged_path);
            }
        }
    }
}

#[async_trait]
impl StorageWriter for MemoryStorageWriter {
    async fn append(&mut self, data: &[u8]) -> Result<u64> {
        let offset = u64::try_from(self.buffer.len())
            .map_err(|_| EraError::InvalidFormat("buffer length exceeds u64".into()))?;
        self.buffer.extend_from_slice(data);
        // Immediately sync to shared storage
        self.storage
            .write()
            .insert(self.path.clone(), self.buffer.clone());
        Ok(offset)
    }

    async fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        let start = usize::try_from(offset)
            .map_err(|_| EraError::InvalidFormat("write_at offset exceeds usize".into()))?;
        let end = start
            .checked_add(data.len())
            .ok_or_else(|| EraError::InvalidFormat("write_at length overflow".into()))?;

        if start > self.buffer.len() {
            self.buffer.resize(start, 0);
        }

        if end > self.buffer.len() {
            self.buffer.resize(end, 0);
        }

        self.buffer[start..end].copy_from_slice(data);

        // Sync to shared storage
        self.storage
            .write()
            .insert(self.path.clone(), self.buffer.clone());
        Ok(())
    }

    async fn sync(&mut self) -> Result<()> {
        // Already synced on each write
        Ok(())
    }

    fn current_size(&self) -> u64 {
        self.buffer.len() as u64
    }

    async fn truncate(&mut self, size: u64) -> Result<()> {
        let new_len = usize::try_from(size)
            .map_err(|_| EraError::InvalidFormat("truncate size exceeds usize".into()))?;
        if new_len < self.buffer.len() {
            self.buffer.truncate(new_len);
        } else if new_len > self.buffer.len() {
            self.buffer.resize(new_len, 0);
        }

        self.storage
            .write()
            .insert(self.path.clone(), self.buffer.clone());
        Ok(())
    }

    async fn close(mut self) -> Result<()> {
        let buffer = std::mem::take(&mut self.buffer);
        if let Some(mut staged) = self.staging.take() {
            staged.committed = true;
            let mut guard = self.storage.write();
            if guard.remove(&staged.staged_path).is_none() {
                return Err(EraError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!(
                        "staged memory object missing on close: {}",
                        staged.staged_path.display()
                    ),
                )));
            }
            guard.insert(staged.target_path, buffer);
            return Ok(());
        }
        let mut guard = self.storage.write();
        if let Some(slot) = guard.get_mut(&self.path) {
            *slot = buffer;
        }
        Ok(())
    }

    async fn close_without_commit(mut self) -> Result<Option<PathBuf>> {
        let buffer = std::mem::take(&mut self.buffer);
        let mut guard = self.storage.write();
        if let Some(mut staged) = self.staging.take() {
            staged.committed = true;
            if let Some(slot) = guard.get_mut(&staged.staged_path) {
                *slot = buffer;
                return Ok(Some(staged.staged_path));
            }
            return Err(EraError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!(
                    "staged memory object missing on close_without_commit: {}",
                    staged.staged_path.display()
                ),
            )));
        }
        if let Some(slot) = guard.get_mut(&self.path) {
            *slot = buffer;
        }
        Ok(None)
    }

    fn staged_path(&self) -> Option<&Path> {
        self.staging.as_ref().map(|s| s.staged_path.as_path())
    }
}

/// In-memory storage reader
pub struct MemoryStorageReader {
    data: Bytes,
}

#[async_trait]
impl StorageReader for MemoryStorageReader {
    async fn read_at(&self, offset: u64, len: usize) -> Result<Bytes> {
        if len == 0 {
            return Ok(Bytes::new());
        }
        let start = usize::try_from(offset).map_err(|_| {
            EraError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "read_at past EOF",
            ))
        })?;
        let end = start.checked_add(len).ok_or_else(|| {
            EraError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "read_at overflow past EOF",
            ))
        })?;

        if end > self.data.len() {
            return Err(EraError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "read_at past EOF",
            )));
        }

        Ok(self.data.slice(start..end))
    }

    async fn read_all_from(&self, offset: u64) -> Result<Bytes> {
        let Ok(start) = usize::try_from(offset) else {
            return Ok(Bytes::new());
        };
        if start >= self.data.len() {
            return Ok(Bytes::new());
        }
        Ok(self.data.slice(start..))
    }

    fn size(&self) -> u64 {
        self.data.len() as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_memory_backend_create_and_read() {
        let backend = MemoryStorageBackend::new();
        let path = Path::new("test.dat");

        // Create and write
        let mut writer = backend.create(path).await.unwrap();
        writer.append(b"Hello, ").await.unwrap();
        writer.append(b"World!").await.unwrap();
        assert_eq!(writer.current_size(), 13);
        writer.close().await.unwrap();

        // Read back
        let reader = backend.open_read(path).await.unwrap();
        assert_eq!(reader.size(), 13);

        let data = reader.read_at(0, 7).await.unwrap();
        assert_eq!(&data[..], b"Hello, ");

        let data = reader.read_at(7, 6).await.unwrap();
        assert_eq!(&data[..], b"World!");

        let all = reader.read_all_from(0).await.unwrap();
        assert_eq!(&all[..], b"Hello, World!");
    }

    #[tokio::test]
    async fn test_memory_backend_exists_and_delete() {
        let backend = MemoryStorageBackend::new();
        let path = Path::new("test.dat");

        assert!(!backend.exists(path).await);

        let writer = backend.create(path).await.unwrap();
        writer.close().await.unwrap();

        assert!(backend.exists(path).await);

        backend.delete(path).await.unwrap();
        assert!(!backend.exists(path).await);
    }

    #[tokio::test]
    async fn test_memory_backend_open_append() {
        let backend = MemoryStorageBackend::new();
        let path = Path::new("test.dat");

        // Create initial content
        let mut writer = backend.create(path).await.unwrap();
        writer.append(b"First").await.unwrap();
        writer.close().await.unwrap();

        // Append more
        let mut writer = backend.open_append(path).await.unwrap();
        assert_eq!(writer.current_size(), 5);
        writer.append(b"Second").await.unwrap();
        writer.close().await.unwrap();

        // Verify
        let reader = backend.open_read(path).await.unwrap();
        let all = reader.read_all_from(0).await.unwrap();
        assert_eq!(&all[..], b"FirstSecond");
    }

    #[tokio::test]
    async fn test_memory_backend_stat() {
        let backend = MemoryStorageBackend::new();
        let path = Path::new("test.dat");

        let mut writer = backend.create(path).await.unwrap();
        writer.append(b"12345").await.unwrap();
        writer.close().await.unwrap();

        let stat = backend.stat(path).await.unwrap();
        assert_eq!(stat.size, 5);
    }

    #[tokio::test]
    async fn test_memory_backend_file_not_found() {
        let backend = MemoryStorageBackend::new();
        let path = Path::new("nonexistent.dat");

        let result = backend.open_read(path).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_memory_backend_bounds_eof_and_open_append_missing() {
        let backend = MemoryStorageBackend::new();
        assert!(
            backend.open_append(Path::new("missing.dat")).await.is_err(),
            "open_append on missing object must fail"
        );

        let path = Path::new("bounds.dat");
        let mut writer = backend.create(path).await.unwrap();
        writer.append(b"12345").await.unwrap();
        writer.close().await.unwrap();

        let reader = backend.open_read(path).await.unwrap();
        assert!(
            reader.read_at(u64::MAX, 16).await.is_err(),
            "read_at at u64::MAX must fail cleanly without overflow panic"
        );
        assert!(
            reader.read_at(5, 1).await.is_err(),
            "read_at past EOF must return UnexpectedEof error matching LocalStorageReader"
        );
        assert!(
            reader.read_at(2, 10).await.is_err(),
            "read_at spanning past EOF must return UnexpectedEof error"
        );
        assert!(
            reader.read_all_from(u64::MAX).await.unwrap().is_empty(),
            "read_all_from(u64::MAX) must return empty without panic"
        );

        // Staged replacement commit & abort
        {
            let mut aborted = backend.create_staged_replace(path).await.unwrap();
            aborted.append(b"bad").await.unwrap();
            drop(aborted);
        }
        assert_eq!(
            backend
                .open_read(path)
                .await
                .unwrap()
                .read_all_from(0)
                .await
                .unwrap()
                .as_ref(),
            b"12345"
        );
        let mut staged = backend.create_staged_replace(path).await.unwrap();
        staged.append(b"staged-new").await.unwrap();
        staged.close().await.unwrap();
        assert_eq!(
            backend
                .open_read(path)
                .await
                .unwrap()
                .read_all_from(0)
                .await
                .unwrap()
                .as_ref(),
            b"staged-new"
        );
    }

    #[tokio::test]
    async fn memory_close_fails_if_staged_deleted_and_never_resurrects_deleted_file() {
        let backend = MemoryStorageBackend::new();

        // Case A: staged file deleted before close() must fail with FileNotFound/NotFound
        let mut staged = backend
            .create_staged_replace(Path::new("staged_target.dat"))
            .await
            .unwrap();
        staged.append(b"payload").await.unwrap();
        let staged_path = staged.staged_path().unwrap().to_path_buf();
        backend.delete(&staged_path).await.unwrap();
        assert!(
            staged.close().await.is_err(),
            "closing a staged writer whose staged file was externally deleted must fail"
        );
        assert!(
            !backend.exists(Path::new("staged_target.dat")).await,
            "failed staged close must not create target file"
        );

        // Case B: non-staged file deleted while writer open must stay deleted on close()
        let path = Path::new("deleted_while_open.dat");
        let mut writer = backend.create(path).await.unwrap();
        writer.append(b"ephemeral").await.unwrap();
        backend.delete(path).await.unwrap();
        writer.close().await.unwrap();
        assert!(
            !backend.exists(path).await,
            "closing a non-staged writer must not resurrect an externally deleted file"
        );

        // Snapshot rollback in memory
        let live = Path::new("snap_src.dat");
        let snap = Path::new("snap_rb.dat");
        let mut w = backend.create(live).await.unwrap();
        w.append(b"before").await.unwrap();
        w.close().await.unwrap();
        backend.snapshot_for_rollback(live, snap).await.unwrap();
        let mut w2 = backend.create(live).await.unwrap();
        w2.append(b"after").await.unwrap();
        w2.close().await.unwrap();
        assert_eq!(
            backend
                .open_read(snap)
                .await
                .unwrap()
                .read_all_from(0)
                .await
                .unwrap()
                .as_ref(),
            b"before"
        );
    }
}
