use async_trait::async_trait;
use bytes::Bytes;
use era_common::{ArchiveConfig, ArchiveId, BlockId, BlockType, EncryptedMacroBlock, Result};
use era_storage::{LocalStorageBackend, StorageBackend, StorageMetadata};
use era_volume::{SuperHeader, VolumePool, VolumePoolConfig, VolumeReader};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

// Mock Backend to simulate failures
#[derive(Clone)]
struct FaultyBackend {
    inner: LocalStorageBackend,
    fail_on_create: Arc<Mutex<HashSet<PathBuf>>>,
}

impl FaultyBackend {
    fn new(path: &Path) -> Self {
        Self {
            inner: LocalStorageBackend::new(path),
            fail_on_create: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    fn fail_on_create(&self, filename: &str) {
        self.fail_on_create
            .lock()
            .unwrap()
            .insert(PathBuf::from(filename));
    }
}

#[async_trait]
impl StorageBackend for FaultyBackend {
    type Writer = <LocalStorageBackend as StorageBackend>::Writer;
    type Reader = <LocalStorageBackend as StorageBackend>::Reader;

    async fn create(&self, path: &Path) -> Result<Self::Writer> {
        let should_fail = {
            let guard = self.fail_on_create.lock().unwrap();
            // Check if any registered failure path ends with the requested path
            guard.iter().any(|p| path.ends_with(p))
        };

        if should_fail {
            return Err(era_common::EraError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Simulated failure on create",
            )));
        }
        self.inner.create(path).await
    }

    async fn create_exclusive(&self, path: &Path) -> Result<Self::Writer> {
        let should_fail = {
            let guard = self.fail_on_create.lock().unwrap();
            guard.iter().any(|p| path.ends_with(p))
        };
        if should_fail {
            return Err(era_common::EraError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Simulated failure on create_exclusive",
            )));
        }
        self.inner.create_exclusive(path).await
    }

    async fn rename_replace(&self, from: &Path, to: &Path) -> Result<()> {
        let should_fail = {
            let guard = self.fail_on_create.lock().unwrap();
            guard.iter().any(|p| to.ends_with(p))
        };
        if should_fail {
            return Err(era_common::EraError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Simulated failure on rename_replace",
            )));
        }
        self.inner.rename_replace(from, to).await
    }

    async fn create_staged_replace(&self, target: &Path) -> Result<Self::Writer> {
        let should_fail = {
            let guard = self.fail_on_create.lock().unwrap();
            guard.iter().any(|p| target.ends_with(p))
        };
        if should_fail {
            return Err(era_common::EraError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Simulated failure on create_staged_replace",
            )));
        }
        self.inner.create_staged_replace(target).await
    }

    async fn open_append(&self, path: &Path) -> Result<Self::Writer> {
        self.inner.open_append(path).await
    }

    async fn open_read(&self, path: &Path) -> Result<Self::Reader> {
        self.inner.open_read(path).await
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

    async fn snapshot_for_rollback(&self, src: &Path, dst: &Path) -> Result<()> {
        self.inner.snapshot_for_rollback(src, dst).await
    }
}

#[tokio::test]
async fn test_atomicity_failure_recovery() {
    let temp_dir = TempDir::new().unwrap();
    let backend = FaultyBackend::new(temp_dir.path());
    let base_name = "failure_test";

    // Very small volume size
    let max_volume_size = 64 * 1024; // 64 KB

    let config = VolumePoolConfig::new(base_name, 1).with_max_size(max_volume_size);

    let header = SuperHeader::new(
        ArchiveId::new(),
        vec![era_volume::RecipientSlot::new(
            era_volume::RecipientType::Argon2idPassword,
            Some([0x12; 8]),
            vec![0xAB; 16],
            vec![0xCD; 48],
        )],
        ArchiveConfig::default(),
        [0u8; 16],
        era_volume::EncryptedVolumeKey::new(
            era_volume::KeyWrapAlgorithm::XChaCha20Poly1305,
            [0u8; 24],
            vec![0u8; 48],
        ),
        era_volume::AccessPolicy::AnyOfN,
    )
    .unwrap();

    let mut pool = VolumePool::create(backend.clone(), config, header)
        .await
        .unwrap();

    let block_data = Bytes::from(vec![0xAAu8; 1024]);
    let block = EncryptedMacroBlock {
        block_id: BlockId::new(0),
        data: block_data,
        original_size: 1024,
        compressed_size: 1024,
        chunk_count: 1,
    };

    backend.fail_on_create("failure_test.era.001");

    let mut failure_caught = false;
    let mut last_successful_block = 0;

    // Write many blocks. One should trigger the split and fail.
    for i in 0..100 {
        let mut b = block.clone();
        b.block_id = BlockId::new(i);

        match pool.write_canonical_block(&b, BlockType::Data).await {
            Ok(_) => {
                last_successful_block = i;
            }
            Err(_) => {
                failure_caught = true;
                break;
            }
        }
    }

    assert!(failure_caught, "Should have failed to create second volume");

    // Clear failure
    {
        let mut guard = backend.fail_on_create.lock().unwrap();
        guard.clear();
    }

    // Retry writing
    let b_retry = EncryptedMacroBlock {
        block_id: BlockId::new(last_successful_block + 1),
        data: Bytes::from(vec![0xBBu8; 1024]),
        original_size: 1024,
        compressed_size: 1024,
        chunk_count: 1,
    };

    let result = pool.write_canonical_block(&b_retry, BlockType::Data).await;
    assert!(
        result.is_ok(),
        "Retry should succeed after fixing backend issue"
    );

    pool.finalize().await.unwrap();

    // 3. Verify sequences
    let vol1_path = temp_dir.path().join("failure_test.era.001");
    assert!(vol1_path.exists(), "Volume 1 should exist");

    // Check Sequence Number
    // Use underlying valid backend to read
    let real_backend = LocalStorageBackend::new(temp_dir.path());

    let reader = VolumeReader::open(&real_backend, Path::new("failure_test.era.001"))
        .await
        .expect("Should open volume 1");

    // BUG CHECK: If sequence is 2, it skipped 1.
    assert_eq!(
        reader.header().volume_sequence(),
        1,
        "Volume 1 should have sequence number 1. If 2, atomicity failure occurred."
    );
}
