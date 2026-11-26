use async_trait::async_trait;
use bytes::Bytes;
use era_common::{
    ArchiveConfig, ArchiveId, BlockId, BlockType, EncryptedMacroBlock, EraError, Result,
};
use era_storage::{
    LocalStorageBackend, LocalStorageReader, LocalStorageWriter, StorageBackend, StorageMetadata,
    StorageWriter,
};
use era_volume::{
    AccessPolicy, EncryptedVolumeKey, KeyWrapAlgorithm, RecipientSlot, RecipientType, SuperHeader,
    VolumePool, VolumePoolConfig, VolumeReader, VolumeWriter, DATA_REGION_START, HEADER_SIZE,
    MIN_VOLUME_SIZE,
};
use std::path::Path;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FailureMode {
    /// Fail on sync inside staged writer before atomic commit.
    SyncOnStaged,
    /// Fail on atomic rename_replace during commit.
    RenameReplace,
    /// Fail when reopening a `.era-tmp` staged file for finalize.
    OpenAppendOnStaged,
    /// Fail on the N-th (1-based) rename_replace call.
    NthRenameReplace(usize),
}

#[derive(Default)]
struct FaultState {
    mode: Option<FailureMode>,
    rename_calls: usize,
    ops: Vec<String>,
}

#[derive(Clone)]
struct RecordingFaultBackend {
    inner: LocalStorageBackend,
    state: Arc<Mutex<FaultState>>,
}

impl RecordingFaultBackend {
    fn new(root: &Path) -> Self {
        Self {
            inner: LocalStorageBackend::new(root),
            state: Arc::new(Mutex::new(FaultState::default())),
        }
    }

    fn set_mode(&self, mode: FailureMode) {
        let mut guard = self.state.lock().unwrap();
        guard.mode = Some(mode);
    }

    fn clear_ops(&self) {
        self.state.lock().unwrap().ops.clear();
    }

    fn ops(&self) -> Vec<String> {
        self.state.lock().unwrap().ops.clone()
    }
}

struct RecordingFaultWriter {
    inner: LocalStorageWriter,
    state: Arc<Mutex<FaultState>>,
    is_staged: bool,
}

impl RecordingFaultWriter {
    fn should_fail_staged_sync(&self) -> bool {
        if !self.is_staged {
            return false;
        }
        matches!(
            self.state.lock().unwrap().mode,
            Some(FailureMode::SyncOnStaged)
        )
    }
}

#[async_trait]
impl StorageWriter for RecordingFaultWriter {
    async fn append(&mut self, data: &[u8]) -> Result<u64> {
        self.state
            .lock()
            .unwrap()
            .ops
            .push(format!("append:{}", data.len()));
        self.inner.append(data).await
    }

    async fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        self.state
            .lock()
            .unwrap()
            .ops
            .push(format!("write_at:{offset}:{}", data.len()));
        self.inner.write_at(offset, data).await
    }

    async fn sync(&mut self) -> Result<()> {
        self.state.lock().unwrap().ops.push("sync".to_string());
        if self.should_fail_staged_sync() {
            return Err(EraError::Io(std::io::Error::other(
                "injected sync failure on staged writer",
            )));
        }
        self.inner.sync().await
    }

    async fn sync_data(&mut self) -> Result<()> {
        self.state.lock().unwrap().ops.push("sync_data".to_string());
        self.inner.sync_data().await
    }

    fn current_size(&self) -> u64 {
        self.inner.current_size()
    }

    async fn truncate(&mut self, size: u64) -> Result<()> {
        self.state
            .lock()
            .unwrap()
            .ops
            .push(format!("truncate:{size}"));
        self.inner.truncate(size).await
    }

    async fn close(self) -> Result<()> {
        self.state.lock().unwrap().ops.push("close".to_string());
        if self.is_staged
            && matches!(
                self.state.lock().unwrap().mode,
                Some(FailureMode::RenameReplace)
            )
        {
            return Err(EraError::Io(std::io::Error::other(
                "injected rename_replace failure on staged commit",
            )));
        }
        self.inner.close().await
    }

    async fn close_without_commit(self) -> Result<Option<std::path::PathBuf>> {
        self.state
            .lock()
            .unwrap()
            .ops
            .push("close_without_commit".to_string());
        self.inner.close_without_commit().await
    }

    fn staged_path(&self) -> Option<&Path> {
        self.inner.staged_path()
    }
}

#[async_trait]
impl StorageBackend for RecordingFaultBackend {
    type Writer = RecordingFaultWriter;
    type Reader = LocalStorageReader;

    async fn create(&self, path: &Path) -> Result<Self::Writer> {
        let inner = self.inner.create(path).await?;
        Ok(RecordingFaultWriter {
            inner,
            state: Arc::clone(&self.state),
            is_staged: false,
        })
    }

    async fn create_exclusive(&self, path: &Path) -> Result<Self::Writer> {
        let inner = self.inner.create_exclusive(path).await?;
        Ok(RecordingFaultWriter {
            inner,
            state: Arc::clone(&self.state),
            is_staged: false,
        })
    }

    async fn rename_replace(&self, from: &Path, to: &Path) -> Result<()> {
        let nth = {
            let mut state = self.state.lock().unwrap();
            state.ops.push("rename_replace".to_string());
            state.rename_calls += 1;
            let n = state.rename_calls;
            match state.mode {
                Some(FailureMode::RenameReplace) => {
                    return Err(EraError::Io(std::io::Error::other(
                        "injected rename_replace failure",
                    )));
                }
                Some(FailureMode::NthRenameReplace(target)) if n == target => {
                    return Err(EraError::Io(std::io::Error::other(format!(
                        "injected rename_replace failure on call #{n}"
                    ))));
                }
                _ => n,
            }
        };
        let _ = nth;
        self.inner.rename_replace(from, to).await
    }

    async fn create_staged_replace(&self, target: &Path) -> Result<Self::Writer> {
        self.state
            .lock()
            .unwrap()
            .ops
            .push("create_staged_replace".to_string());
        let inner = self.inner.create_staged_replace(target).await?;
        Ok(RecordingFaultWriter {
            inner,
            state: Arc::clone(&self.state),
            is_staged: true,
        })
    }

    async fn open_append(&self, path: &Path) -> Result<Self::Writer> {
        let should_fail = path.to_string_lossy().contains(".era-tmp")
            && matches!(
                self.state.lock().unwrap().mode,
                Some(FailureMode::OpenAppendOnStaged)
            );
        if should_fail {
            return Err(EraError::Io(std::io::Error::other(
                "injected open_append failure on staged retired volume",
            )));
        }
        let inner = self.inner.open_append(path).await?;
        Ok(RecordingFaultWriter {
            inner,
            state: Arc::clone(&self.state),
            is_staged: false,
        })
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

    fn remove_sync_on_drop(&self, path: &Path) {
        self.inner.remove_sync_on_drop(path);
    }
}

fn test_header() -> SuperHeader {
    SuperHeader::new(
        ArchiveId::new(),
        vec![RecipientSlot::new(
            RecipientType::Argon2idPassword,
            Some([0x12; 8]),
            vec![0xAB; 16],
            vec![0xCD; 48],
        )],
        ArchiveConfig::default(),
        [0u8; 16],
        EncryptedVolumeKey::new(
            KeyWrapAlgorithm::XChaCha20Poly1305,
            [0u8; 24],
            vec![0u8; 48],
        ),
        AccessPolicy::AnyOfN,
    )
    .unwrap()
}

fn test_block(id: u64, byte: u8, size: usize) -> EncryptedMacroBlock {
    EncryptedMacroBlock {
        block_id: BlockId::new(id),
        data: Bytes::from(vec![byte; size]),
        original_size: size as u32,
        compressed_size: size as u32,
        chunk_count: 1,
    }
}

async fn create_initial_volume(backend: &RecordingFaultBackend, name: &str) -> (SuperHeader, u64) {
    let header = test_header();
    let mut writer = VolumeWriter::create(backend, Path::new(name), header.clone())
        .await
        .unwrap();
    let loc = writer
        .write_canonical_block(&test_block(0, 0x11, 2048), BlockType::Data)
        .await
        .unwrap();
    let retained_end = writer.current_size();
    assert!(retained_end > DATA_REGION_START);
    let catalog_loc = writer
        .write_canonical_block(&test_block(1, 0x22, 512), BlockType::Catalog)
        .await
        .unwrap();
    writer
        .finalize_with_catalog(
            catalog_loc.physical_offset,
            catalog_loc.encrypted_size,
            1,
            0,
            0,
            0,
        )
        .await
        .unwrap();
    let _ = loc;
    (header, retained_end)
}

#[tokio::test]
async fn permanent_failure_after_truncate_leaves_volume_openable_at_retained_end() {
    let temp = TempDir::new().unwrap();
    let backend = RecordingFaultBackend::new(temp.path());
    let (header, retained_end) = create_initial_volume(&backend, "perm.era").await;

    let reader = VolumeReader::open(&backend, Path::new("perm.era"))
        .await
        .unwrap();
    let footer = reader.footer().unwrap().clone();
    drop(reader);

    let mut writer = VolumeWriter::open_append_at(
        &backend,
        Path::new("perm.era"),
        header,
        &footer,
        retained_end,
        1,
    )
    .await
    .unwrap();
    writer
        .write_canonical_block(&test_block(1, 0x33, 4096), BlockType::Data)
        .await
        .unwrap();

    backend.set_mode(FailureMode::SyncOnStaged);
    let err = writer.finalize().await.unwrap_err();
    assert!(
        matches!(err, EraError::Io(_)),
        "expected Io error, got {err:?}"
    );

    // Failed staged finalize must never truncate or overwrite the live volume.
    let reopened = VolumeReader::open(&backend, Path::new("perm.era"))
        .await
        .expect("volume must remain openable when finalize fails");
    let reopened_footer = reopened.footer().expect("reopened volume must have footer");
    assert!(!reopened.footer_recovered_from_backup());
    assert_eq!(reopened_footer.data_end_offset(), footer.data_end_offset());
    assert_eq!(reopened_footer.block_count(), footer.block_count());
    assert_eq!(reopened_footer.catalog_offset(), footer.catalog_offset());
    assert_eq!(reopened_footer.catalog_size(), footer.catalog_size());
}

#[tokio::test]
async fn transient_failure_after_truncate_rolls_back_to_byte_identical_volume() {
    let temp = TempDir::new().unwrap();
    let backend = RecordingFaultBackend::new(temp.path());
    let (header, retained_end) = create_initial_volume(&backend, "transient.era").await;
    let original_bytes = std::fs::read(temp.path().join("transient.era")).unwrap();

    let reader = VolumeReader::open(&backend, Path::new("transient.era"))
        .await
        .unwrap();
    let footer = reader.footer().unwrap().clone();
    drop(reader);

    let mut writer = VolumeWriter::open_append_at(
        &backend,
        Path::new("transient.era"),
        header,
        &footer,
        retained_end,
        1,
    )
    .await
    .unwrap();
    writer
        .write_canonical_block(&test_block(1, 0x44, 4096), BlockType::Data)
        .await
        .unwrap();

    backend.set_mode(FailureMode::RenameReplace);
    let err = writer.finalize().await.unwrap_err();
    assert!(
        matches!(err, EraError::Io(_)),
        "expected Io error, got {err:?}"
    );

    let after_bytes = std::fs::read(temp.path().join("transient.era")).unwrap();
    assert_eq!(
        after_bytes, original_bytes,
        "failed rename_replace during finalize must preserve exact original bytes"
    );

    let reopened = VolumeReader::open(&backend, Path::new("transient.era"))
        .await
        .expect("live volume must reopen cleanly");
    assert!(!reopened.footer_recovered_from_backup());
    assert_eq!(
        reopened.footer().unwrap().data_end_offset(),
        footer.data_end_offset()
    );
}

#[tokio::test]
async fn growable_volume_finalize_executes_sync_data_before_header_and_backup_footer_writes() {
    let temp = TempDir::new().unwrap();
    let backend = RecordingFaultBackend::new(temp.path());
    let mut writer = VolumeWriter::create(&backend, Path::new("growable.era"), test_header())
        .await
        .unwrap();
    writer
        .write_canonical_block(&test_block(0, 0x55, 4096), BlockType::Data)
        .await
        .unwrap();
    backend.clear_ops();

    writer.finalize().await.unwrap();
    let ops = backend.ops();

    let backup_footer_write = format!("write_at:{HEADER_SIZE}:128");
    let backup_footer_pos = ops
        .iter()
        .position(|op| op == &backup_footer_write)
        .expect("backup footer write recorded");
    let primary_header_pos = ops
        .iter()
        .position(|op| op == "write_at:0:4096")
        .expect("primary header write recorded");
    let sync_data_pos = ops
        .iter()
        .position(|op| op == "sync_data")
        .expect("growable volume finalize must execute sync_data barrier");

    assert!(
        sync_data_pos < primary_header_pos && sync_data_pos < backup_footer_pos,
        "sync_data must occur before rewriting primary header and overwriting backup footer: {ops:?}"
    );
}

#[tokio::test]
async fn set_max_size_on_staged_append_writer_is_rejected_without_mutating_volume() {
    let temp = TempDir::new().unwrap();
    let backend = RecordingFaultBackend::new(temp.path());
    let (header, retained_end) = create_initial_volume(&backend, "set_max.era").await;
    let original_bytes = std::fs::read(temp.path().join("set_max.era")).unwrap();

    let reader = VolumeReader::open(&backend, Path::new("set_max.era"))
        .await
        .unwrap();
    let footer = reader.footer().unwrap().clone();
    drop(reader);

    let mut writer = VolumeWriter::open_append_at(
        &backend,
        Path::new("set_max.era"),
        header,
        &footer,
        retained_end,
        1,
    )
    .await
    .unwrap();
    writer
        .write_canonical_block(&test_block(1, 0x66, 2048), BlockType::Data)
        .await
        .unwrap();

    let err = writer.set_max_size(1024 * 1024).await.unwrap_err();
    assert!(
        matches!(err, EraError::InvalidConfig(_)),
        "expected InvalidConfig, got {err:?}"
    );
    assert_eq!(
        std::fs::read(temp.path().join("set_max.era")).unwrap(),
        original_bytes,
        "rejected set_max_size must not mutate on-disk volume"
    );
}

#[tokio::test]
async fn staged_append_uses_disk_spool_with_zero_heap_buffer_and_sync_data_persists() {
    let temp = TempDir::new().unwrap();
    let backend = RecordingFaultBackend::new(temp.path());
    let (header, retained_end) = create_initial_volume(&backend, "spool.era").await;
    let on_disk_before = std::fs::metadata(temp.path().join("spool.era"))
        .unwrap()
        .len();

    let reader = VolumeReader::open(&backend, Path::new("spool.era"))
        .await
        .unwrap();
    let footer = reader.footer().unwrap().clone();
    drop(reader);

    let mut writer = VolumeWriter::open_append_at(
        &backend,
        Path::new("spool.era"),
        header,
        &footer,
        retained_end,
        1,
    )
    .await
    .unwrap();

    // Write 4 MiB across two canonical blocks into the staged append session.
    let block_size = 2 * 1024 * 1024;
    writer
        .write_canonical_block(&test_block(1, 0x77, block_size), BlockType::Data)
        .await
        .unwrap();
    writer
        .write_canonical_block(&test_block(2, 0x88, block_size), BlockType::Data)
        .await
        .unwrap();

    assert_eq!(
        writer.staged_in_memory_bytes(),
        0,
        "staged append must not buffer appended payload in heap memory"
    );
    assert!(
        writer.staged_disk_bytes() > (2 * block_size) as u64,
        "staged append payload must be spooled to disk (got {} bytes)",
        writer.staged_disk_bytes()
    );
    assert_eq!(
        std::fs::metadata(temp.path().join("spool.era"))
            .unwrap()
            .len(),
        on_disk_before,
        "original archive on disk must stay untouched prior to finalize"
    );

    backend.clear_ops();
    writer.sync_data().await.unwrap();
    assert!(
        backend.ops().iter().any(|op| op == "sync_data"),
        "sync_data on staged writer must sync spool and propagate to underlying writer"
    );

    writer.finalize().await.unwrap();
    let reopened = VolumeReader::open(&backend, Path::new("spool.era"))
        .await
        .expect("finalized spooled append volume must open cleanly");
    assert_eq!(reopened.footer().unwrap().block_count(), 3);
}

#[tokio::test]
async fn append_session_never_mutates_or_truncates_live_volume_before_commit() {
    let temp = TempDir::new().unwrap();
    let backend = RecordingFaultBackend::new(temp.path());
    let (header, _retained_end) = create_initial_volume(&backend, "cow_perm.era").await;
    let baseline_bytes = std::fs::read(temp.path().join("cow_perm.era")).unwrap();

    let reader = VolumeReader::open(&backend, Path::new("cow_perm.era"))
        .await
        .unwrap();
    let footer = reader.footer().unwrap().clone();
    drop(reader);

    backend.clear_ops();
    let mut writer =
        VolumeWriter::open_append(&backend, Path::new("cow_perm.era"), header, &footer)
            .await
            .unwrap();
    writer
        .write_canonical_block(&test_block(2, 0x99, 4096), BlockType::Data)
        .await
        .unwrap();

    backend.set_mode(FailureMode::SyncOnStaged);
    let finalize_res = writer.finalize().await;
    assert!(finalize_res.is_err());
    assert!(backend.ops().iter().any(|op| op == "create_staged_replace"));

    assert!(
        !backend.ops().iter().any(|op| op.starts_with("truncate:")),
        "COW append must never invoke truncate on the volume: {:?}",
        backend.ops()
    );
    assert_eq!(
        std::fs::read(temp.path().join("cow_perm.era")).unwrap(),
        baseline_bytes,
        "failed finalize must preserve byte-identical live volume with intact catalog/index/manifest"
    );
    let reopened = VolumeReader::open(&backend, Path::new("cow_perm.era"))
        .await
        .unwrap();
    assert!(!reopened.footer_recovered_from_backup());
    let reopened_footer = reopened.footer().unwrap();
    assert_eq!(reopened_footer.catalog_offset(), footer.catalog_offset());
    assert_eq!(reopened_footer.catalog_size(), footer.catalog_size());
}

fn list_tmp_files(dir: &Path) -> Vec<std::path::PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.to_string_lossy().contains(".era-tmp"))
        .collect()
}

#[tokio::test]
async fn finding4_phase1_retired_reopen_failure_cleans_all_staged_files() {
    let temp = TempDir::new().unwrap();
    let backend = RecordingFaultBackend::new(temp.path());
    let base_path = temp.path().join("f4_phase1.era");
    let pool_cfg = VolumePoolConfig::new(&base_path, 1).with_max_size(MIN_VOLUME_SIZE);

    let mut header = test_header();
    header.set_volume_sequence(0);
    header.set_total_volumes(1);

    {
        let mut pool = VolumePool::create(backend.clone(), pool_cfg.clone(), header.clone())
            .await
            .unwrap();
        pool.write_canonical_block(&test_block(0, 0x11, 10_000), BlockType::Data)
            .await
            .unwrap();
        pool.finalize().await.unwrap();
    }
    let baseline_vol0 = std::fs::read(&base_path).unwrap();

    let vol0_reader = VolumeReader::open(&backend, Path::new("f4_phase1.era"))
        .await
        .unwrap();
    let vol0_header = vol0_reader.header().clone();
    let vol0_footer = vol0_reader.footer().unwrap().clone();
    drop(vol0_reader);

    let mut pool = VolumePool::open_append_single(
        backend.clone(),
        pool_cfg,
        vol0_header,
        &vol0_footer,
        vec![vol0_footer.data_end_offset()],
    )
    .await
    .unwrap();
    // Trigger rotation so vol0 becomes a staged retired volume and vol1 becomes staged active.
    pool.write_canonical_block(&test_block(1, 0x22, 12_000), BlockType::Data)
        .await
        .unwrap();
    assert!(
        pool.stats().volume_count >= 2,
        "test precondition: block 1 must rotate vol0 -> vol1 (count={})",
        pool.stats().volume_count
    );

    backend.set_mode(FailureMode::OpenAppendOnStaged);
    let err = pool.finalize().await;
    assert!(
        err.is_err(),
        "Phase 1 reopen_for_finalize failure must return Err"
    );

    let leftover_tmp = list_tmp_files(temp.path());
    assert!(
        leftover_tmp.is_empty(),
        "Phase 1 failure leaked staged .era-tmp files: {leftover_tmp:?}"
    );
    assert_eq!(
        std::fs::read(&base_path).unwrap(),
        baseline_vol0,
        "Phase 1 failure must leave original vol0 byte-identical"
    );
}

#[tokio::test]
async fn finding4_phase2_failure_after_existing_overwrite_preserves_published_new_volumes() {
    let temp = TempDir::new().unwrap();
    let backend = RecordingFaultBackend::new(temp.path());
    let base_path = temp.path().join("f4_phase2.era");
    let pool_cfg = VolumePoolConfig::new(&base_path, 2).with_max_size(MIN_VOLUME_SIZE);

    let mut header = test_header();
    header.set_total_volumes(2);

    {
        let mut pool = VolumePool::create(backend.clone(), pool_cfg.clone(), header.clone())
            .await
            .unwrap();
        pool.write_canonical_block(&test_block(0, 0x41, 10_000), BlockType::Data)
            .await
            .unwrap();
        pool.finalize().await.unwrap();
    }

    let vol0_reader = VolumeReader::open(&backend, Path::new("f4_phase2.era"))
        .await
        .unwrap();
    let vol0_header = vol0_reader.header().clone();
    drop(vol0_reader);

    let mut pool = VolumePool::open_append(backend.clone(), pool_cfg, vol0_header)
        .await
        .unwrap();
    // Overflow both existing volumes (0, 1) to force rotation to new active volumes (2, 3).
    for id in 1..=3 {
        pool.write_canonical_block(&test_block(id, 0x55, 12_000), BlockType::Data)
            .await
            .unwrap();
    }
    assert_eq!(
        pool.stats().volume_count,
        4,
        "test precondition: must rotate 2-volume pool to 4 volumes"
    );

    // Rename order: #1 vol2 (new), #2 vol3 (new), #3 vol0 (existing overwritten!), #4 vol1 (existing fails!).
    backend.set_mode(FailureMode::NthRenameReplace(4));
    let err = pool.finalize().await;
    assert!(err.is_err(), "Phase 2 4th rename failure must return Err");

    let leftover_tmp = list_tmp_files(temp.path());
    assert!(
        leftover_tmp.is_empty(),
        "Phase 2 partial failure must clean up remaining un-renamed .era-tmp files: {leftover_tmp:?}"
    );
    let vol2_path = era_volume::volume_path(&base_path, 2);
    let vol3_path = era_volume::volume_path(&base_path, 3);
    assert!(
        vol2_path.exists() && vol3_path.exists(),
        "Published new rotated volumes must NOT be deleted after existing vol0 was overwritten"
    );
}
