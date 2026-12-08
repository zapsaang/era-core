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
    /// Fail on the N-th rename_replace call and all subsequent rename_replace calls (simulates restore failure).
    FailFromRenameReplace(usize),
    /// Yield `Poll::Pending` once when reopening `.era-tmp` during Phase 1.
    YieldOnceOnStagedOpenAppend,
}

#[derive(Default)]
struct FaultState {
    mode: Option<FailureMode>,
    rename_calls: usize,
    yielded_once: bool,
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
                Some(FailureMode::FailFromRenameReplace(start)) if n >= start => {
                    return Err(EraError::Io(std::io::Error::other(format!(
                        "injected rename_replace/restore failure on call #{n}"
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
        let should_yield = {
            let mut state = self.state.lock().unwrap();
            if path.to_string_lossy().contains(".era-tmp")
                && matches!(state.mode, Some(FailureMode::YieldOnceOnStagedOpenAppend))
                && !state.yielded_once
            {
                state.yielded_once = true;
                true
            } else {
                false
            }
        };
        if should_yield {
            struct YieldOnce(bool);
            impl std::future::Future for YieldOnce {
                type Output = ();
                fn poll(
                    mut self: std::pin::Pin<&mut Self>,
                    _cx: &mut std::task::Context<'_>,
                ) -> std::task::Poll<()> {
                    if self.0 {
                        std::task::Poll::Ready(())
                    } else {
                        self.0 = true;
                        std::task::Poll::Pending
                    }
                }
            }
            YieldOnce(false).await;
        }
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

    async fn snapshot_for_rollback(&self, src: &Path, dst: &Path) -> Result<()> {
        self.inner.snapshot_for_rollback(src, dst).await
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

    // Inject failure on 4th rename (vol0 already overwritten with staged, vol1 fails!).
    // With atomic rollback snapshots, Phase 2 must restore vol0/vol1 and delete published new vol2/vol3.
    let vol0_before = std::fs::read(&base_path).unwrap();
    let vol1_before = std::fs::read(era_volume::volume_path(&base_path, 1)).unwrap();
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
        !vol2_path.exists() && !vol3_path.exists(),
        "Phase 2 rollback must remove partially published new rotated volumes"
    );
    assert_eq!(
        std::fs::read(&base_path).unwrap(),
        vol0_before,
        "Phase 2 rollback must restore original vol0 byte-identical"
    );
    assert_eq!(
        std::fs::read(era_volume::volume_path(&base_path, 1)).unwrap(),
        vol1_before,
        "Phase 2 rollback must preserve original vol1 byte-identical"
    );
}

#[tokio::test]
async fn r4_h02_clear_backup_footer_gap_never_mutates_live_volume_or_zeroes_backup_footer() {
    let temp = TempDir::new().unwrap();
    let backend = RecordingFaultBackend::new(temp.path());
    let base_path = temp.path().join("r4_h02.era");
    let pool_cfg = VolumePoolConfig::new(&base_path, 1);

    {
        let mut pool = VolumePool::create(backend.clone(), pool_cfg.clone(), test_header())
            .await
            .unwrap();
        pool.write_canonical_block(&test_block(0, 0x2A, 4096), BlockType::Data)
            .await
            .unwrap();
        pool.finalize().await.unwrap();
    }

    let baseline = std::fs::read(&base_path).unwrap();
    let reader = VolumeReader::open(&backend, Path::new("r4_h02.era"))
        .await
        .unwrap();
    let header = reader.header().clone();
    let footer = reader.footer().unwrap().clone();
    assert_eq!(footer.last_checkpoint_offset(), 0);
    drop(reader);

    let mut pool = VolumePool::open_append_single(
        backend.clone(),
        pool_cfg,
        header,
        &footer,
        vec![footer.data_end_offset()],
    )
    .await
    .unwrap();
    pool.clear_backup_footer_gap(0).await.unwrap();

    // Live file must stay byte-identical and backup footer at offset 4096 must NOT be zeroed.
    assert_eq!(
        std::fs::read(&base_path).unwrap(),
        baseline,
        "COW append clear_backup_footer_gap must never mutate live volume before finalize()"
    );
}

#[tokio::test]
async fn r4_h03_non_ec_multi_volume_append_without_rotation_clears_retired_stale_pointers() {
    let temp = TempDir::new().unwrap();
    let backend = RecordingFaultBackend::new(temp.path());
    let base_path = temp.path().join("r4_h03.era");
    let pool_cfg = VolumePoolConfig::new(&base_path, 2);

    // Create 2-volume non-EC archive where Vol 0 and Vol 1 both carry catalog/manifest pointers.
    let (v0_hdr, v0_ftr, v1_hdr, v1_ftr) = {
        let mut pool = VolumePool::create(backend.clone(), pool_cfg.clone(), test_header())
            .await
            .unwrap();
        let (loc0, _) = pool
            .write_canonical_block_to_slot(0, &test_block(0, 0x11, 2048), BlockType::Catalog)
            .await
            .unwrap();
        let (loc1, _) = pool
            .write_canonical_block_to_slot(1, &test_block(1, 0x22, 2048), BlockType::Catalog)
            .await
            .unwrap();
        pool.finalize_with_catalogs(
            &[
                (loc0.physical_offset, loc0.encrypted_size, 0),
                (loc1.physical_offset, loc1.encrypted_size, 1),
            ],
            None,
        )
        .await
        .unwrap();

        let r0 = VolumeReader::open(&backend, Path::new("r4_h03.era"))
            .await
            .unwrap();
        let r1 = VolumeReader::open(&backend, Path::new("r4_h03.era.001"))
            .await
            .unwrap();
        (
            r0.header().clone(),
            r0.footer().unwrap().clone(),
            r1.header().clone(),
            r1.footer().unwrap().clone(),
        )
    };
    assert!(v0_ftr.has_catalog_location());

    // Reopen via open_append_non_ec_at without rotating (stays 2 volumes), publish catalog on Vol 1 only.
    let mut pool = VolumePool::open_append_non_ec_at(
        backend.clone(),
        pool_cfg,
        vec![
            era_volume::ExistingAppendVolume {
                header: v0_hdr,
                footer: v0_ftr.clone(),
                retained_end: v0_ftr.data_end_offset(),
                block_count: v0_ftr.block_count(),
            },
            era_volume::ExistingAppendVolume {
                header: v1_hdr,
                footer: v1_ftr.clone(),
                retained_end: v1_ftr.data_end_offset(),
                block_count: v1_ftr.block_count(),
            },
        ],
        vec![v0_ftr.data_end_offset(), v1_ftr.data_end_offset()],
    )
    .await
    .unwrap();
    let (new_cat, _) = pool
        .write_canonical_block_to_slot(0, &test_block(2, 0x33, 2048), BlockType::Catalog)
        .await
        .unwrap();
    pool.finalize_with_catalogs(
        &[(new_cat.physical_offset, new_cat.encrypted_size, 2)],
        None,
    )
    .await
    .unwrap();

    let r0_after = VolumeReader::open(&backend, Path::new("r4_h03.era"))
        .await
        .unwrap();
    assert!(
        !r0_after.footer().unwrap().has_catalog_location(),
        "retired vol0 must clear stale catalog pointer even without volume rotation"
    );
}

#[tokio::test]
async fn r5_h03_retired_volume_with_retained_end_below_catalog_clears_stale_pointers() {
    let temp = TempDir::new().unwrap();
    let backend = RecordingFaultBackend::new(temp.path());
    let base_path = temp.path().join("r5_h03.era");
    let pool_cfg = VolumePoolConfig::new(&base_path, 2);

    let (v0_hdr, v0_ftr, v1_hdr, v1_ftr, v0_data_only_end) = {
        let mut pool = VolumePool::create(backend.clone(), pool_cfg.clone(), test_header())
            .await
            .unwrap();
        let (data_loc, _) = pool
            .write_canonical_block_to_slot(0, &test_block(0, 0x11, 2048), BlockType::Data)
            .await
            .unwrap();
        let data_only_end = data_loc.physical_offset + u64::from(data_loc.encrypted_size);
        let (loc0, _) = pool
            .write_canonical_block_to_slot(0, &test_block(1, 0x12, 1024), BlockType::Catalog)
            .await
            .unwrap();
        let (loc1, _) = pool
            .write_canonical_block_to_slot(1, &test_block(2, 0x22, 1024), BlockType::Catalog)
            .await
            .unwrap();
        pool.finalize_with_catalogs(
            &[
                (loc0.physical_offset, loc0.encrypted_size, 1),
                (loc1.physical_offset, loc1.encrypted_size, 2),
            ],
            None,
        )
        .await
        .unwrap();

        let r0 = VolumeReader::open(&backend, Path::new("r5_h03.era"))
            .await
            .unwrap();
        let r1 = VolumeReader::open(&backend, Path::new("r5_h03.era.001"))
            .await
            .unwrap();
        (
            r0.header().clone(),
            r0.footer().unwrap().clone(),
            r1.header().clone(),
            r1.footer().unwrap().clone(),
            data_only_end,
        )
    };
    assert!(v0_data_only_end <= v0_ftr.catalog_offset());

    // Exact engine call pattern: retained_end <= catalog_offset without volume rotation.
    let mut pool = VolumePool::open_append_non_ec_at(
        backend.clone(),
        pool_cfg,
        vec![
            era_volume::ExistingAppendVolume {
                header: v0_hdr,
                footer: v0_ftr.clone(),
                retained_end: v0_data_only_end,
                block_count: 1,
            },
            era_volume::ExistingAppendVolume {
                header: v1_hdr,
                footer: v1_ftr.clone(),
                retained_end: DATA_REGION_START,
                block_count: 0,
            },
        ],
        vec![v0_data_only_end, DATA_REGION_START],
    )
    .await
    .unwrap();
    let (new_cat, _) = pool
        .write_canonical_block_to_slot(0, &test_block(3, 0x33, 1024), BlockType::Catalog)
        .await
        .unwrap();
    pool.finalize_with_catalogs(
        &[(new_cat.physical_offset, new_cat.encrypted_size, 3)],
        None,
    )
    .await
    .unwrap();

    let r0_after = VolumeReader::open(&backend, Path::new("r5_h03.era"))
        .await
        .unwrap();
    let f0_after = r0_after.footer().unwrap();
    assert!(
        !f0_after.has_catalog_location(),
        "retired vol0 must clear stale catalog pointer when retained_end <= catalog_offset"
    );
    assert_eq!(f0_after.data_end_offset(), v0_data_only_end);
}

#[tokio::test]
async fn r5_h04_phase1_pending_cancel_and_rollback_collision() {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    // Part A: cancelling Phase 1 while Pending must leave zero .era-tmp files.
    {
        let temp = TempDir::new().unwrap();
        let backend = RecordingFaultBackend::new(temp.path());
        let base_path = temp.path().join("r5_h04_cancel.era");
        let pool_cfg = VolumePoolConfig::new(&base_path, 1).with_max_size(MIN_VOLUME_SIZE);

        let mut header = test_header();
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
        let r0 = VolumeReader::open(&backend, Path::new("r5_h04_cancel.era"))
            .await
            .unwrap();
        let f0 = r0.footer().unwrap().clone();
        let h0 = r0.header().clone();
        drop(r0);

        let mut pool = VolumePool::open_append_single(
            backend.clone(),
            pool_cfg,
            h0,
            &f0,
            vec![f0.data_end_offset()],
        )
        .await
        .unwrap();
        pool.write_canonical_block(&test_block(1, 0x22, 12_000), BlockType::Data)
            .await
            .unwrap();

        backend.set_mode(FailureMode::YieldOnceOnStagedOpenAppend);
        let mut fut = Box::pin(pool.finalize());
        let mut cx = Context::from_waker(Waker::noop());
        let poll = Pin::as_mut(&mut fut).poll(&mut cx);
        assert!(
            matches!(poll, Poll::Pending),
            "expected Pending inside Phase 1, got {poll:?}"
        );
        drop(fut);

        let leftover = list_tmp_files(temp.path());
        assert!(
            leftover.is_empty(),
            "dropping finalize() during Phase 1 Pending must clean up all .era-tmp files: {leftover:?}"
        );
    }

    // Part B: pre-existing `.era-rollback.{pid}.{seq}` collision must not fail Phase 2.
    {
        let temp = TempDir::new().unwrap();
        let backend = RecordingFaultBackend::new(temp.path());
        let base_path = temp.path().join("r5_h04_collide.era");
        let pool_cfg = VolumePoolConfig::new(&base_path, 1).with_max_size(MIN_VOLUME_SIZE);

        let mut header = test_header();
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
        let r0 = VolumeReader::open(&backend, Path::new("r5_h04_collide.era"))
            .await
            .unwrap();
        let f0 = r0.footer().unwrap().clone();
        let h0 = r0.header().clone();
        drop(r0);

        let mut pool = VolumePool::open_append_single(
            backend.clone(),
            pool_cfg,
            h0,
            &f0,
            vec![f0.data_end_offset()],
        )
        .await
        .unwrap();
        pool.write_canonical_block(&test_block(1, 0x22, 12_000), BlockType::Data)
            .await
            .unwrap();

        let pid = std::process::id();
        for seq in 0..32 {
            let planted = temp
                .path()
                .join(format!("r5_h04_collide.era.era-rollback.{pid}.{seq}"));
            std::fs::write(planted, b"pre-existing-collision").unwrap();
        }

        pool.finalize()
            .await
            .expect("Phase 2 must use unpredictable rollback names and retry past collisions");
    }

    // Part C: simulated crash after publishing new volume `.001` before overwriting `vol0`.
    {
        let temp = TempDir::new().unwrap();
        let backend = RecordingFaultBackend::new(temp.path());
        let base_path = temp.path().join("r5_h04_crash.era");
        let pool_cfg = VolumePoolConfig::new(&base_path, 1).with_max_size(MIN_VOLUME_SIZE);

        let mut header = test_header();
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

        let r0 = VolumeReader::open(&backend, Path::new("r5_h04_crash.era"))
            .await
            .unwrap();
        let f0 = r0.footer().unwrap().clone();
        let h0 = r0.header().clone();
        drop(r0);

        #[derive(Clone)]
        struct CaptureCrashStateBackend {
            inner: LocalStorageBackend,
            snapshot_dir: std::path::PathBuf,
            root_dir: std::path::PathBuf,
            renames: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        }
        #[async_trait::async_trait]
        impl StorageBackend for CaptureCrashStateBackend {
            type Writer = LocalStorageWriter;
            type Reader = LocalStorageReader;
            async fn create(&self, path: &Path) -> Result<Self::Writer> {
                self.inner.create(path).await
            }
            async fn create_exclusive(&self, path: &Path) -> Result<Self::Writer> {
                self.inner.create_exclusive(path).await
            }
            async fn rename_replace(&self, from: &Path, to: &Path) -> Result<()> {
                let n = self
                    .renames
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n == 1 {
                    for entry in std::fs::read_dir(&self.root_dir).unwrap() {
                        let entry = entry.unwrap();
                        if entry.file_type().unwrap().is_file() {
                            std::fs::copy(entry.path(), self.snapshot_dir.join(entry.file_name()))
                                .unwrap();
                        }
                    }
                    return Err(EraError::Io(std::io::Error::other("simulated SIGKILL")));
                }
                self.inner.rename_replace(from, to).await
            }
            async fn create_staged_replace(&self, target: &Path) -> Result<Self::Writer> {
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
            fn remove_sync_on_drop(&self, path: &Path) {
                self.inner.remove_sync_on_drop(path);
            }
        }

        let crash_dir = TempDir::new().unwrap();
        let run_dir = TempDir::new().unwrap();
        std::fs::copy(&base_path, run_dir.path().join("r5_h04_crash.era")).unwrap();
        let crash_backend = CaptureCrashStateBackend {
            inner: LocalStorageBackend::new(run_dir.path()),
            snapshot_dir: crash_dir.path().to_path_buf(),
            root_dir: run_dir.path().to_path_buf(),
            renames: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };
        let crash_cfg = VolumePoolConfig::new(run_dir.path().join("r5_h04_crash.era"), 1)
            .with_max_size(MIN_VOLUME_SIZE);
        let mut crash_pool = VolumePool::open_append_single(
            crash_backend,
            crash_cfg,
            h0.clone(),
            &f0,
            vec![f0.data_end_offset()],
        )
        .await
        .unwrap();
        crash_pool
            .write_canonical_block(&test_block(1, 0x22, 12_000), BlockType::Data)
            .await
            .unwrap();
        let _ = crash_pool.finalize().await;

        assert!(crash_dir.path().join("r5_h04_crash.era").exists());
        assert!(crash_dir.path().join("r5_h04_crash.era.001").exists());

        let recovered_backend = LocalStorageBackend::new(crash_dir.path());
        let recovered = VolumePool::recover_interrupted_finalize(
            &recovered_backend,
            &crash_dir.path().join("r5_h04_crash.era"),
        )
        .await
        .unwrap();
        assert!(recovered, "interrupted Phase 2 journal must be recovered");
        assert!(
            !crash_dir.path().join("r5_h04_crash.era.001").exists(),
            "uncommitted published new volume `.001` must be removed by recovery"
        );
        assert_eq!(
            std::fs::read(crash_dir.path().join("r5_h04_crash.era")).unwrap(),
            baseline_vol0,
            "recovery must leave original vol0 byte-identical"
        );
        let reopened = VolumeReader::open(&recovered_backend, Path::new("r5_h04_crash.era"))
            .await
            .unwrap();
        assert_eq!(reopened.header().total_volumes(), 1);
    }
}

#[tokio::test]
async fn r4_h01_phase2_restore_failure_preserves_remaining_staged_and_snapshots() {
    let temp = TempDir::new().unwrap();
    let backend = RecordingFaultBackend::new(temp.path());
    let base_path = temp.path().join("r4_h01_restore_fail.era");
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

    let vol0_reader = VolumeReader::open(&backend, Path::new("r4_h01_restore_fail.era"))
        .await
        .unwrap();
    let vol0_header = vol0_reader.header().clone();
    drop(vol0_reader);

    let mut pool = VolumePool::open_append(backend.clone(), pool_cfg, vol0_header)
        .await
        .unwrap();
    for id in 1..=3 {
        pool.write_canonical_block(&test_block(id, 0x55, 12_000), BlockType::Data)
            .await
            .unwrap();
    }

    // Fail on vol1 overwrite (#4) AND fail rollback restore of vol0 (#5).
    backend.set_mode(FailureMode::FailFromRenameReplace(4));
    let err = pool.finalize().await;
    assert!(err.is_err(), "Phase 2 + restore failure must return Err");

    let entries: Vec<String> = std::fs::read_dir(temp.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    assert!(
        entries.iter().any(|n| n.contains(".era-tmp")),
        "remaining staged file (vol1) must be preserved when rollback restore fails: {entries:?}"
    );
    assert!(
        entries.iter().any(|n| n.contains(".era-rollback.")),
        "rollback snapshot must be preserved when rollback restore fails: {entries:?}"
    );
}
