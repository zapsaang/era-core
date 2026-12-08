//! Crash recovery module for ERA archives.
//!
//! This module provides functionality to recover from interrupted archive
//! creation. It uses the checkpoint mechanism to track progress and enables
//! resumption from the last known good state.
//!
//! ## V2.2 Changes
//!
//! Checkpoints are now stored as typed blocks inside the `.era` volume,
//! not as sidecar files. Recovery detection uses `VolumeReader` to check
//! the footer's `last_checkpoint_offset` field.

use era_common::{BlockHeader, BlockLocation, ChunkHash, EraError, Result};
use era_storage::LocalStorageBackend;
use era_volume::VolumeReader;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use tokio::task::spawn_blocking;
use tracing::{debug, info, warn};

use crate::checkpoint::{Checkpoint, CheckpointManager, InProgressFile};

#[cfg(test)]
mod cancel_test_hook {
    use std::sync::{mpsc, Mutex, OnceLock};

    pub(super) struct Hook {
        pub entered_tx: mpsc::Sender<()>,
        pub proceed_rx: mpsc::Receiver<()>,
    }

    static HOOK: OnceLock<Mutex<Option<Hook>>> = OnceLock::new();

    pub(super) fn install(hook: Hook) {
        let lock = HOOK.get_or_init(|| Mutex::new(None));
        *lock.lock().expect("hook mutex poisoned") = Some(hook);
    }

    pub(super) fn clear() {
        if let Some(lock) = HOOK.get() {
            *lock.lock().expect("hook mutex poisoned") = None;
        }
    }

    pub(super) fn checkpoint() {
        if let Some(lock) = HOOK.get() {
            let guard = lock.lock().expect("hook mutex poisoned");
            if let Some(hook) = guard.as_ref() {
                let _ = hook.entered_tx.send(());
                let _ = hook.proceed_rx.recv();
            }
        }
    }
}

/// Result of analyzing a potential recovery situation
#[derive(Debug, Clone)]
pub struct RecoveryStatus {
    /// Whether a checkpoint exists (in volume footer)
    pub checkpoint_exists: bool,

    /// Whether the archive file exists (possibly incomplete)
    pub archive_exists: bool,

    /// Whether recovery is needed
    pub recovery_needed: bool,

    /// List of completed files (from checkpoint)
    pub completed_files: Vec<PathBuf>,

    /// File that was in progress when interrupted
    pub in_progress_file: Option<PathBuf>,

    /// Number of chunks already written
    pub chunks_written: usize,

    /// Total bytes written before interruption
    pub bytes_written: u64,
}

/// Check if a volume has a checkpoint by reading its footer.
///
/// Reads only the 128-byte footer from the end of the file instead of
/// opening a full `VolumeReader` (which parses the 4096-byte header and
/// allocates reader state). This is the same lightweight pattern used by
/// `CheckpointManager::exists()`.
async fn volume_has_checkpoint(archive_path: &Path) -> Result<bool> {
    Ok(
        crate::checkpoint::CheckpointManager::find_checkpoint_volume(archive_path)
            .await?
            .is_some(),
    )
}

/// Recovery manager for handling interrupted archive creation
///
/// Unauthenticated inspection (`new()`) discovers whether a checkpoint exists on
/// disk without forging a dummy manager (`can_recover()` stays `false`). Use
/// `open()` / `open_with_providers()` / `open_with_session()` (or `load_checkpoint()`)
/// to authenticate and decrypt the durable checkpoint state.
pub struct RecoveryManager {
    /// Archive path (volume 0)
    archive_path: PathBuf,

    /// Path of the discovered checkpoint-bearing volume (may be unauthenticated)
    checkpoint_volume: Option<PathBuf>,

    /// Authenticated checkpoint manager (populated only after decrypting a durable checkpoint)
    checkpoint_manager: Option<CheckpointManager>,
}

async fn async_regular_file_exists(path: &Path) -> Result<bool> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(meta) => Ok(meta.file_type().is_file()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(EraError::Io(err)),
    }
}

impl RecoveryManager {
    /// Analyze the recovery situation for an archive
    pub async fn analyze(archive_path: &Path) -> Result<RecoveryStatus> {
        let vol0_path = era_volume::volume_path(archive_path, 0);
        let archive_exists = async_regular_file_exists(&vol0_path).await?;
        let checkpoint_hit = if archive_exists {
            CheckpointManager::find_checkpoint_volume(&vol0_path).await?
        } else {
            None
        };

        let Some((ckpt_vol_path, ckpt_footer)) = checkpoint_hit else {
            return Ok(RecoveryStatus {
                checkpoint_exists: false,
                archive_exists,
                recovery_needed: false,
                completed_files: Vec::new(),
                in_progress_file: None,
                chunks_written: 0,
                bytes_written: 0,
            });
        };

        let archive_path_owned = archive_path.to_path_buf();
        let any_volume_finalized = tokio::task::spawn_blocking(move || -> bool {
            CheckpointManager::discover_archive_volumes_sync(&archive_path_owned)
                .into_iter()
                .any(|vol_path| {
                    CheckpointManager::read_volume_footer_sync(&vol_path)
                        .is_some_and(|f| f.has_manifest() || f.has_catalog_location())
                })
        })
        .await
        .map_err(|e| EraError::AsyncError(format!("analyze finalization check failed: {e}")))?;

        let is_finalized = ckpt_footer.has_manifest()
            || ckpt_footer.has_catalog_location()
            || any_volume_finalized;
        let bytes_written = ckpt_footer.data_end_offset();

        debug!(
            "Checkpoint detected in volume {:?}, data_end_offset={}, finalized={}",
            ckpt_vol_path, bytes_written, is_finalized
        );

        Ok(RecoveryStatus {
            checkpoint_exists: true,
            archive_exists,
            recovery_needed: !is_finalized,
            completed_files: Vec::new(),
            in_progress_file: None,
            chunks_written: 0,
            bytes_written,
        })
    }

    /// Analyze recovery state and decrypt the durable checkpoint if valid credentials are provided.
    pub async fn analyze_with_providers(
        archive_path: &Path,
        providers: Vec<Box<dyn crate::auth::AuthProvider>>,
    ) -> Result<RecoveryStatus> {
        let mut status = Self::analyze(archive_path).await?;
        if !status.checkpoint_exists {
            return Ok(status);
        }
        let manager = Self::open_with_providers(archive_path, providers).await?;
        status.completed_files = manager.completed_files();
        status.in_progress_file = manager.in_progress_file().map(|f| PathBuf::from(&f.path));
        if let Some(cp) = manager.checkpoint_manager.as_ref().map(|m| m.checkpoint()) {
            status.chunks_written = usize::try_from(cp.chunks_written).unwrap_or(usize::MAX);
        }
        Ok(status)
    }

    /// Create an unauthenticated recovery handle for discovery and `--force` truncation.
    ///
    /// Does NOT decrypt the checkpoint (`can_recover()` remains `false` until
    /// `load_checkpoint()` / `open*()` succeeds).
    pub async fn new(archive_path: &Path) -> Result<Self> {
        let vol0_path = era_volume::volume_path(archive_path, 0);
        let archive_path = vol0_path.as_path();
        let has_ckpt = async_regular_file_exists(archive_path).await?
            && volume_has_checkpoint(archive_path).await?;
        let checkpoint_volume = if has_ckpt {
            CheckpointManager::find_checkpoint_volume(archive_path)
                .await?
                .map(|(path, _)| path)
        } else {
            None
        };

        Ok(Self {
            archive_path: vol0_path,
            checkpoint_volume,
            checkpoint_manager: None,
        })
    }

    /// Open and authenticate a recovery session using a password.
    pub async fn open(archive_path: &Path, password: &str) -> Result<Self> {
        let providers: Vec<Box<dyn crate::auth::AuthProvider>> = vec![Box::new(
            crate::auth::PasswordProvider::new(password.to_string()),
        )];
        Self::open_with_providers(archive_path, providers).await
    }

    /// Open and authenticate a recovery session using explicit credential providers.
    pub async fn open_with_providers(
        archive_path: &Path,
        providers: Vec<Box<dyn crate::auth::AuthProvider>>,
    ) -> Result<Self> {
        let vol0_path = era_volume::volume_path(archive_path, 0);
        let parent_dir = CheckpointManager::parent_dir_or_dot(&vol0_path);
        let volume_name = vol0_path
            .file_name()
            .ok_or_else(|| EraError::InvalidFormat("Invalid archive file name".into()))?;
        let backend = LocalStorageBackend::new(parent_dir);
        let reader = VolumeReader::open(&backend, Path::new(volume_name)).await?;
        let header = reader.header().clone();
        let (session, volume_key) =
            crate::auth::unlock_header_session_async(header.clone(), providers).await?;
        Self::open_with_session(
            &vol0_path,
            &session,
            &volume_key,
            *header.salt(),
            *header.archive_id().0.as_bytes(),
            header.epoch_id(),
        )
        .await
    }

    /// Open a recovery session with pre-unlocked cryptographic keys.
    pub async fn open_with_session(
        archive_path: &Path,
        session: &era_crypto::KeySession,
        volume_key: &era_crypto::VolumeKey,
        salt: [u8; 16],
        archive_id: [u8; 16],
        epoch_id: u32,
    ) -> Result<Self> {
        let mut manager = Self::new(archive_path).await?;
        manager
            .load_checkpoint(session, volume_key, salt, archive_id, epoch_id)
            .await?;
        Ok(manager)
    }

    /// Decrypt and load the durable checkpoint into this `RecoveryManager`.
    pub async fn load_checkpoint(
        &mut self,
        session: &era_crypto::KeySession,
        volume_key: &era_crypto::VolumeKey,
        salt: [u8; 16],
        archive_id: [u8; 16],
        epoch_id: u32,
    ) -> Result<bool> {
        if self.checkpoint_volume.is_none() {
            return Ok(false);
        }
        let mgr = CheckpointManager::load_from_durable_checkpoint(
            &self.archive_path,
            session,
            volume_key,
            salt,
            archive_id,
            epoch_id,
        )
        .await?;
        self.checkpoint_manager = Some(mgr);
        Ok(true)
    }

    /// Check if an unauthenticated durable checkpoint footer pointer exists on disk.
    pub fn has_checkpoint(&self) -> bool {
        self.checkpoint_volume.is_some()
    }

    /// Check if authenticated recovery state is loaded and ready.
    pub fn can_recover(&self) -> bool {
        self.checkpoint_manager.is_some()
    }

    /// Check if a file was already completed before interruption
    pub fn is_file_completed(&self, path: &Path) -> bool {
        self.checkpoint_manager
            .as_ref()
            .map(|m| m.is_file_completed(path))
            .unwrap_or(false)
    }

    /// Get the location of a chunk if it was already written
    /// Uses reference to avoid cloning the entire map
    pub fn get_chunk_location(&self, hash: &ChunkHash) -> Option<BlockLocation> {
        self.checkpoint_manager
            .as_ref()
            .and_then(|m| m.get_chunk_location(hash).cloned())
    }

    /// Get all completed files
    pub fn completed_files(&self) -> Vec<PathBuf> {
        self.checkpoint_manager
            .as_ref()
            .map(|m| m.checkpoint().get_completed_files())
            .unwrap_or_default()
    }

    /// Get the in-progress file if any
    pub fn in_progress_file(&self) -> Option<&InProgressFile> {
        self.checkpoint_manager
            .as_ref()
            .and_then(|m| m.checkpoint().in_progress_file.as_ref())
    }

    /// Get total bytes written before interruption
    pub fn bytes_written(&self) -> u64 {
        self.checkpoint_manager
            .as_ref()
            .map(|m| m.checkpoint().total_bytes_written)
            .unwrap_or(0)
    }

    /// Get the current volume number from checkpoint
    pub fn current_volume(&self) -> u16 {
        self.checkpoint_manager
            .as_ref()
            .map(|m| m.checkpoint().current_volume)
            .unwrap_or(0)
    }

    /// Get the current offset from checkpoint
    pub fn current_offset(&self) -> u64 {
        self.checkpoint_manager
            .as_ref()
            .map(|m| m.checkpoint().current_offset)
            .unwrap_or(0)
    }

    /// Clean up checkpoint after successful archive completion
    pub fn cleanup(self) -> Result<()> {
        if let Some(manager) = self.checkpoint_manager {
            info!(
                "Cleaning up checkpoint for {:?}",
                self.archive_path.display()
            );
            manager.delete()?;
        } else if self.checkpoint_volume.is_some() {
            info!(
                "Cleaning up checkpoint pointers for {:?}",
                self.archive_path.display()
            );
            CheckpointManager::load_or_create(&self.archive_path)?.delete()?;
        }
        Ok(())
    }

    /// Truncate the archive file to the last committed data boundary.
    ///
    /// Reads the footer's `data_end_offset` and truncates the file to that
    /// size, removing any partial writes past the last committed point.
    /// This implements CLAUDE.md §6 Step 4.
    ///
    /// Returns the new file size, or an error if the archive has no valid footer.
    pub async fn truncate_to_checkpoint(&self) -> Result<u64> {
        self.truncate_to_checkpoint_with_manifest(None).await
    }

    pub async fn truncate_to_checkpoint_with_manifest(
        &self,
        manifest: Option<&era_common::ArchiveManifest>,
    ) -> Result<u64> {
        self.truncate_to_checkpoint_with_cancel_flag_and_manifest(
            Arc::new(AtomicBool::new(false)),
            manifest,
        )
        .await
    }

    async fn truncate_to_checkpoint_with_cancel_flag_and_manifest(
        &self,
        cancel_flag: Arc<AtomicBool>,
        manifest: Option<&era_common::ArchiveManifest>,
    ) -> Result<u64> {
        match tokio::fs::symlink_metadata(&self.archive_path).await {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(EraError::Security(format!(
                    "Refusing to truncate symlink archive path: {}",
                    self.archive_path.display()
                )));
            }
            Ok(meta) if !meta.file_type().is_file() => {
                return Err(EraError::InvalidFormat(format!(
                    "Refusing to truncate non-regular archive path: {}",
                    self.archive_path.display()
                )));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(EraError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("Archive not found: {:?}", self.archive_path),
                )));
            }
            Err(err) => return Err(EraError::Io(err)),
        }

        if cancel_flag.load(Ordering::Relaxed) {
            return Err(EraError::Other(
                "Operation cancelled during truncate_to_checkpoint".into(),
            ));
        }

        // Open single VolumeReader for all operations (TOCTOU fix)
        let parent_dir = CheckpointManager::parent_dir_or_dot(&self.archive_path);
        let backend = LocalStorageBackend::new(parent_dir);
        let volume_name = self.archive_path.file_name().unwrap_or_default();
        let reader = VolumeReader::open(&backend, Path::new(volume_name)).await?;

        let data_end = reader.footer().map(|f| f.data_end_offset()).unwrap_or(0);
        if data_end == 0 {
            return Err(EraError::InvalidConfig(
                "Cannot truncate: no valid footer with data_end_offset".into(),
            ));
        }

        // Structural integrity check: ensure truncation doesn't destroy manifest block.
        if let Some(footer) = reader.footer() {
            if footer.has_manifest() {
                let manifest_offset = footer.manifest_offset();
                let header_bytes = reader.read_raw(manifest_offset, BlockHeader::SIZE).await?;
                let header = BlockHeader::from_bytes(&header_bytes).ok_or_else(|| {
                    EraError::IntegrityError(format!(
                        "Corrupt BlockHeader at manifest offset {}",
                        manifest_offset
                    ))
                })?;
                let manifest_block_end = manifest_offset
                    .checked_add(BlockHeader::SIZE as u64)
                    .and_then(|v| v.checked_add(u64::from(header.length)))
                    .ok_or_else(|| {
                        EraError::IntegrityError("Manifest block end offset overflow".into())
                    })?;
                if data_end < manifest_block_end {
                    return Err(EraError::IntegrityError(format!(
                        "data_end ({}) is below manifest block end ({}); truncation would destroy manifest",
                        data_end, manifest_block_end
                    )));
                }
            }
        }

        // Unconditionally enforce authenticated manifest committed_ends regardless of footer state.
        if let Some(manifest) = manifest {
            let committed_ends = &manifest.volume_committed_ends;
            let seq = reader.header().volume_sequence();
            if let Some(&committed_end) = committed_ends.get(usize::from(seq)) {
                if data_end < committed_end {
                    return Err(EraError::IntegrityError(format!(
                        "Volume {} footer data_end_offset {} is less than manifest committed end {}. \
                         This indicates footer corruption or manifest mismatch.",
                        seq, data_end, committed_end
                    )));
                }
            }
        }

        if cancel_flag.load(Ordering::Relaxed) {
            return Err(EraError::Other(
                "Operation cancelled during truncate_to_checkpoint".into(),
            ));
        }

        self.truncate_file_with_cancel_flag(data_end, cancel_flag)
            .await?;

        info!(
            "Truncated {:?} to {} bytes (data_end_offset from footer)",
            self.archive_path, data_end
        );

        Ok(data_end)
    }

    async fn truncate_file_with_cancel_flag(
        &self,
        data_end: u64,
        cancel_flag: Arc<AtomicBool>,
    ) -> Result<()> {
        let archive_path = self.archive_path.clone();
        let cancel_flag_clone = Arc::clone(&cancel_flag);
        spawn_blocking(move || {
            #[cfg(test)]
            cancel_test_hook::checkpoint();

            if cancel_flag_clone.load(Ordering::Relaxed) {
                return Err(EraError::Other(
                    "Operation cancelled during truncate_to_checkpoint".into(),
                ));
            }
            let file = CheckpointManager::open_regular_file_no_follow(&archive_path, true)?;

            if cancel_flag_clone.load(Ordering::Relaxed) {
                return Err(EraError::Other(
                    "Operation cancelled during truncate_to_checkpoint".into(),
                ));
            }

            file.set_len(data_end)?;

            if cancel_flag_clone.load(Ordering::Relaxed) {
                return Err(EraError::Other(
                    "Operation cancelled during truncate_to_checkpoint".into(),
                ));
            }

            file.sync_all()?;
            Ok::<(), EraError>(())
        })
        .await
        .map_err(|e| EraError::Other(format!("spawn_blocking join error: {}", e)))??;
        Ok(())
    }
}

/// Strategy for handling recovery
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryStrategy {
    /// Start fresh, ignoring any checkpoint
    StartFresh,

    /// Resume from checkpoint, skipping already-processed files
    Resume,

    /// Abort - return error if checkpoint exists, requiring user decision
    Abort,
}

/// Options for recovery behavior
#[derive(Debug, Clone)]
pub struct RecoveryOptions {
    /// Strategy to use when checkpoint exists
    pub strategy: RecoveryStrategy,

    /// Whether to verify chunks before skipping them
    pub verify_existing_chunks: bool,

    /// Whether to backup the incomplete archive before recovery
    pub backup_before_recovery: bool,
}

impl Default for RecoveryOptions {
    fn default() -> Self {
        Self {
            strategy: RecoveryStrategy::Resume,
            verify_existing_chunks: false, // Skip verification for speed
            backup_before_recovery: false,
        }
    }
}

impl RecoveryOptions {
    /// Create options that start fresh (no recovery)
    pub fn start_fresh() -> Self {
        Self {
            strategy: RecoveryStrategy::StartFresh,
            ..Default::default()
        }
    }

    /// Create options that resume from checkpoint
    pub fn resume() -> Self {
        Self {
            strategy: RecoveryStrategy::Resume,
            ..Default::default()
        }
    }

    /// Create options that resume with verification
    pub fn resume_with_verification() -> Self {
        Self {
            strategy: RecoveryStrategy::Resume,
            verify_existing_chunks: true,
            ..Default::default()
        }
    }
}

pub struct RecoverableWriter {
    checkpoint: CheckpointManager,
    options: RecoveryOptions,
}

impl std::fmt::Debug for RecoverableWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoverableWriter")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

impl RecoverableWriter {
    /// Create a recoverable writer for in-memory checkpoint tracking only.
    pub async fn new(archive_path: &Path, options: RecoveryOptions) -> Result<Self> {
        // Handle Abort strategy - return error if checkpoint exists
        if options.strategy == RecoveryStrategy::Abort
            && CheckpointManager::exists(archive_path).await?
        {
            return Err(EraError::CheckpointError(
                "Checkpoint exists and Abort strategy specified. \
                 Use Resume to continue or StartFresh to discard progress."
                    .into(),
            ));
        }

        match tokio::fs::symlink_metadata(archive_path).await {
            Ok(meta) if !meta.file_type().is_file() => {
                return Err(EraError::InvalidFormat(format!(
                    "Refusing non-regular or symlink archive path: {}",
                    archive_path.display()
                )));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(EraError::Io(err)),
        }

        // Determine whether to use existing checkpoint or create new
        let checkpoint = match options.strategy {
            RecoveryStrategy::StartFresh => {
                // Delete any existing checkpoint and start fresh
                if CheckpointManager::exists(archive_path).await? {
                    warn!(
                        "Starting fresh, deleting existing checkpoint for {:?}",
                        archive_path.display()
                    );
                    let archive_path_owned = archive_path.to_path_buf();
                    tokio::task::spawn_blocking(move || -> Result<()> {
                        let old = CheckpointManager::load_or_create(&archive_path_owned)?;
                        old.delete()
                    })
                    .await
                    .map_err(|e| {
                        EraError::AsyncError(format!("checkpoint delete task failed: {e}"))
                    })??;
                }
                CheckpointManager::new(archive_path)
            }
            RecoveryStrategy::Resume => {
                return Err(EraError::CheckpointError(
                    "RecoverableWriter does not support durable resume. \
                     Use ArchiveWriterBuilder with recovery_options(RecoveryOptions::resume()) \
                     to load an in-volume checkpoint."
                        .into(),
                ));
            }
            RecoveryStrategy::Abort => {
                return Err(EraError::CheckpointError(
                    "Abort strategy specified but no checkpoint exists to abort. \
                     Use StartFresh to begin a new archive."
                        .into(),
                ));
            }
        };

        Ok(Self {
            checkpoint,
            options,
        })
    }

    /// Check if a file should be skipped (already processed)
    pub fn should_skip_file(&self, path: &Path) -> bool {
        self.options.strategy == RecoveryStrategy::Resume && self.checkpoint.is_file_completed(path)
    }

    /// Check if a chunk was already written
    pub fn get_existing_chunk(&self, hash: &ChunkHash) -> Option<BlockLocation> {
        if self.options.strategy == RecoveryStrategy::Resume {
            self.checkpoint.get_chunk_location(hash).cloned()
        } else {
            None
        }
    }

    /// Record that a file has been completed
    pub fn mark_file_completed(&mut self, path: &Path) -> Result<()> {
        self.checkpoint.mark_file_completed(path)
    }

    /// Record that a chunk has been written
    pub fn record_chunk(&mut self, hash: ChunkHash, location: BlockLocation) -> Result<()> {
        self.checkpoint.record_chunk(hash, location)
    }

    /// Start tracking a new file
    pub fn start_file(&mut self, path: &Path, size: u64) -> Result<()> {
        self.checkpoint.start_file(path, size)
    }

    /// Update progress on current file
    pub fn update_progress(&mut self, bytes_added: u64, chunks_added: u32) -> Result<()> {
        self.checkpoint
            .update_file_progress(bytes_added, chunks_added)
    }

    /// Update volume position
    pub fn update_position(&mut self, volume: u16, offset: u64, bytes: u64) -> Result<()> {
        self.checkpoint.update_position(volume, offset, bytes)
    }

    #[deprecated(
        since = "2.2.0",
        note = "Use commit_to_volume() for checkpoint persistence"
    )]
    pub fn sync(&mut self) -> Result<()> {
        #[allow(deprecated)]
        self.checkpoint.sync()
    }

    /// Finalize and clean up checkpoint after successful completion
    pub fn finalize(self) -> Result<()> {
        self.checkpoint.delete()
    }

    /// Get the checkpoint (for reading state)
    pub fn checkpoint(&self) -> &Checkpoint {
        self.checkpoint.checkpoint()
    }

    /// Get the recovery options
    pub fn options(&self) -> &RecoveryOptions {
        &self.options
    }
}

// ============ Unit Tests (TDD) ============

#[cfg(test)]
mod tests {
    use super::*;
    use era_common::VolumeId;
    use std::sync::mpsc;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    use tempfile::TempDir;

    fn test_hash(byte: u8) -> ChunkHash {
        ChunkHash::from_bytes([byte; 32])
    }

    fn test_location(offset: u64, size: u32) -> BlockLocation {
        BlockLocation::single(VolumeId::default(), 0, offset, size)
    }

    // ============ RecoveryStatus Tests ============

    #[tokio::test]
    async fn test_analyze_no_checkpoint() {
        let temp = TempDir::new().unwrap();
        let archive_path = temp.path().join("test.era");

        let status = RecoveryManager::analyze(&archive_path).await.unwrap();

        assert!(!status.checkpoint_exists);
        assert!(!status.archive_exists);
        assert!(!status.recovery_needed);
        assert!(status.completed_files.is_empty());
        assert!(status.in_progress_file.is_none());
    }

    // ============ RecoveryManager Tests ============

    #[tokio::test]
    async fn test_recovery_manager_no_checkpoint() {
        let temp = TempDir::new().unwrap();
        let archive_path = temp.path().join("test.era");

        let manager = RecoveryManager::new(&archive_path).await.unwrap();

        assert!(!manager.can_recover());
        assert!(!manager.is_file_completed(Path::new("/any/file.txt")));
        assert!(manager.completed_files().is_empty());
    }

    // ============ RecoveryOptions Tests ============

    #[test]
    fn test_recovery_options_default() {
        let opts = RecoveryOptions::default();
        assert_eq!(opts.strategy, RecoveryStrategy::Resume);
        assert!(!opts.verify_existing_chunks);
    }

    #[test]
    fn test_recovery_options_start_fresh() {
        let opts = RecoveryOptions::start_fresh();
        assert_eq!(opts.strategy, RecoveryStrategy::StartFresh);
    }

    // ============ RecoverableWriter Tests ============

    #[tokio::test]
    async fn test_recoverable_writer_new_fresh() {
        let temp = TempDir::new().unwrap();
        let archive_path = temp.path().join("test.era");

        let writer = RecoverableWriter::new(&archive_path, RecoveryOptions::start_fresh())
            .await
            .unwrap();

        assert!(!writer.should_skip_file(Path::new("/any/file.txt")));
        assert!(writer.get_existing_chunk(&test_hash(1)).is_none());
    }

    #[tokio::test]
    async fn test_recoverable_writer_abort_without_checkpoint() {
        let temp = TempDir::new().unwrap();
        let archive_path = temp.path().join("test.era");

        let opts = RecoveryOptions {
            strategy: RecoveryStrategy::Abort,
            ..Default::default()
        };
        // Abort strategy should return a CheckpointError, not panic
        let result = RecoverableWriter::new(&archive_path, opts).await;
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(err, era_common::EraError::CheckpointError(_)),
            "Expected CheckpointError, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn test_recoverable_writer_resume_is_explicitly_unsupported() {
        let temp = TempDir::new().unwrap();
        let archive_path = temp.path().join("test.era");

        let err = RecoverableWriter::new(&archive_path, RecoveryOptions::resume())
            .await
            .unwrap_err();

        assert!(
            matches!(err, era_common::EraError::CheckpointError(_)),
            "Expected CheckpointError, got: {err:?}"
        );

        let msg = err.to_string();
        assert!(
            msg.contains("does not support durable resume") && msg.contains("ArchiveWriterBuilder"),
            "resume error should direct callers to the supported durable path, got: {msg}"
        );
    }

    #[tokio::test]
    async fn test_recoverable_writer_tracking() {
        let temp = TempDir::new().unwrap();
        let archive_path = temp.path().join("test.era");

        let mut writer = RecoverableWriter::new(&archive_path, RecoveryOptions::start_fresh())
            .await
            .unwrap();

        // Track progress
        writer
            .start_file(Path::new("/new_file.txt"), 10000)
            .unwrap();
        writer.update_progress(5000, 3).unwrap();
        writer
            .record_chunk(test_hash(99), test_location(500, 250))
            .unwrap();
        writer
            .mark_file_completed(Path::new("/new_file.txt"))
            .unwrap();
        writer.update_position(0, 1000, 1000).unwrap();

        // Verify state
        let cp = writer.checkpoint();
        assert!(cp.is_file_completed(Path::new("/new_file.txt")));
        assert!(cp.get_chunk_location(&test_hash(99)).is_some());
        assert_eq!(cp.total_bytes_written, 1000);

        #[allow(deprecated)]
        writer.sync().unwrap();
        writer.finalize().unwrap();

        // V2.2: Checkpoint is no longer a sidecar file, so this check is no longer valid
        // assert!(!CheckpointManager::exists(&archive_path));
    }

    #[tokio::test]
    async fn test_truncate_to_checkpoint_respects_pre_cancellation() {
        let temp = TempDir::new().unwrap();
        let archive_path = temp.path().join("cancel_truncate.era");
        std::fs::write(&archive_path, vec![0u8; 1024]).unwrap();

        let manager = RecoveryManager::new(&archive_path).await.unwrap();
        let cancelled = Arc::new(AtomicBool::new(true));

        let result = manager
            .truncate_to_checkpoint_with_cancel_flag_and_manifest(Arc::clone(&cancelled), None)
            .await;

        assert!(
            result.is_err(),
            "cancelled truncate must return explicit error"
        );
        let msg = result.unwrap_err().to_string().to_lowercase();
        assert!(
            msg.contains("cancel"),
            "expected cancellation error message, got: {msg}"
        );
        assert!(
            cancelled.load(Ordering::Relaxed),
            "test cancellation flag should remain set"
        );
    }

    #[tokio::test]
    async fn test_truncate_to_checkpoint_respects_inflight_cancellation() {
        let temp = TempDir::new().unwrap();
        let archive_path = temp.path().join("cancel_truncate_inflight.era");
        std::fs::write(&archive_path, vec![0u8; 4096]).unwrap();

        let manager = RecoveryManager::new(&archive_path).await.unwrap();

        let (entered_tx, entered_rx) = mpsc::channel();
        let (proceed_tx, proceed_rx) = mpsc::channel();
        cancel_test_hook::install(cancel_test_hook::Hook {
            entered_tx,
            proceed_rx,
        });

        let cancelled = Arc::new(AtomicBool::new(false));
        let cancel_for_task = Arc::clone(&cancelled);
        let task = tokio::spawn(async move {
            manager
                .truncate_file_with_cancel_flag(1024, cancel_for_task)
                .await
        });

        tokio::task::spawn_blocking(move || {
            entered_rx.recv_timeout(std::time::Duration::from_secs(30))
        })
        .await
        .expect("join while waiting for blocking truncate hook")
        .expect("spawn_blocking truncate closure should enter before cancellation");
        cancelled.store(true, Ordering::Relaxed);
        proceed_tx
            .send(())
            .expect("should release blocking truncate hook");

        let result = task.await.expect("join should succeed");
        cancel_test_hook::clear();

        assert!(
            result.is_err(),
            "in-flight cancelled truncate must return explicit error"
        );
        let msg = result.unwrap_err().to_string().to_lowercase();
        assert!(
            msg.contains("cancel"),
            "expected cancellation error message, got: {msg}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn r4_m35_m36_recoverable_writer_refuses_symlinks_without_modifying_target() {
        use std::os::unix::fs::symlink;
        let temp = TempDir::new().unwrap();
        let real = temp.path().join("real_rw.era");
        let link = temp.path().join("link_rw.era");

        let mut cfg = era_common::ArchiveConfig {
            erasure: None,
            ..Default::default()
        };
        cfg.encryption.kdf_memory_cost = 1024;
        cfg.encryption.kdf_time_cost = 1;
        cfg.compression.algorithm = era_common::CompressionAlgorithm::None;

        {
            let mut w = crate::ArchiveWriter::builder(&real)
                .password("pw")
                .config(cfg)
                .enable_erasure(false)
                .enable_checkpoint(true)
                .build()
                .await
                .unwrap();
            w.add_bytes("a.txt", b"real checkpoint content")
                .await
                .unwrap();
            w.commit_checkpoint().await.unwrap();
        }
        symlink(&real, &link).unwrap();

        let real_before = std::fs::read(&real).unwrap();
        let res = RecoverableWriter::new(&link, RecoveryOptions::start_fresh()).await;
        assert_eq!(
            std::fs::read(&real).unwrap(),
            real_before,
            "R4-M35/M36: symlinked archive path must NEVER clear/modify target volume footer: {res:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn r2_f01_truncate_to_checkpoint_refuses_symlink_without_mutating_victim() {
        use std::io::Write;
        use std::os::unix::fs::symlink;

        let temp = TempDir::new().unwrap();
        let real = temp.path().join("real_trunc.era");
        let link = temp.path().join("link_trunc.era");

        let mut cfg = era_common::ArchiveConfig {
            erasure: None,
            ..Default::default()
        };
        cfg.encryption.kdf_memory_cost = 1024;
        cfg.encryption.kdf_time_cost = 1;
        cfg.compression.algorithm = era_common::CompressionAlgorithm::None;

        {
            let mut w = crate::ArchiveWriter::builder(&real)
                .password("pw")
                .config(cfg)
                .enable_erasure(false)
                .enable_checkpoint(true)
                .build()
                .await
                .unwrap();
            w.add_bytes("a.txt", b"victim data").await.unwrap();
            w.commit_checkpoint().await.unwrap();
        }
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&real)
                .unwrap();
            f.write_all(&[0x5Au8; 4096]).unwrap();
        }
        symlink(&real, &link).unwrap();

        let real_before = std::fs::read(&real).unwrap();
        let mgr = RecoveryManager::new(&link).await.unwrap();

        let full_err = mgr
            .truncate_to_checkpoint()
            .await
            .expect_err("truncate_to_checkpoint must refuse symlink archive_path");
        assert!(
            matches!(full_err, EraError::Security(_)),
            "expected Security error for symlink archive_path, got: {full_err:?}"
        );
        assert_eq!(
            std::fs::read(&real).unwrap(),
            real_before,
            "victim file must remain unmodified after symlink rejection"
        );

        let direct_err = mgr
            .truncate_file_with_cancel_flag(0, Arc::new(AtomicBool::new(false)))
            .await
            .expect_err("direct truncate_file_with_cancel_flag must reject symlinks (O_NOFOLLOW)");
        assert!(
            matches!(direct_err, EraError::Io(_)),
            "expected IO/ELOOP error on O_NOFOLLOW open, got: {direct_err:?}"
        );
        assert_eq!(
            std::fs::read(&real).unwrap(),
            real_before,
            "TOCTOU symlink target must NEVER be truncated by truncate_file_with_cancel_flag"
        );
    }

    #[tokio::test]
    async fn r2_f02_analyze_and_new_propagate_non_not_found_io_errors() {
        let temp = TempDir::new().unwrap();
        let blocker_file = temp.path().join("not_a_dir");
        std::fs::write(&blocker_file, b"regular file").unwrap();
        let invalid_child = blocker_file.join("archive.era");

        let analyze_err = RecoveryManager::analyze(&invalid_child)
            .await
            .expect_err("ENOTDIR from analyze() must propagate instead of returning Ok(false)");
        assert!(
            matches!(analyze_err, EraError::Io(_)),
            "expected Io error from analyze(), got: {analyze_err:?}"
        );

        let new_res = RecoveryManager::new(&invalid_child).await;
        match new_res {
            Err(EraError::Io(_)) => {}
            Err(other) => panic!("expected Io error from RecoveryManager::new(), got: {other:?}"),
            Ok(_) => panic!("ENOTDIR from RecoveryManager::new() must propagate"),
        }
    }
}
