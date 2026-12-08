//! # WAL-Based Binary Checkpoints
//!
//! **CRITICAL CHANGE (v2.2):** Checkpoints are now self-contained blocks inside the volume.
//!
//! ## Previous Design (DELETED)
//! - Sidecar `.checkpoint` files (VIOLATED self-containment)
//! - JSON serialization (slow)
//! - Separate HMAC files
//!
//! ## New Design
//! - Checkpoints written as `BlockType::Checkpoint` typed blocks
//! - `rkyv` zero-copy serialization
//! - Footer's `last_checkpoint_offset` creates a linked list
//! - **Cold Recovery**: Reconstruct from volume alone, no external files
//!
//! ## Migration Note
//! Code using the old `CheckpointManager` API will need updates.
//! The new API is simpler and more secure.

use rkyv::{Archive, Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use era_common::{BlockLocation, BlockType, ChunkHash, EraError, Result};
use era_crypto::{KeySession, VolumeKey};
use era_storage::StorageWriter;

/// Checkpoint format version (rkyv-based, v2.2+)
pub const CHECKPOINT_VERSION: u32 = 3;

const CHECKPOINT_ENVELOPE_MAGIC: &[u8; 5] = b"ECKP\x01";
const CHECKPOINT_FLAG_ZSTD: u8 = 0x01;
const CHECKPOINT_ENVELOPE_HEADER_LEN: usize = 18;
const MAX_CHECKPOINT_CHUNKS: usize = 256;
const MAX_CHECKPOINT_PLAINTEXT_SIZE: usize = 256 * 1024 * 1024;
const CHECKPOINT_CHUNK_PAYLOAD_CAP: usize = 4 * 1024 * 1024;
const CHECKPOINT_CONTINUATION_FLAG: u64 = 1u64 << 62;

/// Checkpoint record for crash recovery
///
/// This structure contains all the state needed to resume archival
/// after a crash or kill -9.
///
/// **NEW IN V3:**
/// - Uses `rkyv` for zero-copy deserialization
/// - Stored as typed block in volume (no sidecar files)
/// - Linked via footer's `last_checkpoint_offset`
#[derive(Archive, Deserialize, Serialize, Debug, Clone, bytecheck::CheckBytes)]
pub struct Checkpoint {
    /// Checkpoint format version (current: 3)
    pub version: u32,
    /// Unix timestamp when checkpoint was created
    pub timestamp: u64,
    /// Current volume sequence number
    pub current_volume: u16,
    /// Current write offset in the volume
    pub current_offset: u64,
    /// Total bytes written across all volumes
    pub total_bytes_written: u64,
    /// Number of files processed so far
    pub total_files_processed: u32,
    /// Number of chunks written
    pub chunks_written: u64,
    /// Chunk hash → BlockLocation mapping (partial index)
    ///
    /// This is a subset of the full index containing only chunks
    /// written since the last checkpoint. Full index is reconstructed
    /// by merging all checkpoints.
    pub written_chunks: HashMap<ChunkHash, BlockLocation>,
    /// Path to the in-progress file (if any)
    pub in_progress_file: Option<InProgressFile>,
    /// Source files that have been fully processed (backward compatibility)
    pub completed_files: HashSet<String>,
}

/// Tracks progress within a file being processed
#[derive(Archive, Deserialize, Serialize, Debug, Clone, bytecheck::CheckBytes)]
pub struct InProgressFile {
    /// Path to the file (as string for serialization)
    pub path: String,
    /// Total file size
    pub total_size: u64,
    /// Bytes processed so far
    pub bytes_processed: u64,
    /// Number of chunks written from this file
    pub chunks_written: u32,
}

impl Checkpoint {
    /// Create a new checkpoint record
    pub fn new(
        current_volume: u16,
        current_offset: u64,
        total_bytes_written: u64,
        total_files_processed: u32,
        chunks_written: u64,
        written_chunks: HashMap<ChunkHash, BlockLocation>,
    ) -> Self {
        Self {
            version: CHECKPOINT_VERSION,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or(std::time::Duration::from_secs(0))
                .as_secs(),
            current_volume,
            current_offset,
            total_bytes_written,
            total_files_processed,
            chunks_written,
            written_chunks,
            in_progress_file: None,
            completed_files: HashSet::new(),
        }
    }

    /// Serialize to bytes using rkyv (zero-copy)
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        rkyv::to_bytes::<rkyv::rancor::Error>(self)
            .map(|bytes| bytes.to_vec())
            .map_err(|e| EraError::Serialization(format!("Failed to serialize checkpoint: {}", e)))
    }

    /// Deserialize from bytes with validation
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let checkpoint = rkyv::from_bytes::<Self, rkyv::rancor::Error>(bytes).map_err(|e| {
            EraError::Deserialization(format!("Checkpoint validation failed: {}", e))
        })?;

        // V2-SEC-09: Post-deserialize bounds validation to prevent memory exhaustion
        // from maliciously crafted checkpoint data
        const MAX_CHECKPOINT_ENTRIES: usize = 10_000_000;
        if checkpoint.written_chunks.len() > MAX_CHECKPOINT_ENTRIES {
            return Err(EraError::InvalidFormat(format!(
                "Checkpoint written_chunks exceeds maximum: {} > {}",
                checkpoint.written_chunks.len(),
                MAX_CHECKPOINT_ENTRIES
            )));
        }
        if checkpoint.completed_files.len() > MAX_CHECKPOINT_ENTRIES {
            return Err(EraError::InvalidFormat(format!(
                "Checkpoint completed_files exceeds maximum: {} > {}",
                checkpoint.completed_files.len(),
                MAX_CHECKPOINT_ENTRIES
            )));
        }

        if checkpoint.version != CHECKPOINT_VERSION {
            return Err(EraError::Deserialization(format!(
                "Checkpoint version mismatch: expected {}, found {}",
                CHECKPOINT_VERSION, checkpoint.version
            )));
        }

        Ok(checkpoint)
    }

    /// Get the size of the serialized checkpoint
    pub fn serialized_size(&self) -> Result<usize> {
        self.to_bytes().map(|bytes| bytes.len())
    }

    /// Set the in-progress file
    pub fn set_in_progress(&mut self, path: PathBuf, total_size: u64) {
        self.in_progress_file = Some(InProgressFile {
            path: path.to_string_lossy().to_string(),
            total_size,
            bytes_processed: 0,
            chunks_written: 0,
        });
    }

    /// Update progress for the in-progress file
    pub fn update_progress(&mut self, bytes_processed: u64, chunks_written: u32) {
        if let Some(ref mut in_progress) = self.in_progress_file {
            in_progress.bytes_processed = bytes_processed;
            in_progress.chunks_written = chunks_written;
        }
    }

    /// Mark current file as complete
    pub fn mark_file_complete(&mut self) {
        self.in_progress_file = None;
        self.total_files_processed += 1;
    }

    /// Get completed files as PathBuf vector (helper for recovery module)
    pub fn get_completed_files(&self) -> Vec<PathBuf> {
        self.completed_files.iter().map(PathBuf::from).collect()
    }

    /// Check if a file has been completed (for tests)
    pub fn is_file_completed(&self, path: &Path) -> bool {
        self.completed_files
            .contains(&path.to_string_lossy().to_string())
    }

    /// Get chunk location from checkpoint (for tests)
    pub fn get_chunk_location(&self, hash: &ChunkHash) -> Option<&BlockLocation> {
        self.written_chunks.get(hash)
    }
}

/// CheckpointManager - Manages writing and reading checkpoints
///
/// **NEW IMPLEMENTATION (v2.2):**
/// - No more sidecar files
/// - Checkpoints written as typed blocks to volume
/// - Footer's `last_checkpoint_offset` tracks latest checkpoint
pub struct CheckpointManager {
    /// Current checkpoint state
    checkpoint: Checkpoint,
    /// Archive output path (for compatibility with old API)
    archive_path: PathBuf,
    /// Monotonic counter incremented on any mutation to `checkpoint` so pre-encoded
    /// checkpoint buffers cannot become stale before commit.
    revision: u64,
}

/// Pre-encoded checkpoint envelope (rkyv + optional Zstd) with exact on-disk size,
/// reusable between capacity precheck and durable commit without double compression.
#[derive(Clone)]
pub struct EncodedCheckpoint {
    flags: u8,
    payload: Vec<u8>,
    disk_size: u64,
    revision: u64,
    summary_chunks_written: u64,
    summary_files_processed: u32,
}

impl EncodedCheckpoint {
    /// Exact total on-disk bytes (`BlockHeader` + AEAD ciphertext across root + continuation blocks).
    pub fn disk_size(&self) -> u64 {
        self.disk_size
    }

    pub(crate) fn matches_manager(&self, mgr: &CheckpointManager) -> bool {
        self.revision == mgr.revision
    }
}

impl CheckpointManager {
    /// Archive path associated with this checkpoint manager.
    pub fn archive_path(&self) -> &Path {
        &self.archive_path
    }

    /// Create a new checkpoint manager (does NOT create sidecar file)
    #[deprecated(
        since = "2.2.0",
        note = "Sidecar HMAC checkpoints were removed; use CheckpointManager::new() and commit_to_volume()"
    )]
    pub fn with_hmac_key(archive_path: impl AsRef<Path>, _hmac_key: [u8; 32]) -> Self {
        // HMAC key is ignored in new implementation (checkpoints are encrypted blocks)
        Self {
            checkpoint: Checkpoint::new(0, 0, 0, 0, 0, HashMap::new()),
            archive_path: archive_path.as_ref().to_path_buf(),
            revision: 0,
        }
    }

    /// Load or create a checkpoint (backward compatibility API)
    ///
    /// **MIGRATION WARNING:** Old sidecar checkpoints are NOT loaded.
    /// This returns a fresh checkpoint. Full checkpoint recovery requires
    /// `read_checkpoint()` with crypto params (VolumeReader + KeySession).
    #[deprecated(
        since = "2.2.0",
        note = "Does not load checkpoints from volume; use CheckpointManager::new() and read_checkpoint()"
    )]
    pub fn load_or_create(archive_path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            checkpoint: Checkpoint::new(0, 0, 0, 0, 0, HashMap::new()),
            archive_path: archive_path.as_ref().to_path_buf(),
            revision: 0,
        })
    }

    /// Load or create with HMAC key (backward compatibility)
    #[deprecated(
        since = "2.2.0",
        note = "Does not load checkpoints from volume; use CheckpointManager::new() and read_checkpoint()"
    )]
    #[allow(deprecated)]
    pub fn load_or_create_with_key(
        archive_path: impl AsRef<Path>,
        _hmac_key: Option<[u8; 32]>,
    ) -> Result<Self> {
        Self::load_or_create(archive_path)
    }

    pub(crate) fn parent_dir_or_dot(path: &Path) -> &Path {
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    }

    fn is_regular_non_symlink(path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file())
    }

    pub(crate) fn open_regular_file_no_follow(
        path: &Path,
        read_write: bool,
    ) -> std::io::Result<std::fs::File> {
        #[cfg(unix)]
        let file = {
            use rustix::fs::{open, Mode, OFlags};
            let access = if read_write {
                OFlags::RDWR
            } else {
                OFlags::RDONLY
            };
            let fd = open(
                path,
                access | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map_err(|errno| std::io::Error::from_raw_os_error(errno.raw_os_error()))?;
            std::fs::File::from(fd)
        };
        #[cfg(not(unix))]
        let file = {
            if !Self::is_regular_non_symlink(path) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing non-regular or symlink path: {}", path.display()),
                ));
            }
            std::fs::OpenOptions::new()
                .read(true)
                .write(read_write)
                .open(path)?
        };
        if !file.metadata()?.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing non-regular file: {}", path.display()),
            ));
        }
        Ok(file)
    }

    /// Read a volume's primary footer, falling back to the backup footer copy at
    /// `HEADER_SIZE` when the primary copy is unreadable.
    pub(crate) fn read_volume_footer_sync(path: &Path) -> Option<era_volume::Footer> {
        let mut file = Self::open_regular_file_no_follow(path, false).ok()?;
        Self::read_volume_footer_from_file(&mut file)
    }

    fn read_volume_footer_from_file(file: &mut std::fs::File) -> Option<era_volume::Footer> {
        use std::io::{Read, Seek, SeekFrom};

        let file_len = file.metadata().ok()?.len();
        if file_len < era_volume::FOOTER_SIZE as u64 {
            return None;
        }
        let mut buf = [0u8; era_volume::FOOTER_SIZE];
        if file
            .seek(SeekFrom::End(-(era_volume::FOOTER_SIZE as i64)))
            .is_ok()
            && file.read_exact(&mut buf).is_ok()
        {
            if let Ok(footer) = era_volume::Footer::from_bytes(&buf) {
                return Some(footer);
            }
        }
        if file_len < (era_volume::HEADER_SIZE + era_volume::FOOTER_SIZE) as u64 {
            return None;
        }
        if file
            .seek(SeekFrom::Start(era_volume::HEADER_SIZE as u64))
            .is_ok()
            && file.read_exact(&mut buf).is_ok()
        {
            if let Ok(footer) = era_volume::Footer::from_bytes(&buf) {
                return Some(footer);
            }
        }
        None
    }

    fn read_header_with_backup_sync(path: &Path) -> Option<era_volume::SuperHeader> {
        use std::io::{Read, Seek, SeekFrom};

        let mut buf = [0u8; era_volume::HEADER_SIZE];
        let mut file = Self::open_regular_file_no_follow(path, false).ok()?;
        if file.read_exact(&mut buf).is_ok() {
            if let Ok(hdr) = era_volume::SuperHeader::from_bytes(&buf) {
                return Some(hdr);
            }
        }
        let footer = Self::read_volume_footer_from_file(&mut file)?;
        let backup_offset = footer.backup_header_offset();
        if backup_offset < era_volume::DATA_REGION_START {
            return None;
        }
        file.seek(SeekFrom::Start(backup_offset)).ok()?;
        file.read_exact(&mut buf).ok()?;
        era_volume::SuperHeader::from_bytes(&buf).ok()
    }

    /// Discover existing sibling volumes belonging to the same `archive_id` as volume 0,
    /// handling stale `total_volumes` in volume 0's header after crash-mid-rotation.
    pub(crate) fn discover_archive_volumes_sync(archive_path: &Path) -> Vec<PathBuf> {
        const SCAN_TOLERANCE: u16 = 2;
        let max_cap = u16::try_from(era_common::ArchiveManifest::MAX_VOLUMES).unwrap_or(1024);
        let vol0_path = era_volume::volume_path(archive_path, 0);

        let Some(vol0_hdr) = Self::read_header_with_backup_sync(&vol0_path) else {
            return if Self::is_regular_non_symlink(&vol0_path) {
                vec![vol0_path]
            } else {
                Vec::new()
            };
        };
        let archive_id = vol0_hdr.archive_id();
        let mut max_total = vol0_hdr.total_volumes().max(1).min(max_cap);
        let mut found = vec![vol0_path.clone()];
        let mut seq: u16 = 1;
        while seq < max_total.saturating_add(SCAN_TOLERANCE).min(max_cap) {
            let sibling_path = era_volume::volume_path(&vol0_path, seq);
            if let Some(hdr) = Self::read_header_with_backup_sync(&sibling_path) {
                if hdr.archive_id() == archive_id && hdr.volume_sequence() == seq {
                    max_total = max_total
                        .max(hdr.total_volumes().min(max_cap))
                        .max(seq.saturating_add(1));
                    found.push(sibling_path);
                }
            }
            seq = seq.saturating_add(1);
        }
        found
    }

    /// Find the newest volume that carries a durable checkpoint.
    ///
    /// Probes sibling volumes belonging to the same `archive_id` newest-first so
    /// checkpoints on rotated volumes are discovered even if volume 0 still has a
    /// stale `total_volumes` header after a crash.
    pub(crate) async fn find_checkpoint_volume(
        archive_path: &Path,
    ) -> Result<Option<(std::path::PathBuf, era_volume::Footer)>> {
        let archive_path = archive_path.to_path_buf();
        tokio::task::spawn_blocking(
            move || -> Result<Option<(std::path::PathBuf, era_volume::Footer)>> {
                let volumes = Self::discover_archive_volumes_sync(&archive_path);
                for volume_path in volumes.into_iter().rev() {
                    if let Some(footer) = Self::read_volume_footer_sync(&volume_path) {
                        if footer.last_checkpoint_offset() > 0 {
                            return Ok(Some((volume_path, footer)));
                        }
                    }
                }
                Ok(None)
            },
        )
        .await
        .map_err(|e| EraError::AsyncError(format!("checkpoint-volume scan task failed: {e}")))?
    }

    /// Check if a checkpoint exists anywhere in the archive.
    ///
    /// Scans volume footers newest-first so checkpoints that rotated to a
    /// volume sequence > 0 are still discovered. Returns `false` if the file
    /// doesn't exist, is too small, or has no valid footer/checkpoint.
    pub async fn exists(archive_path: impl AsRef<Path>) -> Result<bool> {
        Ok(Self::find_checkpoint_volume(archive_path.as_ref())
            .await?
            .is_some())
    }

    /// Load checkpoint from durable storage (for resume-state validation tests).
    ///
    /// Opens the archive, reads the footer to find the checkpoint offset,
    /// then decrypts and deserializes the checkpoint block using the provided
    /// session and volume key.
    pub async fn load_from_durable_checkpoint(
        archive_path: impl AsRef<Path>,
        session: &KeySession,
        volume_key: &VolumeKey,
        salt: [u8; 16],
        archive_id: [u8; 16],
        epoch_id: u32,
    ) -> Result<Self> {
        let archive_path = archive_path.as_ref();
        let Some((checkpoint_path, _)) = Self::find_checkpoint_volume(archive_path).await? else {
            return Ok(Self {
                checkpoint: Checkpoint::new(0, 0, 0, 0, 0, std::collections::HashMap::new()),
                archive_path: archive_path.to_path_buf(),
                revision: 0,
            });
        };
        let backend =
            era_storage::LocalStorageBackend::new(Self::parent_dir_or_dot(&checkpoint_path));
        let file_name = checkpoint_path
            .file_name()
            .ok_or_else(|| EraError::InvalidFormat("Invalid archive file name".to_string()))?;

        let file_name_str = file_name.to_string_lossy();
        let volume_reader =
            era_volume::VolumeReader::open(&backend, std::path::Path::new(file_name_str.as_ref()))
                .await?;

        let footer = volume_reader
            .footer()
            .ok_or_else(|| EraError::InvalidFormat("No footer found in archive".to_string()))?;
        let checkpoint_offset = footer.last_checkpoint_offset();

        let nonce_context = salt;
        // A footer block id of 0 means "absent" for legacy v2.x volumes; passing
        // Some(0) would try a single wrong AEAD context and hard-fail instead of
        // reaching the canonical-header scan fallback.
        let checkpoint_block_id =
            (footer.last_checkpoint_block_id() != 0).then_some(footer.last_checkpoint_block_id());

        let checkpoint = read_checkpoint(
            &volume_reader,
            session,
            volume_key,
            nonce_context,
            archive_id,
            epoch_id,
            checkpoint_offset,
            checkpoint_block_id,
        )
        .await?;

        Ok(Self {
            checkpoint,
            archive_path: archive_path.to_path_buf(),
            revision: 0,
        })
    }

    /// Get mutable reference to checkpoint state
    pub fn checkpoint_mut(&mut self) -> &mut Checkpoint {
        self.revision = self.revision.wrapping_add(1);
        &mut self.checkpoint
    }

    /// Get reference to checkpoint state
    pub fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }

    /// Commit checkpoint by writing it as a typed block to the volume
    ///
    /// **NEW API:** Requires VolumeWriter to write checkpoint block.
    /// The old `commit()` method that wrote sidecar files is removed.
    #[allow(clippy::too_many_arguments)]
    pub async fn commit_to_volume<W: StorageWriter>(
        &self,
        volume_writer: &mut era_volume::VolumeWriter<W>,
        session: &KeySession,
        volume_key: &VolumeKey,
        nonce_context: [u8; 16],
        archive_id: [u8; 16],
        epoch_id: u32,
        block_id: u64,
    ) -> Result<u64> {
        write_checkpoint(
            volume_writer,
            session,
            volume_key,
            nonce_context,
            archive_id,
            epoch_id,
            block_id,
            &self.checkpoint,
        )
        .await
    }

    /// Pre-encode this checkpoint off the async executor, returning reusable compressed payload + exact disk size.
    pub async fn prepare_encoded_checkpoint(&self) -> Result<EncodedCheckpoint> {
        let checkpoint_owned = self.checkpoint.clone();
        let revision = self.revision;
        tokio::task::spawn_blocking(move || {
            encode_checkpoint_with_cap(&checkpoint_owned, CHECKPOINT_CHUNK_PAYLOAD_CAP, revision)
        })
        .await
        .map_err(|e| EraError::AsyncError(format!("Checkpoint encode task failed: {e}")))?
    }

    /// Commit a previously encoded checkpoint envelope without re-serializing or re-compressing it.
    #[allow(clippy::too_many_arguments)]
    pub async fn commit_encoded_to_volume<W: StorageWriter>(
        &self,
        volume_writer: &mut era_volume::VolumeWriter<W>,
        session: &KeySession,
        volume_key: &VolumeKey,
        nonce_context: [u8; 16],
        archive_id: [u8; 16],
        epoch_id: u32,
        block_id: u64,
        encoded: EncodedCheckpoint,
    ) -> Result<u64> {
        write_encoded_checkpoint_with_chunk_cap(
            volume_writer,
            session,
            volume_key,
            nonce_context,
            archive_id,
            epoch_id,
            block_id,
            encoded,
            CHECKPOINT_CHUNK_PAYLOAD_CAP,
        )
        .await
    }

    /// Compute exact total on-disk bytes (BlockHeader + sealed ciphertext across all
    /// envelope chunks) for committing this checkpoint.
    pub fn serialized_disk_size(&self) -> Result<u64> {
        checkpoint_disk_size_with_cap(&self.checkpoint, CHECKPOINT_CHUNK_PAYLOAD_CAP)
    }

    fn clear_volume_checkpoint_footer_sync(volume_path: &Path) -> Result<()> {
        match std::fs::symlink_metadata(volume_path) {
            Ok(meta) if meta.file_type().is_file() => {}
            Ok(_) => {
                return Err(EraError::InvalidFormat(format!(
                    "Refusing to modify non-regular or symlink checkpoint volume: {}",
                    volume_path.display()
                )));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(EraError::Io(err)),
        }

        let mut file =
            Self::open_regular_file_no_follow(volume_path, true).map_err(EraError::Io)?;

        let file_len = file.metadata().map_err(EraError::Io)?.len();
        if file_len < era_volume::FOOTER_SIZE as u64 {
            return Ok(());
        }

        let primary_offset = file_len - era_volume::FOOTER_SIZE as u64;
        file.seek(SeekFrom::Start(primary_offset))
            .map_err(EraError::Io)?;
        let mut primary_buf = [0u8; era_volume::FOOTER_SIZE];
        file.read_exact(&mut primary_buf).map_err(EraError::Io)?;

        let (footer, has_primary_footer) = match era_volume::Footer::from_bytes(&primary_buf) {
            Ok(f) => (f, true),
            Err(_) => {
                if file_len < (era_volume::HEADER_SIZE + era_volume::FOOTER_SIZE) as u64 {
                    return Ok(());
                }

                file.seek(SeekFrom::Start(era_volume::HEADER_SIZE as u64))
                    .map_err(EraError::Io)?;
                let mut backup_buf = [0u8; era_volume::FOOTER_SIZE];
                file.read_exact(&mut backup_buf).map_err(EraError::Io)?;
                match era_volume::Footer::from_bytes(&backup_buf) {
                    Ok(f) => (f, false),
                    Err(_) => return Ok(()),
                }
            }
        };

        if footer.last_checkpoint_offset() == 0 && footer.last_checkpoint_block_id() == 0 {
            return Ok(());
        }

        let footer = era_volume::Footer::builder(
            footer.data_end_offset(),
            footer.block_count(),
            footer.sequence_number(),
        )
        .catalog(
            footer.catalog_offset(),
            footer.catalog_size(),
            footer.catalog_block_id(),
        )
        .checkpoint(0, 0)
        .manifest(footer.manifest_offset(), footer.manifest_block_id())
        .index(
            footer.index_offset(),
            footer.index_size(),
            footer.index_block_id(),
        )
        .backup_header(footer.backup_header_offset())
        .build();

        let footer_bytes = footer.to_bytes()?;

        if has_primary_footer {
            file.seek(SeekFrom::Start(primary_offset))
                .map_err(EraError::Io)?;
            file.write_all(&footer_bytes).map_err(EraError::Io)?;
        }
        if file_len >= (era_volume::HEADER_SIZE + era_volume::FOOTER_SIZE) as u64 {
            file.seek(SeekFrom::Start(era_volume::HEADER_SIZE as u64))
                .map_err(EraError::Io)?;
            file.write_all(&footer_bytes).map_err(EraError::Io)?;
        }
        file.sync_all().map_err(EraError::Io)?;

        Ok(())
    }

    /// Clear durable checkpoint pointers from every discovered volume's primary/backup footers.
    pub fn delete(&self) -> Result<()> {
        for volume_path in Self::discover_archive_volumes_sync(&self.archive_path) {
            Self::clear_volume_checkpoint_footer_sync(&volume_path)?;
        }
        Ok(())
    }

    /// Record a chunk write (backward compatibility)
    pub fn record_chunk(&mut self, hash: ChunkHash, location: BlockLocation) -> Result<()> {
        self.revision = self.revision.wrapping_add(1);
        self.checkpoint.written_chunks.insert(hash, location);
        self.checkpoint.chunks_written += 1;
        Ok(())
    }

    /// Serialize checkpoint for storage
    ///
    /// Returns the rkyv-serialized checkpoint bytes.
    pub fn snapshot_bytes(&self) -> Result<Vec<u8>> {
        self.checkpoint.to_bytes()
    }

    /// Commit checkpoint (backward compatibility - writes to sidecar file)
    ///
    /// **DEPRECATED:** This method is deprecated and does nothing in v2.2+.
    /// Use `commit_to_volume()` instead to write checkpoints as typed blocks.
    #[deprecated(
        since = "2.2.0",
        note = "No-op stub; use commit_to_volume() for durable checkpoint persistence"
    )]
    pub fn commit(&self) -> Result<()> {
        tracing::warn!(
            "CheckpointManager::commit() is deprecated - checkpoints are now written via commit_to_volume()"
        );
        // No-op in new implementation
        Ok(())
    }

    /// Get reference to written chunks (backward compatibility)
    pub fn written_chunks(&self) -> &HashMap<ChunkHash, BlockLocation> {
        &self.checkpoint.written_chunks
    }

    /// Sync checkpoint to disk (backward compatibility — no-op)
    ///
    /// **DEPRECATED:** This is a no-op. The backward-compat API cannot perform
    /// volume-based persistence without `VolumeWriter`/`KeySession`/`VolumeKey`.
    /// Real persistence is via `commit_to_volume()`.
    #[deprecated(
        since = "2.2.0",
        note = "No-op stub; use commit_to_volume() for durable checkpoint persistence"
    )]
    pub fn sync(&mut self) -> Result<()> {
        // No-op: volume I/O requires crypto context not available here
        Ok(())
    }

    /// Update checkpoint state (backward compatibility)
    pub fn update_stats(&mut self, bytes_written: u64, files_processed: u32) {
        self.revision = self.revision.wrapping_add(1);
        self.checkpoint.total_bytes_written = bytes_written;
        self.checkpoint.total_files_processed = files_processed;
    }

    /// Update position (backward compatibility)
    ///
    /// Enforces monotonically increasing offset within the same volume.
    /// Moving to a new volume resets the offset constraint.
    pub fn update_position(&mut self, volume: u16, offset: u64, bytes_written: u64) -> Result<()> {
        if volume == self.checkpoint.current_volume && offset < self.checkpoint.current_offset {
            return Err(EraError::InvalidConfig(format!(
                "Position cannot go backwards on same volume: current_offset={}, new_offset={}",
                self.checkpoint.current_offset, offset
            )));
        }
        self.revision = self.revision.wrapping_add(1);
        self.checkpoint.current_volume = volume;
        self.checkpoint.current_offset = offset;
        self.checkpoint.total_bytes_written = bytes_written;
        Ok(())
    }

    /// Check if a file has been completed (backward compatibility)
    pub fn is_file_completed(&self, path: &Path) -> bool {
        self.checkpoint
            .completed_files
            .contains(&path.to_string_lossy().to_string())
    }

    /// Mark a file as completed (backward compatibility)
    pub fn mark_file_completed(&mut self, path: impl AsRef<Path>) -> Result<()> {
        self.revision = self.revision.wrapping_add(1);
        self.checkpoint
            .completed_files
            .insert(path.as_ref().to_string_lossy().to_string());
        self.checkpoint.in_progress_file = None;
        self.checkpoint.total_files_processed += 1;
        Ok(())
    }

    /// Start processing a file (backward compatibility)
    pub fn start_file(&mut self, path: impl AsRef<Path>, total_size: u64) -> Result<()> {
        self.revision = self.revision.wrapping_add(1);
        self.checkpoint.in_progress_file = Some(InProgressFile {
            path: path.as_ref().to_string_lossy().to_string(),
            total_size,
            bytes_processed: 0,
            chunks_written: 0,
        });
        Ok(())
    }

    /// Update file processing progress (backward compatibility)
    pub fn update_file_progress(
        &mut self,
        bytes_processed: u64,
        chunks_written: u32,
    ) -> Result<()> {
        if let Some(ref mut in_progress) = self.checkpoint.in_progress_file {
            self.revision = self.revision.wrapping_add(1);
            in_progress.bytes_processed = bytes_processed;
            in_progress.chunks_written = chunks_written;
        }
        Ok(())
    }

    /// Get chunk location from checkpoint (backward compatibility)
    pub fn get_chunk_location(&self, hash: &ChunkHash) -> Option<&BlockLocation> {
        self.checkpoint.written_chunks.get(hash)
    }

    /// Create a new checkpoint manager (backward compatibility)
    pub fn new(archive_path: impl AsRef<Path>) -> Self {
        Self {
            checkpoint: Checkpoint::new(0, 0, 0, 0, 0, HashMap::new()),
            archive_path: archive_path.as_ref().to_path_buf(),
            revision: 0,
        }
    }

    /// Save checkpoint (deprecated - no-op)
    ///
    /// **DEPRECATED:** Checkpoints are now written via commit_to_volume().
    /// This method exists for backward compatibility with tests.
    #[deprecated(
        since = "2.2.0",
        note = "No-op stub; use commit_to_volume() for durable checkpoint persistence"
    )]
    pub fn save(&self) -> Result<()> {
        tracing::warn!("CheckpointManager::save() is deprecated - use commit_to_volume() instead");
        Ok(())
    }
}

/// Write a checkpoint to the volume as a typed block
///
/// The checkpoint is encrypted and written as `BlockType::Checkpoint`.
/// The volume footer's `last_checkpoint_offset` field is updated to point
/// to this checkpoint, creating a linked list of checkpoints for recovery.
fn encode_checkpoint_envelope(checkpoint: &Checkpoint) -> Result<(u8, Vec<u8>)> {
    let raw = checkpoint.to_bytes()?;
    if raw.len() > MAX_CHECKPOINT_PLAINTEXT_SIZE {
        return Err(EraError::InvalidConfig(format!(
            "Checkpoint plaintext size {} exceeds maximum {}",
            raw.len(),
            MAX_CHECKPOINT_PLAINTEXT_SIZE
        )));
    }
    let compressed = zstd::stream::encode_all(raw.as_slice(), 3)
        .map_err(|e| EraError::compression(format!("Checkpoint zstd compression failed: {e}")))?;
    if compressed.len() < raw.len() {
        Ok((CHECKPOINT_FLAG_ZSTD, compressed))
    } else {
        Ok((0, raw))
    }
}

fn encode_checkpoint_with_cap(
    checkpoint: &Checkpoint,
    chunk_cap: usize,
    revision: u64,
) -> Result<EncodedCheckpoint> {
    let (flags, payload) = encode_checkpoint_envelope(checkpoint)?;
    let max_chunk_payload = chunk_cap.clamp(64, era_volume::MAX_SHARD_SIZE - era_crypto::TAG_SIZE);
    let max_inline_payload = max_chunk_payload
        .saturating_sub(CHECKPOINT_ENVELOPE_HEADER_LEN)
        .max(1);
    let per_block_overhead = era_common::BlockHeader::SIZE + era_crypto::TAG_SIZE;

    let disk_size = if payload.len() <= max_inline_payload {
        let total = CHECKPOINT_ENVELOPE_HEADER_LEN
            .checked_add(payload.len())
            .and_then(|n| n.checked_add(per_block_overhead))
            .ok_or_else(|| EraError::InvalidConfig("Checkpoint disk size overflow".into()))?;
        u64::try_from(total)
            .map_err(|_| EraError::InvalidConfig("Checkpoint disk size exceeds u64::MAX".into()))?
    } else {
        let chunk_count = payload.len().div_ceil(max_inline_payload);
        if chunk_count > MAX_CHECKPOINT_CHUNKS {
            return Err(EraError::InvalidConfig(format!(
                "Checkpoint requires {} chunks, exceeds maximum {}",
                chunk_count, MAX_CHECKPOINT_CHUNKS
            )));
        }
        let chunks_overhead = chunk_count
            .checked_mul(per_block_overhead)
            .ok_or_else(|| EraError::InvalidConfig("Checkpoint chunk overhead overflow".into()))?;
        let manifest_plaintext = CHECKPOINT_ENVELOPE_HEADER_LEN + chunk_count * 20;
        let total = payload
            .len()
            .checked_add(chunks_overhead)
            .and_then(|n| n.checked_add(manifest_plaintext))
            .and_then(|n| n.checked_add(per_block_overhead))
            .ok_or_else(|| EraError::InvalidConfig("Checkpoint disk size overflow".into()))?;
        u64::try_from(total)
            .map_err(|_| EraError::InvalidConfig("Checkpoint disk size exceeds u64::MAX".into()))?
    };

    Ok(EncodedCheckpoint {
        flags,
        payload,
        disk_size,
        revision,
        summary_chunks_written: checkpoint.chunks_written,
        summary_files_processed: checkpoint.total_files_processed,
    })
}

fn checkpoint_disk_size_with_cap(checkpoint: &Checkpoint, chunk_cap: usize) -> Result<u64> {
    encode_checkpoint_with_cap(checkpoint, chunk_cap, 0).map(|e| e.disk_size)
}

fn continuation_checkpoint_block_id(
    root_block_id: u32,
    chunk_index: usize,
) -> Result<era_common::BlockId> {
    if chunk_index >= MAX_CHECKPOINT_CHUNKS {
        return Err(EraError::InvalidConfig(format!(
            "Checkpoint chunk index {} exceeds {}",
            chunk_index, MAX_CHECKPOINT_CHUNKS
        )));
    }
    Ok(era_common::BlockId::new(
        CHECKPOINT_CONTINUATION_FLAG | (u64::from(root_block_id) << 16) | (chunk_index as u64),
    ))
}

#[allow(clippy::too_many_arguments)]
pub async fn write_checkpoint<W: StorageWriter>(
    volume_writer: &mut era_volume::VolumeWriter<W>,
    session: &KeySession,
    volume_key: &VolumeKey,
    nonce_context: [u8; 16],
    archive_id: [u8; 16],
    epoch_id: u32,
    block_id: u64,
    checkpoint: &Checkpoint,
) -> Result<u64> {
    write_checkpoint_with_chunk_cap(
        volume_writer,
        session,
        volume_key,
        nonce_context,
        archive_id,
        epoch_id,
        block_id,
        checkpoint,
        CHECKPOINT_CHUNK_PAYLOAD_CAP,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn write_checkpoint_with_chunk_cap<W: StorageWriter>(
    volume_writer: &mut era_volume::VolumeWriter<W>,
    session: &KeySession,
    volume_key: &VolumeKey,
    nonce_context: [u8; 16],
    archive_id: [u8; 16],
    epoch_id: u32,
    block_id: u64,
    checkpoint: &Checkpoint,
    chunk_cap: usize,
) -> Result<u64> {
    let checkpoint_owned = checkpoint.clone();
    let encoded = tokio::task::spawn_blocking(move || {
        encode_checkpoint_with_cap(&checkpoint_owned, chunk_cap, 0)
    })
    .await
    .map_err(|e| EraError::AsyncError(format!("Checkpoint encode task failed: {e}")))??;
    write_encoded_checkpoint_with_chunk_cap(
        volume_writer,
        session,
        volume_key,
        nonce_context,
        archive_id,
        epoch_id,
        block_id,
        encoded,
        chunk_cap,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn write_encoded_checkpoint_with_chunk_cap<W: StorageWriter>(
    volume_writer: &mut era_volume::VolumeWriter<W>,
    session: &KeySession,
    volume_key: &VolumeKey,
    nonce_context: [u8; 16],
    archive_id: [u8; 16],
    epoch_id: u32,
    block_id: u64,
    encoded: EncodedCheckpoint,
    chunk_cap: usize,
) -> Result<u64> {
    use era_common::{BlockId, EncryptedMacroBlock};

    let checkpoint_block_id = u32::try_from(block_id).map_err(|_| {
        EraError::InvalidConfig(format!("Checkpoint block_id {} exceeds u32::MAX", block_id))
    })?;
    let max_chunk_payload = chunk_cap.clamp(64, era_volume::MAX_SHARD_SIZE - era_crypto::TAG_SIZE);
    let max_inline_payload = max_chunk_payload
        .saturating_sub(CHECKPOINT_ENVELOPE_HEADER_LEN)
        .max(1);
    let volume_sequence = volume_writer.volume_sequence() as u32;
    let flags = encoded.flags;
    let payload = encoded.payload;
    let summary_chunks_written = encoded.summary_chunks_written;
    let summary_files_processed = encoded.summary_files_processed;

    let encrypted_block = if payload.len() <= max_inline_payload {
        let worker_session = session.try_clone()?;
        let worker_vk = volume_key.try_clone()?;
        tokio::task::spawn_blocking(move || -> Result<EncryptedMacroBlock> {
            let mut checkpoint_bytes =
                Vec::with_capacity(CHECKPOINT_ENVELOPE_HEADER_LEN + payload.len());
            checkpoint_bytes.extend_from_slice(CHECKPOINT_ENVELOPE_MAGIC);
            checkpoint_bytes.push(flags);
            checkpoint_bytes.extend_from_slice(&1u32.to_le_bytes());
            checkpoint_bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
            checkpoint_bytes.extend_from_slice(&payload);

            let root_id = BlockId::new(block_id);
            let block_key =
                worker_session.derive_block_key(&worker_vk, root_id.sequence(), &nonce_context)?;
            let derived_key = block_key.to_derived_key()?;
            let encrypted_data = era_crypto::encrypt_with_context_for_type(
                &derived_key,
                &nonce_context,
                &archive_id,
                epoch_id,
                volume_sequence,
                BlockType::Checkpoint,
                root_id,
                &checkpoint_bytes,
            )?;
            let checkpoint_size = u32::try_from(checkpoint_bytes.len())
                .map_err(|_| EraError::Other("Checkpoint size exceeds u32::MAX".into()))?;
            Ok(EncryptedMacroBlock {
                block_id: root_id,
                data: encrypted_data,
                original_size: checkpoint_size,
                compressed_size: checkpoint_size,
                chunk_count: 0,
            })
        })
        .await
        .map_err(|e| EraError::AsyncError(format!("Checkpoint encrypt task failed: {e}")))??
    } else {
        let payload_len = payload.len();
        let worker_session = session.try_clone()?;
        let worker_vk = volume_key.try_clone()?;
        let encrypted_chunks =
            tokio::task::spawn_blocking(move || -> Result<Vec<(EncryptedMacroBlock, u64)>> {
                let chunk_slices: Vec<&[u8]> = payload.chunks(max_inline_payload).collect();
                if chunk_slices.len() > MAX_CHECKPOINT_CHUNKS {
                    return Err(EraError::InvalidConfig(format!(
                        "Checkpoint requires {} chunks, exceeds maximum {}",
                        chunk_slices.len(),
                        MAX_CHECKPOINT_CHUNKS
                    )));
                }
                let mut out = Vec::with_capacity(chunk_slices.len());
                for (idx, chunk_slice) in chunk_slices.iter().enumerate() {
                    let cont_id = continuation_checkpoint_block_id(checkpoint_block_id, idx)?;
                    let cont_key = worker_session.derive_block_key(
                        &worker_vk,
                        cont_id.sequence(),
                        &nonce_context,
                    )?;
                    let cont_derived = cont_key.to_derived_key()?;
                    let encrypted_chunk = era_crypto::encrypt_with_context_for_type(
                        &cont_derived,
                        &nonce_context,
                        &archive_id,
                        epoch_id,
                        volume_sequence,
                        BlockType::Checkpoint,
                        cont_id,
                        chunk_slice,
                    )?;
                    let chunk_size = u32::try_from(chunk_slice.len()).map_err(|_| {
                        EraError::Other("Checkpoint chunk size exceeds u32::MAX".into())
                    })?;
                    out.push((
                        EncryptedMacroBlock {
                            block_id: cont_id,
                            data: encrypted_chunk,
                            original_size: chunk_size,
                            compressed_size: chunk_size,
                            chunk_count: 0,
                        },
                        cont_id.sequence(),
                    ));
                }
                Ok(out)
            })
            .await
            .map_err(|e| {
                EraError::AsyncError(format!("Checkpoint chunk encrypt task failed: {e}"))
            })??;

        let mut chunk_locs = Vec::with_capacity(encrypted_chunks.len());
        for (chunk_block, cont_seq) in encrypted_chunks {
            let loc = volume_writer
                .write_canonical_block(&chunk_block, BlockType::Checkpoint)
                .await?;
            chunk_locs.push((loc.physical_offset, loc.encrypted_size, cont_seq));
        }

        let worker_session = session.try_clone()?;
        let worker_vk = volume_key.try_clone()?;
        tokio::task::spawn_blocking(move || -> Result<EncryptedMacroBlock> {
            let mut checkpoint_bytes =
                Vec::with_capacity(CHECKPOINT_ENVELOPE_HEADER_LEN + chunk_locs.len() * 20);
            checkpoint_bytes.extend_from_slice(CHECKPOINT_ENVELOPE_MAGIC);
            checkpoint_bytes.push(flags);
            checkpoint_bytes.extend_from_slice(
                &u32::try_from(chunk_locs.len())
                    .map_err(|_| EraError::Other("Checkpoint chunk count exceeds u32::MAX".into()))?
                    .to_le_bytes(),
            );
            checkpoint_bytes.extend_from_slice(&(payload_len as u64).to_le_bytes());
            for (offset, size, cont_bid) in chunk_locs {
                checkpoint_bytes.extend_from_slice(&offset.to_le_bytes());
                checkpoint_bytes.extend_from_slice(&size.to_le_bytes());
                checkpoint_bytes.extend_from_slice(&cont_bid.to_le_bytes());
            }

            let root_id = BlockId::new(block_id);
            let block_key =
                worker_session.derive_block_key(&worker_vk, root_id.sequence(), &nonce_context)?;
            let derived_key = block_key.to_derived_key()?;
            let encrypted_data = era_crypto::encrypt_with_context_for_type(
                &derived_key,
                &nonce_context,
                &archive_id,
                epoch_id,
                volume_sequence,
                BlockType::Checkpoint,
                root_id,
                &checkpoint_bytes,
            )?;
            let checkpoint_size = u32::try_from(checkpoint_bytes.len())
                .map_err(|_| EraError::Other("Checkpoint size exceeds u32::MAX".into()))?;
            Ok(EncryptedMacroBlock {
                block_id: root_id,
                data: encrypted_data,
                original_size: checkpoint_size,
                compressed_size: checkpoint_size,
                chunk_count: 0,
            })
        })
        .await
        .map_err(|e| EraError::AsyncError(format!("Checkpoint root encrypt task failed: {e}")))??
    };

    let location = volume_writer
        .write_canonical_block(&encrypted_block, BlockType::Checkpoint)
        .await?;

    volume_writer
        .set_last_checkpoint_with_block_id(location.physical_offset, checkpoint_block_id)?;

    volume_writer
        .commit_checkpoint(location.physical_offset)
        .await?;

    tracing::info!(
        "Checkpoint committed: {} chunks, {} files at offset {} (block_id={})",
        summary_chunks_written,
        summary_files_processed,
        location.physical_offset,
        checkpoint_block_id
    );

    Ok(location.physical_offset)
}

/// AEAD-verify a checkpoint block (and any multi-chunk continuation chain starting at
/// `committed_end` up to `checkpoint_offset`) and return its exact aligned end offset
/// (`checkpoint_offset + BlockHeader::SIZE + root_enc_len`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn authenticated_checkpoint_end<R: era_storage::StorageReader>(
    volume_reader: &era_volume::VolumeReader<R>,
    session: &KeySession,
    volume_key: &VolumeKey,
    nonce_context: [u8; 16],
    archive_id: [u8; 16],
    epoch_id: u32,
    committed_end: u64,
    checkpoint_offset: u64,
    checkpoint_block_id: u32,
) -> Result<u64> {
    let (data_region_start, data_region_end) = volume_reader.data_region();
    if checkpoint_offset < committed_end
        || checkpoint_offset < data_region_start
        || checkpoint_offset >= data_region_end
    {
        return Err(EraError::IntegrityError(format!(
            "Checkpoint offset {checkpoint_offset} out of authenticated bounds [{committed_end}..{data_region_end})"
        )));
    }
    let location = BlockLocation::single(
        era_common::VolumeId::new(),
        checkpoint_block_id,
        checkpoint_offset,
        0,
    );
    let (block_type, root_block) = volume_reader.read_typed_block(&location).await?;
    if block_type != BlockType::Checkpoint {
        return Err(EraError::IntegrityError(format!(
            "Expected Checkpoint block at {checkpoint_offset}, found {block_type:?}"
        )));
    }
    let decoded = try_decrypt_checkpoint_block(
        volume_reader,
        session,
        volume_key,
        &nonce_context,
        &archive_id,
        epoch_id,
        u64::from(checkpoint_block_id),
        &root_block.data,
    )?
    .ok_or_else(|| {
        EraError::IntegrityError(format!(
            "Checkpoint block {checkpoint_block_id} at {checkpoint_offset} failed AEAD verification"
        ))
    })?;

    match &decoded {
        DecryptedCheckpoint::Complete(_) | DecryptedCheckpoint::InlineRaw { .. } => {
            if checkpoint_offset != committed_end {
                return Err(EraError::IntegrityError(format!(
                    "Inline checkpoint offset {checkpoint_offset} leaves unauthenticated gap after committed_end {committed_end}"
                )));
            }
        }
        DecryptedCheckpoint::ChunkedManifest { chunks, .. } => {
            let mut cursor = committed_end;
            for &(offset, size, _) in chunks {
                if offset != cursor {
                    return Err(EraError::IntegrityError(format!(
                        "Checkpoint continuation offset {offset} mismatches expected contiguous cursor {cursor}"
                    )));
                }
                cursor = offset
                    .checked_add(era_common::BlockHeader::SIZE as u64 + u64::from(size))
                    .ok_or_else(|| {
                        EraError::IntegrityError("Checkpoint continuation offset overflow".into())
                    })?;
            }
            if cursor != checkpoint_offset {
                return Err(EraError::IntegrityError(format!(
                    "Checkpoint continuation chain ends at {cursor} != root offset {checkpoint_offset}"
                )));
            }
        }
    }

    let _ = resolve_decrypted_checkpoint(
        volume_reader,
        session,
        volume_key,
        &nonce_context,
        &archive_id,
        epoch_id,
        decoded,
    )
    .await?;

    checkpoint_offset
        .checked_add(era_common::BlockHeader::SIZE as u64 + u64::from(root_block.compressed_size))
        .ok_or_else(|| EraError::IntegrityError("Checkpoint end offset overflow".into()))
}

/// Read a checkpoint from the volume
///
/// Given the checkpoint's physical offset (from footer or previous checkpoint),
/// this reads and decrypts the checkpoint block.
///
/// # Arguments
/// * `volume_reader` - The volume reader to read from
/// * `session` - Key session for decryption
/// * `volume_key` - Volume encryption key
/// * `nonce_context` - Nonce context for encryption
/// * `checkpoint_offset` - Physical offset of the checkpoint block
/// * `block_id` - Optional block ID for direct decryption. If `None`, falls back to canonical header scan (legacy volumes).
#[allow(clippy::too_many_arguments)]
pub async fn read_checkpoint<R: era_storage::StorageReader>(
    volume_reader: &era_volume::VolumeReader<R>,
    session: &KeySession,
    volume_key: &VolumeKey,
    nonce_context: [u8; 16],
    archive_id: [u8; 16],
    epoch_id: u32,
    checkpoint_offset: u64,
    checkpoint_block_id: Option<u32>,
) -> Result<Checkpoint> {
    let (data_region_start, data_region_end) = volume_reader.data_region();
    if checkpoint_offset < data_region_start || checkpoint_offset >= data_region_end {
        return Err(EraError::InvalidFormat(format!(
            "Checkpoint offset {} out of bounds (data region: {}..{})",
            checkpoint_offset, data_region_start, data_region_end
        )));
    }

    // Construct location for the checkpoint block
    // NOTE: VolumeId::new() creates a default VolumeId (0), which represents the primary volume.
    // For checkpoint recovery, we default to volume 0 since checkpoints may be stored across
    // volumes but this location serves only as a metadata marker.
    let location = BlockLocation::single(era_common::VolumeId::new(), 0, checkpoint_offset, 0);

    // Read typed block
    let (block_type, encrypted_block) = volume_reader.read_typed_block(&location).await?;

    // Verify this is a checkpoint block
    if block_type != BlockType::Checkpoint {
        return Err(EraError::InvalidFormat(format!(
            "Expected Checkpoint block, found {:?}",
            block_type
        )));
    }

    // If block_id is provided, try direct decryption first
    if let Some(id) = checkpoint_block_id {
        if let Some(decoded) = try_decrypt_checkpoint_block(
            volume_reader,
            session,
            volume_key,
            &nonce_context,
            &archive_id,
            epoch_id,
            id as u64,
            &encrypted_block.data,
        )? {
            let checkpoint = resolve_decrypted_checkpoint(
                volume_reader,
                session,
                volume_key,
                &nonce_context,
                &archive_id,
                epoch_id,
                decoded,
            )
            .await?;
            tracing::info!(
                "Checkpoint recovered with block_id {}: {} chunks, {} files",
                id,
                checkpoint.chunks_written,
                checkpoint.total_files_processed
            );
            return Ok(checkpoint);
        }

        return Err(EraError::Decryption(
            "Could not decrypt checkpoint with any candidate block ID".into(),
        ));
    }

    // Legacy fallback when checkpoint_block_id is absent: bounded 16-byte BlockHeader scan
    // up to checkpoint_offset (rejecting invalid/zero-length headers immediately), then
    // candidate block IDs (including guaranteed fallback attempt for block_id = 0).
    let mut scan_offset = data_region_start;
    let mut scanned_seq = 0u64;
    let mut scanned_blocks = 0usize;
    while scan_offset < checkpoint_offset
        && scan_offset < data_region_end
        && scanned_blocks < MAX_LEGACY_CHECKPOINT_CANDIDATES
    {
        if data_region_end.saturating_sub(scan_offset) < era_common::BlockHeader::SIZE as u64 {
            break;
        }
        let Ok(hdr_bytes) = volume_reader
            .read_raw(scan_offset, era_common::BlockHeader::SIZE)
            .await
        else {
            break;
        };
        let Some(hdr) = era_common::BlockHeader::from_bytes(&hdr_bytes) else {
            break;
        };
        if hdr.version != era_common::BlockHeader::VERSION
            || u64::from(hdr.length) < era_crypto::TAG_SIZE as u64
            || (hdr.length as usize) > era_volume::MAX_SHARD_SIZE
        {
            break;
        }
        let Some(next_offset) = scan_offset
            .checked_add(era_common::BlockHeader::SIZE as u64)
            .and_then(|o| o.checked_add(u64::from(hdr.length)))
        else {
            break;
        };
        if next_offset <= scan_offset || next_offset > checkpoint_offset {
            break;
        }
        scan_offset = next_offset;
        scanned_seq = scanned_seq.saturating_add(1);
        scanned_blocks += 1;
    }

    let max_possible_blocks = data_region_end
        .saturating_sub(data_region_start)
        .checked_div(era_common::BlockHeader::SIZE as u64)
        .unwrap_or(0);
    let max_footer_seq = u64::from(volume_reader.block_count()).min(max_possible_blocks);

    let scanned_seq = (scan_offset == checkpoint_offset).then_some(scanned_seq);
    let metadata = metadata_checkpoint_candidates(volume_reader.footer());
    let legacy = legacy_checkpoint_candidates(scanned_seq, max_footer_seq);
    let mut seen = std::collections::HashSet::with_capacity(
        legacy
            .len()
            .saturating_add(metadata.len())
            .min(MAX_LEGACY_CHECKPOINT_CANDIDATES),
    );
    let mut candidates = Vec::with_capacity(
        legacy
            .len()
            .saturating_add(metadata.len())
            .min(MAX_LEGACY_CHECKPOINT_CANDIDATES),
    );
    if let Some(seq) = scanned_seq {
        if seen.insert(seq) {
            candidates.push(seq);
        }
    }
    for id in metadata.into_iter().chain(legacy).chain(std::iter::once(0)) {
        if candidates.len() >= MAX_LEGACY_CHECKPOINT_CANDIDATES {
            break;
        }
        if seen.insert(id) {
            candidates.push(id);
        }
    }

    for seq_id in candidates {
        if let Some(decoded) = try_decrypt_checkpoint_block(
            volume_reader,
            session,
            volume_key,
            &nonce_context,
            &archive_id,
            epoch_id,
            seq_id,
            &encrypted_block.data,
        )? {
            let checkpoint = resolve_decrypted_checkpoint(
                volume_reader,
                session,
                volume_key,
                &nonce_context,
                &archive_id,
                epoch_id,
                decoded,
            )
            .await?;
            tracing::info!(
                "Checkpoint recovered via header scan (block_id {}): {} chunks, {} files",
                seq_id,
                checkpoint.chunks_written,
                checkpoint.total_files_processed
            );
            return Ok(checkpoint);
        }
    }

    Err(EraError::Decryption(
        "Could not decrypt checkpoint with any candidate block ID".into(),
    ))
}

/// Worst-case number of AEAD attempts the legacy checkpoint fallback may make.
///
/// The correct block id is unique (it is bound into the AAD), so this only
/// bounds recovery cost on crafted/huge volumes; legitimate volumes find the id
/// in the first few candidates (canonical scan, or a checkpoint near the end).
const MAX_LEGACY_CHECKPOINT_CANDIDATES: usize = 65_536;

/// Build the bounded, deduplicated candidate block-id list for a legacy
/// checkpoint whose footer does not carry a block id.
///
/// Ordering: the canonical-header scan result first (the common case), then
/// newest-first from the footer block count. Newest-first matters because the
/// footer's last checkpoint is usually close to the end of the volume, so the
/// correct id is found in a handful of attempts instead of an O(block_count)
/// ascending scan.
fn legacy_checkpoint_candidates(scanned_seq: Option<u64>, max_footer_seq: u64) -> Vec<u64> {
    let mut candidates = Vec::new();
    let mut seen = std::collections::HashSet::new();
    if let Some(seq) = scanned_seq {
        if seen.insert(seq) {
            candidates.push(seq);
        }
    }
    let mut seq = max_footer_seq;
    while candidates.len() < MAX_LEGACY_CHECKPOINT_CANDIDATES {
        if seen.insert(seq) {
            candidates.push(seq);
        }
        if seq == 0 {
            break;
        }
        seq -= 1;
    }
    candidates
}

fn metadata_checkpoint_candidates(footer: Option<&era_volume::Footer>) -> Vec<u64> {
    const MAX_METADATA_CANDIDATES: usize = 2048;
    const DEFAULT_METADATA_PROBE: u64 = 256;

    let base = crate::encryption_context::METADATA_BLOCK_ID_BASE;
    let mut candidates = Vec::new();
    let mut seen = std::collections::HashSet::new();

    if let Some(f) = footer {
        let max_meta = [
            u64::from(f.last_checkpoint_block_id()),
            u64::from(f.catalog_block_id()),
            u64::from(f.index_block_id()),
            u64::from(f.manifest_block_id()),
        ]
        .into_iter()
        .filter(|&id| id >= base)
        .max();

        if let Some(mut cursor) = max_meta {
            while candidates.len() < MAX_METADATA_CANDIDATES {
                if seen.insert(cursor) {
                    candidates.push(cursor);
                }
                if cursor <= base {
                    break;
                }
                cursor -= 1;
            }
        }
    }

    for offset in 0..DEFAULT_METADATA_PROBE {
        if candidates.len() >= MAX_METADATA_CANDIDATES {
            break;
        }
        let id = base.saturating_add(offset);
        if seen.insert(id) {
            candidates.push(id);
        }
    }

    candidates
}

enum DecryptedCheckpoint {
    Complete(Checkpoint),
    InlineRaw {
        flags: u8,
        payload: Vec<u8>,
    },
    ChunkedManifest {
        flags: u8,
        total_len: usize,
        chunks: Vec<(u64, u32, u64)>,
    },
}

fn decode_checkpoint_payload(flags: u8, payload: &[u8]) -> Result<Checkpoint> {
    if flags & !CHECKPOINT_FLAG_ZSTD != 0 {
        return Err(EraError::InvalidFormat(format!(
            "Unsupported checkpoint envelope flags: 0x{flags:02x}"
        )));
    }
    if flags & CHECKPOINT_FLAG_ZSTD != 0 {
        let mut decoder =
            zstd::Decoder::new(payload).map_err(|e| EraError::decompression(e.to_string()))?;
        let mut output = Vec::new();
        let mut buf = [0u8; 65536];
        loop {
            let n = decoder
                .read(&mut buf)
                .map_err(|e| EraError::decompression(e.to_string()))?;
            if n == 0 {
                break;
            }
            if output
                .len()
                .checked_add(n)
                .is_none_or(|total| total > MAX_CHECKPOINT_PLAINTEXT_SIZE)
            {
                return Err(EraError::decompression(format!(
                    "Decompressed checkpoint exceeds maximum allowed size of {} bytes",
                    MAX_CHECKPOINT_PLAINTEXT_SIZE
                )));
            }
            output.extend_from_slice(&buf[..n]);
        }
        Checkpoint::from_bytes(&output)
    } else {
        if payload.len() > MAX_CHECKPOINT_PLAINTEXT_SIZE {
            return Err(EraError::InvalidFormat(format!(
                "Checkpoint plaintext size {} exceeds maximum {}",
                payload.len(),
                MAX_CHECKPOINT_PLAINTEXT_SIZE
            )));
        }
        Checkpoint::from_bytes(payload)
    }
}

fn parse_decrypted_checkpoint(decrypted_data: &[u8]) -> Option<Result<DecryptedCheckpoint>> {
    if !decrypted_data.starts_with(CHECKPOINT_ENVELOPE_MAGIC) {
        return Some(Checkpoint::from_bytes(decrypted_data).map(DecryptedCheckpoint::Complete));
    }
    if decrypted_data.len() < CHECKPOINT_ENVELOPE_HEADER_LEN {
        return Some(Err(EraError::InvalidFormat(
            "Truncated checkpoint envelope header".into(),
        )));
    }
    let flags = decrypted_data[5];
    if flags & !CHECKPOINT_FLAG_ZSTD != 0 {
        return Some(Err(EraError::InvalidFormat(format!(
            "Unsupported checkpoint envelope flags: 0x{flags:02x}"
        ))));
    }
    let chunk_count = u32::from_le_bytes(decrypted_data[6..10].try_into().ok()?) as usize;
    let total_len_u64 = u64::from_le_bytes(decrypted_data[10..18].try_into().ok()?);
    let Ok(total_len) = usize::try_from(total_len_u64) else {
        return Some(Err(EraError::InvalidFormat(
            "Checkpoint payload length overflows usize".into(),
        )));
    };
    if chunk_count == 0
        || chunk_count > MAX_CHECKPOINT_CHUNKS
        || total_len > MAX_CHECKPOINT_PLAINTEXT_SIZE
    {
        return Some(Err(EraError::InvalidFormat(format!(
            "Invalid checkpoint envelope bounds: chunks={chunk_count}, total_len={total_len}"
        ))));
    }

    let body = &decrypted_data[CHECKPOINT_ENVELOPE_HEADER_LEN..];
    if chunk_count == 1 {
        if body.len() != total_len {
            return Some(Err(EraError::InvalidFormat(format!(
                "Single-chunk checkpoint length mismatch: {} != {}",
                body.len(),
                total_len
            ))));
        }
        return Some(Ok(DecryptedCheckpoint::InlineRaw {
            flags,
            payload: body.to_vec(),
        }));
    }

    let expected_table_len = chunk_count * 20;
    if body.len() != expected_table_len {
        return Some(Err(EraError::InvalidFormat(format!(
            "Multi-chunk checkpoint manifest length mismatch: {} != {}",
            body.len(),
            expected_table_len
        ))));
    }
    let mut chunks = Vec::with_capacity(chunk_count);
    for entry in body.as_chunks::<20>().0 {
        let offset = u64::from_le_bytes(entry[0..8].try_into().ok()?);
        let size = u32::from_le_bytes(entry[8..12].try_into().ok()?);
        let cont_bid = u64::from_le_bytes(entry[12..20].try_into().ok()?);
        chunks.push((offset, size, cont_bid));
    }
    Some(Ok(DecryptedCheckpoint::ChunkedManifest {
        flags,
        total_len,
        chunks,
    }))
}

#[allow(clippy::too_many_arguments)]
async fn resolve_decrypted_checkpoint<R: era_storage::StorageReader>(
    volume_reader: &era_volume::VolumeReader<R>,
    session: &KeySession,
    volume_key: &VolumeKey,
    nonce_context: &[u8; 16],
    archive_id: &[u8; 16],
    epoch_id: u32,
    decrypted: DecryptedCheckpoint,
) -> Result<Checkpoint> {
    match decrypted {
        DecryptedCheckpoint::Complete(cp) => Ok(cp),
        DecryptedCheckpoint::InlineRaw { flags, payload } => {
            tokio::task::spawn_blocking(move || decode_checkpoint_payload(flags, &payload))
                .await
                .map_err(|e| EraError::AsyncError(format!("Checkpoint decode task failed: {e}")))?
        }
        DecryptedCheckpoint::ChunkedManifest {
            flags,
            total_len,
            chunks,
        } => {
            let (data_start, data_end) = volume_reader.data_region();
            let volume_sequence = volume_reader.header().volume_sequence() as u32;
            let mut encrypted_chunks = Vec::with_capacity(chunks.len());
            for (offset, size, cont_bid) in chunks {
                if offset < data_start || offset >= data_end {
                    return Err(EraError::InvalidFormat(format!(
                        "Checkpoint continuation offset {offset} out of data region {data_start}..{data_end}"
                    )));
                }
                let loc = BlockLocation::single(era_common::VolumeId::new(), 0, offset, size);
                let (btype, enc_block) = volume_reader.read_typed_block(&loc).await?;
                if btype != BlockType::Checkpoint {
                    return Err(EraError::InvalidFormat(format!(
                        "Expected Checkpoint continuation block, found {:?}",
                        btype
                    )));
                }
                if enc_block.compressed_size != size {
                    return Err(EraError::IntegrityError(format!(
                        "Checkpoint continuation size {} mismatches manifest entry {}",
                        enc_block.compressed_size, size
                    )));
                }
                encrypted_chunks.push((era_common::BlockId::new(cont_bid), enc_block.data));
            }
            let worker_session = session.try_clone()?;
            let worker_vk = volume_key.try_clone()?;
            let nonce_ctx_owned = *nonce_context;
            let archive_id_owned = *archive_id;
            tokio::task::spawn_blocking(move || -> Result<Checkpoint> {
                let mut assembled = Vec::with_capacity(total_len);
                for (block_id, enc_data) in encrypted_chunks {
                    let cont_key = worker_session.derive_block_key(
                        &worker_vk,
                        block_id.sequence(),
                        &nonce_ctx_owned,
                    )?;
                    let derived = cont_key.to_derived_key()?;
                    let plain = era_crypto::decrypt_with_context_for_type(
                        &derived,
                        &nonce_ctx_owned,
                        &archive_id_owned,
                        epoch_id,
                        volume_sequence,
                        BlockType::Checkpoint,
                        block_id,
                        &enc_data,
                    )?;
                    let new_len = assembled.len().checked_add(plain.len()).ok_or_else(|| {
                        EraError::InvalidFormat("Checkpoint continuation length overflow".into())
                    })?;
                    if new_len > total_len {
                        return Err(EraError::InvalidFormat(format!(
                            "Checkpoint continuation data exceeds declared total length {total_len}"
                        )));
                    }
                    assembled.extend_from_slice(&plain);
                }
                if assembled.len() != total_len {
                    return Err(EraError::InvalidFormat(format!(
                        "Reassembled checkpoint size {} != declared {}",
                        assembled.len(),
                        total_len
                    )));
                }
                decode_checkpoint_payload(flags, &assembled)
            })
            .await
            .map_err(|e| EraError::AsyncError(format!("Checkpoint decode task failed: {e}")))?
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn try_decrypt_checkpoint_block<R: era_storage::StorageReader>(
    volume_reader: &era_volume::VolumeReader<R>,
    session: &KeySession,
    volume_key: &VolumeKey,
    nonce_context: &[u8; 16],
    archive_id: &[u8; 16],
    epoch_id: u32,
    seq_id: u64,
    ciphertext: &[u8],
) -> Result<Option<DecryptedCheckpoint>> {
    use era_common::BlockId;

    let block_id = BlockId::new(seq_id);
    let block_key = session.derive_block_key(volume_key, block_id.sequence(), nonce_context)?;
    let derived_key = block_key.to_derived_key()?;

    if let Ok(decrypted_data) = era_crypto::decrypt_with_context_for_type(
        &derived_key,
        nonce_context,
        archive_id,
        epoch_id,
        volume_reader.header().volume_sequence() as u32,
        BlockType::Checkpoint,
        block_id,
        ciphertext,
    ) {
        if let Some(Ok(parsed)) = parse_decrypted_checkpoint(&decrypted_data) {
            return Ok(Some(parsed));
        }
    }

    Ok(None)
}

/// Recover all checkpoints from a volume by scanning
///
/// This walks backwards from the footer's last_checkpoint_offset,
/// following the chain of checkpoints to reconstruct the full index.
///
/// # Note
/// Currently only recovers the last checkpoint. A full implementation
/// would traverse the checkpoint chain if previous checkpoint offsets
/// were stored in each checkpoint.
pub async fn recover_all_checkpoints<R: era_storage::StorageReader>(
    volume_reader: &era_volume::VolumeReader<R>,
    session: &KeySession,
    volume_key: &VolumeKey,
    nonce_context: [u8; 16],
    archive_id: [u8; 16],
    epoch_id: u32,
) -> Result<Vec<Checkpoint>> {
    let mut checkpoints = Vec::new();

    // Get initial checkpoint offset and block_id from footer
    if let Some(footer) = volume_reader.footer() {
        let checkpoint_offset = footer.last_checkpoint_offset();
        let checkpoint_block_id = footer.last_checkpoint_block_id();
        let (data_region_start, data_region_end) = volume_reader.data_region();

        // Only attempt recovery if there's a checkpoint
        if checkpoint_offset > 0 {
            if checkpoint_offset < data_region_start || checkpoint_offset >= data_region_end {
                return Err(EraError::InvalidFormat(format!(
                    "Footer checkpoint offset {} out of bounds (data region: {}..{})",
                    checkpoint_offset, data_region_start, data_region_end
                )));
            }

            // Use block_id if available, otherwise fall back to brute-force search
            let block_id_opt = if checkpoint_block_id > 0 {
                Some(checkpoint_block_id)
            } else {
                None
            };

            match read_checkpoint(
                volume_reader,
                session,
                volume_key,
                nonce_context,
                archive_id,
                epoch_id,
                checkpoint_offset,
                block_id_opt,
            )
            .await
            {
                Ok(checkpoint) => {
                    checkpoints.push(checkpoint);
                    // NOTE: Checkpoint chain traversal is not yet implemented.
                    // Each checkpoint is currently independent. When resume-from-checkpoint
                    // is needed, each checkpoint would store a pointer to the previous
                    // checkpoint offset for chain traversal.
                }
                Err(e) => {
                    tracing::warn!(
                        "Failed to read checkpoint at offset {}: {}",
                        checkpoint_offset,
                        e
                    );
                }
            }
        }
    }

    tracing::info!("Recovered {} checkpoints from volume", checkpoints.len());
    Ok(checkpoints)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_checkpoint_serialization() {
        let checkpoint = Checkpoint::new(0, 1024, 4096, 10, 100, HashMap::new());

        let bytes = checkpoint.to_bytes().unwrap();
        let deserialized = Checkpoint::from_bytes(&bytes).unwrap();

        assert_eq!(checkpoint.version, deserialized.version);
        assert_eq!(checkpoint.current_volume, deserialized.current_volume);
        assert_eq!(checkpoint.current_offset, deserialized.current_offset);
        assert_eq!(
            checkpoint.total_bytes_written,
            deserialized.total_bytes_written
        );
        assert_eq!(
            checkpoint.total_files_processed,
            deserialized.total_files_processed
        );
        assert_eq!(checkpoint.chunks_written, deserialized.chunks_written);
    }

    #[test]
    fn test_checkpoint_with_index() {
        let mut written_chunks = HashMap::new();
        let hash = ChunkHash::from_bytes([0u8; 32]);
        let location = BlockLocation::single(era_common::VolumeId::new(), 0, 1024, 4096);
        written_chunks.insert(hash, location);

        let checkpoint = Checkpoint::new(0, 1024, 4096, 10, 100, written_chunks.clone());

        let bytes = checkpoint.to_bytes().unwrap();
        let deserialized = Checkpoint::from_bytes(&bytes).unwrap();

        assert_eq!(deserialized.written_chunks.len(), 1);
        assert_eq!(
            deserialized
                .written_chunks
                .get(&hash)
                .unwrap()
                .physical_offset,
            1024
        );
    }

    #[test]
    fn test_checkpoint_invalid_data() {
        let invalid_bytes = vec![0xFF; 100];
        let result = Checkpoint::from_bytes(&invalid_bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_checkpoint_size() {
        let checkpoint = Checkpoint::new(0, 1024, 4096, 10, 100, HashMap::new());
        let size = checkpoint.serialized_size().unwrap();
        assert!(size > 0);
        tracing::debug!("Checkpoint size: {} bytes", size);
    }

    #[test]
    fn test_in_progress_file() {
        let mut checkpoint = Checkpoint::new(0, 1024, 4096, 10, 100, HashMap::new());

        checkpoint.set_in_progress(PathBuf::from("/tmp/test.bin"), 1024);
        assert!(checkpoint.in_progress_file.is_some());

        checkpoint.update_progress(512, 5);
        assert_eq!(
            checkpoint
                .in_progress_file
                .as_ref()
                .unwrap()
                .bytes_processed,
            512
        );
        assert_eq!(
            checkpoint.in_progress_file.as_ref().unwrap().chunks_written,
            5
        );

        checkpoint.mark_file_complete();
        assert!(checkpoint.in_progress_file.is_none());
        assert_eq!(checkpoint.total_files_processed, 11);
    }

    #[allow(deprecated)]
    #[tokio::test]
    async fn test_checkpoint_manager_api() {
        let manager = CheckpointManager::with_hmac_key("/tmp/test.era", [0u8; 32]);
        assert_eq!(manager.checkpoint().version, CHECKPOINT_VERSION);

        let manager2 = CheckpointManager::load_or_create("/tmp/test.era").unwrap();
        assert_eq!(manager2.checkpoint().version, CHECKPOINT_VERSION);

        assert!(!CheckpointManager::exists("/tmp/test.era")
            .await
            .expect("missing file should not fail"));
    }

    #[tokio::test]
    async fn read_checkpoint_and_recover_all_checkpoints_succeed_when_block_id_is_none() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let backend = era_storage::LocalStorageBackend::new(temp_dir.path());
        let file_name = Path::new("legacy_ckpt.era");

        let archive_id_obj = era_common::ArchiveId::new();
        let archive_id = *archive_id_obj.0.as_bytes();
        let nonce_context = [0x22u8; 16];
        let epoch_id = 1u32;
        let session = KeySession::from_master_key(&[0x33u8; 32]).unwrap();
        let (volume_key, wrapped_vk) = session.generate_and_wrap_volume_key().unwrap();

        let header = era_volume::SuperHeader::new(
            archive_id_obj,
            vec![era_volume::RecipientSlot::new(
                era_volume::RecipientType::Argon2idPassword,
                Some([0x12; 8]),
                vec![0xAB; 16],
                vec![0xCD; 48],
            )],
            era_common::ArchiveConfig::default(),
            nonce_context,
            era_volume::EncryptedVolumeKey::new(
                era_volume::KeyWrapAlgorithm::XChaCha20Poly1305,
                wrapped_vk.nonce,
                wrapped_vk.ciphertext,
            ),
            era_volume::AccessPolicy::AnyOfN,
        )
        .unwrap();

        let mut writer = era_volume::VolumeWriter::create(&backend, file_name, header)
            .await
            .unwrap();

        // Preceding canonical data block at sequence 0 so checkpoint lives at sequence 1.
        let dummy_data = era_common::EncryptedMacroBlock {
            block_id: era_common::BlockId::new(0),
            data: bytes::Bytes::from_static(b"preceding-canonical-block"),
            original_size: 25,
            compressed_size: 25,
            chunk_count: 1,
        };
        writer
            .write_canonical_block(&dummy_data, BlockType::Data)
            .await
            .unwrap();

        let checkpoint = Checkpoint::new(0, 8192, 4096, 3, 7, HashMap::new());
        let ckpt_offset = write_checkpoint(
            &mut writer,
            &session,
            &volume_key,
            nonce_context,
            archive_id,
            epoch_id,
            1,
            &checkpoint,
        )
        .await
        .unwrap();

        // Simulate legacy footer where last_checkpoint_block_id is absent (0).
        writer
            .set_last_checkpoint_with_block_id(ckpt_offset, 0)
            .unwrap();
        writer.finalize().await.unwrap();

        let reader = era_volume::VolumeReader::open(&backend, file_name)
            .await
            .unwrap();

        let direct = read_checkpoint(
            &reader,
            &session,
            &volume_key,
            nonce_context,
            archive_id,
            epoch_id,
            ckpt_offset,
            None,
        )
        .await
        .expect("read_checkpoint with None block_id should scan canonical headers");
        assert_eq!(direct.chunks_written, 7);
        assert_eq!(direct.total_files_processed, 3);

        let recovered = recover_all_checkpoints(
            &reader,
            &session,
            &volume_key,
            nonce_context,
            archive_id,
            epoch_id,
        )
        .await
        .expect("recover_all_checkpoints should recover legacy checkpoint");
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].chunks_written, 7);
        assert_eq!(recovered[0].total_files_processed, 3);

        // End-to-end: the production append-resume entry point must also treat a
        // footer block id of 0 as "absent" and use the canonical-header scan.
        let path = temp_dir.path().join(file_name);
        let loaded = CheckpointManager::load_from_durable_checkpoint(
            &path,
            &session,
            &volume_key,
            nonce_context,
            archive_id,
            epoch_id,
        )
        .await
        .expect("manager-level legacy checkpoint recovery must use the None scan path");
        assert_eq!(loaded.checkpoint().chunks_written, 7);
        assert_eq!(loaded.checkpoint().total_files_processed, 3);
    }

    #[test]
    fn legacy_checkpoint_candidates_are_bounded_deduplicated_and_newest_first() {
        let candidates = super::legacy_checkpoint_candidates(Some(5), 10);
        assert_eq!(
            candidates[0], 5,
            "canonical scan result must be tried first"
        );
        assert_eq!(candidates.len(), 11, "ids 0..=10 plus the scanned id 5");
        assert_eq!(candidates[1], 10, "fallback must start from the newest id");
        assert!(candidates.contains(&0));

        let huge = super::legacy_checkpoint_candidates(None, u64::MAX);
        assert_eq!(huge.len(), super::MAX_LEGACY_CHECKPOINT_CANDIDATES);
        assert_eq!(huge[0], u64::MAX);
        assert_eq!(
            huge[huge.len() - 1],
            u64::MAX - (super::MAX_LEGACY_CHECKPOINT_CANDIDATES as u64 - 1)
        );
    }

    #[tokio::test]
    async fn multi_chunk_checkpoint_roundtrips_and_rejects_corrupted_continuation() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let backend = era_storage::LocalStorageBackend::new(temp_dir.path());
        let file_name = Path::new("multi_chunk_ckpt.era");

        let archive_id_obj = era_common::ArchiveId::new();
        let archive_id = *archive_id_obj.0.as_bytes();
        let nonce_context = [0x11u8; 16];
        let epoch_id = 0u32;
        let session = KeySession::from_master_key(&[0x22u8; 32]).unwrap();
        let (volume_key, wrapped_vk) = session.generate_and_wrap_volume_key().unwrap();

        let header = era_volume::SuperHeader::new(
            archive_id_obj,
            vec![era_volume::RecipientSlot::new(
                era_volume::RecipientType::Argon2idPassword,
                Some([0x12; 8]),
                vec![0xAB; 16],
                vec![0xCD; 48],
            )],
            era_common::ArchiveConfig::default(),
            nonce_context,
            era_volume::EncryptedVolumeKey::new(
                era_volume::KeyWrapAlgorithm::XChaCha20Poly1305,
                wrapped_vk.nonce,
                wrapped_vk.ciphertext,
            ),
            era_volume::AccessPolicy::AnyOfN,
        )
        .unwrap();

        let mut chunks_map = HashMap::new();
        let vol_id = era_common::VolumeId::new();
        for i in 0..200u64 {
            let mut h = [0u8; 32];
            h[0..8].copy_from_slice(&i.to_le_bytes());
            h[8..16].copy_from_slice(&(i.wrapping_mul(0x9E37_79B9)).to_le_bytes());
            chunks_map.insert(
                ChunkHash::from_bytes(h),
                BlockLocation::single(vol_id, 0, 4224 + i * 128, 128),
            );
        }
        let cp = Checkpoint::new(0, 8192, 65536, 4, 200, chunks_map);
        assert!(super::checkpoint_disk_size_with_cap(&cp, 512).unwrap() > 512);

        let mut writer = era_volume::VolumeWriter::create(&backend, file_name, header)
            .await
            .unwrap();
        let ckpt_offset = super::write_checkpoint_with_chunk_cap(
            &mut writer,
            &session,
            &volume_key,
            nonce_context,
            archive_id,
            epoch_id,
            5,
            &cp,
            512,
        )
        .await
        .unwrap();
        writer.finalize().await.unwrap();

        let reader = era_volume::VolumeReader::open(&backend, file_name)
            .await
            .unwrap();
        let restored = read_checkpoint(
            &reader,
            &session,
            &volume_key,
            nonce_context,
            archive_id,
            epoch_id,
            ckpt_offset,
            Some(5),
        )
        .await
        .unwrap();
        assert_eq!(restored.chunks_written, 200);
        assert_eq!(restored.written_chunks.len(), 200);

        // Corrupt the first continuation chunk payload right after DATA_REGION_START
        // and verify read_checkpoint fails rather than silently succeeding or truncating.
        let vol_path = temp_dir.path().join(file_name);
        let mut raw_vol = std::fs::read(&vol_path).unwrap();
        let tamper_offset =
            era_volume::DATA_REGION_START as usize + era_common::BlockHeader::SIZE + 4;
        assert!(tamper_offset < ckpt_offset as usize);
        raw_vol[tamper_offset] ^= 0xFF;
        std::fs::write(&vol_path, &raw_vol).unwrap();

        let tampered_reader = era_volume::VolumeReader::open(&backend, file_name)
            .await
            .unwrap();
        let err = read_checkpoint(
            &tampered_reader,
            &session,
            &volume_key,
            nonce_context,
            archive_id,
            epoch_id,
            ckpt_offset,
            Some(5),
        )
        .await
        .expect_err("corrupted checkpoint continuation chunk must fail authentication");
        assert!(
            matches!(
                err,
                EraError::Decryption(_)
                    | EraError::CorruptedHeader(_)
                    | EraError::IntegrityError(_)
                    | EraError::InvalidKey(_)
            ),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn r4_h16_boundary_payload_in_envelope_gap_roundtrips() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let backend = era_storage::LocalStorageBackend::new(temp_dir.path());
        let master_key = [0x42u8; 32];
        let session = KeySession::from_master_key(&master_key).unwrap();
        let (volume_key, wrapped) = session.generate_and_wrap_volume_key().unwrap();
        let archive_id_obj = era_common::ArchiveId::new();
        let archive_id = *archive_id_obj.0.as_bytes();
        let nonce_context = [0x7Au8; 16];
        let epoch_id = 3;
        let cfg = era_common::ArchiveConfig {
            erasure: None,
            ..Default::default()
        };
        let header = era_volume::SuperHeader::new(
            archive_id_obj,
            vec![era_volume::RecipientSlot::new(
                era_volume::RecipientType::Argon2idPassword,
                Some([0x12; 8]),
                vec![0xAB; 16],
                vec![0xCD; 48],
            )],
            cfg,
            nonce_context,
            era_volume::EncryptedVolumeKey::new(
                era_volume::KeyWrapAlgorithm::XChaCha20Poly1305,
                wrapped.nonce,
                wrapped.ciphertext,
            ),
            era_volume::AccessPolicy::AnyOfN,
        )
        .unwrap();

        let chunk_cap = 256usize;
        let mut chunks_map = HashMap::new();
        let vol_id = era_common::VolumeId::new();
        chunks_map.insert(
            ChunkHash::from_bytes([0x42; 32]),
            BlockLocation::single(vol_id, 0, 4224, 128),
        );
        let mut boundary_cp = None;
        let mut pad = String::new();
        let mut prng = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..512 {
            prng ^= prng << 13;
            prng ^= prng >> 7;
            prng ^= prng << 17;
            pad.push(char::from(b'a' + (prng % 26) as u8));
            let mut candidate = Checkpoint::new(0, 8192, 4096, 1, 1, chunks_map.clone());
            candidate.in_progress_file = Some(super::InProgressFile {
                path: pad.clone(),
                total_size: 4096,
                bytes_processed: 4096,
                chunks_written: 1,
            });
            let (_, encoded) = super::encode_checkpoint_envelope(&candidate).unwrap();
            if encoded.len() > chunk_cap - CHECKPOINT_ENVELOPE_HEADER_LEN
                && encoded.len() <= chunk_cap
            {
                boundary_cp = Some(candidate);
                break;
            }
        }
        let cp = boundary_cp.expect("must find checkpoint payload inside boundary gap");
        let predicted = super::checkpoint_disk_size_with_cap(&cp, chunk_cap).unwrap();
        let file_name = Path::new("boundary_ckpt.era");
        let mut writer = era_volume::VolumeWriter::create(&backend, file_name, header)
            .await
            .unwrap();
        let pos_before = writer.current_size();
        let ckpt_offset = super::write_checkpoint_with_chunk_cap(
            &mut writer,
            &session,
            &volume_key,
            nonce_context,
            archive_id,
            epoch_id,
            7,
            &cp,
            chunk_cap,
        )
        .await
        .unwrap();
        let written_bytes = writer.current_size() - pos_before;
        writer.finalize().await.unwrap();

        assert_eq!(
            written_bytes, predicted,
            "checkpoint_disk_size_with_cap must match actual bytes written at envelope boundary"
        );

        let reader = era_volume::VolumeReader::open(&backend, file_name)
            .await
            .unwrap();
        let restored = read_checkpoint(
            &reader,
            &session,
            &volume_key,
            nonce_context,
            archive_id,
            epoch_id,
            ckpt_offset,
            Some(7),
        )
        .await
        .expect("R4-H16: boundary payload inside [cap - 17 ..= cap] must roundtrip");
        assert_eq!(restored.written_chunks.len(), cp.written_chunks.len());
    }

    #[test]
    fn r2_f06_read_header_with_backup_rejects_invalid_backup_offset() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let vol_path = temp_dir.path().join("bad_backup_off.era");
        let cfg = era_common::ArchiveConfig {
            erasure: None,
            ..Default::default()
        };
        let header = era_volume::SuperHeader::new(
            era_common::ArchiveId::new(),
            vec![era_volume::RecipientSlot::new(
                era_volume::RecipientType::Argon2idPassword,
                Some([0x12; 8]),
                vec![0xAB; 16],
                vec![0xCD; 48],
            )],
            cfg,
            [0x33u8; 16],
            era_volume::EncryptedVolumeKey::new(
                era_volume::KeyWrapAlgorithm::XChaCha20Poly1305,
                [0x44u8; 24],
                vec![0xEF; 48],
            ),
            era_volume::AccessPolicy::AnyOfN,
        )
        .unwrap();
        let header_bytes = header.to_bytes().unwrap();

        // Corrupt primary header [0..4096] and write a valid Footer with unset backup_header_offset (0).
        // Guarding backup_offset < DATA_REGION_START prevents seeking back to offset 0.
        let footer = era_volume::Footer::builder(era_volume::DATA_REGION_START, 0, 1)
            .backup_header(0)
            .build();
        let footer_bytes = footer.to_bytes().unwrap();

        let mut file_bytes = vec![
            0xFFu8;
            era_volume::HEADER_SIZE * 2
                + era_volume::FOOTER_SIZE * 2
                + era_volume::DATA_REGION_START as usize
        ];
        file_bytes[era_volume::HEADER_SIZE..era_volume::HEADER_SIZE * 2]
            .copy_from_slice(&header_bytes);
        let end = file_bytes.len();
        file_bytes[end - era_volume::FOOTER_SIZE..].copy_from_slice(&footer_bytes);
        std::fs::write(&vol_path, &file_bytes).unwrap();

        assert!(
            CheckpointManager::read_header_with_backup_sync(&vol_path).is_none(),
            "R2-F06: backup_header_offset < DATA_REGION_START must be rejected"
        );
        assert_eq!(
            CheckpointManager::parent_dir_or_dot(Path::new("bare.era")),
            Path::new(".")
        );
        assert_eq!(
            CheckpointManager::parent_dir_or_dot(Path::new("sub/bare.era")),
            Path::new("sub")
        );
    }
}
