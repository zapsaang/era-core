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
}

impl CheckpointManager {
    /// Archive path associated with this checkpoint manager.
    pub fn archive_path(&self) -> &Path {
        &self.archive_path
    }

    /// Create a new checkpoint manager (does NOT create sidecar file)
    pub fn with_hmac_key(archive_path: impl AsRef<Path>, _hmac_key: [u8; 32]) -> Self {
        // HMAC key is ignored in new implementation (checkpoints are encrypted blocks)
        Self {
            checkpoint: Checkpoint::new(0, 0, 0, 0, 0, HashMap::new()),
            archive_path: archive_path.as_ref().to_path_buf(),
        }
    }

    /// Load or create a checkpoint (backward compatibility API)
    ///
    /// **MIGRATION WARNING:** Old sidecar checkpoints are NOT loaded.
    /// This returns a fresh checkpoint. Full checkpoint recovery requires
    /// `read_checkpoint()` with crypto params (VolumeReader + KeySession).
    pub fn load_or_create(archive_path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            checkpoint: Checkpoint::new(0, 0, 0, 0, 0, HashMap::new()),
            archive_path: archive_path.as_ref().to_path_buf(),
        })
    }

    /// Load or create with HMAC key (backward compatibility)
    pub fn load_or_create_with_key(
        archive_path: impl AsRef<Path>,
        _hmac_key: Option<[u8; 32]>,
    ) -> Result<Self> {
        Self::load_or_create(archive_path)
    }

    /// Read a volume's primary footer, falling back to the backup footer copy at
    /// `HEADER_SIZE` when the primary copy is unreadable.
    fn read_volume_footer_sync(path: &Path) -> Option<era_volume::Footer> {
        use std::io::{Read, Seek, SeekFrom};

        let file_len = std::fs::metadata(path).ok()?.len();
        if file_len < era_volume::FOOTER_SIZE as u64 {
            return None;
        }
        let mut file = std::fs::File::open(path).ok()?;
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

    /// Find the newest volume that carries a durable checkpoint.
    ///
    /// The writer commits checkpoints to the active volume slot, whose sequence can
    /// be > 0 after rotation on multi-volume archives. Probing only volume 0 made
    /// `exists()`/`load_from_durable_checkpoint()` silently miss those checkpoints
    /// (and `RecoveryManager::analyze` report "no checkpoint"). Read volume 0's
    /// header for `total_volumes`, then scan sequences newest-first.
    pub(crate) async fn find_checkpoint_volume(
        archive_path: &Path,
    ) -> Result<Option<(std::path::PathBuf, era_volume::Footer)>> {
        let archive_path = archive_path.to_path_buf();
        tokio::task::spawn_blocking(
            move || -> Result<Option<(std::path::PathBuf, era_volume::Footer)>> {
                use std::io::Read;

                let mut header_bytes = [0u8; era_volume::HEADER_SIZE];
                let mut header_file = match std::fs::File::open(&archive_path) {
                    Ok(file) => file,
                    Err(_) => return Ok(None),
                };
                if header_file.read_exact(&mut header_bytes).is_err() {
                    return Ok(None);
                }
                let total_volumes = match era_volume::SuperHeader::from_bytes(&header_bytes) {
                    Ok(header) => header.total_volumes().max(1),
                    Err(_) => 1,
                };
                for sequence in (0..total_volumes).rev() {
                    let volume_path = era_volume::volume_path(&archive_path, sequence);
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
            });
        };
        let backend = era_storage::LocalStorageBackend::new(
            checkpoint_path
                .parent()
                .ok_or_else(|| EraError::InvalidFormat("Invalid archive path".to_string()))?,
        );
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
        })
    }

    /// Get mutable reference to checkpoint state
    pub fn checkpoint_mut(&mut self) -> &mut Checkpoint {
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

    /// Compute exact on-disk size (BlockHeader + sealed ciphertext) for committing this checkpoint.
    pub fn serialized_disk_size(&self) -> Result<u64> {
        let plaintext_len = self.checkpoint.serialized_size()?;
        let sealed_len = plaintext_len
            .checked_add(era_crypto::TAG_SIZE)
            .ok_or_else(|| EraError::InvalidConfig("Checkpoint sealed size overflow".into()))?;
        if sealed_len > era_volume::MAX_SHARD_SIZE {
            return Err(EraError::InvalidConfig(format!(
                "Checkpoint size {} exceeds MAX_SHARD_SIZE ({})",
                sealed_len,
                era_volume::MAX_SHARD_SIZE
            )));
        }
        u64::try_from(sealed_len)
            .ok()
            .and_then(|size| size.checked_add(era_common::BlockHeader::SIZE as u64))
            .ok_or_else(|| EraError::InvalidConfig("Checkpoint disk size overflow".into()))
    }

    /// Clear durable checkpoint pointers from the volume's primary/backup footers.
    pub fn delete(&self) -> Result<()> {
        if !self.archive_path.exists() {
            return Ok(());
        }

        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.archive_path)
            .map_err(EraError::Io)?;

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
                (era_volume::Footer::from_bytes(&backup_buf)?, false)
            }
        };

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

    /// Record a chunk write (backward compatibility)
    pub fn record_chunk(&mut self, hash: ChunkHash, location: BlockLocation) -> Result<()> {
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
    pub fn sync(&mut self) -> Result<()> {
        // No-op: volume I/O requires crypto context not available here
        Ok(())
    }

    /// Update checkpoint state (backward compatibility)
    pub fn update_stats(&mut self, bytes_written: u64, files_processed: u32) {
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
        self.checkpoint
            .completed_files
            .insert(path.as_ref().to_string_lossy().to_string());
        self.checkpoint.in_progress_file = None;
        self.checkpoint.total_files_processed += 1;
        Ok(())
    }

    /// Start processing a file (backward compatibility)
    pub fn start_file(&mut self, path: impl AsRef<Path>, total_size: u64) -> Result<()> {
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
        }
    }

    /// Save checkpoint (deprecated - no-op)
    ///
    /// **DEPRECATED:** Checkpoints are now written via commit_to_volume().
    /// This method exists for backward compatibility with tests.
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
    use era_common::{BlockId, EncryptedMacroBlock};

    // Serialize checkpoint
    let checkpoint_bytes = checkpoint.to_bytes()?;

    let block_id = BlockId::new(block_id);

    // Encrypt checkpoint data
    let block_key = session.derive_block_key(volume_key, block_id.sequence(), &nonce_context)?;
    let derived_key = block_key.to_derived_key()?;
    let encrypted_data = era_crypto::encrypt_with_context_for_type(
        &derived_key,
        &nonce_context,
        &archive_id,
        epoch_id,
        volume_writer.volume_sequence() as u32,
        BlockType::Checkpoint,
        block_id,
        &checkpoint_bytes,
    )?;

    let checkpoint_size = u32::try_from(checkpoint_bytes.len())
        .map_err(|_| EraError::Other("Checkpoint size exceeds u32::MAX".into()))?;

    // Create encrypted block
    let encrypted_block = EncryptedMacroBlock {
        block_id,
        data: encrypted_data,
        original_size: checkpoint_size,
        compressed_size: checkpoint_size, // No compression for checkpoints
        chunk_count: 0,                   // Metadata block
    };

    // Write as canonical block
    let location = volume_writer
        .write_canonical_block(&encrypted_block, BlockType::Checkpoint)
        .await?;

    // Update footer's last_checkpoint_offset and block_id for direct decryption
    let checkpoint_block_id = block_id.sequence() as u32;
    volume_writer
        .set_last_checkpoint_with_block_id(location.physical_offset, checkpoint_block_id)?;

    volume_writer
        .commit_checkpoint(location.physical_offset)
        .await?;

    tracing::info!(
        "Checkpoint committed: {} chunks, {} files at offset {} (block_id={})",
        checkpoint.chunks_written,
        checkpoint.total_files_processed,
        location.physical_offset,
        checkpoint_block_id
    );

    Ok(location.physical_offset)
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
        if let Some(checkpoint) = try_decrypt_checkpoint_block(
            volume_reader,
            session,
            volume_key,
            &nonce_context,
            &archive_id,
            epoch_id,
            id as u64,
            &encrypted_block.data,
        )? {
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

    // Legacy fallback when checkpoint_block_id is absent: scan canonical BlockHeaders
    // from data_region_start up to checkpoint_offset to count preceding canonical blocks,
    // then also check bounded footer block_count sequences in case non-canonical blocks exist.
    let mut scan_offset = data_region_start;
    let mut scanned_seq = 0u64;
    while scan_offset < checkpoint_offset && scan_offset < data_region_end {
        let scan_loc = BlockLocation::single(era_common::VolumeId::new(), 0, scan_offset, 0);
        let Ok((_, scanned_block)) = volume_reader.read_typed_block(&scan_loc).await else {
            break;
        };
        let Some(next_offset) = scan_offset
            .checked_add(era_common::BlockHeader::SIZE as u64)
            .and_then(|o| o.checked_add(u64::from(scanned_block.compressed_size)))
        else {
            break;
        };
        if next_offset <= scan_offset {
            break;
        }
        scan_offset = next_offset;
        scanned_seq = scanned_seq.saturating_add(1);
    }

    let max_possible_blocks = data_region_end
        .saturating_sub(data_region_start)
        .checked_div(era_common::BlockHeader::SIZE as u64)
        .unwrap_or(0);
    let max_footer_seq = u64::from(volume_reader.block_count()).min(max_possible_blocks);

    let scanned_seq = (scan_offset == checkpoint_offset).then_some(scanned_seq);
    let candidates = legacy_checkpoint_candidates(scanned_seq, max_footer_seq);

    for seq_id in candidates {
        if let Some(checkpoint) = try_decrypt_checkpoint_block(
            volume_reader,
            session,
            volume_key,
            &nonce_context,
            &archive_id,
            epoch_id,
            seq_id,
            &encrypted_block.data,
        )? {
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
) -> Result<Option<Checkpoint>> {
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
        if let Ok(checkpoint) = Checkpoint::from_bytes(&decrypted_data) {
            return Ok(Some(checkpoint));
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
}
