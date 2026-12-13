//! Volume writer for creating and appending to volumes.
//!
//! All I/O operations are async (non-blocking).
//!
//! ## Design Goals
//!
//! 1. **Zero Blocking**: All I/O operations are async
//! 2. **Zero Allocations**: Static buffer for padding
//! 3. **Backpressure Compatible**: Works with async ChunkPipeline

use era_common::{
    compute_shard_crc, BlockLocation, EncryptedMacroBlock, EraError, Result, VolumeId,
};
use era_storage::{StorageBackend, StorageReader, StorageWriter};
use std::path::{Path, PathBuf};

use crate::footer::{BACKUP_FOOTER_GAP, FOOTER_SIZE};
use crate::header::{DATA_REGION_START, HEADER_SIZE};
use crate::{Footer, SuperHeader, MAX_SHARD_SIZE};
use rand::rngs::OsRng;
use rand::RngCore;

/// Space reserved at the end of a fixed-size volume for the backup header + primary footer.
pub const BACKUP_HEADER_FOOTER_RESERVED: u64 = (HEADER_SIZE + FOOTER_SIZE) as u64;
/// Streaming copy buffer size for COW sibling prefix staging.
const COW_COPY_CHUNK_SIZE: usize = 64 * 1024;

pub(crate) fn superheader_digest(header: &SuperHeader) -> Result<[u8; 32]> {
    Ok(*blake3::hash(&header.to_bytes()?).as_bytes())
}

/// Metadata snapshot of a retired volume whose write handle was closed to bound file descriptors.
pub(crate) struct RetiredVolumeState {
    pub(crate) header: SuperHeader,
    pub(crate) position: u64,
    pub(crate) block_count: u32,
    raw_bytes_written: u64,
    sequence: u64,
    pub(crate) max_size: Option<u64>,
    pub(crate) last_checkpoint_offset: u64,
    pub(crate) last_checkpoint_block_id: u32,
    pub(crate) checkpoint_cleared: bool,
    last_catalog_offset: u64,
    last_catalog_size: u32,
    last_catalog_block_id: u32,
    last_index_offset: u64,
    last_index_size: u32,
    last_index_block_id: u32,
    last_manifest_offset: u64,
    last_manifest_block_id: u32,
    on_disk_needs_rewrite: bool,
    pub(crate) staged_path: Option<PathBuf>,
    staged_base_offset: Option<u64>,
}

impl RetiredVolumeState {
    pub(crate) fn has_stale_metadata_pointers(&self) -> bool {
        self.on_disk_needs_rewrite
            || self.checkpoint_cleared
            || self.last_catalog_offset != 0
            || self.last_index_offset != 0
            || self.last_manifest_offset != 0
            || self.last_checkpoint_offset != 0
    }

    pub(crate) fn from_existing_retired(
        header: SuperHeader,
        footer: &Footer,
        retained_end: u64,
        block_count: u32,
    ) -> Self {
        let on_disk_needs_rewrite = footer.has_catalog_location()
            || footer.has_index()
            || footer.has_manifest()
            || footer.last_checkpoint_offset() != 0
            || footer.last_checkpoint_block_id() != 0
            || footer.data_end_offset() != retained_end
            || footer.block_count() != block_count;
        let (last_checkpoint_offset, last_checkpoint_block_id) =
            if footer.last_checkpoint_offset() < retained_end {
                (
                    footer.last_checkpoint_offset(),
                    footer.last_checkpoint_block_id(),
                )
            } else {
                (0, 0)
            };
        let (last_catalog_offset, last_catalog_size, last_catalog_block_id) =
            if footer.catalog_offset() < retained_end {
                (
                    footer.catalog_offset(),
                    footer.catalog_size(),
                    footer.catalog_block_id(),
                )
            } else {
                (0, 0, 0)
            };
        let (last_index_offset, last_index_size, last_index_block_id) =
            if footer.index_offset() < retained_end {
                (
                    footer.index_offset(),
                    footer.index_size(),
                    footer.index_block_id(),
                )
            } else {
                (0, 0, 0)
            };
        let (last_manifest_offset, last_manifest_block_id) =
            if footer.manifest_offset() < retained_end {
                (footer.manifest_offset(), footer.manifest_block_id())
            } else {
                (0, 0)
            };

        Self {
            header,
            position: retained_end,
            block_count,
            raw_bytes_written: 0,
            sequence: footer.sequence_number(),
            max_size: None,
            last_checkpoint_offset,
            last_checkpoint_block_id,
            checkpoint_cleared: false,
            last_catalog_offset,
            last_catalog_size,
            last_catalog_block_id,
            last_index_offset,
            last_index_size,
            last_index_block_id,
            last_manifest_offset,
            last_manifest_block_id,
            on_disk_needs_rewrite,
            staged_path: None,
            staged_base_offset: None,
        }
    }
}

/// Writer for a single volume
pub struct VolumeWriter<W: StorageWriter> {
    /// Underlying storage writer
    writer: W,
    /// Volume header
    header: SuperHeader,
    /// Current write position (after header)
    position: u64,
    /// Number of canonical blocks written (does not include raw writes)
    block_count: u32,
    /// Total bytes written via `write_raw()` (not counted in `block_count`)
    raw_bytes_written: u64,
    /// Sequence number for footer
    sequence: u64,
    /// Maximum volume size (for padding)
    max_size: Option<u64>,
    /// Last checkpoint offset
    last_checkpoint_offset: u64,
    /// Last checkpoint block ID (for direct decryption)
    last_checkpoint_block_id: u32,
    /// Last catalog offset (preserved across checkpoints)
    last_catalog_offset: u64,
    /// Last catalog size (preserved across checkpoints)
    last_catalog_size: u32,
    /// Last catalog block ID (preserved across checkpoints)
    last_catalog_block_id: u32,
    /// Last index offset (preserved across checkpoints)
    last_index_offset: u64,
    /// Last index size (preserved across checkpoints)
    last_index_size: u32,
    /// Last index block ID (preserved across checkpoints)
    last_index_block_id: u32,
    /// Last manifest offset (preserved across checkpoints)
    last_manifest_offset: u64,
    /// Last manifest block ID (preserved across checkpoints)
    last_manifest_block_id: u32,
    /// Base data offset for copy-on-write staged writers (when opened via
    /// `open_append_at` or `create_staged`).
    staged_base_offset: Option<u64>,
}

impl<W: StorageWriter> VolumeWriter<W> {
    /// Create a new volume with the given header.
    ///
    /// Layout on create:
    /// - Write primary header at offset 0 (4096 bytes)
    /// - Reserve backup footer gap at offset 4096 (128 bytes of zeros)
    /// - Data region starts at offset 4224 (DATA_REGION_START)
    ///
    /// # Errors
    /// Returns `Serialization` if the header cannot be encoded, or I/O errors from the backend.
    pub async fn create<B: StorageBackend<Writer = W>>(
        backend: &B,
        path: &Path,
        header: SuperHeader,
    ) -> Result<Self> {
        header.validate_worst_case_encoded_size()?;
        let header_bytes = header.to_bytes()?;
        let writer = backend.create(path).await?;
        Self::init_new_volume(writer, header, &header_bytes, None).await
    }

    /// Create a new volume in a hidden staged sibling file that atomically replaces `path`
    /// on commit.
    pub(crate) async fn create_staged<B: StorageBackend<Writer = W>>(
        backend: &B,
        path: &Path,
        header: SuperHeader,
    ) -> Result<Self> {
        header.validate_worst_case_encoded_size()?;
        let header_bytes = header.to_bytes()?;
        let writer = backend.create_staged_replace(path).await?;
        Self::init_new_volume(writer, header, &header_bytes, Some(DATA_REGION_START)).await
    }

    async fn init_new_volume(
        mut writer: W,
        header: SuperHeader,
        header_bytes: &[u8],
        staged_base_offset: Option<u64>,
    ) -> Result<Self> {
        // Write primary header
        writer.append(header_bytes).await?;

        // Reserve backup footer gap (128 bytes of zeros)
        // This will be filled with the backup footer on finalize
        let backup_footer_gap = [0u8; BACKUP_FOOTER_GAP];
        writer.append(&backup_footer_gap).await?;

        // Position now at DATA_REGION_START (4224)
        Ok(Self {
            writer,
            header,
            position: DATA_REGION_START,
            block_count: 0,
            raw_bytes_written: 0,
            sequence: 0,
            max_size: None,
            last_checkpoint_offset: 0,
            last_checkpoint_block_id: 0,
            last_catalog_offset: 0,
            last_catalog_size: 0,
            last_catalog_block_id: 0,
            last_index_offset: 0,
            last_index_size: 0,
            last_index_block_id: 0,
            last_manifest_offset: 0,
            last_manifest_block_id: 0,
            staged_base_offset,
        })
    }

    /// Open an existing volume for copy-on-write staged appending.
    pub async fn open_append<B: StorageBackend<Writer = W>>(
        backend: &B,
        path: &Path,
        header: SuperHeader,
        footer: &Footer,
    ) -> Result<Self> {
        Self::open_append_at(
            backend,
            path,
            header,
            footer,
            footer.data_end_offset(),
            footer.block_count(),
        )
        .await
    }

    /// Open an interrupted, unfinalized volume in-place for create-mode resume.
    ///
    /// Unlike copy-on-write [`Self::open_append_at`], this sets `staged_base_offset`
    /// to `None` so resumed `commit_checkpoint()` calls update the backup footer on
    /// disk across crashes. Requires `resume_offset` to equal the exact readable
    /// volume end (or padded capacity when fixed-size) so burned nonces/offsets are
    /// never overwritten or truncated.
    pub async fn open_resume_at<B: StorageBackend<Writer = W>>(
        backend: &B,
        path: &Path,
        header: SuperHeader,
        footer: &Footer,
        resume_offset: u64,
        initial_block_count: u32,
    ) -> Result<Self> {
        let reader = backend.open_read(path).await?;
        let actual_size = reader.size();
        drop(reader);

        if footer.data_end_offset() > actual_size {
            return Err(EraError::CorruptedFooter(format!(
                "footer data_end_offset {} exceeds actual file size {}",
                footer.data_end_offset(),
                actual_size
            )));
        }
        if resume_offset < DATA_REGION_START || resume_offset < footer.data_end_offset() {
            return Err(EraError::CorruptedFooter(format!(
                "resume_offset {} out of bounds [{}..]",
                resume_offset,
                footer.data_end_offset().max(DATA_REGION_START),
            )));
        }
        let max_size = if footer.backup_header_offset() >= DATA_REGION_START {
            if resume_offset > footer.backup_header_offset()
                || actual_size
                    < footer
                        .backup_header_offset()
                        .saturating_add(BACKUP_HEADER_FOOTER_RESERVED)
            {
                return Err(EraError::CorruptedFooter(format!(
                    "resume_offset {resume_offset} invalid against padded backup_header_offset {} and size {actual_size}",
                    footer.backup_header_offset()
                )));
            }
            Some(actual_size)
        } else {
            if resume_offset != actual_size {
                return Err(EraError::CorruptedFooter(format!(
                    "create-resume offset {resume_offset} does not match volume file size {actual_size}"
                )));
            }
            None
        };

        let writer = backend.open_append(path).await?;
        let (last_checkpoint_offset, last_checkpoint_block_id) = (
            footer.last_checkpoint_offset(),
            footer.last_checkpoint_block_id(),
        );

        Ok(Self {
            writer,
            header,
            position: resume_offset,
            block_count: initial_block_count,
            raw_bytes_written: 0,
            sequence: footer.sequence_number(),
            max_size,
            last_checkpoint_offset,
            last_checkpoint_block_id,
            last_catalog_offset: 0,
            last_catalog_size: 0,
            last_catalog_block_id: 0,
            last_index_offset: 0,
            last_index_size: 0,
            last_index_block_id: 0,
            last_manifest_offset: 0,
            last_manifest_block_id: 0,
            staged_base_offset: None,
        })
    }

    /// Open an existing volume for copy-on-write appending, copying `[0..append_offset)`
    /// into a staged sibling file and continuing canonical block numbering from
    /// `initial_block_count` until atomic replacement on finalization.
    pub async fn open_append_at<B: StorageBackend<Writer = W>>(
        backend: &B,
        path: &Path,
        header: SuperHeader,
        footer: &Footer,
        append_offset: u64,
        initial_block_count: u32,
    ) -> Result<Self> {
        let reader = backend.open_read(path).await?;
        let actual_size = reader.size();
        if footer.data_end_offset() > actual_size {
            return Err(era_common::EraError::CorruptedFooter(format!(
                "footer data_end_offset {} exceeds actual file size {}",
                footer.data_end_offset(),
                actual_size
            )));
        }
        if append_offset < DATA_REGION_START || append_offset > footer.data_end_offset() {
            return Err(era_common::EraError::CorruptedFooter(format!(
                "append_offset {} out of bounds [{}..={}]",
                append_offset,
                DATA_REGION_START,
                footer.data_end_offset()
            )));
        }

        let mut writer = backend.create_staged_replace(path).await?;
        let mut copy_offset = 0u64;
        while copy_offset < append_offset {
            let chunk_len =
                usize::try_from((append_offset - copy_offset).min(COW_COPY_CHUNK_SIZE as u64))
                    .unwrap_or(COW_COPY_CHUNK_SIZE);
            let chunk = reader.read_at(copy_offset, chunk_len).await?;
            if chunk.len() != chunk_len {
                return Err(EraError::CorruptedFooter(format!(
                    "short read while COW-staging volume prefix at offset {copy_offset}"
                )));
            }
            writer.append(&chunk).await?;
            copy_offset = copy_offset
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| EraError::InvalidFormat("COW copy offset overflow".into()))?;
        }
        drop(reader);

        let (last_checkpoint_offset, last_checkpoint_block_id) =
            if footer.last_checkpoint_offset() < append_offset {
                (
                    footer.last_checkpoint_offset(),
                    footer.last_checkpoint_block_id(),
                )
            } else {
                (0, 0)
            };
        let (last_catalog_offset, last_catalog_size, last_catalog_block_id) =
            if footer.catalog_offset() < append_offset {
                (
                    footer.catalog_offset(),
                    footer.catalog_size(),
                    footer.catalog_block_id(),
                )
            } else {
                (0, 0, 0)
            };
        let (last_index_offset, last_index_size, last_index_block_id) =
            if footer.index_offset() < append_offset {
                (
                    footer.index_offset(),
                    footer.index_size(),
                    footer.index_block_id(),
                )
            } else {
                (0, 0, 0)
            };
        let (last_manifest_offset, last_manifest_block_id) =
            if footer.manifest_offset() < append_offset {
                (footer.manifest_offset(), footer.manifest_block_id())
            } else {
                (0, 0)
            };

        Ok(Self {
            writer,
            header,
            position: append_offset,
            block_count: initial_block_count,
            raw_bytes_written: 0,
            sequence: footer.sequence_number(),
            max_size: None,
            last_checkpoint_offset,
            last_checkpoint_block_id,
            last_catalog_offset,
            last_catalog_size,
            last_catalog_block_id,
            last_index_offset,
            last_index_size,
            last_index_block_id,
            last_manifest_offset,
            last_manifest_block_id,
            staged_base_offset: Some(append_offset),
        })
    }

    /// Bytes currently buffered in heap memory for a staged append (always 0 because
    /// append writes directly into a disk-backed staged sibling file).
    #[must_use]
    pub fn staged_in_memory_bytes(&self) -> usize {
        0
    }

    /// Bytes appended beyond the copied prefix in the staged sibling file.
    #[must_use]
    pub fn staged_disk_bytes(&self) -> u64 {
        self.staged_base_offset
            .map_or(0, |base| self.position.saturating_sub(base))
    }

    /// Set the maximum size for this volume.
    ///
    /// Pads the underlying storage to `max_size` immediately. Subsequent writes
    /// use positional `write_at` instead of `append`.
    ///
    /// # Errors
    /// Returns `InvalidConfig` if called on a staged append writer or if `max_size` cannot fit
    /// the current data position plus reserved backup header and primary footer.
    /// Returns I/O errors from the underlying storage backend during padding.
    pub async fn set_max_size(&mut self, max_size: u64) -> Result<()> {
        if self.staged_base_offset.is_some() {
            return Err(EraError::InvalidConfig(
                "cannot set max_size on a staged append volume writer".into(),
            ));
        }
        if let Some(existing_max) = self.max_size {
            if max_size < existing_max {
                return Err(EraError::InvalidConfig(format!(
                    "cannot shrink max_size from {existing_max} to {max_size}"
                )));
            }
        }
        let min_required = self
            .position
            .checked_add(BACKUP_HEADER_FOOTER_RESERVED)
            .ok_or_else(|| EraError::InvalidConfig("max_size calculation overflow".into()))?
            .max(DATA_REGION_START + BACKUP_HEADER_FOOTER_RESERVED);
        if max_size < min_required {
            return Err(EraError::InvalidConfig(format!(
                "max_size ({max_size}) is below minimum required size ({min_required}) reserving {BACKUP_HEADER_FOOTER_RESERVED} trailer bytes"
            )));
        }
        self.pad_to_size(max_size).await?;
        self.max_size = Some(max_size);
        Ok(())
    }

    /// Validate that a non-zero offset lies within the written data region `[DATA_REGION_START, self.position)`.
    fn validate_offset_in_bounds(&self, name: &str, offset: u64) -> era_common::Result<()> {
        if offset != 0 {
            if offset < DATA_REGION_START {
                return Err(era_common::EraError::InvalidConfig(format!(
                    "{}_offset {} is before DATA_REGION_START ({})",
                    name, offset, DATA_REGION_START
                )));
            }
            if offset >= self.position {
                return Err(era_common::EraError::InvalidConfig(format!(
                    "{}_offset {} exceeds current position {}",
                    name, offset, self.position
                )));
            }
        }
        Ok(())
    }

    /// Validate that offset and size are either both zero or both non-zero.
    fn validate_offset_size_pair(name: &str, offset: u64, size: u32) -> era_common::Result<()> {
        if (offset == 0) != (size == 0) {
            return Err(era_common::EraError::InvalidConfig(format!(
                "{} offset and size must both be zero or both non-zero",
                name
            )));
        }
        Ok(())
    }

    /// Update the last checkpoint offset.
    ///
    /// # Errors
    /// Returns `InvalidConfig` if `offset` is non-zero and exceeds the current write position.
    pub fn set_last_checkpoint(&mut self, offset: u64) -> era_common::Result<()> {
        self.validate_offset_in_bounds("checkpoint", offset)?;
        self.last_checkpoint_offset = offset;
        Ok(())
    }

    /// Clear in-memory checkpoint pointers (and zero un-committed gap on fresh non-staged volumes)
    /// so StartFresh discards prior checkpoint state without mutating live COW append volumes.
    pub async fn clear_backup_footer_gap(&mut self) -> Result<()> {
        if self.staged_base_offset.is_none() {
            let zeros = [0u8; BACKUP_FOOTER_GAP];
            self.writer.write_at(HEADER_SIZE as u64, &zeros).await?;
            self.writer.sync_data().await?;
        }
        self.last_checkpoint_offset = 0;
        self.last_checkpoint_block_id = 0;
        Ok(())
    }

    /// Update the last checkpoint offset and block ID (for direct decryption).
    ///
    /// # Errors
    /// Returns `InvalidConfig` if `offset` is non-zero and exceeds the current write position.
    pub fn set_last_checkpoint_with_block_id(
        &mut self,
        offset: u64,
        block_id: u32,
    ) -> era_common::Result<()> {
        self.validate_offset_in_bounds("checkpoint", offset)?;
        self.last_checkpoint_offset = offset;
        self.last_checkpoint_block_id = block_id;
        Ok(())
    }

    /// Update the last catalog location info.
    ///
    /// # Errors
    /// Returns `InvalidConfig` if offset/size consistency is violated or offset exceeds position.
    pub fn set_catalog_info(
        &mut self,
        offset: u64,
        size: u32,
        block_id: u32,
    ) -> era_common::Result<()> {
        Self::validate_offset_size_pair("catalog", offset, size)?;
        self.validate_offset_in_bounds("catalog", offset)?;
        self.last_catalog_offset = offset;
        self.last_catalog_size = size;
        self.last_catalog_block_id = block_id;
        debug_assert!(
            self.last_catalog_offset == 0 || self.last_catalog_offset <= self.position,
            "catalog postcondition violated: offset {} > position {}",
            self.last_catalog_offset,
            self.position
        );
        Ok(())
    }

    /// Update the last index location info.
    ///
    /// # Errors
    /// Returns `InvalidConfig` if offset/size consistency is violated or offset exceeds position.
    pub fn set_index_info(
        &mut self,
        offset: u64,
        size: u32,
        block_id: u32,
    ) -> era_common::Result<()> {
        Self::validate_offset_size_pair("index", offset, size)?;
        self.validate_offset_in_bounds("index", offset)?;
        self.last_index_offset = offset;
        self.last_index_size = size;
        self.last_index_block_id = block_id;
        debug_assert!(
            self.last_index_offset == 0 || self.last_index_offset <= self.position,
            "index postcondition violated: offset {} > position {}",
            self.last_index_offset,
            self.position
        );
        Ok(())
    }

    /// Update the last manifest location info (v8.2).
    ///
    /// Manifest size is not stored in the footer; it is derived from the
    /// typed block's `BlockHeader` at read time.
    ///
    /// # Errors
    /// Returns `InvalidConfig` if the offset exceeds the current write position.
    pub fn set_manifest_info(&mut self, offset: u64, block_id: u32) -> era_common::Result<()> {
        self.validate_offset_in_bounds("manifest", offset)?;
        self.last_manifest_offset = offset;
        self.last_manifest_block_id = block_id;
        debug_assert!(
            self.last_manifest_offset == 0 || self.last_manifest_offset <= self.position,
            "manifest postcondition violated: offset {} > position {}",
            self.last_manifest_offset,
            self.position
        );
        Ok(())
    }

    /// Internal helper to pad the volume with random data up to target_size.
    ///
    /// Uses a 16KB stack buffer filled with `OsRng` for padding. The chunked approach is
    /// intentional for traffic analysis resistance: observing multiple random writes prevents
    /// attackers from inferring padding size from I/O patterns. ChaCha20-based seeding was
    /// evaluated but OsRng throughput (~1-2 GB/s) is sufficient for this use case.
    async fn pad_to_size(&mut self, target_size: u64) -> Result<()> {
        let current_size = self.writer.current_size();
        if current_size < target_size {
            let mut remaining = target_size - current_size;
            let mut buffer = [0u8; 16 * 1024]; // 16KB stack buffer

            while remaining > 0 {
                let to_write = remaining.min(buffer.len() as u64) as usize;
                // Security: Must be random to prevent traffic analysis
                OsRng.fill_bytes(&mut buffer[..to_write]);
                self.writer.append(&buffer[..to_write]).await?;
                remaining -= to_write as u64;
            }
        }
        Ok(())
    }

    /// Commit a checkpoint by updating the footer atomically
    ///
    /// Fixed-size volumes update both footer locations. Growable volumes persist
    /// checkpoint state via the reserved backup footer gap until finalization writes
    /// the terminal primary footer.
    ///
    /// # Errors
    /// Returns `InvalidConfig` if the checkpoint offset exceeds the current write position.
    /// Returns `CorruptedFooter` if the footer cannot be serialized.
    /// Returns I/O errors from padding, syncing, or writing footers to the backend.
    ///
    /// # Crash Safety Protocol
    ///
    /// This function ensures crash-safe checkpoint commits:
    /// 1. Padding is written and synced to disk BEFORE footer update
    /// 2. Footer is written to both primary and backup locations
    /// 3. Final sync ensures footer is persisted
    ///
    /// On power loss, the volume will either have:
    /// - Old footer (checkpoint not committed) - safe
    /// - New footer with valid padding - safe
    ///
    /// # Cancellation Safety
    ///
    /// This method borrows `&mut self` and can be cancelled at any `.await` point.
    /// If cancelled before `sync_data()` (step 2): no visible change — padding not on disk.
    /// If cancelled between `sync_data()` and footer writes: padding on disk, old footer valid.
    /// If cancelled between footer writes and `sync()`: footers buffered but not persistent —
    /// old footer still valid on disk, new footer lost.
    pub async fn commit_checkpoint(&mut self, checkpoint_offset: u64) -> Result<()> {
        self.set_last_checkpoint(checkpoint_offset)?;

        if self.staged_base_offset.is_some() {
            // Keep the previously finalized on-disk footers intact until finalize_with_catalog
            // atomically commits the staged sibling file.
            return Ok(());
        }

        if let Some(max_size) = self.max_size {
            let min_required = DATA_REGION_START + BACKUP_HEADER_FOOTER_RESERVED;
            let pad_target = max_size
                .checked_sub(BACKUP_HEADER_FOOTER_RESERVED)
                .filter(|&p| max_size >= min_required && self.position <= p)
                .ok_or_else(|| EraError::VolumeFull {
                    volume_id: self.header.volume_id().to_string(),
                })?;
            self.pad_to_size(pad_target).await?;
            self.writer.sync_data().await?;

            let backup_header_offset = pad_target;
            let backup_header_bytes = self.header.to_bytes()?;
            self.writer
                .write_at(backup_header_offset, &backup_header_bytes)
                .await?;

            let footer = crate::Footer::builder(self.position, self.block_count, self.sequence)
                .catalog(
                    self.last_catalog_offset,
                    self.last_catalog_size,
                    self.last_catalog_block_id,
                )
                .checkpoint(self.last_checkpoint_offset, self.last_checkpoint_block_id)
                .manifest(self.last_manifest_offset, self.last_manifest_block_id)
                .index(
                    self.last_index_offset,
                    self.last_index_size,
                    self.last_index_block_id,
                )
                .backup_header(backup_header_offset)
                .build();

            let footer_bytes = footer.to_bytes()?;
            let footer_offset = backup_header_offset + HEADER_SIZE as u64;
            self.writer.write_at(footer_offset, &footer_bytes).await?;
            self.writer
                .write_at(HEADER_SIZE as u64, &footer_bytes)
                .await?;
        } else {
            self.writer.sync_data().await?;

            let footer = crate::Footer::builder(self.position, self.block_count, self.sequence)
                .catalog(
                    self.last_catalog_offset,
                    self.last_catalog_size,
                    self.last_catalog_block_id,
                )
                .checkpoint(self.last_checkpoint_offset, self.last_checkpoint_block_id)
                .manifest(self.last_manifest_offset, self.last_manifest_block_id)
                .index(
                    self.last_index_offset,
                    self.last_index_size,
                    self.last_index_block_id,
                )
                .backup_header(0)
                .build();

            let footer_bytes = footer.to_bytes()?;
            self.writer
                .write_at(HEADER_SIZE as u64, &footer_bytes)
                .await?;
        }

        self.writer.sync().await?;

        debug_assert!(
            self.last_checkpoint_offset <= self.position,
            "checkpoint postcondition violated: offset {} > position {}",
            self.last_checkpoint_offset,
            self.position
        );
        Ok(())
    }

    /// Get the volume ID
    #[must_use]
    pub fn volume_id(&self) -> VolumeId {
        self.header.volume_id()
    }

    /// Get the volume sequence number (0-based position in multi-volume archive)
    #[must_use]
    pub fn volume_sequence(&self) -> u16 {
        self.header.volume_sequence()
    }

    pub fn update_total_volumes(&mut self, total: u16) {
        self.header.set_total_volumes(total);
    }

    /// Get the current size of the volume (valid data size)
    #[must_use]
    pub fn current_size(&self) -> u64 {
        self.position
    }

    /// Get the number of canonical blocks written.
    ///
    /// This only counts blocks written via `write_canonical_block()`.
    /// Raw writes via `write_raw()` are tracked separately.
    #[must_use]
    pub fn block_count(&self) -> u32 {
        self.block_count
    }

    /// Get the total bytes written via `write_raw()`.
    ///
    /// This is separate from `block_count()` which only tracks canonical blocks.
    #[must_use]
    pub fn raw_bytes_written(&self) -> u64 {
        self.raw_bytes_written
    }

    /// Write a canonical block with explicit BlockType
    ///
    /// # Errors
    /// Returns `InvalidConfig` if the block data exceeds `MAX_SHARD_SIZE` or `u32::MAX`.
    /// Returns `VolumeFull` if `max_size` is set and the block would exceed the volume limit.
    /// Returns I/O errors from the underlying storage backend.
    pub async fn write_canonical_block(
        &mut self,
        block: &EncryptedMacroBlock,
        block_type: era_common::BlockType,
    ) -> Result<BlockLocation> {
        // Format: Write BlockHeader + Data

        // SECURITY: Validate block size against MAX_SHARD_SIZE to prevent writing
        // blocks that the reader would reject (symmetric validation with reader)
        if block.data.len() > MAX_SHARD_SIZE {
            return Err(era_common::EraError::InvalidConfig(format!(
                "block data size {} exceeds MAX_SHARD_SIZE ({})",
                block.data.len(),
                MAX_SHARD_SIZE
            )));
        }

        let offset = self.position;
        let block_len = u32::try_from(block.data.len()).map_err(|_| {
            era_common::EraError::InvalidConfig("block data exceeds u32::MAX".into())
        })?;
        let header_size = era_common::BlockHeader::SIZE as u64;
        let total_len = u64::from(block_len) + header_size;

        // Check availability if max_size is set (reserve BACKUP_HEADER_FOOTER_RESERVED = 4224 bytes)
        if let Some(max_size) = self.max_size {
            let required_end = offset
                .checked_add(total_len)
                .and_then(|end| end.checked_add(BACKUP_HEADER_FOOTER_RESERVED));
            if required_end.is_none_or(|end| end > max_size) {
                return Err(era_common::EraError::VolumeFull {
                    volume_id: self.header.volume_id().to_string(),
                });
            }
        }

        let next_block_count = self
            .block_count
            .checked_add(1)
            .ok_or_else(|| era_common::EraError::InvalidFormat("block_count overflow".into()))?;
        let slot_index = self.block_count;

        // Construct BlockHeader with type
        let crc = compute_shard_crc(&block.data);
        let header = era_common::BlockHeader::new(block_type, block_len, crc);
        let header_bytes = header.to_bytes();

        if self.max_size.is_some() {
            // Traffic Analysis Defense: Use write_at inside the padded volume
            self.writer.write_at(offset, &header_bytes).await?;
            self.writer
                .write_at(offset + header_size, &block.data)
                .await?;
            self.position = offset
                .checked_add(total_len)
                .ok_or_else(|| era_common::EraError::InvalidFormat("position overflow".into()))?;
        } else {
            let append_res = async {
                self.writer.append(&header_bytes).await?;
                self.writer.append(&block.data).await
            }
            .await;
            self.position = self.writer.current_size();
            append_res?;
        }

        let location =
            BlockLocation::single(self.header.volume_id(), slot_index, offset, block_len);
        self.block_count = next_block_count;

        Ok(location)
    }

    /// Sync data to persistent storage without metadata (fdatasync).
    ///
    /// This ensures all previously written block data is on stable storage.
    /// More efficient than a full sync when metadata changes are not critical.
    ///
    /// # Errors
    /// Returns I/O errors from the underlying storage backend.
    pub async fn sync_data(&mut self) -> Result<()> {
        self.writer.sync_data().await
    }
    /// Write raw bytes to the volume (for index embedding and low-level access).
    ///
    /// Raw writes are tracked separately via `raw_bytes_written()` and do NOT
    /// increment `block_count()`, which only counts canonical typed blocks.
    ///
    /// # Errors
    /// Returns `InvalidConfig` if the data exceeds `MAX_SHARD_SIZE`.
    /// Returns `VolumeFull` if `max_size` is set and writing would encroach on the
    /// reserved backup header + footer trailer (`BACKUP_HEADER_FOOTER_RESERVED`).
    /// Returns I/O errors from the underlying storage backend.
    pub async fn write_raw(&mut self, data: &[u8]) -> Result<u64> {
        // SECURITY: Validate raw write size against MAX_SHARD_SIZE (symmetric with reader)
        if data.len() > MAX_SHARD_SIZE {
            return Err(era_common::EraError::InvalidConfig(format!(
                "raw write size {} exceeds MAX_SHARD_SIZE ({})",
                data.len(),
                MAX_SHARD_SIZE
            )));
        }

        let offset = self.position;
        let len_u64 = u64::try_from(data.len()).map_err(|_| {
            era_common::EraError::InvalidConfig("raw write length exceeds u64".into())
        })?;
        let next_pos = offset.checked_add(len_u64).ok_or_else(|| {
            era_common::EraError::InvalidFormat("raw write offset overflow".into())
        })?;

        if let Some(max_size) = self.max_size {
            let required_end = next_pos.checked_add(BACKUP_HEADER_FOOTER_RESERVED);
            if required_end.is_none_or(|end| end > max_size) {
                return Err(era_common::EraError::VolumeFull {
                    volume_id: self.header.volume_id().to_string(),
                });
            }
        }

        if self.max_size.is_some() {
            self.writer.write_at(offset, data).await?;
            self.position = next_pos;
        } else {
            self.writer.append(data).await?;
            self.position = self.writer.current_size();
        }

        self.raw_bytes_written = self.raw_bytes_written.checked_add(len_u64).ok_or_else(|| {
            era_common::EraError::InvalidFormat("raw_bytes_written overflow".into())
        })?;

        Ok(offset)
    }

    /// Finalize the volume by writing the footer and syncing
    ///
    /// # Errors
    /// Returns `InvalidConfig` if catalog or index offsets exceed the current write position.
    /// Returns `Serialization` if the header or footer cannot be encoded.
    /// Returns I/O errors from padding, writing backup header/footer, syncing, or closing.
    pub async fn finalize(self) -> Result<SuperHeader> {
        self.finalize_with_catalog(0, 0, 0, 0, 0, 0).await
    }

    /// Finalize the volume with catalog location information and commit any staged replacement.
    pub async fn finalize_with_catalog(
        self,
        catalog_offset: u64,
        catalog_size: u32,
        catalog_block_id: u32,
        index_offset: u64,
        index_size: u32,
        index_block_id: u32,
    ) -> Result<SuperHeader> {
        let (header, _) = self
            .finalize_with_catalog_inner(
                catalog_offset,
                catalog_size,
                catalog_block_id,
                index_offset,
                index_size,
                index_block_id,
                true,
            )
            .await?;
        Ok(header)
    }

    /// Finalize and sync the volume trailers without committing staged atomic rename yet.
    pub(crate) async fn finalize_with_catalog_staged(
        self,
        catalog_offset: u64,
        catalog_size: u32,
        catalog_block_id: u32,
        index_offset: u64,
        index_size: u32,
        index_block_id: u32,
    ) -> Result<(SuperHeader, Option<PathBuf>)> {
        self.finalize_with_catalog_inner(
            catalog_offset,
            catalog_size,
            catalog_block_id,
            index_offset,
            index_size,
            index_block_id,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn finalize_with_catalog_inner(
        mut self,
        catalog_offset: u64,
        catalog_size: u32,
        catalog_block_id: u32,
        index_offset: u64,
        index_size: u32,
        index_block_id: u32,
        commit: bool,
    ) -> Result<(SuperHeader, Option<PathBuf>)> {
        // Symmetric boundary validation matching Footer::from_bytes before writing trailers.
        Self::validate_offset_size_pair("catalog", catalog_offset, catalog_size)?;
        self.validate_offset_in_bounds("catalog", catalog_offset)?;
        Self::validate_offset_size_pair("index", index_offset, index_size)?;
        self.validate_offset_in_bounds("index", index_offset)?;
        self.validate_offset_in_bounds("manifest", self.last_manifest_offset)?;
        self.validate_offset_in_bounds("checkpoint", self.last_checkpoint_offset)?;

        let backup_header_offset = if let Some(max_size) = self.max_size {
            let min_required = DATA_REGION_START + BACKUP_HEADER_FOOTER_RESERVED;
            let pad_target = max_size
                .checked_sub(BACKUP_HEADER_FOOTER_RESERVED)
                .filter(|_| max_size >= min_required)
                .ok_or_else(|| {
                    era_common::EraError::InvalidConfig(format!(
                        "backup_header_offset invalid for max_size {max_size}"
                    ))
                })?;
            if self.position > pad_target {
                return Err(era_common::EraError::InvalidConfig(format!(
                    "volume position {} exceeds backup_header_offset {}",
                    self.position, pad_target
                )));
            }
            pad_target
        } else {
            self.position
        };
        // Validate backup header offset is not below DATA_REGION_START
        if backup_header_offset < DATA_REGION_START {
            return Err(era_common::EraError::InvalidConfig(format!(
                "backup_header_offset {} is below DATA_REGION_START {}",
                backup_header_offset, DATA_REGION_START
            )));
        }
        if catalog_offset != 0
            && (catalog_offset < DATA_REGION_START
                || catalog_offset
                    .checked_add(u64::from(catalog_size))
                    .is_none_or(|end| end > backup_header_offset))
        {
            return Err(EraError::InvalidConfig(format!(
                "catalog region [{catalog_offset}..+{catalog_size}) out of data bounds [{DATA_REGION_START}..={backup_header_offset}]"
            )));
        }
        if index_offset != 0
            && (index_offset < DATA_REGION_START
                || index_offset
                    .checked_add(u64::from(index_size))
                    .is_none_or(|end| end > backup_header_offset))
        {
            return Err(EraError::InvalidConfig(format!(
                "index region [{index_offset}..+{index_size}) out of data bounds [{DATA_REGION_START}..={backup_header_offset}]"
            )));
        }
        if self.last_manifest_offset != 0
            && (self.last_manifest_offset < DATA_REGION_START
                || self.last_manifest_offset >= backup_header_offset)
        {
            return Err(EraError::InvalidConfig(format!(
                "manifest_offset {} out of data bounds [{DATA_REGION_START}..{backup_header_offset})",
                self.last_manifest_offset
            )));
        }
        if self.last_checkpoint_offset != 0
            && (self.last_checkpoint_offset < DATA_REGION_START
                || self.last_checkpoint_offset >= backup_header_offset)
        {
            return Err(EraError::InvalidConfig(format!(
                "checkpoint_offset {} out of data bounds [{DATA_REGION_START}..{backup_header_offset})",
                self.last_checkpoint_offset
            )));
        }

        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| EraError::InvalidConfig("footer sequence number overflow".into()))?;
        let header_bytes = self.header.to_bytes()?;

        // Calculate data_end_offset (where data region ends, before backup header)
        let data_end_offset = backup_header_offset;

        // V27-12: Store catalog/index info so future checkpoints preserve it
        self.last_catalog_offset = catalog_offset;
        self.last_catalog_size = catalog_size;
        self.last_catalog_block_id = catalog_block_id;
        self.last_index_offset = index_offset;
        self.last_index_size = index_size;
        self.last_index_block_id = index_block_id;

        let footer = Footer::builder(data_end_offset, self.block_count, self.sequence)
            .catalog(catalog_offset, catalog_size, catalog_block_id)
            .checkpoint(self.last_checkpoint_offset, self.last_checkpoint_block_id)
            .manifest(self.last_manifest_offset, self.last_manifest_block_id)
            .index(index_offset, index_size, index_block_id)
            .backup_header(backup_header_offset)
            .build();
        let footer_bytes = footer.to_bytes()?;

        // Random padding if max_size is set
        if let Some(max_size) = self.max_size {
            let pad_target = max_size - BACKUP_HEADER_FOOTER_RESERVED;
            self.pad_to_size(pad_target).await?;
            self.position = pad_target;
        }

        // Barrier 1: Ensure data payload and random padding are durable before appending trailers.
        self.writer.sync_data().await?;

        // Write backup header + primary footer BEFORE overwriting primary header at 0
        // and backup footer at 4096.
        if self.max_size.is_some() {
            self.writer
                .write_at(backup_header_offset, &header_bytes)
                .await?;
        } else {
            self.writer.append(&header_bytes).await?;
        }
        let primary_footer_offset = backup_header_offset + HEADER_SIZE as u64;
        if self.max_size.is_some() {
            self.writer
                .write_at(primary_footer_offset, &footer_bytes)
                .await?;
        } else {
            self.writer.append(&footer_bytes).await?;
        }

        // Barrier 2: Ensure backup header + primary footer are durable before mutating offset 0 or 4096.
        self.writer.sync_data().await?;

        self.writer.write_at(0, &header_bytes).await?;
        self.writer
            .write_at(HEADER_SIZE as u64, &footer_bytes)
            .await?;

        // Sync to disk before closing / committing rename
        self.writer.sync().await?;

        let staged_path = if commit {
            self.writer.close().await?;
            None
        } else {
            self.writer.close_without_commit().await?
        };

        Ok((self.header, staged_path))
    }

    /// Return the temporary staged sibling path when this writer uses COW staging.
    pub(crate) fn staged_path(&self) -> Option<&Path> {
        self.writer.staged_path()
    }

    /// Stage `[0..prefix_len)` from an existing volume into a sibling `.era-tmp` file
    /// without mutating the live volume until Phase 2 commit.
    pub(crate) async fn stage_existing_prefix<B: StorageBackend<Writer = W>>(
        backend: &B,
        path: &Path,
        prefix_len: u64,
    ) -> Result<PathBuf> {
        let reader = backend.open_read(path).await?;
        let actual_size = reader.size();
        if prefix_len < DATA_REGION_START || prefix_len > actual_size {
            return Err(EraError::CorruptedFooter(format!(
                "retired prefix_len {prefix_len} out of bounds [{DATA_REGION_START}..={actual_size}]"
            )));
        }
        let mut staged = backend.create_staged_replace(path).await?;
        let mut offset = 0u64;
        while offset < prefix_len {
            let chunk_len = usize::try_from((prefix_len - offset).min(COW_COPY_CHUNK_SIZE as u64))
                .unwrap_or(COW_COPY_CHUNK_SIZE);
            let chunk = reader.read_at(offset, chunk_len).await?;
            if chunk.len() != chunk_len {
                return Err(EraError::CorruptedFooter(format!(
                    "short read while COW-staging retired volume prefix at offset {offset}"
                )));
            }
            staged.append(&chunk).await?;
            offset = offset
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| EraError::InvalidFormat("COW copy offset overflow".into()))?;
        }
        drop(reader);
        staged
            .close_without_commit()
            .await?
            .ok_or_else(|| EraError::Other("create_staged_replace returned no staged path".into()))
    }

    /// Digest the bytes that finalization writes to both header locations.
    pub fn finalized_header_digest(&self) -> Result<[u8; 32]> {
        superheader_digest(&self.header)
    }

    /// Flush and sync buffered writes before retiring a volume writer.
    pub(crate) async fn sync_writer(&mut self) -> Result<()> {
        self.writer.sync().await
    }

    /// Close the underlying writer handle while preserving state for deferred finalization.
    pub(crate) async fn close_for_later_finalize(self) -> Result<RetiredVolumeState> {
        let staged_path = self.writer.close_without_commit().await?;
        Ok(RetiredVolumeState {
            header: self.header,
            position: self.position,
            block_count: self.block_count,
            raw_bytes_written: self.raw_bytes_written,
            sequence: self.sequence,
            max_size: self.max_size,
            last_checkpoint_offset: self.last_checkpoint_offset,
            last_checkpoint_block_id: self.last_checkpoint_block_id,
            checkpoint_cleared: false,
            last_catalog_offset: self.last_catalog_offset,
            last_catalog_size: self.last_catalog_size,
            last_catalog_block_id: self.last_catalog_block_id,
            last_index_offset: self.last_index_offset,
            last_index_size: self.last_index_size,
            last_index_block_id: self.last_index_block_id,
            last_manifest_offset: self.last_manifest_offset,
            last_manifest_block_id: self.last_manifest_block_id,
            on_disk_needs_rewrite: false,
            staged_path,
            staged_base_offset: self.staged_base_offset,
        })
    }

    /// Reopen a previously retired volume to rewrite its final header and trailers.
    pub(crate) async fn reopen_for_finalize<B: StorageBackend<Writer = W>>(
        backend: &B,
        path: &Path,
        state: RetiredVolumeState,
    ) -> Result<Self> {
        let open_path = state.staged_path.as_deref().unwrap_or(path);
        let mut writer = backend.open_append(open_path).await?;
        let actual_size = writer.current_size();
        if actual_size < state.position {
            return Err(era_common::EraError::CorruptedHeader(format!(
                "retired volume size {} is less than expected position {}",
                actual_size, state.position
            )));
        }
        if state.max_size.is_none() && actual_size != state.position {
            writer.truncate(state.position).await?;
        }
        Ok(Self {
            writer,
            header: state.header,
            position: state.position,
            block_count: state.block_count,
            raw_bytes_written: state.raw_bytes_written,
            sequence: state.sequence,
            max_size: state.max_size,
            last_checkpoint_offset: state.last_checkpoint_offset,
            last_checkpoint_block_id: state.last_checkpoint_block_id,
            last_catalog_offset: state.last_catalog_offset,
            last_catalog_size: state.last_catalog_size,
            last_catalog_block_id: state.last_catalog_block_id,
            last_index_offset: state.last_index_offset,
            last_index_size: state.last_index_size,
            last_index_block_id: state.last_index_block_id,
            last_manifest_offset: state.last_manifest_offset,
            last_manifest_block_id: state.last_manifest_block_id,
            staged_base_offset: state.staged_base_offset,
        })
    }

    /// Get the header for creating the next volume
    pub fn next_volume_header(&self) -> era_common::Result<SuperHeader> {
        self.header.next_volume()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AccessPolicy, EncryptedVolumeKey, KeyWrapAlgorithm, RecipientSlot, RecipientType};
    use bytes::Bytes;
    use era_common::{ArchiveConfig, ArchiveId, BlockId};
    use era_storage::LocalStorageBackend;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_create_volume() {
        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());

        let header = SuperHeader::new(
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
        .unwrap();

        let writer = VolumeWriter::create(&backend, Path::new("test.era"), header)
            .await
            .unwrap();
        assert_eq!(writer.block_count(), 0);
        assert!(writer.current_size() >= HEADER_SIZE as u64);

        writer.finalize().await.unwrap();
    }

    #[tokio::test]
    async fn test_write_block() {
        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());

        let header = SuperHeader::new(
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
        .unwrap();

        let mut writer = VolumeWriter::create(&backend, Path::new("test.era"), header)
            .await
            .unwrap();

        let block = EncryptedMacroBlock {
            block_id: BlockId::new(0),
            data: Bytes::from_static(b"test data"),
            original_size: 9,
            compressed_size: 9,
            chunk_count: 1,
        };

        let location = writer
            .write_canonical_block(&block, era_common::BlockType::Data)
            .await
            .unwrap();
        assert_eq!(location.slot_index, 0);
        assert_eq!(writer.block_count(), 1);

        writer.finalize().await.unwrap();
    }

    #[tokio::test]
    async fn test_write_canonical_block() {
        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());

        let header = SuperHeader::new(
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
        .unwrap();

        let mut writer = VolumeWriter::create(&backend, Path::new("test.era"), header)
            .await
            .unwrap();

        let block = EncryptedMacroBlock {
            block_id: BlockId::new(0),
            data: Bytes::from_static(b"checkpoint data"),
            original_size: 15,
            compressed_size: 15,
            chunk_count: 0,
        };

        let location = writer
            .write_canonical_block(&block, era_common::BlockType::Checkpoint)
            .await
            .unwrap();
        assert_eq!(location.slot_index, 0);
        assert_eq!(writer.block_count(), 1);

        writer.finalize().await.unwrap();
    }

    #[tokio::test]
    async fn test_set_max_size() {
        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());

        let header = SuperHeader::new(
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
        .unwrap();

        let mut writer = VolumeWriter::create(&backend, Path::new("test.era"), header)
            .await
            .unwrap();

        let max_size = 10 * 1024 * 1024; // 10MB
        writer.set_max_size(max_size).await.unwrap();

        // Write should work within limit
        let block = EncryptedMacroBlock {
            block_id: BlockId::new(0),
            data: Bytes::from(vec![0u8; 1024]),
            original_size: 1024,
            compressed_size: 1024,
            chunk_count: 1,
        };

        writer
            .write_canonical_block(&block, era_common::BlockType::Data)
            .await
            .unwrap();
        writer.finalize().await.unwrap();
    }

    #[tokio::test]
    async fn test_padding_no_allocations() {
        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());

        let header = SuperHeader::new(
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
        .unwrap();

        let mut writer = VolumeWriter::create(&backend, Path::new("test.era"), header)
            .await
            .unwrap();

        // Set max size larger than current position
        let max_size = 5 * 1024 * 1024; // 5MB
        writer.set_max_size(max_size).await.unwrap();

        // The padding should use static buffer (no vec![0; size] allocations)
        assert_eq!(writer.writer.current_size(), max_size);

        writer.finalize().await.unwrap();
    }

    #[tokio::test]
    async fn test_set_max_size_and_writes_enforce_backup_header_footer_reserved() {
        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());
        let header = SuperHeader::new(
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
        .unwrap();

        let mut too_small_writer =
            VolumeWriter::create(&backend, Path::new("too_small.era"), header.clone())
                .await
                .unwrap();
        assert!(
            too_small_writer.set_max_size(5000).await.is_err(),
            "set_max_size below DATA_REGION_START + 4224 must be rejected"
        );
        drop(too_small_writer);

        let max_size = 16 * 1024u64;
        let mut writer = VolumeWriter::create(&backend, Path::new("bounds.era"), header.clone())
            .await
            .unwrap();
        writer.set_max_size(max_size).await.unwrap();

        // Available payload after DATA_REGION_START (4224) and BACKUP_HEADER_FOOTER_RESERVED (4224)
        // is max_size - 8448 = 7936 bytes. Writing raw 7000 succeeds; another 1000 must fail VolumeFull
        // rather than colliding with backup header/footer on finalize.
        assert!(writer.write_raw(&vec![0x11; 7000]).await.is_ok());
        assert!(
            matches!(
                writer.write_raw(&vec![0x22; 1000]).await,
                Err(EraError::VolumeFull { .. })
            ),
            "write_raw exceeding max_size - BACKUP_HEADER_FOOTER_RESERVED must fail VolumeFull"
        );
        writer.finalize().await.unwrap();

        let mut block_writer =
            VolumeWriter::create(&backend, Path::new("block_bounds.era"), header)
                .await
                .unwrap();
        block_writer.set_max_size(max_size).await.unwrap();
        let near_limit = EncryptedMacroBlock {
            block_id: BlockId::new(0),
            data: Bytes::from(vec![0x33; 8000]),
            original_size: 8000,
            compressed_size: 8000,
            chunk_count: 1,
        };
        assert!(
            matches!(
                block_writer
                    .write_canonical_block(&near_limit, era_common::BlockType::Data)
                    .await,
                Err(EraError::VolumeFull { .. })
            ),
            "write_canonical_block that only leaves < 4224 bytes must fail VolumeFull"
        );
    }

    #[tokio::test]
    async fn r5_m08_commit_checkpoint_validates_bounds_and_writes_fixed_backup_header() {
        use crate::VolumeReader;

        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());
        let header = SuperHeader::new(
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
        .unwrap();

        let path = Path::new("ckpt_bounds.era");
        let mut writer = VolumeWriter::create(&backend, path, header.clone())
            .await
            .unwrap();
        writer.set_max_size(64 * 1024).await.unwrap();
        let loc = writer
            .write_canonical_block(
                &EncryptedMacroBlock {
                    block_id: BlockId::new(0),
                    data: Bytes::from(vec![0x42; 512]),
                    original_size: 512,
                    compressed_size: 512,
                    chunk_count: 1,
                },
                era_common::BlockType::Data,
            )
            .await
            .unwrap();

        assert!(
            writer.commit_checkpoint(100).await.is_err(),
            "checkpoint offset inside header/gap (< DATA_REGION_START) must be rejected"
        );
        let pos = writer.current_size();
        assert!(
            writer.commit_checkpoint(pos).await.is_err(),
            "checkpoint offset == position must be rejected"
        );

        writer.commit_checkpoint(loc.physical_offset).await.unwrap();
        drop(writer);

        // Corrupt primary header at offset 0 and verify backup header written by commit_checkpoint recovers.
        let full_path = temp_dir.path().join(path);
        let mut bytes = std::fs::read(&full_path).unwrap();
        bytes[0..8].copy_from_slice(b"CORRUPTD");
        std::fs::write(&full_path, &bytes).unwrap();

        let reopened = VolumeReader::open(&backend, path)
            .await
            .expect("fixed-size commit_checkpoint must write backup header for recovery");
        assert!(reopened.header_recovered_from_backup());
    }

    #[tokio::test]
    async fn r5_l06_boundary_4095_byte_header_fails_before_creating_orphan_file() {
        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());

        let header = crate::header::tests::make_boundary_overflow_test_header();

        let target = Path::new("no_orphan.era");
        assert!(
            VolumeWriter::create(&backend, target, header)
                .await
                .is_err(),
            "boundary header whose worst-case varints exceed 4096B must fail before write"
        );
        assert!(
            !temp_dir.path().join(target).exists(),
            "failed VolumeWriter::create must leave zero orphan file on disk"
        );
    }

    #[tokio::test]
    async fn r5_l06_write_canonical_block_rejects_block_count_overflow_before_io() {
        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());
        let min_header = SuperHeader::new(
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
        .unwrap();
        let path = Path::new("block_overflow.era");
        let mut writer = VolumeWriter::create(&backend, path, min_header)
            .await
            .unwrap();
        let pos_before = writer.current_size();
        writer.block_count = u32::MAX;
        let block = EncryptedMacroBlock {
            block_id: BlockId::new(0),
            data: Bytes::from(vec![0x55; 64]),
            original_size: 64,
            compressed_size: 64,
            chunk_count: 1,
        };
        assert!(writer
            .write_canonical_block(&block, era_common::BlockType::Data)
            .await
            .is_err());
        assert_eq!(writer.current_size(), pos_before);
    }
}
