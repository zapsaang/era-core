//! Volume reader for reading from volumes.
//!
//! All I/O operations are async (non-blocking).

use bytes::Bytes;
use era_common::{
    BlockHeader, BlockId, BlockLocation, BlockType, EncryptedMacroBlock, EraError,
    ErasureBlockInfo, Result, ShardHeader,
};
use era_storage::{StorageBackend, StorageReader};
use std::path::Path;

use crate::footer::{FOOTER_MAGIC, FOOTER_SIZE};
use crate::header::{DATA_REGION_START, HEADER_SIZE};
use crate::{Footer, SuperHeader, MAX_CONSECUTIVE_SCAN_MISSES, MAX_SCAN_RESULTS, MAX_SHARD_SIZE};

/// MN34-03: Maximum size of the reverse scan window for floating footer recovery (1 MB).
/// When both primary and backup footers are corrupted, the reader scans backwards from
/// the end of the file in this window looking for footer magic bytes.
const FLOATING_FOOTER_SCAN_SIZE: u64 = 1024 * 1024;

/// Reader for a single volume
pub struct VolumeReader<R: StorageReader> {
    /// Underlying storage reader
    reader: R,
    /// Volume header
    header: SuperHeader,
    /// Volume footer
    footer: Option<Footer>,
    /// Whether the primary header was unreadable and the backup header was used
    header_recovered_from_backup: bool,
    /// Whether the primary footer was unreadable and the reserved backup footer was used
    footer_recovered_from_backup: bool,
}

impl<R: StorageReader> VolumeReader<R> {
    /// Open an existing volume for reading.
    ///
    /// Recovery Chain:
    /// 1. Recover the primary, backup, or floating footer without using the header
    /// 2. Try the primary header at offset 0
    /// 3. If it fails, read the backup header at the recovered footer's backup_header_offset
    /// 4. Apply the existing footer and truncation validation
    ///
    /// # Errors
    /// Returns `CorruptedHeader` if the volume is smaller than [`HEADER_SIZE`]. If the
    /// backup header cannot be used, returns the original primary header error.
    pub async fn open<B: StorageBackend<Reader = R>>(backend: &B, path: &Path) -> Result<Self> {
        let reader = backend.open_read(path).await?;
        let size = reader.size();

        if size < HEADER_SIZE as u64 {
            return Err(EraError::CorruptedHeader(format!(
                "Volume too small: {} bytes (minimum {} bytes)",
                size, HEADER_SIZE
            )));
        }

        // === FOOTER RECOVERY ===
        // 1. Try primary footer (at end of file)
        let (footer, footer_recovered_from_backup) =
            match Self::try_read_footer(&reader, size).await {
                Ok(f) => (Some(f), false),
                Err(primary_err) => {
                    tracing::warn!(
                        "Primary footer corrupted: {}. Attempting backup recovery...",
                        primary_err
                    );
                    // 2. Try backup footer at offset HEADER_SIZE (4096)
                    match Self::try_read_footer_at(&reader, HEADER_SIZE as u64).await {
                        Ok(backup_footer) => (Some(backup_footer), true),
                        Err(backup_err) => {
                            tracing::warn!(
                                "Backup footer corrupted: {}. Attempting floating recovery...",
                                backup_err
                            );
                            (None, false)
                        }
                    }
                }
            };

        // 3. If still no footer, try Floating Footer Recovery (Reverse Scan) for legacy volumes
        let footer = if footer.is_none() {
            Self::try_floating_footer_recovery(&reader, size).await?
        } else {
            footer
        };

        // === HEADER RECOVERY ===
        let (header, header_recovered_from_backup) = match Self::try_read_header(&reader, 0).await {
            Ok(header) => (header, false),
            Err(primary_err) => {
                let backup_offset = footer.as_ref().and_then(|footer| {
                    let offset = footer.backup_header_offset();
                    let end_in_bounds = offset
                        .checked_add(HEADER_SIZE as u64)
                        .is_some_and(|end| end <= size);
                    (offset >= DATA_REGION_START && end_in_bounds).then_some(offset)
                });

                let Some(offset) = backup_offset else {
                    return Err(primary_err);
                };

                match Self::try_read_header(&reader, offset).await {
                    Ok(header) => {
                        tracing::warn!(
                            error = %primary_err,
                            backup_offset = offset,
                            "Primary header unreadable; using backup header"
                        );
                        (header, true)
                    }
                    Err(_) => return Err(primary_err),
                }
            }
        };

        // Check if erasure coding is likely enabled
        let erasure_enabled = header.config().erasure.is_some();

        if footer.is_none() && !erasure_enabled {
            return Err(EraError::CorruptedHeader(
                "Volume too small for footer and no backup/floating footer found".to_string(),
            ));
        }

        // Validate that data_end_offset is at least DATA_REGION_START and does not exceed file size
        if let Some(ref f) = footer {
            if f.data_end_offset() < DATA_REGION_START {
                return Err(EraError::CorruptedFooter(format!(
                    "Footer data_end_offset {} is below minimum data region start {}",
                    f.data_end_offset(),
                    DATA_REGION_START
                )));
            }
            if f.data_end_offset() > size {
                return Err(EraError::CorruptedFooter(format!(
                    "Archive appears truncated: footer claims data_end_offset={} but file size is {}",
                    f.data_end_offset(), size
                )));
            }
        }

        Ok(Self {
            reader,
            header,
            footer,
            header_recovered_from_backup,
            footer_recovered_from_backup,
        })
    }

    /// Try to read header at a specific offset
    async fn try_read_header(reader: &R, offset: u64) -> Result<SuperHeader> {
        let header_bytes = reader.read_at(offset, HEADER_SIZE).await?;
        SuperHeader::from_bytes(&header_bytes)
    }

    /// Try to read footer from end of file
    async fn try_read_footer(reader: &R, file_size: u64) -> Result<Footer> {
        if file_size < (HEADER_SIZE + FOOTER_SIZE) as u64 {
            return Err(EraError::CorruptedFooter(
                "File too small for footer".into(),
            ));
        }
        let footer_offset = file_size - FOOTER_SIZE as u64;
        Self::try_read_footer_at(reader, footer_offset).await
    }

    /// Try to read footer at a specific offset
    async fn try_read_footer_at(reader: &R, offset: u64) -> Result<Footer> {
        let bytes = reader.read_at(offset, FOOTER_SIZE).await?;
        Footer::from_bytes(&bytes)
    }

    /// Try floating footer recovery (reverse scan)
    async fn try_floating_footer_recovery(reader: &R, size: u64) -> Result<Option<Footer>> {
        if size <= HEADER_SIZE as u64 {
            return Ok(None);
        }
        // Scan the last FLOATING_FOOTER_SCAN_SIZE (or full post-header file if smaller) for footer magic
        // New fixed-length format: footer starts directly with "ERAF" magic
        let scan_size = FLOATING_FOOTER_SCAN_SIZE;
        let start_offset = size.saturating_sub(scan_size).max(HEADER_SIZE as u64);
        let scan_len = usize::try_from(size - start_offset).unwrap_or(usize::MAX);

        if scan_len < FOOTER_SIZE {
            return Ok(None);
        }

        let data = match reader.read_at(start_offset, scan_len).await {
            Ok(d) if d.len() >= FOOTER_SIZE => d,
            _ => return Ok(None),
        };

        // Search backwards for footer magic pattern "ERAF" directly in the buffered slice.
        // Pass 1 checks 128-byte aligned offsets; Pass 2 scans remaining unaligned offsets.
        let magic = FOOTER_MAGIC;
        let search_limit = data.len().saturating_sub(FOOTER_SIZE);

        for i in (0..=(search_limit / FOOTER_SIZE))
            .rev()
            .map(|k| k * FOOTER_SIZE)
            .filter(|&i| data[i..i + magic.len()] == magic)
        {
            if let Ok(f) = Footer::from_bytes(&data[i..i + FOOTER_SIZE]) {
                let footer_file_offset = start_offset + i as u64;
                tracing::warn!("Recovered floating footer at offset {}", footer_file_offset);
                return Ok(Some(f));
            }
        }

        for i in (0..=search_limit)
            .rev()
            .filter(|&i| i % FOOTER_SIZE != 0 && data[i..i + magic.len()] == magic)
        {
            if let Ok(f) = Footer::from_bytes(&data[i..i + FOOTER_SIZE]) {
                let footer_file_offset = start_offset + i as u64;
                tracing::warn!("Recovered floating footer at offset {}", footer_file_offset);
                return Ok(Some(f));
            }
        }

        Ok(None)
    }

    /// Get the volume header
    #[must_use]
    pub fn header(&self) -> &SuperHeader {
        &self.header
    }

    /// Return whether the primary header was recovered from the backup header.
    #[must_use]
    pub fn header_recovered_from_backup(&self) -> bool {
        self.header_recovered_from_backup
    }

    /// Return whether the primary footer was recovered from the backup footer.
    #[must_use]
    pub fn footer_recovered_from_backup(&self) -> bool {
        self.footer_recovered_from_backup
    }

    /// Adopt a backup header that the caller has authenticated against an
    /// out-of-band commitment (for example the archive manifest's
    /// `volume_header_digests` table) after the primary header failed that
    /// check.
    ///
    /// The caller MUST verify the supplied header bytes against an authenticated
    /// digest before calling this method; this method performs no authentication.
    /// After adoption, [`Self::header_recovered_from_backup`] reports `true` so
    /// that `verify` surfaces the degraded state and `repair` can rewrite the
    /// primary header from the authenticated copy.
    pub fn adopt_authenticated_backup_header(&mut self, backup_header: SuperHeader) {
        self.header = backup_header;
        self.header_recovered_from_backup = true;
    }

    /// Total size of the underlying volume file in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.reader.size()
    }

    /// Get the volume footer
    #[must_use]
    pub fn footer(&self) -> Option<&Footer> {
        self.footer.as_ref()
    }

    /// Read both canonical footer copies directly `(primary_at_eof, backup_at_gap)` without
    /// falling back to floating recovery.
    ///
    /// # Errors
    /// Returns `CorruptedFooter` if the volume file is smaller than `HEADER_SIZE + FOOTER_SIZE`.
    pub async fn footer_copies(&self) -> Result<(Option<Footer>, Option<Footer>)> {
        let size = self.size();
        if size < (HEADER_SIZE + FOOTER_SIZE) as u64 {
            return Err(EraError::CorruptedFooter(format!(
                "volume too small ({size} bytes) for header and footer"
            )));
        }
        let primary = Self::try_read_footer(&self.reader, size).await.ok();
        let backup = Self::try_read_footer_at(&self.reader, HEADER_SIZE as u64)
            .await
            .ok();
        Ok((primary, backup))
    }

    /// Get the number of blocks in this volume
    #[must_use]
    pub fn block_count(&self) -> u32 {
        self.footer.as_ref().map(|f| f.block_count()).unwrap_or(0)
    }

    /// Read a block at the given location (BlockHeader format)
    ///
    /// # Errors
    /// Returns `InvalidFormat` if the block header is malformed.
    /// Returns `IntegrityError` if the block length exceeds `MAX_SHARD_SIZE` or CRC verification fails.
    /// Returns I/O errors from the underlying storage backend.
    pub async fn read_block(&self, location: &BlockLocation) -> Result<EncryptedMacroBlock> {
        // Delegate to read_typed_block and discard the block type
        let (_block_type, block) = self.read_typed_block(location).await?;
        Ok(block)
    }

    /// Read raw data at the given offset
    ///
    /// # Errors
    /// Returns I/O errors from the underlying storage backend.
    pub async fn read_raw(&self, offset: u64, len: usize) -> Result<Bytes> {
        self.reader.read_at(offset, len).await
    }

    /// Read erasure-coded shards starting at the given offset
    ///
    /// Returns a vector of (shard_index, shard_data) pairs for all available shards.
    /// If a shard read fails, it returns None in place of the data.
    ///
    /// # Errors
    /// Returns I/O errors from the underlying storage backend. Individual shard read
    /// failures are returned as `None` rather than propagated as errors.
    ///
    /// # Security
    /// All length fields are validated against MAX_SHARD_SIZE to prevent DoS attacks
    /// via malicious headers with huge length values.
    pub async fn read_erasure_shards(
        &self,
        location: &BlockLocation,
        erasure_info: &ErasureBlockInfo,
    ) -> Result<Vec<(usize, Option<Bytes>)>> {
        erasure_info.validate()?;

        fn advance_after_corrupt_shard(
            offset: u64,
            shard_size: u32,
            shards: &mut Vec<(usize, Option<Bytes>)>,
            idx: usize,
            total_shards: usize,
        ) -> Option<u64> {
            shards.push((idx, None));
            let next = offset.checked_add(ShardHeader::SIZE as u64 + shard_size as u64);
            if next.is_none() {
                for remaining in (idx + 1)..total_shards {
                    shards.push((remaining, None));
                }
            }
            next
        }

        let total_shards = erasure_info.data_shards as usize + erasure_info.parity_shards as usize;
        let mut shards = Vec::with_capacity(total_shards);
        let mut offset = location.physical_offset;

        for idx in 0..total_shards {
            let header_bytes = match self.reader.read_at(offset, ShardHeader::SIZE).await {
                Ok(bytes) if bytes.len() == ShardHeader::SIZE => bytes,
                _ => {
                    match advance_after_corrupt_shard(
                        offset,
                        erasure_info.shard_size,
                        &mut shards,
                        idx,
                        total_shards,
                    ) {
                        Some(o) => offset = o,
                        None => break,
                    }
                    continue;
                }
            };

            let header = match ShardHeader::from_bytes(&header_bytes) {
                Some(h) if h.length > 0 && (h.length as usize) <= MAX_SHARD_SIZE => h,
                Some(h) if h.length as usize > MAX_SHARD_SIZE => {
                    tracing::warn!(
                        "Shard {} has invalid length {} (max: {}), marking as corrupted",
                        idx,
                        h.length,
                        MAX_SHARD_SIZE
                    );
                    match advance_after_corrupt_shard(
                        offset,
                        erasure_info.shard_size,
                        &mut shards,
                        idx,
                        total_shards,
                    ) {
                        Some(o) => offset = o,
                        None => break,
                    }
                    continue;
                }
                _ => {
                    match advance_after_corrupt_shard(
                        offset,
                        erasure_info.shard_size,
                        &mut shards,
                        idx,
                        total_shards,
                    ) {
                        Some(o) => offset = o,
                        None => break,
                    }
                    continue;
                }
            };

            let shard_data_offset = offset
                .checked_add(ShardHeader::SIZE as u64)
                .ok_or_else(|| EraError::InvalidFormat("shard data offset overflow".into()))?;

            let shard_data = match self
                .reader
                .read_at(shard_data_offset, header.length as usize)
                .await
            {
                Ok(data) if header.verify(&data) => Some(data),
                _ => None,
            };

            let stride = if shard_data.is_some() {
                header.length as u64
            } else {
                erasure_info.shard_size as u64
            };
            shards.push((idx, shard_data));
            offset = match offset.checked_add(ShardHeader::SIZE as u64 + stride) {
                Some(o) => o,
                None => {
                    for remaining in (idx + 1)..total_shards {
                        shards.push((remaining, None));
                    }
                    break;
                }
            };
        }

        Ok(shards)
    }

    /// Get the data region bounds (after header + backup footer gap, before data end).
    ///
    /// Returns `(start, end)` where `start` is inclusive ([`DATA_REGION_START`] = 4224)
    /// and `end` is exclusive (`footer.data_end_offset`, or total file size if no footer).
    ///
    pub fn data_region(&self) -> (u64, u64) {
        let start = DATA_REGION_START;
        let end = self
            .footer
            .as_ref()
            .map(|f| f.data_end_offset())
            .unwrap_or(self.reader.size());
        (start, end)
    }

    /// Read a typed block (format with BlockHeader)
    ///
    /// Returns the block type and encrypted data
    ///
    /// # Errors
    /// Returns `InvalidFormat` if the block header is malformed.
    /// Returns `IntegrityError` if the block length exceeds `MAX_SHARD_SIZE` or CRC verification fails.
    /// Returns I/O errors from the underlying storage backend.
    ///
    /// # Important
    /// The returned `EncryptedMacroBlock` has `original_size = 0` and `chunk_count = 0`
    /// because these fields are not stored in the BlockHeader format.
    /// Callers that need accurate values must consult the catalog or index.
    ///
    /// # Security
    /// Length fields are validated against MAX_SHARD_SIZE to prevent DoS attacks.
    pub async fn read_typed_block(
        &self,
        location: &BlockLocation,
    ) -> Result<(BlockType, EncryptedMacroBlock)> {
        // Read BlockHeader (16 bytes)
        let header_bytes = self
            .reader
            .read_at(location.physical_offset, BlockHeader::SIZE)
            .await?;
        let header = BlockHeader::from_bytes(&header_bytes)
            .ok_or_else(|| EraError::InvalidFormat("Invalid BlockHeader".into()))?;

        // SECURITY: Validate length against MAX_SHARD_SIZE to prevent DoS
        if header.length as usize > MAX_SHARD_SIZE {
            return Err(EraError::IntegrityError(format!(
                "Block length {} exceeds maximum allowed size {}",
                header.length, MAX_SHARD_SIZE
            )));
        }

        // Read encrypted data
        let data_offset = location
            .physical_offset
            .checked_add(BlockHeader::SIZE as u64)
            .ok_or_else(|| EraError::InvalidFormat("block data offset overflow".into()))?;
        let data = self
            .reader
            .read_at(data_offset, header.length as usize)
            .await?;

        // Verify CRC
        if !header.verify(&data) {
            return Err(EraError::IntegrityError(
                "BlockHeader CRC verification failed".into(),
            ));
        }

        let block = EncryptedMacroBlock {
            block_id: BlockId::new(location.slot_index as u64),
            data,
            // original_size and chunk_count are unavailable from BlockHeader format;
            // callers that need them must consult the catalog/index.
            original_size: 0,
            compressed_size: header.length,
            chunk_count: 0,
        };

        Ok((header.block_type, block))
    }

    /// Scan the entire volume for blocks of a specific type
    ///
    /// **CRITICAL FOR COLD RECOVERY:** This performs a raw linear scan to find
    /// orphaned index blocks when the footer is lost or corrupted.
    ///
    /// # Errors
    /// Returns `IntegrityError` if the number of found blocks exceeds `u32`.
    /// Returns I/O errors from the underlying storage backend.
    ///
    /// # Security
    /// - Length fields are validated against `MAX_SHARD_SIZE` to prevent DoS attacks.
    /// - Consecutive scan misses are tracked; after `MAX_CONSECUTIVE_SCAN_MISSES`
    ///   non-productive advances the step size increases to `BlockHeader::SIZE` to
    ///   prevent CPU exhaustion on volumes filled with random/encrypted data.
    /// - Results are capped at `MAX_SCAN_RESULTS` to prevent unbounded memory growth.
    ///
    /// Returns a vector of BlockLocations for all matching blocks.
    pub async fn scan_for_typed_blocks(
        &self,
        target_type: BlockType,
    ) -> Result<Vec<BlockLocation>> {
        const SCAN_WINDOW_BYTES: usize = 256 * 1024;

        let miss_step = |misses: u64| -> u64 {
            if misses >= MAX_CONSECUTIVE_SCAN_MISSES {
                BlockHeader::SIZE as u64
            } else {
                1
            }
        };

        let (start_offset, end_offset) = self.data_region();
        let mut current_offset = start_offset;
        let mut found_blocks = Vec::new();
        let mut consecutive_misses: u64 = 0;

        // Sliding sequential buffer covering [buf_start .. buf_start + buf.len()].
        // Keeps volume scan I/O at ~1.0x even when inspecting 1-byte miss offsets.
        let mut buf: Vec<u8> = Vec::with_capacity(SCAN_WINDOW_BYTES);
        let mut buf_start = start_offset;
        let mut extra_verify_budget = end_offset.saturating_sub(start_offset).saturating_mul(2);

        tracing::info!(
            "Scanning volume for {:?} blocks (region: {} - {})",
            target_type,
            start_offset,
            end_offset
        );

        while current_offset
            .checked_add(BlockHeader::SIZE as u64)
            .is_some_and(|end| end <= end_offset)
        {
            if found_blocks.len() >= MAX_SCAN_RESULTS {
                tracing::warn!(
                    "Scan hit MAX_SCAN_RESULTS ({}) limit at offset {}, stopping",
                    MAX_SCAN_RESULTS,
                    current_offset
                );
                break;
            }

            if current_offset < buf_start || current_offset >= buf_start + buf.len() as u64 {
                buf.clear();
                buf_start = current_offset;
            } else if current_offset - buf_start >= 64 * 1024 {
                let drop_len = (current_offset - buf_start) as usize;
                buf.drain(..drop_len);
                buf_start = current_offset;
            }

            let cursor = (current_offset - buf_start) as usize;
            if buf.len().saturating_sub(cursor) < BlockHeader::SIZE {
                let buf_end = buf_start + buf.len() as u64;
                let to_read = end_offset
                    .saturating_sub(buf_end)
                    .min(SCAN_WINDOW_BYTES as u64) as usize;
                if to_read == 0 {
                    break;
                }
                match self.reader.read_at(buf_end, to_read).await {
                    Ok(chunk) if !chunk.is_empty() => {
                        buf.extend_from_slice(&chunk);
                    }
                    _ => {
                        consecutive_misses += 1;
                        current_offset = buf_end.saturating_add(miss_step(consecutive_misses));
                        buf.clear();
                        buf_start = current_offset;
                        continue;
                    }
                }
            }

            if buf.len().saturating_sub(cursor) < BlockHeader::SIZE {
                break;
            }

            let header_slice = &buf[cursor..cursor + BlockHeader::SIZE];

            if let Some(header) = BlockHeader::from_bytes(header_slice) {
                let data_len = header.length as u64;
                if header.version == BlockHeader::VERSION
                    && data_len > 0
                    && (data_len as usize) <= MAX_SHARD_SIZE
                    && current_offset + BlockHeader::SIZE as u64 + data_len <= end_offset
                {
                    let data_start = current_offset + BlockHeader::SIZE as u64;
                    if let Some(verified) = self
                        .verify_scan_payload_crc(
                            data_start,
                            data_len as usize,
                            header.crc,
                            buf_start,
                            &buf,
                            &mut extra_verify_budget,
                        )
                        .await
                    {
                        if verified {
                            if header.block_type == target_type {
                                let slot_index =
                                    u32::try_from(found_blocks.len()).map_err(|_| {
                                        EraError::IntegrityError(format!(
                                            "block count {} exceeds u32",
                                            found_blocks.len()
                                        ))
                                    })?;
                                found_blocks.push(BlockLocation::single(
                                    self.header.volume_id(),
                                    slot_index,
                                    current_offset,
                                    BlockHeader::SIZE as u32 + header.length,
                                ));
                                tracing::debug!(
                                    "Found {:?} block at offset {}",
                                    target_type,
                                    current_offset
                                );
                            }
                            current_offset += BlockHeader::SIZE as u64 + data_len;
                            consecutive_misses = 0;
                            continue;
                        }
                    }
                }
            }

            // ShardHeader has no magic/version: only skip valid shards when locked in sync
            // (`consecutive_misses == 0`), and never treat zero-length [0; 8] as a shard.
            if consecutive_misses == 0 {
                if let Some(shard_header) =
                    ShardHeader::from_bytes(&header_slice[..ShardHeader::SIZE])
                {
                    let shard_len = shard_header.length as u64;
                    if shard_len > 0
                        && (shard_len as usize) <= MAX_SHARD_SIZE
                        && current_offset + ShardHeader::SIZE as u64 + shard_len <= end_offset
                    {
                        let data_start = current_offset + ShardHeader::SIZE as u64;
                        if let Some(true) = self
                            .verify_scan_payload_crc(
                                data_start,
                                shard_len as usize,
                                shard_header.crc,
                                buf_start,
                                &buf,
                                &mut extra_verify_budget,
                            )
                            .await
                        {
                            current_offset += ShardHeader::SIZE as u64 + shard_len;
                            continue;
                        }
                    }
                }
            }

            consecutive_misses += 1;
            current_offset = current_offset.saturating_add(miss_step(consecutive_misses));
        }

        tracing::info!(
            "Scan complete: found {} {:?} blocks",
            found_blocks.len(),
            target_type
        );

        Ok(found_blocks)
    }

    async fn verify_scan_payload_crc(
        &self,
        data_start: u64,
        data_len: usize,
        expected_crc: u32,
        buf_start: u64,
        buf: &[u8],
        extra_verify_budget: &mut u64,
    ) -> Option<bool> {
        let data_end = data_start.checked_add(data_len as u64)?;
        let buf_end = buf_start + buf.len() as u64;
        if data_start >= buf_start && data_end <= buf_end {
            let s = (data_start - buf_start) as usize;
            return Some(era_common::compute_shard_crc(&buf[s..s + data_len]) == expected_crc);
        }

        if (data_len as u64) > *extra_verify_budget {
            return None;
        }
        let data = self.reader.read_at(data_start, data_len).await.ok()?;
        if data.len() != data_len {
            return None;
        }
        let verified = era_common::compute_shard_crc(&data) == expected_crc;
        if !verified {
            *extra_verify_budget = extra_verify_budget.saturating_sub(data_len as u64);
        }
        Some(verified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AccessPolicy, EncryptedVolumeKey, KeyWrapAlgorithm, RecipientSlot, RecipientType,
        VolumeWriter,
    };
    use era_common::{ArchiveConfig, ArchiveId};
    use era_storage::LocalStorageBackend;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_open_volume() {
        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());
        let path = Path::new("test.era");

        // Create a volume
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
        let archive_id = header.archive_id();

        let writer = VolumeWriter::create(&backend, path, header).await.unwrap();
        writer.finalize().await.unwrap();

        // Open and verify
        let reader = VolumeReader::open(&backend, path).await.unwrap();
        assert_eq!(reader.header().archive_id().0, archive_id.0);
        assert_eq!(reader.block_count(), 0);
    }

    #[tokio::test]
    async fn test_read_block() {
        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());
        let path = Path::new("test.era");

        // Create a volume with a block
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

        let mut writer = VolumeWriter::create(&backend, path, header).await.unwrap();

        let block = EncryptedMacroBlock {
            block_id: BlockId::new(0),
            data: Bytes::from(vec![42u8; 256]),
            original_size: 512,
            compressed_size: 256,
            chunk_count: 2,
        };

        let location = writer
            .write_canonical_block(&block, era_common::BlockType::Data)
            .await
            .unwrap();
        writer.finalize().await.unwrap();

        // Read back
        let reader = VolumeReader::open(&backend, path).await.unwrap();
        assert_eq!(reader.block_count(), 1);

        let read_block = reader.read_block(&location).await.unwrap();
        assert_eq!(read_block.data.as_ref(), &[42u8; 256]);
    }

    fn make_test_header() -> SuperHeader {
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

    #[tokio::test]
    async fn read_erasure_shards_advances_by_erasure_shard_size_on_crc_failure() {
        use era_common::{compute_shard_crc, ErasureBlockInfo, ShardHeader};
        use era_storage::MemoryStorageBackend;

        let backend = MemoryStorageBackend::new();
        let path = Path::new("ec_crc_stride.era");
        let header = make_test_header();
        let mut writer = VolumeWriter::create(&backend, path, header.clone())
            .await
            .unwrap();

        let shard_size = 64u32;
        let s0 = vec![0x11u8; shard_size as usize];
        let s1 = vec![0x22u8; shard_size as usize];
        // Corrupt shard 0 length in its ShardHeader (wrong length != 64, same CRC -> verify fails!)
        let bad_hdr0 = ShardHeader::new(shard_size + 13, compute_shard_crc(&s0));
        let ok_hdr1 = ShardHeader::new(shard_size, compute_shard_crc(&s1));

        let start = writer.write_raw(&bad_hdr0.to_bytes()).await.unwrap();
        writer.write_raw(&s0).await.unwrap();
        writer.write_raw(&ok_hdr1.to_bytes()).await.unwrap();
        writer.write_raw(&s1).await.unwrap();
        writer.finalize().await.unwrap();

        let vr = VolumeReader::open(&backend, path).await.unwrap();
        let info = ErasureBlockInfo {
            data_shards: 1,
            parity_shards: 1,
            shard_size,
            original_len: shard_size,
        };
        let loc = BlockLocation::erasure(header.volume_id(), 0, start, 144, info, vec![], vec![])
            .unwrap();
        let res = vr.read_erasure_shards(&loc, &info).await.unwrap();
        assert!(res[0].1.is_none(), "corrupted shard 0 must return None");
        assert_eq!(
            res[1].1.as_deref(),
            Some(s1.as_slice()),
            "shard 1 must still be decoded using erasure_info.shard_size stride"
        );
    }

    #[tokio::test]
    async fn floating_footer_recovery_skips_aligned_and_trailing_fake_eraf_magic() {
        use era_storage::{MemoryStorageBackend, StorageWriter};

        let backend = MemoryStorageBackend::new();
        let path = Path::new("floating_fake_eraf.era");
        let real_footer = crate::Footer::builder(DATA_REGION_START + 512, 1, 1).build();

        // Build unaligned real footer preceded and followed by fake aligned & unaligned ERAF magics.
        let mut raw_w = backend.create(path).await.unwrap();
        raw_w
            .append(&make_test_header().to_bytes().unwrap())
            .await
            .unwrap();
        raw_w
            .append(&[0u8; crate::BACKUP_FOOTER_GAP])
            .await
            .unwrap(); // offset 4224 = DATA_REGION_START
        raw_w.append(&[0x11u8; 512]).await.unwrap();
        raw_w.append(&[0xAAu8; 17]).await.unwrap(); // misalign real footer
        raw_w
            .append(&real_footer.to_bytes().unwrap())
            .await
            .unwrap();
        raw_w.append(&[0xBBu8; 13]).await.unwrap();
        raw_w.append(&crate::FOOTER_MAGIC[..]).await.unwrap(); // trailing unaligned fake ERAF
        raw_w.append(&[0u8; 256]).await.unwrap();
        // Inject an aligned fake ERAF at HEADER_SIZE + 128 that fails Footer::from_bytes.
        raw_w
            .write_at(HEADER_SIZE as u64 + 128, &crate::FOOTER_MAGIC[..])
            .await
            .unwrap();
        raw_w.close().await.unwrap();

        let vr = VolumeReader::open(&backend, path)
            .await
            .expect("floating recovery must skip fake aligned/unaligned ERAF and find real footer");
        assert_eq!(
            vr.footer().unwrap().data_end_offset(),
            real_footer.data_end_offset()
        );
    }

    #[tokio::test]
    async fn footer_copies_reports_primary_backup_and_undersized_volumes() {
        use era_storage::{MemoryStorageBackend, StorageWriter};

        let backend = MemoryStorageBackend::new();
        let path = Path::new("footer_copies.era");
        let mut writer = VolumeWriter::create(&backend, path, make_test_header())
            .await
            .unwrap();
        writer.write_raw(&[0x33u8; 256]).await.unwrap();
        writer.finalize().await.unwrap();

        let vr = VolumeReader::open(&backend, path).await.unwrap();
        let (p, b) = vr.footer_copies().await.unwrap();
        assert!(p.is_some() && b.is_some());

        // Corrupt primary footer only -> (None, Some)
        let bytes = backend
            .open_read(path)
            .await
            .unwrap()
            .read_all_from(0)
            .await
            .unwrap();
        let mut corrupt_primary = bytes.to_vec();
        let len = corrupt_primary.len();
        corrupt_primary[len - 1] ^= 0xFF;
        let path_cp = Path::new("corrupt_primary.era");
        let mut w = backend.create(path_cp).await.unwrap();
        w.append(&corrupt_primary).await.unwrap();
        w.close().await.unwrap();
        let vr_cp = VolumeReader::open(&backend, path_cp).await.unwrap();
        let (p_cp, b_cp) = vr_cp.footer_copies().await.unwrap();
        assert!(p_cp.is_none());
        assert!(b_cp.is_some());

        // Corrupt backup footer only -> (Some, None)
        let mut corrupt_backup = bytes.to_vec();
        corrupt_backup[HEADER_SIZE + 5] ^= 0x01;
        let path_cb = Path::new("corrupt_backup.era");
        let mut w = backend.create(path_cb).await.unwrap();
        w.append(&corrupt_backup).await.unwrap();
        w.close().await.unwrap();
        let vr_cb = VolumeReader::open(&backend, path_cb).await.unwrap();
        let (p_cb, b_cb) = vr_cb.footer_copies().await.unwrap();
        assert!(p_cb.is_some());
        assert!(b_cb.is_none());

        // Undersized volume -> Err
        let path_small = Path::new("undersized.era");
        let mut w = backend.create(path_small).await.unwrap();
        w.append(&make_test_header().to_bytes().unwrap())
            .await
            .unwrap();
        w.close().await.unwrap();
        let vr_small = VolumeReader::open(&backend, path_small).await.unwrap();
        assert!(vr_small.footer_copies().await.is_err());
    }

    #[tokio::test]
    async fn r5_h15_read_erasure_shards_rejects_zero_header_as_corrupted() {
        use era_common::{ErasureBlockInfo, ShardHeader, VolumeId};
        use era_storage::MemoryStorageBackend;

        let backend = MemoryStorageBackend::new();
        let path = Path::new("zero_shard_hdr.era");
        let hdr = make_test_header();
        let mut writer = VolumeWriter::create(&backend, path, hdr.clone())
            .await
            .unwrap();
        let offset = writer.current_size();
        // Shard 0: zeroed 8-byte header (length=0, crc=0).
        writer.write_raw(&[0u8; ShardHeader::SIZE]).await.unwrap();
        // Pad shard 0 payload space of 64 bytes.
        writer.write_raw(&[0xAAu8; 64]).await.unwrap();
        // Shard 1: valid 64-byte shard.
        let s1 = vec![0xBBu8; 64];
        let sh1 = ShardHeader::new(s1.len() as u32, era_common::compute_shard_crc(&s1));
        writer.write_raw(&sh1.to_bytes()).await.unwrap();
        writer.write_raw(&s1).await.unwrap();
        writer.finalize().await.unwrap();

        let vr = VolumeReader::open(&backend, path).await.unwrap();
        let info = ErasureBlockInfo {
            data_shards: 1,
            parity_shards: 1,
            shard_size: 64,
            original_len: 64,
        };
        let loc =
            BlockLocation::erasure(VolumeId::new(), 0, offset, 64, info, vec![], vec![]).unwrap();
        let shards = vr.read_erasure_shards(&loc, &info).await.unwrap();
        assert!(
            shards[0].1.is_none(),
            "zeroed [0; 8] ShardHeader must be treated as corrupted (None), not 0-byte valid shard"
        );
        assert_eq!(shards[1].1.as_deref(), Some(s1.as_slice()));
    }

    #[tokio::test]
    async fn r5_h19_scan_for_typed_blocks_bounds_amplification_zero_reset_and_false_header_step() {
        use era_storage::StorageReader;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        struct CountingReader {
            data: Vec<u8>,
            bytes_read: Arc<AtomicUsize>,
            read_calls: Arc<AtomicUsize>,
        }

        #[async_trait::async_trait]
        impl StorageReader for CountingReader {
            async fn read_at(&self, offset: u64, len: usize) -> Result<Bytes> {
                self.read_calls.fetch_add(1, Ordering::SeqCst);
                let start = usize::try_from(offset).unwrap_or(self.data.len());
                if start >= self.data.len() {
                    return Ok(Bytes::new());
                }
                let end = start.saturating_add(len).min(self.data.len());
                self.bytes_read.fetch_add(end - start, Ordering::SeqCst);
                Ok(Bytes::copy_from_slice(&self.data[start..end]))
            }
            async fn read_all_from(&self, offset: u64) -> Result<Bytes> {
                self.read_at(offset, self.data.len()).await
            }
            fn size(&self) -> u64 {
                self.data.len() as u64
            }
        }

        // Case A: 2 MiB pseudo-random volume with 8 MiB-claiming ShardHeader false matches.
        let mut random_vol = vec![0u8; 2 * 1024 * 1024];
        let mut x = 0x1234_5678_9ABC_DEF0u64;
        for byte in &mut random_vol[DATA_REGION_START as usize..] {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *byte = (x >> 56) as u8;
        }
        // Inject 8 MiB-claiming unaligned 8-byte ShardHeaders inside first 64 KiB.
        for pos in [4300usize, 4400, 4500, 4600] {
            random_vol[pos..pos + 4].copy_from_slice(&(8 * 1024 * 1024u32).to_le_bytes());
        }
        let bytes_read = Arc::new(AtomicUsize::new(0));
        let read_calls = Arc::new(AtomicUsize::new(0));
        let vr = VolumeReader {
            reader: CountingReader {
                data: random_vol.clone(),
                bytes_read: Arc::clone(&bytes_read),
                read_calls: Arc::clone(&read_calls),
            },
            header: make_test_header(),
            footer: None,
            header_recovered_from_backup: false,
            footer_recovered_from_backup: false,
        };
        let found = vr
            .scan_for_typed_blocks(BlockType::IndexManifest)
            .await
            .unwrap();
        assert!(found.is_empty());
        let total_read = bytes_read.load(Ordering::SeqCst);
        assert!(
            total_read < 4 * random_vol.len(),
            "scan read amplification must stay below 4x (read {total_read} bytes on {} byte volume)",
            random_vol.len()
        );

        // Case B: 256 KiB all-zero volume must not reset consecutive_misses on [0; 8].
        let zero_vol = vec![0u8; 256 * 1024];
        let zero_bytes_read = Arc::new(AtomicUsize::new(0));
        let zero_calls = Arc::new(AtomicUsize::new(0));
        let vr_zero = VolumeReader {
            reader: CountingReader {
                data: zero_vol.clone(),
                bytes_read: Arc::clone(&zero_bytes_read),
                read_calls: Arc::clone(&zero_calls),
            },
            header: make_test_header(),
            footer: None,
            header_recovered_from_backup: false,
            footer_recovered_from_backup: false,
        };
        let _ = vr_zero
            .scan_for_typed_blocks(BlockType::IndexManifest)
            .await
            .unwrap();
        assert!(
            zero_bytes_read.load(Ordering::SeqCst) < 2 * zero_vol.len(),
            "all-zero scan must not reset miss counter at every byte (read {} bytes in {} calls)",
            zero_bytes_read.load(Ordering::SeqCst),
            zero_calls.load(Ordering::SeqCst)
        );

        // Case C: valid IndexManifest placed 2 bytes after an oversized BlockHeader prefix.
        let mut false_hdr_vol = vec![0u8; DATA_REGION_START as usize + 256];
        let fake_off = DATA_REGION_START as usize;
        let fake_hdr = BlockHeader::new(BlockType::Data, (MAX_SHARD_SIZE as u32) + 100, 0);
        false_hdr_vol[fake_off..fake_off + BlockHeader::SIZE].copy_from_slice(&fake_hdr.to_bytes());
        let real_off = fake_off + 2;
        let payload = b"valid-index-manifest-payload";
        let real_hdr = BlockHeader::new(
            BlockType::IndexManifest,
            payload.len() as u32,
            era_common::compute_shard_crc(payload),
        );
        false_hdr_vol[real_off..real_off + BlockHeader::SIZE].copy_from_slice(&real_hdr.to_bytes());
        false_hdr_vol[real_off + BlockHeader::SIZE..real_off + BlockHeader::SIZE + payload.len()]
            .copy_from_slice(payload);

        let vr_false = VolumeReader {
            reader: CountingReader {
                data: false_hdr_vol,
                bytes_read: Arc::new(AtomicUsize::new(0)),
                read_calls: Arc::new(AtomicUsize::new(0)),
            },
            header: make_test_header(),
            footer: None,
            header_recovered_from_backup: false,
            footer_recovered_from_backup: false,
        };
        let found_real = vr_false
            .scan_for_typed_blocks(BlockType::IndexManifest)
            .await
            .unwrap();
        assert_eq!(
            found_real.len(),
            1,
            "oversized BlockHeader false match must not jump +16 over adjacent valid IndexManifest"
        );
        assert_eq!(found_real[0].physical_offset, real_off as u64);

        // Case D: after MAX_CONSECUTIVE_SCAN_MISSES, coarse stepping advances by BlockHeader::SIZE (16).
        // A valid IndexManifest at +1 past threshold is stepped over, while +16 is discovered.
        let mut coarse_vol =
            vec![0xFFu8; DATA_REGION_START as usize + (MAX_CONSECUTIVE_SCAN_MISSES as usize) + 128];
        let threshold_off = DATA_REGION_START as usize + MAX_CONSECUTIVE_SCAN_MISSES as usize;
        let missed_hdr = BlockHeader::new(
            BlockType::IndexManifest,
            payload.len() as u32,
            era_common::compute_shard_crc(payload),
        );
        coarse_vol[threshold_off + 1..threshold_off + 1 + BlockHeader::SIZE]
            .copy_from_slice(&missed_hdr.to_bytes());
        coarse_vol[threshold_off + 1 + BlockHeader::SIZE
            ..threshold_off + 1 + BlockHeader::SIZE + payload.len()]
            .copy_from_slice(payload);
        let vr_coarse_skip = VolumeReader {
            reader: CountingReader {
                data: coarse_vol.clone(),
                bytes_read: Arc::new(AtomicUsize::new(0)),
                read_calls: Arc::new(AtomicUsize::new(0)),
            },
            header: make_test_header(),
            footer: None,
            header_recovered_from_backup: false,
            footer_recovered_from_backup: false,
        };
        let skipped = vr_coarse_skip
            .scan_for_typed_blocks(BlockType::IndexManifest)
            .await
            .unwrap();
        assert!(
            skipped.is_empty(),
            "scan must step by +16 once consecutive_misses reaches MAX_CONSECUTIVE_SCAN_MISSES"
        );

        let aligned_off = threshold_off - 1 + BlockHeader::SIZE;
        let mut aligned_vol =
            vec![0xFFu8; DATA_REGION_START as usize + (MAX_CONSECUTIVE_SCAN_MISSES as usize) + 128];
        aligned_vol[aligned_off..aligned_off + BlockHeader::SIZE]
            .copy_from_slice(&missed_hdr.to_bytes());
        aligned_vol
            [aligned_off + BlockHeader::SIZE..aligned_off + BlockHeader::SIZE + payload.len()]
            .copy_from_slice(payload);
        let vr_coarse_hit = VolumeReader {
            reader: CountingReader {
                data: aligned_vol,
                bytes_read: Arc::new(AtomicUsize::new(0)),
                read_calls: Arc::new(AtomicUsize::new(0)),
            },
            header: make_test_header(),
            footer: None,
            header_recovered_from_backup: false,
            footer_recovered_from_backup: false,
        };
        let hit = vr_coarse_hit
            .scan_for_typed_blocks(BlockType::IndexManifest)
            .await
            .unwrap();
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].physical_offset, aligned_off as u64);
    }

    #[tokio::test]
    async fn r5_h15_read_erasure_shards_validates_erasure_info() {
        use era_common::{BlockLocation, ErasureBlockInfo, VolumeId};
        use era_storage::MemoryStorageBackend;

        let backend = MemoryStorageBackend::new();
        let path = Path::new("invalid_ec_info.era");
        let writer = VolumeWriter::create(&backend, path, make_test_header())
            .await
            .unwrap();
        writer.finalize().await.unwrap();
        let vr = VolumeReader::open(&backend, path).await.unwrap();
        let loc = BlockLocation::single(VolumeId::new(), 0, DATA_REGION_START, 0);

        for invalid in [
            ErasureBlockInfo {
                data_shards: 0,
                parity_shards: 2,
                shard_size: 64,
                original_len: 0,
            },
            ErasureBlockInfo {
                data_shards: 2,
                parity_shards: 2,
                shard_size: 0,
                original_len: 0,
            },
            ErasureBlockInfo {
                data_shards: 200,
                parity_shards: 56,
                shard_size: 64,
                original_len: 64,
            },
        ] {
            assert!(
                vr.read_erasure_shards(&loc, &invalid).await.is_err(),
                "read_erasure_shards must reject invalid ErasureBlockInfo: {invalid:?}"
            );
        }
    }

    #[tokio::test]
    async fn r5_l06_try_floating_footer_recovery_short_read_does_not_panic() {
        use era_storage::StorageReader;

        struct ShortReadReader;
        #[async_trait::async_trait]
        impl StorageReader for ShortReadReader {
            async fn read_at(&self, _offset: u64, _len: usize) -> Result<Bytes> {
                Ok(Bytes::from_static(b"ER"))
            }
            async fn read_all_from(&self, _offset: u64) -> Result<Bytes> {
                Ok(Bytes::from_static(b"ER"))
            }
            fn size(&self) -> u64 {
                512
            }
        }

        let r = ShortReadReader;
        let res = VolumeReader::<ShortReadReader>::try_floating_footer_recovery(&r, 512).await;
        assert!(matches!(res, Ok(None)), "short read < 128B must not panic");
    }
}
