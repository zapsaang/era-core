//! Block iterator abstraction for unified block reading.
//!
//! This module provides a common interface for iterating over blocks
//! in both standard and erasure-coded archives, eliminating code duplication.
//!
//! ## Security
//!
//! Session-based iterators (`SessionBlockIterator`, `SessionErasureBlockIterator`)
//! use the HKDF "Onion Model" for per-block key derivation:
//! - Each block is decrypted with a unique key derived from the volume key
//! - This provides forward and backward security isolation
//!
//! Basic iterators (`StandardBlockIterator`, `ErasureBlockIterator`) use a single
//! key for all blocks and are provided for simpler use cases.

use crate::erasure_scan::{read_matrix_shard_header, MatrixScanGeometry};
use async_trait::async_trait;
use bytes::Bytes;
use era_codec::{ErasureCoder, ErasureConfig};
use era_common::{
    compute_shard_crc, BlockHeader, BlockId, BlockLocation, BlockType, ChunkVec, EraError,
    ErasureBlockInfo, MatrixDistributionStrategy, Result, ShardHeader, VerifiedShard,
};
use era_crypto::{KeySession, VolumeKey};
use era_packing::{ErasureBlockUnpacker, MacroBlockUnpacker, SessionBlockUnpacker};
use era_volume::VolumeReader;
use std::collections::VecDeque;

/// Result of reading and decoding a block
#[derive(Debug)]
pub struct DecodedBlock {
    /// Block index (for error reporting)
    pub block_index: u32,
    /// Chunks extracted from the block: (hash, data)
    /// Uses SmallVec for stack allocation optimization to avoid per-block heap allocation.
    /// Most blocks contain ≤16 chunks, which fit entirely on the stack.
    pub chunks: ChunkVec,
    /// Number of corrupted shards (erasure mode only)
    pub corrupted_shards: usize,
}

/// Statistics about block iteration
#[derive(Debug, Default)]
pub struct BlockIterStats {
    /// Number of blocks successfully read
    pub blocks_read: u32,
    /// Number of blocks that failed to decode
    pub blocks_failed: u32,
    /// Number of corrupted shards detected (erasure mode)
    pub corrupted_shards: u32,
}

/// Common trait for block iterators
// async_trait emits #[must_use] on Pin<Box<dyn Future>> trait methods (clippy::double_must_use on Rust 1.99+).
#[allow(clippy::double_must_use)]
#[async_trait(?Send)]
pub trait BlockIterator {
    /// Get the next block's decoded chunks
    /// Returns None when iteration is complete
    async fn next_block(&mut self) -> Option<Result<DecodedBlock>>;

    /// Check if there are more blocks to read
    fn has_more(&self) -> bool;

    /// Get iteration statistics
    fn stats(&self) -> &BlockIterStats;
}

/// Maximum allowed block size (64 MB) — read-path sanity check (~16x typical block sizes)
const MAX_BLOCK_SIZE: u32 = 64 * 1024 * 1024;
const MAX_SHARD_SIZE: u32 = 16 * 1024 * 1024;
const MAX_PROBE_ATTEMPTS: usize = 256;

fn check_commit_horizon_for_sequence(
    committed_ends: Option<&[u64]>,
    volume_sequence: usize,
    offset: u64,
    expected_size: u64,
) -> Result<()> {
    let Some(ends) = committed_ends else {
        return Ok(());
    };
    let Some(&committed_end) = ends.get(volume_sequence) else {
        return Err(EraError::InvalidFormat(format!(
            "Missing committed end for volume sequence {}",
            volume_sequence
        )));
    };

    let read_end = offset.checked_add(expected_size).ok_or_else(|| {
        EraError::InvalidFormat(format!(
            "Read bound overflow for volume sequence {}",
            volume_sequence
        ))
    })?;

    if read_end > committed_end {
        return Err(EraError::BeyondCommitHorizon {
            offset,
            horizon: committed_end,
        });
    }

    Ok(())
}

fn check_reader_commit_horizon<R: era_storage::StorageReader>(
    committed_ends: Option<&[u64]>,
    reader: &VolumeReader<R>,
    offset: u64,
    expected_size: u64,
) -> Result<()> {
    let volume_sequence = reader.header().volume_sequence() as usize;
    check_commit_horizon_for_sequence(committed_ends, volume_sequence, offset, expected_size)
}

/// Check commit horizon, returning `None` when beyond horizon (end of committed data).
fn check_reader_commit_horizon_opt<R: era_storage::StorageReader>(
    committed_ends: Option<&[u64]>,
    reader: &VolumeReader<R>,
    offset: u64,
    expected_size: u64,
) -> Option<Result<()>> {
    match check_commit_horizon_for_sequence(
        committed_ends,
        reader.header().volume_sequence() as usize,
        offset,
        expected_size,
    ) {
        Ok(()) => Some(Ok(())),
        Err(EraError::BeyondCommitHorizon { .. }) => None,
        Err(e) => Some(Err(e)),
    }
}

fn finish_erasure_offsets(current_offsets: &mut [u64], data_ends: &[u64]) {
    for (offset, &end) in current_offsets.iter_mut().zip(data_ends.iter()) {
        *offset = end;
    }
}

macro_rules! check_commit_or_end {
    ($ends:expr, $reader:expr, $offset:expr, $size:expr, $on_err:expr) => {
        match check_reader_commit_horizon_opt($ends, $reader, $offset, $size) {
            Some(Ok(())) => {}
            None => return None,
            Some(Err(e)) => {
                $on_err;
                return Some(Err(e));
            }
        }
    };
}

macro_rules! check_commit_or_next_volume {
    ($this:expr, $ends:expr, $reader:expr, $offset:expr, $size:expr) => {
        match check_reader_commit_horizon_opt($ends, $reader, $offset, $size) {
            Some(Ok(())) => {}
            None => {
                ($this).current_volume_idx += 1;
                continue;
            }
            Some(Err(e)) => {
                ($this).current_volume_idx = ($this).volume_readers.len();
                return Some(Err(e));
            }
        }
    };
}

/// Iterator for standard (non-erasure) blocks
pub struct StandardBlockIterator<'a, R: era_storage::StorageReader> {
    volume_reader: &'a VolumeReader<R>,
    unpacker: &'a MacroBlockUnpacker,
    /// Current offset in the data region
    current_offset: u64,
    /// End of data region
    data_end: u64,
    /// Manifest-committed end offsets by original volume sequence.
    committed_ends: Option<Vec<u64>>,
    /// Current block index
    block_index: u32,
    /// Iteration statistics
    stats: BlockIterStats,
}

impl<'a, R: era_storage::StorageReader> StandardBlockIterator<'a, R> {
    /// Create a new standard block iterator
    pub fn new(
        volume_reader: &'a VolumeReader<R>,
        unpacker: &'a MacroBlockUnpacker,
        committed_ends: Option<Vec<u64>>,
    ) -> Self {
        let (data_start, data_end) = volume_reader.data_region();
        Self {
            volume_reader,
            unpacker,
            current_offset: data_start,
            data_end,
            committed_ends,
            block_index: 0,
            stats: BlockIterStats::default(),
        }
    }

    /// Create with custom end offset (e.g., stop before catalog)
    pub fn with_end_offset(
        volume_reader: &'a VolumeReader<R>,
        unpacker: &'a MacroBlockUnpacker,
        end_offset: u64,
        committed_ends: Option<Vec<u64>>,
    ) -> Self {
        let (data_start, _) = volume_reader.data_region();
        Self {
            volume_reader,
            unpacker,
            current_offset: data_start,
            data_end: end_offset,
            committed_ends,
            block_index: 0,
            stats: BlockIterStats::default(),
        }
    }
}

#[async_trait(?Send)]
impl<'a, R: era_storage::StorageReader> BlockIterator for StandardBlockIterator<'a, R> {
    async fn next_block(&mut self) -> Option<Result<DecodedBlock>> {
        if self.current_offset >= self.data_end {
            return None;
        }

        check_commit_or_end!(
            self.committed_ends.as_deref(),
            self.volume_reader,
            self.current_offset,
            BlockHeader::SIZE as u64,
            self.current_offset = self.data_end
        );

        // Read BlockHeader (16 bytes)
        let header_bytes = match self
            .volume_reader
            .read_raw(self.current_offset, BlockHeader::SIZE)
            .await
        {
            Ok(bytes) if bytes.len() == BlockHeader::SIZE => bytes,
            Ok(bytes) if bytes.is_empty() => return None,
            Ok(bytes) => {
                self.stats.blocks_failed += 1;
                self.current_offset = self.data_end;
                return Some(Err(EraError::IntegrityError(format!(
                    "Unexpected partial read: expected {} bytes, got {}",
                    BlockHeader::SIZE,
                    bytes.len()
                ))));
            }
            Err(e) => {
                self.stats.blocks_failed += 1;
                self.current_offset = self.data_end;
                return Some(Err(e));
            }
        };

        let header = match BlockHeader::from_bytes(&header_bytes) {
            Some(h) => h,
            None => {
                self.stats.blocks_failed += 1;
                self.current_offset += BlockHeader::SIZE as u64;
                return Some(Err(EraError::CorruptedHeader(format!(
                    "Invalid BlockHeader at offset {}",
                    self.current_offset - BlockHeader::SIZE as u64
                ))));
            }
        };

        let block_size = header.length;

        // Validate block size
        if block_size == 0 {
            self.stats.blocks_failed += 1;
            // Advance offset to avoid infinite loop
            self.current_offset += BlockHeader::SIZE as u64;
            return Some(Err(EraError::CorruptedHeader(format!(
                "Zero-length block at offset {}",
                self.current_offset - BlockHeader::SIZE as u64
            ))));
        }
        if block_size > MAX_BLOCK_SIZE {
            self.stats.blocks_failed += 1;
            // Impossible to know where next block starts, so abort iteration
            self.current_offset = self.data_end;
            return Some(Err(EraError::BlockTooLarge {
                size: block_size as usize,
                max_size: MAX_BLOCK_SIZE as usize,
            }));
        }

        check_commit_or_end!(
            self.committed_ends.as_deref(),
            self.volume_reader,
            self.current_offset,
            BlockHeader::SIZE as u64 + block_size as u64,
            self.current_offset = self.data_end
        );

        let location = BlockLocation::single(
            self.volume_reader.header().volume_id(),
            self.block_index,
            self.current_offset,
            block_size,
        );

        // Read and decrypt block
        let result = match self.volume_reader.read_block(&location).await {
            Ok(encrypted_block) => match self.unpacker.extract_all_chunks(&encrypted_block) {
                Ok(chunks) => {
                    self.stats.blocks_read += 1;
                    Ok(DecodedBlock {
                        block_index: self.block_index,
                        chunks,
                        corrupted_shards: 0,
                    })
                }
                Err(e) => {
                    self.stats.blocks_failed += 1;
                    Err(e)
                }
            },
            Err(e) => {
                self.stats.blocks_failed += 1;
                Err(e)
            }
        };

        // Advance to next block (BlockHeader::SIZE + data)
        self.current_offset += BlockHeader::SIZE as u64 + block_size as u64;
        self.block_index += 1;

        Some(result)
    }

    fn has_more(&self) -> bool {
        self.current_offset < self.data_end
    }

    fn stats(&self) -> &BlockIterStats {
        &self.stats
    }
}

/// Iterator for erasure-coded blocks
pub struct ErasureBlockIterator<'a, R: era_storage::StorageReader> {
    volume_readers: &'a [VolumeReader<R>],
    erasure_unpacker: &'a ErasureBlockUnpacker,
    /// Erasure configuration
    data_shards: u8,
    parity_shards: u8,
    total_shards: usize,
    /// Maps volume index in original sequence to index in volume_readers
    /// e.g., if original volumes 0 and 2 are present, vol_index_map[0] = Some(0), vol_index_map[1] = None, vol_index_map[2] = Some(1)
    vol_index_map: Vec<Option<usize>>,
    /// Total number of volumes in original archive
    original_volume_count: usize,
    /// Current offsets in the data region for each volume
    current_offsets: Vec<u64>,
    /// End of data region for each volume
    data_ends: Vec<u64>,
    /// Manifest-committed end offsets by original volume sequence.
    committed_ends: Option<Vec<u64>>,
    /// Current block index
    block_index: u32,
    /// Iteration statistics
    stats: BlockIterStats,
}

impl<'a, R: era_storage::StorageReader> ErasureBlockIterator<'a, R> {
    /// Create a new erasure block iterator
    ///
    /// # Arguments
    /// * `volume_readers` - Available volume readers
    /// * `volume_indices` - Original index of each volume in the multi-volume sequence
    ///   e.g., [0, 2] means volume 0 and volume 2 are present
    /// * `erasure_unpacker` - Unpacker for erasure-coded blocks  
    /// * `data_shards` - Number of data shards in erasure config
    /// * `parity_shards` - Number of parity shards in erasure config
    pub fn new(
        volume_readers: &'a [VolumeReader<R>],
        volume_indices: &[usize],
        erasure_unpacker: &'a ErasureBlockUnpacker,
        data_shards: u8,
        parity_shards: u8,
        committed_ends: Option<Vec<u64>>,
    ) -> Result<Self> {
        if volume_readers.is_empty() {
            return Err(EraError::InvalidFormat("No volume readers provided".into()));
        }
        ErasureConfig::new(usize::from(data_shards), usize::from(parity_shards))?;
        if volume_readers.len() != volume_indices.len() {
            return Err(EraError::InvalidFormat(
                "volume_readers and volume_indices length mismatch".to_string(),
            ));
        }

        // Validate volume_indices as original archive sequence numbers.
        use std::collections::HashSet;
        let mut seen = HashSet::new();
        for &idx in volume_indices {
            if !seen.insert(idx) {
                return Err(EraError::InvalidFormat(format!(
                    "volume_indices contains duplicate index {}",
                    idx
                )));
            }
        }

        let mut current_offsets = Vec::with_capacity(volume_readers.len());
        let mut data_ends = Vec::with_capacity(volume_readers.len());

        for reader in volume_readers {
            let (start, _) = reader.data_region();
            current_offsets.push(start);
            data_ends.push(crate::erasure_scan::erasure_data_end(reader));
        }

        let total_shards = data_shards as usize + parity_shards as usize;

        // Build reverse map: original_vol_index -> position in volume_readers
        // The original volume count is determined by the maximum index present + any gaps
        let original_volume_count = volume_indices.iter().copied().max().unwrap_or(0) + 1;
        let mut vol_index_map = vec![None; original_volume_count];
        for (reader_idx, &orig_idx) in volume_indices.iter().enumerate() {
            if orig_idx < original_volume_count {
                vol_index_map[orig_idx] = Some(reader_idx);
            }
        }

        Ok(Self {
            volume_readers,
            erasure_unpacker,
            data_shards,
            parity_shards,
            total_shards,
            vol_index_map,
            original_volume_count,
            current_offsets,
            data_ends,
            committed_ends,
            block_index: 0,
            stats: BlockIterStats::default(),
        })
    }
}

#[async_trait(?Send)]
impl<'a, R: era_storage::StorageReader> BlockIterator for ErasureBlockIterator<'a, R> {
    async fn next_block(&mut self) -> Option<Result<DecodedBlock>> {
        let exhausted_volumes = self
            .current_offsets
            .iter()
            .zip(self.data_ends.iter())
            .filter(|(offset, end)| *offset >= *end)
            .count();
        if exhausted_volumes > self.parity_shards as usize {
            return None;
        }
        let missing_volumes = self
            .original_volume_count
            .saturating_sub(self.volume_readers.len());
        if exhausted_volumes + missing_volumes > self.parity_shards as usize
            || exhausted_volumes == self.volume_readers.len()
        {
            return None;
        }

        let hdr_vol_idx = self
            .current_offsets
            .iter()
            .zip(self.data_ends.iter())
            .position(|(offset, end)| *offset < *end)?;

        // Read erasure block header (4 bytes original_len) from the first non-exhausted volume.
        check_commit_or_end!(
            self.committed_ends.as_deref(),
            &self.volume_readers[hdr_vol_idx],
            self.current_offsets[hdr_vol_idx],
            4,
            finish_erasure_offsets(&mut self.current_offsets, &self.data_ends)
        );
        let to_read =
            4usize.min((self.data_ends[hdr_vol_idx] - self.current_offsets[hdr_vol_idx]) as usize);
        let header_bytes = match self.volume_readers[hdr_vol_idx]
            .read_raw(self.current_offsets[hdr_vol_idx], to_read)
            .await
        {
            Ok(bytes) if bytes.len() == 4 => bytes,
            Ok(bytes) if bytes.is_empty() => {
                finish_erasure_offsets(&mut self.current_offsets, &self.data_ends);
                return None;
            }
            Ok(bytes) => {
                self.stats.blocks_failed += 1;
                finish_erasure_offsets(&mut self.current_offsets, &self.data_ends);
                return Some(Err(EraError::IntegrityError(format!(
                    "Unexpected partial read: expected {} bytes, got {}",
                    4,
                    bytes.len()
                ))));
            }
            Err(e) => {
                self.stats.blocks_failed += 1;
                finish_erasure_offsets(&mut self.current_offsets, &self.data_ends);
                return Some(Err(e));
            }
        };
        let original_len = u32::from_le_bytes([
            header_bytes[0],
            header_bytes[1],
            header_bytes[2],
            header_bytes[3],
        ]);

        // Advance past the header on the chosen non-exhausted volume
        self.current_offsets[hdr_vol_idx] += 4;

        // Read all shards for this block, preserving CRC verification status
        let mut verified_shards: Vec<VerifiedShard> = Vec::with_capacity(self.total_shards);
        let mut corrupted_count = 0usize;
        let mut first_shard_size = 0u32;

        // Track which volumes have had their block header read
        let mut header_read_for_volume = vec![false; self.volume_readers.len()];
        header_read_for_volume[hdr_vol_idx] = true;

        for shard_idx in 0..self.total_shards {
            // Use original volume count for shard distribution mapping
            let orig_vol_idx = shard_idx % self.original_volume_count;

            // Look up if this volume is available
            let reader_idx = match self.vol_index_map.get(orig_vol_idx) {
                Some(Some(idx)) => *idx,
                _ => {
                    // Volume is missing - shard unavailable, count as corrupted
                    corrupted_count += 1;
                    continue;
                }
            };

            if self.current_offsets[reader_idx] >= self.data_ends[reader_idx] {
                corrupted_count += 1;
                continue;
            }

            let reader = &self.volume_readers[reader_idx];
            let mut offset = self.current_offsets[reader_idx];

            // If this is the first shard for this volume in this block,
            // skip the original_len header (4 bytes)
            if !header_read_for_volume[reader_idx] {
                if self.data_ends[reader_idx].saturating_sub(offset) < 4 {
                    self.current_offsets[reader_idx] = self.data_ends[reader_idx];
                    corrupted_count += 1;
                    continue;
                }
                if let Err(e) =
                    check_reader_commit_horizon(self.committed_ends.as_deref(), reader, offset, 4)
                {
                    self.stats.blocks_failed += 1;
                    finish_erasure_offsets(&mut self.current_offsets, &self.data_ends);
                    return Some(Err(e));
                }
                offset += 4;
                self.current_offsets[reader_idx] += 4;
                header_read_for_volume[reader_idx] = true;
            }

            if self.data_ends[reader_idx].saturating_sub(offset) < ShardHeader::SIZE as u64 {
                self.current_offsets[reader_idx] = self.data_ends[reader_idx];
                corrupted_count += 1;
                continue;
            }

            // Read shard header (8 bytes: 4 length + 4 CRC)
            check_commit_or_end!(
                self.committed_ends.as_deref(),
                reader,
                offset,
                ShardHeader::SIZE as u64,
                finish_erasure_offsets(&mut self.current_offsets, &self.data_ends)
            );
            let header_bytes = match reader.read_raw(offset, ShardHeader::SIZE).await {
                Ok(bytes) if bytes.len() == ShardHeader::SIZE => bytes,
                Ok(_) => {
                    self.current_offsets[reader_idx] = self.data_ends[reader_idx];
                    corrupted_count += 1;
                    continue;
                }
                Err(_) => {
                    self.current_offsets[reader_idx] = self.data_ends[reader_idx];
                    corrupted_count += 1;
                    continue;
                }
            };

            let shard_header = match ShardHeader::from_bytes(&header_bytes) {
                Some(h) => h,
                None => {
                    self.current_offsets[reader_idx] = self.data_ends[reader_idx];
                    corrupted_count += 1;
                    continue;
                }
            };

            // Advance past header
            self.current_offsets[reader_idx] =
                self.current_offsets[reader_idx].saturating_add(ShardHeader::SIZE as u64);

            let is_parity_shard = shard_idx >= self.data_shards as usize;
            let bounded_len = if is_parity_shard {
                shard_header.length.min(original_len)
            } else {
                shard_header.length
            };
            if bounded_len > MAX_SHARD_SIZE {
                self.stats.blocks_failed += 1;
                finish_erasure_offsets(&mut self.current_offsets, &self.data_ends);
                return Some(Err(EraError::ShardTooLarge {
                    size: bounded_len as usize,
                    max_size: MAX_SHARD_SIZE as usize,
                }));
            }
            let shard_len = bounded_len as usize;

            if first_shard_size == 0 {
                first_shard_size = bounded_len;
            }

            check_commit_or_end!(
                self.committed_ends.as_deref(),
                reader,
                offset,
                ShardHeader::SIZE as u64 + shard_len as u64,
                finish_erasure_offsets(&mut self.current_offsets, &self.data_ends)
            );

            // Read shard data
            match reader
                .read_raw(self.current_offsets[reader_idx], shard_len)
                .await
            {
                Ok(shard_data) => {
                    // Verify CRC and collect as VerifiedShard (don't drop failures)
                    let crc_valid = shard_header.verify(&shard_data);
                    if !crc_valid {
                        corrupted_count += 1;
                    }
                    verified_shards.push(VerifiedShard {
                        index: shard_idx,
                        data: shard_data,
                        expected_crc: shard_header.crc,
                        crc_valid,
                    });
                }
                Err(_) => {
                    corrupted_count += 1;
                }
            }

            // Advance past data
            self.current_offsets[reader_idx] =
                self.current_offsets[reader_idx].saturating_add(shard_len as u64);
        }

        self.stats.corrupted_shards += corrupted_count as u32;

        if verified_shards.is_empty() {
            // If we failed to read ANY shards, verification fails.
            // Also if we failed to update offsets correctly, subsequent blocks will fail.
            self.stats.blocks_failed += 1;
            finish_erasure_offsets(&mut self.current_offsets, &self.data_ends);
            return Some(Err(EraError::ErasureError(format!(
                "No valid shards for block {}",
                self.block_index
            ))));
        }

        if first_shard_size == 0 {
            self.stats.blocks_failed += 1;
            finish_erasure_offsets(&mut self.current_offsets, &self.data_ends);
            return Some(Err(EraError::InvalidFormat(
                "first_shard_size is 0 — cannot proceed with RS decode".to_string(),
            )));
        }

        // Create erasure info for decoding
        let erasure_info = ErasureBlockInfo {
            data_shards: self.data_shards,
            parity_shards: self.parity_shards,
            shard_size: first_shard_size,
            original_len,
        };

        let block_id = BlockId::new(self.block_index as u64);

        // Extract only CRC-valid shards for decoding (non-session path has no resilient AEAD)
        let valid_shards: Vec<(usize, Bytes)> = verified_shards
            .into_iter()
            .filter(|s| s.crc_valid)
            .map(|s| (s.index, s.data))
            .collect();

        // Decode and extract chunks
        let valid_shard_count = valid_shards.len();

        let result = match self.erasure_unpacker.decode_and_extract_all(
            valid_shards,
            &erasure_info,
            block_id,
        ) {
            Ok(chunks) => {
                self.stats.blocks_read += 1;
                Ok(DecodedBlock {
                    block_index: self.block_index,
                    chunks,
                    corrupted_shards: corrupted_count,
                })
            }
            Err(e) => {
                self.stats.blocks_failed += 1;
                tracing::warn!(
                    "Erasure block {} decode failed: {}. Valid shards: {}/{}, first shard size: {}",
                    self.block_index,
                    e,
                    valid_shard_count,
                    self.total_shards,
                    first_shard_size
                );
                Err(e)
            }
        };

        self.block_index += 1;
        Some(result)
    }

    fn has_more(&self) -> bool {
        self.current_offsets
            .iter()
            .zip(self.data_ends.iter())
            .all(|(offset, end)| offset + 4 <= *end)
    }

    fn stats(&self) -> &BlockIterStats {
        &self.stats
    }
}

// =============================================================================
// Session-based iterators with per-block key derivation
// =============================================================================

/// Iterator for standard (non-erasure) blocks with per-block key derivation.
///
/// Unlike `StandardBlockIterator`, this iterator uses the HKDF "Onion Model"
/// to derive a unique key for each block, providing forward and backward security.
pub struct SessionBlockIterator<'a, R: era_storage::StorageReader> {
    volume_reader: &'a VolumeReader<R>,
    unpacker: SessionBlockUnpacker<'a>,
    /// Current offset in the data region
    current_offset: u64,
    /// End of data region
    data_end: u64,
    /// Manifest-committed end offsets by original volume sequence.
    committed_ends: Option<Vec<u64>>,
    /// Current block index
    block_index: u32,
    /// Iteration statistics
    stats: BlockIterStats,
}

impl<'a, R: era_storage::StorageReader> SessionBlockIterator<'a, R> {
    /// Create a new session-based block iterator.
    ///
    /// # Arguments
    /// * `volume_reader` - The volume reader to read blocks from
    /// * `session` - The key session for per-block key derivation
    /// * `volume_key` - The volume key for this volume
    /// * `nonce_context` - The 16-byte nonce context (archive salt)
    /// * `compressor` - The compressor for decompression
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        volume_reader: &'a VolumeReader<R>,
        session: &'a KeySession,
        volume_key: &'a VolumeKey,
        nonce_context: [u8; 16],
        archive_id: [u8; 16],
        epoch_id: u32,
        compressor: Box<dyn era_codec::Compressor>,
        committed_ends: Option<Vec<u64>>,
    ) -> Self {
        let (data_start, data_end) = volume_reader.data_region();
        let unpacker = SessionBlockUnpacker::new(
            session,
            volume_key,
            nonce_context,
            archive_id,
            epoch_id,
            compressor,
        );
        Self {
            volume_reader,
            unpacker,
            current_offset: data_start,
            data_end,
            committed_ends,
            block_index: 0,
            stats: BlockIterStats::default(),
        }
    }

    /// Create with custom end offset (e.g., stop before catalog)
    #[allow(clippy::too_many_arguments)]
    pub fn with_end_offset(
        volume_reader: &'a VolumeReader<R>,
        session: &'a KeySession,
        volume_key: &'a VolumeKey,
        nonce_context: [u8; 16],
        archive_id: [u8; 16],
        epoch_id: u32,
        compressor: Box<dyn era_codec::Compressor>,
        end_offset: u64,
        committed_ends: Option<Vec<u64>>,
    ) -> Self {
        let (data_start, _) = volume_reader.data_region();
        let unpacker = SessionBlockUnpacker::new(
            session,
            volume_key,
            nonce_context,
            archive_id,
            epoch_id,
            compressor,
        );
        Self {
            volume_reader,
            unpacker,
            current_offset: data_start,
            data_end: end_offset,
            committed_ends,
            block_index: 0,
            stats: BlockIterStats::default(),
        }
    }
}

#[async_trait(?Send)]
impl<'a, R: era_storage::StorageReader> BlockIterator for SessionBlockIterator<'a, R> {
    async fn next_block(&mut self) -> Option<Result<DecodedBlock>> {
        loop {
            if self.current_offset >= self.data_end {
                return None;
            }

            check_commit_or_end!(
                self.committed_ends.as_deref(),
                self.volume_reader,
                self.current_offset,
                BlockHeader::SIZE as u64,
                self.current_offset = self.data_end
            );

            // Read BlockHeader (16 bytes)
            let header_bytes = match self
                .volume_reader
                .read_raw(self.current_offset, BlockHeader::SIZE)
                .await
            {
                Ok(bytes) if bytes.len() == BlockHeader::SIZE => bytes,
                Ok(bytes) if bytes.is_empty() => return None,
                Ok(bytes) => {
                    self.stats.blocks_failed += 1;
                    self.current_offset = self.data_end;
                    return Some(Err(EraError::IntegrityError(format!(
                        "Unexpected partial read: expected {} bytes, got {}",
                        BlockHeader::SIZE,
                        bytes.len()
                    ))));
                }
                Err(e) => {
                    self.stats.blocks_failed += 1;
                    self.current_offset = self.data_end;
                    return Some(Err(e));
                }
            };

            let header = match BlockHeader::from_bytes(&header_bytes) {
                Some(h) => h,
                None => {
                    self.stats.blocks_failed += 1;
                    self.current_offset += BlockHeader::SIZE as u64;
                    return Some(Err(EraError::CorruptedHeader(format!(
                        "Invalid BlockHeader at offset {}",
                        self.current_offset - BlockHeader::SIZE as u64
                    ))));
                }
            };

            let block_size = header.length;

            // Skip non-data blocks (e.g., Catalog, IndexPage, IndexManifest) — they are
            // encrypted with different block-type AADs/keys and are not part of the data stream.
            if header.block_type != BlockType::Data {
                check_commit_or_end!(
                    self.committed_ends.as_deref(),
                    self.volume_reader,
                    self.current_offset,
                    BlockHeader::SIZE as u64 + block_size as u64,
                    self.current_offset = self.data_end
                );
                self.current_offset += BlockHeader::SIZE as u64 + block_size as u64;
                // Don't increment block_index — index blocks use their own ID space
                continue;
            }

            // Validate block size
            if block_size == 0 {
                self.stats.blocks_failed += 1;
                // Advance offset to avoid infinite loop
                self.current_offset += BlockHeader::SIZE as u64;
                return Some(Err(EraError::CorruptedHeader(format!(
                    "Zero-length block at offset {}",
                    self.current_offset - BlockHeader::SIZE as u64
                ))));
            }
            if block_size > MAX_BLOCK_SIZE {
                self.stats.blocks_failed += 1;
                // Impossible to know where next block starts, so abort iteration
                self.current_offset = self.data_end;
                return Some(Err(EraError::BlockTooLarge {
                    size: block_size as usize,
                    max_size: MAX_BLOCK_SIZE as usize,
                }));
            }

            check_commit_or_end!(
                self.committed_ends.as_deref(),
                self.volume_reader,
                self.current_offset,
                BlockHeader::SIZE as u64 + block_size as u64,
                self.current_offset = self.data_end
            );

            let location = BlockLocation::single(
                self.volume_reader.header().volume_id(),
                self.block_index,
                self.current_offset,
                block_size,
            );

            // Read and decrypt block with per-block key derivation
            let result = match self.volume_reader.read_block(&location).await {
                Ok(encrypted_block) => {
                    match self.unpacker.extract_all_chunks(&encrypted_block, 0) {
                        Ok(chunks) => {
                            self.stats.blocks_read += 1;
                            Ok(DecodedBlock {
                                block_index: self.block_index,
                                chunks,
                                corrupted_shards: 0,
                            })
                        }
                        Err(e) => {
                            self.stats.blocks_failed += 1;
                            Err(e)
                        }
                    }
                }
                Err(e) => {
                    self.stats.blocks_failed += 1;
                    Err(e)
                }
            };

            // Advance to next block (BlockHeader::SIZE + data)
            self.current_offset += BlockHeader::SIZE as u64 + block_size as u64;
            self.block_index += 1;

            return Some(result);
        }
    }

    fn has_more(&self) -> bool {
        self.current_offset < self.data_end
    }

    fn stats(&self) -> &BlockIterStats {
        &self.stats
    }
}

pub struct MultiVolumeSessionBlockIterator<'a, R: era_storage::StorageReader> {
    volume_readers: &'a [VolumeReader<R>],
    unpacker: SessionBlockUnpacker<'a>,
    current_volume_idx: usize,
    current_offsets: Vec<u64>,
    data_ends: Vec<u64>,
    committed_ends: Option<Vec<u64>>,
    block_index: u32,
    stats: BlockIterStats,
}

impl<'a, R: era_storage::StorageReader> MultiVolumeSessionBlockIterator<'a, R> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        volume_readers: &'a [VolumeReader<R>],
        session: &'a KeySession,
        volume_key: &'a VolumeKey,
        nonce_context: [u8; 16],
        archive_id: [u8; 16],
        epoch_id: u32,
        compressor: Box<dyn era_codec::Compressor>,
        committed_ends: Option<Vec<u64>>,
    ) -> Self {
        let mut current_offsets = Vec::with_capacity(volume_readers.len());
        let mut data_ends = Vec::with_capacity(volume_readers.len());

        for reader in volume_readers {
            let (start, _) = reader.data_region();
            current_offsets.push(start);
            let data_end = crate::erasure_scan::erasure_data_end(reader);
            let data_end = committed_ends
                .as_deref()
                .and_then(|ends| ends.get(usize::from(reader.header().volume_sequence())))
                .map_or(data_end, |committed_end| data_end.min(*committed_end));
            data_ends.push(data_end);
        }

        let unpacker = SessionBlockUnpacker::new(
            session,
            volume_key,
            nonce_context,
            archive_id,
            epoch_id,
            compressor,
        );

        Self {
            volume_readers,
            unpacker,
            current_volume_idx: 0,
            current_offsets,
            data_ends,
            committed_ends,
            block_index: 0,
            stats: BlockIterStats::default(),
        }
    }
}

#[async_trait(?Send)]
impl<'a, R: era_storage::StorageReader> BlockIterator for MultiVolumeSessionBlockIterator<'a, R> {
    async fn next_block(&mut self) -> Option<Result<DecodedBlock>> {
        loop {
            if self.current_volume_idx >= self.volume_readers.len() {
                return None;
            }

            let vol_idx = self.current_volume_idx;
            let offset = self.current_offsets[vol_idx];
            let data_end = self.data_ends[vol_idx];

            if offset >= data_end {
                self.current_volume_idx += 1;
                continue;
            }

            let reader = &self.volume_readers[vol_idx];

            check_commit_or_next_volume!(
                self,
                self.committed_ends.as_deref(),
                reader,
                offset,
                BlockHeader::SIZE as u64
            );

            let header_bytes = match reader.read_raw(offset, BlockHeader::SIZE).await {
                Ok(bytes) if bytes.len() == BlockHeader::SIZE => bytes,
                Ok(bytes) if bytes.is_empty() => {
                    self.current_volume_idx += 1;
                    continue;
                }
                Ok(bytes) => {
                    self.stats.blocks_failed += 1;
                    self.current_offsets[vol_idx] = data_end;
                    self.current_volume_idx += 1;
                    return Some(Err(EraError::IntegrityError(format!(
                        "Unexpected partial read: expected {} bytes, got {}",
                        BlockHeader::SIZE,
                        bytes.len()
                    ))));
                }
                Err(e) => {
                    self.stats.blocks_failed += 1;
                    self.current_offsets[vol_idx] = data_end;
                    self.current_volume_idx += 1;
                    return Some(Err(e));
                }
            };

            let header = match BlockHeader::from_bytes(&header_bytes) {
                Some(h) => h,
                None => {
                    self.stats.blocks_failed += 1;
                    self.current_offsets[vol_idx] += BlockHeader::SIZE as u64;
                    return Some(Err(EraError::CorruptedHeader(format!(
                        "Invalid BlockHeader at offset {} on volume {}",
                        offset, vol_idx
                    ))));
                }
            };

            let block_size = header.length;

            if header.block_type != BlockType::Data {
                check_commit_or_next_volume!(
                    self,
                    self.committed_ends.as_deref(),
                    reader,
                    offset,
                    BlockHeader::SIZE as u64 + block_size as u64
                );
                self.current_offsets[vol_idx] += BlockHeader::SIZE as u64 + block_size as u64;
                continue;
            }

            if block_size == 0 {
                self.stats.blocks_failed += 1;
                self.current_offsets[vol_idx] += BlockHeader::SIZE as u64;
                return Some(Err(EraError::CorruptedHeader(format!(
                    "Zero-length block at offset {} on volume {}",
                    offset, vol_idx
                ))));
            }
            if block_size > MAX_BLOCK_SIZE {
                self.stats.blocks_failed += 1;
                self.current_offsets[vol_idx] = data_end;
                return Some(Err(EraError::BlockTooLarge {
                    size: block_size as usize,
                    max_size: MAX_BLOCK_SIZE as usize,
                }));
            }

            check_commit_or_next_volume!(
                self,
                self.committed_ends.as_deref(),
                reader,
                offset,
                BlockHeader::SIZE as u64 + block_size as u64
            );

            let location = BlockLocation::single(
                reader.header().volume_id(),
                self.block_index,
                offset,
                block_size,
            );

            let result = match reader.read_block(&location).await {
                Ok(encrypted_block) => {
                    match self.unpacker.extract_all_chunks(&encrypted_block, 0) {
                        Ok(chunks) => {
                            self.stats.blocks_read += 1;
                            Ok(DecodedBlock {
                                block_index: self.block_index,
                                chunks,
                                corrupted_shards: 0,
                            })
                        }
                        Err(e) => {
                            self.stats.blocks_failed += 1;
                            Err(e)
                        }
                    }
                }
                Err(e) => {
                    self.stats.blocks_failed += 1;
                    Err(e)
                }
            };

            self.current_offsets[vol_idx] += BlockHeader::SIZE as u64 + block_size as u64;
            self.block_index += 1;

            return Some(result);
        }
    }

    fn has_more(&self) -> bool {
        if self.current_volume_idx >= self.volume_readers.len() {
            return false;
        }
        for i in self.current_volume_idx..self.volume_readers.len() {
            if self.current_offsets[i] < self.data_ends[i] {
                return true;
            }
        }
        false
    }

    fn stats(&self) -> &BlockIterStats {
        &self.stats
    }
}

/// Iterator for erasure-coded blocks with per-block key derivation.
///
/// Unlike `ErasureBlockIterator`, this iterator uses the HKDF "Onion Model"
/// to derive a unique key for each block, providing forward and backward security.
pub struct SessionErasureBlockIterator<'a, R: era_storage::StorageReader> {
    volume_readers: &'a [VolumeReader<R>],
    unpacker: SessionBlockUnpacker<'a>,
    /// Erasure configuration
    data_shards: u8,
    parity_shards: u8,
    total_shards: usize,
    geometry: MatrixScanGeometry,
    /// Current offsets in the data region for each volume
    current_offsets: Vec<u64>,
    /// End of data region for each volume
    data_ends: Vec<u64>,
    /// Current stripe index (Virtual Striping)
    current_stripe_index: usize,
    /// Iteration statistics
    stats: BlockIterStats,
    /// Pending decoded blocks from the current stripe
    pending_blocks: VecDeque<Result<DecodedBlock>>,
}

/// Arguments for creating a SessionErasureBlockIterator
pub struct SessionErasureBlockIteratorArgs<'a, R: era_storage::StorageReader> {
    pub volume_readers: &'a [VolumeReader<R>],
    pub volume_indices: &'a [usize],
    pub original_volume_count: usize,
    pub session: &'a KeySession,
    pub volume_key: &'a VolumeKey,
    pub nonce_context: [u8; 16],
    pub archive_id: [u8; 16],
    pub epoch_id: u32,
    pub compressor: Box<dyn era_codec::Compressor>,
    pub data_shards: u8,
    pub parity_shards: u8,
    pub distribution_strategy: MatrixDistributionStrategy,
    pub committed_ends: Option<Vec<u64>>,
}

impl<'a, R: era_storage::StorageReader> SessionErasureBlockIterator<'a, R> {
    /// Create a new session-based erasure block iterator.
    ///
    /// # Arguments
    /// * `volume_readers` - Available volume readers
    /// * `volume_indices` - Original index of each volume in the multi-volume sequence
    /// * `session` - The key session for per-block key derivation
    /// * `volume_key` - The volume key for this volume
    /// * `nonce_context` - The 16-byte nonce context (archive salt)
    /// * `compressor` - The compressor for decompression
    /// * `data_shards` - Number of data shards in erasure config
    /// * `parity_shards` - Number of parity shards in erasure config
    pub fn new(args: SessionErasureBlockIteratorArgs<'a, R>) -> Result<Self> {
        let SessionErasureBlockIteratorArgs {
            volume_readers,
            volume_indices,
            original_volume_count,
            session,
            volume_key,
            nonce_context,
            archive_id,
            epoch_id,
            compressor,
            data_shards,
            parity_shards,
            distribution_strategy,
            committed_ends,
        } = args;
        let first = volume_readers
            .first()
            .ok_or_else(|| EraError::InvalidFormat("No volume readers provided".into()))?;
        ErasureConfig::new(usize::from(data_shards), usize::from(parity_shards))?;
        if volume_readers.len() != volume_indices.len() {
            return Err(EraError::InvalidFormat(
                "volume_readers and volume_indices length mismatch".to_string(),
            ));
        }

        let mut current_offsets = Vec::with_capacity(volume_readers.len());
        let mut data_ends = Vec::with_capacity(volume_readers.len());

        for (reader, &sequence) in volume_readers.iter().zip(volume_indices) {
            if usize::from(reader.header().volume_sequence()) != sequence {
                return Err(EraError::InvalidFormat(format!(
                    "Volume reader does not match sequence {sequence}"
                )));
            }
            let (start, _) = reader.data_region();
            current_offsets.push(start);
            let end = crate::erasure_scan::erasure_data_end(reader);
            let end = match committed_ends.as_deref() {
                Some(ends) => end.min(*ends.get(sequence).ok_or_else(|| {
                    EraError::InvalidFormat(format!(
                        "Missing committed end for volume sequence {sequence}"
                    ))
                })?),
                None => end,
            };
            data_ends.push(end);
        }

        let total_shards = data_shards as usize + parity_shards as usize;

        let geometry = MatrixScanGeometry::new(
            first.header().config(),
            original_volume_count,
            volume_indices,
            distribution_strategy,
        )?;

        let unpacker = SessionBlockUnpacker::new(
            session,
            volume_key,
            nonce_context,
            archive_id,
            epoch_id,
            compressor,
        );

        Ok(Self {
            volume_readers,
            unpacker,
            data_shards,
            parity_shards,
            total_shards,
            geometry,
            current_offsets,
            data_ends,
            current_stripe_index: 0,
            stats: BlockIterStats::default(),
            pending_blocks: VecDeque::new(),
        })
    }
}

#[async_trait(?Send)]
impl<'a, R: era_storage::StorageReader> BlockIterator for SessionErasureBlockIterator<'a, R> {
    async fn next_block(&mut self) -> Option<Result<DecodedBlock>> {
        if let Some(result) = self.pending_blocks.pop_front() {
            return Some(result);
        }

        match self
            .geometry
            .advance_to_data(&self.current_offsets, &self.data_ends)
        {
            Ok(true) => {}
            Ok(false) => return None,
            Err(e) => {
                self.stats.blocks_failed += 1;
                return Some(Err(e));
            }
        }

        let stripe_size = self.total_shards;
        let data_shards = self.data_shards as usize;
        let parity_shards = self.parity_shards as usize;

        let mut available_shards: Vec<VerifiedShard> = Vec::with_capacity(stripe_size);
        let mut data_lengths: Vec<Option<u32>> = vec![None; data_shards];
        let mut max_len: usize = 0;
        let header_prefix_len = data_shards * 4;
        let header_prefix_len_u64 = header_prefix_len as u64;

        let mut corrupted_header_or_io = 0usize;

        // Pre-pass: collect all readable prefix copies for multi-copy reconciliation.
        // We use header lengths (falling back to validated prefix steps on single-volume
        // ShardHeader corruption) so a corrupted prefix/header cannot cause drift.
        let mut prefix_copies: Vec<Bytes> = Vec::with_capacity(stripe_size);
        let mut temp_offsets: Vec<u64> = self.current_offsets.clone();
        for shard_idx in 0..stripe_size {
            let vol_idx = match self
                .geometry
                .volume_sequence(shard_idx, self.current_stripe_index as u64)
            {
                Ok(v) => v,
                Err(e) => {
                    self.geometry.finish();
                    self.stats.blocks_failed += 1;
                    return Some(Err(e));
                }
            };

            let reader_idx_opt = self.geometry.reader_index(vol_idx);
            if let Some(idx) = reader_idx_opt {
                let reader = &self.volume_readers[idx];

                if temp_offsets[idx] >= self.data_ends[idx] {
                    continue;
                }

                let shard_start = temp_offsets[idx];
                if let Some((prefix_bytes, next_offset)) = crate::erasure_scan::probe_prefix_step(
                    reader,
                    shard_start,
                    self.data_ends[idx],
                    shard_idx,
                    (self.geometry.generation_width() == 1).then_some(stripe_size),
                    data_shards,
                    MAX_SHARD_SIZE,
                )
                .await
                {
                    prefix_copies.push(prefix_bytes);
                    temp_offsets[idx] = next_offset;
                } else {
                    temp_offsets[idx] = self.data_ends[idx];
                    continue;
                }
            }
        }
        let stripe_lengths =
            crate::erasure_scan::reconcile_stripe_prefixes(&prefix_copies, data_shards);
        if let Some(ref lengths) = stripe_lengths {
            if let Err(err) = crate::erasure_scan::validate_stripe_lengths(lengths, MAX_SHARD_SIZE)
            {
                self.geometry.finish();
                self.stats.blocks_failed += 1;
                return Some(Err(err));
            }
        }

        for shard_idx in 0..stripe_size {
            let vol_idx = match self
                .geometry
                .volume_sequence(shard_idx, self.current_stripe_index as u64)
            {
                Ok(v) => v,
                Err(e) => {
                    self.geometry.finish();
                    self.stats.blocks_failed += 1;
                    return Some(Err(e));
                }
            };

            let reader_idx_opt = self.geometry.reader_index(vol_idx);
            if let Some(idx) = reader_idx_opt {
                let reader = &self.volume_readers[idx];

                if self.current_offsets[idx] >= self.data_ends[idx] {
                    continue;
                }

                let shard_start = self.current_offsets[idx];
                let is_data_shard = shard_idx < data_shards;
                let authoritative_len: Option<u32> = if is_data_shard {
                    stripe_lengths
                        .as_ref()
                        .and_then(|sl| sl.get(shard_idx).copied())
                } else {
                    None
                };

                let parity_bound =
                    crate::erasure_scan::parity_bound_from_lengths(stripe_lengths.as_deref());

                let Some((_, shard_header)) = read_matrix_shard_header(
                    reader,
                    shard_start,
                    self.data_ends[idx],
                    header_prefix_len,
                )
                .await
                else {
                    self.stats.corrupted_shards += 1;
                    corrupted_header_or_io += 1;
                    let fallback_len = authoritative_len.or(parity_bound).unwrap_or(0);
                    let payload_offset = shard_start
                        .saturating_add(header_prefix_len_u64)
                        .saturating_add(ShardHeader::SIZE as u64);
                    if fallback_len > 0
                        && fallback_len <= MAX_SHARD_SIZE
                        && u64::from(fallback_len)
                            <= self.data_ends[idx].saturating_sub(payload_offset)
                    {
                        if is_data_shard {
                            if let Some(slot) = data_lengths.get_mut(shard_idx) {
                                *slot = Some(fallback_len);
                            }
                        }
                        max_len = max_len.max(fallback_len as usize);
                        self.current_offsets[idx] =
                            payload_offset.saturating_add(u64::from(fallback_len));
                    } else {
                        self.current_offsets[idx] = self.data_ends[idx];
                    }
                    continue;
                };
                let payload_offset = shard_start
                    .saturating_add(header_prefix_len_u64)
                    .saturating_add(ShardHeader::SIZE as u64);

                let shard_len: usize = if let Some(auth_len) = authoritative_len {
                    auth_len as usize
                } else if !is_data_shard {
                    let header_len = shard_header.length;
                    if let Some(pb) = parity_bound {
                        if pb > 0 && header_len < pb {
                            self.stats.corrupted_shards += 1;
                            corrupted_header_or_io += 1;
                            self.current_offsets[idx] = payload_offset
                                .saturating_add(u64::from(pb))
                                .min(self.data_ends[idx]);
                            continue;
                        }
                        if pb > 0 && header_len > pb {
                            pb as usize
                        } else {
                            header_len as usize
                        }
                    } else {
                        header_len as usize
                    }
                } else {
                    shard_header.length as usize
                };

                if shard_len > MAX_SHARD_SIZE as usize {
                    self.geometry.finish();
                    self.stats.blocks_failed += 1;
                    return Some(Err(EraError::ShardTooLarge {
                        size: shard_len,
                        max_size: MAX_SHARD_SIZE as usize,
                    }));
                }
                if let Some(slot) = data_lengths.get_mut(shard_idx) {
                    *slot = authoritative_len.or(Some(shard_header.length));
                }
                if shard_len > max_len {
                    max_len = shard_len;
                }

                if shard_len as u64 > self.data_ends[idx].saturating_sub(payload_offset) {
                    self.current_offsets[idx] = self.data_ends[idx];
                    self.stats.corrupted_shards += 1;
                    corrupted_header_or_io += 1;
                    continue;
                }
                self.current_offsets[idx] = payload_offset.saturating_add(shard_len as u64);
                let shard_data = match reader.read_raw(payload_offset, shard_len).await {
                    Ok(data) if data.len() == shard_len => data,
                    Ok(_) | Err(_) => {
                        self.stats.corrupted_shards += 1;
                        corrupted_header_or_io += 1;
                        continue;
                    }
                };

                let crc_valid = if authoritative_len.is_some() {
                    compute_shard_crc(&shard_data) == shard_header.crc
                } else {
                    shard_header.verify(&shard_data)
                };
                let header_len_corrupted =
                    authoritative_len.is_some_and(|auth_len| shard_header.length != auth_len);
                let shard_ok = crc_valid && !header_len_corrupted;

                if shard_ok {
                    available_shards.push(VerifiedShard {
                        index: shard_idx,
                        data: shard_data,
                        expected_crc: shard_header.crc,
                        crc_valid: true,
                    });
                } else {
                    self.stats.corrupted_shards += 1;
                    available_shards.push(VerifiedShard {
                        index: shard_idx,
                        data: shard_data,
                        expected_crc: shard_header.crc,
                        crc_valid: false,
                    });
                }
            }
        }

        if let Err(err) = crate::erasure_scan::normalize_data_lengths(
            &mut data_lengths,
            stripe_lengths.as_deref(),
            &mut max_len,
        ) {
            self.geometry.finish();
            self.stats.blocks_failed += 1;
            return Some(Err(err));
        }

        if max_len == 0 {
            self.geometry.finish();
            self.stats.blocks_failed += 1;
            return Some(Err(EraError::ErasureError(format!(
                "No readable shard lengths for stripe {}",
                self.current_stripe_index
            ))));
        }

        // Shard data must be even-aligned for RS recovery.
        // even_aligned_shard_size uses is_multiple_of(2) to decide padding.
        let shard_size = crate::erasure_scan::even_aligned_shard_size(max_len);
        let total_shards = data_shards + parity_shards;
        let mut shard_array: Vec<Option<Vec<u8>>> = vec![None; total_shards];
        let crc_failed_count =
            available_shards.iter().filter(|s| !s.crc_valid).count() + corrupted_header_or_io;
        for shard in available_shards.iter() {
            // Only use CRC-valid shards for RS recovery
            if shard.crc_valid {
                shard_array[shard.index] = Some(shard.data.to_vec());
            }
        }

        let coder = match ErasureConfig::new(data_shards, parity_shards).and_then(ErasureCoder::new)
        {
            Ok(c) => c,
            Err(e) => {
                self.pending_blocks.push_back(Err(e));
                return self.pending_blocks.pop_front();
            }
        };

        let recovered = match coder.recover_data_shards(&shard_array, shard_size) {
            Ok(data) => data,
            Err(e) => {
                let msg = e.to_string();
                for _ in 0..data_shards {
                    self.pending_blocks
                        .push_back(Err(EraError::ErasureError(msg.clone())));
                    self.stats.blocks_failed += 1;
                }
                self.current_stripe_index += 1;
                return self.pending_blocks.pop_front();
            }
        };

        for (i, shard_data) in recovered.into_iter().enumerate().take(data_shards) {
            let block_index = (self.current_stripe_index * data_shards + i) as u32;
            let volume_index = match self
                .geometry
                .volume_sequence(i, self.current_stripe_index as u64)
            {
                Ok(volume_index) => volume_index as u32,
                Err(e) => {
                    self.pending_blocks.push_back(Err(e));
                    self.stats.blocks_failed += 1;
                    continue;
                }
            };
            let build_candidate_lengths = |data: &[u8]| {
                // Heuristic for recovered data-shard length:
                // 1) Prefer explicit per-shard lengths (from headers) when available.
                // 2) Otherwise, reuse observed lengths from other data shards in stripe.
                // 3) Fall back to trimmed length after removing trailing zero padding,
                //    assuming RS-recovered shards may retain zeroed tail bytes.
                // 4) Finally try full shard_size as a conservative fallback.
                let mut candidate_lengths: Vec<usize> = Vec::new();
                let mut trimmed_len = data.len();

                if let Some(len) = data_lengths[i] {
                    candidate_lengths.push(len as usize);
                } else {
                    for len in data_lengths.iter().flatten() {
                        candidate_lengths.push(*len as usize);
                    }

                    while trimmed_len > 0 && data[trimmed_len - 1] == 0 {
                        trimmed_len -= 1;
                    }
                    if trimmed_len > 0 {
                        candidate_lengths.push(trimmed_len);
                    }

                    if shard_size > 0 && shard_size <= data.len() {
                        candidate_lengths.push(shard_size);
                    }
                }

                candidate_lengths.sort_unstable_by(|a, b| b.cmp(a));
                candidate_lengths.dedup();
                candidate_lengths
            };

            let mut decoded = None;
            let mut last_err = None;

            let mut attempt_decode = |data: &[u8]| -> Option<ChunkVec> {
                let candidate_lengths = build_candidate_lengths(data);
                let candidate_count = candidate_lengths.len();
                for original_len in candidate_lengths.iter().copied() {
                    if original_len == 0 || original_len > data.len() {
                        continue;
                    }

                    let trimmed = &data[..original_len];

                    let encrypted_block = era_common::EncryptedMacroBlock {
                        block_id: BlockId::new(block_index as u64),
                        data: Bytes::copy_from_slice(trimmed),
                        original_size: original_len as u32,
                        compressed_size: original_len as u32,
                        chunk_count: 0,
                    };

                    match self
                        .unpacker
                        .extract_all_chunks(&encrypted_block, volume_index)
                    {
                        Ok(chunks) => {
                            return Some(chunks);
                        }
                        Err(e) => {
                            last_err.get_or_insert(e);
                        }
                    }
                }
                tracing::warn!(
                    "No valid candidate length found after scanning {} candidates",
                    candidate_count
                );
                None
            };

            let mut recovered_from_parity = false;
            if let Some(chunks) = attempt_decode(&shard_data) {
                decoded = Some(chunks);
            }

            if decoded.is_none() && parity_shards > 0 {
                let original = shard_array[i].take();
                let result = coder.recover_data_shards(&shard_array, shard_size);
                shard_array[i] = original;
                if let Ok(alt_recovered) = result {
                    if let Some(chunks) = attempt_decode(&alt_recovered[i]) {
                        decoded = Some(chunks);
                        recovered_from_parity = true;
                        self.stats.corrupted_shards += 1;
                    }
                }
            }

            let mut trimmed_len = shard_data.len();
            while trimmed_len > 0 && shard_data[trimmed_len - 1] == 0 {
                trimmed_len -= 1;
            }

            let candidate_lengths = build_candidate_lengths(&shard_data);

            if decoded.is_none() && data_lengths[i].is_none() && trimmed_len < shard_size {
                let padding = shard_size.saturating_sub(trimmed_len);
                let step = if padding > MAX_PROBE_ATTEMPTS {
                    (padding / MAX_PROBE_ATTEMPTS).max(1)
                } else {
                    1
                };

                let mut probe_len = shard_size;
                let mut probe_attempts = 0usize;
                let mut warned_halfway = false;
                while probe_len >= trimmed_len {
                    if !candidate_lengths.contains(&probe_len)
                        && probe_len <= shard_data.len()
                        && probe_len > 0
                    {
                        probe_attempts += 1;
                        if !warned_halfway && probe_attempts > (MAX_PROBE_ATTEMPTS / 2) {
                            tracing::warn!(
                                "Virtual striping probing crossed half limit ({} / {}) for block {}",
                                probe_attempts,
                                MAX_PROBE_ATTEMPTS,
                                block_index
                            );
                            warned_halfway = true;
                        }
                        if probe_attempts > MAX_PROBE_ATTEMPTS {
                            last_err.get_or_insert(EraError::ErasureError(format!(
                                "Virtual striping probe limit exceeded for block {} ({} > {})",
                                block_index, probe_attempts, MAX_PROBE_ATTEMPTS
                            )));
                            break;
                        }

                        let data = &shard_data[..probe_len];

                        let encrypted_block = era_common::EncryptedMacroBlock {
                            block_id: BlockId::new(block_index as u64),
                            data: Bytes::copy_from_slice(data),
                            original_size: probe_len as u32,
                            compressed_size: probe_len as u32,
                            chunk_count: 0,
                        };

                        match self
                            .unpacker
                            .extract_all_chunks(&encrypted_block, volume_index)
                        {
                            Ok(chunks) => {
                                decoded = Some(chunks);
                                break;
                            }
                            Err(e) => {
                                last_err.get_or_insert(e);
                            }
                        }
                    }

                    if probe_len < step {
                        break;
                    }
                    probe_len = probe_len.saturating_sub(step);
                }
            }

            match decoded {
                Some(chunks) => {
                    self.stats.blocks_read += 1;
                    self.pending_blocks.push_back(Ok(DecodedBlock {
                        block_index,
                        chunks,
                        corrupted_shards: crc_failed_count + usize::from(recovered_from_parity),
                    }));
                }
                None => {
                    self.stats.blocks_failed += 1;
                    self.pending_blocks
                        .push_back(Err(last_err.unwrap_or_else(|| {
                            EraError::ErasureError("Missing data shard length".into())
                        })));
                }
            }
        }

        self.current_stripe_index += 1;
        self.pending_blocks.pop_front()
    }

    fn has_more(&self) -> bool {
        !self.pending_blocks.is_empty() || self.geometry.has_generation()
    }

    fn stats(&self) -> &BlockIterStats {
        &self.stats
    }
}

#[cfg(test)]
mod multi_volume_session_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use era_codec::NoCompressor;
    use era_crypto::DerivedKey;
    use era_storage::LocalStorageBackend;
    use era_volume::{
        AccessPolicy, EncryptedVolumeKey, KeyWrapAlgorithm, RecipientSlot, RecipientType,
        SuperHeader, VolumeReader, VolumeWriter,
    };
    use std::path::Path;
    use tempfile::TempDir;

    #[test]
    fn test_block_iter_stats_default() {
        let stats = BlockIterStats::default();
        assert_eq!(stats.blocks_read, 0);
        assert_eq!(stats.blocks_failed, 0);
        assert_eq!(stats.corrupted_shards, 0);
    }

    fn test_header(sequence: u16, total_volumes: u16) -> SuperHeader {
        let mut header = SuperHeader::new(
            era_common::ArchiveId::new(),
            vec![RecipientSlot::new(
                RecipientType::Argon2idPassword,
                Some([0x12; 8]),
                vec![0xAB; 16],
                vec![0xCD; 48],
            )],
            era_common::ArchiveConfig::default(),
            [0u8; 16],
            EncryptedVolumeKey::new(
                KeyWrapAlgorithm::XChaCha20Poly1305,
                [0u8; 24],
                vec![0u8; 48],
            ),
            AccessPolicy::AnyOfN,
        )
        .unwrap();
        header.set_volume_sequence(sequence);
        header.set_total_volumes(total_volumes);
        header
    }

    async fn create_empty_volume_reader(
        temp_dir: &TempDir,
        file_name: &str,
        sequence: u16,
        total_volumes: u16,
    ) -> VolumeReader<era_storage::LocalStorageReader> {
        let backend = LocalStorageBackend::new(temp_dir.path());
        let writer = VolumeWriter::create(
            &backend,
            Path::new(file_name),
            test_header(sequence, total_volumes),
        )
        .await
        .unwrap();
        writer.finalize().await.unwrap();
        VolumeReader::open(&backend, Path::new(file_name))
            .await
            .unwrap()
    }

    async fn create_volume_reader_with_data_block(
        temp_dir: &TempDir,
        file_name: &str,
        sequence: u16,
        total_volumes: u16,
    ) -> (VolumeReader<era_storage::LocalStorageReader>, BlockLocation) {
        let backend = LocalStorageBackend::new(temp_dir.path());
        let mut writer = VolumeWriter::create(
            &backend,
            Path::new(file_name),
            test_header(sequence, total_volumes),
        )
        .await
        .unwrap();

        let block = era_common::EncryptedMacroBlock {
            block_id: BlockId::new(0),
            data: Bytes::from_static(b"unencrypted test payload"),
            original_size: 24,
            compressed_size: 24,
            chunk_count: 1,
        };
        let location = writer
            .write_canonical_block(&block, BlockType::Data)
            .await
            .unwrap();
        writer.finalize().await.unwrap();

        let reader = VolumeReader::open(&backend, Path::new(file_name))
            .await
            .unwrap();
        (reader, location)
    }

    #[tokio::test]
    async fn test_standard_iterator_returns_none_past_committed_horizon() {
        let temp_dir = TempDir::new().unwrap();
        let (reader, location) =
            create_volume_reader_with_data_block(&temp_dir, "horizon.era", 0, 1).await;
        let unpacker = MacroBlockUnpacker::new(
            DerivedKey::from_bytes([0x66; 32]).unwrap(),
            [0x77; 16],
            [0x88; 16],
            1,
            0,
            Box::new(NoCompressor),
        );
        let full_block_end = location.physical_offset
            + BlockHeader::SIZE as u64
            + u64::from(location.encrypted_size);
        let committed_end = full_block_end - 1;

        let mut iter = StandardBlockIterator::new(&reader, &unpacker, Some(vec![committed_end]));
        let result = iter.next_block().await;

        assert!(
            result.is_none(),
            "iterator should return None when block extends past committed horizon"
        );
    }

    #[tokio::test]
    async fn test_erasure_iterator_accepts_sparse_original_indices() {
        let temp_dir = TempDir::new().unwrap();
        let volume_readers = vec![
            create_empty_volume_reader(&temp_dir, "sparse.era", 0, 3).await,
            create_empty_volume_reader(&temp_dir, "sparse.era.002", 2, 3).await,
        ];
        let unpacker = ErasureBlockUnpacker::new(
            DerivedKey::from_bytes([0x44; 32]).unwrap(),
            [0x11; 16],
            [0x22; 16],
            1,
            0,
            Box::new(NoCompressor),
        );

        let iter =
            ErasureBlockIterator::new(&volume_readers, &[0, 2], &unpacker, 2, 1, None).unwrap();

        assert_eq!(iter.original_volume_count, 3);
        assert_eq!(iter.vol_index_map, vec![Some(0), None, Some(1)]);
    }

    #[tokio::test]
    async fn test_erasure_iterator_rejects_duplicate_original_indices() {
        let temp_dir = TempDir::new().unwrap();
        let volume_readers = vec![
            create_empty_volume_reader(&temp_dir, "dup.era", 0, 2).await,
            create_empty_volume_reader(&temp_dir, "dup.era.001", 1, 2).await,
        ];
        let unpacker = ErasureBlockUnpacker::new(
            DerivedKey::from_bytes([0x55; 32]).unwrap(),
            [0x33; 16],
            [0x44; 16],
            1,
            0,
            Box::new(NoCompressor),
        );

        let err = ErasureBlockIterator::new(&volume_readers, &[0, 0], &unpacker, 2, 1, None)
            .err()
            .expect("duplicate indices must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("duplicate index 0"),
            "expected duplicate-index rejection, got: {msg}"
        );
    }

    #[tokio::test]
    async fn test_erasure_iterator_returns_shard_too_large_on_oversized_shard() {
        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());
        let file_name = "oversized_shard.era";
        let mut writer = VolumeWriter::create(&backend, Path::new(file_name), test_header(0, 1))
            .await
            .unwrap();

        writer.write_raw(&64u32.to_le_bytes()).await.unwrap();
        let oversized_len = MAX_SHARD_SIZE + 1;
        let shard_header = era_common::ShardHeader::new(oversized_len, 0);
        writer.write_raw(&shard_header.to_bytes()).await.unwrap();
        writer.finalize().await.unwrap();

        let reader = VolumeReader::open(&backend, Path::new(file_name))
            .await
            .unwrap();
        let volume_readers = vec![reader];
        let unpacker = ErasureBlockUnpacker::new(
            DerivedKey::from_bytes([0x44; 32]).unwrap(),
            [0x11; 16],
            [0x22; 16],
            1,
            0,
            Box::new(NoCompressor),
        );

        let mut iter =
            ErasureBlockIterator::new(&volume_readers, &[0], &unpacker, 1, 1, None).unwrap();
        match iter.next_block().await {
            Some(Err(EraError::ShardTooLarge { size, max_size })) => {
                assert_eq!(size, oversized_len as usize);
                assert_eq!(max_size, MAX_SHARD_SIZE as usize);
            }
            other => panic!("expected Err(ShardTooLarge), got: {other:?}"),
        }
    }

    struct FaultInjectReader {
        inner: era_storage::MemoryStorageReader,
        data_start: u64,
        fail_data_reads: bool,
        short_len: Option<usize>,
    }

    #[async_trait::async_trait]
    impl era_storage::StorageReader for FaultInjectReader {
        async fn read_at(&self, offset: u64, len: usize) -> Result<Bytes> {
            if offset == self.data_start {
                if self.fail_data_reads {
                    return Err(EraError::Io(std::io::Error::other("injected read error")));
                }
                if let Some(n) = self.short_len {
                    let bytes = self.inner.read_at(offset, n.min(len)).await?;
                    return Ok(bytes);
                }
            }
            self.inner.read_at(offset, len).await
        }

        async fn read_all_from(&self, offset: u64) -> Result<Bytes> {
            self.inner.read_all_from(offset).await
        }

        fn size(&self) -> u64 {
            self.inner.size()
        }
    }

    struct FaultInjectBackend {
        inner: era_storage::MemoryStorageBackend,
        fail_data_reads: bool,
        short_len: Option<usize>,
    }

    #[allow(clippy::double_must_use)]
    #[async_trait::async_trait]
    impl era_storage::StorageBackend for FaultInjectBackend {
        type Writer = era_storage::MemoryStorageWriter;
        type Reader = FaultInjectReader;

        async fn create(&self, path: &Path) -> Result<Self::Writer> {
            self.inner.create(path).await
        }

        async fn create_exclusive(&self, path: &Path) -> Result<Self::Writer> {
            self.inner.create_exclusive(path).await
        }

        async fn rename_replace(&self, from: &Path, to: &Path) -> Result<()> {
            self.inner.rename_replace(from, to).await
        }

        async fn create_staged_replace(&self, target: &Path) -> Result<Self::Writer> {
            self.inner.create_staged_replace(target).await
        }

        async fn open_append(&self, path: &Path) -> Result<Self::Writer> {
            self.inner.open_append(path).await
        }

        async fn open_read(&self, path: &Path) -> Result<Self::Reader> {
            Ok(FaultInjectReader {
                inner: self.inner.open_read(path).await?,
                data_start: era_volume::DATA_REGION_START,
                fail_data_reads: self.fail_data_reads,
                short_len: self.short_len,
            })
        }

        async fn exists(&self, path: &Path) -> bool {
            self.inner.exists(path).await
        }

        async fn delete(&self, path: &Path) -> Result<()> {
            self.inner.delete(path).await
        }

        async fn stat(&self, path: &Path) -> Result<era_storage::StorageMetadata> {
            self.inner.stat(path).await
        }
    }

    #[tokio::test]
    async fn r4_h12_block_iterators_terminate_on_partial_read_and_io_error() {
        for (fail_data_reads, short_len) in [(false, Some(2)), (true, None)] {
            let mem = era_storage::MemoryStorageBackend::new();
            let mut writer = VolumeWriter::create(&mem, Path::new("v.era"), test_header(0, 1))
                .await
                .unwrap();
            let block = era_common::EncryptedMacroBlock {
                block_id: BlockId::new(0),
                data: Bytes::from_static(b"payload-for-partial-read-loop-test"),
                original_size: 34,
                compressed_size: 34,
                chunk_count: 1,
            };
            writer
                .write_canonical_block(&block, BlockType::Data)
                .await
                .unwrap();
            writer.finalize().await.unwrap();

            let backend = FaultInjectBackend {
                inner: mem,
                fail_data_reads,
                short_len,
            };
            let reader = VolumeReader::open(&backend, Path::new("v.era"))
                .await
                .unwrap();
            let unpacker = MacroBlockUnpacker::new(
                DerivedKey::from_bytes([0x66; 32]).unwrap(),
                [0x77; 16],
                [0x88; 16],
                1,
                0,
                Box::new(NoCompressor),
            );
            let er_unpacker = ErasureBlockUnpacker::new(
                DerivedKey::from_bytes([0x66; 32]).unwrap(),
                [0x77; 16],
                [0x88; 16],
                1,
                0,
                Box::new(NoCompressor),
            );
            let session = KeySession::from_master_key(&[0x11; 32]).unwrap();
            let (vk, _) = session.generate_and_wrap_volume_key().unwrap();

            let readers_vec = [reader];

            // 1. StandardBlockIterator
            {
                let mut iter = StandardBlockIterator::new(&readers_vec[0], &unpacker, None);
                assert!(matches!(iter.next_block().await, Some(Err(_))));
                assert!(
                    iter.next_block().await.is_none(),
                    "R4-H12: StandardBlockIterator must terminate after header read error/short read"
                );
            }
            // 2. ErasureBlockIterator
            {
                let mut iter =
                    ErasureBlockIterator::new(&readers_vec, &[0], &er_unpacker, 1, 1, None)
                        .unwrap();
                assert!(matches!(iter.next_block().await, Some(Err(_))));
                assert!(
                    iter.next_block().await.is_none(),
                    "R4-H12: ErasureBlockIterator must terminate after header read error/short read"
                );
            }
            // 3. SessionBlockIterator
            {
                let mut iter = SessionBlockIterator::new(
                    &readers_vec[0],
                    &session,
                    &vk,
                    [0x77; 16],
                    [0x88; 16],
                    0,
                    Box::new(NoCompressor),
                    None,
                );
                assert!(matches!(iter.next_block().await, Some(Err(_))));
                assert!(
                    iter.next_block().await.is_none(),
                    "R4-H12: SessionBlockIterator must terminate after header read error/short read"
                );
            }
            // 4. MultiVolumeSessionBlockIterator
            {
                let mut iter = MultiVolumeSessionBlockIterator::new(
                    &readers_vec,
                    &session,
                    &vk,
                    [0x77; 16],
                    [0x88; 16],
                    0,
                    Box::new(NoCompressor),
                    None,
                );
                assert!(matches!(iter.next_block().await, Some(Err(_))));
                assert!(
                    iter.next_block().await.is_none(),
                    "R4-H12: MultiVolumeSessionBlockIterator must terminate after header read error/short read"
                );
            }
        }
    }

    #[tokio::test]
    async fn r5_m19_erasure_iterators_reject_zero_params_and_terminate_on_errors() {
        use era_common::{ArchiveConfig, ArchiveId, CompressionAlgorithm};
        use era_storage::MemoryStorageBackend;

        let backend = MemoryStorageBackend::new();
        let mut cfg = ArchiveConfig::default();
        cfg.compression.algorithm = CompressionAlgorithm::None;
        let session = KeySession::from_master_key(&[0x22; 32]).unwrap();
        let (vk, wrapped) = session.generate_and_wrap_volume_key().unwrap();
        let mut header = SuperHeader::new(
            ArchiveId::new(),
            vec![RecipientSlot::new(
                RecipientType::Argon2idPassword,
                None,
                vec![0u8; 16],
                vec![0u8; 48],
            )],
            cfg,
            [0x33; 16],
            EncryptedVolumeKey::new(
                era_volume::KeyWrapAlgorithm::XChaCha20Poly1305,
                wrapped.nonce,
                wrapped.ciphertext,
            ),
            AccessPolicy::AnyOfN,
        )
        .unwrap();
        header.set_total_volumes(3);

        let mut readers = Vec::new();
        for seq in 0..3u16 {
            header.set_volume_sequence(seq);
            let name = if seq == 0 {
                "m19.era".to_string()
            } else {
                format!("m19.era.{seq:03}")
            };
            let mut w = VolumeWriter::create(&backend, Path::new(&name), header.clone())
                .await
                .unwrap();
            if seq == 0 {
                w.write_raw(&[0xAA, 0xBB]).await.unwrap();
            } else {
                w.write_raw(&[0xAA; 32]).await.unwrap();
            }
            w.finalize().await.unwrap();
            readers.push(
                VolumeReader::open(&backend, Path::new(&name))
                    .await
                    .unwrap(),
            );
        }

        let er_unpacker = ErasureBlockUnpacker::new(
            DerivedKey::from_bytes([0x66; 32]).unwrap(),
            [0x33; 16],
            [0x44; 16],
            2,
            1,
            Box::new(NoCompressor),
        );
        let err_zero = ErasureBlockIterator::new(&readers[..1], &[0], &er_unpacker, 0, 0, None)
            .err()
            .expect("R5-M19: ErasureBlockIterator::new(0, 0) must return InvalidConfig");
        assert!(
            matches!(err_zero, EraError::InvalidConfig(_)),
            "{err_zero:?}"
        );

        let sess_err_zero = SessionErasureBlockIterator::new(SessionErasureBlockIteratorArgs {
            volume_readers: &readers[..1],
            volume_indices: &[0],
            original_volume_count: 1,
            session: &session,
            volume_key: &vk,
            nonce_context: [0x33; 16],
            archive_id: [0x44; 16],
            epoch_id: 0,
            compressor: Box::new(NoCompressor),
            data_shards: 0,
            parity_shards: 0,
            distribution_strategy: era_common::MatrixDistributionStrategy::RotatingOffset,
            committed_ends: None,
        })
        .err()
        .expect("R5-M19: SessionErasureBlockIterator::new(0, 0) must return InvalidConfig");
        assert!(
            matches!(sess_err_zero, EraError::InvalidConfig(_)),
            "{sess_err_zero:?}"
        );

        // ErasureBlockIterator with parity_shards=1 must terminate after vol0 partial header error.
        let mut iter =
            ErasureBlockIterator::new(&readers, &[0, 1, 2], &er_unpacker, 2, 1, None).unwrap();
        assert!(matches!(iter.next_block().await, Some(Err(_))));
        assert!(
            iter.next_block().await.is_none(),
            "R5-M19: ErasureBlockIterator(parity >= 1) must return None after vol0 partial read error"
        );

        // check_commit_or_end! / check_commit_or_next_volume! with missing committed_ends entry
        // must emit Err once and terminate (None) on the next call.
        let unpacker = MacroBlockUnpacker::new(
            DerivedKey::from_bytes([0x66; 32]).unwrap(),
            [0x33; 16],
            [0x44; 16],
            1,
            0,
            Box::new(NoCompressor),
        );
        let empty_ends: [u64; 0] = [];
        let mut std_iter =
            StandardBlockIterator::new(&readers[1], &unpacker, Some(empty_ends.to_vec()));
        assert!(matches!(std_iter.next_block().await, Some(Err(_))));
        assert!(
            std_iter.next_block().await.is_none(),
            "R5-M19: check_commit_or_end! error must terminate StandardBlockIterator"
        );

        let mut mv_iter = MultiVolumeSessionBlockIterator::new(
            &readers[1..2],
            &session,
            &vk,
            [0x33; 16],
            [0x44; 16],
            0,
            Box::new(NoCompressor),
            Some(empty_ends.to_vec()),
        );
        assert!(matches!(mv_iter.next_block().await, Some(Err(_))));
        assert!(
            mv_iter.next_block().await.is_none(),
            "R5-M19: check_commit_or_next_volume! error must terminate MultiVolumeSessionBlockIterator"
        );
    }
}
