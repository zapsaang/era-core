//! Checkpoint-aware retained-data boundaries for single-volume append.

use era_common::{compute_shard_crc, BlockHeader, BlockId, BlockType, EraError, Result};
use era_crypto::{KeySession, VolumeKey};
use era_volume::{Footer, SuperHeader, VolumeReader, DATA_REGION_START};

pub(crate) struct RetainedVolume<'a> {
    pub reader: &'a VolumeReader<era_storage::LocalStorageReader>,
    pub footer: &'a Footer,
    pub manifest_committed_end: Option<u64>,
}

pub(crate) struct RetainedDataRegion {
    pub end: u64,
    pub block_count: u32,
    pub block_spans: Vec<(u64, u32)>,
    /// Offset of an authenticated legacy terminal checkpoint included in the manifest horizon.
    /// The caller must authenticate it before truncating to `end`.
    pub legacy_terminal_checkpoint_offset: Option<u64>,
    /// End offset of committed pre-checkpoint data (used to gate index restoration on resume).
    pub checkpoint_horizon: u64,
    /// Number of additional checkpoint blocks scanned past `footer.data_end_offset()`.
    pub extra_checkpoint_blocks: u64,
}

pub(crate) fn extend_data_ends_for_rotation(
    data_ends: &[u64],
    active_width: usize,
) -> Result<Vec<u64>> {
    let rotated_len = data_ends
        .len()
        .checked_add(active_width)
        .ok_or_else(|| EraError::Other("manifest volume count overflow".into()))?;
    let mut rotated = data_ends.to_vec();
    rotated.resize(rotated_len, DATA_REGION_START);
    Ok(rotated)
}

pub(crate) async fn scan_retained_data_region(
    volume: RetainedVolume<'_>,
) -> Result<RetainedDataRegion> {
    const MAX_SCAN_BLOCK_SIZE: u32 = 64 * 1024 * 1024;

    let start = DATA_REGION_START;
    let data_end_offset = volume.footer.data_end_offset();
    let bound = match volume.manifest_committed_end {
        Some(end) => {
            if end < start || end > data_end_offset {
                return Err(EraError::IntegrityError(format!(
                    "Manifest committed end {end} out of bounds [{start}..={data_end_offset}]"
                )));
            }
            end
        }
        None => data_end_offset,
    };

    let mut offset = start;
    let mut block_count = 0u32;
    let mut block_spans = Vec::new();
    let mut legacy_terminal_checkpoint_offset = None;
    while offset < bound {
        if offset + BlockHeader::SIZE as u64 > bound {
            return Err(EraError::CorruptedHeader(format!(
                "Truncated BlockHeader at offset {offset} before retained boundary {bound}"
            )));
        }
        let header_bytes = volume.reader.read_raw(offset, BlockHeader::SIZE).await?;
        let header = BlockHeader::from_bytes(&header_bytes).ok_or_else(|| {
            EraError::CorruptedHeader(format!("Invalid BlockHeader at offset {offset}"))
        })?;
        if header.length == 0 || header.length > MAX_SCAN_BLOCK_SIZE {
            return Err(EraError::CorruptedHeader(format!(
                "Invalid BlockHeader length {} at offset {offset}",
                header.length
            )));
        }
        let next_offset = offset + BlockHeader::SIZE as u64 + u64::from(header.length);
        if next_offset > bound {
            return Err(EraError::CorruptedHeader(format!(
                "Block at offset {offset} extends past retained boundary {bound}"
            )));
        }

        match header.block_type {
            BlockType::Data => {
                block_spans.push((offset, header.length));
                block_count = block_count
                    .checked_add(1)
                    .ok_or_else(|| EraError::InvalidFormat("data block count overflow".into()))?;
                offset = next_offset;
            }
            kind @ (BlockType::IndexPage
            | BlockType::IndexManifest
            | BlockType::Catalog
            | BlockType::LsmManifest
            | BlockType::Checkpoint
            | BlockType::Manifest
            | BlockType::Reserved) => {
                let legacy_end = volume.manifest_committed_end.is_some()
                    && kind == BlockType::Checkpoint
                    && (offset == volume.footer.last_checkpoint_offset()
                        || volume.footer.last_checkpoint_offset() == 0)
                    && next_offset == bound;
                if legacy_end {
                    legacy_terminal_checkpoint_offset = Some(offset);
                    break;
                }
                if volume.manifest_committed_end.is_some()
                    && kind == BlockType::Checkpoint
                    && next_offset < bound
                {
                    offset = next_offset;
                    continue;
                }
                if volume.manifest_committed_end.is_none() {
                    break;
                }
                return Err(EraError::IntegrityError(format!(
                    "Unexpected non-Data block {kind:?} inside committed data region at offset {offset}"
                )));
            }
        }
    }

    Ok(RetainedDataRegion {
        end: offset,
        block_count,
        block_spans,
        legacy_terminal_checkpoint_offset,
        checkpoint_horizon: offset,
        extra_checkpoint_blocks: 0,
    })
}

/// Scan an interrupted checkpointed create-mode volume across BOTH committed blocks
/// and any complete, AEAD-authenticated post-checkpoint `Data`/`Checkpoint` blocks up to EOF,
/// preventing deterministic XChaCha20-Poly1305 `(Key, Nonce)` reuse across crash+resume.
pub(crate) async fn scan_retained_create_resume_region(
    reader: &VolumeReader<era_storage::LocalStorageReader>,
    footer: &Footer,
    session: &KeySession,
    volume_key: &VolumeKey,
    header: &SuperHeader,
) -> Result<RetainedDataRegion> {
    const MAX_SCAN_BLOCK_SIZE: u32 = 64 * 1024 * 1024;

    let start = DATA_REGION_START;
    let file_size = reader.size();
    let scan_end = if footer.backup_header_offset() >= start {
        footer.backup_header_offset().min(file_size)
    } else {
        file_size
    };
    let footer_bound = footer
        .data_end_offset()
        .max(footer.last_checkpoint_offset());
    if footer_bound < start || footer_bound > scan_end {
        return Err(EraError::CorruptedHeader(format!(
            "Create-resume checkpoint boundary {footer_bound} out of bounds [{start}..={scan_end}]"
        )));
    }

    let checkpoint_horizon = if footer.last_checkpoint_offset() > 0 {
        footer.last_checkpoint_offset()
    } else {
        footer_bound
    };
    let archive_id = *header.archive_id().0.as_bytes();
    let salt = *header.salt();
    let epoch_id = header.epoch_id();
    let volume_sequence = u32::from(header.volume_sequence());

    let mut offset = start;
    let mut block_count = 0u32;
    let mut block_spans = Vec::new();
    let mut extra_checkpoint_blocks = 0u64;

    while offset < scan_end {
        let in_committed_prefix = offset < footer_bound;
        let step_bound = if in_committed_prefix {
            footer_bound
        } else {
            scan_end
        };
        let remaining = step_bound - offset;

        if !in_committed_prefix && footer.backup_header_offset() >= start {
            // For fixed-size padded volumes, clean zero padding terminates the written log.
            let probe = reader
                .read_raw(offset, remaining.min(4096) as usize)
                .await?;
            if probe.iter().all(|&b| b == 0) {
                let tail = reader.read_raw(offset, remaining as usize).await?;
                if tail.iter().all(|&b| b == 0) {
                    break;
                }
            }
        }

        if remaining < BlockHeader::SIZE as u64 {
            return Err(EraError::IntegrityError(format!(
                "Truncated BlockHeader ({remaining} bytes) at offset {offset} during create-resume scan"
            )));
        }
        let header_bytes = reader.read_raw(offset, BlockHeader::SIZE).await?;
        let block_hdr = BlockHeader::from_bytes(&header_bytes).ok_or_else(|| {
            EraError::IntegrityError(format!(
                "Invalid BlockHeader at offset {offset} during create-resume scan"
            ))
        })?;
        if block_hdr.length == 0 || block_hdr.length > MAX_SCAN_BLOCK_SIZE {
            return Err(EraError::IntegrityError(format!(
                "Invalid BlockHeader length {} at offset {offset} during create-resume scan",
                block_hdr.length
            )));
        }
        let next_offset = offset
            .checked_add(BlockHeader::SIZE as u64)
            .and_then(|o| o.checked_add(u64::from(block_hdr.length)))
            .ok_or_else(|| {
                EraError::IntegrityError("Create-resume block offset overflow".into())
            })?;
        if next_offset > step_bound {
            return Err(EraError::IntegrityError(format!(
                "Block at offset {offset} (end {next_offset}) extends past scan boundary {step_bound}"
            )));
        }

        if !in_committed_prefix {
            let payload = reader
                .read_raw(offset + BlockHeader::SIZE as u64, block_hdr.length as usize)
                .await?;
            if payload.len() != block_hdr.length as usize
                || compute_shard_crc(&payload) != block_hdr.crc
            {
                return Err(EraError::IntegrityError(format!(
                    "Post-checkpoint block CRC mismatch or truncation at offset {offset}"
                )));
            }
            if block_hdr.block_type == BlockType::Data {
                let block_id = BlockId::new(u64::from(block_count));
                let derived = session
                    .derive_block_key(volume_key, block_id.sequence(), &salt)?
                    .to_derived_key()?;
                let payload_clone = payload.clone();
                tokio::task::spawn_blocking(move || {
                    era_crypto::decrypt_with_context_for_type(
                        &derived,
                        &salt,
                        &archive_id,
                        epoch_id,
                        volume_sequence,
                        BlockType::Data,
                        block_id,
                        &payload_clone,
                    )
                })
                .await
                .map_err(|e| EraError::AsyncError(e.to_string()))??;
            }
        }

        match block_hdr.block_type {
            BlockType::Data => {
                block_spans.push((offset, block_hdr.length));
                block_count = block_count
                    .checked_add(1)
                    .ok_or_else(|| EraError::InvalidFormat("data block count overflow".into()))?;
            }
            BlockType::Checkpoint => {
                if !in_committed_prefix {
                    extra_checkpoint_blocks = extra_checkpoint_blocks.saturating_add(1);
                }
            }
            other => {
                return Err(EraError::IntegrityError(format!(
                    "Unexpected non-Data block {other:?} during create-resume scan at offset {offset}"
                )));
            }
        }
        offset = next_offset;
    }

    Ok(RetainedDataRegion {
        end: offset,
        block_count,
        block_spans,
        legacy_terminal_checkpoint_offset: None,
        checkpoint_horizon,
        extra_checkpoint_blocks,
    })
}
