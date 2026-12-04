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

const ZERO_SCAN_CHUNK_BYTES: u64 = 64 * 1024;

async fn is_all_zero_range<R: era_storage::StorageReader>(
    reader: &VolumeReader<R>,
    mut offset: u64,
    end: u64,
) -> Result<bool> {
    while offset < end {
        let to_read = usize::try_from((end - offset).min(ZERO_SCAN_CHUNK_BYTES)).map_err(|_| {
            EraError::InvalidFormat("zero-tail scan chunk size exceeds usize".into())
        })?;
        let chunk = reader.read_raw(offset, to_read).await?;
        if chunk.len() != to_read || !chunk.iter().all(|&b| b == 0) {
            return Ok(false);
        }
        offset += to_read as u64;
    }
    Ok(true)
}

/// Scan an interrupted checkpointed create-mode volume across BOTH committed blocks
/// and any complete, AEAD-authenticated post-checkpoint `Data`/`Checkpoint` blocks up to EOF,
/// preventing deterministic XChaCha20-Poly1305 `(Key, Nonce)` reuse across crash+resume.
pub(crate) async fn scan_retained_create_resume_region<R: era_storage::StorageReader>(
    reader: &VolumeReader<R>,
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
            // Stream in bounded 64 KiB chunks to avoid allocating up to max_volume_size at once.
            let probe_len = remaining.min(4096) as usize;
            let probe = reader.read_raw(offset, probe_len).await?;
            if probe.len() == probe_len
                && probe.iter().all(|&b| b == 0)
                && is_all_zero_range(reader, offset + probe_len as u64, step_bound).await?
            {
                break;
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

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use bytes::Bytes;
    use era_storage::{LocalStorageBackend, StorageBackend, StorageMetadata, StorageReader};
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct MaxReadTrackingReader<R> {
        inner: R,
        max_read_len: Arc<AtomicUsize>,
    }

    #[allow(clippy::double_must_use)]
    #[async_trait]
    impl<R: StorageReader + Sync> StorageReader for MaxReadTrackingReader<R> {
        async fn read_at(&self, offset: u64, len: usize) -> Result<Bytes> {
            self.max_read_len.fetch_max(len, Ordering::SeqCst);
            self.inner.read_at(offset, len).await
        }

        async fn read_all_from(&self, offset: u64) -> Result<Bytes> {
            self.inner.read_all_from(offset).await
        }

        fn size(&self) -> u64 {
            self.inner.size()
        }
    }

    struct MaxReadTrackingBackend {
        inner: LocalStorageBackend,
        max_read_len: Arc<AtomicUsize>,
    }

    #[allow(clippy::double_must_use)]
    #[async_trait]
    impl StorageBackend for MaxReadTrackingBackend {
        type Writer = <LocalStorageBackend as StorageBackend>::Writer;
        type Reader = MaxReadTrackingReader<<LocalStorageBackend as StorageBackend>::Reader>;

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
            Ok(MaxReadTrackingReader {
                inner: self.inner.open_read(path).await?,
                max_read_len: Arc::clone(&self.max_read_len),
            })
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
    }

    async fn build_padded_test_volume(
        dir: &Path,
        file_name: &str,
        zero_padding_bytes: u64,
        corrupt_tail_offset: Option<u64>,
    ) -> (KeySession, VolumeKey, SuperHeader, Footer) {
        let backend = LocalStorageBackend::new(dir);
        let master_key = [0x42u8; 32];
        let session = KeySession::from_master_key(&master_key).unwrap();
        let (volume_key, wrapped) = session.generate_and_wrap_volume_key().unwrap();
        let archive_id = era_common::ArchiveId::new();
        let nonce_context = [0x21u8; 16];
        let cfg = era_common::ArchiveConfig {
            erasure: None,
            ..Default::default()
        };
        let header = SuperHeader::new(
            archive_id,
            vec![era_volume::RecipientSlot::new(
                era_volume::RecipientType::Argon2idPassword,
                Some([0x11; 8]),
                vec![0xAA; 16],
                vec![0xBB; 48],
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

        let header_bytes = header.to_bytes().unwrap();
        let backup_offset = DATA_REGION_START + zero_padding_bytes;
        let footer = Footer::builder(DATA_REGION_START, 0, 1)
            .backup_header(backup_offset)
            .build();
        let footer_bytes = footer.to_bytes().unwrap();

        let total_len = backup_offset as usize + era_volume::HEADER_SIZE + era_volume::FOOTER_SIZE;
        let mut raw = vec![0u8; total_len];
        raw[..era_volume::HEADER_SIZE].copy_from_slice(&header_bytes);
        raw[era_volume::HEADER_SIZE..era_volume::HEADER_SIZE + era_volume::FOOTER_SIZE]
            .copy_from_slice(&footer_bytes);
        raw[backup_offset as usize..backup_offset as usize + era_volume::HEADER_SIZE]
            .copy_from_slice(&header_bytes);
        let end = raw.len();
        raw[end - era_volume::FOOTER_SIZE..].copy_from_slice(&footer_bytes);

        if let Some(rel) = corrupt_tail_offset {
            raw[DATA_REGION_START as usize + rel as usize] = 0x7E;
        }
        std::fs::write(dir.join(file_name), &raw).unwrap();
        let _ = backend;
        (session, volume_key, header, footer)
    }

    #[tokio::test]
    async fn r2_f04_zero_padding_scan_streams_in_bounded_chunks_and_detects_late_corruption() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let (session, volume_key, header, footer) =
            build_padded_test_volume(temp_dir.path(), "padded.era", 256 * 1024, None).await;
        let max_read_len = Arc::new(AtomicUsize::new(0));
        let tracking = MaxReadTrackingBackend {
            inner: LocalStorageBackend::new(temp_dir.path()),
            max_read_len: Arc::clone(&max_read_len),
        };
        let reader = VolumeReader::open(&tracking, Path::new("padded.era"))
            .await
            .unwrap();

        let retained =
            scan_retained_create_resume_region(&reader, &footer, &session, &volume_key, &header)
                .await
                .expect("clean zero-padded volume should terminate cleanly");
        assert_eq!(retained.end, DATA_REGION_START);
        assert!(
            max_read_len.load(Ordering::SeqCst) <= 64 * 1024,
            "R2-F04: zero-padding scan must bound each read_raw call to <= 64 KiB, observed {} bytes",
            max_read_len.load(Ordering::SeqCst)
        );

        let (_s2, _vk2, _h2, footer2) = build_padded_test_volume(
            temp_dir.path(),
            "late_corrupt.era",
            256 * 1024,
            Some(96 * 1024),
        )
        .await;
        let reader2 = VolumeReader::open(&tracking, Path::new("late_corrupt.era"))
            .await
            .unwrap();
        let err =
            scan_retained_create_resume_region(&reader2, &footer2, &session, &volume_key, &header)
                .await
                .err()
                .expect("non-zero byte at +96 KiB past 4 KiB probe must fail validation");
        assert!(matches!(err, EraError::IntegrityError(_)), "got: {err:?}");
    }
}
