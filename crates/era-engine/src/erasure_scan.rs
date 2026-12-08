use bytes::Bytes;
use era_common::{ArchiveConfig, EraError, MatrixDistributionStrategy, Result, ShardHeader};
use era_volume::{DistributionCalculator, VolumeReader};

pub(crate) struct MatrixScanGeometry {
    width: usize,
    strategy: MatrixDistributionStrategy,
    readers_by_sequence: Vec<Option<usize>>,
    generation_start: usize,
}

impl MatrixScanGeometry {
    pub(crate) fn new(
        config: &ArchiveConfig,
        expected_volumes: usize,
        sequences: &[usize],
        strategy: MatrixDistributionStrategy,
    ) -> Result<Self> {
        let mut volume_count = expected_volumes;
        for &sequence in sequences {
            if sequence > usize::from(u16::MAX) {
                return Err(EraError::InvalidFormat(
                    "Volume sequence exceeds u16".into(),
                ));
            }
            volume_count = volume_count.max(sequence + 1);
        }
        if volume_count > usize::from(u16::MAX) + 1 {
            return Err(EraError::InvalidFormat(
                "Volume count exceeds sequence range".into(),
            ));
        }

        let target = config.distribution.target_volumes;
        let width = if target == 0 {
            config.erasure.map_or(1, |ec| ec.total_shards())
        } else {
            target
        };
        // Legacy single-generation headers advertised K+M even for a narrower pool.
        let width = if expected_volumes > 0 {
            width.min(volume_count)
        } else {
            width
        };
        if width == 0 || width > usize::from(u16::MAX) {
            return Err(EraError::InvalidFormat(
                "Invalid EC generation width".into(),
            ));
        }

        let mut readers_by_sequence = vec![None; volume_count];
        for (reader_idx, &sequence) in sequences.iter().enumerate() {
            if readers_by_sequence[sequence].replace(reader_idx).is_some() {
                return Err(EraError::InvalidFormat(format!(
                    "Duplicate volume sequence {sequence}"
                )));
            }
        }
        Ok(Self {
            width,
            strategy,
            readers_by_sequence,
            generation_start: 0,
        })
    }

    pub(crate) fn generation_width(&self) -> usize {
        self.width
    }

    pub(crate) fn advance_to_data(&mut self, offsets: &[u64], ends: &[u64]) -> Result<bool> {
        while self.generation_start < self.readers_by_sequence.len() {
            let end = (self.generation_start + self.width).min(self.readers_by_sequence.len());
            let mut readers = self.readers_by_sequence[self.generation_start..end]
                .iter()
                .flatten();
            let Some(&first) = readers.next() else {
                // The global stripe number after a wholly missing generation is unknowable.
                let generation = self.generation_start / self.width;
                self.finish();
                return Err(EraError::ErasureError(format!(
                    "No surviving volumes in EC generation {generation}"
                )));
            };
            if offsets[first] < ends[first] || readers.any(|&idx| offsets[idx] < ends[idx]) {
                return Ok(true);
            }
            self.generation_start += self.width;
        }
        Ok(false)
    }

    pub(crate) fn volume_sequence(&self, shard: usize, global_stripe: u64) -> Result<usize> {
        Ok(self.generation_start
            + self
                .strategy
                .calculate_volume(shard, global_stripe, self.width)?)
    }

    pub(crate) fn reader_index(&self, sequence: usize) -> Option<usize> {
        self.readers_by_sequence.get(sequence).copied().flatten()
    }

    pub(crate) fn finish(&mut self) {
        self.generation_start = self.readers_by_sequence.len();
    }

    pub(crate) fn has_generation(&self) -> bool {
        self.generation_start < self.readers_by_sequence.len()
    }
}

pub(crate) async fn read_matrix_shard_header<R: era_storage::StorageReader>(
    reader: &VolumeReader<R>,
    offset: u64,
    end: u64,
    prefix_len: usize,
) -> Option<(Bytes, ShardHeader)> {
    let len = prefix_len + ShardHeader::SIZE;
    let len_u64 = u64::try_from(len).ok()?;
    if len_u64 > end.saturating_sub(offset) {
        return None;
    }
    match reader.read_raw(offset, len).await {
        Ok(bytes) if bytes.len() == len => {
            let header = ShardHeader::from_bytes(&bytes[prefix_len..])?;
            Some((bytes.slice(..prefix_len), header))
        }
        Ok(_) | Err(_) => None,
    }
}

pub(crate) fn parse_stripe_lengths(prefix_bytes: &[u8], data_shards: usize) -> Vec<u32> {
    let mut lengths = Vec::with_capacity(data_shards);
    for chunk in prefix_bytes.as_chunks::<4>().0 {
        lengths.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
    }
    lengths
}

pub(crate) fn reconcile_stripe_prefixes(
    prefix_copies: &[Bytes],
    data_shards: usize,
) -> Option<Vec<u32>> {
    if prefix_copies.len() < 2 {
        return None;
    }

    let mut counts: std::collections::HashMap<&[u8], usize> = std::collections::HashMap::new();
    for copy in prefix_copies {
        *counts.entry(copy.as_ref()).or_insert(0) += 1;
    }

    let mut best_count: usize = 0;
    for &count in counts.values() {
        if count >= 2 && count > best_count {
            best_count = count;
        }
    }
    if best_count < 2 {
        return None;
    }

    let mut best: Option<&[u8]> = None;
    for (bytes, count) in counts {
        if count == best_count {
            if best.is_some() {
                return None;
            }
            best = Some(bytes);
        }
    }

    best.map(|bytes| parse_stripe_lengths(bytes, data_shards))
}

pub(crate) fn validate_stripe_lengths(lengths: &[u32], max_shard_size: u32) -> Result<()> {
    for &len in lengths {
        if len > max_shard_size {
            return Err(EraError::ShardTooLarge {
                size: usize::try_from(len).unwrap_or(usize::MAX),
                max_size: usize::try_from(max_shard_size).unwrap_or(usize::MAX),
            });
        }
    }
    Ok(())
}

pub(crate) fn reconcile_and_validate_prefixes(
    prefix_copies: &[Bytes],
    data_shards: usize,
    max_shard_size: u32,
) -> Result<Option<Vec<u32>>> {
    let stripe_lengths = reconcile_stripe_prefixes(prefix_copies, data_shards);
    if let Some(ref lengths) = stripe_lengths {
        validate_stripe_lengths(lengths, max_shard_size)?;
    }
    Ok(stripe_lengths)
}

pub(crate) fn authoritative_shard_len(
    stripe_lengths: Option<&[u32]>,
    shard_idx: usize,
    data_shards: usize,
) -> Option<u32> {
    (shard_idx < data_shards)
        .then(|| stripe_lengths.and_then(|lengths| lengths.get(shard_idx).copied()))
        .flatten()
}

pub(crate) fn bounded_shard_fallback(
    shard_start: u64,
    prefix_len: usize,
    fallback_len: u32,
    data_end: u64,
    max_shard_size: u32,
) -> Option<(u64, u64, u64)> {
    if fallback_len == 0 || fallback_len > max_shard_size {
        return None;
    }
    let prefix_u64 = u64::try_from(prefix_len).ok()?;
    let header_offset = shard_start.checked_add(prefix_u64)?;
    let payload_offset = header_offset.checked_add(ShardHeader::SIZE as u64)?;
    let next_offset = payload_offset.checked_add(u64::from(fallback_len))?;
    (next_offset <= data_end).then_some((header_offset, payload_offset, next_offset))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn collect_matrix_stripe_prefixes<R: era_storage::StorageReader>(
    geometry: &MatrixScanGeometry,
    volume_readers: &[VolumeReader<R>],
    current_offsets: &[u64],
    data_ends: &[u64],
    global_stripe: u64,
    total_shards: usize,
    data_shards: usize,
    max_shard_size: u32,
) -> Result<Vec<Bytes>> {
    let mut prefix_copies = Vec::with_capacity(total_shards);
    let mut temp_offsets = current_offsets.to_vec();
    let adjacent_total_shards = (geometry.generation_width() == 1).then_some(total_shards);
    for shard_idx in 0..total_shards {
        let vol_idx = geometry.volume_sequence(shard_idx, global_stripe)?;
        let Some(idx) = geometry.reader_index(vol_idx) else {
            continue;
        };
        let reader = &volume_readers[idx];
        let shard_start = temp_offsets[idx];
        if shard_start >= data_ends[idx] {
            continue;
        }
        if let Some((prefix_bytes, next_offset)) = probe_prefix_step(
            reader,
            shard_start,
            data_ends[idx],
            shard_idx,
            adjacent_total_shards,
            data_shards,
            max_shard_size,
        )
        .await
        {
            prefix_copies.push(prefix_bytes);
            temp_offsets[idx] = next_offset;
        } else {
            temp_offsets[idx] = data_ends[idx];
        }
    }
    Ok(prefix_copies)
}

pub(crate) async fn probe_prefix_step<R: era_storage::StorageReader>(
    reader: &VolumeReader<R>,
    offset: u64,
    end: u64,
    shard_idx: usize,
    adjacent_total_shards: Option<usize>,
    data_shards: usize,
    max_shard_size: u32,
) -> Option<(Bytes, u64)> {
    let prefix_len = data_shards.checked_mul(4)?;
    let header_and_prefix = u64::try_from(prefix_len + ShardHeader::SIZE).ok()?;
    if header_and_prefix > end.saturating_sub(offset) {
        return None;
    }
    let header_buf = reader
        .read_raw(offset, prefix_len + ShardHeader::SIZE)
        .await
        .ok()?;
    if header_buf.len() != prefix_len + ShardHeader::SIZE {
        return None;
    }
    let prefix_bytes = header_buf.slice(..prefix_len);
    let prefix_u64 = u64::try_from(prefix_len).ok()?;

    let header_next_off = ShardHeader::from_bytes(&header_buf[prefix_len..])
        .filter(|sh| sh.length > 0 && sh.length <= max_shard_size)
        .and_then(|sh| {
            offset
                .checked_add(prefix_u64)?
                .checked_add(ShardHeader::SIZE as u64)?
                .checked_add(u64::from(sh.length))
        })
        .filter(|&next_off| next_off <= end);

    // Fallback candidate derived from this shard's own stripe length prefix.
    let lengths = parse_stripe_lengths(&prefix_bytes, data_shards);
    let fallback_next_off = (|| -> Option<u64> {
        let fallback_len = if shard_idx < data_shards {
            *lengths.get(shard_idx)?
        } else {
            parity_bound_from_lengths(Some(&lengths))?
        };
        if fallback_len == 0 || fallback_len > max_shard_size {
            return None;
        }
        let next_off = offset
            .checked_add(prefix_u64)?
            .checked_add(ShardHeader::SIZE as u64)?
            .checked_add(u64::from(fallback_len))?;
        (next_off <= end).then_some(next_off)
    })();

    if let (Some(total_shards), Some(fb_off)) = (adjacent_total_shards, fallback_next_off) {
        if shard_idx + 1 < total_shards && end.saturating_sub(fb_off) >= prefix_u64 {
            if let Ok(next_prefix) = reader.read_raw(fb_off, prefix_len).await {
                if next_prefix == prefix_bytes {
                    // Prefix-derived step is corroborated by the adjacent next shard's prefix.
                    // Even if ShardHeader.length was corrupted in-range (e.g. L+17), trust fb_off.
                    return Some((prefix_bytes, fb_off));
                }
            }
        }
    }

    if let Some(hdr_off) = header_next_off {
        return Some((prefix_bytes, hdr_off));
    }

    if let Some(fb_off) = fallback_next_off {
        let verified_adjacent = match adjacent_total_shards {
            Some(total_shards)
                if shard_idx + 1 < total_shards && end.saturating_sub(fb_off) >= prefix_u64 =>
            {
                reader
                    .read_raw(fb_off, prefix_len)
                    .await
                    .is_ok_and(|next_prefix| next_prefix == prefix_bytes)
            }
            _ => true,
        };
        if verified_adjacent {
            return Some((prefix_bytes, fb_off));
        }
    }
    None
}

pub(crate) fn parity_bound_from_lengths(stripe_lengths: Option<&[u32]>) -> Option<u32> {
    let lengths = stripe_lengths?;
    if validate_stripe_lengths(lengths, era_volume::MAX_SHARD_SIZE as u32).is_err() {
        return None;
    }
    let max_stripe = lengths.iter().copied().max()?;
    Some(if max_stripe.is_multiple_of(2) {
        max_stripe
    } else {
        max_stripe.checked_add(1)?
    })
}

pub(crate) fn even_aligned_shard_size(max_len: usize) -> usize {
    if max_len.is_multiple_of(2) {
        max_len
    } else {
        max_len + 1
    }
}

pub(crate) fn normalize_data_lengths(
    data_lengths: &mut [Option<u32>],
    stripe_lengths: Option<&[u32]>,
    max_len: &mut usize,
) -> Result<()> {
    if let Some(lengths) = stripe_lengths {
        validate_stripe_lengths(lengths, era_volume::MAX_SHARD_SIZE as u32)?;
        if let Some(stripe_max) = lengths.iter().copied().max() {
            if stripe_max as usize > *max_len {
                *max_len = stripe_max as usize;
            }
        }
        for (idx, len) in lengths.iter().copied().enumerate() {
            if idx < data_lengths.len() && data_lengths[idx].is_none() && len > 0 {
                data_lengths[idx] = Some(len);
            }
        }
    }
    if *max_len > era_volume::MAX_SHARD_SIZE {
        return Err(EraError::ShardTooLarge {
            size: *max_len,
            max_size: era_volume::MAX_SHARD_SIZE,
        });
    }
    Ok(())
}

pub(crate) fn erasure_data_end<R: era_storage::StorageReader>(
    reader: &era_volume::VolumeReader<R>,
) -> u64 {
    let (_, end) = reader.data_region();
    let mut limit = end.min(reader.size());
    let Some(footer) = reader.footer() else {
        return limit;
    };

    if footer.has_catalog_location() {
        limit = limit.min(footer.catalog_offset());
    }

    if footer.backup_header_offset() >= era_volume::DATA_REGION_START {
        limit = limit.min(footer.backup_header_offset());
    }

    if footer.has_index() && footer.index_offset() < limit {
        limit = footer.index_offset();
    }

    if footer.has_manifest() {
        limit = limit.min(footer.manifest_offset());
    }

    let is_finalized_volume = footer.has_catalog_location()
        || footer.has_manifest()
        || footer.backup_header_offset() >= era_volume::DATA_REGION_START;
    let ckpt_off = footer.last_checkpoint_offset();
    if !is_finalized_volume && ckpt_off > 0 && ckpt_off < limit {
        limit = ckpt_off;
    }

    limit
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_stripe_lengths() {
        let bytes = [100u8, 0, 0, 0, 200, 0, 0, 0];
        assert_eq!(parse_stripe_lengths(&bytes, 2), vec![100, 200]);
    }

    #[test]
    fn test_reconcile_stripe_prefixes_prefers_repeated_copy() {
        let true_prefix = Bytes::from(vec![100u8, 0, 0, 0, 200, 0, 0, 0]);
        let corrupted = Bytes::from(vec![99u8, 0, 0, 0, 200, 0, 0, 0]);
        let copies = vec![corrupted.clone(), true_prefix.clone(), true_prefix.clone()];
        assert_eq!(reconcile_stripe_prefixes(&copies, 2), Some(vec![100, 200]));
    }

    #[test]
    fn test_reconcile_stripe_prefixes_returns_none_without_duplicate_agreement() {
        let a = Bytes::from(vec![1u8, 0, 0, 0]);
        let b = Bytes::from(vec![2u8, 0, 0, 0]);
        let c = Bytes::from(vec![3u8, 0, 0, 0]);
        let copies = vec![a, b, c];
        assert_eq!(reconcile_stripe_prefixes(&copies, 1), None);
    }

    #[test]
    fn test_reconcile_stripe_prefixes_returns_none_for_single_copy() {
        let copies = vec![Bytes::from(vec![1u8, 0, 0, 0])];
        assert_eq!(reconcile_stripe_prefixes(&copies, 1), None);
    }

    #[test]
    fn test_reconcile_stripe_prefixes_returns_none_on_two_way_tie() {
        let a = Bytes::from(vec![1u8, 0, 0, 0]);
        let b = Bytes::from(vec![2u8, 0, 0, 0]);
        let copies = vec![a.clone(), a.clone(), b.clone(), b.clone()];
        assert_eq!(reconcile_stripe_prefixes(&copies, 1), None);
    }

    #[test]
    fn test_reconcile_stripe_prefixes_returns_none_on_three_way_tie() {
        let a = Bytes::from(vec![1u8, 0, 0, 0]);
        let b = Bytes::from(vec![2u8, 0, 0, 0]);
        let c = Bytes::from(vec![3u8, 0, 0, 0]);
        let copies = vec![
            a.clone(),
            b.clone(),
            c.clone(),
            a.clone(),
            b.clone(),
            c.clone(),
        ];
        assert_eq!(reconcile_stripe_prefixes(&copies, 1), None);
    }

    #[test]
    fn test_reconcile_stripe_prefixes_exactly_two_identical_copies_wins() {
        let a = Bytes::from(vec![1u8, 0, 0, 0]);
        let b = Bytes::from(vec![2u8, 0, 0, 0]);
        let c = Bytes::from(vec![3u8, 0, 0, 0]);
        let copies = vec![a.clone(), a.clone(), b, c];
        assert_eq!(reconcile_stripe_prefixes(&copies, 1), Some(vec![1]));
    }

    #[test]
    fn test_reconcile_stripe_prefixes_wins_despite_lower_tie() {
        let a = Bytes::from(vec![1u8, 0, 0, 0]);
        let b = Bytes::from(vec![2u8, 0, 0, 0]);
        let c = Bytes::from(vec![3u8, 0, 0, 0]);
        let copies = vec![
            a.clone(),
            a.clone(),
            b.clone(),
            b.clone(),
            c.clone(),
            c.clone(),
            c.clone(),
        ];
        assert_eq!(reconcile_stripe_prefixes(&copies, 1), Some(vec![3]));
    }

    #[test]
    fn test_reconcile_stripe_prefixes_wins_despite_later_lower_tie() {
        let a = Bytes::from(vec![1u8, 0, 0, 0]);
        let b = Bytes::from(vec![2u8, 0, 0, 0]);
        let c = Bytes::from(vec![3u8, 0, 0, 0]);
        let copies = vec![
            a.clone(),
            a.clone(),
            a.clone(),
            b.clone(),
            b.clone(),
            c.clone(),
            c.clone(),
        ];
        assert_eq!(reconcile_stripe_prefixes(&copies, 1), Some(vec![1]));
    }

    #[test]
    fn test_parity_bound_rounds_up_to_even_max_data_length() {
        assert_eq!(parity_bound_from_lengths(Some(&[100, 200])), Some(200));
        assert_eq!(parity_bound_from_lengths(Some(&[100, 201])), Some(202));
    }

    #[test]
    fn test_parity_bound_from_lengths_returns_none_for_empty() {
        assert_eq!(parity_bound_from_lengths(Some(&[])), None);
        assert_eq!(parity_bound_from_lengths(None), None);
    }

    #[test]
    fn test_parity_bound_from_lengths_does_not_overflow_on_u32_max() {
        assert_eq!(parity_bound_from_lengths(Some(&[u32::MAX])), None);
        assert_eq!(parity_bound_from_lengths(Some(&[100, u32::MAX])), None);
    }

    #[test]
    fn test_even_aligned_shard_size() {
        assert_eq!(even_aligned_shard_size(100), 100);
        assert_eq!(even_aligned_shard_size(101), 102);
        assert_eq!(even_aligned_shard_size(0), 0);
    }

    #[test]
    fn test_data_length_normalization_backfills_missing_data_lengths_from_consensus_prefix() {
        let mut data_lengths = vec![Some(50u32), None, None];
        let mut max_len = 50usize;
        normalize_data_lengths(&mut data_lengths, Some(&[50, 100, 200]), &mut max_len).unwrap();
        assert_eq!(max_len, 200);
        assert_eq!(data_lengths, vec![Some(50), Some(100), Some(200)]);
    }

    #[test]
    fn test_data_length_normalization_no_panic_when_stripe_lengths_none() {
        let mut data_lengths = vec![None, None];
        let mut max_len = 0usize;
        normalize_data_lengths(&mut data_lengths, None, &mut max_len).unwrap();
        assert_eq!(max_len, 0);
        assert_eq!(data_lengths, vec![None, None]);
    }

    #[tokio::test]
    async fn erasure_data_end_clamps_to_reader_size_and_backup_header_offset() {
        let temp = tempfile::TempDir::new().unwrap();
        let backend = era_storage::LocalStorageBackend::new(temp.path());
        let name = std::path::Path::new("scan_clamp.era");
        let recipient = era_volume::RecipientSlot::new(
            era_volume::RecipientType::Argon2idPassword,
            None,
            vec![1u8; 16],
            vec![2u8; 40],
        );
        let hdr = era_volume::SuperHeader::new(
            era_common::ArchiveId::new(),
            vec![recipient],
            ArchiveConfig::default(),
            [0x11u8; 16],
            era_volume::EncryptedVolumeKey::new(
                era_volume::KeyWrapAlgorithm::XChaCha20Poly1305,
                [0u8; 24],
                vec![0u8; 48],
            ),
            era_volume::AccessPolicy::AnyOfN,
        )
        .unwrap();
        let hdr_bytes = hdr.to_bytes().unwrap();
        let mut vw = era_volume::VolumeWriter::create(&backend, name, hdr)
            .await
            .unwrap();
        vw.write_raw(&[0xAAu8; 64]).await.unwrap();
        let actual_data_end = era_volume::DATA_REGION_START + 64;
        vw.write_raw(&hdr_bytes).await.unwrap();
        vw.finalize().await.unwrap();

        let write_footers = |full_path: &std::path::Path, footer: &era_volume::Footer| {
            let footer_bytes = footer.to_bytes().unwrap();
            let mut raw = std::fs::read(full_path).unwrap();
            let fsize = era_volume::FOOTER_SIZE;
            let len = raw.len();
            raw[len - fsize..].copy_from_slice(&footer_bytes);
            if len >= era_volume::HEADER_SIZE + fsize {
                raw[era_volume::HEADER_SIZE..era_volume::HEADER_SIZE + fsize]
                    .copy_from_slice(&footer_bytes);
            }
            std::fs::write(full_path, raw).unwrap();
        };

        let full_path = temp.path().join(name);

        // 1. A forged footer whose backup_header_offset < data_end_offset must be rejected
        //    by Footer::from_bytes; on an EC volume VolumeReader::open falls back to None and
        //    erasure_data_end clamps to reader.size().
        let inconsistent_footer = era_volume::Footer::with_catalog(
            actual_data_end + 64,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            actual_data_end,
            0,
        );
        let inconsistent_bytes = inconsistent_footer.to_bytes().unwrap();
        assert!(
            era_volume::Footer::from_bytes(&inconsistent_bytes).is_err(),
            "Footer::from_bytes must reject backup_header_offset < data_end_offset"
        );
        write_footers(&full_path, &inconsistent_footer);
        let reader = VolumeReader::open(&backend, name).await.unwrap();
        assert!(reader.footer().is_none());
        assert_eq!(erasure_data_end(&reader), reader.size());

        // 2. A structurally valid finalized footer clamps erasure_data_end before catalog & backup header.
        let valid_finalized_footer = era_volume::Footer::with_catalog(
            actual_data_end + 64,
            1,
            0,
            actual_data_end,
            64,
            0,
            era_volume::DATA_REGION_START + 16,
            0,
            0,
            0,
            0,
            0,
            actual_data_end + 64,
            0,
        );
        write_footers(&full_path, &valid_finalized_footer);
        let reader = VolumeReader::open(&backend, name).await.unwrap();
        assert!(reader.footer().is_some());
        let clamped = erasure_data_end(&reader);
        assert!(clamped <= reader.size());
        assert_eq!(
            clamped, actual_data_end,
            "erasure_data_end must clamp against catalog/backup_header and NOT truncate finalized volume at checkpoint"
        );

        // 3. An unfinalized volume (no catalog, no manifest, no backup header) still clamps to last_checkpoint_offset.
        let unfinalized_footer = era_volume::Footer::with_catalog(
            actual_data_end,
            1,
            0,
            0,
            0,
            0,
            era_volume::DATA_REGION_START + 16,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        );
        write_footers(&full_path, &unfinalized_footer);
        let reader = VolumeReader::open(&backend, name).await.unwrap();
        assert_eq!(
            erasure_data_end(&reader),
            era_volume::DATA_REGION_START + 16,
            "unfinalized volume erasure_data_end must still clamp at last_checkpoint_offset"
        );
    }

    #[test]
    fn test_reconcile_and_validate_prefixes_rejects_oversized_reconciled_length() {
        let oversized = Bytes::from(vec![0xff, 0xff, 0xff, 0x0f, 10, 0, 0, 0]);
        let err = reconcile_and_validate_prefixes(&[oversized.clone(), oversized], 2, 1024)
            .expect_err("reconciled oversized shard length must fail validation");
        assert!(matches!(err, EraError::ShardTooLarge { .. }));
    }

    #[test]
    fn test_authoritative_shard_len_only_applies_to_data_shards() {
        let lengths = [128u32, 256u32];
        assert_eq!(authoritative_shard_len(Some(&lengths), 0, 2), Some(128));
        assert_eq!(authoritative_shard_len(Some(&lengths), 1, 2), Some(256));
        assert_eq!(authoritative_shard_len(Some(&lengths), 2, 2), None);
        assert_eq!(authoritative_shard_len(None, 0, 2), None);
    }

    #[test]
    fn test_bounded_shard_fallback_checks_zero_max_and_data_end() {
        let header_size = ShardHeader::SIZE as u64;
        assert_eq!(
            bounded_shard_fallback(100, 8, 64, 100 + 8 + header_size + 64, 1024),
            Some((108, 108 + header_size, 108 + header_size + 64))
        );
        assert_eq!(bounded_shard_fallback(100, 8, 0, 1000, 1024), None);
        assert_eq!(bounded_shard_fallback(100, 8, 1025, 2000, 1024), None);
        assert_eq!(
            bounded_shard_fallback(100, 8, 65, 100 + 8 + header_size + 64, 1024),
            None
        );
    }
}
