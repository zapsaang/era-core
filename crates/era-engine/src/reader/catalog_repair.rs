use super::{ArchiveReader, CatalogBlockLocator};
use era_common::{
    compute_shard_crc, BlockHeader, BlockId, BlockLocation, BlockType, EraError, Result,
};
use era_crypto::{AeadContext, Nonce, XChaCha20Poly1305Context, NONCE_SIZE};
use era_volume::Footer;
use std::collections::HashSet;

pub(crate) struct CatalogRepair {
    pub(crate) sequence: u16,
    pub(crate) offset: u64,
    pub(crate) bytes: Vec<u8>,
}

pub(crate) struct ManifestRepair {
    pub(crate) sequence: u16,
    pub(crate) offset: u64,
    pub(crate) bytes: Vec<u8>,
}

pub(crate) struct IndexRepair {
    pub(crate) sequence: u16,
    pub(crate) offset: u64,
    pub(crate) bytes: Vec<u8>,
}

struct CopyLayout {
    locator: CatalogBlockLocator,
    lengths: Vec<u32>,
}

impl CopyLayout {
    fn span(&self) -> u64 {
        self.lengths
            .iter()
            .map(|&len| BlockHeader::SIZE as u64 + u64::from(len))
            .sum()
    }
}

impl ArchiveReader {
    pub(crate) async fn plan_catalog_repairs(&self) -> Result<Vec<CatalogRepair>> {
        let mut damaged = Vec::new();
        let mut source = None;
        for (reader_idx, reader) in self.volume_readers.iter().enumerate() {
            let Some(footer) = reader.footer().filter(|f| f.has_catalog_location()) else {
                continue;
            };
            let primary = CatalogBlockLocator {
                reader_idx,
                offset: footer.catalog_offset(),
                expected_size: Some(footer.catalog_size()),
                block_id: footer.catalog_block_id(),
                require_manifest: false,
            };
            match self.read_catalog_copy(primary).await {
                Ok((_, lengths)) => {
                    source.get_or_insert(CopyLayout {
                        locator: primary,
                        lengths,
                    });
                }
                Err(_) => damaged.push(primary),
            }
        }

        if !damaged.is_empty() && self.manifest.is_none() {
            return Err(EraError::IntegrityError(
                "Primary Catalog repair requires an authenticated manifest".into(),
            ));
        }
        if source.is_none() {
            for &primary in &damaged {
                if let Ok((_, locator, lengths)) = self.recover_ec_catalog_backup(primary).await {
                    let copy = CopyLayout { locator, lengths };
                    if primary.offset.checked_add(copy.span()) == Some(locator.offset) {
                        source = Some(copy);
                        break;
                    }
                }
            }
        }
        let mut repairs = Vec::new();
        for primary in damaged {
            let copy = source.as_ref().ok_or_else(|| {
                EraError::IntegrityError(
                    "No authenticated Catalog copy is available for repair".into(),
                )
            })?;
            repairs.push(self.rebuild_primary_catalog(primary, copy).await?);
        }
        Ok(repairs)
    }

    async fn rebuild_primary_catalog(
        &self,
        primary: CatalogBlockLocator,
        source: &CopyLayout,
    ) -> Result<CatalogRepair> {
        let origin = &self.volume_readers[source.locator.reader_idx];
        let target = &self.volume_readers[primary.reader_idx];
        let sequence = target.header().volume_sequence();
        let count = u32::try_from(source.lengths.len())
            .map_err(|_| EraError::IntegrityError("Catalog chunk count overflow".into()))?;
        let manifest = self.manifest.as_ref().ok_or_else(|| {
            EraError::IntegrityError(
                "Primary Catalog repair requires an authenticated manifest".into(),
            )
        })?;
        let catalog_end = self.catalog_metadata_end(primary.reader_idx, primary.offset)?;
        let valid_range = manifest
            .volume_committed_ends
            .get(usize::from(sequence))
            .is_some_and(|&end| end <= primary.offset && end >= era_volume::DATA_REGION_START);
        let origin_primary_id = origin.footer().map(|f| f.catalog_block_id());
        let same_generation = origin.footer().map(|f| f.manifest_block_id())
            == target.footer().map(|f| f.manifest_block_id());
        let copy_multiplier: u64 = if target.header().config().erasure.is_some() {
            2
        } else {
            1
        };
        if !valid_range
            || !same_generation
            || origin_primary_id != Some(primary.block_id)
            || (source.locator.block_id != primary.block_id
                && primary.block_id.checked_add(count) != Some(source.locator.block_id))
            || primary.expected_size != source.lengths.first().copied()
            || !source
                .span()
                .checked_mul(copy_multiplier)
                .and_then(|span| primary.offset.checked_add(span))
                .is_some_and(|end| end <= catalog_end)
        {
            return Err(EraError::IntegrityError(format!(
                "Cannot establish original Catalog block spans for volume {sequence} (offset {}, metadata end {catalog_end}, footer size {:?}, source sizes {:?}, source primary {origin_primary_id:?}, target primary {}, committed end {:?})",
                primary.offset, primary.expected_size, source.lengths, primary.block_id,
                manifest.volume_committed_ends.get(usize::from(sequence)),
            )));
        }

        let mut bytes = Vec::new();
        let mut offset = source.locator.offset;
        for (ordinal, &len) in (0..count).zip(&source.lengths) {
            let source_id = source
                .locator
                .block_id
                .checked_add(ordinal)
                .ok_or_else(|| {
                    EraError::IntegrityError("Catalog source block ID overflow".into())
                })?;
            let target_id = primary.block_id.checked_add(ordinal).ok_or_else(|| {
                EraError::IntegrityError("Catalog target block ID overflow".into())
            })?;
            let location =
                BlockLocation::single(origin.header().volume_id(), source_id, offset, len);
            let (kind, block) = origin.read_typed_block(&location).await?;
            if kind != BlockType::Catalog || block.compressed_size != len {
                return Err(EraError::IntegrityError(
                    "Catalog source span changed during repair".into(),
                ));
            }
            let source_key = self.session.derive_block_key(
                &self.volume_key,
                u64::from(source_id),
                &self.nonce_context,
            )?;
            let source_aead =
                XChaCha20Poly1305Context::from_derived_key(&source_key.to_derived_key()?)?;
            let compressed = source_aead.decrypt_with_context_for_type(
                &self.nonce_context,
                &self.archive_id,
                self.epoch_id,
                u32::from(origin.header().volume_sequence()),
                BlockType::Catalog,
                BlockId::new(u64::from(source_id)),
                &block.data,
            )?;
            let target_key = self.session.derive_block_key(
                &self.volume_key,
                u64::from(target_id),
                &self.nonce_context,
            )?;
            let target_aead =
                XChaCha20Poly1305Context::from_derived_key(&target_key.to_derived_key()?)?;
            // Finalization compresses the same framed chunk for every matching copy.
            // Keep those exact compressed bytes; recompressing could change nonce plaintext.
            let ciphertext = target_aead.encrypt_with_context_for_type(
                &self.nonce_context,
                &self.archive_id,
                self.epoch_id,
                u32::from(sequence),
                BlockType::Catalog,
                BlockId::new(u64::from(target_id)),
                &compressed,
            )?;
            if usize::try_from(len).ok() != Some(ciphertext.len()) {
                return Err(EraError::IntegrityError(
                    "Rebuilt Catalog block changed length".into(),
                ));
            }
            let header = BlockHeader::new(BlockType::Catalog, len, compute_shard_crc(&ciphertext));
            bytes.extend_from_slice(&header.to_bytes());
            bytes.extend_from_slice(&ciphertext);
            offset += BlockHeader::SIZE as u64 + u64::from(len);
        }
        Ok(CatalogRepair {
            sequence,
            offset: primary.offset,
            bytes,
        })
    }

    pub(crate) fn plan_manifest_repairs(&self) -> Result<Vec<ManifestRepair>> {
        if self.damaged_manifest_sequences.is_empty() {
            return Ok(Vec::new());
        }
        let manifest = self.manifest.as_ref().ok_or_else(|| {
            EraError::IntegrityError(
                "Manifest replica repair requires an authenticated sibling manifest".into(),
            )
        })?;
        if self.manifest_header_digests.is_empty() {
            return Err(EraError::IntegrityError(
                "Manifest replica repair requires an authenticated header digest table".into(),
            ));
        }

        let mut seen = HashSet::new();
        let mut repairs = Vec::new();
        for &seq in &self.damaged_manifest_sequences {
            if !seen.insert(seq) {
                continue;
            }
            let reader = self
                .volume_readers
                .iter()
                .find(|r| r.header().volume_sequence() == seq)
                .ok_or_else(|| {
                    EraError::IntegrityError(format!(
                        "Manifest repair target volume {seq} not found"
                    ))
                })?;
            let footer = reader
                .footer()
                .filter(|f| f.has_manifest())
                .ok_or_else(|| {
                    EraError::IntegrityError(format!(
                        "Manifest repair target volume {seq} has no manifest footer entry"
                    ))
                })?;
            let manifest_offset = footer.manifest_offset();
            let manifest_block_id = footer.manifest_block_id();
            if manifest_offset < era_volume::DATA_REGION_START {
                return Err(EraError::IntegrityError(format!(
                    "Volume {seq} manifest offset {manifest_offset} precedes data region"
                )));
            }
            if let Some(&committed_end) = manifest.volume_committed_ends.get(usize::from(seq)) {
                if committed_end < era_volume::DATA_REGION_START || manifest_offset < committed_end
                {
                    return Err(EraError::IntegrityError(format!(
                        "Volume {seq} manifest offset {manifest_offset} overlaps committed data end {committed_end}"
                    )));
                }
            }
            let metadata_end = if footer.backup_header_offset() >= era_volume::DATA_REGION_START {
                footer.backup_header_offset()
            } else {
                footer.data_end_offset()
            };

            let manifest_bytes =
                manifest.to_bytes_with_header_digests(seq, &self.manifest_header_digests)?;
            let block_key = self.session.derive_block_key(
                &self.volume_key,
                u64::from(manifest_block_id),
                &self.nonce_context,
            )?;
            let aead = XChaCha20Poly1305Context::from_derived_key(&block_key.to_derived_key()?)?;
            let nonce = Nonce::generate();
            let aad = era_crypto::build_aad(
                &self.archive_id,
                self.epoch_id,
                BlockType::Manifest,
                u32::from(seq),
                BlockId::new(u64::from(manifest_block_id)),
            );
            let ciphertext = aead.encrypt(nonce.as_bytes(), &aad, &manifest_bytes)?;
            let mut payload = Vec::with_capacity(NONCE_SIZE + ciphertext.len());
            payload.extend_from_slice(nonce.as_bytes());
            payload.extend_from_slice(&ciphertext);

            let payload_len = u32::try_from(payload.len()).map_err(|_| {
                EraError::IntegrityError("Rebuilt Manifest payload exceeds u32".into())
            })?;
            let total_block_bytes = u64::from(payload_len)
                .checked_add(BlockHeader::SIZE as u64)
                .ok_or_else(|| EraError::IntegrityError("Manifest block size overflow".into()))?;
            let block_end = manifest_offset.checked_add(total_block_bytes);
            let fits_slot = block_end.is_some_and(|end| {
                if footer.backup_header_offset() >= era_volume::DATA_REGION_START {
                    end == metadata_end
                } else {
                    end <= metadata_end
                }
            });
            if !fits_slot {
                return Err(EraError::IntegrityError(format!(
                    "Rebuilt Manifest block on volume {seq} does not fit finalized slot [{}..={}]",
                    manifest_offset, metadata_end
                )));
            }

            let block_header = BlockHeader::new(
                BlockType::Manifest,
                payload_len,
                compute_shard_crc(&payload),
            );
            let mut bytes = Vec::with_capacity(BlockHeader::SIZE + payload.len());
            bytes.extend_from_slice(&block_header.to_bytes());
            bytes.extend_from_slice(&payload);
            repairs.push(ManifestRepair {
                sequence: seq,
                offset: manifest_offset,
                bytes,
            });
        }
        Ok(repairs)
    }

    pub(crate) async fn plan_index_repairs(&self) -> Result<Vec<IndexRepair>> {
        let expected_commitment = self.expected_index_commitment();
        let mut damaged = Vec::new();
        let mut source: Option<(usize, era_index::IndexReader)> = None;

        for (reader_idx, reader) in self.volume_readers.iter().enumerate() {
            if !reader.footer().is_some_and(Footer::has_index) {
                continue;
            }
            match era_index::IndexReader::recover_from_volume_with_commitment(
                reader,
                &self.session,
                &self.volume_key,
                self.nonce_context,
                None,
                expected_commitment.as_ref(),
            )
            .await
            {
                Ok(index_reader) => {
                    if source.is_none() {
                        source = Some((reader_idx, index_reader));
                    }
                }
                Err(_) => damaged.push(reader_idx),
            }
        }

        if damaged.is_empty() {
            return Ok(Vec::new());
        }
        let (source_idx, source_index) = source.ok_or_else(|| {
            EraError::IntegrityError(
                "No authenticated embedded index copy is available for repair".into(),
            )
        })?;
        let source_reader = &self.volume_readers[source_idx];
        let source_footer = source_reader
            .footer()
            .filter(|f| f.has_index())
            .ok_or_else(|| {
                EraError::IntegrityError("Source volume has no embedded index footer entry".into())
            })?;

        let mut index_nonce_context = self.nonce_context;
        index_nonce_context[0..4].copy_from_slice(b"IDX\x01");

        let mut repairs = Vec::with_capacity(damaged.len());
        for target_idx in damaged {
            let target_reader = &self.volume_readers[target_idx];
            let target_seq = target_reader.header().volume_sequence();
            let target_footer = target_reader
                .footer()
                .filter(|f| f.has_index())
                .ok_or_else(|| {
                    EraError::IntegrityError(format!(
                        "Embedded index repair target volume {target_seq} has no index footer entry"
                    ))
                })?;

            if source_footer.manifest_block_id() != target_footer.manifest_block_id()
                || source_footer.index_block_id() != target_footer.index_block_id()
                || source_footer.index_size() != target_footer.index_size()
            {
                return Err(EraError::IntegrityError(format!(
                    "Embedded index footer layout mismatch between volume {} and volume {}",
                    source_reader.header().volume_sequence(),
                    target_seq
                )));
            }

            let source_pages = source_index.meta().pages();
            let mut framed_pages = Vec::new();
            let mut page_block_spans = Vec::with_capacity(source_pages.len());
            let mut pages_span = 0u64;

            for page_ptr in source_pages {
                let block_id = page_ptr.block_id();
                let page = source_index.page(block_id).ok_or_else(|| {
                    EraError::IntegrityError(format!(
                        "Source embedded index missing page {}",
                        block_id.sequence()
                    ))
                })?;
                let page_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(page)
                    .map_err(|e| EraError::Serialization(e.to_string()))?;
                let block_key = self.session.derive_block_key(
                    &self.volume_key,
                    block_id.sequence(),
                    &index_nonce_context,
                )?;
                let derived_key = block_key.to_derived_key()?;
                let ciphertext = era_crypto::encrypt_with_context_for_type(
                    &derived_key,
                    &index_nonce_context,
                    &self.archive_id,
                    self.epoch_id,
                    u32::from(target_seq),
                    BlockType::IndexPage,
                    block_id,
                    &page_bytes,
                )?;
                let enc_len = u32::try_from(ciphertext.len()).map_err(|_| {
                    EraError::IntegrityError("Rebuilt IndexPage exceeds u32".into())
                })?;
                if page_ptr.encrypted_size() > 0 && enc_len != page_ptr.encrypted_size() {
                    return Err(EraError::IntegrityError(format!(
                        "Rebuilt IndexPage {} length {} differs from expected {}",
                        block_id.sequence(),
                        enc_len,
                        page_ptr.encrypted_size()
                    )));
                }
                let block_span = (BlockHeader::SIZE as u64)
                    .checked_add(u64::from(enc_len))
                    .ok_or_else(|| {
                        EraError::IntegrityError("Embedded index page span overflow".into())
                    })?;
                pages_span = pages_span.checked_add(block_span).ok_or_else(|| {
                    EraError::IntegrityError("Embedded index total span overflow".into())
                })?;

                let header = BlockHeader::new(
                    BlockType::IndexPage,
                    enc_len,
                    compute_shard_crc(&ciphertext),
                );
                framed_pages.extend_from_slice(&header.to_bytes());
                framed_pages.extend_from_slice(&ciphertext);
                page_block_spans.push(block_span);
            }

            let target_index_start = target_footer
                .index_offset()
                .checked_sub(pages_span)
                .filter(|&start| start >= era_volume::DATA_REGION_START)
                .ok_or_else(|| {
                    EraError::IntegrityError(format!(
                        "Volume {target_seq} embedded index start overflows or precedes data region"
                    ))
                })?;

            if let Some(manifest) = &self.manifest {
                if let Some(&committed_end) =
                    manifest.volume_committed_ends.get(usize::from(target_seq))
                {
                    if committed_end < era_volume::DATA_REGION_START
                        || target_index_start < committed_end
                    {
                        return Err(EraError::IntegrityError(format!(
                            "Volume {target_seq} embedded index start {target_index_start} overlaps committed data end {committed_end}"
                        )));
                    }
                }
            }
            if target_footer.has_catalog_location() {
                let primary_catalog_end = target_footer
                    .catalog_offset()
                    .checked_add(BlockHeader::SIZE as u64)
                    .and_then(|n| n.checked_add(u64::from(target_footer.catalog_size())))
                    .ok_or_else(|| {
                        EraError::IntegrityError("Target catalog end overflow".into())
                    })?;
                if target_index_start < primary_catalog_end {
                    return Err(EraError::IntegrityError(format!(
                        "Volume {target_seq} embedded index start {target_index_start} overlaps primary catalog end {primary_catalog_end}"
                    )));
                }
            }

            let metadata_end =
                if target_footer.backup_header_offset() >= era_volume::DATA_REGION_START {
                    target_footer.backup_header_offset()
                } else {
                    target_footer.data_end_offset()
                };
            let manifest_block_end = target_footer
                .index_offset()
                .checked_add(BlockHeader::SIZE as u64)
                .and_then(|n| n.checked_add(u64::from(target_footer.index_size())));
            let valid_manifest_end = if target_footer.has_manifest() {
                manifest_block_end == Some(target_footer.manifest_offset())
            } else {
                manifest_block_end.is_some_and(|end| end <= metadata_end)
            };
            if !valid_manifest_end {
                return Err(EraError::IntegrityError(format!(
                    "Volume {target_seq} IndexManifest slot collides with trailing metadata boundary"
                )));
            }

            let mut target_page_offsets = Vec::with_capacity(page_block_spans.len());
            let mut cursor = target_index_start;
            for block_span in page_block_spans {
                target_page_offsets.push(cursor);
                cursor = cursor.checked_add(block_span).ok_or_else(|| {
                    EraError::IntegrityError("Embedded index cursor overflow".into())
                })?;
            }
            if cursor != target_footer.index_offset() {
                return Err(EraError::IntegrityError(format!(
                    "Volume {target_seq} rebuilt page end {cursor} != IndexManifest offset {}",
                    target_footer.index_offset()
                )));
            }

            let target_meta = source_index
                .meta()
                .with_rebased_offsets(&target_page_offsets)?;
            if let Some(expected) = expected_commitment.as_ref() {
                let commitment_bytes = target_meta.commitment_bytes()?;
                era_crypto::verify_index_commitment(&commitment_bytes, expected)?;
            }

            let meta_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&target_meta)
                .map_err(|e| EraError::Serialization(e.to_string()))?;
            let index_manifest_id = BlockId::new(u64::from(target_footer.index_block_id()));
            let manifest_key = self.session.derive_block_key(
                &self.volume_key,
                index_manifest_id.sequence(),
                &index_nonce_context,
            )?;
            let manifest_derived_key = manifest_key.to_derived_key()?;
            let encrypted_manifest = era_crypto::encrypt_with_context_for_type(
                &manifest_derived_key,
                &index_nonce_context,
                &self.archive_id,
                self.epoch_id,
                u32::from(target_seq),
                BlockType::IndexManifest,
                index_manifest_id,
                &meta_bytes,
            )?;
            if usize::try_from(target_footer.index_size()).ok() != Some(encrypted_manifest.len()) {
                return Err(EraError::IntegrityError(format!(
                    "Rebuilt IndexManifest on volume {target_seq} size {} differs from footer {}",
                    encrypted_manifest.len(),
                    target_footer.index_size()
                )));
            }

            let manifest_header = BlockHeader::new(
                BlockType::IndexManifest,
                target_footer.index_size(),
                compute_shard_crc(&encrypted_manifest),
            );
            let mut bytes = framed_pages;
            bytes.reserve(BlockHeader::SIZE + encrypted_manifest.len());
            bytes.extend_from_slice(&manifest_header.to_bytes());
            bytes.extend_from_slice(&encrypted_manifest);
            repairs.push(IndexRepair {
                sequence: target_seq,
                offset: target_index_start,
                bytes,
            });
        }

        Ok(repairs)
    }
}
