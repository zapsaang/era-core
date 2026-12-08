//! # IndexBuilder — Redb-backed Index Construction
//!
//! Manages index construction with ACID guarantees via Redb.
//! Entries are inserted into a staging Redb database during archive creation.
//! At finalization, entries are read in sorted order and written as encrypted
//! IndexPage blocks to the volume.

use std::collections::HashSet;

use bloomfilter::Bloom;

use era_common::{
    BlockHeader, BlockId, BlockType, ChunkHash, EncryptedMacroBlock, EraError, Result,
};
use era_crypto::{KeySession, VolumeKey};
use era_storage::StorageWriter;

use crate::store::IndexStore;
use crate::IndexEntry;
use crate::MAX_BLOOM_ITEMS;

/// Default memory limit (64MB) — used for bloom filter sizing
const DEFAULT_MEM_LIMIT: usize = 64 * 1024 * 1024;

/// Compute bloom filter expected items from memory limit.
///
/// Returns the estimated number of unique index entries that will fit within
/// `mem_limit` bytes, clamped to `[1024, MAX_BLOOM_ITEMS]`. This value is
/// used to size the Bloom filter for the target false-positive rate.
///
/// V17-F12 fix: When `mem_limit` is very small (< entry_size), the division
/// yields 0 which clamps to 128. This is technically correct but the Bloom
/// filter will be undersized for any real workload. We use `max(1024, ...)`
/// as the lower bound to ensure a minimally useful Bloom filter even for
/// tiny memory limits.
fn bloom_expected_items(mem_limit: usize) -> usize {
    let entry_size = std::mem::size_of::<IndexEntry>().max(1);
    (mem_limit / entry_size).clamp(1024, MAX_BLOOM_ITEMS)
}

/// Default number of entries to buffer before flushing to Redb in a single batch transaction
const DEFAULT_BATCH_SIZE: usize = 1000;

/// IndexBuilder manages index construction with Redb-backed ACID storage.
///
/// During archive creation, entries are buffered in memory and flushed to the
/// staging Redb database in batches of 1000 for optimal write performance.
/// At finalization, all entries are read in sorted order (Redb B-tree guarantees
/// this) and written as encrypted IndexPage/IndexManifest blocks to the volume.
pub struct IndexBuilder {
    /// Redb-backed index store
    store: IndexStore,
    /// In-memory buffer for batch writes
    buffer: Vec<IndexEntry>,
    /// Unflushed buffered hashes tracked locally so store.bloom stays strictly post-commit.
    pending_hashes: HashSet<ChunkHash>,
    /// V21-F8 fix: Configurable batch size for Redb flush threshold.
    /// Defaults to DEFAULT_BATCH_SIZE (1000). Callers can override via
    /// `with_batch_size()` for workloads that benefit from larger/smaller batches.
    batch_size: usize,
    archive_id: [u8; 16],
    epoch_id: u32,
    /// Cached serialized Bloom filter for the committed Redb entry count so
    /// size estimation and multi-volume fanout write byte-identical MetaIndex filters.
    cached_right_sized_bloom: Option<(usize, Vec<u8>)>,
}

impl IndexBuilder {
    /// Create a new IndexBuilder with specified memory limit.
    ///
    /// Creates a temporary Redb file for staging entries.
    /// Returns an error if temp file creation or database initialization fails.
    pub fn new(mem_limit: usize) -> Result<Self> {
        Self::new_with_context(mem_limit, [0u8; 16], 0)
    }

    pub fn new_with_context(mem_limit: usize, archive_id: [u8; 16], epoch_id: u32) -> Result<Self> {
        let temp_file = tempfile::Builder::new()
            .prefix("era-staging-")
            .suffix(".redb")
            .tempfile()
            .map_err(EraError::Io)?;
        let store = IndexStore::create(temp_file.path(), bloom_expected_items(mem_limit))?;
        let (_, _temp_path) = temp_file.keep().map_err(|e| EraError::Io(e.error))?;
        Ok(Self {
            store,
            buffer: Vec::with_capacity(DEFAULT_BATCH_SIZE),
            pending_hashes: HashSet::with_capacity(DEFAULT_BATCH_SIZE),
            batch_size: DEFAULT_BATCH_SIZE,
            archive_id,
            epoch_id,
            cached_right_sized_bloom: None,
        })
    }

    /// Create a new IndexBuilder with a specific path for the Redb file.
    pub fn with_path(path: &std::path::Path, mem_limit: usize) -> Result<Self> {
        Self::with_path_with_context(path, mem_limit, [0u8; 16], 0)
    }

    pub fn with_path_with_context(
        path: &std::path::Path,
        mem_limit: usize,
        archive_id: [u8; 16],
        epoch_id: u32,
    ) -> Result<Self> {
        let store = IndexStore::create(path, bloom_expected_items(mem_limit))?;
        Ok(Self {
            store,
            buffer: Vec::with_capacity(DEFAULT_BATCH_SIZE),
            pending_hashes: HashSet::with_capacity(DEFAULT_BATCH_SIZE),
            batch_size: DEFAULT_BATCH_SIZE,
            archive_id,
            epoch_id,
            cached_right_sized_bloom: None,
        })
    }

    /// Create with default memory limit (64MB)
    pub fn new_default() -> Result<Self> {
        Self::new(DEFAULT_MEM_LIMIT)
    }

    pub fn new_default_with_context(archive_id: [u8; 16], epoch_id: u32) -> Result<Self> {
        Self::new_with_context(DEFAULT_MEM_LIMIT, archive_id, epoch_id)
    }

    /// V21-F8 fix: Set a custom batch size for Redb flush threshold.
    ///
    /// The batch size controls how many entries are buffered in memory before
    /// flushing to the Redb staging database. Larger batches reduce transaction
    /// overhead but increase memory usage. Must be >= 1.
    ///
    /// V22-F12 fix: Log a warning when batch_size=0 is silently clamped to 1.
    /// Previously, `batch_size.max(1)` silently transformed 0 into 1, which could
    /// confuse callers expecting exact control over batch behavior.
    pub fn with_batch_size(mut self, batch_size: usize) -> Self {
        if batch_size == 0 {
            tracing::warn!("with_batch_size(0) is invalid — clamping to 1. Use batch_size >= 1.");
        }
        let size = batch_size.max(1);
        self.batch_size = size;
        self.buffer.reserve(size.saturating_sub(self.buffer.len()));
        self.pending_hashes
            .reserve(size.saturating_sub(self.pending_hashes.len()));
        self
    }

    /// Insert an entry into the index.
    ///
    /// Entries are buffered in memory and flushed to the Redb staging database
    /// in batches of `self.batch_size` for optimal write performance.
    pub fn insert(&mut self, entry: IndexEntry) -> Result<()> {
        self.cached_right_sized_bloom = None;
        let hash = entry.hash;
        let was_pending = self.pending_hashes.contains(&hash);
        self.buffer.push(entry);
        self.pending_hashes.insert(hash);
        if self.buffer.len() >= self.batch_size {
            if let Err(err) = self.flush_buffer() {
                self.buffer.pop();
                if !was_pending {
                    self.pending_hashes.remove(&hash);
                }
                return Err(err);
            }
        }
        Ok(())
    }

    /// Flush the in-memory buffer to the Redb staging database.
    fn flush_buffer(&mut self) -> Result<()> {
        if !self.buffer.is_empty() {
            self.store.insert_batch(&self.buffer)?;
            self.buffer.clear();
            self.pending_hashes.clear();
            self.cached_right_sized_bloom = None;
        }
        Ok(())
    }

    fn right_sized_bloom_bytes(&mut self) -> Result<Vec<u8>> {
        let entry_count = self.store.entry_count();
        if let Some((cached_count, bytes)) = &self.cached_right_sized_bloom {
            if *cached_count == entry_count {
                return Ok(bytes.clone());
            }
        }
        let bloom_bytes = super::serialize_bloom(&self.store.build_right_sized_bloom()?)?;
        self.cached_right_sized_bloom = Some((entry_count, bloom_bytes.clone()));
        Ok(bloom_bytes)
    }

    /// Get total number of unique entries in the index.
    ///
    /// Flushes any buffered entries to the Redb store first so that
    /// first-write-wins deduplication produces an exact unique count.
    /// After flush, `store.entry_count()` is O(1).
    ///
    /// **Takes `&mut self`** because it calls `flush_buffer()` to ensure
    /// the count reflects all buffered entries after deduplication.
    pub fn entry_count(&mut self) -> usize {
        // Flush buffer so Redb deduplicates via first-write-wins,
        // then return the store's O(1) counter.
        if let Err(e) = self.flush_buffer() {
            tracing::error!("entry_count: flush_buffer failed: {}", e);
            // V13-F1: return store count (safe minimum) on flush failure
            return self.store.entry_count();
        }
        self.store.entry_count()
    }

    /// Check if a hash exists in the Bloom filter or buffered pending batch
    #[must_use]
    pub fn bloom_contains(&self, hash: &ChunkHash) -> bool {
        self.pending_hashes.contains(hash) || self.store.bloom_contains(hash)
    }

    /// Look up an entry by chunk hash across committed Redb storage and unflushed buffer
    /// using consistent first-write-wins semantics.
    pub fn get(&self, hash: &ChunkHash) -> Result<Option<IndexEntry>> {
        if let Some(committed) = self.store.get(hash)? {
            return Ok(Some(committed));
        }
        if self.pending_hashes.contains(hash) {
            if let Some(entry) = self.buffer.iter().find(|entry| &entry.hash == hash) {
                return Ok(Some(*entry));
            }
        }
        Ok(None)
    }

    /// Get reference to the bloom filter
    #[must_use]
    pub fn bloom(&self) -> &Bloom<ChunkHash> {
        self.store.bloom()
    }

    /// Get reference to the underlying IndexStore
    pub fn store(&self) -> &IndexStore {
        &self.store
    }

    /// Flush any buffered entries and drain all entries in sorted order.
    pub fn read_sorted(&mut self) -> Result<Vec<IndexEntry>> {
        self.flush_buffer()?;
        self.store.read_sorted()
    }

    /// Flush any buffered entries and drain as pre-built pages (streaming, low-memory).
    pub fn read_sorted_pages(&mut self) -> Result<Vec<(crate::IndexPage, era_common::BlockId)>> {
        self.flush_buffer()?;
        self.store.read_sorted_pages()
    }

    /// Estimate the per-volume disk footprint of the finalized embedded index.
    ///
    /// The estimate serializes the same IndexPage and MetaIndex payloads that
    /// `finalize_with_starting_block_id` will encrypt later, then adds the AEAD
    /// authentication tag and typed block header overhead. It does not mutate or consume
    /// the staged Redb entries beyond flushing buffered writes.
    pub fn estimated_finalized_disk_size(&mut self) -> Result<u64> {
        self.flush_buffer()?;

        let mut meta = super::MetaIndex::new();
        let mut total = 0u64;
        let mut est_block_id: u64 = 0;
        self.store.for_each_sorted_page(|page, _page_block_id| {
            let page_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&page)
                .map_err(|e| EraError::Serialization(e.to_string()))?;
            let encrypted_size = page_bytes
                .len()
                .checked_add(era_crypto::TAG_SIZE)
                .ok_or_else(|| EraError::IndexError("IndexPage size overflow".into()))?;
            total = total
                .checked_add(BlockHeader::SIZE as u64)
                .and_then(|n| n.checked_add(encrypted_size as u64))
                .ok_or_else(|| EraError::IndexError("index disk size overflow".into()))?;

            meta.add_page(
                *page.min_hash(),
                *page.max_hash(),
                BlockId::new(est_block_id),
                0,
                u32::try_from(encrypted_size).map_err(|_| {
                    EraError::IndexError("estimated IndexPage size exceeds u32::MAX".into())
                })?,
            )?;
            est_block_id += 1;
            Ok(())
        })?;

        // Serialize the exact Bloom filter that finalization will write.
        let bloom_bytes = self.right_sized_bloom_bytes()?;
        meta.set_bloom_filter(bloom_bytes)?;
        let meta_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&meta)
            .map_err(|e| EraError::Serialization(e.to_string()))?;
        if meta_bytes.len() > crate::MAX_META_INDEX_SIZE {
            return Err(EraError::IndexError(format!(
                "MetaIndex size {} exceeds maximum {}",
                meta_bytes.len(),
                crate::MAX_META_INDEX_SIZE
            )));
        }
        let encrypted_meta_size = meta_bytes
            .len()
            .checked_add(era_crypto::TAG_SIZE)
            .ok_or_else(|| EraError::IndexError("MetaIndex size overflow".into()))?;
        if encrypted_meta_size > era_volume::MAX_SHARD_SIZE {
            return Err(EraError::IndexError(format!(
                "Encrypted MetaIndex size {} exceeds MAX_SHARD_SIZE ({})",
                encrypted_meta_size,
                era_volume::MAX_SHARD_SIZE
            )));
        }

        total
            .checked_add(BlockHeader::SIZE as u64)
            .and_then(|n| n.checked_add(encrypted_meta_size as u64))
            .ok_or_else(|| EraError::IndexError("index disk size overflow".into()))
    }

    /// Flush any buffered entries and process sorted pages one at a time via callback.
    ///
    /// Memory usage is O(ENTRIES_PER_PAGE) per callback invocation, avoiding
    /// the O(all_entries) allocation of `read_sorted_pages()`.
    pub fn for_each_sorted_page<F>(&mut self, callback: F) -> Result<()>
    where
        F: FnMut(crate::IndexPage, era_common::BlockId) -> Result<()>,
    {
        self.flush_buffer()?;
        self.store.for_each_sorted_page(callback)
    }

    /// Finalize the index (EMBEDDED MODE — writes to volume)
    ///
    /// Reads all entries from the Redb staging database as pre-built pages
    /// (streaming, low-memory), then writes encrypted IndexPage blocks and
    /// an IndexManifest block to the volume. Returns the MetaIndex and its
    /// BlockLocation.
    pub async fn finalize<W: StorageWriter>(
        &mut self,
        volume_writer: &mut era_volume::VolumeWriter<W>,
        session: &KeySession,
        volume_key: &VolumeKey,
        nonce_context: [u8; 16],
    ) -> Result<(super::MetaIndex, era_common::BlockLocation)> {
        self.finalize_with_starting_block_id(
            volume_writer,
            session,
            volume_key,
            nonce_context,
            u64::from(volume_writer.block_count()),
        )
        .await
    }

    pub async fn finalize_with_starting_block_id<W: StorageWriter>(
        &mut self,
        volume_writer: &mut era_volume::VolumeWriter<W>,
        session: &KeySession,
        volume_key: &VolumeKey,
        nonce_context: [u8; 16],
        starting_block_id: u64,
    ) -> Result<(super::MetaIndex, era_common::BlockLocation)> {
        use era_common::BlockId;

        // V19-F7: Redb ReadTransaction and &mut VolumeWriter require synchronous read batching before async writes.
        self.flush_buffer()?;

        let mut meta = super::MetaIndex::new();
        // V14-F1 fix: 4-byte domain tag for index nonces.
        let mut index_nonce_context = nonce_context;
        index_nonce_context[0..4].copy_from_slice(b"IDX\x01");

        const INDEX_FINALIZE_BATCH_PAGES: usize = 16;
        // V22-F2 fix: Pre-allocate encrypted_blocks Vec using estimated_pages (capped per batch).
        let estimated_pages = self
            .store
            .entry_count()
            .div_ceil(crate::ENTRIES_PER_PAGE)
            .max(1);
        let batch_cap = estimated_pages.min(INDEX_FINALIZE_BATCH_PAGES);
        let _prealloc: Vec<(EncryptedMacroBlock, ChunkHash, ChunkHash, BlockId)> =
            Vec::with_capacity(batch_cap);

        let page_count = self.store.entry_count().div_ceil(crate::ENTRIES_PER_PAGE);
        let page_count_u64 = u64::try_from(page_count)
            .map_err(|_| EraError::IndexError("Index page count exceeds u64::MAX".into()))?;
        let final_manifest_block_id = starting_block_id
            .checked_add(page_count_u64)
            .ok_or_else(|| EraError::IndexError("Index block ID range overflow".into()))?;
        u32::try_from(final_manifest_block_id).map_err(|_| {
            EraError::IndexError(format!(
                "Index block ID range starting at {} with {} pages exceeds u32::MAX",
                starting_block_id, page_count
            ))
        })?;

        let db = self.store.clone_db()?;
        let archive_id = self.archive_id;
        let epoch_id = self.epoch_id;
        let mut block_id_counter = starting_block_id;
        let volume_index = volume_writer.volume_sequence() as u32;
        let mut cursor: Option<ChunkHash> = None;
        loop {
            let (encrypted_blocks, next_cursor, next_block_id) =
                Self::serialize_and_encrypt_page_batch(
                    &db,
                    session,
                    volume_key,
                    index_nonce_context,
                    archive_id,
                    epoch_id,
                    volume_index,
                    cursor,
                    block_id_counter,
                    INDEX_FINALIZE_BATCH_PAGES,
                    batch_cap,
                )
                .await?;

            block_id_counter = next_block_id;
            if encrypted_blocks.is_empty() {
                break;
            }

            // Write encrypted batch blocks to volume (async) and record in MetaIndex
            for (encrypted_block, min_hash, max_hash, block_id) in encrypted_blocks {
                let location = volume_writer
                    .write_canonical_block(&encrypted_block, BlockType::IndexPage)
                    .await?;

                meta.add_page(
                    min_hash,
                    max_hash,
                    block_id,
                    location.physical_offset,
                    location.encrypted_size,
                )?;
            }

            cursor = next_cursor;
            if cursor.is_none() {
                break;
            }
        }

        // Use the same right-sized Bloom filter as the disk-space estimate.
        let entry_count = self.store.entry_count();
        let cached_bloom_bytes = match &self.cached_right_sized_bloom {
            Some((cached_count, bytes)) if *cached_count == entry_count => Some(bytes.clone()),
            _ => None,
        };
        let cached_store_bloom = if cached_bloom_bytes.is_none() {
            self.store.cached_right_sized_bloom_clone()
        } else {
            None
        };
        let worker_session = session.try_clone()?;
        let worker_vk = volume_key.try_clone()?;
        let manifest_block_id = BlockId::new(block_id_counter);

        let (meta, bloom_bytes, manifest_encrypted_block) = tokio::task::spawn_blocking(
            move || -> Result<(super::MetaIndex, Vec<u8>, EncryptedMacroBlock)> {
                let bloom_bytes = if let Some(bytes) = cached_bloom_bytes {
                    bytes
                } else if let Some(bloom) = cached_store_bloom {
                    super::serialize_bloom(&bloom)?
                } else {
                    let bloom = IndexStore::build_right_sized_bloom_from_db(&db, entry_count)?;
                    super::serialize_bloom(&bloom)?
                };
                meta.set_bloom_filter(bloom_bytes.clone())?;

                let meta_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&meta)
                    .map_err(|e| EraError::Serialization(e.to_string()))?;
                if meta_bytes.len() > crate::MAX_META_INDEX_SIZE {
                    return Err(EraError::IndexError(format!(
                        "MetaIndex size {} exceeds maximum {}",
                        meta_bytes.len(),
                        crate::MAX_META_INDEX_SIZE
                    )));
                }

                let manifest_key = worker_session.derive_block_key(
                    &worker_vk,
                    manifest_block_id.sequence(),
                    &index_nonce_context,
                )?;
                let manifest_derived_key = manifest_key.to_derived_key()?;
                let encrypted_manifest = era_crypto::encrypt_with_context_for_type(
                    &manifest_derived_key,
                    &index_nonce_context,
                    &archive_id,
                    epoch_id,
                    volume_index,
                    BlockType::IndexManifest,
                    manifest_block_id,
                    &meta_bytes,
                )?;
                if encrypted_manifest.len() > era_volume::MAX_SHARD_SIZE {
                    return Err(EraError::IndexError(format!(
                        "Encrypted MetaIndex size {} exceeds MAX_SHARD_SIZE ({})",
                        encrypted_manifest.len(),
                        era_volume::MAX_SHARD_SIZE
                    )));
                }

                let manifest_encrypted_block = EncryptedMacroBlock {
                    block_id: manifest_block_id,
                    data: encrypted_manifest,
                    original_size: u32::try_from(meta_bytes.len()).map_err(|_| {
                        EraError::IndexError(format!(
                            "MetaIndex size {} exceeds u32::MAX",
                            meta_bytes.len()
                        ))
                    })?,
                    compressed_size: u32::try_from(meta_bytes.len()).map_err(|_| {
                        EraError::IndexError(format!(
                            "MetaIndex size {} exceeds u32::MAX",
                            meta_bytes.len()
                        ))
                    })?,
                    chunk_count: 0,
                };
                Ok((meta, bloom_bytes, manifest_encrypted_block))
            },
        )
        .await
        .map_err(|e| EraError::AsyncError(format!("Index manifest finalize task failed: {e}")))??;
        self.cached_right_sized_bloom = Some((entry_count, bloom_bytes));

        // Write MetaIndex as IndexManifest block
        let mut manifest_location = volume_writer
            .write_canonical_block(&manifest_encrypted_block, BlockType::IndexManifest)
            .await?;
        manifest_location.slot_index =
            u32::try_from(manifest_block_id.sequence()).map_err(|_| {
                EraError::IndexError(format!(
                    "manifest block_id {} exceeds u32::MAX",
                    manifest_block_id.sequence()
                ))
            })?;

        Ok((meta, manifest_location))
    }

    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    async fn serialize_and_encrypt_page_batch(
        db: &crate::store::StoreDb,
        session: &KeySession,
        volume_key: &VolumeKey,
        index_nonce_context: [u8; 16],
        archive_id: [u8; 16],
        epoch_id: u32,
        volume_index: u32,
        batch_cursor: Option<ChunkHash>,
        batch_start_block_id: u64,
        max_pages: usize,
        batch_cap: usize,
    ) -> Result<(
        Vec<(EncryptedMacroBlock, ChunkHash, ChunkHash, BlockId)>,
        Option<ChunkHash>,
        u64,
    )> {
        let worker_db = db.clone();
        let worker_session = session.try_clone()?;
        let worker_vk = volume_key.try_clone()?;
        tokio::task::spawn_blocking(move || -> Result<_> {
            let (pages, next_cursor) =
                IndexStore::read_sorted_page_batch_from_db(&worker_db, batch_cursor, max_pages)?;
            if pages.is_empty() {
                return Ok((Vec::new(), next_cursor, batch_start_block_id));
            }

            let mut blocks = Vec::with_capacity(pages.len().min(batch_cap));
            let mut counter = batch_start_block_id;
            for page in pages {
                let page_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&page)
                    .map_err(|e| EraError::Serialization(e.to_string()))?;

                let block_id = BlockId::new(counter);
                let block_key = worker_session.derive_block_key(
                    &worker_vk,
                    block_id.sequence(),
                    &index_nonce_context,
                )?;
                let derived_key = block_key.to_derived_key()?;
                let encrypted_data = era_crypto::encrypt_with_context_for_type(
                    &derived_key,
                    &index_nonce_context,
                    &archive_id,
                    epoch_id,
                    volume_index,
                    BlockType::IndexPage,
                    block_id,
                    &page_bytes,
                )?;

                let encrypted_block = EncryptedMacroBlock {
                    block_id,
                    data: encrypted_data,
                    original_size: u32::try_from(page_bytes.len()).map_err(|_| {
                        EraError::IndexError(format!(
                            "IndexPage size {} exceeds u32::MAX",
                            page_bytes.len()
                        ))
                    })?,
                    compressed_size: u32::try_from(page_bytes.len()).map_err(|_| {
                        EraError::IndexError(format!(
                            "IndexPage size {} exceeds u32::MAX",
                            page_bytes.len()
                        ))
                    })?,
                    chunk_count: u16::try_from(page.len()).map_err(|_| {
                        EraError::IndexError(format!(
                            "IndexPage entry count {} exceeds u16::MAX",
                            page.len()
                        ))
                    })?,
                };

                blocks.push((
                    encrypted_block,
                    *page.min_hash(),
                    *page.max_hash(),
                    block_id,
                ));
                counter += 1;
            }
            Ok((blocks, next_cursor, counter))
        })
        .await
        .map_err(|e| EraError::AsyncError(format!("Index page finalize task failed: {e}")))?
    }
}

impl Drop for IndexBuilder {
    fn drop(&mut self) {
        if self.is_dirty() {
            tracing::warn!(
                "IndexBuilder dropped with {} unflushed entries",
                self.buffer.len()
            );
        }
        if self.store.should_keep_on_drop() {
            if let Err(e) = self.flush_buffer() {
                tracing::error!("Failed to flush buffer in Drop: {}", e);
            }
        } else {
            // Ephemeral staging file is deleted immediately on IndexStore::drop; discard
            // buffered entries cleanly rather than flushing or pinning stale /tmp files.
            self.buffer.clear();
            self.pending_hashes.clear();
        }
    }
}

impl IndexBuilder {
    /// Returns `true` if there are unflushed entries in the in-memory buffer.
    pub fn is_dirty(&self) -> bool {
        !self.buffer.is_empty()
    }

    /// Consume the builder, flushing any remaining buffered entries.
    ///
    /// Unlike `Drop`, this method propagates flush errors to the caller.
    /// After `close()` returns, Drop still runs but the buffer is empty,
    /// so no data is at risk.
    pub fn close(mut self) -> Result<()> {
        self.flush_buffer()?;
        Ok(())
    }

    /// Explicitly discard the builder and remove the staging file.
    ///
    /// Removes the staging file while the DB handle is still held,
    /// eliminating the TOCTOU window in Drop (V6-F10 fix).
    pub fn discard(mut self) -> Result<()> {
        // V13-F9 fix: skip flush — buffer entries are about to be deleted anyway.
        // Clear the buffer to prevent the Drop warning about unflushed entries.
        self.buffer.clear();
        self.pending_hashes.clear();
        self.store.discard()?;
        Ok(())
        // Drop runs but store.read_only=true, so no double-remove
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use era_common::{BlockId, VolumeId};

    fn test_hash(value: u64) -> ChunkHash {
        let mut bytes = [0u8; 32];
        bytes[24..32].copy_from_slice(&value.to_be_bytes());
        ChunkHash::from_bytes(bytes)
    }

    #[test]
    fn test_builder_insert() {
        let mut builder = IndexBuilder::new(1024 * 1024).unwrap();

        for i in 0..100u64 {
            let entry = IndexEntry::new(
                test_hash(i),
                VolumeId::new(),
                BlockId::new(i / 100),
                (i % 100) as u32 * 1024,
                1024,
            )
            .expect("valid entry");
            builder.insert(entry).unwrap();
        }

        assert_eq!(builder.entry_count(), 100);
    }

    #[test]
    fn test_bloom_filter() {
        let mut builder = IndexBuilder::new_default().unwrap();

        for i in 0..1000u64 {
            let entry = IndexEntry::new(
                test_hash(i),
                VolumeId::new(),
                BlockId::new(i / 100),
                (i % 100) as u32 * 1024,
                1024,
            )
            .expect("valid entry");
            builder.insert(entry).unwrap();
        }

        // Check all inserted hashes are found
        for i in 0..1000u64 {
            assert!(builder.bloom_contains(&test_hash(i)));
        }

        // Check false positive rate on non-existent hashes
        let mut false_positives = 0;
        for i in 1000..2000u64 {
            if builder.bloom_contains(&test_hash(i)) {
                false_positives += 1;
            }
        }

        // Should be < 20 false positives (2% of 1000 queries)
        assert!(false_positives < 20);
    }

    #[test]
    fn test_insert_tracks_pending_hashes_without_polluting_store_bloom() {
        let mut builder = IndexBuilder::new_default().unwrap().with_batch_size(16);
        let entry =
            IndexEntry::new(test_hash(777), VolumeId::new(), BlockId::new(0), 0, 1024).unwrap();
        builder.insert(entry).unwrap();

        assert!(
            builder.bloom_contains(&test_hash(777)),
            "builder must report buffered pending hash in bloom_contains"
        );
        assert!(
            !builder.store().bloom_contains(&test_hash(777)),
            "unflushed buffered hash must not be set in store.bloom before commit"
        );
    }

    #[test]
    fn r4_m21_insert_rolls_back_on_flush_failure_and_dirty_drop_does_not_leak() {
        let mut builder = IndexBuilder::new_default().unwrap().with_batch_size(2);
        let e1 = IndexEntry::new(test_hash(1), VolumeId::new(), BlockId::new(0), 0, 512).unwrap();
        let e2 = IndexEntry::new(test_hash(2), VolumeId::new(), BlockId::new(0), 512, 512).unwrap();

        builder.insert(e1).unwrap();
        builder.store.set_read_only_for_test();

        let err = builder.insert(e2);
        assert!(err.is_err(), "flush against read-only store must error");
        assert!(
            !builder.bloom_contains(&test_hash(2)),
            "R4-M21: failed insert must roll back e2 from pending_hashes"
        );
        assert_eq!(
            builder.get(&test_hash(2)).unwrap(),
            None,
            "R4-M21: failed insert must roll back e2 from buffer"
        );
        assert_eq!(
            builder.get(&test_hash(1)).unwrap(),
            Some(e1),
            "R4-M21: earlier buffered entry e1 must remain intact"
        );

        // Dropping a dirty builder whose staging file is ephemeral must unlink cleanly without leaking.
        let temp_dir = tempfile::TempDir::new().unwrap();
        let db_path = temp_dir.path().join("dirty_drop_no_leak.redb");
        {
            let mut dirty_builder = IndexBuilder::with_path(&db_path, 1024 * 1024)
                .unwrap()
                .with_batch_size(100);
            dirty_builder.insert(e1).unwrap();
            dirty_builder.store.set_read_only_for_test();
        }
        assert!(
            !db_path.exists(),
            "R4-M21: dirty drop on unkept staging DB must never leak temp file even if store cannot flush"
        );
    }
}
