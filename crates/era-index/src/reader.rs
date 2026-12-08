//! # IndexReader - Bloom + L1 + L2 Lookup
//!
//! Reads the finalized index structure efficiently.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bloomfilter::Bloom;

use super::{IndexEntry, IndexPage, MetaIndex, MAX_META_INDEX_SIZE};
use era_common::{BlockId, BlockLocation, BlockType, ChunkHash, EraError, Result, VolumeId};
use era_crypto::{KeySession, VolumeKey};
use era_storage::StorageReader;
use era_volume::VolumeReader;

const DEFAULT_COLD_RECOVERY_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RECOVERY_CANDIDATES: u64 = 100_000;
const METADATA_BLOCK_ID_BASE: u64 = 1u64 << 31;
const MAX_TOTAL_MANIFEST_DECRYPT_ATTEMPTS: usize = 32_768;
const MAX_MANIFEST_SCAN_BLOCKS: usize = 64;
const MAX_EXTENDED_MANIFEST_SCAN: usize = 4;

// ── Legacy format types for backward-compatible deserialization ──
// rkyv 0.7 is layout-locked: adding fields to PagePointer changes the binary
// layout. Archives written before the direct-read optimization have a 3-field
// PagePointer. These types allow deserializing old MetaIndex blobs.

#[derive(
    Debug, Clone, Copy, rkyv::Archive, rkyv::Deserialize, rkyv::Serialize, bytecheck::CheckBytes,
)]
struct LegacyPagePointer {
    min_hash: ChunkHash,
    max_hash: ChunkHash,
    block_id: BlockId,
}

#[derive(
    Debug, Clone, rkyv::Archive, rkyv::Deserialize, rkyv::Serialize, bytecheck::CheckBytes,
)]
struct LegacyMetaIndex {
    pages: Vec<LegacyPagePointer>,
    bloom_filter: Vec<u8>,
}

/// Deserialize a MetaIndex from rkyv bytes, validating size bounds, alignment,
/// and archived structural invariants BEFORE allocating collections.
///
/// Falls back to the legacy 3-field `LegacyPagePointer` format when modern decoding
/// does not apply (`physical_offset=0, encrypted_size=0` signals scan recovery).
fn deserialize_meta_index(data: &[u8]) -> Result<MetaIndex> {
    validate_rkyv_size(data, MIN_META_INDEX_SIZE, MAX_META_INDEX_SIZE, "MetaIndex")?;
    let mut aligned = rkyv::util::AlignedVec::<16>::with_capacity(data.len());
    aligned.extend_from_slice(data);

    if let Ok(archived) = rkyv::access::<rkyv::Archived<MetaIndex>, rkyv::rancor::Error>(&aligned) {
        if archived.pages.len() > super::MAX_META_PAGES {
            return Err(EraError::IndexError(format!(
                "MetaIndex archived page count {} exceeds maximum {}",
                archived.pages.len(),
                super::MAX_META_PAGES
            )));
        }
        if archived.bloom_filter.len() > MAX_META_INDEX_SIZE {
            return Err(EraError::IndexError(format!(
                "MetaIndex archived bloom size {} exceeds maximum {}",
                archived.bloom_filter.len(),
                MAX_META_INDEX_SIZE
            )));
        }
        let meta = rkyv::deserialize::<MetaIndex, rkyv::rancor::Error>(archived)
            .map_err(|e| EraError::Deserialization(e.to_string()))?;
        validate_meta_index(&meta)?;
        return Ok(meta);
    }

    tracing::info!("MetaIndex new-format deserialization failed, trying legacy format");
    let archived_legacy =
        rkyv::access::<rkyv::Archived<LegacyMetaIndex>, rkyv::rancor::Error>(&aligned)
            .map_err(|e| EraError::Deserialization(format!("Legacy MetaIndex: {e}")))?;
    if archived_legacy.pages.len() > super::MAX_META_PAGES {
        return Err(EraError::IndexError(format!(
            "Legacy MetaIndex archived page count {} exceeds maximum {}",
            archived_legacy.pages.len(),
            super::MAX_META_PAGES
        )));
    }
    if archived_legacy.bloom_filter.len() > MAX_META_INDEX_SIZE {
        return Err(EraError::IndexError(format!(
            "Legacy MetaIndex archived bloom size {} exceeds maximum {}",
            archived_legacy.bloom_filter.len(),
            MAX_META_INDEX_SIZE
        )));
    }
    let legacy = rkyv::deserialize::<LegacyMetaIndex, rkyv::rancor::Error>(archived_legacy)
        .map_err(|e| EraError::Deserialization(format!("Legacy MetaIndex: {e}")))?;

    let mut meta = MetaIndex::new();
    for lp in &legacy.pages {
        meta.add_page(lp.min_hash, lp.max_hash, lp.block_id, 0, 0)?;
    }
    meta.set_bloom_filter(legacy.bloom_filter)?;
    validate_meta_index(&meta)?;
    Ok(meta)
}

/// Deserialize an L2 `IndexPage` from potentially unaligned bytes, pre-checking
/// archived bounds before allocation and validating page structural invariants.
fn deserialize_index_page(data: &[u8]) -> Result<IndexPage> {
    validate_rkyv_size(data, MIN_INDEX_PAGE_SIZE, MAX_INDEX_PAGE_SIZE, "IndexPage")?;
    let mut aligned = rkyv::util::AlignedVec::<16>::with_capacity(data.len());
    aligned.extend_from_slice(data);
    let archived = rkyv::access::<rkyv::Archived<IndexPage>, rkyv::rancor::Error>(&aligned)
        .map_err(|e| EraError::Deserialization(e.to_string()))?;
    if archived.entries.is_empty() || archived.entries.len() > super::ENTRIES_PER_PAGE {
        return Err(EraError::InvalidFormat(format!(
            "IndexPage archived entry count {} out of bounds [1, {}]",
            archived.entries.len(),
            super::ENTRIES_PER_PAGE
        )));
    }
    let page = rkyv::deserialize::<IndexPage, rkyv::rancor::Error>(archived)
        .map_err(|e| EraError::Deserialization(e.to_string()))?;
    page.validate()?;
    Ok(page)
}

/// Build priority and extended candidate block ID lists for footer-less manifest discovery.
///
/// Priority candidates cover hinted positions around `page_count_hint`, `volume_block_count`,
/// and the initial 512 slots of both the normal and metadata (`>= 2^31`) namespaces so valid
/// earlier manifests behind trailing corrupted ones resolve cleanly without quadratic probing.
fn build_manifest_candidate_passes(
    page_count_hint: u64,
    volume_block_count: u64,
) -> (Vec<u64>, Vec<u64>) {
    let mut seen = HashSet::new();
    let mut priority = Vec::new();
    let mut push_priority = |id: u64| {
        if seen.insert(id) {
            priority.push(id);
        }
    };

    for base in [
        page_count_hint,
        METADATA_BLOCK_ID_BASE.saturating_add(page_count_hint),
        volume_block_count,
        METADATA_BLOCK_ID_BASE.saturating_add(volume_block_count),
    ] {
        push_priority(base);
        for delta in 1..=64u64 {
            push_priority(base.saturating_add(delta));
            if let Some(below) = base.checked_sub(delta) {
                push_priority(below);
            }
        }
    }
    for offset in 0..512u64 {
        push_priority(offset);
        push_priority(METADATA_BLOCK_ID_BASE.saturating_add(offset));
    }

    let upper_bound = if volume_block_count > 0 {
        volume_block_count.saturating_add(1)
    } else {
        page_count_hint
            .saturating_add(1)
            .saturating_mul(4)
            .max(1024)
    }
    .min(MAX_RECOVERY_CANDIDATES);

    let meta_upper = upper_bound
        .max(page_count_hint.saturating_add(64))
        .clamp(16_384, MAX_RECOVERY_CANDIDATES);

    let max_scan = upper_bound.max(meta_upper);
    let mut extended = Vec::new();
    for offset in 512..max_scan {
        if offset < upper_bound && seen.insert(offset) {
            extended.push(offset);
        }
        if offset < meta_upper {
            let meta_id = METADATA_BLOCK_ID_BASE.saturating_add(offset);
            if seen.insert(meta_id) {
                extended.push(meta_id);
            }
        }
    }

    (priority, extended)
}

/// Simplified location result — includes volume_id for multi-volume lookups
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexLocation {
    pub volume_id: VolumeId,
    pub block_id: BlockId,
    pub offset: u32,
    pub length: u32,
}

// V25-F1 fix: add accessor methods to IndexLocation for encapsulation parity with IndexEntry/PagePointer.
impl IndexLocation {
    /// Get the volume ID.
    #[must_use]
    pub fn volume_id(&self) -> VolumeId {
        self.volume_id
    }

    /// Get the block ID.
    #[must_use]
    pub fn block_id(&self) -> BlockId {
        self.block_id
    }

    /// Get the offset within the block.
    #[must_use]
    pub fn offset(&self) -> u32 {
        self.offset
    }

    /// Get the length of the chunk.
    #[must_use]
    pub fn length(&self) -> u32 {
        self.length
    }
}

/// IndexReader provides fast lookups via Bloom + L1 + L2
pub struct IndexReader {
    /// L1 Meta-Index (sparse directory)
    meta: MetaIndex,
    /// Bloom filter (deserialized)
    bloom: Bloom<ChunkHash>,

    /// In-memory page storage (for cold recovery mode)
    embedded_pages: HashMap<BlockId, Arc<IndexPage>>,

    archive_id: [u8; 16],
    epoch_id: u32,
}

/// V21-F7 fix: Minimum valid serialized IndexPage size.
/// Derivation: rkyv ArchivedVec header (8 bytes) + ArchivedChunkHash (32 bytes) × 2
/// + at least 1 archived IndexEntry (~48 bytes) + rkyv alignment padding ≈ 64 bytes minimum.
const MIN_INDEX_PAGE_SIZE: usize = 64;

/// V21-F7 fix: Maximum valid serialized IndexPage size.
/// Derivation: ENTRIES_PER_PAGE (8192) × sizeof(archived IndexEntry) (~64 bytes)
/// + 2 × ArchivedChunkHash (32 bytes each) + rkyv Vec header + alignment
///   = ~524,288 + overhead ≈ 1MB. Rounded up to account for rkyv alignment requirements.
const MAX_INDEX_PAGE_SIZE: usize = 1024 * 1024;

/// Minimum valid serialized MetaIndex size (~40 bytes: rkyv overhead + bloom filter header)
const MIN_META_INDEX_SIZE: usize = 48;

fn verify_recovered_meta_commitment(
    meta: &MetaIndex,
    raw_decrypted: &[u8],
    expected_commitment: Option<&[u8; 32]>,
) -> Result<()> {
    let Some(expected) = expected_commitment else {
        return Ok(());
    };
    let canonical = meta.commitment_bytes()?;
    if era_crypto::verify_index_commitment(&canonical, expected).is_ok()
        || era_crypto::verify_index_commitment(raw_decrypted, expected).is_ok()
    {
        return Ok(());
    }
    Err(EraError::index_commitment_mismatch())
}

/// Validate that serialized rkyv data falls within expected size bounds.
/// Returns `EraError::IndexError` if the data is outside the valid range.
fn validate_rkyv_size(data: &[u8], min: usize, max: usize, type_name: &str) -> Result<()> {
    if data.len() < min || data.len() > max {
        return Err(EraError::IndexError(format!(
            "{} data size {} is outside valid range [{}, {}]",
            type_name,
            data.len(),
            min,
            max,
        )));
    }
    Ok(())
}

/// V18-F2: Validate MetaIndex structural invariants after deserialization.
/// Checks: page count within bounds, min_hash <= max_hash per page,
/// pages in ascending non-overlapping order, unique block_ids.
fn validate_meta_index(meta: &MetaIndex) -> Result<()> {
    if meta.pages().len() > super::MAX_META_PAGES {
        return Err(EraError::IndexError(format!(
            "MetaIndex has {} pages, exceeds maximum {}",
            meta.pages().len(),
            super::MAX_META_PAGES
        )));
    }
    let mut seen_block_ids = HashSet::new();
    for (i, page) in meta.pages().iter().enumerate() {
        if page.min_hash > page.max_hash {
            return Err(EraError::IndexError(format!(
                "MetaIndex page {} has inverted hash range",
                i
            )));
        }
        if i > 0 {
            let prev = &meta.pages()[i - 1];
            if page.min_hash <= prev.max_hash {
                return Err(EraError::IndexError(format!(
                    "MetaIndex pages {} and {} overlap",
                    i - 1,
                    i
                )));
            }
        }
        if !seen_block_ids.insert(page.block_id) {
            return Err(EraError::IndexError(format!(
                "MetaIndex has duplicate block_id {}",
                page.block_id.sequence()
            )));
        }
    }
    Ok(())
}

/// Maximum entries allowed in from_memory() to prevent OOM (V6-F3)
pub const MAX_MEMORY_ENTRIES: usize = crate::ENTRIES_PER_PAGE * 10_000;

/// Maximum pages allowed in from_pages() to prevent OOM (V6-F3)
pub const MAX_PAGES: usize = 10_000;

struct PageDecryptCtx<'a> {
    session: &'a KeySession,
    volume_key: &'a VolumeKey,
    nonce_ctx: &'a [u8; 16],
    archive_id: &'a [u8; 16],
    epoch_id: u32,
    volume_seq: u32,
    bounds: &'a [(BlockId, ChunkHash, ChunkHash)],
}

fn try_match_index_page(
    ctx: &PageDecryptCtx<'_>,
    page_idx: usize,
    payload: &bytes::Bytes,
) -> Result<Option<(BlockId, IndexPage)>> {
    let (target_bid, expected_min, expected_max) = ctx.bounds[page_idx];
    let block_key =
        ctx.session
            .derive_block_key(ctx.volume_key, target_bid.sequence(), ctx.nonce_ctx)?;
    let derived_key = block_key.to_derived_key()?;

    if let Ok(decrypted_data) = era_crypto::decrypt_with_context_for_type(
        &derived_key,
        ctx.nonce_ctx,
        ctx.archive_id,
        ctx.epoch_id,
        ctx.volume_seq,
        BlockType::IndexPage,
        target_bid,
        payload,
    ) {
        if let Ok(page) = deserialize_index_page(&decrypted_data) {
            if *page.min_hash() == expected_min && *page.max_hash() == expected_max {
                return Ok(Some((target_bid, page)));
            }
        }
    }
    Ok(None)
}

async fn read_page_scan_batch<R: StorageReader>(
    volume_reader: &VolumeReader<R>,
    chunk_locs: &[BlockLocation],
    base_idx: usize,
) -> Vec<(usize, u64, bytes::Bytes)> {
    let mut batch_blocks = Vec::with_capacity(chunk_locs.len());
    for (local_idx, location) in chunk_locs.iter().enumerate() {
        let encrypted_block = match volume_reader.read_typed_block(location).await {
            Ok((BlockType::IndexPage, eb)) => eb,
            Ok((other, _)) => {
                tracing::warn!(
                    "Expected IndexPage during scan at offset {}, found {:?}",
                    location.physical_offset,
                    other
                );
                continue;
            }
            Err(e) => {
                tracing::warn!(
                    "Failed to read IndexPage block at offset {}: {}",
                    location.physical_offset,
                    e
                );
                continue;
            }
        };
        if encrypted_block.data.len() > MAX_INDEX_PAGE_SIZE + 64 {
            tracing::warn!(
                "Skipping oversized encrypted IndexPage block: {} bytes",
                encrypted_block.data.len()
            );
            continue;
        }
        batch_blocks.push((
            base_idx + local_idx,
            location.physical_offset,
            encrypted_block.data,
        ));
    }
    batch_blocks
}

impl IndexReader {
    /// Open an index from a directory
    pub fn open(meta: MetaIndex) -> Result<Self> {
        Self::open_with_context(meta, [0u8; 16], 0)
    }

    pub fn open_with_context(meta: MetaIndex, archive_id: [u8; 16], epoch_id: u32) -> Result<Self> {
        // V19-F1 fix: Validate MetaIndex structural invariants before trusting it
        validate_meta_index(&meta)?;
        // Deserialize Bloom filter using rkyv via bloom_serde
        let bloom = super::deserialize_bloom(meta.bloom_filter())?;

        Ok(Self {
            meta,
            bloom,

            embedded_pages: HashMap::new(),
            archive_id,
            epoch_id,
        })
    }

    /// Create an in-memory index reader from finalized entries
    ///
    /// This is used by ChunkIndex::finalize() to create a reader from Redb entries
    /// from merged entries without disk I/O. Entries are chunked into pages of
    /// ENTRIES_PER_PAGE to respect the L2 cache optimization.
    pub fn from_memory(meta: MetaIndex, entries: Vec<IndexEntry>) -> Result<Self> {
        Self::from_memory_with_context(meta, entries, [0u8; 16], 0)
    }

    pub fn from_memory_with_context(
        mut meta: MetaIndex,
        entries: Vec<IndexEntry>,
        archive_id: [u8; 16],
        epoch_id: u32,
    ) -> Result<Self> {
        if entries.len() > MAX_MEMORY_ENTRIES {
            return Err(EraError::IndexError(format!(
                "from_memory: {} entries exceeds maximum {} (V6-F3)",
                entries.len(),
                MAX_MEMORY_ENTRIES
            )));
        }

        // V19-F5 fix: Rebuild bloom from actual entries instead of trusting the
        // caller-provided bloom. A caller could pass a bloom that omits entries
        // (causing false negatives) or contains phantom entries. Rebuilding from
        // the ground truth (entries) guarantees bloom ↔ entries consistency.
        let mut verified_bloom: Bloom<ChunkHash> =
            Bloom::new_for_fp_rate(entries.len().max(1024), 0.01)
                .map_err(|e| EraError::IndexError(e.to_string()))?;
        for entry in &entries {
            verified_bloom.set(&entry.hash);
        }
        let bloom = verified_bloom;
        meta.clear_pages();
        // V22-F3 fix: Use try_new_presorted() instead of try_new() since entries
        // are already sorted (they come from a sorted Vec). try_new() would
        // re-sort the already-sorted chunks, adding unnecessary O(n log n) overhead.
        let embedded_pages = if !entries.is_empty() {
            let mut pages = HashMap::with_capacity(
                (entries.len() + super::ENTRIES_PER_PAGE - 1) / super::ENTRIES_PER_PAGE.max(1),
            );
            for (block_id, chunk) in entries.chunks(super::ENTRIES_PER_PAGE).enumerate() {
                let page = IndexPage::try_new_presorted(chunk.to_vec())?;
                let bid = BlockId::new(block_id as u64);
                meta.add_page(*page.min_hash(), *page.max_hash(), bid, 0, 0)?;
                pages.insert(bid, Arc::new(page));
            }
            pages
        } else {
            HashMap::new()
        };

        Ok(Self {
            meta,
            bloom,

            embedded_pages,
            archive_id,
            epoch_id,
        })
    }

    /// Create an in-memory index reader from pre-built pages.
    ///
    /// This avoids materializing all entries into a single Vec — each page
    /// is already chunked at ENTRIES_PER_PAGE boundaries by the caller.
    pub fn from_pages(meta: MetaIndex, pages: Vec<(IndexPage, BlockId)>) -> Result<Self> {
        Self::from_pages_with_context(meta, pages, [0u8; 16], 0)
    }

    pub fn from_pages_with_context(
        mut meta: MetaIndex,
        pages: Vec<(IndexPage, BlockId)>,
        archive_id: [u8; 16],
        epoch_id: u32,
    ) -> Result<Self> {
        if pages.len() > MAX_PAGES {
            return Err(EraError::IndexError(format!(
                "from_pages: {} pages exceeds maximum {} (V6-F3)",
                pages.len(),
                MAX_PAGES
            )));
        }

        // V20-F1 fix: Rebuild bloom from actual page entries instead of trusting
        // the caller-provided bloom. Same rationale as from_memory() (V19-F5):
        // a caller could pass a bloom that omits entries (false negatives) or
        // contains phantom entries. Rebuilding from ground truth guarantees
        // bloom ↔ entries consistency.
        let total_entries: usize = pages.iter().map(|(p, _)| p.len()).sum();
        let mut verified_bloom: Bloom<ChunkHash> =
            Bloom::new_for_fp_rate(total_entries.max(1024), 0.01)
                .map_err(|e| EraError::IndexError(e.to_string()))?;
        for (page, _) in &pages {
            for entry in page.entries() {
                verified_bloom.set(&entry.hash);
            }
        }
        let bloom = verified_bloom;

        meta.clear_pages();
        let mut embedded_pages = HashMap::new();
        for (page, block_id) in pages {
            meta.add_page(*page.min_hash(), *page.max_hash(), block_id, 0, 0)?;
            embedded_pages.insert(block_id, Arc::new(page));
        }

        Ok(Self {
            meta,
            bloom,

            embedded_pages,
            archive_id,
            epoch_id,
        })
    }

    /// Recover index from a volume using cold recovery (CRITICAL FOR SELF-CONTAINMENT)
    ///
    /// **Zero-Knowledge Recovery:** Reconstructs the index by:
    /// 1. Scanning volume for IndexManifest blocks (MetaIndex)
    /// 2. Scanning for IndexPage blocks
    /// 3. Decrypting and loading all pages into memory
    ///
    /// This enables recovery from an orphaned .era file with NO external metadata.
    pub async fn recover_from_volume<R: StorageReader>(
        volume_reader: &VolumeReader<R>,
        session: &KeySession,
        volume_key: &VolumeKey,
        nonce_context: [u8; 16],
        timeout: Option<Duration>,
    ) -> Result<Self> {
        Self::recover_from_volume_with_commitment(
            volume_reader,
            session,
            volume_key,
            nonce_context,
            timeout,
            None,
        )
        .await
    }

    pub async fn recover_from_volume_with_commitment<R: StorageReader>(
        volume_reader: &VolumeReader<R>,
        session: &KeySession,
        volume_key: &VolumeKey,
        nonce_context: [u8; 16],
        timeout: Option<Duration>,
        expected_commitment: Option<&[u8; 32]>,
    ) -> Result<Self> {
        let archive_id = *volume_reader.header().archive_id().0.as_bytes();
        let epoch_id = volume_reader.header().epoch_id();
        tracing::info!("Starting cold recovery from volume");
        let effective_deadline = Instant::now() + timeout.unwrap_or(DEFAULT_COLD_RECOVERY_TIMEOUT);

        // V14-F1 fix: Multi-byte domain separation for index blocks.
        // Overwriting a single byte with XOR was weak domain separation.
        // Now we use a 4-byte domain tag that clearly distinguishes index nonces.
        let mut index_nonce_context = nonce_context;
        index_nonce_context[0..4].copy_from_slice(b"IDX\x01");
        let volume_index = volume_reader.header().volume_sequence() as u32;

        // Step 1: Try to read MetaIndex from footer (fast path)
        let meta = if let Some(footer) = volume_reader.footer() {
            if footer.has_index() {
                // Footer has index location
                // VolumeId::new() creates a placeholder — VolumeReader has no volume_id()
                // accessor. read_typed_block on a single-volume reader ignores the volume_id.
                let location = BlockLocation::single(
                    era_common::VolumeId::new(),
                    footer.index_block_id(),
                    footer.index_offset(),
                    footer.index_size(),
                );

                tracing::info!("Found index in footer at offset {}", footer.index_offset());

                // Read and decrypt MetaIndex
                let (block_type, encrypted_block) =
                    volume_reader.read_typed_block(&location).await?;
                if block_type != BlockType::IndexManifest {
                    return Err(EraError::InvalidFormat(format!(
                        "Expected IndexManifest, found {:?}",
                        block_type
                    )));
                }

                // V18-F4 fix: Pre-decrypt size check — reject oversized blocks before
                // spending CPU on decryption. AEAD adds ~40 bytes overhead.
                if encrypted_block.data.len() > MAX_META_INDEX_SIZE + 64 {
                    return Err(EraError::IndexError(format!(
                        "Encrypted MetaIndex block too large: {} bytes",
                        encrypted_block.data.len()
                    )));
                }

                // Decrypt MetaIndex
                let block_id = BlockId::new(footer.index_block_id() as u64);
                let block_key = session.derive_block_key(
                    volume_key,
                    block_id.sequence(),
                    &index_nonce_context,
                )?;
                let derived_key = block_key.to_derived_key()?;
                let decrypted_data = era_crypto::decrypt_with_context_for_type(
                    &derived_key,
                    &index_nonce_context,
                    &archive_id,
                    epoch_id,
                    volume_index,
                    BlockType::IndexManifest,
                    block_id,
                    &encrypted_block.data,
                )?;

                let meta = deserialize_meta_index(&decrypted_data)?;

                // V18-F2: Validate structural invariants before trusting the MetaIndex
                validate_meta_index(&meta)?;
                crate::BloomFilterData::from_bytes(meta.bloom_filter())?;
                verify_recovered_meta_commitment(&meta, &decrypted_data, expected_commitment)?;

                Some(meta)
            } else {
                None
            }
        } else {
            None
        };

        // V20-F9 fix: Track pre-scanned page blocks from slow path to avoid
        // redundant scan in Step 3. Initialized to None; populated if slow
        // path scans for IndexPage blocks during manifest discovery.
        let mut cached_page_blocks: Option<Vec<era_common::BlockLocation>> = None;

        // Step 2: If footer doesn't have index, scan for IndexManifest (slow path)
        let meta = if let Some(m) = meta {
            tracing::info!("MetaIndex loaded from footer (fast path)");
            m
        } else {
            tracing::warn!("Footer missing or no index_root - scanning for IndexManifest blocks");
            if Instant::now() >= effective_deadline {
                return Err(EraError::IndexError(
                    "Cold recovery timed out before manifest scan".into(),
                ));
            }
            let manifest_blocks = volume_reader
                .scan_for_typed_blocks(BlockType::IndexManifest)
                .await?;

            if manifest_blocks.is_empty() {
                return Err(EraError::InvalidFormat(
                    "No IndexManifest blocks found in volume - cannot recover".into(),
                ));
            }

            // Scan for IndexPage blocks once to estimate manifest block_id and reuse in Step 3.
            let page_blocks_for_hint = match volume_reader
                .scan_for_typed_blocks(BlockType::IndexPage)
                .await
            {
                Ok(blocks) => blocks,
                Err(e) => {
                    tracing::warn!("Failed to scan for IndexPage hint blocks: {}", e);
                    Vec::new()
                }
            };
            let page_count_hint = page_blocks_for_hint.len() as u64;
            // V20-F9 fix: Cache the scan result to avoid redundant scan in Step 3
            cached_page_blocks = Some(page_blocks_for_hint);

            let (priority_candidates, extended_candidates) = build_manifest_candidate_passes(
                page_count_hint,
                volume_reader.block_count() as u64,
            );

            // V18-F3 fix: Read manifest payloads (reverse order, bounded) on the async side,
            // then offload CPU-intensive HKDF/AEAD candidate probing to spawn_blocking.
            let mut readable_manifests: Vec<bytes::Bytes> = Vec::new();
            for manifest_loc in manifest_blocks.iter().rev().take(MAX_MANIFEST_SCAN_BLOCKS) {
                let encrypted_block = match volume_reader.read_typed_block(manifest_loc).await {
                    Ok((BlockType::IndexManifest, eb)) => eb,
                    Ok((other, _)) => {
                        tracing::warn!("Expected IndexManifest during scan, found {:?}", other);
                        continue;
                    }
                    Err(e) => {
                        tracing::warn!("Failed to read manifest block: {}", e);
                        continue;
                    }
                };
                if encrypted_block.data.len() > MAX_META_INDEX_SIZE + 64 {
                    tracing::warn!(
                        "Skipping oversized encrypted MetaIndex block: {} bytes",
                        encrypted_block.data.len()
                    );
                    continue;
                }
                readable_manifests.push(encrypted_block.data);
            }

            if readable_manifests.is_empty() && !manifest_blocks.is_empty() {
                return Err(EraError::InvalidFormat(
                    "All IndexManifest blocks unreadable".into(),
                ));
            }

            let probe_session = session.try_clone()?;
            let probe_volume_key = volume_key.try_clone()?;
            let probe_expected_commitment = expected_commitment.copied();
            let probe_deadline = effective_deadline;

            let probe_outcome =
                tokio::task::spawn_blocking(move || -> Result<Option<MetaIndex>> {
                    let try_manifest_candidate = |payload: &[u8],
                                                  candidate_id: u64,
                                                  saw_commitment_mismatch: &mut bool|
                     -> Result<Option<MetaIndex>> {
                        if Instant::now() >= probe_deadline {
                            return Err(EraError::IndexError(
                                "Cold recovery timed out during candidate iteration".into(),
                            ));
                        }
                        let block_id = BlockId::new(candidate_id);
                        let block_key = probe_session.derive_block_key(
                            &probe_volume_key,
                            block_id.sequence(),
                            &index_nonce_context,
                        )?;
                        let derived_key = block_key.to_derived_key()?;

                        let Ok(decrypted_data) = era_crypto::decrypt_with_context_for_type(
                            &derived_key,
                            &index_nonce_context,
                            &archive_id,
                            epoch_id,
                            volume_index,
                            BlockType::IndexManifest,
                            block_id,
                            payload,
                        ) else {
                            return Ok(None);
                        };

                        if Instant::now() >= probe_deadline {
                            return Err(EraError::IndexError(
                                "Cold recovery timed out after successful decrypt".into(),
                            ));
                        }
                        let Ok(meta_candidate) = deserialize_meta_index(&decrypted_data) else {
                            return Ok(None);
                        };
                        if crate::BloomFilterData::from_bytes(meta_candidate.bloom_filter())
                            .is_err()
                        {
                            return Ok(None);
                        }
                        if verify_recovered_meta_commitment(
                            &meta_candidate,
                            &decrypted_data,
                            probe_expected_commitment.as_ref(),
                        )
                        .is_err()
                        {
                            *saw_commitment_mismatch = true;
                            return Ok(None);
                        }
                        tracing::info!(
                            "MetaIndex decrypted successfully with block_id={}",
                            candidate_id
                        );
                        Ok(Some(meta_candidate))
                    };

                    let mut saw_commitment_mismatch = false;
                    let mut attempts = 0usize;

                    // Pass 1: priority/hinted candidates across all readable manifests so an earlier
                    // valid manifest behind corrupt trailing ones is still recovered rapidly.
                    for payload in &readable_manifests {
                        for &candidate_id in &priority_candidates {
                            if attempts >= MAX_TOTAL_MANIFEST_DECRYPT_ATTEMPTS {
                                break;
                            }
                            attempts += 1;
                            if let Some(found) = try_manifest_candidate(
                                payload,
                                candidate_id,
                                &mut saw_commitment_mismatch,
                            )? {
                                return Ok(Some(found));
                            }
                        }
                        if attempts >= MAX_TOTAL_MANIFEST_DECRYPT_ATTEMPTS {
                            break;
                        }
                    }

                    // Pass 2: extended range (bounded across recent manifests so bogus manifests cannot DoS).
                    let extended_manifests = &readable_manifests
                        [..readable_manifests.len().min(MAX_EXTENDED_MANIFEST_SCAN)];
                    for &candidate_id in &extended_candidates {
                        for payload in extended_manifests {
                            if attempts >= MAX_TOTAL_MANIFEST_DECRYPT_ATTEMPTS {
                                break;
                            }
                            attempts += 1;
                            if let Some(found) = try_manifest_candidate(
                                payload,
                                candidate_id,
                                &mut saw_commitment_mismatch,
                            )? {
                                return Ok(Some(found));
                            }
                        }
                        if attempts >= MAX_TOTAL_MANIFEST_DECRYPT_ATTEMPTS {
                            break;
                        }
                    }

                    if saw_commitment_mismatch {
                        return Err(EraError::index_commitment_mismatch());
                    }
                    Ok(None)
                })
                .await
                .map_err(|e| {
                    EraError::IndexError(format!("Manifest recovery worker task failed: {e}"))
                })??;

            probe_outcome.ok_or_else(|| {
                EraError::Decryption(
                    "Could not decrypt IndexManifest with any candidate block ID".into(),
                )
            })?
        };

        // Step 3: Recover IndexPage blocks
        if meta.pages().is_empty() {
            let bloom = super::deserialize_bloom(meta.bloom_filter())?;
            tracing::info!("Cold recovery complete: 0 pages (empty chunk index)");
            return Ok(Self {
                meta,
                bloom,
                embedded_pages: HashMap::new(),
                archive_id,
                epoch_id,
            });
        }
        // Fast path: if all PagePointers have direct-read location data, read each
        // block by offset (O(1) per page). Fall back to scan for legacy archives.
        let all_have_offsets =
            !meta.pages().is_empty() && meta.pages().iter().all(|pp| pp.has_location());

        if all_have_offsets {
            if let Some(recovered) = Self::recover_pages_direct_read(
                volume_reader,
                session,
                volume_key,
                &index_nonce_context,
                &archive_id,
                epoch_id,
                volume_index,
                &meta,
                effective_deadline,
            )
            .await?
            {
                return Ok(recovered);
            }

            return Self::recover_pages_via_scan(
                volume_reader,
                session,
                volume_key,
                &index_nonce_context,
                &archive_id,
                epoch_id,
                &meta,
                cached_page_blocks,
                Some(effective_deadline),
            )
            .await;
        }

        // Slow path: scan-based recovery (legacy archives or fallback)
        tracing::info!("PagePointers lack location data — using scan-based recovery");
        Self::recover_pages_via_scan(
            volume_reader,
            session,
            volume_key,
            &index_nonce_context,
            &archive_id,
            epoch_id,
            &meta,
            cached_page_blocks,
            Some(effective_deadline),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn recover_pages_direct_read<R: StorageReader>(
        volume_reader: &VolumeReader<R>,
        session: &KeySession,
        volume_key: &VolumeKey,
        index_nonce_context: &[u8; 16],
        archive_id: &[u8; 16],
        epoch_id: u32,
        volume_index: u32,
        meta: &MetaIndex,
        effective_deadline: Instant,
    ) -> Result<Option<Self>> {
        let mut embedded_pages = HashMap::with_capacity(meta.pages().len());
        const DIRECT_READ_BATCH: usize = 32;
        for batch in meta.pages().chunks(DIRECT_READ_BATCH) {
            if Instant::now() >= effective_deadline {
                return Err(EraError::IndexError(
                    "Cold recovery timed out during direct-read page recovery".into(),
                ));
            }
            let mut pending_blocks = Vec::with_capacity(batch.len());
            for (local_idx, page_ptr) in batch.iter().enumerate() {
                let loc = BlockLocation::single(
                    VolumeId::new(),
                    local_idx as u32,
                    page_ptr.physical_offset(),
                    page_ptr.encrypted_size(),
                );
                let Ok((btype, enc_block)) = volume_reader.read_typed_block(&loc).await else {
                    return Ok(None);
                };
                if btype != BlockType::IndexPage || enc_block.data.len() > MAX_INDEX_PAGE_SIZE + 64
                {
                    return Ok(None);
                }
                pending_blocks.push((
                    page_ptr.block_id(),
                    page_ptr.min_hash,
                    page_ptr.max_hash,
                    enc_block.data,
                ));
            }
            let Some(decoded_batch) = Self::decode_direct_read_page_batch(
                session,
                volume_key,
                *index_nonce_context,
                *archive_id,
                epoch_id,
                volume_index,
                pending_blocks,
            )
            .await?
            else {
                return Ok(None);
            };
            for (block_id, page) in decoded_batch {
                embedded_pages.insert(block_id, Arc::new(page));
            }
        }
        let bloom_bytes = meta.bloom_filter().to_vec();
        let bloom = tokio::task::spawn_blocking(move || super::deserialize_bloom(&bloom_bytes))
            .await
            .map_err(|e| EraError::IndexError(format!("Bloom deserialize task failed: {e}")))??;
        Ok(Some(Self {
            meta: meta.clone(),
            bloom,
            embedded_pages,
            archive_id: *archive_id,
            epoch_id,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn recover_pages_via_scan<R: StorageReader>(
        volume_reader: &VolumeReader<R>,
        session: &KeySession,
        volume_key: &VolumeKey,
        index_nonce_context: &[u8; 16],
        archive_id: &[u8; 16],
        epoch_id: u32,
        meta: &MetaIndex,
        cached_page_blocks: Option<Vec<BlockLocation>>,
        deadline: Option<Instant>,
    ) -> Result<Self> {
        let effective_deadline =
            deadline.unwrap_or_else(|| Instant::now() + DEFAULT_COLD_RECOVERY_TIMEOUT);

        // Step 3: Scan for all IndexPage blocks
        // V20-F9 fix: Reuse cached page blocks from slow path if available,
        // avoiding a redundant scan_for_typed_blocks call.
        let page_blocks = if let Some(cached) = cached_page_blocks {
            tracing::info!(
                "Reusing {} cached IndexPage blocks from manifest discovery",
                cached.len()
            );
            cached
        } else {
            tracing::info!("Scanning for IndexPage blocks");
            if Instant::now() >= effective_deadline {
                return Err(EraError::IndexError(
                    "Cold recovery timed out before page scan".into(),
                ));
            }
            let blocks = volume_reader
                .scan_for_typed_blocks(BlockType::IndexPage)
                .await?;
            tracing::info!("Found {} IndexPage blocks", blocks.len());
            blocks
        };

        let mut embedded_pages = HashMap::with_capacity(meta.pages().len());
        let mut block_id_to_page_idx: BTreeMap<BlockId, usize> = meta
            .pages()
            .iter()
            .enumerate()
            .map(|(idx, p)| (p.block_id, idx))
            .collect();
        let meta_page_bounds: Vec<(BlockId, ChunkHash, ChunkHash)> = meta
            .pages()
            .iter()
            .map(|p| (p.block_id, p.min_hash, p.max_hash))
            .collect();
        let volume_seq = volume_reader.header().volume_sequence() as u32;
        let archive_id_copy = *archive_id;
        let nonce_ctx_copy = *index_nonce_context;

        const PAGE_SCAN_BATCH: usize = 32;
        for (batch_idx, chunk_locs) in page_blocks.chunks(PAGE_SCAN_BATCH).enumerate() {
            if Instant::now() >= effective_deadline {
                return Err(EraError::IndexError(
                    "Cold recovery timed out during page recovery".into(),
                ));
            }
            let batch_blocks =
                read_page_scan_batch(volume_reader, chunk_locs, batch_idx * PAGE_SCAN_BATCH).await;

            if batch_blocks.is_empty() || block_id_to_page_idx.is_empty() {
                continue;
            }

            let worker_session = session.try_clone()?;
            let worker_vk = volume_key.try_clone()?;
            let mut worker_map = std::mem::take(&mut block_id_to_page_idx);
            let bounds_snapshot = meta_page_bounds.clone();

            type PageScanBatchResult = (BTreeMap<BlockId, usize>, Vec<(BlockId, IndexPage)>);
            let (returned_map, recovered_batch) =
                tokio::task::spawn_blocking(move || -> Result<PageScanBatchResult> {
                    let ctx = PageDecryptCtx {
                        session: &worker_session,
                        volume_key: &worker_vk,
                        nonce_ctx: &nonce_ctx_copy,
                        archive_id: &archive_id_copy,
                        epoch_id,
                        volume_seq,
                        bounds: &bounds_snapshot,
                    };
                    let mut candidate_block_ids: Vec<BlockId> = Vec::new();
                    let mut matched_pages = Vec::with_capacity(batch_blocks.len());

                    for (scan_idx, phys_offset, payload) in batch_blocks {
                        if Instant::now() >= effective_deadline {
                            return Err(EraError::IndexError(
                                "Cold recovery timed out during page recovery".into(),
                            ));
                        }
                        if worker_map.is_empty() {
                            break;
                        }
                        candidate_block_ids.clear();

                        let hint_meta = bounds_snapshot.get(scan_idx).map(|&(b, _, _)| b);
                        let mut matched_entry: Option<(BlockId, IndexPage)> = None;
                        if let Some(meta_bid) = hint_meta {
                            if let Some(&page_idx) = worker_map.get(&meta_bid) {
                                matched_entry = try_match_index_page(&ctx, page_idx, &payload)?;
                            }
                        }

                        let positional_hint = BlockId::new(scan_idx as u64);
                        if matched_entry.is_none() && Some(positional_hint) != hint_meta {
                            if let Some(&page_idx) = worker_map.get(&positional_hint) {
                                matched_entry = try_match_index_page(&ctx, page_idx, &payload)?;
                            }
                        }

                        if matched_entry.is_none() {
                            candidate_block_ids.extend(
                                worker_map.keys().copied().filter(|&bid| {
                                    Some(bid) != hint_meta && bid != positional_hint
                                }),
                            );
                            for &bid in &candidate_block_ids {
                                if Instant::now() >= effective_deadline {
                                    return Err(EraError::IndexError(
                                        "Cold recovery timed out during candidate scan".into(),
                                    ));
                                }
                                if let Some(&page_idx) = worker_map.get(&bid) {
                                    if let Some(found) =
                                        try_match_index_page(&ctx, page_idx, &payload)?
                                    {
                                        matched_entry = Some(found);
                                        break;
                                    }
                                }
                            }
                        }

                        if let Some((bid, page)) = matched_entry {
                            worker_map.remove(&bid);
                            matched_pages.push((bid, page));
                        } else {
                            tracing::warn!(
                                "Failed to match IndexPage block at offset {}",
                                phys_offset
                            );
                        }
                    }

                    Ok((worker_map, matched_pages))
                })
                .await
                .map_err(|e| {
                    EraError::IndexError(format!("Page recovery worker task failed: {e}"))
                })??;

            block_id_to_page_idx = returned_map;
            for (bid, page) in recovered_batch {
                if embedded_pages.contains_key(&bid) {
                    tracing::warn!(
                        "block_id {} collision during recovery — overwriting previous page",
                        bid.sequence()
                    );
                }
                embedded_pages.insert(bid, Arc::new(page));
            }
        }

        // Completeness check: all expected pages must be recovered
        if embedded_pages.len() < meta.pages().len() {
            // V18-F12 fix: Include missing block_ids in error for debuggability
            let missing: Vec<u64> = block_id_to_page_idx
                .keys()
                .take(10)
                .map(|bid| bid.sequence())
                .collect();
            return Err(EraError::IndexError(format!(
                "Incomplete recovery: expected {} pages, recovered {}. Missing block_ids (first 10): {:?}",
                meta.pages().len(),
                embedded_pages.len(),
                missing
            )));
        }

        // Step 5: Deserialize Bloom filter using rkyv via bloom_serde
        let bloom_bytes = meta.bloom_filter().to_vec();
        let bloom = tokio::task::spawn_blocking(move || super::deserialize_bloom(&bloom_bytes))
            .await
            .map_err(|e| EraError::IndexError(format!("Bloom deserialize task failed: {e}")))??;

        tracing::info!(
            "Cold recovery complete: {} pages loaded, bloom filter restored",
            embedded_pages.len()
        );

        Ok(Self {
            meta: meta.clone(),
            bloom,

            embedded_pages,
            archive_id: *archive_id,
            epoch_id,
        })
    }

    async fn decode_direct_read_page_batch(
        session: &KeySession,
        volume_key: &VolumeKey,
        worker_nonce: [u8; 16],
        worker_archive_id: [u8; 16],
        epoch_id: u32,
        volume_index: u32,
        pending_blocks: Vec<(BlockId, ChunkHash, ChunkHash, bytes::Bytes)>,
    ) -> Result<Option<Vec<(BlockId, IndexPage)>>> {
        let worker_session = session.try_clone()?;
        let worker_vk = volume_key.try_clone()?;
        tokio::task::spawn_blocking(move || -> Result<Option<Vec<(BlockId, IndexPage)>>> {
            let mut decoded = Vec::with_capacity(pending_blocks.len());
            for (block_id, min_hash, max_hash, enc_data) in pending_blocks {
                let block_key = worker_session.derive_block_key(
                    &worker_vk,
                    block_id.sequence(),
                    &worker_nonce,
                )?;
                let derived_key = block_key.to_derived_key()?;

                let decrypted_data = match era_crypto::decrypt_with_context_for_type(
                    &derived_key,
                    &worker_nonce,
                    &worker_archive_id,
                    epoch_id,
                    volume_index,
                    BlockType::IndexPage,
                    block_id,
                    &enc_data,
                ) {
                    Ok(data) => data,
                    Err(e) => {
                        tracing::warn!(
                            "Decryption failed for PagePointer block_id={}: {}. Falling back to scan.",
                            block_id.sequence(), e
                        );
                        return Ok(None);
                    }
                };

                let page = match deserialize_index_page(&decrypted_data) {
                    Ok(val) => val,
                    Err(e) => {
                        tracing::warn!(
                            "PagePointer block_id={} IndexPage validation/deserialization failed: {}. Falling back to scan.",
                            block_id.sequence(), e
                        );
                        return Ok(None);
                    }
                };

                if *page.min_hash() != min_hash || *page.max_hash() != max_hash {
                    tracing::warn!(
                        "PagePointer block_id={} hash mismatch. Falling back to scan.",
                        block_id.sequence()
                    );
                    return Ok(None);
                }

                decoded.push((block_id, page));
            }
            Ok(Some(decoded))
        })
        .await
        .map_err(|e| EraError::IndexError(format!("Direct-read page worker task failed: {e}")))?
    }

    /// Lookup a chunk hash
    pub fn lookup(&self, hash: &ChunkHash) -> Result<Option<IndexLocation>> {
        // Step 1: Bloom filter check (fast negative lookup)
        if !self.bloom.check(hash) {
            return Ok(None);
        }

        // Step 2: Find candidate L2 page via L1 meta-index
        let page_ptr = match self.meta.find_page(hash) {
            Some(ptr) => ptr,
            None => return Ok(None), // Hash not in index range
        };

        // Step 3: Load L2 page from embedded pages
        let page = self.load_page(page_ptr.block_id)?;

        // Step 4: Binary search within L2 page
        match page.find(hash) {
            Some(entry) => Ok(Some(IndexLocation {
                volume_id: entry.volume_id,
                block_id: entry.block_id,
                offset: entry.offset,
                length: entry.length,
            })),
            None => Ok(None), // Bloom false positive
        }
    }

    /// Check if a hash might exist in the index (fast O(1) bloom filter check)
    ///
    /// This is a fast negative lookup - if this returns `false`, the hash
    /// is definitely NOT in the index. If it returns `true`, the hash
    /// MAY be in the index (bloom filters have false positives).
    ///
    /// Use this for fast deduplication checks before performing a full lookup.
    #[inline]
    pub fn bloom_contains(&self, hash: &ChunkHash) -> bool {
        self.bloom.check(hash)
    }

    /// Get the number of pages in the L1 meta-index
    pub fn meta_page_count(&self) -> usize {
        self.meta.pages().len()
    }

    /// Return read-only access to the recovered L1 `MetaIndex`.
    #[must_use]
    pub fn meta(&self) -> &MetaIndex {
        &self.meta
    }

    /// Return a recovered embedded L2 `IndexPage` by block ID, if loaded.
    #[must_use]
    pub fn page(&self, block_id: BlockId) -> Option<&IndexPage> {
        self.embedded_pages.get(&block_id).map(|p| p.as_ref())
    }

    pub fn archive_id(&self) -> &[u8; 16] {
        &self.archive_id
    }

    pub fn epoch_id(&self) -> u32 {
        self.epoch_id
    }

    /// V21-F11 fix: Get total entry count across all embedded pages.
    ///
    /// Sums entries from all embedded pages. Returns 0 if no pages are loaded.
    /// This avoids forcing callers to iterate all pages manually to get the total count.
    pub fn total_entry_count(&self) -> usize {
        self.embedded_pages.values().map(|p| p.len()).sum()
    }

    /// Iterate over all entries stored in recovered embedded pages.
    pub fn iter_entries(&self) -> impl Iterator<Item = &IndexEntry> {
        self.embedded_pages
            .values()
            .flat_map(|page| page.entries().iter())
    }

    /// Load an L2 page from embedded pages
    fn load_page(&self, block_id: BlockId) -> Result<Arc<IndexPage>> {
        // Check embedded pages first (recovery mode)
        if let Some(page) = self.embedded_pages.get(&block_id) {
            return Ok(Arc::clone(page));
        }

        // Page not found
        // V20-F6 fix: Use IndexError (not InvalidFormat) for missing embedded pages.
        // This is an index-internal lookup failure, not a format validation issue.
        Err(EraError::IndexError(format!(
            "Page {} not found in embedded index",
            block_id.sequence()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use era_common::VolumeId;

    fn test_hash(value: u64) -> ChunkHash {
        let mut bytes = [0u8; 32];
        bytes[24..32].copy_from_slice(&value.to_be_bytes());
        ChunkHash::from_bytes(bytes)
    }

    #[test]
    fn test_reader_basic() {
        // Create a simple L2 page
        let entries: Vec<IndexEntry> = (0..100)
            .map(|i| IndexEntry {
                hash: test_hash(i),
                volume_id: VolumeId::new(),
                block_id: BlockId::new(0),
                offset: i as u32 * 1024,
                length: 1024,
            })
            .collect();

        let page = IndexPage::try_new(entries.clone()).unwrap();

        // Create meta-index
        let mut meta = MetaIndex::new();

        // Create a simple bloom filter
        let mut bloom = Bloom::new_for_fp_rate(1000, 0.01).unwrap();
        for entry in &entries {
            bloom.set(&entry.hash);
        }
        // Serialize bloom filter using rkyv via bloom_serde
        let bloom_bytes = crate::serialize_bloom(&bloom).unwrap();
        meta.set_bloom_filter(bloom_bytes).unwrap();

        // Create reader using from_pages (in-memory, no filesystem)
        let reader = IndexReader::from_pages(meta, vec![(page, BlockId::new(0))]).unwrap();

        // Test positive lookup
        let result = reader.lookup(&test_hash(50)).unwrap();
        assert!(result.is_some());
        assert_eq!(result.unwrap().offset, 50 * 1024);

        // Test negative lookup
        let result = reader.lookup(&test_hash(500)).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_deserialize_meta_index_new_format() {
        let mut meta = MetaIndex::new();
        meta.add_page(test_hash(0), test_hash(999), BlockId::new(0), 4224, 1024)
            .unwrap();
        meta.add_page(
            test_hash(1000),
            test_hash(1999),
            BlockId::new(1),
            5248,
            2048,
        )
        .unwrap();
        let bloom_bytes =
            crate::serialize_bloom(&Bloom::<ChunkHash>::new_for_fp_rate(1024, 0.01).unwrap())
                .unwrap();
        meta.set_bloom_filter(bloom_bytes).unwrap();

        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&meta).expect("serialize");
        let restored = deserialize_meta_index(&bytes).expect("deserialize new format");

        assert_eq!(restored.pages().len(), 2);
        assert_eq!(restored.pages()[0].physical_offset(), 4224);
        assert_eq!(restored.pages()[0].encrypted_size(), 1024);
        assert_eq!(restored.pages()[1].physical_offset(), 5248);
        assert!(restored.pages()[0].has_location());
    }

    #[test]
    fn test_deserialize_meta_index_legacy_fallback() {
        let legacy = LegacyMetaIndex {
            pages: vec![
                LegacyPagePointer {
                    min_hash: test_hash(0),
                    max_hash: test_hash(999),
                    block_id: BlockId::new(0),
                },
                LegacyPagePointer {
                    min_hash: test_hash(1000),
                    max_hash: test_hash(1999),
                    block_id: BlockId::new(1),
                },
            ],
            bloom_filter: crate::serialize_bloom(
                &Bloom::<ChunkHash>::new_for_fp_rate(1024, 0.01).unwrap(),
            )
            .unwrap(),
        };

        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&legacy).expect("serialize legacy");

        assert!(
            rkyv::access::<rkyv::Archived<MetaIndex>, rkyv::rancor::Error>(&bytes).is_err(),
            "legacy bytes must not parse as new format"
        );

        let restored = deserialize_meta_index(&bytes).expect("legacy fallback");
        assert_eq!(restored.pages().len(), 2);
        assert_eq!(restored.pages()[0].block_id(), BlockId::new(0));
        assert_eq!(restored.pages()[1].block_id(), BlockId::new(1));
        assert_eq!(restored.pages()[0].physical_offset(), 0);
        assert_eq!(restored.pages()[0].encrypted_size(), 0);
        assert!(!restored.pages()[0].has_location());
    }

    #[test]
    fn test_page_pointer_accessors_with_offset() {
        let mut meta = MetaIndex::new();
        meta.add_page(test_hash(0), test_hash(999), BlockId::new(0), 8192, 4096)
            .unwrap();

        let pp = &meta.pages()[0];
        assert_eq!(pp.physical_offset(), 8192);
        assert_eq!(pp.encrypted_size(), 4096);
        assert_eq!(pp.block_id(), BlockId::new(0));
        assert!(pp.has_location());
    }

    #[test]
    fn test_page_pointer_zero_offset_signals_legacy() {
        let mut meta = MetaIndex::new();
        meta.add_page(test_hash(0), test_hash(999), BlockId::new(0), 0, 0)
            .unwrap();

        let pp = &meta.pages()[0];
        assert_eq!(pp.physical_offset(), 0);
        assert_eq!(pp.encrypted_size(), 0);
        assert!(!pp.has_location());
    }

    #[tokio::test]
    async fn test_recover_from_volume_allows_meta_index_over_2mib() {
        use era_common::{ArchiveConfig, ArchiveId, EncryptedMacroBlock};
        use era_crypto::{KeySession, Salt};
        use era_storage::LocalStorageBackend;
        use era_volume::{
            AccessPolicy, EncryptedVolumeKey, KeyWrapAlgorithm, RecipientSlot, RecipientType,
            SuperHeader, VolumeWriter,
        };
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());
        let volume_path = std::path::Path::new("over_2mib_meta.era");

        let salt = Salt::generate();
        let session = KeySession::new(b"pw", &salt, &era_crypto::KdfParams::fast()).unwrap();
        let volume_key = session.generate_and_wrap_volume_key().unwrap().0;
        let nonce_context = *salt.as_bytes();
        let mut index_nonce_context = nonce_context;
        index_nonce_context[0..4].copy_from_slice(b"IDX\x01");

        let archive_id = ArchiveId::new();
        let header = SuperHeader::new(
            archive_id,
            vec![RecipientSlot::new(
                RecipientType::Argon2idPassword,
                Some([0x12; 8]),
                vec![0xAB; 16],
                vec![0xCD; 48],
            )],
            ArchiveConfig::default(),
            nonce_context,
            EncryptedVolumeKey::new(
                KeyWrapAlgorithm::XChaCha20Poly1305,
                [0u8; 24],
                vec![0u8; 48],
            ),
            AccessPolicy::AnyOfN,
        )
        .unwrap();
        let archive_id_bytes = *archive_id.0.as_bytes();

        let mut writer = VolumeWriter::create(&backend, volume_path, header)
            .await
            .unwrap();

        let entry =
            IndexEntry::new(test_hash(42), VolumeId::new(), BlockId::new(0), 0, 1024).unwrap();
        let page = IndexPage::try_new(vec![entry]).unwrap();
        let page_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&page).unwrap();
        let pkey = session
            .derive_block_key(&volume_key, 0, &index_nonce_context)
            .unwrap()
            .to_derived_key()
            .unwrap();
        let enc_page = era_crypto::encrypt_with_context_for_type(
            &pkey,
            &index_nonce_context,
            &archive_id_bytes,
            0,
            0,
            BlockType::IndexPage,
            BlockId::new(0),
            &page_bytes,
        )
        .unwrap();
        let page_loc = writer
            .write_canonical_block(
                &EncryptedMacroBlock {
                    block_id: BlockId::new(0),
                    data: enc_page,
                    original_size: page_bytes.len() as u32,
                    compressed_size: page_bytes.len() as u32,
                    chunk_count: 1,
                },
                BlockType::IndexPage,
            )
            .await
            .unwrap();

        // Build > 2 MiB MetaIndex using a 2.5M-entry bloom filter (~3 MiB)
        let mut bloom = Bloom::<ChunkHash>::new_for_fp_rate(2_500_000, 0.01).unwrap();
        bloom.set(&test_hash(42));
        let bloom_bytes = crate::serialize_bloom(&bloom).unwrap();
        assert!(bloom_bytes.len() > 2 * 1024 * 1024);

        let mut meta = MetaIndex::new();
        meta.add_page(
            test_hash(42),
            test_hash(42),
            BlockId::new(0),
            page_loc.physical_offset,
            page_loc.encrypted_size,
        )
        .unwrap();
        meta.set_bloom_filter(bloom_bytes).unwrap();
        let meta_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&meta).unwrap();
        assert!(meta_bytes.len() > 2 * 1024 * 1024);

        let mkey = session
            .derive_block_key(&volume_key, 1, &index_nonce_context)
            .unwrap()
            .to_derived_key()
            .unwrap();
        let enc_meta = era_crypto::encrypt_with_context_for_type(
            &mkey,
            &index_nonce_context,
            &archive_id_bytes,
            0,
            0,
            BlockType::IndexManifest,
            BlockId::new(1),
            &meta_bytes,
        )
        .unwrap();
        let meta_loc = writer
            .write_canonical_block(
                &EncryptedMacroBlock {
                    block_id: BlockId::new(1),
                    data: enc_meta,
                    original_size: meta_bytes.len() as u32,
                    compressed_size: meta_bytes.len() as u32,
                    chunk_count: 0,
                },
                BlockType::IndexManifest,
            )
            .await
            .unwrap();
        writer
            .finalize_with_catalog(
                0,
                0,
                0,
                meta_loc.physical_offset,
                meta_loc.encrypted_size,
                1,
            )
            .await
            .unwrap();

        let reader = VolumeReader::open(&backend, volume_path).await.unwrap();
        let recovered =
            IndexReader::recover_from_volume(&reader, &session, &volume_key, nonce_context, None)
                .await
                .expect("MetaIndex > 2 MiB within MAX_SHARD_SIZE must recover");
        assert!(recovered.lookup(&test_hash(42)).unwrap().is_some());
    }

    #[test]
    fn r4_m22_deserialize_meta_index_accepts_unaligned_and_prevalidates() {
        let mut meta = MetaIndex::new();
        meta.add_page(test_hash(0), test_hash(99), BlockId::new(0), 4096, 512)
            .unwrap();
        let bloom_bytes =
            crate::serialize_bloom(&Bloom::<ChunkHash>::new_for_fp_rate(1024, 0.01).unwrap())
                .unwrap();
        meta.set_bloom_filter(bloom_bytes).unwrap();
        let raw = rkyv::to_bytes::<rkyv::rancor::Error>(&meta).unwrap();

        for shift in 1..=3usize {
            let mut buf = vec![0x5A; raw.len() + 8];
            buf[shift..shift + raw.len()].copy_from_slice(&raw);
            let parsed = deserialize_meta_index(&buf[shift..shift + raw.len()])
                .expect("R4-M22: deserialize_meta_index must accept unaligned slices");
            assert_eq!(parsed.pages().len(), 1);
        }

        // Inverted page range inside MetaIndex must be rejected even if called directly.
        let mut bad_meta = MetaIndex::new();
        bad_meta.pages.push(crate::PagePointer {
            min_hash: test_hash(200),
            max_hash: test_hash(100),
            block_id: BlockId::new(0),
            physical_offset: 0,
            encrypted_size: 0,
        });
        let bad_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&bad_meta).unwrap();
        assert!(
            deserialize_meta_index(&bad_bytes).is_err(),
            "R4-M22: deserialize_meta_index must validate structural invariants"
        );
    }

    #[tokio::test]
    async fn r4_h06_direct_and_scan_recovery_reject_unsorted_or_zero_len_index_page() {
        use era_common::{ArchiveConfig, ArchiveId, EncryptedMacroBlock};
        use era_crypto::{KeySession, Salt};
        use era_storage::LocalStorageBackend;
        use era_volume::{
            AccessPolicy, EncryptedVolumeKey, KeyWrapAlgorithm, RecipientSlot, RecipientType,
            SuperHeader, VolumeWriter,
        };
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());
        let salt = Salt::generate();
        let session = KeySession::new(b"pw", &salt, &era_crypto::KdfParams::fast()).unwrap();
        let volume_key = session.generate_and_wrap_volume_key().unwrap().0;
        let nonce_context = *salt.as_bytes();
        let mut idx_nonce = nonce_context;
        idx_nonce[0..4].copy_from_slice(b"IDX\x01");

        // Build corrupt page with matching min/max_hash but unsorted entries & zero length.
        let e1 = IndexEntry::new(test_hash(10), VolumeId::new(), BlockId::new(0), 0, 128).unwrap();
        let e2 = IndexEntry {
            hash: test_hash(50),
            volume_id: VolumeId::new(),
            block_id: BlockId::new(0),
            offset: 0,
            length: 0,
        };
        let e3 = IndexEntry::new(test_hash(90), VolumeId::new(), BlockId::new(0), 128, 64).unwrap();
        let forged_page = IndexPage {
            min_hash: test_hash(10),
            max_hash: test_hash(90),
            entries: vec![e3, e2, e1],
        };
        let page_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&forged_page).unwrap();

        for with_footer in [true, false] {
            let vol_name = if with_footer {
                std::path::Path::new("corrupt_page_direct.era")
            } else {
                std::path::Path::new("corrupt_page_scan.era")
            };
            let archive_id = ArchiveId::new();
            let header = SuperHeader::new(
                archive_id,
                vec![RecipientSlot::new(
                    RecipientType::Argon2idPassword,
                    Some([0x12; 8]),
                    vec![0xAB; 16],
                    vec![0xCD; 48],
                )],
                ArchiveConfig::default(),
                nonce_context,
                EncryptedVolumeKey::new(
                    KeyWrapAlgorithm::XChaCha20Poly1305,
                    [0u8; 24],
                    vec![0u8; 48],
                ),
                AccessPolicy::AnyOfN,
            )
            .unwrap();
            let archive_id_bytes = *archive_id.0.as_bytes();
            let mut writer = VolumeWriter::create(&backend, vol_name, header)
                .await
                .unwrap();

            let pkey = session
                .derive_block_key(&volume_key, 0, &idx_nonce)
                .unwrap()
                .to_derived_key()
                .unwrap();
            let enc_page = era_crypto::encrypt_with_context_for_type(
                &pkey,
                &idx_nonce,
                &archive_id_bytes,
                0,
                0,
                BlockType::IndexPage,
                BlockId::new(0),
                &page_bytes,
            )
            .unwrap();
            let page_loc = writer
                .write_canonical_block(
                    &EncryptedMacroBlock {
                        block_id: BlockId::new(0),
                        data: enc_page,
                        original_size: page_bytes.len() as u32,
                        compressed_size: page_bytes.len() as u32,
                        chunk_count: 3,
                    },
                    BlockType::IndexPage,
                )
                .await
                .unwrap();

            let mut meta = MetaIndex::new();
            meta.add_page(
                test_hash(10),
                test_hash(90),
                BlockId::new(0),
                if with_footer {
                    page_loc.physical_offset
                } else {
                    0
                },
                if with_footer {
                    page_loc.encrypted_size
                } else {
                    0
                },
            )
            .unwrap();
            let bloom_bytes =
                crate::serialize_bloom(&Bloom::<ChunkHash>::new_for_fp_rate(1024, 0.01).unwrap())
                    .unwrap();
            meta.set_bloom_filter(bloom_bytes).unwrap();
            let meta_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&meta).unwrap();
            let mkey = session
                .derive_block_key(&volume_key, 1, &idx_nonce)
                .unwrap()
                .to_derived_key()
                .unwrap();
            let enc_meta = era_crypto::encrypt_with_context_for_type(
                &mkey,
                &idx_nonce,
                &archive_id_bytes,
                0,
                0,
                BlockType::IndexManifest,
                BlockId::new(1),
                &meta_bytes,
            )
            .unwrap();
            let meta_loc = writer
                .write_canonical_block(
                    &EncryptedMacroBlock {
                        block_id: BlockId::new(1),
                        data: enc_meta,
                        original_size: meta_bytes.len() as u32,
                        compressed_size: meta_bytes.len() as u32,
                        chunk_count: 0,
                    },
                    BlockType::IndexManifest,
                )
                .await
                .unwrap();
            if with_footer {
                writer
                    .finalize_with_catalog(
                        0,
                        0,
                        0,
                        meta_loc.physical_offset,
                        meta_loc.encrypted_size,
                        1,
                    )
                    .await
                    .unwrap();
            } else {
                drop(writer);
            }

            let vreader = VolumeReader::open(&backend, vol_name).await.unwrap();
            let res = IndexReader::recover_from_volume(
                &vreader,
                &session,
                &volume_key,
                nonce_context,
                Some(Duration::from_secs(10)),
            )
            .await;
            assert!(
                res.is_err(),
                "R4-H06: recovery (with_footer={}) must reject unsorted/zero-length IndexPage",
                with_footer
            );
        }
    }

    #[tokio::test]
    async fn r4_h07_metadata_namespace_scan_recovery_uses_positional_hint_in_linear_time() {
        use era_common::{ArchiveConfig, ArchiveId, EncryptedMacroBlock};
        use era_crypto::{KeySession, Salt};
        use era_storage::LocalStorageBackend;
        use era_volume::{
            AccessPolicy, EncryptedVolumeKey, KeyWrapAlgorithm, RecipientSlot, RecipientType,
            SuperHeader, VolumeWriter,
        };
        use tempfile::TempDir;

        const METADATA_BASE: u64 = 1u64 << 31;
        const NUM_PAGES: u64 = 400;

        let temp_dir = TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());
        let vol_name = std::path::Path::new("meta_hint_perf.era");
        let salt = Salt::generate();
        let session = KeySession::new(b"pw", &salt, &era_crypto::KdfParams::fast()).unwrap();
        let volume_key = session.generate_and_wrap_volume_key().unwrap().0;
        let nonce_context = *salt.as_bytes();
        let mut idx_nonce = nonce_context;
        idx_nonce[0..4].copy_from_slice(b"IDX\x01");
        let archive_id = ArchiveId::new();
        let header = SuperHeader::new(
            archive_id,
            vec![RecipientSlot::new(
                RecipientType::Argon2idPassword,
                Some([0x12; 8]),
                vec![0xAB; 16],
                vec![0xCD; 48],
            )],
            ArchiveConfig::default(),
            nonce_context,
            EncryptedVolumeKey::new(
                KeyWrapAlgorithm::XChaCha20Poly1305,
                [0u8; 24],
                vec![0u8; 48],
            ),
            AccessPolicy::AnyOfN,
        )
        .unwrap();
        let archive_id_bytes = *archive_id.0.as_bytes();
        let mut writer = VolumeWriter::create(&backend, vol_name, header)
            .await
            .unwrap();

        let mut meta = MetaIndex::new();
        let mut bloom = Bloom::<ChunkHash>::new_for_fp_rate(1024, 0.01).unwrap();
        for i in 0..NUM_PAGES {
            let h = test_hash(i);
            bloom.set(&h);
            let entry = IndexEntry::new(h, VolumeId::new(), BlockId::new(i), 0, 1024).unwrap();
            let page = IndexPage::try_new(vec![entry]).unwrap();
            let page_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&page).unwrap();
            let bid = BlockId::new(METADATA_BASE + i);
            let pkey = session
                .derive_block_key(&volume_key, bid.sequence(), &idx_nonce)
                .unwrap()
                .to_derived_key()
                .unwrap();
            let enc_page = era_crypto::encrypt_with_context_for_type(
                &pkey,
                &idx_nonce,
                &archive_id_bytes,
                0,
                0,
                BlockType::IndexPage,
                bid,
                &page_bytes,
            )
            .unwrap();
            writer
                .write_canonical_block(
                    &EncryptedMacroBlock {
                        block_id: bid,
                        data: enc_page,
                        original_size: page_bytes.len() as u32,
                        compressed_size: page_bytes.len() as u32,
                        chunk_count: 1,
                    },
                    BlockType::IndexPage,
                )
                .await
                .unwrap();
            // physical_offset = 0 forces recover_pages_via_scan!
            meta.add_page(h, h, bid, 0, 0).unwrap();
        }
        let bloom_bytes = crate::serialize_bloom(&bloom).unwrap();
        meta.set_bloom_filter(bloom_bytes).unwrap();
        let meta_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&meta).unwrap();
        let manifest_bid = BlockId::new(METADATA_BASE + NUM_PAGES);
        let mkey = session
            .derive_block_key(&volume_key, manifest_bid.sequence(), &idx_nonce)
            .unwrap()
            .to_derived_key()
            .unwrap();
        let enc_meta = era_crypto::encrypt_with_context_for_type(
            &mkey,
            &idx_nonce,
            &archive_id_bytes,
            0,
            0,
            BlockType::IndexManifest,
            manifest_bid,
            &meta_bytes,
        )
        .unwrap();
        let meta_loc = writer
            .write_canonical_block(
                &EncryptedMacroBlock {
                    block_id: manifest_bid,
                    data: enc_meta,
                    original_size: meta_bytes.len() as u32,
                    compressed_size: meta_bytes.len() as u32,
                    chunk_count: 0,
                },
                BlockType::IndexManifest,
            )
            .await
            .unwrap();
        writer
            .finalize_with_catalog(
                0,
                0,
                0,
                meta_loc.physical_offset,
                meta_loc.encrypted_size,
                manifest_bid.sequence() as u32,
            )
            .await
            .unwrap();

        let vreader = VolumeReader::open(&backend, vol_name).await.unwrap();
        // Without O(1) hint, 400 pages => ~80k HKDF+AEAD ops which takes >250ms in debug;
        // with O(1) hint it completes in ~400 ops (<50ms).
        let recovered = IndexReader::recover_from_volume(
            &vreader,
            &session,
            &volume_key,
            nonce_context,
            Some(Duration::from_millis(250)),
        )
        .await
        .expect("R4-H07: metadata-namespace scan recovery must hit O(1) hint within budget");
        assert_eq!(recovered.total_entry_count(), NUM_PAGES as usize);
    }

    #[tokio::test]
    async fn r5_h18_recover_pages_via_scan_does_not_cubic_stall_on_many_pages() {
        use era_common::{ArchiveConfig, ArchiveId, EncryptedMacroBlock};
        use era_crypto::{KeySession, Salt};
        use era_storage::MemoryStorageBackend;
        use era_volume::{
            AccessPolicy, EncryptedVolumeKey, KeyWrapAlgorithm, RecipientSlot, RecipientType,
            SuperHeader, VolumeReader, VolumeWriter,
        };

        const METADATA_BASE: u64 = 1u64 << 31;
        const NUM_PAGES: u64 = 2_000;

        let salt = Salt::generate();
        let session = KeySession::new(b"pw", &salt, &era_crypto::KdfParams::fast()).unwrap();
        let volume_key = session.generate_and_wrap_volume_key().unwrap().0;
        let nonce_context = *salt.as_bytes();
        let mut idx_nonce = nonce_context;
        idx_nonce[0..4].copy_from_slice(b"IDX\x01");
        let archive_id = ArchiveId::new();
        let archive_id_bytes = *archive_id.0.as_bytes();

        let header = SuperHeader::new(
            archive_id,
            vec![RecipientSlot::new(
                RecipientType::Argon2idPassword,
                Some([0u8; 8]),
                vec![0u8; 16],
                vec![0u8; 32],
            )],
            ArchiveConfig::default(),
            nonce_context,
            EncryptedVolumeKey::new(
                KeyWrapAlgorithm::XChaCha20Poly1305,
                [0u8; 24],
                vec![0u8; 48],
            ),
            AccessPolicy::AnyOfN,
        )
        .unwrap();

        let backend = MemoryStorageBackend::new();
        let vol_name = std::path::Path::new("r5_h18_cubic.era");
        let mut writer = VolumeWriter::create(&backend, vol_name, header)
            .await
            .unwrap();

        let mut meta = MetaIndex::new();
        let mut bloom: Bloom<ChunkHash> = Bloom::new_for_fp_rate(NUM_PAGES as usize, 0.01).unwrap();
        let mut page_locs = Vec::with_capacity(NUM_PAGES as usize);

        for i in 0..NUM_PAGES {
            let h = test_hash(i);
            bloom.set(&h);
            let entry = IndexEntry::new(h, VolumeId::new(), BlockId::new(i), 0, 1024).unwrap();
            let page = IndexPage::try_new(vec![entry]).unwrap();
            let page_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&page).unwrap();
            let bid = BlockId::new(METADATA_BASE + i);
            let pkey = session
                .derive_block_key(&volume_key, bid.sequence(), &idx_nonce)
                .unwrap()
                .to_derived_key()
                .unwrap();
            let enc_page = era_crypto::encrypt_with_context_for_type(
                &pkey,
                &idx_nonce,
                &archive_id_bytes,
                0,
                0,
                BlockType::IndexPage,
                bid,
                &page_bytes,
            )
            .unwrap();
            let loc = writer
                .write_canonical_block(
                    &EncryptedMacroBlock {
                        block_id: bid,
                        data: enc_page,
                        original_size: page_bytes.len() as u32,
                        compressed_size: page_bytes.len() as u32,
                        chunk_count: 1,
                    },
                    BlockType::IndexPage,
                )
                .await
                .unwrap();
            page_locs.push(loc);
            meta.add_page(h, h, bid, 0, 0).unwrap();
        }
        meta.set_bloom_filter(crate::serialize_bloom(&bloom).unwrap())
            .unwrap();
        writer.finalize().await.unwrap();

        let vreader = VolumeReader::open(&backend, vol_name).await.unwrap();
        // With O(N^3) Vec::contains over 2,000 keys per page (~1.3e9 ops), 2s deadline expires in debug.
        let recovered = IndexReader::recover_pages_via_scan(
            &vreader,
            &session,
            &volume_key,
            &idx_nonce,
            &archive_id_bytes,
            0,
            &meta,
            Some(page_locs),
            Some(Instant::now() + Duration::from_secs(2)),
        )
        .await
        .expect("R5-H18: recover_pages_via_scan must complete O(N) well under 2s for 2,000 pages");
        assert_eq!(recovered.total_entry_count(), NUM_PAGES as usize);
    }

    #[tokio::test]
    async fn r5_m13_recover_pages_via_scan_skips_unreadable_stale_page_location() {
        use era_common::{ArchiveConfig, ArchiveId, EncryptedMacroBlock};
        use era_crypto::{KeySession, Salt};
        use era_storage::MemoryStorageBackend;
        use era_volume::{
            AccessPolicy, EncryptedVolumeKey, KeyWrapAlgorithm, RecipientSlot, RecipientType,
            SuperHeader, VolumeReader, VolumeWriter,
        };

        let salt = Salt::generate();
        let session = KeySession::new(b"pw", &salt, &era_crypto::KdfParams::fast()).unwrap();
        let volume_key = session.generate_and_wrap_volume_key().unwrap().0;
        let nonce_context = *salt.as_bytes();
        let mut idx_nonce = nonce_context;
        idx_nonce[0..4].copy_from_slice(b"IDX\x01");
        let archive_id = ArchiveId::new();
        let archive_id_bytes = *archive_id.0.as_bytes();

        let header = SuperHeader::new(
            archive_id,
            vec![RecipientSlot::new(
                RecipientType::Argon2idPassword,
                Some([0u8; 8]),
                vec![0u8; 16],
                vec![0u8; 32],
            )],
            ArchiveConfig::default(),
            nonce_context,
            EncryptedVolumeKey::new(
                KeyWrapAlgorithm::XChaCha20Poly1305,
                [0u8; 24],
                vec![0u8; 48],
            ),
            AccessPolicy::AnyOfN,
        )
        .unwrap();

        let backend = MemoryStorageBackend::new();
        let vol_name = std::path::Path::new("r5_m13_skip_bad.era");
        let mut writer = VolumeWriter::create(&backend, vol_name, header)
            .await
            .unwrap();

        // Stale non-IndexPage block at start (wrong BlockType / bogus offset)
        let bad_loc = BlockLocation::single(VolumeId::new(), 0, 128, 32);

        let h = test_hash(7);
        let mut bloom: Bloom<ChunkHash> = Bloom::new_for_fp_rate(16, 0.01).unwrap();
        bloom.set(&h);
        let entry = IndexEntry::new(h, VolumeId::new(), BlockId::new(0), 0, 512).unwrap();
        let page = IndexPage::try_new(vec![entry]).unwrap();
        let page_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&page).unwrap();
        let bid = BlockId::new(METADATA_BLOCK_ID_BASE);
        let pkey = session
            .derive_block_key(&volume_key, bid.sequence(), &idx_nonce)
            .unwrap()
            .to_derived_key()
            .unwrap();
        let enc_page = era_crypto::encrypt_with_context_for_type(
            &pkey,
            &idx_nonce,
            &archive_id_bytes,
            0,
            0,
            BlockType::IndexPage,
            bid,
            &page_bytes,
        )
        .unwrap();
        let good_loc = writer
            .write_canonical_block(
                &EncryptedMacroBlock {
                    block_id: bid,
                    data: enc_page,
                    original_size: page_bytes.len() as u32,
                    compressed_size: page_bytes.len() as u32,
                    chunk_count: 1,
                },
                BlockType::IndexPage,
            )
            .await
            .unwrap();
        writer.finalize().await.unwrap();

        let mut meta = MetaIndex::new();
        meta.add_page(h, h, bid, 0, 0).unwrap();
        meta.set_bloom_filter(crate::serialize_bloom(&bloom).unwrap())
            .unwrap();

        let vreader = VolumeReader::open(&backend, vol_name).await.unwrap();
        let recovered = IndexReader::recover_pages_via_scan(
            &vreader,
            &session,
            &volume_key,
            &idx_nonce,
            &archive_id_bytes,
            0,
            &meta,
            Some(vec![bad_loc, good_loc]),
            Some(Instant::now() + Duration::from_secs(2)),
        )
        .await
        .expect(
            "R5-M13: preceding corrupted/unreadable IndexPage must be skipped rather than aborting",
        );
        assert_eq!(recovered.total_entry_count(), 1);
    }
}
