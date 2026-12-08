//! Chunk deduplication index abstraction layer.
//!
//! This module provides a unified interface for chunk deduplication that can use
//! either in-memory HashMap (for backward compatibility) or Redb-backed
//! IndexBuilder (recommended for production).
//!
//! NOTE: MemoryChunkIndex is now internal only.
//! For production use, migrate to era_index::v2 APIs directly.

use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use era_common::{BlockId, BlockLocation, ChunkHash, Result as EraResult};
use era_index::{IndexBuilder, IndexEntry};
use parking_lot::{Condvar, Mutex, RwLock};

/// Maximum number of entries allowed in `MemoryChunkIndex` to prevent unbounded memory growth.
const MAX_MEMORY_INDEX_ENTRIES: usize = 1_000_000;
/// Maximum fast-path cache size inside `RedbChunkIndex` before falling back to Redb lookups.
const DEFAULT_MAX_CACHE_ENTRIES: usize = 256_000;

/// Trait for chunk deduplication index implementations.
///
/// Provides a unified interface for looking up and recording chunk locations,
/// whether backed by an in-memory HashMap or a persistent LSM-Tree.
pub trait ChunkIndex: Send + Sync {
    /// Check if a chunk hash exists in the index.
    fn contains(&self, hash: &ChunkHash) -> EraResult<bool>;

    /// Get the block location for a chunk hash, if it exists.
    fn get(&self, hash: &ChunkHash) -> EraResult<Option<BlockLocation>>;

    /// Record a chunk hash → block location mapping.
    fn put(&self, hash: ChunkHash, location: BlockLocation) -> EraResult<()>;

    /// Remove a chunk hash from the index.
    fn delete(&self, hash: &ChunkHash) -> EraResult<()>;

    /// Return the number of entries in the index.
    fn len(&self) -> usize;

    /// Check whether the index has no entries.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Flush any pending writes to stable storage.
    fn flush(&self) -> EraResult<()>;

    /// Begin a batch of operations (for transactional backends).
    fn start_batch(&self);

    /// Commit the current batch of operations.
    fn commit_batch(&self) -> EraResult<()>;

    /// Downcast support for accessing concrete implementations.
    fn as_any(&self) -> &dyn Any;
}

/// Simple in-memory chunk index backed by a HashMap.
///
/// Suitable for tests and small archives. Does not persist across restarts.
pub struct MemoryChunkIndex {
    map: RwLock<HashMap<ChunkHash, BlockLocation>>,
    max_entries: usize,
}

impl MemoryChunkIndex {
    /// Create a new empty in-memory chunk index.
    pub fn new() -> Self {
        Self {
            map: RwLock::new(HashMap::new()),
            max_entries: MAX_MEMORY_INDEX_ENTRIES,
        }
    }

    /// Create a new in-memory chunk index with a custom capacity limit.
    ///
    /// # Arguments
    /// * `max_entries` - Maximum number of entries allowed in the index.
    ///   When this limit is reached, further insertions will return an error.
    ///
    /// # Example
    /// ```ignore
    /// let index = MemoryChunkIndex::with_capacity(500_000);
    /// ```
    pub fn with_capacity(max_entries: usize) -> Self {
        let capped = max_entries.min(MAX_MEMORY_INDEX_ENTRIES);
        Self {
            map: RwLock::new(HashMap::with_capacity(capped)),
            max_entries: capped,
        }
    }
}

impl Default for MemoryChunkIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkIndex for MemoryChunkIndex {
    fn contains(&self, hash: &ChunkHash) -> EraResult<bool> {
        Ok(self.map.read().contains_key(hash))
    }

    fn get(&self, hash: &ChunkHash) -> EraResult<Option<BlockLocation>> {
        Ok(self.map.read().get(hash).cloned())
    }

    fn put(&self, hash: ChunkHash, location: BlockLocation) -> EraResult<()> {
        let mut map = self.map.write();
        if !map.contains_key(&hash) && map.len() >= self.max_entries {
            return Err(era_common::EraError::IntegrityError(format!(
                "MemoryChunkIndex capacity exceeded: max {} entries",
                self.max_entries
            )));
        }
        map.insert(hash, location);
        Ok(())
    }

    fn delete(&self, hash: &ChunkHash) -> EraResult<()> {
        self.map.write().remove(hash);
        Ok(())
    }

    fn len(&self) -> usize {
        self.map.read().len()
    }

    fn flush(&self) -> EraResult<()> {
        Ok(())
    }

    fn start_batch(&self) {}

    fn commit_batch(&self) -> EraResult<()> {
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Cohesive in-memory overlay state for `RedbChunkIndex`, protected by a single `RwLock`.
#[derive(Default)]
struct RedbIndexMemState {
    /// Bounded fast-path point-lookup cache for dedup during the write session.
    lookup: HashMap<ChunkHash, BlockLocation>,
    /// Tombstones for entries removed via `delete` so first-write-wins Redb entries cannot resurrect.
    deleted: HashSet<ChunkHash>,
    /// Post-delete / post-eviction updates whose latest location supersedes prior Redb rows.
    overrides: HashMap<ChunkHash, BlockLocation>,
    spilled_to_disk: bool,
    total_entries: usize,
}

/// Redb-backed chunk index for production use.
///
/// Wraps an `IndexBuilder` (Redb staging database for volume finalization)
/// alongside a cohesive in-memory overlay (for fast point lookups during the write session).
///
/// At finalization the `IndexBuilder` is extracted via `take_builder()` and
/// finalized into typed index blocks written to the volume.
pub(crate) struct RedbChunkIndex {
    /// IndexBuilder accumulates entries for volume-embedded finalization.
    builder_state: Mutex<BuilderState>,
    builder_cv: Condvar,
    /// Serializes `put`/`delete` transitions across Redb and `mem` so tombstones,
    /// `overrides`, and `total_entries` cannot interleave or drift under concurrency.
    mutation_lock: Mutex<()>,
    mem: RwLock<RedbIndexMemState>,
    max_cache_entries: usize,
}

#[allow(clippy::large_enum_variant)]
enum BuilderState {
    Ready(IndexBuilder),
    Busy,
    Taken,
}

impl RedbChunkIndex {
    /// Create a new Redb-backed chunk index.
    #[cfg(test)]
    pub fn new() -> EraResult<Self> {
        Self::new_with_context([0u8; 16], 0)
    }

    pub fn new_with_context(archive_id: [u8; 16], epoch_id: u32) -> EraResult<Self> {
        Self::with_cache_limit(archive_id, epoch_id, DEFAULT_MAX_CACHE_ENTRIES)
    }

    pub(crate) fn with_cache_limit(
        archive_id: [u8; 16],
        epoch_id: u32,
        max_cache_entries: usize,
    ) -> EraResult<Self> {
        Ok(Self {
            builder_state: Mutex::new(BuilderState::Ready(IndexBuilder::new_default_with_context(
                archive_id, epoch_id,
            )?)),
            builder_cv: Condvar::new(),
            mutation_lock: Mutex::new(()),
            mem: RwLock::new(RedbIndexMemState::default()),
            max_cache_entries,
        })
    }

    #[cfg(test)]
    pub(crate) fn in_memory_cache_len(&self) -> usize {
        self.mem.read().lookup.len()
    }

    /// Take the `IndexBuilder` out for finalization.
    ///
    /// Returns `None` if the builder was already taken.
    pub fn take_builder(&self) -> Option<IndexBuilder> {
        let mut state = self.builder_state.lock();
        loop {
            match std::mem::replace(&mut *state, BuilderState::Taken) {
                BuilderState::Ready(builder) => return Some(builder),
                BuilderState::Busy => {
                    *state = BuilderState::Busy;
                    self.builder_cv.wait(&mut state);
                }
                BuilderState::Taken => {
                    *state = BuilderState::Taken;
                    return None;
                }
            }
        }
    }
}

/// Execute a closure that may perform blocking I/O, using `block_in_place`
/// when running on a multi-threaded Tokio runtime to avoid blocking async workers.
/// On current-thread runtimes (common in tests) or outside a runtime, runs directly.
fn run_blocking_io<F, R>(f: F) -> R
where
    F: FnOnce() -> R,
{
    // block_in_place panics on current-thread runtimes, so we check first.
    // On multi-threaded runtimes, block_in_place tells Tokio to move other tasks
    // off this thread while we do I/O.
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => match handle.runtime_flavor() {
            tokio::runtime::RuntimeFlavor::MultiThread => tokio::task::block_in_place(f),
            _ => f(),
        },
        Err(_) => f(), // Not inside a Tokio runtime — just run directly
    }
}

struct BusyBuilderGuard<'a> {
    state: &'a Mutex<BuilderState>,
    cv: &'a Condvar,
    builder: Option<IndexBuilder>,
}

impl Drop for BusyBuilderGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.state.lock();
        if let Some(builder) = self.builder.take() {
            *state = BuilderState::Ready(builder);
        } else if matches!(*state, BuilderState::Busy) {
            *state = BuilderState::Taken;
        }
        self.cv.notify_all();
    }
}

impl RedbChunkIndex {
    fn try_with_builder<R, F>(&self, op: F) -> EraResult<Option<R>>
    where
        F: FnOnce(&mut IndexBuilder) -> EraResult<R>,
    {
        let builder = {
            let mut state = self.builder_state.lock();
            loop {
                match std::mem::replace(&mut *state, BuilderState::Taken) {
                    BuilderState::Ready(builder) => {
                        *state = BuilderState::Busy;
                        break builder;
                    }
                    BuilderState::Busy => {
                        *state = BuilderState::Busy;
                        self.builder_cv.wait(&mut state);
                    }
                    BuilderState::Taken => {
                        *state = BuilderState::Taken;
                        return Ok(None);
                    }
                }
            }
        };

        let mut guard = BusyBuilderGuard {
            state: &self.builder_state,
            cv: &self.builder_cv,
            builder: Some(builder),
        };
        let res = if let Some(ref mut builder) = guard.builder {
            op(builder)?
        } else {
            return Err(era_common::EraError::InvalidConfig(
                "Missing builder during index operation".into(),
            ));
        };
        drop(guard);
        Ok(Some(res))
    }

    fn put_with<R, F>(&self, op: F) -> EraResult<R>
    where
        F: FnOnce(&mut IndexBuilder) -> EraResult<R>,
    {
        self.try_with_builder(op)?.ok_or_else(|| {
            era_common::EraError::InvalidConfig(
                "Cannot insert after builder taken — finalization already started".into(),
            )
        })
    }
}

impl ChunkIndex for RedbChunkIndex {
    fn contains(&self, hash: &ChunkHash) -> EraResult<bool> {
        Ok(self.get(hash)?.is_some())
    }

    fn get(&self, hash: &ChunkHash) -> EraResult<Option<BlockLocation>> {
        {
            let mem = self.mem.read();
            if mem.deleted.contains(hash) {
                return Ok(None);
            }
            if let Some(loc) = mem.overrides.get(hash) {
                return Ok(Some(loc.clone()));
            }
            if let Some(loc) = mem.lookup.get(hash) {
                return Ok(Some(loc.clone()));
            }
            if !mem.spilled_to_disk {
                return Ok(None);
            }
        }
        let Some(entry_opt) =
            self.try_with_builder(|builder| run_blocking_io(|| builder.get(hash)))?
        else {
            return Ok(None);
        };
        Ok(entry_opt.map(|entry| {
            BlockLocation::single(
                entry.volume_id(),
                entry.block_id().sequence() as u32,
                u64::from(entry.offset()),
                entry.length(),
            )
        }))
    }

    fn put(&self, hash: ChunkHash, location: BlockLocation) -> EraResult<()> {
        let _mutation = self.mutation_lock.lock();
        let (was_deleted, in_cache, in_overrides, spilled) = {
            let mem = self.mem.read();
            (
                mem.deleted.contains(&hash),
                mem.lookup.contains_key(&hash),
                mem.overrides.contains_key(&hash),
                mem.spilled_to_disk,
            )
        };

        // Insert into IndexBuilder FIRST while keeping tombstones/overrides intact on error.
        let existed_on_disk = self.put_with(|builder| {
            run_blocking_io(|| {
                let on_disk = spilled && builder.get(&hash)?.is_some();
                let entry = IndexEntry::new(
                    hash,
                    location.volume_id,
                    BlockId::new(location.slot_index as u64),
                    0, // offset within block (not tracked at this level)
                    location.encrypted_size,
                )?;
                builder.insert(entry)?;
                Ok(on_disk)
            })
        })?;

        let mut mem = self.mem.write();
        let was_actually_deleted = mem.deleted.remove(&hash);
        debug_assert_eq!(was_deleted, was_actually_deleted);
        let already_active = !was_actually_deleted && (in_cache || in_overrides || existed_on_disk);
        if !already_active {
            mem.total_entries += 1;
        }

        if was_actually_deleted || mem.overrides.contains_key(&hash) || existed_on_disk {
            // Keep overrides authoritative over any first-write-wins Redb row across repeated updates.
            mem.lookup.remove(&hash);
            mem.overrides.insert(hash, location);
            return Ok(());
        }

        // Cache hot entries in memory up to `max_cache_entries`; evicted hashes
        // fall back cleanly to `IndexBuilder::get` on miss.
        if mem.lookup.contains_key(&hash) || mem.lookup.len() < self.max_cache_entries {
            mem.lookup.insert(hash, location);
        } else {
            mem.spilled_to_disk = true;
        }

        Ok(())
    }

    fn delete(&self, hash: &ChunkHash) -> EraResult<()> {
        let _mutation = self.mutation_lock.lock();
        let (in_cache, in_overrides, already_deleted, spilled) = {
            let mem = self.mem.read();
            (
                mem.lookup.contains_key(hash),
                mem.overrides.contains_key(hash),
                mem.deleted.contains(hash),
                mem.spilled_to_disk,
            )
        };
        let exists_on_disk = if !in_cache && !in_overrides && !already_deleted && spilled {
            self.try_with_builder(|builder| run_blocking_io(|| builder.get(hash)))?
                .flatten()
                .is_some()
        } else {
            false
        };

        let mut mem = self.mem.write();
        let mut removed = mem.lookup.remove(hash).is_some();
        if mem.overrides.remove(hash).is_some() {
            removed = true;
        }
        if removed || exists_on_disk {
            let newly_tombstoned = mem.deleted.insert(*hash);
            if removed || newly_tombstoned {
                mem.total_entries = mem.total_entries.saturating_sub(1);
            }
        }
        Ok(())
    }

    fn len(&self) -> usize {
        self.mem.read().total_entries
    }

    fn flush(&self) -> EraResult<()> {
        Ok(())
    }

    fn start_batch(&self) {}

    fn commit_batch(&self) -> EraResult<()> {
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

pub(crate) fn create_chunk_index_with_context(
    archive_id: [u8; 16],
    epoch_id: u32,
) -> EraResult<Arc<dyn ChunkIndex>> {
    Ok(Arc::new(RedbChunkIndex::new_with_context(
        archive_id, epoch_id,
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use era_common::VolumeId;

    fn create_test_location(slot: u32) -> BlockLocation {
        BlockLocation::single(VolumeId::new(), slot, slot as u64 * 4096, 4096)
    }

    #[test]
    fn test_memory_index() {
        let index = MemoryChunkIndex::new();

        let hash = ChunkHash::from_bytes([1u8; 32]);
        let location = create_test_location(0);

        assert!(!index.contains(&hash).unwrap());

        index.put(hash, location.clone()).unwrap();

        assert!(index.contains(&hash).unwrap());
        let retrieved = index.get(&hash).unwrap().unwrap();
        assert_eq!(retrieved.slot_index, location.slot_index);

        index.delete(&hash).unwrap();
        assert!(!index.contains(&hash).unwrap());
    }

    #[test]
    fn test_lsm_chunk_index() {
        let index = RedbChunkIndex::new().unwrap();

        let hash = ChunkHash::from_bytes([2u8; 32]);
        let location = create_test_location(1);

        assert!(!index.contains(&hash).unwrap());

        index.put(hash, location.clone()).unwrap();

        assert!(index.contains(&hash).unwrap());
        let retrieved = index.get(&hash).unwrap().unwrap();
        assert_eq!(retrieved.slot_index, location.slot_index);

        // Builder should have the entry
        assert!(index.take_builder().is_some());
        // Second take returns None
        assert!(index.take_builder().is_none());
    }

    #[test]
    fn test_lsm_put_fails_after_take_builder() {
        let index = RedbChunkIndex::new().unwrap();
        assert!(index.take_builder().is_some());

        let hash = ChunkHash::from_bytes([3u8; 32]);
        let location = create_test_location(2);
        let err = index.put(hash, location).unwrap_err();
        assert!(
            err.to_string()
                .contains("Cannot insert after builder taken"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn r2_02_redb_chunk_index_bounded_cache_falls_back_to_redb() {
        let index = RedbChunkIndex::with_cache_limit([0x55; 16], 1, 4).unwrap();
        let mut expected = Vec::new();
        for i in 0..20u8 {
            let mut hash_bytes = [0u8; 32];
            hash_bytes[0] = i;
            hash_bytes[31] = i.wrapping_mul(7);
            let hash = ChunkHash::from_bytes(hash_bytes);
            let loc = create_test_location(u32::from(i) + 10);
            index.put(hash, loc.clone()).unwrap();
            expected.push((hash, loc));
        }

        assert!(
            index.in_memory_cache_len() <= 4,
            "cache exceeded configured limit: {}",
            index.in_memory_cache_len()
        );
        assert_eq!(index.len(), 20);

        for (hash, loc) in &expected {
            assert!(
                index.contains(hash).unwrap(),
                "missing chunk after eviction"
            );
            let fetched = index.get(hash).unwrap().expect("get via Redb fallback");
            assert_eq!(fetched.volume_id, loc.volume_id);
            assert_eq!(fetched.slot_index, loc.slot_index);
            assert_eq!(fetched.encrypted_size, loc.encrypted_size);
        }

        let absent = ChunkHash::from_bytes([0xFE; 32]);
        assert!(!index.contains(&absent).unwrap());
        assert!(index.get(&absent).unwrap().is_none());

        assert!(index.take_builder().is_some());
        // Querying an uncached hash after take_builder returns Ok(None) cleanly.
        assert!(index.get(&expected[19].0).unwrap().is_none());
    }

    #[test]
    fn put_panic_recovers_builder_state_without_deadlock() {
        let index = RedbChunkIndex::new().unwrap();
        let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            index.put_with(|_| -> EraResult<()> {
                panic!("simulated panic while holding Busy builder state");
            })
        }));
        assert!(panic_res.is_err());

        // Subsequent put and take_builder must NOT deadlock on Busy state.
        let hash = ChunkHash::from_bytes([9u8; 32]);
        let location = create_test_location(4);
        index.put(hash, location).unwrap();
        assert!(index.contains(&hash).unwrap());
        assert!(index.take_builder().is_some());
    }

    #[test]
    fn r4_m37_redb_chunk_index_delete_prevents_resurrection_after_eviction() {
        let index = RedbChunkIndex::with_cache_limit([0u8; 16], 0, 2).unwrap();
        let h1 = ChunkHash::from_bytes([1u8; 32]);
        let h2 = ChunkHash::from_bytes([2u8; 32]);
        let h3 = ChunkHash::from_bytes([3u8; 32]);
        let l1 = create_test_location(1);
        let l2 = create_test_location(2);
        let l3 = create_test_location(3);
        let l3_new = create_test_location(33);

        index.put(h1, l1).unwrap();
        index.put(h2, l2).unwrap();
        index.put(h3, l3).unwrap();
        assert_eq!(index.len(), 3);
        assert!(index.in_memory_cache_len() <= 2);
        assert!(index.get(&h3).unwrap().is_some());

        // Delete an evicted (uncached) hash: must NOT resurrect from Redb backing builder!
        index.delete(&h3).unwrap();
        assert!(
            !index.contains(&h3).unwrap() && index.get(&h3).unwrap().is_none(),
            "R4-M37: deleted uncached chunk must remain deleted"
        );
        assert_eq!(index.len(), 2);

        // Re-inserting deleted hash restores visibility and increments len back to 3.
        index.put(h3, l3_new).unwrap();
        assert_eq!(index.get(&h3).unwrap().unwrap().slot_index, 33);
        assert_eq!(index.len(), 3);
    }

    #[test]
    fn r5_m26_redb_chunk_index_override_updates_and_preserves_tombstone_on_put_error() {
        let index = RedbChunkIndex::with_cache_limit([0xAB; 16], 1, 1).unwrap();
        let h1 = ChunkHash::from_bytes([0x11; 32]);
        let h2 = ChunkHash::from_bytes([0x22; 32]);
        let l1 = create_test_location(10);
        let l2 = create_test_location(20);
        let l3 = create_test_location(30);
        let other = create_test_location(99);

        // Case 1: Repeated put after delete must update overrides and keep len == 1.
        index.put(h1, l1).unwrap();
        index.delete(&h1).unwrap();
        index.put(h1, l2).unwrap();
        index.put(h1, l3).unwrap();
        assert_eq!(
            index
                .get(&h1)
                .unwrap()
                .expect("h1 present after second post-delete put")
                .slot_index,
            30,
            "R5-M26: second put after delete must overwrite previous override"
        );
        assert_eq!(index.len(), 1);

        // Case 2: Evict h1 from 1-entry cache so spilled_to_disk == true, delete it,
        // then fail put(h1, zero_len_loc); tombstone must prevent Redb resurrection.
        index.put(h2, other).unwrap();
        index.delete(&h1).unwrap();
        assert!(index.get(&h1).unwrap().is_none());

        let invalid_zero_len = BlockLocation::single(VolumeId::new(), 77, 8192, 0);
        assert!(
            index.put(h1, invalid_zero_len).is_err(),
            "zero-length IndexEntry must fail put"
        );
        assert!(
            !index.contains(&h1).unwrap() && index.get(&h1).unwrap().is_none(),
            "R5-M26: failed put must NOT remove tombstone and resurrect evicted Redb row"
        );
        assert_eq!(index.len(), 1);
    }
}
