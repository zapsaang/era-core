//! Chunk deduplication index abstraction layer.
//!
//! This module provides a unified interface for chunk deduplication that can use
//! either in-memory HashMap (for backward compatibility) or Redb-backed
//! IndexBuilder (recommended for production).
//!
//! NOTE: MemoryChunkIndex is now internal only.
//! For production use, migrate to era_index::v2 APIs directly.

use std::any::Any;
use std::collections::HashMap;
use std::sync::Arc;

use era_common::{BlockId, BlockLocation, ChunkHash, Result as EraResult};
use era_index::{IndexBuilder, IndexEntry};
use parking_lot::{Condvar, Mutex, RwLock};

/// Maximum number of entries allowed in `MemoryChunkIndex` to prevent unbounded memory growth.
const MAX_MEMORY_INDEX_ENTRIES: usize = 1_000_000;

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

/// Redb-backed chunk index for production use.
///
/// Wraps an `IndexBuilder` (Redb staging database for volume finalization)
/// alongside a `HashMap` (for fast point lookups during the write session).
///
/// At finalization the `IndexBuilder` is extracted via `take_builder()` and
/// finalized into typed index blocks written to the volume.
pub(crate) struct RedbChunkIndex {
    /// IndexBuilder accumulates entries for volume-embedded finalization.
    builder_state: Mutex<BuilderState>,
    builder_cv: Condvar,
    /// Fast point-lookup map for dedup during the write session.
    lookup: RwLock<HashMap<ChunkHash, BlockLocation>>,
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
        Ok(Self {
            builder_state: Mutex::new(BuilderState::Ready(IndexBuilder::new_default_with_context(
                archive_id, epoch_id,
            )?)),
            builder_cv: Condvar::new(),
            lookup: RwLock::new(HashMap::new()),
        })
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
    fn put_with<F>(&self, op: F) -> EraResult<()>
    where
        F: FnOnce(&mut IndexBuilder) -> EraResult<()>,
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
                        return Err(era_common::EraError::InvalidConfig(
                            "Cannot insert after builder taken — finalization already started"
                                .into(),
                        ));
                    }
                }
            }
        };

        let mut guard = BusyBuilderGuard {
            state: &self.builder_state,
            cv: &self.builder_cv,
            builder: Some(builder),
        };
        let insert_result = if let Some(ref mut builder) = guard.builder {
            op(builder)
        } else {
            return Err(era_common::EraError::InvalidConfig(
                "Missing builder during index insert".into(),
            ));
        };
        drop(guard);
        insert_result
    }
}

impl ChunkIndex for RedbChunkIndex {
    fn contains(&self, hash: &ChunkHash) -> EraResult<bool> {
        Ok(self.lookup.read().contains_key(hash))
    }

    fn get(&self, hash: &ChunkHash) -> EraResult<Option<BlockLocation>> {
        Ok(self.lookup.read().get(hash).cloned())
    }

    fn put(&self, hash: ChunkHash, location: BlockLocation) -> EraResult<()> {
        // Insert into IndexBuilder for volume finalization FIRST.
        let insert_result = self.put_with(|builder| {
            run_blocking_io(|| {
                let entry = IndexEntry::new(
                    hash,
                    location.volume_id,
                    BlockId::new(location.slot_index as u64),
                    0, // offset within block (not tracked at this level)
                    location.encrypted_size,
                );
                builder.insert(entry?)
            })
        });

        insert_result?;

        // Insert into lookup map for point queries (in-memory, non-blocking)
        // Only execute this if the persistent write succeeded (after the ? above)
        self.lookup.write().insert(hash, location);

        Ok(())
    }

    fn delete(&self, hash: &ChunkHash) -> EraResult<()> {
        self.lookup.write().remove(hash);
        // No delete on IndexBuilder (append-only)
        Ok(())
    }

    fn len(&self) -> usize {
        self.lookup.read().len()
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
}
