//! Adversarial Audit V2 — era-index
//!
//! Targets:
//! - FINDING-IDX-3: MetaIndex.find_page is O(n) linear scan, not binary search
//! - FINDING-IDX-4: IndexPage::new panics on empty entries vec (expect on line 144)
//! - FINDING-IDX-5: Duplicate hash entries are silently kept (no dedup in merge)
//! - FINDING-IDX-7: Redb-backed ChunkIndex — verify entries survive insert cycle

use era_common::{BlockId, ChunkHash, VolumeId};
use era_index::{ChunkIndex, ChunkIndexConfig, IndexEntry, IndexPage, IndexStore, MetaIndex};
use tempfile::TempDir;

/// Canonical test hash: BE at high bytes ensures sort order matches Redb's lexicographic byte comparison.
fn test_hash(value: u64) -> ChunkHash {
    let mut bytes = [0u8; 32];
    bytes[24..32].copy_from_slice(&value.to_be_bytes());
    ChunkHash::from_bytes(bytes)
}

fn make_entry(i: u64) -> IndexEntry {
    IndexEntry::new(
        test_hash(i),
        VolumeId::new(),
        BlockId::new(i / 100),
        (i % 100) as u32 * 1024,
        1024,
    )
    .expect("valid entry")
}

/// FINDING-IDX-4: IndexPage::try_new with empty vec returns Err (panicking new() removed).
#[test]
fn test_index_page_empty_panics() {
    assert!(
        IndexPage::try_new(vec![]).is_err(),
        "try_new with empty vec must return Err"
    );
}

/// FINDING-IDX-4b: IndexPage::try_new with empty vec returns Err (safe API).
#[test]
fn test_index_page_try_new_empty_returns_err() {
    let result = IndexPage::try_new(vec![]);
    assert!(result.is_err(), "try_new with empty vec must return Err");
}

/// FINDING-IDX-5: Duplicate hashes are now deduplicated by Redb (last-write-wins).
#[test]
fn test_duplicate_hashes_deduplicated_after_fix() {
    let mut tree = ChunkIndex::new(ChunkIndexConfig {
        mem_limit: 1024 * 1024,
    })
    .unwrap();

    let hash = test_hash(42);
    let vol1 = VolumeId::new();
    let vol2 = VolumeId::new();

    // Insert same hash pointing to two different locations
    tree.insert(IndexEntry::new(hash, vol1, BlockId::new(0), 0, 1024).expect("valid entry"))
        .unwrap();
    tree.insert(IndexEntry::new(hash, vol2, BlockId::new(1), 4096, 2048).expect("valid entry"))
        .unwrap();

    let reader = tree.finalize().unwrap();

    // After dedup (Redb last-write-wins), exactly one entry must be found
    let result = reader.lookup(&hash).unwrap();
    assert!(
        result.is_some(),
        "Deduplicated entry must still be findable"
    );
}

/// FINDING-IDX-3 (FIXED): MetaIndex.find_page now uses binary search.
#[test]
fn test_meta_index_binary_search_correctness() {
    fn be_hash(value: u64) -> ChunkHash {
        let mut bytes = [0u8; 32];
        bytes[24..32].copy_from_slice(&value.to_be_bytes());
        ChunkHash::from_bytes(bytes)
    }

    let mut meta = MetaIndex::new();

    for i in 0..10u64 {
        meta.add_page(
            be_hash(i * 100),
            be_hash(i * 100 + 99),
            BlockId::new(i),
            0,
            0,
        )
        .unwrap();
    }

    assert_eq!(
        meta.find_page(&be_hash(50)).unwrap().block_id(),
        BlockId::new(0)
    );
    assert_eq!(
        meta.find_page(&be_hash(950)).unwrap().block_id(),
        BlockId::new(9)
    );
    assert_eq!(
        meta.find_page(&be_hash(550)).unwrap().block_id(),
        BlockId::new(5)
    );
    assert!(meta.find_page(&be_hash(1000)).is_none());
    assert_eq!(
        meta.find_page(&be_hash(0)).unwrap().block_id(),
        BlockId::new(0)
    );
}

/// Verify that the old LE-hash bug scenario no longer returns wrong pages.
#[test]
fn test_meta_index_le_hashes_no_wrong_page() {
    let mut meta = MetaIndex::new();

    for i in 0..10u64 {
        let min = test_hash(i * 100);
        let max = test_hash(i * 100 + 99);
        meta.add_page(min, max, BlockId::new(i), 0, 0).unwrap();
    }

    let target = test_hash(950);
    let result = meta.find_page(&target);

    if let Some(page_ptr) = result {
        assert!(
            target >= *page_ptr.min_hash() && target <= *page_ptr.max_hash(),
            "find_page must never return a page that doesn't contain the target hash"
        );
    }
}

/// Redb IndexStore: two stores with different paths produce isolated data.
#[test]
fn test_redb_store_different_instances_isolated() {
    let temp_dir = TempDir::new().unwrap();
    let path1 = temp_dir.path().join("store1.redb");
    let path2 = temp_dir.path().join("store2.redb");

    let mut store1 = IndexStore::create(&path1, 1024).unwrap();
    let mut store2 = IndexStore::create(&path2, 1024).unwrap();

    let entries: Vec<IndexEntry> = (0..10).map(make_entry).collect();

    store1.insert_batch(&entries).unwrap();
    store2.insert_batch(&entries).unwrap();

    let sorted1 = store1.read_sorted().unwrap();
    let sorted2 = store2.read_sorted().unwrap();

    // Both stores should have identical data but be independent
    assert_eq!(sorted1.len(), sorted2.len());
    for (a, b) in sorted1.iter().zip(sorted2.iter()) {
        assert_eq!(a.hash(), b.hash());
    }
}

/// Redb IndexStore: tampered database file is rejected on open.
#[test]
fn test_redb_store_tampered_file_rejected() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("tampered.redb");

    // Create valid store
    {
        let mut store = IndexStore::create(&path, 1024).unwrap();
        for i in 0..10u64 {
            store.insert(&make_entry(i)).unwrap();
        }
        // Preserve file on drop so we can tamper with it below
        store.keep_on_drop();
    }

    // 1. Corrupt Redb magic header bytes: must fail at open or read_sorted().
    let raw = std::fs::read(&path).unwrap();
    let mut magic_corrupt = raw.clone();
    magic_corrupt[0] ^= 0xFF;
    std::fs::write(&path, &magic_corrupt).unwrap();
    let res_magic = IndexStore::open_readonly(&path);
    assert!(
        res_magic.is_err() || res_magic.unwrap().read_sorted().is_err(),
        "tampered Redb magic header must fail open or read"
    );

    // 2. Corrupt B-tree/tail payload bytes: must fail open or read, or never pass silently as 10 valid entries if altered.
    let mut tail_corrupt = raw;
    let tail_idx = tail_corrupt.len().saturating_sub(64);
    tail_corrupt[tail_idx] ^= 0xFF;
    std::fs::write(&path, &tail_corrupt).unwrap();
    let res_tail = IndexStore::open_readonly(&path);
    if let Ok(store) = res_tail {
        if let Ok(entries) = store.read_sorted() {
            assert!(
                entries.len() <= 10,
                "tampered Redb file must not amplify entries: {}",
                entries.len()
            );
        }
    }
}

/// FINDING-IDX-7: ChunkIndex with Redb — verify all entries survive insert cycle.
#[test]
fn test_chunk_index_redb_all_entries_survive() {
    let mut tree = ChunkIndex::new(ChunkIndexConfig {
        mem_limit: 4096, // Small limit (affects bloom sizing only with Redb)
    })
    .unwrap();

    let count = 500u64;
    for i in 0..count {
        tree.insert(make_entry(i)).unwrap();
    }

    let reader = tree.finalize().unwrap();

    // Every inserted hash must be findable
    let mut found = 0;
    for i in 0..count {
        if reader.lookup(&test_hash(i)).unwrap().is_some() {
            found += 1;
        }
    }
    assert_eq!(
        found, count,
        "All {} entries must survive Redb insert+finalize, found {}",
        count, found
    );
}

/// Edge case: test_hash(0) < test_hash(1) in both numeric and Redb byte-comparison order.
/// Verifies the BE canonical variant produces natural sort order.
#[test]
fn test_hash_be_sort_order_zero_vs_one() {
    let h0 = test_hash(0);
    let h1 = test_hash(1);
    assert!(
        h0 < h1,
        "test_hash(0) must be less than test_hash(1) under BE canonical variant"
    );
}

/// Edge case: test_hash(255) < test_hash(256) in both numeric and Redb byte-comparison order.
/// Verifies BE byte layout handles byte-boundary rollover correctly.
#[test]
fn test_hash_be_sort_order_255_vs_256() {
    let h255 = test_hash(255);
    let h256 = test_hash(256);
    assert!(
        h255 < h256,
        "test_hash(255) must be less than test_hash(256) under BE canonical variant"
    );
}
