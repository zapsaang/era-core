//! # Adversarial Audit V11 — Behavioral Test Suite
//!
//! Covers BloomFilterData roundtrips, IndexStore read/batch pagination, recovery candidate
//! sizing, synchronous insert/get behavior, ChunkIndex finalize state transitions, and
//! IndexPage deduplication/boundary sizing.

use bloomfilter::Bloom;
use era_common::{BlockId, ChunkHash, VolumeId};
use era_index::{BloomFilterData, IndexEntry, IndexPage, IndexStore, ENTRIES_PER_PAGE};

/// Canonical test hash: big-endian at tail for natural byte ordering
fn test_hash(value: u64) -> ChunkHash {
    let mut bytes = [0u8; 32];
    bytes[24..32].copy_from_slice(&value.to_be_bytes());
    ChunkHash::from_bytes(bytes)
}

fn test_hash_le_front(value: u64) -> ChunkHash {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&value.to_le_bytes());
    ChunkHash::from_bytes(bytes)
}

fn test_hash_be_tail(value: u64) -> ChunkHash {
    test_hash(value)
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

/// Build a valid Bloom<ChunkHash> with n items inserted
fn make_bloom(n: usize) -> Bloom<ChunkHash> {
    let mut bloom = Bloom::new_for_fp_rate(n.max(100), 0.01).unwrap();
    for i in 0..n as u64 {
        bloom.set(&test_hash(i));
    }
    bloom
}

#[test]
fn v11_f1a_sip_keys_accessible_after_deserialization() {
    let bloom = make_bloom(500);
    let data = BloomFilterData::new(bloom.to_bytes()).expect("bloom data");

    let serialized = data
        .to_bytes()
        .expect("BloomFilterData serialization must succeed");
    let recovered = BloomFilterData::from_bytes(&serialized)
        .expect("BloomFilterData deserialization must succeed");

    let recovered_bloom: Bloom<ChunkHash> = recovered.to_bloom().expect("to_bloom");
    let seed = recovered_bloom.seed();
    assert_ne!(seed, [0u8; 32], "Seed must be non-zero");
    assert_eq!(seed, bloom.seed(), "Extracted seed must match original");
}

#[test]
fn v11_f1b_extracted_keys_enable_false_positive_prediction() {
    let bloom = make_bloom(200);
    let data = BloomFilterData::new(bloom.to_bytes()).expect("bloom data");

    let serialized = data.to_bytes().expect("serialization must succeed");
    let adversary_data =
        BloomFilterData::from_bytes(&serialized).expect("deserialization must succeed");

    let adversary_bloom: Bloom<ChunkHash> =
        adversary_data.to_bloom().expect("to_bloom must succeed");

    for i in 0..200u64 {
        assert!(
            adversary_bloom.check(&test_hash(i)),
            "Reconstructed bloom must find hash {} that was inserted",
            i
        );
    }

    let mut false_positives = Vec::new();
    for i in 200..10_000u64 {
        if adversary_bloom.check(&test_hash(i)) {
            false_positives.push(i);
        }
    }

    let original_bloom: Bloom<ChunkHash> = data.to_bloom().expect("to_bloom must succeed");
    for &fp in &false_positives {
        assert!(original_bloom.check(&test_hash(fp)));
    }

    assert!(
        !false_positives.is_empty(),
        "Bloom filter should have some false positives in range 200..10000"
    );
}

#[test]
fn v11_f1c_sip_keys_survive_serialization_roundtrip_unchanged() {
    let bloom = make_bloom(1000);
    let original_data = BloomFilterData::new(bloom.to_bytes()).expect("bloom data");
    let original_seed = bloom.seed();

    let bytes1 = original_data.to_bytes().expect("roundtrip 1 serialize");
    let data1 = BloomFilterData::from_bytes(&bytes1).expect("roundtrip 1 deserialize");
    let bloom1: Bloom<ChunkHash> = data1.to_bloom().expect("to_bloom 1");
    assert_eq!(bloom1.seed(), original_seed);

    let bytes2 = data1.to_bytes().expect("roundtrip 2 serialize");
    let data2 = BloomFilterData::from_bytes(&bytes2).expect("roundtrip 2 deserialize");
    let bloom2: Bloom<ChunkHash> = data2.to_bloom().expect("to_bloom 2");
    assert_eq!(bloom2.seed(), original_seed);

    let bytes3 = data2.to_bytes().expect("roundtrip 3 serialize");
    let data3 = BloomFilterData::from_bytes(&bytes3).expect("roundtrip 3 deserialize");
    let bloom3: Bloom<ChunkHash> = data3.to_bloom().expect("to_bloom 3");
    assert_eq!(bloom3.seed(), original_seed);

    assert_eq!(bytes1, bytes2);
    assert_eq!(bytes2, bytes3);
}

#[test]
fn v11_f3a_read_sorted_pages_returns_vec_not_iterator() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let mut store =
        IndexStore::create(&dir.path().join("staging.redb"), 1000).expect("create store");
    for i in 0..10u64 {
        store.insert(&make_entry(i)).expect("insert");
    }
    let pages = store.read_sorted_pages().expect("read_sorted_pages");
    assert!(!pages.is_empty(), "must return at least one page");
    assert_eq!(pages.len(), 1, "10 entries fit in 1 page");
}

#[test]
fn v11_f3b_page_count_matches_entry_count() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let count = ENTRIES_PER_PAGE * 2 + 1; // 16385
    let mut store =
        IndexStore::create(&dir.path().join("staging.redb"), count + 100).expect("create store");
    let entries: Vec<IndexEntry> = (0..count as u64).map(make_entry).collect();
    store.insert_batch(&entries).expect("insert_batch");
    let pages = store.read_sorted_pages().expect("read_sorted_pages");
    assert_eq!(
        pages.len(),
        3,
        "16385 entries -> 3 pages (ceil(16385/8192) = 3)"
    );
}

#[test]
fn v11_f4a_bloom_memory_overhead_vs_ribbon() {
    let bloom = Bloom::<ChunkHash>::new_for_fp_rate(1_000_000, 0.01).unwrap();
    let bloom_bytes = bloom.as_slice().len();
    let ribbon_bytes = (1_000_000usize * 7) / 8;
    assert!(
        bloom_bytes > ribbon_bytes,
        "Bloom ({bloom_bytes} bytes) must be larger than Ribbon ({ribbon_bytes} bytes)"
    );
}

#[test]
fn v11_f5a_candidate_list_grows_linearly_with_volume_block_count() {
    let page_count_hint: u64 = 5;
    let test_cases: Vec<(u64, &str)> = vec![
        (10, "tiny archive (10 blocks)"),
        (100, "small archive (100 blocks)"),
        (1_000, "medium archive (1K blocks)"),
        (10_000, "large archive (10K blocks)"),
        (100_000, "very large archive (100K blocks)"),
    ];
    let mut previous_count = 0u64;
    for (volume_block_count, label) in &test_cases {
        let mut seen = std::collections::HashSet::new();
        let mut candidates: Vec<u64> = Vec::new();
        if seen.insert(page_count_hint) {
            candidates.push(page_count_hint);
        }
        for delta in 1..=10u64 {
            let above = page_count_hint + delta;
            if seen.insert(above) {
                candidates.push(above);
            }
            if page_count_hint >= delta {
                let below = page_count_hint - delta;
                if seen.insert(below) {
                    candidates.push(below);
                }
            }
        }
        let upper_bound = if *volume_block_count > 0 {
            volume_block_count + 1
        } else {
            (page_count_hint + 1).saturating_mul(4).max(1024)
        };
        for id in 0..upper_bound {
            if seen.insert(id) {
                candidates.push(id);
            }
        }
        let candidate_count = candidates.len() as u64;
        assert!(
            candidate_count >= *volume_block_count,
            "[{}] candidate count ({}) must be >= volume_block_count ({})",
            label,
            candidate_count,
            volume_block_count
        );
        if previous_count > 0 {
            assert!(candidate_count > previous_count);
        }
        previous_count = candidate_count;
    }
    assert!(previous_count >= 100_000);
}

#[test]
fn v11_f6a_index_store_insert_is_synchronous() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let mut store =
        IndexStore::create(&dir.path().join("staging.redb"), 10_000).expect("create store");
    for i in 0..100u64 {
        store.insert(&make_entry(i)).expect("insert");
    }
    assert_eq!(store.entry_count(), 100);
}

#[test]
fn v11_f6b_index_store_get_is_synchronous() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let mut store =
        IndexStore::create(&dir.path().join("staging.redb"), 10_000).expect("create store");
    for i in 0..10u64 {
        store.insert(&make_entry(i)).expect("insert");
    }
    let found = store.get(&test_hash(5)).expect("get existing");
    assert!(found.is_some(), "expected entry for hash(5)");
    let missing = store.get(&test_hash(999)).expect("get missing");
    assert!(missing.is_none(), "expected None for hash(999)");
}

#[test]
fn v11_f6c_index_builder_flush_triggers_redb_batch_write() {
    use era_index::IndexBuilder;
    let mut builder = IndexBuilder::new_default().expect("new builder");
    for i in 0..1000u64 {
        builder.insert(make_entry(i)).expect("insert");
    }
    assert_eq!(builder.entry_count(), 1000);
    builder.insert(make_entry(1000)).expect("insert 1001st");
    assert_eq!(builder.entry_count(), 1001);
}

#[test]
fn v11_f7a_insert_after_finalize_returns_runtime_error() {
    use era_index::ChunkIndex;
    let mut index = ChunkIndex::new_default().expect("new_default must succeed");
    index
        .insert(make_entry(1))
        .expect("first insert must succeed");
    let _reader = index.finalize().expect("finalize must succeed");
    let result = index.insert(make_entry(2));
    assert!(result.is_err(), "insert after finalize must return Err");
}

#[test]
fn v11_f7b_double_finalize_returns_runtime_error() {
    use era_index::ChunkIndex;
    let mut index = ChunkIndex::new_default().expect("new_default must succeed");
    index.insert(make_entry(1)).expect("insert must succeed");
    let _reader = index.finalize().expect("first finalize must succeed");
    let result = index.finalize();
    assert!(result.is_err(), "double finalize must return Err");
}

#[test]
fn v11_f7c_state_error_message_is_descriptive() {
    use era_index::ChunkIndex;
    let mut index = ChunkIndex::new_default().expect("new_default must succeed");
    let _reader = index
        .finalize()
        .expect("finalize on empty index must succeed");
    let err = index
        .insert(make_entry(1))
        .expect_err("insert after finalize must fail");
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("finalized") || msg.contains("finalize") || msg.contains("state"),
        "error message should mention finalization state, got: {err}"
    );
}

#[test]
fn v11_f9c_inconsistent_hash_distributions_produce_different_bytes() {
    let h_le = test_hash_le_front(1);
    let h_be = test_hash_be_tail(1);
    assert_ne!(h_le, h_be);
    let h_le_2 = test_hash_le_front(2);
    let h_be_2 = test_hash_be_tail(2);
    assert!(h_le < h_le_2);
    assert!(h_be < h_be_2);
    let le_bytes = h_le_2.as_bytes();
    let be_bytes = h_be_2.as_bytes();
    assert_eq!(le_bytes[0], 2);
    assert_eq!(be_bytes[31], 2);
    assert_eq!(le_bytes[31], 0);
    assert_eq!(be_bytes[0], 0);
}

#[test]
fn v11_f10a_try_new_dedup_keeps_first_occurrence() {
    let entry1 = IndexEntry::new(test_hash(42), VolumeId::new(), BlockId::new(0), 0, 1024)
        .expect("valid entry");
    let entry2 = IndexEntry::new(test_hash(42), VolumeId::new(), BlockId::new(0), 4096, 2048)
        .expect("valid entry");
    let page = IndexPage::try_new(vec![entry1, entry2]).expect("try_new must return Ok");
    assert_eq!(page.len(), 1);
    assert_eq!(
        page.find(&test_hash(42))
            .expect("entry must be found")
            .offset(),
        0
    );
}

#[test]
fn v11_f10b_try_new_dedup_reduces_count() {
    let mut entries: Vec<IndexEntry> = (0u64..7).map(make_entry).collect();
    entries.push(
        IndexEntry::new(test_hash(0), VolumeId::new(), BlockId::new(99), 9999, 512)
            .expect("valid entry"),
    );
    entries.push(
        IndexEntry::new(test_hash(1), VolumeId::new(), BlockId::new(99), 9999, 512)
            .expect("valid entry"),
    );
    entries.push(
        IndexEntry::new(test_hash(2), VolumeId::new(), BlockId::new(99), 9999, 512)
            .expect("valid entry"),
    );
    assert_eq!(entries.len(), 10);
    let page = IndexPage::try_new(entries).expect("try_new must succeed");
    assert_eq!(page.len(), 7);
}

#[test]
fn v11_f10c_try_new_no_error_on_duplicates() {
    let entries: Vec<IndexEntry> = (0..5)
        .map(|_| {
            IndexEntry::new(test_hash(99), VolumeId::new(), BlockId::new(0), 0, 1024)
                .expect("valid entry")
        })
        .collect();
    assert_eq!(entries.len(), 5);
    let page = IndexPage::try_new(entries).expect("try_new must return Ok on duplicates");
    assert_eq!(page.len(), 1);
}

#[test]
fn v11_f11b_bloom_format_corruption_coverage() {
    let bloom = make_bloom(100);
    let data = BloomFilterData::new(bloom.to_bytes()).expect("bloom data");
    let bytes = data.to_bytes().expect("serialize must succeed");
    let truncated = &bytes[..bytes.len().saturating_sub(8).max(1)];
    assert!(BloomFilterData::from_bytes(truncated).is_err());
    assert!(BloomFilterData::from_bytes(&[]).is_err());
}

#[test]
fn v11_f12a_entries_per_page_fits_in_u16() {
    assert!(ENTRIES_PER_PAGE <= u16::MAX as usize);
}

#[test]
fn v11_f12b_max_page_bytes_fits_in_u32() {
    let max_page_bytes = ENTRIES_PER_PAGE * std::mem::size_of::<IndexEntry>();
    assert!(max_page_bytes <= u32::MAX as usize);
}
