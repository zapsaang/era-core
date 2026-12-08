//! Adversarial Audit V25 — Behavioral Regression Tests

use era_common::{BlockId, ChunkHash, VolumeId};
use era_index::{ChunkIndex, ChunkIndexConfig, IndexEntry, IndexLocation};

fn test_hash(value: u64) -> ChunkHash {
    let mut bytes = [0u8; 32];
    bytes[24..32].copy_from_slice(&value.to_be_bytes());
    ChunkHash::from_bytes(bytes)
}

fn make_entry(i: u64) -> IndexEntry {
    IndexEntry::new(test_hash(i), VolumeId::new(), BlockId::new(i), 0, 4096).expect("valid entry")
}

#[test]
fn v25_f1c_accessors_return_correct_values() {
    let vol = VolumeId::new();
    let loc = IndexLocation {
        volume_id: vol,
        block_id: BlockId::new(42),
        offset: 100,
        length: 4096,
    };

    assert_eq!(loc.volume_id(), vol);
    assert_eq!(loc.block_id(), BlockId::new(42));
    assert_eq!(loc.offset(), 100u32);
    assert_eq!(loc.length(), 4096u32);
}

#[test]
fn v25_f4a_zero_mem_limit_rejected() {
    let config = ChunkIndexConfig { mem_limit: 0 };
    assert!(ChunkIndex::new(config).is_err());
}

#[test]
fn v25_f4b_absurdly_large_mem_limit_rejected() {
    let config = ChunkIndexConfig {
        mem_limit: usize::MAX,
    };
    assert!(ChunkIndex::new(config).is_err());
}

#[test]
fn v25_f4c_valid_mem_limit_accepted() {
    let config = ChunkIndexConfig {
        mem_limit: 64 * 1024 * 1024,
    };
    assert!(ChunkIndex::new(config).is_ok());
}

#[test]
fn v25_e2e_full_index_lifecycle_with_accessors() {
    let config = ChunkIndexConfig {
        mem_limit: 64 * 1024 * 1024,
    };
    let mut tree = ChunkIndex::new(config).expect("ChunkIndex creation should succeed");

    for i in 0..200u64 {
        tree.insert(make_entry(i)).expect("insert should succeed");
    }

    assert!(tree.bloom_contains(&test_hash(100)));
    assert!(!tree.bloom_contains(&test_hash(9999)));

    let reader = tree.finalize().expect("finalize should succeed");
    assert!(reader.bloom_contains(&test_hash(100)));
    assert!(!reader.bloom_contains(&test_hash(9999)));

    for i in 0..200u64 {
        let loc = reader
            .lookup(&test_hash(i))
            .expect("lookup should not error")
            .expect("entry must exist");
        assert_eq!(loc.block_id(), BlockId::new(i));
        assert_eq!(loc.offset(), 0u32);
        assert_eq!(loc.length(), 4096u32);
    }

    assert!(reader.lookup(&test_hash(9999)).unwrap().is_none());
}
