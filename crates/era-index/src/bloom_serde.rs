//! Bloom filter serialization using rkyv
//!
//! The `bloomfilter` crate v3 uses a self-describing binary format (header
//! embeds k_num + seed), so we store the opaque bytes from `Bloom::to_bytes()`
//! inside an rkyv-serializable wrapper.

use bloomfilter::Bloom;
use era_common::{ChunkHash, EraError, Result};
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use std::hash::Hash;

/// V25-F2 fix: consolidate MAX_BLOOM_BITMAP_SIZE to single module-level definition.
/// Maximum allowed bloom data size in bytes (128 MiB). Used by both
/// `from_bytes()` and `validate_archived()` to reject oversized bitmaps.
const MAX_BLOOM_DATA_SIZE: usize = 128 * 1024 * 1024;
/// Upper bound on serialized rkyv wrapper length before copying into aligned buffer.
const MAX_SERIALIZED_BLOOM_ENVELOPE: usize = MAX_BLOOM_DATA_SIZE + 1024;
/// Size of `bloomfilter` v3 BitMap header: `[version: 1B][len_bytes: 8B LE][k_num: 4B LE][seed: 32B]`.
const BLOOMFILTER_V3_HEADER_SIZE: usize = 45;
const BLOOMFILTER_V3_VERSION: u8 = 1;
/// Conservative upper bound on hash functions (`k_num`): even fp_rate = 1e-18 only uses ~60 hashes.
const MAX_BLOOM_K_NUM: u32 = 64;

fn validate_bloom_payload_header(data: &[u8]) -> Result<()> {
    if data.is_empty() {
        return Err(EraError::IndexError(
            "BloomFilterData: data is empty".into(),
        ));
    }
    if data.len() > MAX_BLOOM_DATA_SIZE {
        return Err(EraError::IndexError(format!(
            "BloomFilterData: data too large: {} bytes (max {})",
            data.len(),
            MAX_BLOOM_DATA_SIZE
        )));
    }
    if data.len() <= BLOOMFILTER_V3_HEADER_SIZE {
        return Err(EraError::IndexError(format!(
            "BloomFilterData: payload length {} must exceed {}-byte bloom header (0-bit bitmap rejected)",
            data.len(),
            BLOOMFILTER_V3_HEADER_SIZE
        )));
    }
    if data[0] != BLOOMFILTER_V3_VERSION {
        return Err(EraError::IndexError(format!(
            "BloomFilterData: unsupported internal bloom header version {}",
            data[0]
        )));
    }
    let len_bytes = u64::from_le_bytes([
        data[1], data[2], data[3], data[4], data[5], data[6], data[7], data[8],
    ]);
    let actual_bitmap_bytes = data.len() - BLOOMFILTER_V3_HEADER_SIZE;
    if len_bytes == 0 || usize::try_from(len_bytes) != Ok(actual_bitmap_bytes) {
        return Err(EraError::IndexError(format!(
            "BloomFilterData: declared bitmap byte length {} invalid for payload size {} (actual {})",
            len_bytes,
            data.len(),
            actual_bitmap_bytes
        )));
    }
    let k_num = u32::from_le_bytes([data[9], data[10], data[11], data[12]]);
    if !(1..=MAX_BLOOM_K_NUM).contains(&k_num) {
        return Err(EraError::IndexError(format!(
            "BloomFilterData: k_num {} out of safe bounds [1, {}]",
            k_num, MAX_BLOOM_K_NUM
        )));
    }
    Ok(())
}

/// Serializable representation of a Bloom filter
///
/// This struct captures the opaque bytes from `Bloom::to_bytes()` (bloomfilter v3)
/// in a format that can be serialized with rkyv.
///
/// V23-F1 fix: Fields are `pub(crate)` to prevent external consumers from
/// bypassing the validated `new()` constructor via struct literal construction.
/// Use `new()` or `from_bytes()` to create instances.
#[derive(Archive, RkyvDeserialize, RkyvSerialize, Debug, Clone, bytecheck::CheckBytes)]
pub struct BloomFilterData {
    /// Schema version for future evolution (2 = bloomfilter v3 format)
    pub(crate) version: u8,
    /// Opaque bloom filter bytes from `Bloom::to_bytes()` (self-describing format
    /// with embedded header containing k_num and seed)
    pub(crate) data: Vec<u8>,
}

impl BloomFilterData {
    /// Validate bloom filter data integrity.
    ///
    /// Checks that data is not empty and within size limits.
    fn validate(&self) -> Result<()> {
        if self.version != 2 {
            return Err(EraError::IndexError(format!(
                "unsupported bloom filter version: {}",
                self.version
            )));
        }
        if self.data.is_empty() {
            return Err(EraError::IndexError(
                "BloomFilterData: data is empty".into(),
            ));
        }
        if self.data.len() > MAX_BLOOM_DATA_SIZE {
            return Err(EraError::IndexError(format!(
                "BloomFilterData: data too large: {} bytes (max {})",
                self.data.len(),
                MAX_BLOOM_DATA_SIZE
            )));
        }
        Ok(())
    }

    /// Create a validated BloomFilterData from raw bloom bytes.
    ///
    /// The `data` parameter should be the output of `Bloom::to_bytes()`.
    /// Returns an error if data is empty or exceeds size limits.
    pub fn new(data: Vec<u8>) -> Result<Self> {
        let bfd = Self { version: 2, data };
        bfd.validate()?;
        Ok(bfd)
    }

    /// Accessor for the schema version.
    #[must_use]
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Accessor for the raw bloom data bytes.
    #[must_use]
    pub fn data_ref(&self) -> &[u8] {
        &self.data
    }

    /// Create from a Bloom filter.
    ///
    /// Extracts the self-describing bytes via `Bloom::to_bytes()`.
    pub(crate) fn from_bloom<T: Hash>(bloom: &Bloom<T>) -> Result<Self> {
        let data = bloom.to_bytes();
        Self::new(data)
    }

    /// Convert back to a Bloom filter.
    ///
    /// Reconstructs the bloom filter from the stored opaque bytes.
    pub fn to_bloom<T: Hash>(&self) -> Result<Bloom<T>> {
        self.validate()?;
        validate_bloom_payload_header(&self.data)?;
        let bloom = Bloom::from_bytes(self.data.clone()).map_err(|e| {
            EraError::IndexError(format!("BloomFilterData: to_bloom failed: {}", e))
        })?;
        let k_num = bloom.number_of_hash_functions();
        if !(1..=MAX_BLOOM_K_NUM).contains(&k_num) {
            return Err(EraError::IndexError(format!(
                "BloomFilterData: decoded k_num {} out of safe bounds [1, {}]",
                k_num, MAX_BLOOM_K_NUM
            )));
        }
        Ok(bloom)
    }

    /// Serialize to bytes using rkyv.
    ///
    /// V23-F4 fix: `.to_vec()` copies the `rkyv::AlignedVec` into a standard
    /// `Vec<u8>`. This copy is necessary because `AlignedVec` uses a different
    /// allocator alignment and does not implement `Into<Vec<u8>>`.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        rkyv::to_bytes::<rkyv::rancor::Error>(self)
            .map(|bytes| bytes.to_vec())
            .map_err(|e| EraError::Serialization(e.to_string()))
    }

    /// Deserialize from bytes using rkyv (check_archived_root + deserialize).
    ///
    /// Validates payload length BEFORE copying into an aligned buffer and checks
    /// schema version & data bounds on the archived view BEFORE full deserialization.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Err(EraError::IndexError("bloom data empty (pre-deser)".into()));
        }
        if bytes.len() > MAX_SERIALIZED_BLOOM_ENVELOPE {
            return Err(EraError::IndexError(format!(
                "serialized bloom payload too large: {} B (max {})",
                bytes.len(),
                MAX_SERIALIZED_BLOOM_ENVELOPE
            )));
        }
        let mut aligned = rkyv::util::AlignedVec::<16>::with_capacity(bytes.len());
        aligned.extend_from_slice(bytes);
        let archived = rkyv::access::<rkyv::Archived<Self>, rkyv::rancor::Error>(&aligned)
            .map_err(|e| EraError::Deserialization(e.to_string()))?;
        // Version check: accept version 2 (bloomfilter v3 format)
        if archived.version != 2 {
            return Err(EraError::IndexError(format!(
                "unsupported bloom filter version: {}",
                archived.version
            )));
        }
        // Pre-deser size check
        Self::validate_archived(archived)?;
        let result = rkyv::deserialize::<Self, rkyv::rancor::Error>(archived)
            .map_err(|e| EraError::Deserialization(e.to_string()))?;
        result.validate()?;
        Ok(result)
    }

    /// Pre-deserialize size validation on archived (zero-copy) view.
    fn validate_archived(archived: &ArchivedBloomFilterData) -> Result<()> {
        if archived.data.len() > MAX_BLOOM_DATA_SIZE {
            return Err(EraError::IndexError(format!(
                "bloom data too large (pre-deser): {} B (max {})",
                archived.data.len(),
                MAX_BLOOM_DATA_SIZE
            )));
        }
        if archived.data.is_empty() {
            return Err(EraError::IndexError("bloom data empty (pre-deser)".into()));
        }
        Ok(())
    }
}

/// Serialize a Bloom<ChunkHash> to bytes
pub fn serialize_bloom(bloom: &Bloom<ChunkHash>) -> Result<Vec<u8>> {
    BloomFilterData::from_bloom(bloom)?.to_bytes()
}

/// Deserialize a Bloom<ChunkHash> from bytes
pub fn deserialize_bloom(bytes: &[u8]) -> Result<Bloom<ChunkHash>> {
    BloomFilterData::from_bytes(bytes)?.to_bloom()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_hash(value: u64) -> ChunkHash {
        let mut bytes = [0u8; 32];
        bytes[24..32].copy_from_slice(&value.to_be_bytes());
        ChunkHash::from_bytes(bytes)
    }

    #[test]
    fn test_bloom_roundtrip() {
        let mut bloom: Bloom<ChunkHash> = Bloom::new_for_fp_rate(1000, 0.01).unwrap();

        // Insert some hashes
        for i in 0..100 {
            bloom.set(&test_hash(i));
        }

        // Serialize
        let bytes = serialize_bloom(&bloom).unwrap();

        // Deserialize
        let restored = deserialize_bloom(&bytes).unwrap();

        // Verify all inserted hashes are found
        for i in 0..100 {
            assert!(restored.check(&test_hash(i)), "Hash {} not found", i);
        }

        // Verify non-inserted hashes are mostly not found (allowing for FP rate)
        let mut false_positives = 0;
        for i in 100..200 {
            if restored.check(&test_hash(i)) {
                false_positives += 1;
            }
        }
        // Should be < 5% false positives (we set 1% FP rate)
        assert!(
            false_positives < 5,
            "Too many false positives: {}",
            false_positives
        );
    }

    #[test]
    fn test_bloom_data_serialization() {
        let bloom: Bloom<ChunkHash> = Bloom::new_for_fp_rate(100, 0.01).unwrap();
        let data = BloomFilterData::from_bloom(&bloom).unwrap();

        let bytes = data.to_bytes().unwrap();
        let restored = BloomFilterData::from_bytes(&bytes).unwrap();

        assert_eq!(data.version, restored.version);
        assert_eq!(data.data, restored.data);
    }

    #[test]
    fn test_bloom_version_validation() {
        // Create a valid BloomFilterData
        let bloom: Bloom<ChunkHash> = Bloom::new_for_fp_rate(100, 0.01).unwrap();
        let mut data = BloomFilterData::from_bloom(&bloom).unwrap();

        // Serialize with version 2
        let bytes = data.to_bytes().unwrap();

        // Verify it deserializes successfully
        let result = BloomFilterData::from_bytes(&bytes);
        assert!(result.is_ok());

        // Now create invalid data with version 3
        data.version = 3;
        let bytes = data.to_bytes().unwrap();

        // Verify deserialization rejects version 3
        let result = BloomFilterData::from_bytes(&bytes);
        assert!(result.is_err());
        if let Err(e) = result {
            let err_msg = e.to_string();
            assert!(
                err_msg.contains("unsupported bloom filter version"),
                "Expected version error, got: {}",
                err_msg
            );
        }
    }

    #[test]
    fn r5_h17_bloom_rejects_zero_bits_and_excessive_k_num() {
        let mut bloom: Bloom<ChunkHash> = Bloom::new_for_fp_rate(64, 0.01).unwrap();
        bloom.set(&test_hash(1));
        let valid = bloom.to_bytes();
        // bloomfilter v3 BitMap header: [version:1B][len_bytes:8B LE][k_num:4B LE][seed:32B] = 45B
        assert!(valid.len() > 45);
        assert_eq!(
            u64::from_le_bytes(valid[1..9].try_into().unwrap()) as usize,
            valid.len() - 45
        );
        assert_eq!(
            u32::from_le_bytes(valid[9..13].try_into().unwrap()),
            bloom.number_of_hash_functions()
        );

        // Zero-bit bitmap payload (45 bytes: len_bytes=0 -> div-by-zero panic on Bloom::check).
        let mut zero_bits = valid[..45].to_vec();
        zero_bits[1..9].copy_from_slice(&0u64.to_le_bytes());
        assert!(
            BloomFilterData::new(zero_bits)
                .and_then(|d| {
                    let b = d.to_bloom::<ChunkHash>()?;
                    let _ = b.check(&test_hash(1));
                    Ok(())
                })
                .is_err(),
            "zero-bit 45B bloomfilter payload must be rejected cleanly before Bloom::check panic"
        );

        // Excessive k_num = u32::MAX payload (46 bytes: 45B header + 1B bitmap -> 40s+ CPU DoS on check).
        let mut huge_k = valid[..46].to_vec();
        huge_k[1..9].copy_from_slice(&1u64.to_le_bytes());
        huge_k[9..13].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(
            BloomFilterData::new(huge_k)
                .and_then(|d| d.to_bloom::<ChunkHash>())
                .is_err(),
            "excessive k_num (u32::MAX) 46B bloomfilter payload must be rejected before CPU DoS"
        );
    }
}
