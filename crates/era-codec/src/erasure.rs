//! Reed-Solomon erasure coding for data redundancy.
//!
//! This module provides erasure coding capabilities using Reed-Solomon algorithm.
//! It allows data to be split into data shards and parity shards, enabling
//! recovery of lost shards.
//!
//! # Configuration
//!
//! The default configuration is 4+2:
//! - 4 data shards (original data split into 4 parts)
//! - 2 parity shards (can recover from loss of any 2 shards)

use era_common::{EraError, Result};

/// Default number of data shards
pub const DEFAULT_DATA_SHARDS: usize = 4;

/// Default number of parity shards  
pub const DEFAULT_PARITY_SHARDS: usize = 2;

/// Maximum shards supported per Reed-Solomon block (data + parity)
pub const MAX_TOTAL_SHARDS: usize = 255;

/// Maximum individual shard payload size (16 MiB) matching volume layer cap
pub const MAX_RS_SHARD_SIZE: usize = 16 * 1024 * 1024;

/// Configuration for Reed-Solomon erasure coding
///
/// Constraints:
/// - data_shards: range 1-255
/// - parity_shards: range 1-255
/// - total shards must not exceed MAX_TOTAL_SHARDS (255)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErasureConfig {
    /// Number of data shards (1-255)
    pub data_shards: usize,
    /// Number of parity shards (1-255)
    pub parity_shards: usize,
}

impl Default for ErasureConfig {
    fn default() -> Self {
        Self {
            data_shards: DEFAULT_DATA_SHARDS,
            parity_shards: DEFAULT_PARITY_SHARDS,
        }
    }
}

impl ErasureConfig {
    /// Validate erasure shard configuration against overflow and RS limits.
    pub fn validate(&self) -> Result<()> {
        if self.data_shards == 0 {
            return Err(EraError::InvalidConfig("data_shards must be > 0".into()));
        }
        if self.parity_shards == 0 {
            return Err(EraError::InvalidConfig("parity_shards must be > 0".into()));
        }
        let total = self
            .data_shards
            .checked_add(self.parity_shards)
            .ok_or_else(|| {
                EraError::InvalidConfig("data_shards + parity_shards overflows usize".into())
            })?;
        if total > MAX_TOTAL_SHARDS {
            return Err(EraError::InvalidConfig(format!(
                "total shards ({total}) exceeds maximum ({MAX_TOTAL_SHARD_CAP})",
                MAX_TOTAL_SHARD_CAP = MAX_TOTAL_SHARDS
            )));
        }
        Ok(())
    }

    /// Create a new erasure configuration
    pub fn new(data_shards: usize, parity_shards: usize) -> Result<Self> {
        let cfg = Self {
            data_shards,
            parity_shards,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Total number of shards (data + parity)
    pub fn total_shards(&self) -> usize {
        self.data_shards.saturating_add(self.parity_shards)
    }

    /// Calculate the shard size for given data length.
    /// Shards are padded to equal size, and rounded up to a multiple of 2 when possible
    /// without wrapping down below `data_len`.
    pub fn shard_size(&self, data_len: usize) -> usize {
        let shards = self.data_shards.max(1);
        let base_size = data_len.div_ceil(shards);
        // Round up to multiple of 2 (required by reed-solomon-simd) without wrapping down
        base_size
            .checked_add(1)
            .map(|v| v & !1)
            .unwrap_or(usize::MAX)
    }

    /// Checked shard size calculation returning `Err` on overflow or exceeding [`MAX_RS_SHARD_SIZE`].
    pub fn checked_shard_size(&self, data_len: usize) -> Result<usize> {
        self.validate()?;
        let base_size = data_len.div_ceil(self.data_shards);
        let rounded = base_size
            .checked_add(1)
            .map(|v| v & !1)
            .ok_or_else(|| EraError::ErasureError("shard size overflow".into()))?;
        if rounded == 0 || rounded > MAX_RS_SHARD_SIZE {
            return Err(EraError::ErasureError(format!(
                "Computed shard size {} is out of bounds (1..={})",
                rounded, MAX_RS_SHARD_SIZE
            )));
        }
        Ok(rounded)
    }
}

/// Reed-Solomon encoder/decoder
pub struct ErasureCoder {
    config: ErasureConfig,
}

impl ErasureCoder {
    /// Create a new erasure coder with the given configuration
    pub fn new(config: ErasureConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Create a new erasure coder with default 4+2 configuration
    pub fn default_config() -> Result<Self> {
        Self::new(ErasureConfig::default())
    }

    /// Get the configuration
    pub fn config(&self) -> &ErasureConfig {
        &self.config
    }

    /// Encode data into data shards and parity shards
    ///
    /// Returns a vector of shards where:
    /// - First `data_shards` entries are data shards
    /// - Last `parity_shards` entries are parity shards
    pub fn encode(&self, data: &[u8]) -> Result<Vec<Vec<u8>>> {
        self.config.validate()?;
        if data.is_empty() {
            return Err(EraError::InvalidConfig("Cannot encode empty data".into()));
        }

        let shard_size = self.config.checked_shard_size(data.len())?;

        // Create encoder for this operation
        let mut encoder = reed_solomon_simd::ReedSolomonEncoder::new(
            self.config.data_shards,
            self.config.parity_shards,
            shard_size,
        )
        .map_err(|e| EraError::ErasureError(format!("Failed to create RS encoder: {}", e)))?;

        // Prepare data shards (split and pad)
        let mut data_shards: Vec<Vec<u8>> = Vec::with_capacity(self.config.data_shards);
        for i in 0..self.config.data_shards {
            let start = i.saturating_mul(shard_size);
            let end = i
                .saturating_add(1)
                .saturating_mul(shard_size)
                .min(data.len());

            let mut shard = if start < data.len() {
                data[start..end].to_vec()
            } else {
                Vec::new()
            };

            // Pad to shard_size
            shard.resize(shard_size, 0);
            data_shards.push(shard);
        }

        // Add shards to encoder
        for shard in &data_shards {
            encoder
                .add_original_shard(shard)
                .map_err(|e| EraError::ErasureError(format!("Failed to add shard: {}", e)))?;
        }

        // Generate parity shards
        let result = encoder
            .encode()
            .map_err(|e| EraError::ErasureError(format!("Encoding failed: {}", e)))?;

        // Collect all shards
        let mut all_shards = data_shards;
        for parity in result.recovery_iter() {
            all_shards.push(parity.to_vec());
        }

        Ok(all_shards)
    }

    /// Encode existing shards into parity shards
    ///
    /// The input `shards` will be treated as the data shards.
    /// For standard usage, we expect `data_shards` inputs.
    ///
    /// Returns a vector containing the original data shards (padded if necessary) followed by parity shards.
    pub fn encode_shards(&self, shards: &[Vec<u8>]) -> Result<Vec<Vec<u8>>> {
        self.config.validate()?;
        if shards.is_empty() {
            return Err(EraError::InvalidConfig("Cannot encode empty shards".into()));
        }
        if shards.len() > self.config.data_shards {
            return Err(EraError::InvalidConfig(format!(
                "Too many shards: expected max {}, got {}",
                self.config.data_shards,
                shards.len()
            )));
        }

        // 1. Determine shard size (max length of input shards, aligned to 2 bytes)
        let max_len = shards.iter().map(|s| s.len()).max().unwrap_or(0);
        if max_len > MAX_RS_SHARD_SIZE {
            return Err(EraError::ErasureError(format!(
                "Input shard length {} exceeds maximum {}",
                max_len, MAX_RS_SHARD_SIZE
            )));
        }
        // Round up to multiple of 2 (required by reed-solomon-simd)
        let shard_size = if max_len == 0 {
            2
        } else {
            max_len.saturating_add(1) & !1
        };
        if shard_size > MAX_RS_SHARD_SIZE {
            return Err(EraError::ErasureError(format!(
                "Aligned shard length {} exceeds maximum {}",
                shard_size, MAX_RS_SHARD_SIZE
            )));
        }

        // 2. Prepare data shards (pad to consistent size)
        let mut data_shards = Vec::with_capacity(self.config.data_shards);
        for i in 0..self.config.data_shards {
            let mut shard = if i < shards.len() {
                shards[i].clone()
            } else {
                vec![0u8; shard_size] // Empty padding shard for missing slots
            };

            if shard.len() < shard_size {
                shard.resize(shard_size, 0);
            }
            data_shards.push(shard);
        }

        // 3. Create encoder
        let mut encoder = reed_solomon_simd::ReedSolomonEncoder::new(
            self.config.data_shards,
            self.config.parity_shards,
            shard_size,
        )
        .map_err(|e| EraError::ErasureError(format!("Failed to create RS encoder: {}", e)))?;

        // 4. Add shards
        for shard in &data_shards {
            encoder
                .add_original_shard(shard)
                .map_err(|e| EraError::ErasureError(format!("Failed to add shard: {}", e)))?;
        }

        // 5. Generate parity
        let result = encoder
            .encode()
            .map_err(|e| EraError::ErasureError(format!("Encoding failed: {}", e)))?;

        // 6. Collect result
        let mut all_shards = data_shards;
        for parity in result.recovery_iter() {
            all_shards.push(parity.to_vec());
        }

        Ok(all_shards)
    }

    /// Decode/recover data from available shards
    ///
    /// `shards` is a vector of Option<Vec<u8>>:
    /// - Some(data) for available shards
    /// - None for missing shards
    ///
    /// Returns the original data if recovery is possible.
    pub fn decode(&self, shards: &[Option<Vec<u8>>], original_len: usize) -> Result<Vec<u8>> {
        self.config.validate()?;
        if shards.len() != self.config.total_shards() {
            return Err(EraError::InvalidConfig(format!(
                "Expected {} shards, got {}",
                self.config.total_shards(),
                shards.len()
            )));
        }

        let available_count = shards.iter().filter(|s| s.is_some()).count();
        if available_count < self.config.data_shards {
            return Err(EraError::ErasureError(format!(
                "Not enough shards for recovery: have {}, need {}",
                available_count, self.config.data_shards
            )));
        }

        let shard_size = shards
            .iter()
            .find_map(|s| s.as_ref())
            .map(|s| s.len())
            .ok_or_else(|| EraError::ErasureError("No shards available".into()))?;
        if shard_size == 0 || !shard_size.is_multiple_of(2) || shard_size > MAX_RS_SHARD_SIZE {
            return Err(EraError::ErasureError(format!(
                "Invalid shard size {shard_size} (must be non-zero, even, and <= {MAX_RS_SHARD_SIZE})"
            )));
        }
        for (idx, shard) in shards.iter().enumerate() {
            if let Some(data) = shard {
                if data.len() != shard_size {
                    return Err(EraError::ErasureError(format!(
                        "Shard {} length {} does not match shard_size {}",
                        idx,
                        data.len(),
                        shard_size
                    )));
                }
            }
        }
        let max_original = self
            .config
            .data_shards
            .checked_mul(shard_size)
            .ok_or_else(|| EraError::ErasureError("Decoded data size overflow".into()))?;
        if original_len > max_original {
            return Err(EraError::ErasureError(format!(
                "original_len {} exceeds maximum reconstructable payload {} ({} * {})",
                original_len, max_original, self.config.data_shards, shard_size
            )));
        }

        // Check if we have all data shards (no recovery needed)
        let all_data_present = shards[..self.config.data_shards]
            .iter()
            .all(|s| s.is_some());

        if all_data_present {
            // Copy only the bytes needed up to original_len
            let mut result = Vec::with_capacity(original_len);
            for data in shards[..self.config.data_shards].iter().flatten() {
                let remaining = original_len - result.len();
                if remaining == 0 {
                    break;
                }
                result.extend_from_slice(&data[..data.len().min(remaining)]);
            }
            return Ok(result);
        }

        // Create decoder for this operation
        let mut decoder = reed_solomon_simd::ReedSolomonDecoder::new(
            self.config.data_shards,
            self.config.parity_shards,
            shard_size,
        )
        .map_err(|e| EraError::ErasureError(format!("Failed to create RS decoder: {}", e)))?;

        // Add available shards
        for (i, shard) in shards.iter().enumerate() {
            if let Some(data) = shard {
                if i < self.config.data_shards {
                    decoder.add_original_shard(i, data).map_err(|e| {
                        EraError::ErasureError(format!("Failed to add original shard: {}", e))
                    })?;
                } else {
                    decoder
                        .add_recovery_shard(i - self.config.data_shards, data)
                        .map_err(|e| {
                            EraError::ErasureError(format!("Failed to add recovery shard: {}", e))
                        })?;
                }
            }
        }

        // Decode
        let result = decoder
            .decode()
            .map_err(|e| EraError::ErasureError(format!("Decoding failed: {}", e)))?;

        // Reconstruct original data cleanly up to exact original_len
        let mut output = Vec::with_capacity(original_len);
        for (i, shard) in shards[..self.config.data_shards].iter().enumerate() {
            let remaining = original_len - output.len();
            if remaining == 0 {
                break;
            }
            let shard_data = if let Some(data) = shard {
                data.as_slice()
            } else {
                result.restored_original(i).ok_or_else(|| {
                    EraError::ErasureError(format!("Failed to restore shard {}", i))
                })?
            };
            output.extend_from_slice(&shard_data[..shard_data.len().min(remaining)]);
        }

        Ok(output)
    }

    /// Recover all data shards (padded) from available shards.
    ///
    /// This is used for virtual striping, where each data shard is a full block
    /// and shards on disk may be unpadded. The caller provides the intended
    /// `shard_size` (padded size) to normalize all shards before decoding.
    pub fn recover_data_shards(
        &self,
        shards: &[Option<Vec<u8>>],
        shard_size: usize,
    ) -> Result<Vec<Vec<u8>>> {
        self.config.validate()?;
        if shard_size == 0 || !shard_size.is_multiple_of(2) || shard_size > MAX_RS_SHARD_SIZE {
            return Err(EraError::ErasureError(format!(
                "Invalid shard size {shard_size} (must be non-zero, even, and <= {MAX_RS_SHARD_SIZE})"
            )));
        }
        if shards.len() != self.config.total_shards() {
            return Err(EraError::InvalidConfig(format!(
                "Expected {} shards, got {}",
                self.config.total_shards(),
                shards.len()
            )));
        }

        let available_count = shards.iter().filter(|s| s.is_some()).count();
        if available_count < self.config.data_shards {
            return Err(EraError::ErasureError(format!(
                "Not enough shards for recovery: have {}, need {}",
                available_count, self.config.data_shards
            )));
        }

        // Normalize shard lengths to shard_size for RS decoding
        let mut normalized: Vec<Option<Vec<u8>>> = Vec::with_capacity(shards.len());
        for shard in shards {
            let padded = shard.as_ref().map(|data| {
                if data.len() > shard_size {
                    // Reject oversized shards to avoid silent truncation
                    return Err(EraError::ErasureError(format!(
                        "Shard length {} exceeds shard_size {}",
                        data.len(),
                        shard_size
                    )));
                }
                let mut out = data.clone();
                if out.len() < shard_size {
                    out.resize(shard_size, 0);
                }
                Ok(out)
            });

            match padded {
                Some(Ok(p)) => normalized.push(Some(p)),
                Some(Err(e)) => return Err(e),
                None => normalized.push(None),
            }
        }

        // If all data shards are present, return them directly (padded)
        let all_data_present = normalized[..self.config.data_shards]
            .iter()
            .all(|s| s.is_some());
        if all_data_present {
            return normalized[..self.config.data_shards]
                .iter()
                .map(|s| {
                    s.as_ref()
                        .ok_or_else(|| {
                            EraError::ErasureError(
                                "Data shard unexpectedly None after all_data_present check".into(),
                            )
                        })
                        .cloned()
                })
                .collect::<Result<Vec<_>>>();
        }

        // Decode missing shards
        let mut decoder = reed_solomon_simd::ReedSolomonDecoder::new(
            self.config.data_shards,
            self.config.parity_shards,
            shard_size,
        )
        .map_err(|e| EraError::ErasureError(format!("Failed to create RS decoder: {}", e)))?;

        for (i, shard) in normalized.iter().enumerate() {
            if let Some(data) = shard {
                if i < self.config.data_shards {
                    decoder.add_original_shard(i, data).map_err(|e| {
                        EraError::ErasureError(format!("Failed to add original shard: {}", e))
                    })?;
                } else {
                    decoder
                        .add_recovery_shard(i - self.config.data_shards, data)
                        .map_err(|e| {
                            EraError::ErasureError(format!("Failed to add recovery shard: {}", e))
                        })?;
                }
            }
        }

        let result = decoder
            .decode()
            .map_err(|e| EraError::ErasureError(format!("Decoding failed: {}", e)))?;

        let mut recovered = Vec::with_capacity(self.config.data_shards);
        for (i, shard) in normalized[..self.config.data_shards].iter().enumerate() {
            let shard_data = if let Some(data) = shard {
                data.as_slice()
            } else {
                result.restored_original(i).ok_or_else(|| {
                    EraError::ErasureError(format!("Failed to restore shard {}", i))
                })?
            };
            recovered.push(shard_data.to_vec());
        }

        Ok(recovered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ============ Configuration Tests ============

    #[test]
    fn test_default_config() {
        let config = ErasureConfig::default();
        assert_eq!(config.data_shards, 4);
        assert_eq!(config.parity_shards, 2);
        assert_eq!(config.total_shards(), 6);
    }

    #[test]
    fn test_config_validation() {
        // Valid config
        assert!(ErasureConfig::new(4, 2).is_ok());
        assert!(ErasureConfig::new(8, 4).is_ok());

        // Invalid: zero shards
        assert!(ErasureConfig::new(0, 2).is_err());
        assert!(ErasureConfig::new(4, 0).is_err());

        // Invalid: too many shards
        assert!(ErasureConfig::new(200, 100).is_err());
    }

    #[test]
    fn test_shard_size_calculation() {
        let config = ErasureConfig::new(4, 2).unwrap();

        // 1000 bytes / 4 shards = 250 bytes per shard (already even)
        assert_eq!(config.shard_size(1000), 250);

        // 1001 bytes / 4 shards = 251 -> rounded up to 252 (must be even)
        assert_eq!(config.shard_size(1001), 252);

        // 4 bytes / 4 shards = 1 byte -> rounded up to 2 (must be even)
        assert_eq!(config.shard_size(4), 2);
    }

    // ============ Encoding Tests ============

    #[test]
    fn test_encode_basic() {
        let coder = ErasureCoder::default_config().unwrap();
        let data = b"Hello, Reed-Solomon erasure coding!";

        let shards = coder.encode(data).unwrap();

        // Should have 4 data + 2 parity = 6 shards
        assert_eq!(shards.len(), 6);

        // All shards should have the same size
        let shard_size = shards[0].len();
        for shard in &shards {
            assert_eq!(shard.len(), shard_size);
        }
    }

    #[test]
    fn test_encode_empty_data() {
        let coder = ErasureCoder::default_config().unwrap();
        let result = coder.encode(&[]);
        assert!(result.is_err());
    }

    #[test]
    fn test_encode_various_sizes() {
        let coder = ErasureCoder::default_config().unwrap();

        for size in [1, 10, 100, 1000, 10000, 100000] {
            let data: Vec<u8> = (0..size).map(|i| (i % 256) as u8).collect();
            let shards = coder.encode(&data).unwrap();
            assert_eq!(shards.len(), 6);
        }
    }

    // ============ Decoding Tests ============

    #[test]
    fn test_decode_no_loss() {
        let coder = ErasureCoder::default_config().unwrap();
        let original = b"Test data for Reed-Solomon encoding and decoding";

        let shards = coder.encode(original).unwrap();
        let shard_options: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();

        let recovered = coder.decode(&shard_options, original.len()).unwrap();
        assert_eq!(recovered, original);
    }

    #[test]
    fn test_decode_with_one_data_shard_lost() {
        let coder = ErasureCoder::default_config().unwrap();
        let original = b"Data recovery test - lose one data shard";

        let shards = coder.encode(original).unwrap();
        let mut shard_options: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();

        // Lose shard 0 (first data shard)
        shard_options[0] = None;

        let recovered = coder.decode(&shard_options, original.len()).unwrap();
        assert_eq!(recovered, original);
    }

    #[test]
    fn test_decode_with_two_shards_lost() {
        let coder = ErasureCoder::default_config().unwrap();
        let original = b"Data recovery test - lose two shards (max for 4+2)";

        let shards = coder.encode(original).unwrap();
        let mut shard_options: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();

        // Lose shards 1 and 3
        shard_options[1] = None;
        shard_options[3] = None;

        let recovered = coder.decode(&shard_options, original.len()).unwrap();
        assert_eq!(recovered, original);
    }

    #[test]
    fn test_decode_with_parity_shards_lost() {
        let coder = ErasureCoder::default_config().unwrap();
        let original = b"Losing parity shards is fine as long as data is intact";

        let shards = coder.encode(original).unwrap();
        let mut shard_options: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();

        // Lose both parity shards (indices 4 and 5)
        shard_options[4] = None;
        shard_options[5] = None;

        let recovered = coder.decode(&shard_options, original.len()).unwrap();
        assert_eq!(recovered, original);
    }

    #[test]
    fn test_recover_data_shards_from_partial() {
        let config = ErasureConfig::new(4, 2).unwrap();
        let coder = ErasureCoder::new(config).unwrap();

        let shards = vec![vec![1u8; 10], vec![2u8; 12], vec![3u8; 8], vec![4u8; 11]];

        let all_shards = coder.encode_shards(&shards).unwrap();
        let shard_size = all_shards[0].len();

        let mut shard_options: Vec<Option<Vec<u8>>> =
            all_shards.iter().map(|s| Some(s.clone())).collect();

        // Lose a data shard (index 2)
        shard_options[2] = None;

        let recovered = coder
            .recover_data_shards(&shard_options, shard_size)
            .unwrap();

        assert_eq!(recovered.len(), 4);
        assert_eq!(recovered[2], all_shards[2]);
    }

    #[test]
    fn test_decode_too_many_lost() {
        let coder = ErasureCoder::default_config().unwrap();
        let original = b"Too many shards lost - cannot recover";

        let shards = coder.encode(original).unwrap();
        let mut shard_options: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();

        // Lose 3 shards (more than parity_shards=2)
        shard_options[0] = None;
        shard_options[1] = None;
        shard_options[2] = None;

        let result = coder.decode(&shard_options, original.len());
        assert!(result.is_err());
    }

    // ============ Large Data Tests ============

    #[test]
    fn test_large_data_encode_decode() {
        let coder = ErasureCoder::default_config().unwrap();

        // 1MB of data
        let original: Vec<u8> = (0..1024 * 1024).map(|i| (i % 256) as u8).collect();

        let shards = coder.encode(&original).unwrap();

        // Lose one shard
        let mut shard_options: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();
        shard_options[2] = None;

        let recovered = coder.decode(&shard_options, original.len()).unwrap();
        assert_eq!(recovered, original);
    }

    // ============ Custom Configuration Tests ============

    #[test]
    fn test_custom_config_8_4() {
        let config = ErasureConfig::new(8, 4).unwrap();
        let coder = ErasureCoder::new(config).unwrap();

        let original = b"Testing 8+4 configuration - can lose up to 4 shards";

        let shards = coder.encode(original).unwrap();
        assert_eq!(shards.len(), 12); // 8 data + 4 parity

        let mut shard_options: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();

        // Lose 4 shards
        shard_options[0] = None;
        shard_options[3] = None;
        shard_options[5] = None;
        shard_options[7] = None;

        let recovered = coder.decode(&shard_options, original.len()).unwrap();
        assert_eq!(recovered, original);
    }

    #[test]
    fn test_erasure_bounds_overflow_div_zero_and_oom_guards() {
        assert!(
            ErasureConfig::new(usize::MAX, 1).is_err(),
            "ErasureConfig::new(usize::MAX, 1) must fail cleanly instead of overflowing"
        );

        let invalid_cfg = ErasureConfig {
            data_shards: 0,
            parity_shards: 0,
        };
        assert!(
            ErasureCoder::new(invalid_cfg).is_err(),
            "ErasureCoder::new must validate direct struct literals and reject data_shards=0"
        );

        let coder = ErasureCoder::default_config().unwrap();
        let valid_shards = coder.encode(b"hello erasure").unwrap();
        let all_shards: Vec<Option<Vec<u8>>> = valid_shards.into_iter().map(Some).collect();
        assert!(
            coder.decode(&all_shards, usize::MAX).is_err(),
            "decode with huge original_len must fail before allocating"
        );
        assert!(
            coder.recover_data_shards(&all_shards, usize::MAX).is_err(),
            "recover_data_shards with huge shard_size must fail before allocating"
        );
    }

    #[test]
    fn r4_m19_shard_size_does_not_wrap_down_at_usize_max() {
        let cfg = ErasureConfig::new(1, 1).unwrap();
        let size = cfg.shard_size(usize::MAX);
        assert_eq!(
            size,
            usize::MAX,
            "shard_size(usize::MAX) must never wrap down below usize::MAX (got {size})"
        );
    }
}
