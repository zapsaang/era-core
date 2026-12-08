//! Configuration types for ERA archive system.

use serde::{Deserialize, Serialize};

use crate::{ErasureCodeConfig, MatrixDistributionConfig};

/// Maximum Argon2id memory cost (KiB) allowed across untrusted headers and configuration.
pub const MAX_KDF_MEMORY_COST_KIB: u32 = 1024 * 1024;
/// Maximum Argon2id time cost (iterations) allowed across untrusted headers and configuration.
pub const MAX_KDF_TIME_COST: u32 = 64;
/// Maximum Argon2id parallelism (lanes) allowed across untrusted headers and configuration.
pub const MAX_KDF_PARALLELISM: u32 = 16;
/// Minimum Argon2id memory cost per lane (KiB) required by the KDF spec (`m_cost >= 8 * p_cost`).
pub const MIN_KDF_MEMORY_PER_LANE_KIB: u32 = 8;
/// Maximum MacroBlock target size (252 MiB) leaving 4 MiB headroom under codec's 256 MiB limit.
pub const MAX_BLOCK_TARGET_SIZE: usize = 252 * 1024 * 1024;
/// Minimum volume size (bytes) required to store headers and footers (aligned with `era_volume::MIN_VOLUME_SIZE`).
pub const MIN_VOLUME_CONFIG_SIZE: u64 = 20_608;
/// Minimum FastCDC minimum chunk size (64 B, aligned with `fastcdc::v2020::MINIMUM_MIN`).
pub const MIN_CHUNK_MIN_SIZE: usize = 64;
/// Maximum FastCDC minimum chunk size (1 MiB, aligned with `fastcdc::v2020::MINIMUM_MAX`).
pub const MAX_CHUNK_MIN_SIZE: usize = 1_048_576;
/// Minimum FastCDC average chunk size (256 B, aligned with `fastcdc::v2020::AVERAGE_MIN`).
pub const MIN_CHUNK_AVG_SIZE: usize = 256;
/// Maximum FastCDC average chunk size (4 MiB, aligned with `fastcdc::v2020::AVERAGE_MAX`).
pub const MAX_CHUNK_AVG_SIZE: usize = 4_194_304;
/// Minimum FastCDC maximum chunk size (1 KiB, aligned with `fastcdc::v2020::MAXIMUM_MIN`).
pub const MIN_CHUNK_MAX_SIZE: usize = 1024;
/// Maximum FastCDC maximum chunk size (16 MiB, aligned with `fastcdc::v2020::MAXIMUM_MAX`).
pub const MAX_CHUNK_MAX_SIZE: usize = 16_777_216;

/// Main archive configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ArchiveConfig {
    /// Compression configuration
    pub compression: CompressionConfig,
    /// Encryption configuration
    pub encryption: EncryptionConfig,
    /// Volume configuration
    pub volume: VolumeConfig,
    /// Block configuration
    pub block: BlockConfig,
    /// Chunking configuration (CDC)
    pub chunking: ChunkingConfig,
    /// Packing configuration (k-Bounded Best-Fit)
    pub packing: PackingConfig,
    /// Erasure coding configuration (None = disabled)
    /// Default: 4 data shards + 2 parity shards per whitepaper specification
    pub erasure: Option<ErasureCodeConfig>,
    /// Matrix distribution configuration
    pub distribution: MatrixDistributionConfig,
}

impl Default for ArchiveConfig {
    fn default() -> Self {
        Self {
            compression: CompressionConfig::default(),
            encryption: EncryptionConfig::default(),
            volume: VolumeConfig::default(),
            block: BlockConfig::default(),
            chunking: ChunkingConfig::default(),
            packing: PackingConfig::default(),
            // V8.1: EC is ON by default (4+2) per whitepaper specification
            erasure: Some(ErasureCodeConfig {
                data_shards: 4,
                parity_shards: 2,
            }),
            distribution: MatrixDistributionConfig::default(),
        }
    }
}

impl ArchiveConfig {
    pub fn compact_preset() -> Self {
        Self {
            compression: CompressionConfig {
                algorithm: CompressionAlgorithm::Zstd,
                level: 19,
            },
            block: BlockConfig {
                target_size: 16 * 1024 * 1024,
            },
            packing: PackingConfig {
                k_factor: 32,
                flush_threshold: 99,
            },
            chunking: ChunkingConfig {
                min_size: 16 * 1024,
                avg_size: 256 * 1024,
                max_size: 1024 * 1024,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// Validate the full archive configuration envelope across all sub-configs.
    pub fn validate(&self) -> crate::Result<()> {
        self.compression.validate()?;
        self.encryption.validate()?;
        self.volume.validate()?;
        self.block.validate()?;
        self.chunking.validate()?;
        self.packing.validate()?;
        if let Some(ec) = self.erasure {
            ec.validate()?;
        }
        self.distribution.validate()?;
        Ok(())
    }
}

impl CompressionConfig {
    /// Validate compression algorithm/level bounds.
    pub fn validate(&self) -> crate::Result<()> {
        match self.algorithm {
            CompressionAlgorithm::None => {
                if !(0..=22).contains(&self.level) {
                    return Err(crate::EraError::InvalidConfig(format!(
                        "Compression level {} is out of bounds [0..=22]",
                        self.level
                    )));
                }
            }
            CompressionAlgorithm::Zstd => {
                if !(1..=22).contains(&self.level) {
                    return Err(crate::EraError::InvalidConfig(format!(
                        "Zstd compression level {} must be between 1 and 22",
                        self.level
                    )));
                }
            }
            CompressionAlgorithm::LZ4 => {
                if !(1..=12).contains(&self.level) {
                    return Err(crate::EraError::InvalidConfig(format!(
                        "LZ4 compression level {} must be between 1 and 12",
                        self.level
                    )));
                }
            }
        }
        Ok(())
    }
}

impl BlockConfig {
    /// Validate target block size.
    pub fn validate(&self) -> crate::Result<()> {
        if self.target_size == 0 {
            return Err(crate::EraError::InvalidConfig(
                "Block target_size must be >= 1".into(),
            ));
        }
        if self.target_size > MAX_BLOCK_TARGET_SIZE {
            return Err(crate::EraError::InvalidConfig(format!(
                "Block target_size {} exceeds maximum {MAX_BLOCK_TARGET_SIZE}",
                self.target_size
            )));
        }
        Ok(())
    }
}

impl ChunkingConfig {
    /// Validate FastCDC chunk size ordering and bounds.
    pub fn validate(&self) -> crate::Result<()> {
        for (name, size, lower, upper) in [
            (
                "min_size",
                self.min_size,
                MIN_CHUNK_MIN_SIZE,
                MAX_CHUNK_MIN_SIZE,
            ),
            (
                "avg_size",
                self.avg_size,
                MIN_CHUNK_AVG_SIZE,
                MAX_CHUNK_AVG_SIZE,
            ),
            (
                "max_size",
                self.max_size,
                MIN_CHUNK_MAX_SIZE,
                MAX_CHUNK_MAX_SIZE,
            ),
        ] {
            if !(lower..=upper).contains(&size) {
                return Err(crate::EraError::InvalidConfig(format!(
                    "Chunking {name} ({size}) must be in {lower}..={upper} bytes"
                )));
            }
        }
        if self.min_size > self.avg_size {
            return Err(crate::EraError::InvalidConfig(format!(
                "Chunking min_size ({}) exceeds avg_size ({})",
                self.min_size, self.avg_size
            )));
        }
        if self.avg_size > self.max_size {
            return Err(crate::EraError::InvalidConfig(format!(
                "Chunking avg_size ({}) exceeds max_size ({})",
                self.avg_size, self.max_size
            )));
        }
        Ok(())
    }
}

impl EncryptionConfig {
    /// Validate encryption algorithm and Argon2id KDF cost envelope.
    pub fn validate(&self) -> crate::Result<()> {
        if self.algorithm == EncryptionAlgorithm::None {
            return Err(crate::EraError::InvalidConfig(
                "EncryptionAlgorithm::None is not supported; use XChaCha20Poly1305".into(),
            ));
        }
        let min_memory_kib = MIN_KDF_MEMORY_PER_LANE_KIB.saturating_mul(4);
        if !(min_memory_kib..=MAX_KDF_MEMORY_COST_KIB).contains(&self.kdf_memory_cost) {
            return Err(crate::EraError::InvalidConfig(format!(
                "Encryption kdf_memory_cost {} KiB must be between {min_memory_kib} and {MAX_KDF_MEMORY_COST_KIB} KiB",
                self.kdf_memory_cost
            )));
        }
        if !(1..=MAX_KDF_TIME_COST).contains(&self.kdf_time_cost) {
            return Err(crate::EraError::InvalidConfig(format!(
                "Encryption kdf_time_cost {} must be between 1 and {MAX_KDF_TIME_COST}",
                self.kdf_time_cost
            )));
        }
        Ok(())
    }
}

impl VolumeConfig {
    /// Validate volume configuration bounds.
    pub fn validate(&self) -> crate::Result<()> {
        if self.max_size < MIN_VOLUME_CONFIG_SIZE {
            return Err(crate::EraError::InvalidConfig(format!(
                "Volume max_size ({}) is below minimum {MIN_VOLUME_CONFIG_SIZE}",
                self.max_size
            )));
        }
        Ok(())
    }
}

/// Compression algorithm selection
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompressionAlgorithm {
    /// No compression
    None,
    /// Zstandard compression (default, good compression ratio)
    #[default]
    Zstd,
    /// LZ4 compression (fastest, lower compression ratio but still effective)
    LZ4,
}

/// Compression configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CompressionConfig {
    /// Algorithm to use
    pub algorithm: CompressionAlgorithm,
    /// Compression level (1-22 for Zstd)
    pub level: i32,
}

impl Default for CompressionConfig {
    fn default() -> Self {
        Self {
            algorithm: CompressionAlgorithm::Zstd,
            level: 3, // Good balance of speed and ratio
        }
    }
}

/// Encryption algorithm selection
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum EncryptionAlgorithm {
    /// No encryption
    None,
    /// XChaCha20-Poly1305 AEAD (default)
    #[default]
    XChaCha20Poly1305,
}

/// Encryption configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EncryptionConfig {
    /// Algorithm to use
    pub algorithm: EncryptionAlgorithm,
    /// Key derivation memory cost (KB) for Argon2id
    pub kdf_memory_cost: u32,
    /// Key derivation time cost (iterations) for Argon2id
    pub kdf_time_cost: u32,
}

impl Default for EncryptionConfig {
    fn default() -> Self {
        Self {
            algorithm: EncryptionAlgorithm::XChaCha20Poly1305,
            kdf_memory_cost: 65536, // 64 MB
            kdf_time_cost: 3,
        }
    }
}

/// Volume configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VolumeConfig {
    /// Maximum volume size in bytes (default: 1GB)
    pub max_size: u64,
    /// Enable random padding for side-channel protection
    pub enable_padding: bool,
    /// Volume naming template
    pub naming_template: String,
}

impl Default for VolumeConfig {
    fn default() -> Self {
        Self {
            max_size: 1024 * 1024 * 1024, // 1GB
            enable_padding: true,
            naming_template: "{archive_id}.vol{seq:03}.era".to_string(),
        }
    }
}

/// Block configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BlockConfig {
    /// Target block size in bytes (default: 4MB)
    pub target_size: usize,
}

impl Default for BlockConfig {
    fn default() -> Self {
        Self {
            target_size: 4 * 1024 * 1024, // 4MB
        }
    }
}

/// Chunking configuration for FastCDC
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ChunkingConfig {
    /// Minimum chunk size in bytes
    pub min_size: usize,
    /// Average chunk size in bytes
    pub avg_size: usize,
    /// Maximum chunk size in bytes
    pub max_size: usize,
    /// FastCDC normalization level (v2020)
    pub normalization_level: NormalizationLevel,
    /// Rolling hash seed for FastCDC (v2020)
    pub rolling_hash_seed: u64,
}

/// Normalization level for FastCDC
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum NormalizationLevel {
    Level0,
    #[default]
    Level1,
    Level2,
    Level3,
}

impl Default for ChunkingConfig {
    fn default() -> Self {
        Self {
            min_size: 4 * 1024,   // 4 KB
            avg_size: 64 * 1024,  // 64 KB
            max_size: 256 * 1024, // 256 KB
            normalization_level: NormalizationLevel::default(),
            rolling_hash_seed: 0,
        }
    }
}

/// Packing configuration for k-Bounded Best-Fit
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PackingConfig {
    /// Number of active bins (k-factor)
    /// Higher k = better packing efficiency, higher memory usage
    pub k_factor: usize,
    /// Flush threshold percentage (0-100)
    /// When a bin reaches this fill level, it's flushed to disk
    pub flush_threshold: usize,
}

/// Hard upper bound for the packing k-factor (number of active bins).
///
/// The packer allocates one bin state per k unit, and the value can arrive from
/// an untrusted archive header (append) or CLI/config input, so it must be
/// bounded before any allocation. Aligned with `StagingPool::MAX_STAGING_BINS`
/// (`1024`, default 8, compact preset 32).
pub const MAX_PACKING_K_FACTOR: usize = 1024;

impl PackingConfig {
    /// Validate the packing configuration envelope.
    ///
    /// # Errors
    /// Returns `EraError::InvalidConfig` when the k-factor is zero or above
    /// [`MAX_PACKING_K_FACTOR`], or when the flush threshold is outside 1..=100.
    pub fn validate(&self) -> crate::Result<()> {
        if self.k_factor == 0 {
            return Err(crate::EraError::InvalidConfig(
                "Packing k-factor must be >= 1".into(),
            ));
        }
        if self.k_factor > MAX_PACKING_K_FACTOR {
            return Err(crate::EraError::InvalidConfig(format!(
                "Packing k-factor {} exceeds maximum {MAX_PACKING_K_FACTOR}",
                self.k_factor
            )));
        }
        if self.flush_threshold == 0 || self.flush_threshold > 100 {
            return Err(crate::EraError::InvalidConfig(format!(
                "Packing flush threshold must be between 1 and 100 (got {})",
                self.flush_threshold
            )));
        }
        Ok(())
    }
}

impl Default for PackingConfig {
    fn default() -> Self {
        Self {
            k_factor: 8,         // Balanced default
            flush_threshold: 95, // Flush at 95% full
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_config_rejects_unknown_fields_on_all_sections() {
        let top_level_unknown = r#"{"access":{"policy":"threshold","threshold":2}}"#;
        assert!(
            serde_json::from_str::<ArchiveConfig>(top_level_unknown).is_err(),
            "unknown top-level config field must be rejected"
        );

        for (case, payload) in [
            ("compression", r#"{"compression":{"lvl":9}}"#),
            ("encryption", r#"{"encryption":{"kdf_mem":1024}}"#),
            ("volume", r#"{"volume":{"unknown_flag":true}}"#),
            ("block", r#"{"block":{"unknown_size":4096}}"#),
            ("chunking", r#"{"chunking":{"unknown_chunk":1024}}"#),
            ("packing", r#"{"packing":{"k_factr":16}}"#),
            (
                "erasure",
                r#"{"erasure":{"data_shards":4,"parity_shards":2,"extra":1}}"#,
            ),
            (
                "distribution",
                r#"{"distribution":{"target_volumes":6,"extra":1}}"#,
            ),
        ] {
            assert!(
                serde_json::from_str::<ArchiveConfig>(payload).is_err(),
                "unknown nested field in {case} must be rejected"
            );
        }
    }

    #[test]
    fn archive_config_validates_encryption_volume_block_chunking_and_distribution_bounds() {
        let mut none_enc = ArchiveConfig::default();
        none_enc.encryption.algorithm = EncryptionAlgorithm::None;
        assert!(
            none_enc.validate().is_err(),
            "EncryptionAlgorithm::None must be rejected"
        );

        let mut zero_kdf_mem = ArchiveConfig::default();
        zero_kdf_mem.encryption.kdf_memory_cost = 0;
        assert!(
            zero_kdf_mem.validate().is_err(),
            "kdf_memory_cost = 0 must be rejected"
        );

        let mut huge_kdf_mem = ArchiveConfig::default();
        huge_kdf_mem.encryption.kdf_memory_cost = MAX_KDF_MEMORY_COST_KIB + 1;
        assert!(
            huge_kdf_mem.validate().is_err(),
            "kdf_memory_cost above MAX must be rejected"
        );

        let mut zero_kdf_time = ArchiveConfig::default();
        zero_kdf_time.encryption.kdf_time_cost = 0;
        assert!(
            zero_kdf_time.validate().is_err(),
            "kdf_time_cost = 0 must be rejected"
        );

        let mut huge_kdf_time = ArchiveConfig::default();
        huge_kdf_time.encryption.kdf_time_cost = MAX_KDF_TIME_COST + 1;
        assert!(
            huge_kdf_time.validate().is_err(),
            "kdf_time_cost above MAX must be rejected"
        );

        let mut tiny_vol = ArchiveConfig::default();
        tiny_vol.volume.max_size = 128;
        assert!(
            tiny_vol.validate().is_err(),
            "volume.max_size below header/footer minimum must be rejected"
        );

        let mut oversized_block = ArchiveConfig::default();
        oversized_block.block.target_size = 256 * 1024 * 1024 + 1;
        assert!(
            oversized_block.validate().is_err(),
            "block.target_size above codec limit must be rejected"
        );

        let mut oversized_chunk = ArchiveConfig::default();
        oversized_chunk.chunking.max_size = usize::try_from(u32::MAX).unwrap() + 1;
        assert!(
            oversized_chunk.validate().is_err(),
            "chunking.max_size exceeding proto u32 limit must be rejected"
        );

        let mut zero_dist = ArchiveConfig::default();
        zero_dist.distribution.target_volumes = 0;
        assert!(
            zero_dist.validate().is_err(),
            "distribution.target_volumes = 0 must be rejected"
        );

        let mut inverted_dist = ArchiveConfig::default();
        inverted_dist.distribution.min_volumes = 8;
        inverted_dist.distribution.target_volumes = 4;
        assert!(
            inverted_dist.validate().is_err(),
            "distribution.min_volumes > target_volumes must be rejected"
        );
    }

    #[test]
    fn chunking_config_matches_fastcdc_v2020_bounds_and_erasure_defaults() {
        let too_small = ChunkingConfig {
            min_size: 1,
            avg_size: 1,
            max_size: 1,
            ..Default::default()
        };
        assert!(
            too_small.validate().is_err(),
            "min_size=1 below FastCDC MINIMUM_MIN (64) must be rejected"
        );

        let too_large = ChunkingConfig {
            min_size: 4096,
            avg_size: 65536,
            max_size: 32 * 1024 * 1024,
            ..Default::default()
        };
        assert!(
            too_large.validate().is_err(),
            "max_size=32 MiB above FastCDC MAXIMUM_MAX (16 MiB) must be rejected"
        );

        let partial_erasure: ArchiveConfig =
            serde_json::from_str(r#"{"erasure":{"data_shards":6}}"#)
                .expect("partial ErasureCodeConfig JSON should fill default parity_shards");
        assert_eq!(partial_erasure.erasure.unwrap().data_shards, 6);
        assert_eq!(partial_erasure.erasure.unwrap().parity_shards, 2);
    }
}
