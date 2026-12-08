use crate::proto;
use crate::{
    ArchiveConfig, BlockConfig, ChunkingConfig, CompressionAlgorithm, CompressionConfig,
    EncryptionAlgorithm, EncryptionConfig, ErasureCodeConfig, MatrixDistributionConfig,
    MatrixDistributionStrategy, NormalizationLevel, PackingConfig, VolumeConfig,
};

impl From<ArchiveConfig> for proto::ArchiveConfig {
    fn from(config: ArchiveConfig) -> Self {
        Self {
            compression: Some(config.compression.into()),
            encryption: Some(config.encryption.into()),
            volume: Some(config.volume.into()),
            block: Some(config.block.into()),
            erasure: config.erasure.map(|e| e.into()),
            distribution: Some(config.distribution.into()),
            chunking: Some(config.chunking.into()),
            packing: Some(config.packing.into()),
        }
    }
}

impl TryFrom<proto::ArchiveConfig> for ArchiveConfig {
    type Error = crate::EraError;
    fn try_from(proto: proto::ArchiveConfig) -> Result<Self, Self::Error> {
        Ok(Self {
            compression: proto
                .compression
                .ok_or_else(|| {
                    crate::EraError::CorruptedHeader("Missing compression config".into())
                })?
                .try_into()?,
            encryption: proto
                .encryption
                .ok_or_else(|| {
                    crate::EraError::CorruptedHeader("Missing encryption config".into())
                })?
                .try_into()?,
            volume: proto
                .volume
                .ok_or_else(|| crate::EraError::CorruptedHeader("Missing volume config".into()))?
                .try_into()?,
            block: proto
                .block
                .ok_or_else(|| crate::EraError::CorruptedHeader("Missing block config".into()))?
                .try_into()?,
            erasure: proto.erasure.map(TryInto::try_into).transpose()?,
            distribution: proto
                .distribution
                .ok_or_else(|| {
                    crate::EraError::CorruptedHeader("Missing distribution config".into())
                })?
                .try_into()?,
            chunking: proto
                .chunking
                .ok_or_else(|| crate::EraError::CorruptedHeader("Missing chunking config".into()))?
                .try_into()?,
            packing: proto
                .packing
                .ok_or_else(|| crate::EraError::CorruptedHeader("Missing packing config".into()))?
                .try_into()?,
        })
    }
}

impl From<CompressionConfig> for proto::CompressionConfig {
    fn from(config: CompressionConfig) -> Self {
        Self {
            algorithm: match config.algorithm {
                CompressionAlgorithm::None => proto::compression_config::Algorithm::None.into(),
                CompressionAlgorithm::Zstd => proto::compression_config::Algorithm::Zstd.into(),
                CompressionAlgorithm::LZ4 => proto::compression_config::Algorithm::Lz4.into(),
            },
            level: config.level,
        }
    }
}

impl TryFrom<proto::CompressionConfig> for CompressionConfig {
    type Error = crate::EraError;

    fn try_from(proto: proto::CompressionConfig) -> Result<Self, Self::Error> {
        let alg =
            proto::compression_config::Algorithm::try_from(proto.algorithm).map_err(|_| {
                crate::EraError::CorruptedHeader(format!(
                    "Unknown CompressionAlgorithm value: {}",
                    proto.algorithm
                ))
            })?;
        let parsed = Self {
            algorithm: match alg {
                proto::compression_config::Algorithm::None => CompressionAlgorithm::None,
                proto::compression_config::Algorithm::Zstd => CompressionAlgorithm::Zstd,
                proto::compression_config::Algorithm::Lz4 => CompressionAlgorithm::LZ4,
            },
            level: proto.level,
        };
        parsed
            .validate()
            .map_err(|e| crate::EraError::CorruptedHeader(e.to_string()))?;
        Ok(parsed)
    }
}

impl From<EncryptionConfig> for proto::EncryptionConfig {
    fn from(config: EncryptionConfig) -> Self {
        Self {
            algorithm: match config.algorithm {
                EncryptionAlgorithm::None => proto::encryption_config::Algorithm::None.into(),
                EncryptionAlgorithm::XChaCha20Poly1305 => {
                    proto::encryption_config::Algorithm::Xchacha20poly1305.into()
                }
            },
            kdf_memory_cost: config.kdf_memory_cost,
            kdf_time_cost: config.kdf_time_cost,
        }
    }
}

impl TryFrom<proto::EncryptionConfig> for EncryptionConfig {
    type Error = crate::EraError;

    fn try_from(proto: proto::EncryptionConfig) -> Result<Self, Self::Error> {
        let alg = proto::encryption_config::Algorithm::try_from(proto.algorithm).map_err(|_| {
            crate::EraError::CorruptedHeader(format!(
                "Unknown EncryptionAlgorithm value: {}",
                proto.algorithm
            ))
        })?;
        let parsed = Self {
            algorithm: match alg {
                proto::encryption_config::Algorithm::None => EncryptionAlgorithm::None,
                proto::encryption_config::Algorithm::Xchacha20poly1305 => {
                    EncryptionAlgorithm::XChaCha20Poly1305
                }
            },
            kdf_memory_cost: proto.kdf_memory_cost,
            kdf_time_cost: proto.kdf_time_cost,
        };
        parsed
            .validate()
            .map_err(|e| crate::EraError::CorruptedHeader(e.to_string()))?;
        Ok(parsed)
    }
}

impl From<VolumeConfig> for proto::VolumeConfig {
    fn from(config: VolumeConfig) -> Self {
        Self {
            max_size: config.max_size,
            enable_padding: config.enable_padding,
            naming_template: config.naming_template,
        }
    }
}

impl TryFrom<proto::VolumeConfig> for VolumeConfig {
    type Error = crate::EraError;

    fn try_from(proto: proto::VolumeConfig) -> Result<Self, Self::Error> {
        let parsed = Self {
            max_size: proto.max_size,
            enable_padding: proto.enable_padding,
            naming_template: proto.naming_template,
        };
        parsed
            .validate()
            .map_err(|e| crate::EraError::CorruptedHeader(e.to_string()))?;
        Ok(parsed)
    }
}

impl From<BlockConfig> for proto::BlockConfig {
    fn from(config: BlockConfig) -> Self {
        Self {
            target_size: u32::try_from(config.target_size).unwrap_or(u32::MAX),
        }
    }
}

impl TryFrom<proto::BlockConfig> for BlockConfig {
    type Error = crate::EraError;

    fn try_from(proto: proto::BlockConfig) -> Result<Self, Self::Error> {
        let parsed = Self {
            target_size: proto.target_size as usize,
        };
        parsed
            .validate()
            .map_err(|e| crate::EraError::CorruptedHeader(e.to_string()))?;
        Ok(parsed)
    }
}

impl From<ErasureCodeConfig> for proto::ErasureCodeConfig {
    fn from(config: ErasureCodeConfig) -> Self {
        Self {
            data_shards: config.data_shards as u32,
            parity_shards: config.parity_shards as u32,
        }
    }
}

impl TryFrom<proto::ErasureCodeConfig> for ErasureCodeConfig {
    type Error = crate::EraError;
    fn try_from(proto: proto::ErasureCodeConfig) -> Result<Self, Self::Error> {
        let parsed = Self {
            data_shards: u8::try_from(proto.data_shards).map_err(|_| {
                crate::EraError::CorruptedHeader("data_shards out of range (max 255)".into())
            })?,
            parity_shards: u8::try_from(proto.parity_shards).map_err(|_| {
                crate::EraError::CorruptedHeader("parity_shards out of range (max 255)".into())
            })?,
        };
        parsed
            .validate()
            .map_err(|e| crate::EraError::CorruptedHeader(e.to_string()))?;
        Ok(parsed)
    }
}

use crate::types::{BlockChunkIndex, BlockLocation, ChunkIndexEntry, ErasureBlockInfo};

impl From<ErasureBlockInfo> for proto::ErasureBlockInfo {
    fn from(info: ErasureBlockInfo) -> Self {
        Self {
            data_shards: info.data_shards as u32,
            parity_shards: info.parity_shards as u32,
            shard_size: info.shard_size,
            original_len: info.original_len,
        }
    }
}

impl TryFrom<proto::ErasureBlockInfo> for ErasureBlockInfo {
    type Error = crate::EraError;
    fn try_from(proto: proto::ErasureBlockInfo) -> Result<Self, Self::Error> {
        const MAX_ERASURE_TOTAL_SHARDS: usize = 255;
        const MAX_SHARD_SIZE_BYTES: u32 = 16 * 1024 * 1024;

        let data_shards = u8::try_from(proto.data_shards).map_err(|_| {
            crate::EraError::Deserialization(format!(
                "ErasureBlockInfo data_shards {} exceeds u8 range",
                proto.data_shards
            ))
        })?;
        let parity_shards = u8::try_from(proto.parity_shards).map_err(|_| {
            crate::EraError::Deserialization(format!(
                "ErasureBlockInfo parity_shards {} exceeds u8 range",
                proto.parity_shards
            ))
        })?;
        if data_shards == 0 {
            return Err(crate::EraError::Deserialization(
                "ErasureBlockInfo data_shards must be at least 1".to_string(),
            ));
        }
        if parity_shards == 0 {
            return Err(crate::EraError::Deserialization(
                "ErasureBlockInfo parity_shards must be at least 1".to_string(),
            ));
        }
        let total_shards = usize::from(data_shards) + usize::from(parity_shards);
        if total_shards > MAX_ERASURE_TOTAL_SHARDS {
            return Err(crate::EraError::Deserialization(format!(
                "ErasureBlockInfo total shards ({total_shards}) exceeds maximum {MAX_ERASURE_TOTAL_SHARDS}"
            )));
        }
        if proto.shard_size == 0 || proto.shard_size > MAX_SHARD_SIZE_BYTES {
            return Err(crate::EraError::Deserialization(format!(
                "ErasureBlockInfo shard_size {} is out of bounds [1..={MAX_SHARD_SIZE_BYTES}]",
                proto.shard_size
            )));
        }
        let max_original_len = u64::from(proto.shard_size) * u64::from(data_shards);
        if u64::from(proto.original_len) > max_original_len {
            return Err(crate::EraError::Deserialization(format!(
                "ErasureBlockInfo original_len {} exceeds shard_size * data_shards ({max_original_len})",
                proto.original_len
            )));
        }
        Ok(Self {
            data_shards,
            parity_shards,
            shard_size: proto.shard_size,
            original_len: proto.original_len,
        })
    }
}

impl From<BlockLocation> for proto::BlockLocation {
    fn from(loc: BlockLocation) -> Self {
        match loc.shard_layout {
            crate::types::ShardLayout::Single => Self {
                volume_id: loc.volume_id.0.as_bytes().to_vec(),
                slot_index: loc.slot_index,
                physical_offset: loc.physical_offset,
                encrypted_size: loc.encrypted_size,
                erasure_info: None,
                shard_offsets: Vec::new(),
                shard_volumes: Vec::new(),
            },
            crate::types::ShardLayout::Erasure {
                info,
                shard_offsets,
                shard_volumes,
            } => Self {
                volume_id: loc.volume_id.0.as_bytes().to_vec(),
                slot_index: loc.slot_index,
                physical_offset: loc.physical_offset,
                encrypted_size: loc.encrypted_size,
                erasure_info: Some(info.into()),
                shard_offsets,
                shard_volumes: shard_volumes.into_iter().map(|v| v as u32).collect(),
            },
        }
    }
}

impl TryFrom<proto::BlockLocation> for BlockLocation {
    type Error = crate::EraError;
    fn try_from(proto: proto::BlockLocation) -> Result<Self, Self::Error> {
        let volume_id_bytes: [u8; 16] = proto.volume_id.try_into().map_err(|_| {
            crate::EraError::Deserialization("Invalid volume ID length".to_string())
        })?;
        let uuid = uuid::Uuid::from_bytes(volume_id_bytes);
        let volume_id = crate::types::VolumeId(uuid);

        let shard_layout = match proto.erasure_info {
            None => {
                if !proto.shard_offsets.is_empty() || !proto.shard_volumes.is_empty() {
                    return Err(crate::EraError::Deserialization(
                        "Single BlockLocation must not carry shard_offsets or shard_volumes".into(),
                    ));
                }
                crate::types::ShardLayout::Single
            }
            Some(ei) => {
                const MAX_SHARDS: usize = 256;
                if proto.shard_offsets.len() > MAX_SHARDS {
                    return Err(crate::EraError::Deserialization(format!(
                        "shard_offsets length ({}) exceeds maximum {}",
                        proto.shard_offsets.len(),
                        MAX_SHARDS
                    )));
                }
                if proto.shard_volumes.len() > MAX_SHARDS {
                    return Err(crate::EraError::Deserialization(format!(
                        "shard_volumes length ({}) exceeds maximum {}",
                        proto.shard_volumes.len(),
                        MAX_SHARDS
                    )));
                }
                if proto.shard_offsets.len() != proto.shard_volumes.len() {
                    return Err(crate::EraError::Deserialization(format!(
                        "shard_offsets length ({}) must equal shard_volumes length ({})",
                        proto.shard_offsets.len(),
                        proto.shard_volumes.len()
                    )));
                }
                let shard_volumes: Vec<u16> = proto
                    .shard_volumes
                    .into_iter()
                    .map(|v| {
                        u16::try_from(v).map_err(|_| {
                            crate::EraError::Deserialization(format!(
                                "shard_volume {} exceeds u16 range",
                                v
                            ))
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let info: ErasureBlockInfo = ei.try_into()?;
                crate::types::ShardLayout::Erasure {
                    info,
                    shard_offsets: proto.shard_offsets,
                    shard_volumes,
                }
            }
        };

        let parsed = Self {
            volume_id,
            slot_index: proto.slot_index,
            physical_offset: proto.physical_offset,
            encrypted_size: proto.encrypted_size,
            shard_layout,
        };
        parsed
            .validate()
            .map_err(|e| crate::EraError::Deserialization(e.to_string()))?;
        Ok(parsed)
    }
}

impl From<ChunkIndexEntry> for proto::ChunkIndexEntry {
    fn from(entry: ChunkIndexEntry) -> Self {
        Self {
            hash: entry.hash.0.to_vec(),
            offset: entry.offset,
            length: entry.length,
        }
    }
}

impl TryFrom<proto::ChunkIndexEntry> for ChunkIndexEntry {
    type Error = crate::EraError;
    fn try_from(proto: proto::ChunkIndexEntry) -> Result<Self, Self::Error> {
        let hash: [u8; 32] = proto.hash.try_into().map_err(|_| {
            crate::EraError::Deserialization("Invalid hash length for ChunkIndexEntry".to_string())
        })?;
        if proto.offset.checked_add(proto.length).is_none() {
            return Err(crate::EraError::Deserialization(
                "ChunkIndexEntry offset + length overflows u32".to_string(),
            ));
        }
        Ok(Self {
            hash: crate::types::ChunkHash(hash),
            offset: proto.offset,
            length: proto.length,
        })
    }
}

impl From<BlockChunkIndex> for proto::BlockChunkIndex {
    fn from(index: BlockChunkIndex) -> Self {
        Self {
            count: index.count as u32,
            entries: index.entries.into_iter().map(Into::into).collect(),
        }
    }
}

impl TryFrom<proto::BlockChunkIndex> for BlockChunkIndex {
    type Error = crate::EraError;
    fn try_from(proto: proto::BlockChunkIndex) -> Result<Self, Self::Error> {
        let count = u16::try_from(proto.count).map_err(|_| {
            crate::EraError::Deserialization(format!(
                "BlockChunkIndex count {} exceeds u16 range",
                proto.count
            ))
        })?;
        if usize::from(count) != proto.entries.len() {
            return Err(crate::EraError::Deserialization(format!(
                "BlockChunkIndex count ({count}) does not match entries length ({})",
                proto.entries.len()
            )));
        }
        let entries: Vec<_> = proto
            .entries
            .into_iter()
            .map(|e| e.try_into())
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { count, entries })
    }
}

impl From<MatrixDistributionConfig> for proto::MatrixDistributionConfig {
    fn from(config: MatrixDistributionConfig) -> Self {
        Self {
            strategy: match config.strategy {
                MatrixDistributionStrategy::RotatingOffset => {
                    proto::matrix_distribution_config::Strategy::RotatingOffset.into()
                }
            },
            target_volumes: u64::try_from(config.target_volumes).unwrap_or(u64::MAX),
        }
    }
}

impl TryFrom<proto::MatrixDistributionConfig> for MatrixDistributionConfig {
    type Error = crate::EraError;

    fn try_from(proto: proto::MatrixDistributionConfig) -> Result<Self, Self::Error> {
        let defaults = Self::default();
        let target_volumes = match proto.target_volumes {
            0 => defaults.target_volumes,
            width => usize::from(u16::try_from(width).map_err(|_| {
                crate::EraError::CorruptedHeader(format!(
                    "Matrix generation width {width} exceeds the volume count limit {}",
                    u16::MAX
                ))
            })?),
        };

        let strategy = proto::matrix_distribution_config::Strategy::try_from(proto.strategy)
            .map_err(|_| {
                crate::EraError::CorruptedHeader(format!(
                    "Unknown MatrixDistributionStrategy value: {}",
                    proto.strategy
                ))
            })?;

        let parsed = Self {
            strategy: match strategy {
                proto::matrix_distribution_config::Strategy::RotatingOffset => {
                    MatrixDistributionStrategy::RotatingOffset
                }
            },
            target_volumes,
            ..defaults
        };
        parsed
            .validate()
            .map_err(|e| crate::EraError::CorruptedHeader(e.to_string()))?;
        Ok(parsed)
    }
}

impl From<ChunkingConfig> for proto::ChunkingConfig {
    fn from(config: ChunkingConfig) -> Self {
        Self {
            min_size: u32::try_from(config.min_size).unwrap_or(u32::MAX),
            avg_size: u32::try_from(config.avg_size).unwrap_or(u32::MAX),
            max_size: u32::try_from(config.max_size).unwrap_or(u32::MAX),
            normalization_level: match config.normalization_level {
                NormalizationLevel::Level0 => {
                    proto::chunking_config::NormalizationLevel::NormalizationLevel0.into()
                }
                NormalizationLevel::Level1 => {
                    proto::chunking_config::NormalizationLevel::NormalizationLevel1.into()
                }
                NormalizationLevel::Level2 => {
                    proto::chunking_config::NormalizationLevel::NormalizationLevel2.into()
                }
                NormalizationLevel::Level3 => {
                    proto::chunking_config::NormalizationLevel::NormalizationLevel3.into()
                }
            },
            rolling_hash_seed: config.rolling_hash_seed,
        }
    }
}

impl TryFrom<proto::ChunkingConfig> for ChunkingConfig {
    type Error = crate::EraError;

    fn try_from(proto: proto::ChunkingConfig) -> Result<Self, Self::Error> {
        let level = proto::chunking_config::NormalizationLevel::try_from(proto.normalization_level)
            .map_err(|_| {
                crate::EraError::CorruptedHeader(format!(
                    "Unknown Chunking NormalizationLevel value: {}",
                    proto.normalization_level
                ))
            })?;
        let parsed = Self {
            min_size: proto.min_size as usize,
            avg_size: proto.avg_size as usize,
            max_size: proto.max_size as usize,
            normalization_level: match level {
                proto::chunking_config::NormalizationLevel::NormalizationLevel0 => {
                    NormalizationLevel::Level0
                }
                proto::chunking_config::NormalizationLevel::NormalizationLevel1 => {
                    NormalizationLevel::Level1
                }
                proto::chunking_config::NormalizationLevel::NormalizationLevel2 => {
                    NormalizationLevel::Level2
                }
                proto::chunking_config::NormalizationLevel::NormalizationLevel3 => {
                    NormalizationLevel::Level3
                }
            },
            rolling_hash_seed: proto.rolling_hash_seed,
        };
        parsed
            .validate()
            .map_err(|e| crate::EraError::CorruptedHeader(e.to_string()))?;
        Ok(parsed)
    }
}

impl From<PackingConfig> for proto::PackingConfig {
    fn from(config: PackingConfig) -> Self {
        Self {
            k_factor: u32::try_from(config.k_factor).unwrap_or(u32::MAX),
            flush_threshold: u32::try_from(config.flush_threshold).unwrap_or(u32::MAX),
        }
    }
}

impl TryFrom<proto::PackingConfig> for PackingConfig {
    type Error = crate::EraError;

    fn try_from(proto: proto::PackingConfig) -> Result<Self, Self::Error> {
        let parsed = Self {
            k_factor: proto.k_factor as usize,
            flush_threshold: proto.flush_threshold as usize,
        };
        // Untrusted header/config values: reject before any packer allocation.
        parsed
            .validate()
            .map_err(|e| crate::EraError::CorruptedHeader(e.to_string()))?;
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_chunk_index_rejects_count_entry_length_mismatch() {
        let entry = proto::ChunkIndexEntry {
            hash: vec![0xAA; 32],
            offset: 0,
            length: 128,
        };
        let mismatched = proto::BlockChunkIndex {
            count: 2,
            entries: vec![entry.clone()],
        };
        let err = BlockChunkIndex::try_from(mismatched)
            .expect_err("count != entries.len() must be rejected");
        assert!(
            matches!(err, crate::EraError::Deserialization(_)),
            "{err:?}"
        );

        let matched = proto::BlockChunkIndex {
            count: 1,
            entries: vec![entry],
        };
        let parsed = BlockChunkIndex::try_from(matched).unwrap();
        assert_eq!(parsed.count, 1);
        assert_eq!(parsed.entries.len(), 1);
    }

    #[test]
    fn erasure_block_info_rejects_zero_shards_excess_total_or_invalid_lengths() {
        let invalid_cases = [
            // zero data shards
            proto::ErasureBlockInfo {
                data_shards: 0,
                parity_shards: 2,
                shard_size: 1024,
                original_len: 1024,
            },
            // zero parity shards
            proto::ErasureBlockInfo {
                data_shards: 4,
                parity_shards: 0,
                shard_size: 1024,
                original_len: 1024,
            },
            // total shards > 255
            proto::ErasureBlockInfo {
                data_shards: 200,
                parity_shards: 56,
                shard_size: 1024,
                original_len: 1024,
            },
            // zero shard size
            proto::ErasureBlockInfo {
                data_shards: 4,
                parity_shards: 2,
                shard_size: 0,
                original_len: 0,
            },
            // shard size > 16 MiB
            proto::ErasureBlockInfo {
                data_shards: 4,
                parity_shards: 2,
                shard_size: 16 * 1024 * 1024 + 1,
                original_len: 1024,
            },
            // original_len > shard_size * data_shards
            proto::ErasureBlockInfo {
                data_shards: 4,
                parity_shards: 2,
                shard_size: 1024,
                original_len: 4097,
            },
        ];

        for case in invalid_cases {
            let err = ErasureBlockInfo::try_from(case).expect_err(&format!(
                "invalid ErasureBlockInfo must be rejected: {case:?}"
            ));
            assert!(
                matches!(err, crate::EraError::Deserialization(_)),
                "{err:?}"
            );
        }

        let valid = proto::ErasureBlockInfo {
            data_shards: 4,
            parity_shards: 2,
            shard_size: 1024,
            original_len: 4096,
        };
        let parsed = ErasureBlockInfo::try_from(valid).unwrap();
        assert_eq!(parsed.data_shards, 4);
        assert_eq!(parsed.parity_shards, 2);
    }

    #[test]
    fn packing_config_rejects_out_of_range_proto_values() {
        let valid = proto::PackingConfig {
            k_factor: 8,
            flush_threshold: 95,
        };
        let parsed = PackingConfig::try_from(valid).expect("default packing config must be valid");
        assert_eq!(parsed.k_factor, 8);

        let invalid = [
            proto::PackingConfig {
                k_factor: 0,
                flush_threshold: 95,
            },
            proto::PackingConfig {
                k_factor: u32::MAX,
                flush_threshold: 95,
            },
            proto::PackingConfig {
                k_factor: 8,
                flush_threshold: 0,
            },
            proto::PackingConfig {
                k_factor: 8,
                flush_threshold: 101,
            },
        ];
        for case in invalid {
            let err = PackingConfig::try_from(case).expect_err(&format!(
                "out-of-range packing config must be rejected: {case:?}"
            ));
            assert!(
                matches!(err, crate::EraError::CorruptedHeader(_)),
                "{err:?}"
            );
        }
    }

    #[test]
    fn erasure_code_config_rejects_zero_and_excess_total_shards() {
        for (data_shards, parity_shards) in [(0u32, 2u32), (4, 0), (200, 56)] {
            let err = ErasureCodeConfig::try_from(proto::ErasureCodeConfig {
                data_shards,
                parity_shards,
            })
            .expect_err("invalid ErasureCodeConfig must be rejected");
            assert!(
                matches!(err, crate::EraError::CorruptedHeader(_)),
                "expected CorruptedHeader, got: {err:?}"
            );
        }
    }

    #[test]
    fn archive_config_rejects_unknown_enum_discriminants_instead_of_downgrading() {
        let valid_proto = proto::ArchiveConfig::from(ArchiveConfig::default());

        let mut bad_enc = valid_proto.clone();
        bad_enc.encryption.as_mut().unwrap().algorithm = 99;
        assert!(
            ArchiveConfig::try_from(bad_enc).is_err(),
            "unknown encryption algorithm must not silently downgrade to None"
        );

        let mut bad_comp = valid_proto.clone();
        bad_comp.compression.as_mut().unwrap().algorithm = 99;
        assert!(
            ArchiveConfig::try_from(bad_comp).is_err(),
            "unknown compression algorithm must not silently downgrade to None"
        );

        let mut bad_dist = valid_proto.clone();
        bad_dist.distribution.as_mut().unwrap().strategy = 99;
        assert!(
            ArchiveConfig::try_from(bad_dist).is_err(),
            "unknown distribution strategy must not silently downgrade"
        );

        let mut bad_chunk = valid_proto;
        bad_chunk.chunking.as_mut().unwrap().normalization_level = 99;
        assert!(
            ArchiveConfig::try_from(bad_chunk).is_err(),
            "unknown normalization_level must not silently downgrade"
        );
    }

    #[test]
    fn block_location_rejects_single_with_shards_and_erasure_wrong_shard_count() {
        let single_with_shards = proto::BlockLocation {
            volume_id: vec![0x11; 16],
            slot_index: 0,
            physical_offset: 4224,
            encrypted_size: 128,
            erasure_info: None,
            shard_offsets: vec![4224],
            shard_volumes: vec![0],
        };
        assert!(
            BlockLocation::try_from(single_with_shards).is_err(),
            "Single BlockLocation with non-empty shard_offsets/volumes must be rejected"
        );

        let erasure_wrong_count = proto::BlockLocation {
            volume_id: vec![0x11; 16],
            slot_index: 0,
            physical_offset: 4224,
            encrypted_size: 128,
            erasure_info: Some(proto::ErasureBlockInfo {
                data_shards: 4,
                parity_shards: 2,
                shard_size: 256,
                original_len: 1024,
            }),
            shard_offsets: vec![4224, 4500],
            shard_volumes: vec![1, 2],
        };
        assert!(
            BlockLocation::try_from(erasure_wrong_count).is_err(),
            "Erasure BlockLocation with partial non-zero sibling shard count must be rejected"
        );
    }

    #[test]
    fn archive_config_rejects_invalid_block_and_chunking_bounds() {
        let valid_proto = proto::ArchiveConfig::from(ArchiveConfig::default());

        let mut zero_block = valid_proto.clone();
        zero_block.block.as_mut().unwrap().target_size = 0;
        assert!(ArchiveConfig::try_from(zero_block).is_err());

        let mut inverted_chunk = valid_proto.clone();
        let ch = inverted_chunk.chunking.as_mut().unwrap();
        ch.min_size = 65536;
        ch.avg_size = 4096;
        assert!(ArchiveConfig::try_from(inverted_chunk).is_err());

        let mut bad_zstd = valid_proto;
        bad_zstd.compression.as_mut().unwrap().level = 99;
        assert!(ArchiveConfig::try_from(bad_zstd).is_err());
    }

    #[test]
    fn proto_conversion_rejects_invalid_encryption_volume_and_chunk_index_bounds() {
        let valid_proto = proto::ArchiveConfig::from(ArchiveConfig::default());

        let mut none_enc = valid_proto.clone();
        none_enc.encryption.as_mut().unwrap().algorithm =
            proto::encryption_config::Algorithm::None.into();
        assert!(
            ArchiveConfig::try_from(none_enc).is_err(),
            "proto EncryptionAlgorithm::None must be rejected"
        );

        let mut zero_kdf = valid_proto.clone();
        zero_kdf.encryption.as_mut().unwrap().kdf_memory_cost = 0;
        assert!(
            ArchiveConfig::try_from(zero_kdf).is_err(),
            "proto kdf_memory_cost = 0 must be rejected"
        );

        let mut excessive_kdf = valid_proto.clone();
        excessive_kdf.encryption.as_mut().unwrap().kdf_time_cost = u32::MAX;
        assert!(
            ArchiveConfig::try_from(excessive_kdf).is_err(),
            "proto kdf_time_cost = u32::MAX must be rejected"
        );

        let mut tiny_vol = valid_proto;
        tiny_vol.volume.as_mut().unwrap().max_size = 1;
        assert!(
            ArchiveConfig::try_from(tiny_vol).is_err(),
            "proto volume.max_size = 1 must be rejected"
        );

        let mut truncated_block_cfg = ArchiveConfig::default();
        truncated_block_cfg.block.target_size = 1usize << 32;
        let proto_block = proto::BlockConfig::from(truncated_block_cfg.block);
        assert!(
            proto_block.target_size > 0,
            "64-bit target_size must not silently truncate to 0 in proto"
        );

        let overflowing_entry = proto::ChunkIndexEntry {
            hash: vec![0xBB; 32],
            offset: u32::MAX,
            length: 1,
        };
        assert!(
            ChunkIndexEntry::try_from(overflowing_entry).is_err(),
            "ChunkIndexEntry with u32 offset+length overflow must be rejected"
        );

        let zero_len_entry = proto::ChunkIndexEntry {
            hash: vec![0xCC; 32],
            offset: 0,
            length: 0,
        };
        assert!(
            ChunkIndexEntry::try_from(zero_len_entry).is_ok(),
            "empty chunk ChunkIndexEntry (offset 0, length 0) must remain valid"
        );
    }

    #[test]
    fn proto_try_from_rejects_oversized_or_mismatched_lists_before_element_conversion() {
        let oversized_loc = proto::BlockLocation {
            volume_id: vec![0x11; 16],
            slot_index: 0,
            physical_offset: 4224,
            encrypted_size: 128,
            erasure_info: Some(proto::ErasureBlockInfo {
                data_shards: 4,
                parity_shards: 2,
                shard_size: 256,
                original_len: 1024,
            }),
            shard_offsets: vec![4224],
            shard_volumes: vec![u32::MAX; 10_000],
        };
        let loc_err = BlockLocation::try_from(oversized_loc)
            .expect_err("oversized shard_volumes must be rejected before element conversion");
        assert!(
            matches!(&loc_err, crate::EraError::Deserialization(msg) if msg.contains("shard_volumes length")),
            "expected length check before u16 conversion, got: {loc_err:?}"
        );

        let oversized_index = proto::BlockChunkIndex {
            count: 1,
            entries: vec![
                proto::ChunkIndexEntry {
                    hash: vec![0xAA; 3], // invalid hash length
                    offset: 0,
                    length: 1,
                };
                10_000
            ],
        };
        let idx_err = BlockChunkIndex::try_from(oversized_index)
            .expect_err("mismatched BlockChunkIndex length must be rejected before entry decode");
        assert!(
            matches!(&idx_err, crate::EraError::Deserialization(msg) if msg.contains("does not match entries length")),
            "expected count/entries length check before entry decode, got: {idx_err:?}"
        );
    }

    #[test]
    fn archive_config_try_from_uses_corrupted_header_consistently() {
        let mut bad_packing = proto::ArchiveConfig::from(ArchiveConfig::default());
        bad_packing.packing.as_mut().unwrap().k_factor = 0;
        let err_pack = ArchiveConfig::try_from(bad_packing).unwrap_err();
        assert!(
            matches!(err_pack, crate::EraError::CorruptedHeader(_)),
            "expected CorruptedHeader for packing config, got: {err_pack:?}"
        );

        let mut bad_erasure = proto::ArchiveConfig::from(ArchiveConfig::default());
        bad_erasure.erasure.as_mut().unwrap().data_shards = 0;
        let err_ec = ArchiveConfig::try_from(bad_erasure).unwrap_err();
        assert!(
            matches!(err_ec, crate::EraError::CorruptedHeader(_)),
            "expected CorruptedHeader for erasure config, got: {err_ec:?}"
        );
    }
}
