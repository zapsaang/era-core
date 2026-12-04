//! Session-aware erasure-coded block builder with per-block key derivation.
//!
//! This module combines the security of `SessionBlockBuilder` (per-block keys)
//! with the redundancy of erasure coding (Reed-Solomon).
//!
//! ## Security
//!
//! Each block is encrypted with a unique key derived via HKDF from the volume key,
//! providing:
//! - **Forward Security**: Compromise of one block key doesn't affect others
//! - **Backward Security**: Past blocks remain secure
//! - **Key Isolation**: Blocks are cryptographically independent
//!
//! ## Redundancy
//!
//! After encryption, each block is encoded with Reed-Solomon erasure coding,
//! allowing recovery from up to `parity_shards` lost shards.

use era_codec::{Compressor, ErasureCoder, ErasureConfig};
use era_common::{ChunkVec, ErasureCodeConfig, ErasureShardedBlock, Result, UniqueChunk};
use era_crypto::{KeySession, VolumeKey};

use crate::SessionBlockBuilder;

/// Session-aware erasure block builder with per-block key derivation.
///
/// This builder wraps `SessionBlockBuilder` and adds Reed-Solomon erasure coding.
/// Each block gets a unique encryption key AND erasure redundancy.
///
/// # Example
///
/// ```ignore
/// let session = KeySession::new(password, &salt, &params)?;
/// let volume_key = session.generate_and_wrap_volume_key().unwrap().0;
/// let builder = SessionErasureBlockBuilder::new(
///     &session,
///     &volume_key,
///     nonce_context,
///     crate::BlockContext {
///         archive_id,
///         epoch_id,
///         volume_index,
///     },
///     compressor,
///     ErasureCodeConfig::new(4, 2),
/// )?;
///
/// // Each block gets unique key + erasure coding
/// let sharded = builder.pack_chunks(chunks)?;
/// ```
pub struct SessionErasureBlockBuilder<'a> {
    /// Inner session block builder (handles per-block key derivation)
    inner: SessionBlockBuilder<'a>,
    /// Erasure coder
    coder: ErasureCoder,
    /// Erasure configuration for output
    config: ErasureCodeConfig,
}

impl<'a> SessionErasureBlockBuilder<'a> {
    /// Create a new session-aware erasure block builder.
    ///
    /// # Arguments
    /// * `session` - The key session containing the master key
    /// * `volume_key` - The volume key for this volume
    /// * `nonce_context` - A unique 16-byte context for nonce derivation (e.g., archive salt)
    /// * `compressor` - The compressor to use
    /// * `erasure_config` - Reed-Solomon configuration (data_shards, parity_shards)
    pub fn new(
        session: &'a KeySession,
        volume_key: &'a VolumeKey,
        nonce_context: [u8; 16],
        block_context: crate::BlockContext,
        compressor: Box<dyn Compressor>,
        erasure_config: ErasureCodeConfig,
    ) -> Result<Self> {
        let inner = SessionBlockBuilder::new(
            session,
            volume_key,
            nonce_context,
            block_context.archive_id,
            block_context.epoch_id,
            block_context.volume_index,
            compressor,
        );

        let codec_config = ErasureConfig::new(
            erasure_config.data_shards as usize,
            erasure_config.parity_shards as usize,
        )?;
        let coder = ErasureCoder::new(codec_config)?;

        Ok(Self {
            inner,
            coder,
            config: erasure_config,
        })
    }

    /// Set the target block size.
    pub fn with_target_size(mut self, size: usize) -> Self {
        self.inner = self.inner.with_target_size(size);
        self
    }

    /// Set the starting block ID (for resuming from checkpoint).
    pub fn with_starting_block_id(mut self, id: u64) -> Self {
        self.inner = self.inner.with_starting_block_id(id);
        self
    }

    /// Pack a single chunk into an erasure-coded block with per-block key.
    pub fn pack_single(&self, chunk: UniqueChunk) -> Result<ErasureShardedBlock> {
        // First, create the encrypted block with per-block key
        let encrypted = self.inner.pack_single(chunk)?;

        // Apply erasure coding
        self.encode_block(encrypted.block_id, &encrypted.data)
    }

    /// Pack multiple chunks into an erasure-coded block with per-block key.
    pub fn pack_chunks(&self, chunks: Vec<UniqueChunk>) -> Result<ErasureShardedBlock> {
        let encrypted = self.inner.pack_chunks(chunks)?;
        self.encode_block(encrypted.block_id, &encrypted.data)
    }

    /// Apply erasure coding to encrypted block data.
    fn encode_block(
        &self,
        block_id: era_common::BlockId,
        data: &[u8],
    ) -> Result<ErasureShardedBlock> {
        let original_len = u32::try_from(data.len()).map_err(|_| {
            era_common::EraError::InvalidConfig("erasure payload exceeds u32".into())
        })?;

        // Encode with Reed-Solomon
        let shards = self.coder.encode(data)?;

        // Convert to Bytes
        let shards = shards.into_iter().map(bytes::Bytes::from).collect();

        Ok(ErasureShardedBlock {
            block_id,
            config: self.config,
            original_len,
            shards,
        })
    }

    /// Get statistics about the builder.
    pub fn blocks_created(&self) -> u64 {
        self.inner.blocks_created()
    }

    /// Get the erasure configuration.
    pub fn config(&self) -> ErasureCodeConfig {
        self.config
    }
}

/// Session-aware erasure block unpacker with per-block key derivation.
///
/// This unpacker reads erasure-coded shards, recovers the encrypted block via
/// Reed-Solomon decoding, then decrypts using a per-block key derived from the
/// volume key.
///
/// ## Security
///
/// Each block is decrypted with a unique key derived via HKDF, providing
/// cryptographic isolation between blocks.
pub struct SessionErasureBlockUnpacker<'a> {
    /// Inner session block unpacker (handles per-block key derivation + decryption)
    inner: crate::SessionBlockUnpacker<'a>,
}

impl<'a> SessionErasureBlockUnpacker<'a> {
    /// Create a new session-aware erasure block unpacker.
    ///
    /// # Arguments
    /// * `session` - The key session containing the master key
    /// * `volume_key` - The volume key for this volume
    /// * `nonce_context` - The 16-byte context used during encryption (e.g., archive salt)
    /// * `compressor` - The compressor to use for decompression
    pub fn new(
        session: &'a KeySession,
        volume_key: &'a VolumeKey,
        nonce_context: [u8; 16],
        archive_id: [u8; 16],
        epoch_id: u32,
        compressor: Box<dyn Compressor>,
    ) -> Self {
        let inner = crate::SessionBlockUnpacker::new(
            session,
            volume_key,
            nonce_context,
            archive_id,
            epoch_id,
            compressor,
        );
        Self { inner }
    }

    /// Decode shards and extract all chunks from the recovered block.
    ///
    /// # Arguments
    /// * `shards` - Vector of (shard_index, shard_data) for available shards
    /// * `erasure_info` - Metadata about the erasure configuration
    /// * `block_id` - The block ID for this block
    ///
    /// # Returns
    /// ChunkVec of (hash, data) pairs for all chunks in the block.
    /// Uses SmallVec for stack allocation optimization.
    pub fn decode_and_extract_all(
        &self,
        shards: Vec<(usize, bytes::Bytes)>,
        erasure_info: &era_common::ErasureBlockInfo,
        block_id: era_common::BlockId,
        volume_index: u32,
    ) -> Result<ChunkVec> {
        let encrypted_block = self.decode_shards(shards, erasure_info, block_id)?;
        let unpacked = self.inner.unpack(&encrypted_block, volume_index)?;
        crate::block_codec::extract_all_chunks(&unpacked.index, &unpacked.data)
    }

    /// Decode shards with resilience to corruption - attempts AEAD recovery
    /// before failing. This is the bulletproof variant for production use.
    ///
    /// Accepts `Vec<(usize, Bytes)>` for backward compatibility.
    pub fn decode_and_extract_all_resilient(
        &self,
        shards: Vec<(usize, bytes::Bytes)>,
        erasure_info: &era_common::ErasureBlockInfo,
        block_id: era_common::BlockId,
        volume_index: u32,
    ) -> Result<(ChunkVec, Vec<usize>)> {
        use crate::resilient_aead::ResilientBlockUnpacker;

        let resilient = ResilientBlockUnpacker::new(&self.inner);
        resilient.unpack_resilient(shards, erasure_info, block_id, volume_index)
    }

    /// Decode CRC-verified shards with resilience to corruption.
    ///
    /// Preferred over `decode_and_extract_all_resilient` when ShardHeader CRC
    /// info is available. Shards with `crc_valid: false` are immediately
    /// identified as corrupted without heuristics.
    pub fn decode_and_extract_all_resilient_verified(
        &self,
        shards: Vec<era_common::VerifiedShard>,
        erasure_info: &era_common::ErasureBlockInfo,
        block_id: era_common::BlockId,
        volume_index: u32,
    ) -> Result<(ChunkVec, Vec<usize>)> {
        use crate::resilient_aead::ResilientBlockUnpacker;

        let resilient = ResilientBlockUnpacker::new(&self.inner);
        resilient.unpack_resilient_verified(shards, erasure_info, block_id, volume_index)
    }

    /// Decode shards for a specific data shard index (virtual striping).
    pub fn decode_and_extract_all_for_shard(
        &self,
        shards: Vec<(usize, bytes::Bytes)>,
        erasure_info: &era_common::ErasureBlockInfo,
        block_id: era_common::BlockId,
        shard_index: usize,
        volume_index: u32,
    ) -> Result<ChunkVec> {
        let encrypted_block = self.decode_shard(shards, erasure_info, block_id, shard_index)?;
        let unpacked = self.inner.unpack(&encrypted_block, volume_index)?;
        crate::block_codec::extract_all_chunks(&unpacked.index, &unpacked.data)
    }

    /// Decode shards and extract a specific chunk by hash.
    pub fn decode_and_extract_chunk(
        &self,
        shards: Vec<(usize, bytes::Bytes)>,
        erasure_info: &era_common::ErasureBlockInfo,
        block_id: era_common::BlockId,
        chunk_hash: &era_common::ChunkHash,
        volume_index: u32,
    ) -> Result<Option<bytes::Bytes>> {
        let encrypted_block = self.decode_shards(shards, erasure_info, block_id)?;
        let unpacked = self.inner.unpack(&encrypted_block, volume_index)?;
        crate::block_codec::extract_chunk_by_hash(&unpacked.index, &unpacked.data, chunk_hash)
    }

    /// Decode available shards into the original EncryptedMacroBlock.
    ///
    /// This is the core RS decoding logic that reconstructs the original
    /// encrypted block from available shards.
    pub fn decode_shards(
        &self,
        shards: Vec<(usize, bytes::Bytes)>,
        erasure_info: &era_common::ErasureBlockInfo,
        block_id: era_common::BlockId,
    ) -> Result<era_common::EncryptedMacroBlock> {
        let original_len = erasure_info.original_len as usize;
        if original_len == 0 {
            return Err(era_common::EraError::ErasureError(
                "original_len must be > 0 when decoding erasure block".into(),
            ));
        }
        let (coder, shard_array) =
            crate::erasure_unpacker::collect_erasure_shards(&shards, erasure_info, true)?;

        // Decode
        let recovered_data = coder.decode(&shard_array, original_len)?;

        Ok(era_common::EncryptedMacroBlock {
            block_id,
            data: bytes::Bytes::from(recovered_data),
            original_size: original_len as u32,
            compressed_size: original_len as u32,
            chunk_count: 0, // Unknown until unpacked
        })
    }

    /// Decode available shards into the encrypted block for a specific shard index.
    ///
    /// This is used for virtual striping where each data shard is a full block.
    pub fn decode_shard(
        &self,
        shards: Vec<(usize, bytes::Bytes)>,
        erasure_info: &era_common::ErasureBlockInfo,
        block_id: era_common::BlockId,
        shard_index: usize,
    ) -> Result<era_common::EncryptedMacroBlock> {
        let data_shards = erasure_info.data_shards as usize;
        let shard_size = erasure_info.shard_size as usize;
        let original_len = erasure_info.original_len as usize;

        if shard_index >= data_shards {
            return Err(era_common::EraError::ErasureError(format!(
                "Shard index {} out of range for data_shards {}",
                shard_index, data_shards
            )));
        }
        if original_len == 0 || original_len > shard_size {
            return Err(era_common::EraError::ErasureError(format!(
                "original_len {original_len} invalid for shard_size {shard_size}"
            )));
        }

        // Virtual-striping data shards may be shorter/unpadded on disk; validate index/duplicates only.
        let (coder, shard_array) =
            crate::erasure_unpacker::collect_erasure_shards(&shards, erasure_info, false)?;

        // Decode all data shards (padded)
        let mut recovered = coder.recover_data_shards(&shard_array, shard_size)?;
        let mut shard_data = recovered
            .get_mut(shard_index)
            .ok_or_else(|| era_common::EraError::ErasureError("Recovered shard missing".into()))?
            .to_vec();

        // Trim to original length for this block
        shard_data.truncate(original_len);

        Ok(era_common::EncryptedMacroBlock {
            block_id,
            data: bytes::Bytes::from(shard_data),
            original_size: original_len as u32,
            compressed_size: original_len as u32,
            chunk_count: 0,
        })
    }

    /// Get the inner unpacker for direct access when needed.
    pub fn inner(&self) -> &crate::SessionBlockUnpacker<'a> {
        &self.inner
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use era_codec::ZstdCompressor;
    use era_common::ChunkHash;
    use era_crypto::{derive_key, KdfParams, Salt};

    const TEST_ARCHIVE_ID: [u8; 16] = [7u8; 16];
    const TEST_EPOCH_ID: u32 = 1;
    const TEST_VOLUME_INDEX: u32 = 0;

    fn test_session() -> (KeySession, Salt) {
        let salt = Salt::generate();
        let params = KdfParams {
            memory_cost: 1024,
            time_cost: 1,
            parallelism: 1,
        };
        let key = derive_key(b"test_password", &salt, &params).unwrap();
        (KeySession::from_derived_key(&key).unwrap(), salt)
    }

    #[test]
    fn test_session_erasure_pack_single() {
        let (session, salt) = test_session();
        let volume_key = session.generate_and_wrap_volume_key().unwrap().0;
        let compressor = Box::new(ZstdCompressor::default());
        let config = ErasureCodeConfig::new(4, 2);

        let builder = SessionErasureBlockBuilder::new(
            &session,
            &volume_key,
            *salt.as_bytes(),
            crate::BlockContext {
                archive_id: TEST_ARCHIVE_ID,
                epoch_id: TEST_EPOCH_ID,
                volume_index: TEST_VOLUME_INDEX,
            },
            compressor,
            config,
        )
        .unwrap();

        let chunk = UniqueChunk::new(
            Bytes::from(vec![42u8; 1024]),
            ChunkHash::from_bytes([1u8; 32]),
        );

        let block = builder.pack_single(chunk).unwrap();

        // Should have 6 shards (4 data + 2 parity)
        assert_eq!(block.shards.len(), 6);
        assert_eq!(block.config.data_shards, 4);
        assert_eq!(block.config.parity_shards, 2);
    }

    #[test]
    fn test_session_erasure_pack_multiple_chunks() {
        let (session, salt) = test_session();
        let volume_key = session.generate_and_wrap_volume_key().unwrap().0;
        let compressor = Box::new(ZstdCompressor::default());
        let config = ErasureCodeConfig::new(4, 2);

        let builder = SessionErasureBlockBuilder::new(
            &session,
            &volume_key,
            *salt.as_bytes(),
            crate::BlockContext {
                archive_id: TEST_ARCHIVE_ID,
                epoch_id: TEST_EPOCH_ID,
                volume_index: TEST_VOLUME_INDEX,
            },
            compressor,
            config,
        )
        .unwrap();

        let chunks = vec![
            UniqueChunk::new(
                Bytes::from(vec![1u8; 512]),
                ChunkHash::from_bytes([1u8; 32]),
            ),
            UniqueChunk::new(
                Bytes::from(vec![2u8; 512]),
                ChunkHash::from_bytes([2u8; 32]),
            ),
        ];

        let block = builder.pack_chunks(chunks).unwrap();
        assert_eq!(block.shards.len(), 6);
    }

    #[test]
    fn test_different_blocks_have_different_ciphertext() {
        let (session, salt) = test_session();
        let volume_key = session.generate_and_wrap_volume_key().unwrap().0;

        let compressor1 = Box::new(ZstdCompressor::default());
        let compressor2 = Box::new(ZstdCompressor::default());
        let config = ErasureCodeConfig::new(4, 2);

        let builder1 = SessionErasureBlockBuilder::new(
            &session,
            &volume_key,
            *salt.as_bytes(),
            crate::BlockContext {
                archive_id: TEST_ARCHIVE_ID,
                epoch_id: TEST_EPOCH_ID,
                volume_index: TEST_VOLUME_INDEX,
            },
            compressor1,
            config,
        )
        .unwrap();

        let builder2 = SessionErasureBlockBuilder::new(
            &session,
            &volume_key,
            *salt.as_bytes(),
            crate::BlockContext {
                archive_id: TEST_ARCHIVE_ID,
                epoch_id: TEST_EPOCH_ID,
                volume_index: TEST_VOLUME_INDEX,
            },
            compressor2,
            config,
        )
        .unwrap();

        let data = vec![42u8; 1024];
        let chunk1 = UniqueChunk::new(Bytes::from(data.clone()), ChunkHash::from_bytes([1u8; 32]));
        let chunk2 = UniqueChunk::new(Bytes::from(data.clone()), ChunkHash::from_bytes([2u8; 32]));

        // Verify at the pre-erasure level: inner encrypted blocks must differ
        // because the chunk hash is included in the serialized index
        let encrypted1 = builder1
            .inner
            .pack_single(UniqueChunk::new(
                Bytes::from(vec![42u8; 1024]),
                ChunkHash::from_bytes([1u8; 32]),
            ))
            .unwrap();
        let encrypted2 = builder2
            .inner
            .pack_single(UniqueChunk::new(
                Bytes::from(vec![42u8; 1024]),
                ChunkHash::from_bytes([2u8; 32]),
            ))
            .unwrap();
        assert_ne!(
            encrypted1.data, encrypted2.data,
            "Different chunk hashes must produce different encrypted blocks"
        );

        let block1 = builder1.pack_single(chunk1).unwrap();
        let block2 = builder2.pack_single(chunk2).unwrap();
        assert_ne!(
            block1.shards, block2.shards,
            "Different chunk hashes must produce different shard sets"
        );
    }

    #[test]
    fn test_session_erasure_shards_can_recover() {
        use era_codec::{ErasureCoder, ErasureConfig};

        let (session, salt) = test_session();
        let volume_key = session.generate_and_wrap_volume_key().unwrap().0;
        let compressor = Box::new(ZstdCompressor::default());
        let config = ErasureCodeConfig::new(4, 2);

        let builder = SessionErasureBlockBuilder::new(
            &session,
            &volume_key,
            *salt.as_bytes(),
            crate::BlockContext {
                archive_id: TEST_ARCHIVE_ID,
                epoch_id: TEST_EPOCH_ID,
                volume_index: TEST_VOLUME_INDEX,
            },
            compressor,
            config,
        )
        .unwrap();

        let original_data = vec![42u8; 1024];
        let chunk = UniqueChunk::new(Bytes::from(original_data), ChunkHash::from_bytes([1u8; 32]));

        let block = builder.pack_single(chunk).unwrap();
        let original_len = block.original_len as usize;

        // Simulate losing 2 shards (parity shards)
        let mut shards_with_loss: Vec<Option<Vec<u8>>> =
            block.shards.iter().map(|s| Some(s.to_vec())).collect();

        // Remove 2 shards (the last 2 which are parity)
        shards_with_loss[4] = None;
        shards_with_loss[5] = None;

        // Recover
        let coder = ErasureCoder::new(ErasureConfig::new(4, 2).unwrap()).unwrap();
        let recovered = coder.decode(&shards_with_loss, original_len).unwrap();

        // Should match original encrypted block data
        let all_shards: Vec<_> = block.shards.iter().map(|s| Some(s.to_vec())).collect();
        let original = coder.decode(&all_shards, original_len).unwrap();
        assert_eq!(recovered, original);
    }

    #[test]
    fn r4_m18_session_erasure_rejects_bad_indices_duplicates_and_oversize_original_len() {
        let salt = era_crypto::Salt::generate();
        let session = era_crypto::KeySession::new(
            b"pw",
            &salt,
            &era_crypto::KdfParams {
                memory_cost: 1024,
                time_cost: 1,
                parallelism: 1,
            },
        )
        .unwrap();
        let vk = session.generate_and_wrap_volume_key().unwrap().0;
        let ctx = crate::BlockContext {
            archive_id: [1u8; 16],
            epoch_id: 1,
            volume_index: 0,
        };
        let builder = SessionErasureBlockBuilder::new(
            &session,
            &vk,
            [2u8; 16],
            ctx,
            Box::new(era_codec::ZstdCompressor::default()),
            era_common::ErasureCodeConfig::new(2, 1),
        )
        .unwrap();
        let chunk = era_common::UniqueChunk::new(
            bytes::Bytes::from_static(b"session test"),
            era_common::ChunkHash::from_bytes([4; 32]),
        );
        let sharded = builder.pack_single(chunk).unwrap();
        let unpacker = SessionErasureBlockUnpacker::new(
            &session,
            &vk,
            [2u8; 16],
            [1u8; 16],
            1,
            Box::new(era_codec::ZstdCompressor::default()),
        );
        let info = era_common::ErasureBlockInfo {
            data_shards: 2,
            parity_shards: 1,
            shard_size: sharded.shards[0].len() as u32,
            original_len: sharded.original_len,
        };

        let oob = vec![
            (0, sharded.shards[0].clone()),
            (5, sharded.shards[1].clone()),
        ];
        assert!(unpacker
            .decode_shards(oob, &info, sharded.block_id)
            .is_err());

        let dup = vec![
            (0, sharded.shards[0].clone()),
            (0, sharded.shards[0].clone()),
        ];
        assert!(unpacker
            .decode_shards(dup, &info, sharded.block_id)
            .is_err());

        let mut bad_info = info;
        bad_info.original_len = bad_info.shard_size + 100;
        let ok_shards: Vec<(usize, bytes::Bytes)> =
            sharded.shards.iter().cloned().enumerate().collect();
        assert!(
            unpacker
                .decode_shard(ok_shards, &bad_info, sharded.block_id, 0)
                .is_err(),
            "decode_shard must reject original_len > shard_size"
        );
    }
}
