//! MacroBlock builder - packs chunks into encrypted blocks.

use bytes::{BufMut, BytesMut};
use era_codec::Compressor;
use era_common::{
    BlockChunkIndex, BlockId, ChunkIndexEntry, EncryptedMacroBlock, EraError, Result, UniqueChunk,
};
use era_crypto::DerivedKey;
use std::sync::atomic::{AtomicU64, Ordering};

/// Builder for creating MacroBlocks from chunks
pub struct MacroBlockBuilder {
    /// Target block size (default 4MB)
    target_size: usize,
    /// Compressor to use
    compressor: Box<dyn Compressor>,
    /// Encryption key
    key: DerivedKey,
    /// Nonce context (must be unique per archive, e.g., salt)
    nonce_context: [u8; 16],
    archive_id: [u8; 16],
    epoch_id: u32,
    volume_index: u32,
    /// Next block ID
    next_block_id: AtomicU64,
}

impl MacroBlockBuilder {
    /// Create a new builder with the given key and nonce context
    ///
    /// # Arguments
    /// * `key` - The derived encryption key
    /// * `nonce_context` - A unique 16-byte context for nonce derivation (e.g., archive salt)
    /// * `compressor` - The compressor to use
    ///
    /// # Security
    /// The nonce_context MUST be unique per archive to prevent nonce reuse.
    /// Typically, use the archive's salt as the nonce context.
    pub fn new(
        key: DerivedKey,
        nonce_context: [u8; 16],
        archive_id: [u8; 16],
        epoch_id: u32,
        volume_index: u32,
        compressor: Box<dyn Compressor>,
    ) -> Self {
        Self {
            target_size: 4 * 1024 * 1024, // 4MB
            compressor,
            key,
            nonce_context,
            archive_id,
            epoch_id,
            volume_index,
            next_block_id: AtomicU64::new(0),
        }
    }

    /// Set the target block size
    pub fn with_target_size(mut self, size: usize) -> Self {
        self.target_size = size;
        self
    }

    /// Pack a single chunk into a MacroBlock
    ///
    /// Used for metadata/catalog blocks that need individual packing.
    /// For user data, use `StagingPool` which aggregates chunks via k-Bounded Best-Fit.
    pub fn pack_single(&self, chunk: UniqueChunk) -> Result<EncryptedMacroBlock> {
        let chunks = vec![chunk];
        self.pack_chunks(chunks)
    }

    /// Pack multiple chunks into a single MacroBlock
    pub fn pack_chunks(&self, chunks: Vec<UniqueChunk>) -> Result<EncryptedMacroBlock> {
        let block_id_seq = self.next_block_id.fetch_add(1, Ordering::SeqCst);
        let block_id = BlockId::new(block_id_seq);
        let chunk_count = u16::try_from(chunks.len())
            .map_err(|_| EraError::InvalidConfig("chunk count exceeds u16".into()))?;

        // Build chunk index
        let mut index_entries = Vec::with_capacity(chunks.len());
        let mut data = BytesMut::new();

        for chunk in &chunks {
            let entry = ChunkIndexEntry {
                hash: chunk.hash,
                offset: u32::try_from(data.len())
                    .map_err(|_| EraError::InvalidConfig("chunk offset exceeds u32".into()))?,
                length: u32::try_from(chunk.data.len())
                    .map_err(|_| EraError::InvalidConfig("chunk length exceeds u32".into()))?,
            };
            index_entries.push(entry);
            data.put_slice(&chunk.data);
        }

        let chunk_index = BlockChunkIndex {
            count: chunk_count,
            entries: index_entries,
        };

        // Serialize: [index_length(4) | index_data | chunk_data]
        let proto_index: era_common::proto::BlockChunkIndex = chunk_index.into();
        let index_bytes = era_common::serialize_proto(&proto_index)?;
        let index_len = u32::try_from(index_bytes.len())
            .map_err(|_| EraError::InvalidConfig("chunk index exceeds u32".into()))?;
        let original_size = 4usize
            .checked_add(index_bytes.len())
            .and_then(|s| s.checked_add(data.len()))
            .ok_or_else(|| EraError::InvalidConfig("MacroBlock plaintext size overflow".into()))?;
        let original_size_u32 = u32::try_from(original_size)
            .map_err(|_| EraError::InvalidConfig("MacroBlock plaintext exceeds u32".into()))?;

        let mut full_data = BytesMut::with_capacity(original_size);
        full_data.put_u32_le(index_len);
        full_data.put_slice(&index_bytes);
        full_data.put_slice(&data);

        // Compress
        let compressed = self.compressor.compress(&full_data)?;
        let compressed_size = u32::try_from(compressed.len())
            .map_err(|_| EraError::InvalidConfig("compressed block exceeds u32".into()))?;

        // Encrypt with nonce context for safety
        let encrypted = era_crypto::encrypt_with_context(
            &self.key,
            &self.nonce_context,
            &self.archive_id,
            self.epoch_id,
            self.volume_index,
            block_id,
            &compressed,
        )?;

        Ok(EncryptedMacroBlock {
            block_id,
            data: encrypted,
            original_size: original_size_u32,
            compressed_size,
            chunk_count,
        })
    }

    /// Get statistics about the builder
    pub fn blocks_created(&self) -> u64 {
        self.next_block_id.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use era_codec::ZstdCompressor;
    use era_common::ChunkHash;
    use era_crypto::{derive_key, KdfParams, Salt};

    fn test_key() -> DerivedKey {
        let salt = Salt::from_bytes([0u8; 16]);
        let params = KdfParams {
            memory_cost: 1024,
            time_cost: 1,
            parallelism: 1,
        };
        derive_key(b"test_password", &salt, &params).unwrap()
    }

    const TEST_NONCE_CONTEXT: [u8; 16] = [42u8; 16];
    const TEST_ARCHIVE_ID: [u8; 16] = [7u8; 16];
    const TEST_EPOCH_ID: u32 = 1;
    const TEST_VOLUME_INDEX: u32 = 0;

    #[test]
    fn test_pack_single_chunk() {
        let key = test_key();
        let compressor = Box::new(ZstdCompressor::default());
        let builder = MacroBlockBuilder::new(
            key,
            TEST_NONCE_CONTEXT,
            TEST_ARCHIVE_ID,
            TEST_EPOCH_ID,
            TEST_VOLUME_INDEX,
            compressor,
        );

        let chunk = UniqueChunk::new(
            Bytes::from(vec![42u8; 1024]),
            ChunkHash::from_bytes([1u8; 32]),
        );

        let block = builder.pack_single(chunk).unwrap();
        assert_eq!(block.block_id.sequence(), 0);
        assert_eq!(block.chunk_count, 1);
        assert!(!block.data.is_empty());
    }

    #[test]
    fn test_pack_multiple_chunks() {
        let key = test_key();
        let compressor = Box::new(ZstdCompressor::default());
        let builder = MacroBlockBuilder::new(
            key,
            TEST_NONCE_CONTEXT,
            TEST_ARCHIVE_ID,
            TEST_EPOCH_ID,
            TEST_VOLUME_INDEX,
            compressor,
        );

        let chunks = vec![
            UniqueChunk::new(
                Bytes::from(vec![1u8; 512]),
                ChunkHash::from_bytes([1u8; 32]),
            ),
            UniqueChunk::new(
                Bytes::from(vec![2u8; 512]),
                ChunkHash::from_bytes([2u8; 32]),
            ),
            UniqueChunk::new(
                Bytes::from(vec![3u8; 512]),
                ChunkHash::from_bytes([3u8; 32]),
            ),
        ];

        let block = builder.pack_chunks(chunks).unwrap();
        assert_eq!(block.chunk_count, 3);
    }

    #[test]
    fn test_block_id_increment() {
        let key = test_key();
        let compressor = Box::new(ZstdCompressor::default());
        let builder = MacroBlockBuilder::new(
            key,
            TEST_NONCE_CONTEXT,
            TEST_ARCHIVE_ID,
            TEST_EPOCH_ID,
            TEST_VOLUME_INDEX,
            compressor,
        );

        let chunk1 = UniqueChunk::new(Bytes::from(vec![1u8; 64]), ChunkHash::from_bytes([1u8; 32]));
        let chunk2 = UniqueChunk::new(Bytes::from(vec![2u8; 64]), ChunkHash::from_bytes([2u8; 32]));

        let block1 = builder.pack_single(chunk1).unwrap();
        let block2 = builder.pack_single(chunk2).unwrap();

        assert_eq!(block1.block_id.sequence(), 0);
        assert_eq!(block2.block_id.sequence(), 1);
        assert_eq!(builder.blocks_created(), 2);
    }

    #[test]
    fn test_empty_chunk() {
        let key = test_key();
        let compressor = Box::new(ZstdCompressor::default());
        let builder = MacroBlockBuilder::new(
            key,
            TEST_NONCE_CONTEXT,
            TEST_ARCHIVE_ID,
            TEST_EPOCH_ID,
            TEST_VOLUME_INDEX,
            compressor,
        );

        // Empty data should still work
        let chunk = UniqueChunk::new(Bytes::from(vec![]), ChunkHash::from_bytes([0u8; 32]));

        let block = builder.pack_single(chunk).unwrap();
        assert_eq!(block.chunk_count, 1);
    }

    #[test]
    fn test_large_chunk() {
        let key = test_key();
        let compressor = Box::new(ZstdCompressor::default());
        let builder = MacroBlockBuilder::new(
            key,
            TEST_NONCE_CONTEXT,
            TEST_ARCHIVE_ID,
            TEST_EPOCH_ID,
            TEST_VOLUME_INDEX,
            compressor,
        );

        // 1MB chunk
        let data = vec![0u8; 1024 * 1024];
        let chunk = UniqueChunk::new(Bytes::from(data), ChunkHash::from_bytes([42u8; 32]));

        let block = builder.pack_single(chunk).unwrap();
        assert_eq!(block.chunk_count, 1);
        // Compressed size should be much smaller for uniform data
        assert!(block.compressed_size < block.original_size);
    }

    #[test]
    fn test_with_target_size() {
        let key = test_key();
        let compressor = Box::new(ZstdCompressor::default());
        let builder = MacroBlockBuilder::new(
            key,
            TEST_NONCE_CONTEXT,
            TEST_ARCHIVE_ID,
            TEST_EPOCH_ID,
            TEST_VOLUME_INDEX,
            compressor,
        )
        .with_target_size(1024 * 1024); // 1MB

        let chunk = UniqueChunk::new(
            Bytes::from(vec![1u8; 100]),
            ChunkHash::from_bytes([1u8; 32]),
        );

        let block = builder.pack_single(chunk).unwrap();
        assert!(!block.data.is_empty());
    }

    #[test]
    fn test_different_nonce_context_different_encryption() {
        let key = test_key();

        let compressor1 = Box::new(ZstdCompressor::default());
        let builder1 = MacroBlockBuilder::new(
            key.try_clone().unwrap(),
            [1u8; 16],
            TEST_ARCHIVE_ID,
            TEST_EPOCH_ID,
            TEST_VOLUME_INDEX,
            compressor1,
        );

        let compressor2 = Box::new(ZstdCompressor::default());
        let builder2 = MacroBlockBuilder::new(
            key.try_clone().unwrap(),
            [2u8; 16],
            TEST_ARCHIVE_ID,
            TEST_EPOCH_ID,
            TEST_VOLUME_INDEX,
            compressor2,
        );

        let chunk_data = vec![42u8; 256];
        let chunk1 = UniqueChunk::new(
            Bytes::from(chunk_data.clone()),
            ChunkHash::from_bytes([1u8; 32]),
        );
        let chunk2 = UniqueChunk::new(Bytes::from(chunk_data), ChunkHash::from_bytes([1u8; 32]));

        let block1 = builder1.pack_single(chunk1).unwrap();
        let block2 = builder2.pack_single(chunk2).unwrap();

        // Different nonce contexts should produce different ciphertext
        assert_ne!(block1.data, block2.data);
    }

    #[test]
    fn test_high_entropy_data() {
        let key = test_key();
        let compressor = Box::new(ZstdCompressor::default());
        let builder = MacroBlockBuilder::new(
            key,
            TEST_NONCE_CONTEXT,
            TEST_ARCHIVE_ID,
            TEST_EPOCH_ID,
            TEST_VOLUME_INDEX,
            compressor,
        );

        // Create high-entropy data (hard to compress)
        let mut data = vec![0u8; 4096];
        for (i, byte) in data.iter_mut().enumerate() {
            *byte = (i * 31 + i / 7) as u8;
        }

        let chunk = UniqueChunk::new(Bytes::from(data), ChunkHash::from_bytes([99u8; 32]));

        let block = builder.pack_single(chunk).unwrap();
        assert_eq!(block.chunk_count, 1);
        // High entropy data won't compress well
        assert!(block.compressed_size > 0);
    }
}
