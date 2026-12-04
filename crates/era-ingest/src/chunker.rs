//! FastCDC (Fast Content-Defined Chunking) implementation.
//!
//! This module provides content-defined chunking using the industry-standard
//! `fastcdc` crate. It enables efficient deduplication by producing chunks
//! with boundaries determined by content rather than position.
//!
//! # Migration from Custom Implementation
//!
//! This module has been refactored to use the `fastcdc` crate instead of
//! a custom 700+ line implementation. Benefits:
//! - Reduced code maintenance (removed ~600 lines)
//! - Battle-tested implementation used in production
//! - Better performance with optimized algorithms
//! - Active community maintenance and bug fixes

use async_stream::try_stream;
use bytes::Bytes;
use era_common::{ChunkHash, NormalizationLevel, Result, UniqueChunk};
use fastcdc::v2020::{FastCDC, Normalization};
use futures::stream::Stream;
// use pin_project_lite::pin_project;
// use std::pin::Pin;
// use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt};

mod config;
pub use config::{ChunkerConfig, DEFAULT_AVG_SIZE, DEFAULT_MAX_SIZE, DEFAULT_MIN_SIZE};

/// FastCDC chunker for content-defined chunking
pub struct Chunker {
    config: ChunkerConfig,
}

impl Chunker {
    /// Create a new chunker with the given configuration.
    ///
    /// # Errors
    /// Returns [`era_common::EraError::InvalidConfig`] if the configuration does
    /// not satisfy [`ChunkerConfig::validate`].
    ///
    /// An invalid configuration is rejected: this constructor never substitutes
    /// [`ChunkerConfig::default`] behind the caller's back. The FastCDC chunk
    /// sizes determine chunk boundaries, deduplication and the resulting archive
    /// layout, so silently changing them would be a data-layout drift.
    pub fn new(config: ChunkerConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Create a new chunker, rejecting an invalid configuration.
    ///
    /// Alias for [`Chunker::new`], kept for callers that prefer an explicitly
    /// fallible constructor name.
    ///
    /// # Errors
    /// Returns [`era_common::EraError::InvalidConfig`] if the configuration does
    /// not satisfy [`ChunkerConfig::validate`].
    pub fn try_new(config: ChunkerConfig) -> Result<Self> {
        Self::new(config)
    }

    /// Create a chunker with default configuration
    ///
    /// The default configuration is known to be valid, so this is infallible.
    pub fn default_config() -> Self {
        Self {
            config: ChunkerConfig::default(),
        }
    }

    /// Chunk data from a byte slice
    ///
    /// Returns an iterator over chunks with their hashes.
    ///
    /// The configuration was validated when this chunker was constructed, so this
    /// method never panics on chunk-size parameters.
    pub fn chunk_bytes<'a>(&'a self, data: &'a [u8]) -> ChunkIterator<'a> {
        ChunkIterator {
            data,
            inner: FastCDC::with_level_and_seed(
                data,
                self.config.min_size as u32,
                self.config.avg_size as u32,
                self.config.max_size as u32,
                normalization_to_fastcdc(self.config.normalization_level),
                self.config.rolling_hash_seed,
            ),
        }
    }

    /// Chunk data from a reader into UniqueChunks
    ///
    /// This is a convenience method that collects all chunks.
    /// For streaming, use `chunk_bytes` with buffered reads.
    pub fn chunk_all(&self, data: &[u8]) -> Vec<UniqueChunk> {
        self.chunk_bytes(data)
            .map(|(chunk_data, hash)| UniqueChunk::new(Bytes::copy_from_slice(chunk_data), hash))
            .collect()
    }

    /// Async version of `chunk_all` that offloads CPU-intensive work to a blocking thread.
    ///
    /// This prevents blocking the async runtime during chunking and hashing operations.
    /// Use this method when calling from async contexts.
    pub async fn chunk_all_async(&self, data: Bytes) -> Result<Vec<UniqueChunk>> {
        let config = self.config.clone();
        tokio::task::spawn_blocking(move || -> Result<Vec<UniqueChunk>> {
            let chunker = Chunker::try_new(config)?;
            Ok(chunker.chunk_all(&data))
        })
        .await
        .map_err(|e| era_common::EraError::AsyncError(format!("Chunking task failed: {}", e)))?
    }

    /// Chunk a regular file into UniqueChunks without following symlinks or blocking the async runtime.
    pub async fn chunk_file(&self, path: &std::path::Path) -> Result<Vec<UniqueChunk>> {
        self.config.validate()?;
        let owned = path.to_path_buf();
        let config = self.config.clone();
        tokio::task::spawn_blocking(move || -> Result<Vec<UniqueChunk>> {
            use std::io::Read;
            let (mut file, _) =
                crate::reader::open_regular_file_std(&owned).map_err(era_common::EraError::Io)?;
            let mut data = Vec::new();
            file.read_to_end(&mut data)
                .map_err(era_common::EraError::Io)?;
            let chunker = Chunker::try_new(config)?;
            Ok(chunker.chunk_all(&data))
        })
        .await
        .map_err(|e| era_common::EraError::AsyncError(format!("Chunking task failed: {e}")))?
    }
}

/// Iterator over chunks in a byte slice
pub struct ChunkIterator<'a> {
    data: &'a [u8],
    inner: FastCDC<'a>,
}

pub(crate) fn normalization_to_fastcdc(level: NormalizationLevel) -> Normalization {
    match level {
        NormalizationLevel::Level0 => Normalization::Level0,
        NormalizationLevel::Level1 => Normalization::Level1,
        NormalizationLevel::Level2 => Normalization::Level2,
        NormalizationLevel::Level3 => Normalization::Level3,
    }
}

impl<'a> Iterator for ChunkIterator<'a> {
    type Item = (&'a [u8], ChunkHash);

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|chunk_info| {
            let chunk = &self.data[chunk_info.offset..chunk_info.offset + chunk_info.length];
            let hash = era_crypto::hash(chunk);
            (chunk, hash)
        })
    }
}

/// Streaming chunker for reading from a file without loading all into memory
///
/// This implementation reads data from a stream and chunks it using FastCDC.
/// Unlike the naive approach of creating a new FastCDC instance for each chunk,
/// this implementation maintains the chunking state across multiple reads,
/// ensuring proper chunk size distribution (avg 64KB, not fixed 256KB).
///
/// # Error contract
///
/// Construction is infallible for backwards compatibility: an invalid
/// [`ChunkerConfig`] does not panic and does not allocate the read buffer, but
/// the first [`StreamingChunker::next_chunk`] call returns
/// [`era_common::EraError::InvalidConfig`] (and [`StreamingChunker::into_stream`]
/// yields that error as its first item). Callers that want construction-time
/// rejection should validate with [`ChunkerConfig::validate`] first.
pub struct StreamingChunker<R> {
    reader: R,
    config: ChunkerConfig,
    /// Read buffer - stores raw data from reader
    buffer: Vec<u8>,
    /// Current position in buffer that's been processed
    position: usize,
    /// Amount of valid data in buffer
    valid_len: usize,
    /// EOF reached from reader
    eof: bool,
}

impl<R: AsyncRead + Unpin> StreamingChunker<R> {
    /// Create a new streaming chunker.
    ///
    /// The configuration is validated when [`StreamingChunker::next_chunk`] is
    /// called (it returns [`era_common::EraError::InvalidConfig`] for an invalid
    /// configuration). Only a validated configuration allocates the read buffer,
    /// so an arbitrary [`ChunkerConfig::max_size`] cannot turn construction into
    /// an out-of-memory abort.
    pub fn new(reader: R, config: ChunkerConfig) -> Self {
        let buffer_size = if config.validate().is_ok() {
            config.max_size.saturating_mul(3).max(config.max_size)
        } else {
            0
        };

        Self {
            reader,
            config,
            buffer: vec![0u8; buffer_size],
            position: 0,
            valid_len: 0,
            eof: false,
        }
    }

    /// Fill buffer until either EOF or at least `config.max_size` unread bytes are available.
    ///
    /// Buffering a full `max_size` lookahead window guarantees that short `AsyncRead` reads
    /// and internal buffer boundaries never perturb FastCDC cut points relative to `Chunker::chunk_all`.
    async fn ensure_data(&mut self) -> std::io::Result<bool> {
        loop {
            let available = self.valid_len - self.position;
            if self.eof || available >= self.config.max_size {
                return Ok(available > 0);
            }
            if available == 0 {
                self.position = 0;
                self.valid_len = 0;
            } else if self.buffer.len() - self.valid_len < self.config.max_size - available {
                self.buffer.copy_within(self.position..self.valid_len, 0);
                self.position = 0;
                self.valid_len = available;
            }
            let n = self.reader.read(&mut self.buffer[self.valid_len..]).await?;
            if n == 0 {
                self.eof = true;
            } else {
                self.valid_len += n;
            }
        }
    }

    /// Get the next chunk using FastCDC algorithm
    ///
    /// # Errors
    /// Returns [`era_common::EraError::InvalidConfig`] if the configuration
    /// passed to [`StreamingChunker::new`] is invalid (construction itself is
    /// infallible for backwards compatibility).
    pub async fn next_chunk(&mut self) -> Result<Option<UniqueChunk>> {
        self.config.validate()?;
        loop {
            // Ensure we have data to process
            if !self.ensure_data().await.map_err(era_common::EraError::Io)? {
                return Ok(None);
            }

            let available = self.valid_len - self.position;

            // Handle final chunk at EOF
            if self.eof && available > 0 && available < self.config.min_size {
                let chunk_data = &self.buffer[self.position..self.valid_len];
                let hash = era_crypto::hash(chunk_data);
                self.position = self.valid_len;

                return Ok(Some(UniqueChunk::new(
                    Bytes::copy_from_slice(chunk_data),
                    hash,
                )));
            }

            if available == 0 {
                if self.eof {
                    return Ok(None);
                }
                continue;
            }

            // Use FastCDC to find the next chunk boundary
            let data_slice = &self.buffer[self.position..self.valid_len];

            let mut cdc = FastCDC::with_level_and_seed(
                data_slice,
                self.config.min_size as u32,
                self.config.avg_size as u32,
                self.config.max_size as u32,
                normalization_to_fastcdc(self.config.normalization_level),
                self.config.rolling_hash_seed,
            );

            if let Some(chunk_info) = cdc.next() {
                let chunk_start = self.position + chunk_info.offset;
                let chunk_end = chunk_start + chunk_info.length;
                let chunk_data = &self.buffer[chunk_start..chunk_end];
                let hash = era_crypto::hash(chunk_data);

                self.position += chunk_info.length;

                return Ok(Some(UniqueChunk::new(
                    Bytes::copy_from_slice(chunk_data),
                    hash,
                )));
            } else if self.eof {
                if available > 0 {
                    let chunk_data = &self.buffer[self.position..self.valid_len];
                    let hash = era_crypto::hash(chunk_data);
                    self.position = self.valid_len;
                    return Ok(Some(UniqueChunk::new(
                        Bytes::copy_from_slice(chunk_data),
                        hash,
                    )));
                }
                return Ok(None);
            }
            // Loop to get more data
        }
    }

    pub fn into_stream(mut self) -> impl Stream<Item = Result<UniqueChunk>> {
        try_stream! {
            while let Some(chunk) = self.next_chunk().await? {
                yield chunk;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chunker_config_default() {
        let config = ChunkerConfig::default();
        assert_eq!(config.min_size, 4 * 1024);
        assert_eq!(config.avg_size, 64 * 1024);
        assert_eq!(config.max_size, 256 * 1024);
    }

    #[test]
    fn test_chunk_small_data() {
        let chunker = Chunker::default_config();
        let data = b"Hello, World!";
        let chunks: Vec<_> = chunker.chunk_bytes(data).collect();

        // Small data should be a single chunk
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].0, data.as_slice());
    }

    #[test]
    fn test_chunk_deterministic() {
        let chunker = Chunker::default_config();
        let data = vec![0u8; 100 * 1024]; // 100KB of zeros

        let chunks1: Vec<_> = chunker.chunk_bytes(&data).collect();
        let chunks2: Vec<_> = chunker.chunk_bytes(&data).collect();

        // Same data should produce same chunks
        assert_eq!(chunks1.len(), chunks2.len());
        for (c1, c2) in chunks1.iter().zip(chunks2.iter()) {
            assert_eq!(c1.1, c2.1); // Same hash
        }
    }

    #[test]
    fn test_chunk_boundaries_are_content_defined() {
        let chunker =
            Chunker::new(ChunkerConfig::new(64, 256, 1024)).expect("test config must be valid");

        // Create data with a distinctive pattern
        let mut data1 = vec![0u8; 2048];
        let mut data2 = vec![0u8; 2048];

        // Add same suffix to both
        let suffix = b"UNIQUE_BOUNDARY_MARKER_12345";
        data1[1000..1000 + suffix.len()].copy_from_slice(suffix);
        data2[500..500 + suffix.len()].copy_from_slice(suffix);

        let chunks1: Vec<_> = chunker.chunk_bytes(&data1).collect();
        let chunks2: Vec<_> = chunker.chunk_bytes(&data2).collect();

        // At least some chunks should be different (due to offset)
        // but the algorithm should find similar boundaries
        assert!(!chunks1.is_empty());
        assert!(!chunks2.is_empty());
    }

    #[test]
    fn test_chunk_respects_max_size() {
        // Use larger sizes that meet fastcdc's minimum requirements
        let config = ChunkerConfig::new(2048, 8192, 16384);
        let chunker = Chunker::new(config.clone()).expect("test config must be valid");

        // Data that won't trigger any natural boundaries
        let data = vec![0x42u8; 50000];

        for (chunk, _) in chunker.chunk_bytes(&data) {
            assert!(chunk.len() <= config.max_size);
        }
    }

    #[test]
    fn test_chunk_respects_min_size() {
        // Use larger sizes that meet fastcdc's minimum requirements
        let config = ChunkerConfig::new(2048, 8192, 16384);
        let chunker = Chunker::new(config.clone()).expect("test config must be valid");

        // Large enough data
        let data = vec![0x42u8; 50000];
        let chunks: Vec<_> = chunker.chunk_bytes(&data).collect();

        // All chunks except possibly the last should be >= min_size
        for (i, (chunk, _)) in chunks.iter().enumerate() {
            if i < chunks.len() - 1 {
                assert!(
                    chunk.len() >= config.min_size,
                    "Chunk {} has size {} < min {}",
                    i,
                    chunk.len(),
                    config.min_size
                );
            }
        }
    }

    #[test]
    fn test_chunk_all_data_preserved() {
        let chunker = Chunker::default_config();
        let data: Vec<u8> = (0..200_000).map(|i| (i % 256) as u8).collect();

        let chunks: Vec<_> = chunker.chunk_bytes(&data).collect();

        // Concatenating all chunks should give original data
        let reconstructed: Vec<u8> = chunks.iter().flat_map(|(c, _)| c.iter().copied()).collect();

        assert_eq!(data, reconstructed);
    }

    #[tokio::test]
    async fn test_streaming_chunker() {
        use std::io::Cursor;

        let config = ChunkerConfig::new(64, 256, 1024);
        let data: Vec<u8> = (0..5000).map(|i| (i % 256) as u8).collect();

        let reader = Cursor::new(data.clone());
        let mut streaming = StreamingChunker::new(reader, config.clone());

        let mut chunks = Vec::new();
        while let Ok(Some(chunk)) = streaming.next_chunk().await {
            chunks.push(chunk);
        }

        // Verify all data is chunked
        let total_size: usize = chunks.iter().map(|c| c.data.len()).sum();
        assert_eq!(total_size, data.len());
    }

    #[test]
    fn test_chunk_unique_chunks() {
        let chunker = Chunker::default_config();
        let data = vec![0x42u8; 100_000];

        let unique_chunks = chunker.chunk_all(&data);

        assert!(!unique_chunks.is_empty());
        for chunk in &unique_chunks {
            assert!(!chunk.data.is_empty());
            // Verify hash is correct
            let expected_hash = era_crypto::hash(&chunk.data);
            assert_eq!(chunk.hash, expected_hash);
        }
    }

    struct ShortReader<'a> {
        data: &'a [u8],
        step: usize,
        pos: usize,
    }

    impl tokio::io::AsyncRead for ShortReader<'_> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let rem = self.data.len() - self.pos;
            let n = rem.min(self.step).min(buf.remaining());
            buf.put_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn test_streaming_chunker_short_read_and_tail_parity() {
        let config = ChunkerConfig::new(256, 1024, 4096);
        let reference = Chunker::new(config.clone()).unwrap();
        let data: Vec<u8> = (0..(4096 * 9 + 137))
            .map(|i| ((i * 73 + 19) % 251) as u8)
            .collect();
        let expected = reference.chunk_all(&data);

        for step in [1usize, 37, 509, 2500] {
            let reader = ShortReader {
                data: &data,
                step,
                pos: 0,
            };
            let mut streaming = StreamingChunker::new(reader, config.clone());
            let mut actual = Vec::new();
            while let Some(chunk) = streaming.next_chunk().await.unwrap() {
                actual.push(chunk);
            }
            assert_eq!(
                actual.len(),
                expected.len(),
                "StreamingChunker chunk count diverged for read step={step}"
            );
            for (idx, (a, e)) in actual.iter().zip(expected.iter()).enumerate() {
                assert_eq!(
                    a.hash, e.hash,
                    "StreamingChunker chunk {idx} hash diverged for step={step}"
                );
                assert_eq!(a.data, e.data);
            }
        }
    }
}
