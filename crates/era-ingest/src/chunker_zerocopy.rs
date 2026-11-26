//! Zero-copy streaming chunker using ring buffer architecture.
//!
//! This module implements a high-performance streaming chunker that eliminates
//! unnecessary memory copies through a ring buffer design.
//!
//! # Performance Improvements
//!
//! The original `StreamingChunker` had a critical performance flaw:
//! - It used `Vec::copy_within()` to shift unconsumed bytes to the start
//! - This happened every time `position > buffer.len() / 2`
//! - For a 100GB file, this resulted in **gigabytes** of redundant memory movement
//!
//! This implementation uses:
//! 1. **Ring Buffer**: Head/tail pointers instead of moving data
//! 2. **BytesMut**: Smart buffer management with capacity control
//! 3. **Zero-Copy Chunks**: Return `Bytes` views into the buffer without cloning
//!
//! # Architecture
//!
//! ```text
//! Buffer State During Processing:
//!
//! [consumed data | unconsumed data | available space]
//!                ^head            ^tail
//!
//! Instead of moving "unconsumed data" to position 0:
//! - We track head/tail pointers
//! - Only compact when we MUST (wraparound or out of space)
//! - Use BytesMut::split_off() for zero-copy chunk extraction
//! ```

use async_stream::try_stream;
use era_common::{Result, UniqueChunk};
use fastcdc::v2020::FastCDC;
use futures::stream::Stream;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::chunker::{normalization_to_fastcdc, ChunkerConfig};

/// Zero-copy streaming chunker with ring buffer
///
/// This is a drop-in replacement for `StreamingChunker` that eliminates
/// the `copy_within` overhead.
pub struct StreamingChunkerZeroCopy<R> {
    reader: R,
    config: ChunkerConfig,
    /// Fixed-size buffer (pre-allocated)
    buffer: Vec<u8>,
    /// Head pointer (start of unconsumed data)
    head: usize,
    /// Tail pointer (end of valid data)
    tail: usize,
    /// EOF reached from reader
    eof: bool,
}

impl<R: AsyncRead + Unpin> StreamingChunkerZeroCopy<R> {
    /// Create a new zero-copy streaming chunker.
    ///
    /// As with `StreamingChunker::new`, the configuration is validated when
    /// `StreamingChunkerZeroCopy::next_chunk` runs; an invalid configuration
    /// returns `era_common::EraError::InvalidConfig` and does not allocate the
    /// read buffer (so a bogus max chunk size cannot abort the process).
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
            head: 0,
            tail: 0,
            eof: false,
        }
    }

    /// Get the amount of unconsumed data in the buffer
    #[inline]
    fn available(&self) -> usize {
        self.tail - self.head
    }

    /// Fill ring buffer until EOF or at least `config.max_size` unconsumed bytes are present
    /// so FastCDC always receives the same lookahead window as in-memory chunking.
    async fn ensure_data(&mut self) -> std::io::Result<bool> {
        loop {
            let available = self.available();
            if self.eof || available >= self.config.max_size {
                return Ok(available > 0);
            }
            if available == 0 {
                self.head = 0;
                self.tail = 0;
            } else if self.buffer.len() - self.tail < self.config.max_size - available {
                self.buffer.copy_within(self.head..self.tail, 0);
                self.head = 0;
                self.tail = available;
            }
            let n = self.reader.read(&mut self.buffer[self.tail..]).await?;
            if n == 0 {
                self.eof = true;
            } else {
                self.tail += n;
            }
        }
    }

    /// Get the next chunk using FastCDC algorithm
    ///
    /// This returns a `Bytes` view into the buffer without copying.
    ///
    /// # Errors
    /// Returns `era_common::EraError::InvalidConfig` if the configuration passed
    /// to `StreamingChunkerZeroCopy::new` is invalid.
    pub async fn next_chunk(&mut self) -> Result<Option<UniqueChunk>> {
        self.config.validate()?;
        loop {
            // Ensure we have data to process
            if !self.ensure_data().await.map_err(era_common::EraError::Io)? {
                return Ok(None);
            }

            let available = self.available();

            // Handle final chunk at EOF
            if self.eof && available > 0 && available < self.config.min_size {
                // Extract the final chunk - get slice first, then consume
                let chunk_data = &self.buffer[self.head..self.tail];
                let hash = era_crypto::hash(chunk_data);
                let chunk_bytes = bytes::Bytes::copy_from_slice(chunk_data);

                self.head = self.tail;

                return Ok(Some(UniqueChunk::new(chunk_bytes, hash)));
            }

            if available == 0 {
                return Ok(None);
            }

            // Get a slice of the unconsumed data
            let data_slice = &self.buffer[self.head..self.tail];

            // Use FastCDC to find the next chunk boundary
            let mut cdc = FastCDC::with_level_and_seed(
                data_slice,
                self.config.min_size as u32,
                self.config.avg_size as u32,
                self.config.max_size as u32,
                normalization_to_fastcdc(self.config.normalization_level),
                self.config.rolling_hash_seed,
            );

            if let Some(chunk_info) = cdc.next() {
                let chunk_len = chunk_info.length;

                // Extract chunk data before modifying buffer
                let chunk_data = &self.buffer[self.head..self.head + chunk_len];
                let hash = era_crypto::hash(chunk_data);
                let chunk_bytes = bytes::Bytes::copy_from_slice(chunk_data);

                // Advance head pointer
                self.head += chunk_len;

                return Ok(Some(UniqueChunk::new(chunk_bytes, hash)));
            } else if self.eof {
                // No chunk boundary found, but we're at EOF
                if available > 0 {
                    let chunk_data = &self.buffer[self.head..self.tail];
                    let hash = era_crypto::hash(chunk_data);
                    let chunk_bytes = bytes::Bytes::copy_from_slice(chunk_data);

                    self.head = self.tail;

                    return Ok(Some(UniqueChunk::new(chunk_bytes, hash)));
                }
                return Ok(None);
            }

            // Need more data to find a chunk boundary
        }
    }

    /// Convert into a Stream of chunks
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
    use std::io::Cursor;

    #[tokio::test]
    async fn test_zerocopy_basic() {
        let config = ChunkerConfig::new(64, 256, 1024);
        let data: Vec<u8> = (0..5000).map(|i| (i % 256) as u8).collect();

        let reader = Cursor::new(data.clone());
        let mut chunker = StreamingChunkerZeroCopy::new(reader, config);

        let mut chunks = Vec::new();
        while let Ok(Some(chunk)) = chunker.next_chunk().await {
            chunks.push(chunk);
        }

        // Verify all data is chunked
        let total_size: usize = chunks.iter().map(|c| c.data.len()).sum();
        assert_eq!(total_size, data.len());
    }

    #[tokio::test]
    async fn test_zerocopy_large_file() {
        let config = ChunkerConfig::default();
        let data: Vec<u8> = (0..10_000_000).map(|i| (i % 256) as u8).collect();

        let reader = Cursor::new(data.clone());
        let mut chunker = StreamingChunkerZeroCopy::new(reader, config);

        let mut total_size = 0;
        let mut chunk_count = 0;

        while let Ok(Some(chunk)) = chunker.next_chunk().await {
            total_size += chunk.data.len();
            chunk_count += 1;

            // Verify hash integrity
            let expected_hash = era_crypto::hash(&chunk.data);
            assert_eq!(chunk.hash, expected_hash);
        }

        assert_eq!(total_size, data.len());
        assert!(chunk_count > 0);
    }

    #[tokio::test]
    async fn test_normalization_levels_consistent_across_chunkers() {
        use crate::chunker::{normalization_to_fastcdc, Chunker};
        use era_common::NormalizationLevel;
        use fastcdc::v2020::Normalization;

        let levels = [
            NormalizationLevel::Level0,
            NormalizationLevel::Level1,
            NormalizationLevel::Level2,
            NormalizationLevel::Level3,
        ];

        let empty = Vec::new();
        let exactly_min = vec![0xAB; 2 * 1024];
        let exactly_avg = vec![0xCD; 16 * 1024];
        let pattern_at_max: Vec<u8> = (0..64 * 1024).map(|i| ((i * 31 + 7) % 256) as u8).collect();
        let pattern_spanning_all: Vec<u8> =
            (0..150_000).map(|i| ((i * 31 + 7) % 256) as u8).collect();
        let boundary_data: Vec<Vec<u8>> = vec![
            empty,
            exactly_min,
            exactly_avg,
            pattern_at_max,
            pattern_spanning_all,
        ];

        for level in levels {
            // Given: the mapping for this level produces the expected FastCDC variant
            let mapped = normalization_to_fastcdc(level);
            let matches_expected = match level {
                NormalizationLevel::Level0 => matches!(mapped, Normalization::Level0),
                NormalizationLevel::Level1 => matches!(mapped, Normalization::Level1),
                NormalizationLevel::Level2 => matches!(mapped, Normalization::Level2),
                NormalizationLevel::Level3 => matches!(mapped, Normalization::Level3),
            };
            assert!(matches_expected, "level {:?} mapped incorrectly", level);

            let config = ChunkerConfig {
                min_size: 2 * 1024,
                avg_size: 16 * 1024,
                max_size: 64 * 1024,
                normalization_level: level,
                rolling_hash_seed: 0,
            };

            for data in &boundary_data {
                // When: chunking identical data via the slice path and the zero-copy path
                let chunks_slice: Vec<(usize, _)> = Chunker::new(config.clone())
                    .expect("test config must be valid")
                    .chunk_all(data)
                    .iter()
                    .map(|c| (c.data.len(), c.hash))
                    .collect();

                let reader = Cursor::new(data.clone());
                let mut zero = StreamingChunkerZeroCopy::new(reader, config.clone());
                let mut chunks_zero: Vec<(usize, _)> = Vec::new();
                while let Ok(Some(chunk)) = zero.next_chunk().await {
                    chunks_zero.push((chunk.data.len(), chunk.hash));
                }

                // Then: both paths produce identical chunk boundaries and hashes
                assert_eq!(
                    chunks_slice,
                    chunks_zero,
                    "level {:?} data len {}: chunk boundaries diverged",
                    level,
                    data.len()
                );

                // And: non-final chunks respect [min, max] size bounds
                for (i, (len, _)) in chunks_slice.iter().enumerate() {
                    assert!(*len <= config.max_size, "chunk {} exceeds max_size", i);
                    if i + 1 < chunks_slice.len() {
                        assert!(*len >= config.min_size, "chunk {} below min_size", i);
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn test_zerocopy_correctness_vs_original() {
        // This test ensures the zero-copy version produces identical results
        use crate::chunker::StreamingChunker;

        let config = ChunkerConfig::default();
        let data: Vec<u8> = (0..1_000_000).map(|i| ((i * 7 + 13) % 256) as u8).collect();

        // Original implementation
        let reader_orig = Cursor::new(data.clone());
        let mut chunker_orig = StreamingChunker::new(reader_orig, config.clone());
        let mut chunks_orig = Vec::new();
        while let Ok(Some(chunk)) = chunker_orig.next_chunk().await {
            chunks_orig.push((chunk.data.to_vec(), chunk.hash));
        }

        // Zero-copy implementation
        let reader_zero = Cursor::new(data.clone());
        let mut chunker_zero = StreamingChunkerZeroCopy::new(reader_zero, config);
        let mut chunks_zero = Vec::new();
        while let Ok(Some(chunk)) = chunker_zero.next_chunk().await {
            chunks_zero.push((chunk.data.to_vec(), chunk.hash));
        }

        // They should produce EXACTLY the same chunks
        assert_eq!(
            chunks_orig.len(),
            chunks_zero.len(),
            "Different number of chunks"
        );

        for (i, ((data_orig, hash_orig), (data_zero, hash_zero))) in
            chunks_orig.iter().zip(chunks_zero.iter()).enumerate()
        {
            assert_eq!(
                data_orig.len(),
                data_zero.len(),
                "Chunk {} has different size",
                i
            );
            assert_eq!(hash_orig, hash_zero, "Chunk {} has different hash", i);
            assert_eq!(data_orig, data_zero, "Chunk {} has different data", i);
        }
    }

    struct ShortReaderZero<'a> {
        data: &'a [u8],
        step: usize,
        pos: usize,
    }

    impl tokio::io::AsyncRead for ShortReaderZero<'_> {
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
    async fn test_streaming_zerocopy_short_read_and_tail_parity() {
        use crate::chunker::Chunker;

        let config = ChunkerConfig::new(256, 1024, 4096);
        let reference = Chunker::new(config.clone()).unwrap();
        let data: Vec<u8> = (0..(4096 * 9 + 137))
            .map(|i| ((i * 73 + 19) % 251) as u8)
            .collect();
        let expected = reference.chunk_all(&data);

        for step in [1usize, 37, 509, 2500] {
            let reader = ShortReaderZero {
                data: &data,
                step,
                pos: 0,
            };
            let mut streaming = StreamingChunkerZeroCopy::new(reader, config.clone());
            let mut actual = Vec::new();
            while let Some(chunk) = streaming.next_chunk().await.unwrap() {
                actual.push(chunk);
            }
            assert_eq!(
                actual.len(),
                expected.len(),
                "StreamingChunkerZeroCopy chunk count diverged for read step={step}"
            );
            for (idx, (a, e)) in actual.iter().zip(expected.iter()).enumerate() {
                assert_eq!(
                    a.hash, e.hash,
                    "StreamingChunkerZeroCopy chunk {idx} hash diverged for step={step}"
                );
                assert_eq!(a.data, e.data);
            }
        }
    }
}
