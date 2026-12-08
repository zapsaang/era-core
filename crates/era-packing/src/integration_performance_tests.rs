//! Integration tests verifying that `StagingPool` preserves every pushed chunk
//! across mixed distributions and varying `k` / flush-threshold parameters.

#[cfg(test)]
mod tests {
    use crate::StagingPool;
    use bytes::Bytes;
    use era_common::{ChunkHash, UniqueChunk};

    fn make_chunk(size: usize, id: u8) -> UniqueChunk {
        UniqueChunk::new(Bytes::from(vec![id; size]), ChunkHash::from_bytes([id; 32]))
    }

    #[test]
    fn test_staging_pool_preserves_mixed_chunk_totals() {
        let target_size = 4 * 1024 * 1024;
        let mut chunks = Vec::new();
        for i in 0..500usize {
            let size = match i % 10 {
                0..=5 => 4 * 1024 + (i % 12) * 1024,
                6..=8 => 64 * 1024 + (i % 64) * 1024,
                _ => 512 * 1024 + (i % 4) * 256 * 1024,
            };
            chunks.push(make_chunk(size, (i % 251) as u8));
        }
        let expected_bytes: usize = chunks.iter().map(|c| c.data.len()).sum();

        let mut pool = StagingPool::new(8, target_size).unwrap();
        let mut blocks = Vec::new();
        for chunk in chunks.iter().cloned() {
            if let Some(packed) = pool.push(chunk) {
                blocks.push(packed);
            }
        }
        blocks.extend(pool.flush_all());

        let packed_bytes: usize = blocks.iter().map(|b| b.total_size).sum();
        let packed_chunks: usize = blocks.iter().map(|b| b.chunks.len()).sum();
        assert_eq!(packed_chunks, chunks.len());
        assert_eq!(packed_bytes, expected_bytes);
        assert!(blocks.iter().all(|b| !b.chunks.is_empty()));
    }

    #[test]
    fn test_staging_pool_k_factor_preserves_bytes_and_stays_bounded() {
        let target_size = 4 * 1024 * 1024;
        let chunks: Vec<UniqueChunk> = (0..400usize)
            .map(|i| make_chunk(8 * 1024 + (i % 96) * 1024, (i % 251) as u8))
            .collect();
        let expected_bytes: usize = chunks.iter().map(|c| c.data.len()).sum();

        for k in [2, 4, 8, 16, 32] {
            let mut pool = StagingPool::new(k, target_size).unwrap();
            let mut blocks = Vec::new();
            for chunk in chunks.iter().cloned() {
                if let Some(packed) = pool.push(chunk) {
                    blocks.push(packed);
                }
            }
            blocks.extend(pool.flush_all());

            let total_chunks: usize = blocks.iter().map(|b| b.chunks.len()).sum();
            let total_bytes: usize = blocks.iter().map(|b| b.total_size).sum();
            assert_eq!(total_chunks, chunks.len(), "k={k}");
            assert_eq!(total_bytes, expected_bytes, "k={k}");
            assert!(blocks.iter().all(|b| b.total_size <= target_size));
        }
    }

    #[test]
    fn test_staging_pool_flush_threshold_controls_block_count() {
        let target_size = 4 * 1024 * 1024;
        let chunks: Vec<UniqueChunk> = (0..300usize)
            .map(|i| make_chunk(100 * 1024 + (i % 300) * 1024, (i % 251) as u8))
            .collect();
        let expected_bytes: usize = chunks.iter().map(|c| c.data.len()).sum();

        let mut block_counts = Vec::new();
        for threshold in [70usize, 99usize] {
            let mut pool = StagingPool::new(8, target_size)
                .unwrap()
                .with_flush_threshold(threshold);
            let mut blocks = Vec::new();
            for chunk in chunks.iter().cloned() {
                if let Some(packed) = pool.push(chunk) {
                    blocks.push(packed);
                }
            }
            blocks.extend(pool.flush_all());

            let total_bytes: usize = blocks.iter().map(|b| b.total_size).sum();
            assert_eq!(total_bytes, expected_bytes, "threshold={threshold}");
            block_counts.push(blocks.len());
        }

        assert!(
            block_counts[1] <= block_counts[0],
            "higher flush threshold should not emit more blocks ({:?})",
            block_counts
        );
    }
}
