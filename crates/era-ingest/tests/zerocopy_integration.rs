//! Integration tests comparing StreamingChunker against in-memory Chunker.

use era_ingest::{Chunker, ChunkerConfig, StreamingChunker};
use std::io::Cursor;

fn generate_test_data(size: usize, pattern: u8) -> Vec<u8> {
    (0..size)
        .map(|i| pattern.wrapping_add((i % 251) as u8))
        .collect()
}

#[tokio::test]
async fn test_identical_chunks_small_file() {
    let config = ChunkerConfig::default();
    let data = generate_test_data(100_000, 42);
    assert_chunks_identical(
        &get_chunks_in_memory(&data, config.clone()),
        &get_chunks_streaming(&data, config).await,
    );
}

#[tokio::test]
async fn test_identical_chunks_medium_file() {
    let config = ChunkerConfig::default();
    let data = generate_test_data(5_000_000, 17);
    assert_chunks_identical(
        &get_chunks_in_memory(&data, config.clone()),
        &get_chunks_streaming(&data, config).await,
    );
}

#[tokio::test]
async fn test_identical_chunks_with_small_chunk_config() {
    let config = ChunkerConfig::new(4 * 1024, 16 * 1024, 64 * 1024);
    let data = generate_test_data(1_000_000, 55);
    assert_chunks_identical(
        &get_chunks_in_memory(&data, config.clone()),
        &get_chunks_streaming(&data, config).await,
    );
}

#[tokio::test]
async fn test_identical_chunks_with_large_chunk_config() {
    let config = ChunkerConfig::new(16 * 1024, 256 * 1024, 1024 * 1024);
    let data = generate_test_data(10_000_000, 77);
    assert_chunks_identical(
        &get_chunks_in_memory(&data, config.clone()),
        &get_chunks_streaming(&data, config).await,
    );
}

#[tokio::test]
async fn test_wraparound_edge_case() {
    let config = ChunkerConfig::default();
    let data = generate_test_data(3_000_000, 123);
    assert_chunks_identical(
        &get_chunks_in_memory(&data, config.clone()),
        &get_chunks_streaming(&data, config).await,
    );
}

#[tokio::test]
async fn test_small_file_below_min_chunk() {
    let config = ChunkerConfig::default();
    let data = generate_test_data(2048, 200);
    let chunks_mem = get_chunks_in_memory(&data, config.clone());
    let chunks_stream = get_chunks_streaming(&data, config).await;
    assert_chunks_identical(&chunks_mem, &chunks_stream);
    assert_eq!(chunks_mem.len(), 1);
}

#[tokio::test]
async fn test_exact_boundary_size() {
    let config = ChunkerConfig::default();
    let data = generate_test_data(config.avg_size * 10, 88);
    assert_chunks_identical(
        &get_chunks_in_memory(&data, config.clone()),
        &get_chunks_streaming(&data, config).await,
    );
}

#[tokio::test]
async fn test_highly_compressible_data() {
    let config = ChunkerConfig::default();
    let data = vec![0u8; 5_000_000];
    assert_chunks_identical(
        &get_chunks_in_memory(&data, config.clone()),
        &get_chunks_streaming(&data, config).await,
    );
}

#[tokio::test]
async fn test_random_like_data() {
    let config = ChunkerConfig::default();
    let data: Vec<u8> = (0..5_000_000u64)
        .map(|i| ((i.wrapping_mul(1103515245).wrapping_add(12345)) >> 16) as u8)
        .collect();
    assert_chunks_identical(
        &get_chunks_in_memory(&data, config.clone()),
        &get_chunks_streaming(&data, config).await,
    );
}

fn get_chunks_in_memory(
    data: &[u8],
    config: ChunkerConfig,
) -> Vec<(Vec<u8>, era_common::ChunkHash)> {
    Chunker::new(config)
        .unwrap()
        .chunk_all(data)
        .into_iter()
        .map(|c| (c.data.to_vec(), c.hash))
        .collect()
}

async fn get_chunks_streaming(
    data: &[u8],
    config: ChunkerConfig,
) -> Vec<(Vec<u8>, era_common::ChunkHash)> {
    let reader = Cursor::new(data.to_vec());
    let mut chunker = StreamingChunker::new(reader, config);
    let mut chunks = Vec::new();
    while let Ok(Some(chunk)) = chunker.next_chunk().await {
        chunks.push((chunk.data.to_vec(), chunk.hash));
    }
    chunks
}

fn assert_chunks_identical(
    a: &[(Vec<u8>, era_common::ChunkHash)],
    b: &[(Vec<u8>, era_common::ChunkHash)],
) {
    assert_eq!(
        a.len(),
        b.len(),
        "chunk count mismatch: {} vs {}",
        a.len(),
        b.len()
    );
    for (i, ((da, ha), (db, hb))) in a.iter().zip(b.iter()).enumerate() {
        assert_eq!(ha, hb, "hash mismatch at chunk {i}");
        assert_eq!(da, db, "payload mismatch at chunk {i}");
    }
}
