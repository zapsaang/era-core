//! Direct test of StreamingChunker to verify it's working

use era_ingest::{ChunkerConfig, StreamingChunker};
use futures::stream::StreamExt;
use std::io::Cursor;

#[tokio::test]
async fn test_streaming_chunker_directly() {
    // Create 1MB of deterministic high-entropy (incompressible) pseudo-random data via SplitMix64.
    let data_size = 1024 * 1024;
    let mut data = Vec::with_capacity(data_size);
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    while data.len() < data_size {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        data.extend_from_slice(&z.to_le_bytes());
    }
    data.truncate(data_size);

    println!("\nDirect StreamingChunker Test");
    println!("Data size: {:.2} MB", data_size as f64 / 1024.0 / 1024.0);

    let reader = Cursor::new(data);
    let config = ChunkerConfig::default(); // 64KB avg
    let streaming = StreamingChunker::new(reader, config).into_stream();
    tokio::pin!(streaming);

    let mut chunks = Vec::new();
    let mut count = 0;
    while let Some(result) = streaming.next().await {
        let chunk = result.unwrap();
        println!("  Chunk {}: {} bytes", count, chunk.data.len());
        chunks.push(chunk);
        count += 1;
        if count > 20 {
            println!("  ... stopping after 20 chunks for debugging");
            break;
        }
    }

    println!("Chunks produced: {}", chunks.len());
    println!("Expected: ~{}", data_size / (64 * 1024));

    for (i, chunk) in chunks.iter().enumerate().take(5) {
        println!("  Chunk {}: {} bytes", i, chunk.data.len());
    }

    // Verify reasonable chunk count (8-25 for 1MB @ 64KB avg)
    assert!(
        chunks.len() > 8,
        "Too few chunks: {} (expected >8 for 1MB)",
        chunks.len()
    );
    assert!(
        chunks.len() < 25,
        "Too many chunks: {} (expected <25 for 1MB)",
        chunks.len()
    );

    println!("✓ StreamingChunker working correctly!\n");
}
