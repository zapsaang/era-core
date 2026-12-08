//! Compression utilities using Zstandard.

use bytes::Bytes;
use era_common::{CompressionAlgorithm, EraError, Result};
use std::io::Read;

/// Maximum uncompressed input/output size (256 MB) to keep compress and decompress symmetric.
const MAX_DECOMPRESSED_SIZE: usize = 256 * 1024 * 1024;

#[inline]
fn check_codec_size_limit(len: usize, is_compress: bool) -> Result<()> {
    if len > MAX_DECOMPRESSED_SIZE {
        let msg = format!(
            "Codec input/output size {} exceeds maximum allowed size of {} bytes",
            len, MAX_DECOMPRESSED_SIZE
        );
        return Err(if is_compress {
            EraError::compression(msg)
        } else {
            EraError::decompression(msg)
        });
    }
    Ok(())
}

/// Parse an LZ4 block token stream without allocating memory, validating all
/// offsets/lengths and confirming the decoded length matches `expected_out_len`.
fn validate_lz4_block_len(src: &[u8], expected_out_len: usize) -> Result<()> {
    if src.is_empty() {
        return if expected_out_len == 0 {
            Ok(())
        } else {
            Err(EraError::decompression(
                "LZ4 stream truncated: missing block sequences".to_string(),
            ))
        };
    }

    let mut pos = 0usize;
    let mut out_len = 0usize;
    while pos < src.len() {
        let token = src[pos];
        pos += 1;

        let mut lit_len = usize::from(token >> 4);
        if lit_len == 15 {
            loop {
                let b = *src.get(pos).ok_or_else(|| {
                    EraError::decompression("LZ4 truncated literal length".to_string())
                })?;
                pos += 1;
                lit_len = lit_len
                    .checked_add(usize::from(b))
                    .ok_or_else(|| EraError::decompression("LZ4 literal length overflow"))?;
                if b != 255 {
                    break;
                }
            }
        }
        pos = pos
            .checked_add(lit_len)
            .filter(|&end| end <= src.len())
            .ok_or_else(|| {
                EraError::decompression("LZ4 literal extends past input end".to_string())
            })?;
        out_len = out_len
            .checked_add(lit_len)
            .filter(|&len| len <= MAX_DECOMPRESSED_SIZE && len <= expected_out_len)
            .ok_or_else(|| {
                EraError::decompression("LZ4 output exceeds declared/maximum bound".to_string())
            })?;

        if pos == src.len() {
            if (token & 0x0F) != 0 {
                return Err(EraError::decompression(
                    "LZ4 final sequence must have zero match length".to_string(),
                ));
            }
            break;
        }
        if pos + 2 > src.len() {
            return Err(EraError::decompression(
                "LZ4 truncated match offset".to_string(),
            ));
        }
        let offset = usize::from(u16::from_le_bytes([src[pos], src[pos + 1]]));
        pos += 2;
        if offset == 0 || offset > out_len {
            return Err(EraError::decompression(
                "LZ4 match offset invalid (zero or beyond decoded output)".to_string(),
            ));
        }

        let mut match_len = usize::from(token & 0x0F);
        if match_len == 15 {
            loop {
                let b = *src.get(pos).ok_or_else(|| {
                    EraError::decompression("LZ4 truncated match length".to_string())
                })?;
                pos += 1;
                match_len = match_len
                    .checked_add(usize::from(b))
                    .ok_or_else(|| EraError::decompression("LZ4 match length overflow"))?;
                if b != 255 {
                    break;
                }
            }
        }
        match_len = match_len
            .checked_add(4)
            .ok_or_else(|| EraError::decompression("LZ4 match length overflow"))?;
        out_len = out_len
            .checked_add(match_len)
            .filter(|&len| len <= MAX_DECOMPRESSED_SIZE && len <= expected_out_len)
            .ok_or_else(|| {
                EraError::decompression("LZ4 output exceeds declared/maximum bound".to_string())
            })?;
    }

    if out_len != expected_out_len {
        return Err(EraError::decompression(format!(
            "LZ4 decoded size mismatch: declared {expected_out_len}, stream decodes {out_len}"
        )));
    }
    Ok(())
}

/// Trait for compression implementations
pub trait Compressor: Send + Sync {
    /// Compress data
    fn compress(&self, data: &[u8]) -> Result<Bytes>;

    /// Decompress data
    fn decompress(&self, data: &[u8]) -> Result<Bytes>;

    /// Get the algorithm type
    fn algorithm(&self) -> CompressionAlgorithm;
}

/// Zstandard compressor
pub struct ZstdCompressor {
    level: i32,
}

impl ZstdCompressor {
    /// Create a new Zstd compressor with the given level (1-22)
    pub fn new(level: i32) -> Self {
        Self {
            level: level.clamp(1, 22),
        }
    }

    /// Create with default level (3)
    pub fn default_level() -> Self {
        Self::new(3)
    }
}

impl Default for ZstdCompressor {
    fn default() -> Self {
        Self::default_level()
    }
}

impl Compressor for ZstdCompressor {
    fn compress(&self, data: &[u8]) -> Result<Bytes> {
        check_codec_size_limit(data.len(), true)?;
        let compressed =
            zstd::encode_all(data, self.level).map_err(|e| EraError::compression(e.to_string()))?;
        Ok(Bytes::from(compressed))
    }

    fn decompress(&self, data: &[u8]) -> Result<Bytes> {
        let mut decoder =
            zstd::Decoder::new(data).map_err(|e| EraError::decompression(e.to_string()))?;
        let mut output = Vec::new();
        let mut buf = [0u8; 65536];
        loop {
            let n = decoder
                .read(&mut buf)
                .map_err(|e| EraError::decompression(e.to_string()))?;
            if n == 0 {
                break;
            }
            if output
                .len()
                .checked_add(n)
                .is_none_or(|total| total > MAX_DECOMPRESSED_SIZE)
            {
                return Err(EraError::decompression(format!(
                    "Decompressed output exceeds maximum allowed size of {} bytes",
                    MAX_DECOMPRESSED_SIZE
                )));
            }
            output.extend_from_slice(&buf[..n]);
        }
        Ok(Bytes::from(output))
    }

    fn algorithm(&self) -> CompressionAlgorithm {
        CompressionAlgorithm::Zstd
    }
}

/// No-op compressor (passthrough)
pub struct NoCompressor;

impl Compressor for NoCompressor {
    fn compress(&self, data: &[u8]) -> Result<Bytes> {
        check_codec_size_limit(data.len(), true)?;
        Ok(Bytes::copy_from_slice(data))
    }

    fn decompress(&self, data: &[u8]) -> Result<Bytes> {
        check_codec_size_limit(data.len(), false)?;
        Ok(Bytes::copy_from_slice(data))
    }

    fn algorithm(&self) -> CompressionAlgorithm {
        CompressionAlgorithm::None
    }
}

/// LZ4 compressor (fast compression, lower ratio than Zstd)
pub struct LZ4Compressor {
    level: i32, // 1-12 for lz4_flex
}

impl LZ4Compressor {
    /// Create a new LZ4 compressor with the given level (1-12)
    pub fn new(level: i32) -> Self {
        Self {
            level: level.clamp(1, 12),
        }
    }

    /// Create with default level (4, balanced speed/ratio)
    pub fn default_level() -> Self {
        Self::new(4)
    }
}

impl Default for LZ4Compressor {
    fn default() -> Self {
        Self::default_level()
    }
}

impl Compressor for LZ4Compressor {
    fn compress(&self, data: &[u8]) -> Result<Bytes> {
        check_codec_size_limit(data.len(), true)?;
        // LZ4 compression - very fast, lower compression ratio than Zstd
        // We use the default acceleration factor based on compression level
        let _level = self.level;
        let compressed = lz4_flex::compress_prepend_size(data);
        Ok(Bytes::from(compressed))
    }

    fn decompress(&self, data: &[u8]) -> Result<Bytes> {
        // Validate the 4-byte LE size prefix before decompression
        if data.len() < 4 {
            return Err(EraError::decompression(
                "LZ4 data too short: missing size prefix".to_string(),
            ));
        }
        let declared_size = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
        if declared_size > MAX_DECOMPRESSED_SIZE {
            return Err(EraError::decompression(format!(
                "LZ4 declared size {} exceeds maximum allowed size of {} bytes",
                declared_size, MAX_DECOMPRESSED_SIZE
            )));
        }
        let payload_len = data.len() - 4;
        // Each LZ4 block byte can amplify output at most ~255x; reject impossible declared sizes
        // before scanning the token stream.
        let max_possible = if payload_len == 0 {
            0
        } else {
            payload_len.saturating_mul(255).saturating_add(256)
        };
        if declared_size > max_possible {
            return Err(EraError::decompression(format!(
                "LZ4 declared size {} exceeds maximum possible expansion bound {} for {} payload bytes",
                declared_size, max_possible, payload_len
            )));
        }

        // Pre-validate LZ4 block stream with zero heap allocation so forged headers
        // (e.g. 1 MB garbage claiming 256 MiB output) never trigger 256 MiB allocations.
        let payload = &data[4..];
        validate_lz4_block_len(payload, declared_size)?;
        if declared_size == 0 {
            if payload.is_empty() || payload == [0x00] {
                return Ok(Bytes::new());
            }
            let mut empty_out = [];
            return match lz4_flex::block::decompress_into(payload, &mut empty_out) {
                Ok(0) => Ok(Bytes::new()),
                Ok(written) => Err(EraError::decompression(format!(
                    "LZ4 decompression size mismatch: wrote {written}, expected 0"
                ))),
                Err(e) => Err(EraError::decompression(format!(
                    "LZ4 decompression failed: {e}"
                ))),
            };
        }
        let mut output = vec![0u8; declared_size];
        match lz4_flex::block::decompress_into(payload, &mut output) {
            Ok(written) if written == declared_size => Ok(Bytes::from(output)),
            Ok(written) => Err(EraError::decompression(format!(
                "LZ4 decompression size mismatch: wrote {written}, expected {declared_size}"
            ))),
            Err(e) => Err(EraError::decompression(format!(
                "LZ4 decompression failed: {e}"
            ))),
        }
    }

    fn algorithm(&self) -> CompressionAlgorithm {
        CompressionAlgorithm::LZ4
    }
}

/// Convenience function to compress data with default settings
pub fn compress(data: &[u8]) -> Result<Bytes> {
    ZstdCompressor::default().compress(data)
}

/// Convenience function to decompress data
pub fn decompress(data: &[u8]) -> Result<Bytes> {
    ZstdCompressor::default().decompress(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compress_decompress() {
        let compressor = ZstdCompressor::default();
        let data = b"Hello, ERA! This is a test of compression. ".repeat(100);

        let compressed = compressor.compress(&data).unwrap();
        let decompressed = compressor.decompress(&compressed).unwrap();

        assert_eq!(data.as_slice(), decompressed.as_ref());
        assert!(compressed.len() < data.len()); // Should actually compress
    }

    #[test]
    fn test_no_compressor() {
        let compressor = NoCompressor;
        let data = b"Hello, ERA!";

        let compressed = compressor.compress(data).unwrap();
        let decompressed = compressor.decompress(&compressed).unwrap();

        assert_eq!(data.as_slice(), compressed.as_ref());
        assert_eq!(data.as_slice(), decompressed.as_ref());
    }

    #[test]
    fn test_empty_data() {
        let compressor = ZstdCompressor::default();

        let compressed = compressor.compress(b"").unwrap();
        let decompressed = compressor.decompress(&compressed).unwrap();

        assert!(decompressed.is_empty());
    }

    #[test]
    fn test_convenience_functions() {
        let data = b"Test data for compression";

        let compressed = compress(data).unwrap();
        let decompressed = decompress(&compressed).unwrap();

        assert_eq!(data.as_slice(), decompressed.as_ref());
    }

    #[test]
    fn test_lz4_rejects_amplification_bomb_before_allocating() {
        let compressor = LZ4Compressor::default();
        // 4-byte LE header claiming 256 MiB uncompressed output from a 1-byte LZ4 payload
        let bomb = [0x00u8, 0x00, 0x00, 0x10, 0xFF];
        let err = compressor.decompress(&bomb).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("amplification")
                || msg.contains("maximum possible")
                || msg.contains("bound"),
            "expected pre-allocation amplification guard error, got: {msg}"
        );
    }

    #[test]
    fn r4_m16_lz4_rejects_forged_large_declared_size_with_1mb_payload_and_symmetric_compress_cap() {
        let lz4 = LZ4Compressor::default();
        // ~1.01 MiB invalid payload claiming 256 MiB decompressed output passes naive 255x heuristic!
        let mut forged = Vec::with_capacity(4 + 1_060_000);
        forged.extend_from_slice(&(MAX_DECOMPRESSED_SIZE as u32).to_le_bytes());
        forged.resize(4 + 1_060_000, 0xF0);
        // Should be rejected directly by LZ4 stream validation before allocating 256 MiB.
        let err = lz4
            .decompress(&forged)
            .expect_err("forged 256 MiB LZ4 header with invalid 1 MiB token stream must fail");
        assert!(
            err.to_string().contains("mismatch")
                || err.to_string().contains("invalid")
                || err.to_string().contains("truncated")
                || err.to_string().contains("exceeds"),
            "unexpected LZ4 error: {err}"
        );

        // Symmetric MAX_DECOMPRESSED_SIZE bound on compress / NoCompressor::decompress.
        let oversized = vec![0u8; MAX_DECOMPRESSED_SIZE + 1];
        assert!(ZstdCompressor::default().compress(&oversized).is_err());
        assert!(lz4.compress(&oversized).is_err());
        assert!(NoCompressor.compress(&oversized).is_err());
        assert!(NoCompressor.decompress(&oversized).is_err());
    }

    #[test]
    fn lz4_rejects_malformed_zero_len_streams_and_roundtrips_empty() {
        let lz4 = LZ4Compressor::default();
        let compressed_empty = lz4.compress(b"").unwrap();
        assert_eq!(compressed_empty.as_ref(), &[0, 0, 0, 0, 0x00]);
        assert_eq!(lz4.decompress(&compressed_empty).unwrap().as_ref(), b"");

        assert!(
            lz4.decompress(&[0, 0, 0, 0, 0x0F]).is_err(),
            "LZ4 final sequence with non-zero match nibble must be rejected"
        );
        assert!(
            lz4.decompress(&[0, 0, 0, 0, 0x00, 0x00]).is_err(),
            "truncated 2-byte LZ4 payload claiming 0 output must be rejected"
        );
    }
}
