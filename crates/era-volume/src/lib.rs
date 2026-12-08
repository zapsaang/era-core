//! # ERA Volume
//!
//! Volume management for the ERA archive system.
//!
//! This crate provides the L1 (Volume Management) layer implementation.
//! All I/O operations are async (non-blocking).

#![forbid(unsafe_code)]
#[cfg(not(target_pointer_width = "64"))]
compile_error!("ERA requires a 64-bit platform");

/// Maximum allowed shard/block size (16MB) - Anti-DoS protection.
/// Any length field exceeding this limit is treated as corruption.
/// This constant is enforced by BOTH the Reader AND the Writer to ensure
/// symmetric validation (archives that can be written can always be read).
pub const MAX_SHARD_SIZE: usize = 16 * 1024 * 1024;

/// Maximum consecutive scan misses before switching to coarse stepping.
/// During `scan_for_typed_blocks`, if this many consecutive 1-byte advances
/// occur without finding a valid block or shard header, the scanner switches
/// to `BlockHeader::SIZE`-step advances to prevent CPU exhaustion on volumes
/// filled with random/encrypted data. 64 KiB of consecutive misses allows
/// recovery from localized corruption while preventing O(volume_size) worst case.
pub const MAX_CONSECUTIVE_SCAN_MISSES: u64 = 64 * 1024;

/// Maximum number of block locations returned by a single volume scan.
/// Prevents unbounded memory growth when scanning volumes with many small blocks.
/// At 16 bytes minimum per block, a 64 GiB volume could theoretically contain
/// ~4 billion blocks; this cap keeps the results vector bounded.
pub const MAX_SCAN_RESULTS: usize = 1_000_000;

mod distribution;
mod footer;
mod header;
mod reader;
mod volume_pool;
mod writer;

pub use distribution::{
    canonical_erasure_volume_count_error, validate_canonical_erasure_volume_count,
    validate_erasure_volume_count, DistributionCalculator, DistributionConfigExt,
    VolumePoolStatusExt,
};
pub use footer::{
    Footer, FooterBuilder, BACKUP_FOOTER_GAP, FOOTER_MAGIC, FOOTER_SIZE, FOOTER_VERSION,
};
pub use header::{
    AccessPolicy, EncryptedVolumeKey, KeyWrapAlgorithm, RecipientSlot, RecipientType, SuperHeader,
    DATA_REGION_START, HEADER_SIZE, HEADER_VERSION, MAGIC, MAX_RECIPIENTS,
};
pub use reader::VolumeReader;
pub use volume_pool::{ExistingAppendVolume, VolumePool, VolumePoolConfig, VolumePoolStats};
pub use writer::{VolumeWriter, BACKUP_HEADER_FOOTER_RESERVED};

/// Default maximum volume size (4 GB).
pub const DEFAULT_MAX_VOLUME_SIZE: u64 = 4 * 1024 * 1024 * 1024;

/// Minimum volume size (must fit header + footer + at least one small block).
pub const MIN_VOLUME_SIZE: u64 = HEADER_SIZE as u64 + FOOTER_SIZE as u64 + 16 * 1024;

use era_common::Result;
use std::path::{Path, PathBuf};

/// Per-volume structural overhead: footer + backup header + block/shard header space.
/// Footer (128) + HEADER_SIZE (4096) + BlockHeader (16) + ShardHeader (8) = 4248 bytes
pub const PER_VOLUME_OVERHEAD: u64 = 4248;
/// Normalize an archive path or volume path to its base stem by stripping a
/// trailing `.era` or `.era.NNN` volume suffix while preserving earlier dots.
#[must_use]
pub fn archive_base_path(path: &Path) -> PathBuf {
    if path.as_os_str().is_empty() {
        return PathBuf::new();
    }
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return path.to_path_buf();
    };
    let stem = if let Some(prefix) = file_name.strip_suffix(".era") {
        prefix
    } else if let Some(pos) = file_name.rfind(".era.") {
        let suffix = &file_name[pos + ".era.".len()..];
        if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) {
            &file_name[..pos]
        } else {
            file_name
        }
    } else {
        file_name
    };
    if stem.is_empty() {
        return path.to_path_buf();
    }
    match path.parent() {
        Some(parent) => parent.join(stem),
        None => PathBuf::from(stem),
    }
}

/// Generate volume path for a given base path and sequence number.
///
/// Sequence 0 → `base_path.era`
/// Sequence N → `base_path.era.NNN`
pub fn volume_path(base_path: &Path, sequence: u16) -> PathBuf {
    if base_path.as_os_str().is_empty() || base_path.file_name().is_none() {
        return base_path.to_path_buf();
    }
    let stem = archive_base_path(base_path);
    let mut os = stem.into_os_string();
    if sequence == 0 {
        os.push(".era");
    } else {
        os.push(format!(".era.{sequence:03}"));
    }
    PathBuf::from(os)
}

/// Extract filename from a path as a string slice.
///
/// # Errors
/// Returns `InvalidConfig` if the path has no filename or if the filename is not valid UTF-8.
pub(crate) fn extract_filename(path: &Path) -> Result<&str> {
    path.file_name()
        .ok_or_else(|| {
            era_common::EraError::InvalidConfig(format!("path has no filename: {:?}", path))
        })?
        .to_str()
        .ok_or_else(|| {
            era_common::EraError::InvalidConfig(format!("path is not valid UTF-8: {:?}", path))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_path_preserves_dotted_archive_stems() {
        assert_eq!(
            volume_path(Path::new("/tmp/db.v1.era"), 0),
            PathBuf::from("/tmp/db.v1.era")
        );
        assert_eq!(
            volume_path(Path::new("/tmp/db.v1.era"), 1),
            PathBuf::from("/tmp/db.v1.era.001")
        );
        assert_eq!(
            volume_path(Path::new("/tmp/db.v1.era.003"), 2),
            PathBuf::from("/tmp/db.v1.era.002")
        );
        assert_eq!(
            volume_path(Path::new("/tmp/db.v1"), 1),
            PathBuf::from("/tmp/db.v1.era.001")
        );
    }

    #[test]
    fn r5_l06_volume_path_handles_root_and_dot_edges() {
        assert_eq!(volume_path(Path::new("/"), 0), PathBuf::from("/"));
        assert_eq!(volume_path(Path::new("."), 0), PathBuf::from("."));
        assert_eq!(volume_path(Path::new(".."), 1), PathBuf::from(".."));
    }
}
