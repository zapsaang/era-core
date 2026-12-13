//! Archive repair functionality using Reed-Solomon erasure coding.
//!
//! This module provides the ability to repair damaged ERA archives
//! by using RS decoding to reconstruct corrupted shards.
//!
//! ## Security
//!
//! This module uses the HKDF "Onion Model" for per-block key derivation:
//! - Each block is decrypted/re-encrypted with a unique key derived from the volume key
//! - This provides forward and backward security isolation
//!
//! ## Matrix Distribution Support
//!
//! This module supports both single-volume and matrix-distributed archives:
//! - Single-volume: All shards in a single volume using `shard_idx % volume_count`
//! - Matrix: Shards distributed using `(shard_idx + block_sequence) % volume_count`

use crate::erasure_scan::{read_matrix_shard_header, MatrixScanGeometry};
use crate::reader::{
    ArchiveHealthStatus, ArchiveReader, CatalogRepair, DiscoveredVolumes, IndexRepair,
    ManifestRepair,
};
use bytes::Bytes;
use era_codec::{ErasureCoder, ErasureConfig};
use era_common::{
    compute_shard_crc, ArchiveManifest, BlockId, BlockLocation, BlockType, EraError,
    ErasureCodeConfig, Result, ShardHeader,
};
use era_crypto::{build_aad, AeadContext, XChaCha20Poly1305Context, NONCE_SIZE};
use era_storage::{LocalStorageBackend, StorageBackend};
use era_volume::{Footer, VolumePool, VolumeReader, DATA_REGION_START, HEADER_SIZE};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use tracing::{debug, info, warn};

const MAX_SHARD_SIZE: u64 = 16 * 1024 * 1024;

fn cancellation_error(context: &str) -> EraError {
    EraError::Other(format!("Operation cancelled during {context}"))
}

fn check_cancelled(cancel_flag: &Arc<AtomicBool>, context: &str) -> Result<()> {
    if cancel_flag.load(Ordering::Relaxed) {
        return Err(cancellation_error(context));
    }
    Ok(())
}

fn open_regular_file_no_follow(
    path: &Path,
    configure: impl FnOnce(&mut OpenOptions),
) -> Result<std::fs::File> {
    let mut opts = OpenOptions::new();
    configure(&mut opts);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(not(unix))]
    {
        let meta = std::fs::symlink_metadata(path).map_err(EraError::Io)?;
        if meta.file_type().is_symlink() {
            return Err(EraError::Security(format!(
                "Refusing to follow symlink during repair: {}",
                path.display()
            )));
        }
    }
    let file = opts.open(path).map_err(|err| {
        #[cfg(unix)]
        if err.raw_os_error() == Some(libc::ELOOP) {
            return EraError::Security(format!(
                "Refusing to follow symlink during repair: {}",
                path.display()
            ));
        }
        EraError::Io(err)
    })?;
    let meta = file.metadata().map_err(EraError::Io)?;
    if !meta.file_type().is_file() {
        return Err(EraError::Security(format!(
            "Refusing repair I/O on non-regular file: {}",
            path.display()
        )));
    }
    Ok(file)
}

fn open_regular_rw_no_follow(path: &Path) -> Result<std::fs::File> {
    open_regular_file_no_follow(path, |opts| {
        opts.read(true).write(true);
    })
}

fn create_repair_backup(source: &Path, backup: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(backup) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(EraError::Security(format!(
                    "Refusing to write repair backup to symlink: {}",
                    backup.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(EraError::Security(format!(
                    "Refusing to use non-regular file as repair backup: {}",
                    backup.display()
                )));
            }
            return Ok(false);
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(EraError::Io(err)),
    }

    let mut src = open_regular_file_no_follow(source, |opts| {
        opts.read(true);
    })?;
    let mut dst_opts = OpenOptions::new();
    dst_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        dst_opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
    }
    let mut dst = dst_opts.open(backup).map_err(|err| {
        #[cfg(unix)]
        if err.raw_os_error() == Some(libc::ELOOP) {
            return EraError::Security(format!(
                "Refusing to write repair backup to symlink: {}",
                backup.display()
            ));
        }
        EraError::Io(err)
    })?;
    if let Err(err) = std::io::copy(&mut src, &mut dst).and_then(|_| dst.sync_all()) {
        drop(dst);
        let _ = std::fs::remove_file(backup);
        return Err(EraError::Io(err));
    }
    Ok(true)
}

#[derive(Clone, Copy)]
enum CommittedDataEnds<'a> {
    Unknown { expected_volumes: usize },
    Authenticated(&'a [u64]),
}

fn minimum_volumes_for_repair(
    erasure_config: ErasureCodeConfig,
    generation_width: usize,
    committed_ends: CommittedDataEnds<'_>,
) -> usize {
    let expected_volumes = match committed_ends {
        CommittedDataEnds::Unknown { expected_volumes } => expected_volumes,
        CommittedDataEnds::Authenticated(ends) => ends.len(),
    };
    let data_shards = usize::from(erasure_config.data_shards);
    if expected_volumes == 0 || data_shards == 0 {
        return data_shards;
    }
    let total_shards = data_shards + usize::from(erasure_config.parity_shards);
    let mut minimum_volumes = 0;
    let mut generation_start = 0;
    while generation_start < expected_volumes {
        let generation_volumes = generation_width.min(expected_volumes - generation_start);
        let generation_end = generation_start + generation_volumes;
        let data_empty = match committed_ends {
            CommittedDataEnds::Unknown { .. } => false,
            CommittedDataEnds::Authenticated(ends) => ends[generation_start..generation_end]
                .iter()
                .all(|&end| end == DATA_REGION_START),
        };
        if !data_empty {
            let max_shards_per_vol = total_shards.div_ceil(generation_volumes).max(1);
            minimum_volumes += data_shards
                .div_ceil(max_shards_per_vol)
                .min(generation_volumes);
        }
        generation_start += generation_width;
    }
    minimum_volumes
}

fn classify_repair_archive_health(
    expected_volumes: usize,
    found_volumes: usize,
    missing_indices: Vec<usize>,
    unrecoverable_blocks: u64,
    minimum_required_volumes: usize,
) -> ArchiveHealthStatus {
    if found_volumes < minimum_required_volumes {
        return ArchiveHealthStatus::Incomplete {
            expected_volumes,
            found_volumes,
            missing_indices,
            reason: format!(
                "only {} volume(s) found; need at least {} for full logical verification/repair",
                found_volumes, minimum_required_volumes
            ),
        };
    }

    if unrecoverable_blocks > 0 {
        return ArchiveHealthStatus::Incomplete {
            expected_volumes,
            found_volumes,
            missing_indices,
            reason: format!(
                "{} unrecoverable block(s) prevent full logical verification/repair",
                unrecoverable_blocks
            ),
        };
    }

    if !missing_indices.is_empty() {
        return ArchiveHealthStatus::Degraded {
            expected_volumes,
            found_volumes,
            missing_indices,
        };
    }

    ArchiveHealthStatus::Healthy
}

#[cfg(test)]
mod cancel_test_hook {
    use std::sync::{mpsc, Mutex, OnceLock};

    pub(super) struct Hook {
        pub entered_tx: mpsc::Sender<()>,
        pub proceed_rx: mpsc::Receiver<()>,
    }

    static HOOK: OnceLock<Mutex<Option<Hook>>> = OnceLock::new();

    pub(super) fn install(hook: Hook) {
        let lock = HOOK.get_or_init(|| Mutex::new(None));
        *lock.lock().expect("hook mutex poisoned") = Some(hook);
    }

    pub(super) fn clear() {
        if let Some(lock) = HOOK.get() {
            *lock.lock().expect("hook mutex poisoned") = None;
        }
    }

    pub(super) fn checkpoint() {
        if let Some(lock) = HOOK.get() {
            let guard = lock.lock().expect("hook mutex poisoned");
            if let Some(hook) = guard.as_ref() {
                let _ = hook.entered_tx.send(());
                let _ = hook.proceed_rx.recv();
            }
        }
    }
}

/// Statistics about the repair operation
#[derive(Debug, Default)]
pub struct RepairStats {
    /// Total number of blocks scanned
    pub blocks_scanned: u64,
    /// Number of blocks with corrupted shards
    pub blocks_with_corruption: u64,
    /// Total number of corrupted shards found
    pub corrupted_shards_found: u64,
    /// Number of shards successfully repaired
    pub shards_repaired: u64,
    /// Number of corrupted headers restored (primary or backup)
    pub headers_repaired: u64,
    /// Number of corrupted/missing footers restored
    pub footers_repaired: u64,
    /// Number of catalog blocks/replicas restored
    pub catalogs_repaired: u64,
    /// Number of manifest replicas restored
    pub manifests_repaired: u64,
    /// Number of embedded index replicas restored
    pub indices_repaired: u64,
    /// Number of blocks that couldn't be repaired (too many shards lost)
    pub unrecoverable_blocks: u64,
    /// Detailed error messages for unrecoverable blocks
    pub errors: Vec<String>,
    pub archive_health: ArchiveHealthStatus,
}

async fn verify_reconstructed_data_shards_aead(
    keys: Arc<(era_crypto::KeySession, era_crypto::VolumeKey)>,
    archive_id: [u8; 16],
    salt: [u8; 16],
    epoch: u32,
    data_blocks: Vec<(BlockId, u32, Bytes)>,
) -> Result<()> {
    tokio::task::spawn_blocking(move || -> Result<()> {
        let (session, volume_key) = &*keys;
        for (block_id, sequence, ciphertext) in data_blocks {
            let key = session
                .derive_block_key(volume_key, block_id.sequence(), &salt)?
                .to_derived_key()?;
            era_crypto::decrypt_with_context_for_type(
                &key,
                &salt,
                &archive_id,
                epoch,
                sequence,
                BlockType::Data,
                block_id,
                &ciphertext,
            )?;
        }
        Ok(())
    })
    .await
    .map_err(|e| EraError::AsyncError(e.to_string()))?
}

/// Helper to read and verify a single shard at the given offset
/// Returns (shard_data, shard_header, corrupted) or an error if I/O fails
#[cfg(test)]
async fn read_and_verify_shard(
    reader: &VolumeReader<era_storage::LocalStorageReader>,
    offset: u64,
    header_prefix_len: usize,
) -> Result<Option<(Bytes, ShardHeader, bool)>> {
    let _prefix_bytes = match reader.read_raw(offset, header_prefix_len).await {
        Ok(bytes) if bytes.len() == header_prefix_len => bytes,
        _ => return Ok(None),
    };

    let header_bytes = match reader
        .read_raw(offset + header_prefix_len as u64, ShardHeader::SIZE)
        .await
    {
        Ok(bytes) if bytes.len() == ShardHeader::SIZE => bytes,
        _ => return Ok(None),
    };

    let shard_header = match ShardHeader::from_bytes(&header_bytes) {
        Some(h) => h,
        None => {
            return Ok(None);
        }
    };

    if shard_header.length as u64 > MAX_SHARD_SIZE {
        return Err(EraError::ErasureError(format!(
            "Shard length {} exceeds maximum allowed size {}",
            shard_header.length, MAX_SHARD_SIZE
        )));
    }

    let shard_len = shard_header.length as usize;
    let shard_data = match reader
        .read_raw(
            offset + header_prefix_len as u64 + ShardHeader::SIZE as u64,
            shard_len,
        )
        .await
    {
        Ok(data) => data,
        Err(_) => {
            return Ok(None);
        }
    };

    let is_corrupted = !shard_header.verify(&shard_data);
    Ok(Some((shard_data, shard_header, is_corrupted)))
}

impl RepairStats {
    pub fn is_healthy(&self) -> bool {
        self.archive_health.is_healthy()
    }

    pub fn is_degraded(&self) -> bool {
        self.archive_health.is_degraded()
    }

    pub fn is_incomplete(&self) -> bool {
        self.archive_health.is_incomplete()
    }

    /// Check if all damaged blocks are recoverable without unrecoverable errors.
    pub fn is_repairable(&self) -> bool {
        self.is_healthy() && self.unrecoverable_blocks == 0
    }

    /// Check if all corrupted shards were repaired
    pub fn fully_repaired(&self) -> bool {
        self.is_repairable() && self.corrupted_shards_found == self.shards_repaired
    }
}

/// Options for the repair operation
#[derive(Debug, Clone)]
pub struct RepairOptions {
    /// Create a backup before modifying the archive
    pub create_backup: bool,
    /// Dry run - don't actually write repairs
    pub dry_run: bool,
    /// Continue after encountering unrecoverable blocks
    pub continue_on_error: bool,
}

impl Default for RepairOptions {
    fn default() -> Self {
        Self {
            create_backup: true,
            dry_run: false,
            continue_on_error: true,
        }
    }
}

struct HeaderRepair {
    volume_path: PathBuf,
    offset: u64,
    bytes: Bytes,
    is_backup: bool,
}

struct FooterRepair {
    volume_path: PathBuf,
    offset: u64,
    bytes: Bytes,
    /// Optional file length to truncate to after writing the footer bytes. Used when
    /// rebuilding the canonical layout from a floating footer drops unreferenced trailing
    /// garbage so the primary footer is the last `FOOTER_SIZE` bytes again.
    truncate_to: Option<u64>,
}

/// Read one footer copy and return its bytes only if it parses (magic + checksum).
async fn read_valid_footer(
    reader: &VolumeReader<era_storage::LocalStorageReader>,
    offset: u64,
) -> Option<Bytes> {
    let bytes = reader
        .read_raw(offset, era_volume::FOOTER_SIZE)
        .await
        .ok()?;
    if bytes.len() != era_volume::FOOTER_SIZE || Footer::from_bytes(&bytes).is_err() {
        return None;
    }
    Some(bytes)
}

/// Plan the writes needed to restore footer redundancy from the surviving copy.
async fn plan_volume_footer_repairs(
    reader: &VolumeReader<era_storage::LocalStorageReader>,
    volume_path: &Path,
) -> Result<Vec<FooterRepair>> {
    let Some(footer) = reader.footer() else {
        return Ok(Vec::new());
    };
    let size = reader.size();
    let primary_offset = size.saturating_sub(era_volume::FOOTER_SIZE as u64);
    let primary = read_valid_footer(reader, primary_offset).await;
    let backup = read_valid_footer(reader, era_volume::HEADER_SIZE as u64).await;

    match (primary, backup) {
        (Some(primary_bytes), Some(backup_bytes)) => {
            if primary_bytes == backup_bytes {
                return Ok(Vec::new());
            }
            // The primary footer at the end of the volume is the canonical copy.
            Ok(vec![FooterRepair {
                volume_path: volume_path.to_path_buf(),
                offset: era_volume::HEADER_SIZE as u64,
                bytes: primary_bytes,
                truncate_to: None,
            }])
        }
        (Some(primary_bytes), None) => Ok(vec![FooterRepair {
            volume_path: volume_path.to_path_buf(),
            offset: era_volume::HEADER_SIZE as u64,
            bytes: primary_bytes,
            truncate_to: None,
        }]),
        (None, Some(backup_bytes)) => {
            // Only restore the primary copy when the recovered footer describes the
            // finalized layout. Checkpointed in-progress volumes have no primary
            // footer yet, and writing one would overwrite live data blocks.
            let canonical_primary_offset = footer
                .backup_header_offset()
                .checked_add(era_volume::HEADER_SIZE as u64);
            let canonical_end = canonical_primary_offset
                .and_then(|offset| offset.checked_add(era_volume::FOOTER_SIZE as u64));
            let layout_is_canonical = footer.backup_header_offset() >= DATA_REGION_START
                && footer.data_end_offset() == footer.backup_header_offset();
            if !layout_is_canonical {
                tracing::warn!(
                    "Volume {}: primary footer is missing outside the finalized layout; skipping footer repair",
                    volume_path.display()
                );
                return Ok(Vec::new());
            }
            let (Some(canonical_primary), Some(canonical_end)) =
                (canonical_primary_offset, canonical_end)
            else {
                return Err(EraError::IntegrityError(format!(
                    "Volume {}: canonical footer offset overflow",
                    volume_path.display()
                )));
            };
            if size < canonical_end {
                return Err(EraError::IntegrityError(format!(
                    "Volume {}: canonical finalized layout ends at {canonical_end} bytes but the volume is only {size} bytes",
                    volume_path.display()
                )));
            }
            let truncate_to = (size > canonical_end).then_some(canonical_end);
            Ok(vec![FooterRepair {
                volume_path: volume_path.to_path_buf(),
                offset: canonical_primary,
                bytes: backup_bytes,
                truncate_to,
            }])
        }
        (None, None) => {
            // R2-02: neither canonical copy is readable, but VolumeReader::open may have
            // recovered the footer through the floating reverse scan. That footer is the
            // only trustworthy description of the volume layout, so rebuild both canonical
            // copies from it instead of reporting a no-op success.
            let canonical_primary_offset = footer
                .backup_header_offset()
                .checked_add(era_volume::HEADER_SIZE as u64);
            let canonical_end = canonical_primary_offset
                .and_then(|offset| offset.checked_add(era_volume::FOOTER_SIZE as u64));
            let layout_is_canonical = footer.backup_header_offset() >= DATA_REGION_START
                && footer.data_end_offset() == footer.backup_header_offset();
            let (Some(primary_offset), Some(canonical_end), true) =
                (canonical_primary_offset, canonical_end, layout_is_canonical)
            else {
                tracing::warn!(
                    "Volume {}: both footer copies are unreadable and the floating footer does not describe a canonical finalized layout",
                    volume_path.display()
                );
                return Err(EraError::IntegrityError(format!(
                    "Volume {}: footer redundancy is unrecoverable (floating footer cannot be turned into a canonical layout)",
                    volume_path.display()
                )));
            };
            if size < canonical_end {
                return Err(EraError::IntegrityError(format!(
                    "Volume {}: canonical finalized layout ends at {canonical_end} bytes but the volume is only {size} bytes",
                    volume_path.display()
                )));
            }
            let footer_bytes = Bytes::copy_from_slice(&footer.to_bytes()?);
            // Bytes beyond the canonical end are not part of the finalized volume (the
            // append path truncates the old footer before staging new data), so they are
            // unreferenced garbage. Truncate them so the rebuilt primary footer is the last
            // FOOTER_SIZE bytes again, which is what verify() and the read path expect.
            let truncate_to = (size > canonical_end).then_some(canonical_end);
            Ok(vec![
                FooterRepair {
                    volume_path: volume_path.to_path_buf(),
                    offset: era_volume::HEADER_SIZE as u64,
                    bytes: footer_bytes.clone(),
                    truncate_to: None,
                },
                FooterRepair {
                    volume_path: volume_path.to_path_buf(),
                    offset: primary_offset,
                    bytes: footer_bytes,
                    truncate_to,
                },
            ])
        }
    }
}

fn validate_header_repair_provenance(
    reader: &VolumeReader<era_storage::LocalStorageReader>,
    archive: &ArchiveReader,
) -> Result<(u64, u64)> {
    let footer = reader.footer().ok_or_else(|| {
        EraError::IntegrityError("Recovered header has no footer provenance".into())
    })?;
    let backup_offset = footer.backup_header_offset();
    if backup_offset < DATA_REGION_START || backup_offset != footer.data_end_offset() {
        return Err(EraError::IntegrityError(
            "Recovered header is outside the finalized backup-header location".into(),
        ));
    }

    let header = reader.header();
    if header.archive_id() != archive.header().archive_id()
        || header.epoch_id() != archive.epoch_id()
        || header.total_volumes() != archive.header().total_volumes()
        || header.volume_sequence() >= header.total_volumes()
    {
        return Err(EraError::IntegrityError(
            "Recovered header has no matching on-volume manifest".into(),
        ));
    }
    Ok((backup_offset, footer.manifest_offset()))
}

async fn authenticated_header_digest_opt(
    reader: &VolumeReader<era_storage::LocalStorageReader>,
    archive: &ArchiveReader,
    backup_offset: u64,
    manifest_offset: u64,
) -> Result<Option<[u8; 32]>> {
    let header = reader.header();
    let seq = header.volume_sequence();
    if let Some(&digest) = archive
        .manifest_header_digest(seq)
        .or_else(|| archive.manifest_local_header_digest(seq))
    {
        return Ok(Some(digest));
    }
    if reader.footer().is_some_and(Footer::has_manifest) {
        if !(DATA_REGION_START..backup_offset).contains(&manifest_offset) {
            return Err(EraError::IntegrityError(
                "Recovered header manifest is outside the finalized data region".into(),
            ));
        }
        return Ok(Some(local_header_digest(reader, archive).await?));
    }
    Ok(None)
}

async fn recovered_header_bytes(
    reader: &VolumeReader<era_storage::LocalStorageReader>,
    archive: &ArchiveReader,
) -> Result<Bytes> {
    let (backup_offset, manifest_offset) = validate_header_repair_provenance(reader, archive)?;
    let backup_bytes = reader.read_raw(backup_offset, HEADER_SIZE).await?;
    let header_digest =
        authenticated_header_digest_opt(reader, archive, backup_offset, manifest_offset)
            .await?
            .ok_or_else(|| {
                EraError::IntegrityError(
                    "Recovered header has no authenticated volume digest".into(),
                )
            })?;
    if blake3::hash(&backup_bytes).as_bytes() != &header_digest {
        return Err(EraError::IntegrityError(
            "Backup header bytes do not match the authenticated manifest digest".into(),
        ));
    }
    Ok(backup_bytes)
}

async fn volume_needs_header_repair(
    reader: &VolumeReader<era_storage::LocalStorageReader>,
) -> bool {
    if reader.header_recovered_from_backup() {
        return true;
    }
    let Some(footer) = reader.footer() else {
        return false;
    };
    let backup_offset = footer.backup_header_offset();
    if backup_offset == 0 {
        return false;
    }
    if backup_offset < DATA_REGION_START || backup_offset != footer.data_end_offset() {
        return true;
    }
    let Ok(primary_bytes) = reader.read_raw(0, HEADER_SIZE).await else {
        return true;
    };
    let Ok(backup_bytes) = reader.read_raw(backup_offset, HEADER_SIZE).await else {
        return true;
    };
    primary_bytes.len() != HEADER_SIZE
        || backup_bytes.len() != HEADER_SIZE
        || backup_bytes.as_ref() != primary_bytes.as_ref()
        || era_volume::SuperHeader::from_bytes(&backup_bytes).is_err()
}

async fn plan_volume_header_repairs(
    reader: &VolumeReader<era_storage::LocalStorageReader>,
    volume_path: &Path,
    archive: &ArchiveReader,
) -> Result<Vec<HeaderRepair>> {
    if reader.header_recovered_from_backup() {
        let bytes = recovered_header_bytes(reader, archive).await?;
        return Ok(vec![HeaderRepair {
            volume_path: volume_path.to_path_buf(),
            offset: 0,
            bytes,
            is_backup: false,
        }]);
    }
    let Some(footer) = reader.footer() else {
        return Ok(Vec::new());
    };
    let backup_offset = footer.backup_header_offset();
    if backup_offset == 0 {
        return Ok(Vec::new());
    }
    // Provenance: the reserved backup header must live at the finalized backup-header
    // location. The active header can disagree with the archive identity when it was
    // parseably tampered in a manifest-AAD field (R2-08), so validate the header that
    // will actually be restored - the reserved backup when it parses, otherwise the
    // active header - against the authenticated archive.
    if backup_offset < DATA_REGION_START || backup_offset != footer.data_end_offset() {
        return Err(EraError::IntegrityError(
            "Recovered header is outside the finalized backup-header location".into(),
        ));
    }
    let manifest_offset = footer.manifest_offset();
    let primary_bytes = reader.read_raw(0, HEADER_SIZE).await?;
    if primary_bytes.len() != HEADER_SIZE {
        return Err(EraError::IntegrityError(
            "Primary header is truncated".into(),
        ));
    }
    let backup_bytes_opt = match reader.read_raw(backup_offset, HEADER_SIZE).await {
        Ok(bytes) if bytes.len() == HEADER_SIZE => Some(bytes),
        _ => None,
    };
    let restored_header = backup_bytes_opt
        .as_ref()
        .and_then(|bytes| era_volume::SuperHeader::from_bytes(bytes).ok())
        .unwrap_or_else(|| reader.header().clone());
    if restored_header.archive_id() != archive.header().archive_id()
        || restored_header.epoch_id() != archive.epoch_id()
        || restored_header.total_volumes() != archive.header().total_volumes()
        || restored_header.volume_sequence() >= restored_header.total_volumes()
    {
        return Err(EraError::IntegrityError(
            "Recovered header has no matching on-volume manifest".into(),
        ));
    }
    let validated_backup_offset = backup_offset;
    let expected_digest =
        authenticated_header_digest_opt(reader, archive, validated_backup_offset, manifest_offset)
            .await?;

    let matches_exact = backup_bytes_opt.as_ref().is_some_and(|b| {
        b.as_ref() == primary_bytes.as_ref() && era_volume::SuperHeader::from_bytes(b).is_ok()
    });
    let Some(digest) = expected_digest else {
        if matches_exact {
            return Ok(Vec::new());
        }
        return Err(EraError::IntegrityError(
            "Volume header has no authenticated manifest digest for backup header repair".into(),
        ));
    };

    let primary_valid = blake3::hash(&primary_bytes).as_bytes() == &digest;
    let backup_valid = backup_bytes_opt.as_ref().is_some_and(|b| {
        era_volume::SuperHeader::from_bytes(b).is_ok() && blake3::hash(b).as_bytes() == &digest
    });
    if primary_valid && backup_valid && matches_exact {
        return Ok(Vec::new());
    }
    if !primary_valid && backup_valid {
        let Some(backup_bytes) = backup_bytes_opt else {
            return Err(EraError::IntegrityError(
                "Missing validated backup header bytes".into(),
            ));
        };
        return Ok(vec![HeaderRepair {
            volume_path: volume_path.to_path_buf(),
            offset: 0,
            bytes: backup_bytes,
            is_backup: false,
        }]);
    }
    if primary_valid {
        return Ok(vec![HeaderRepair {
            volume_path: volume_path.to_path_buf(),
            offset: validated_backup_offset,
            bytes: primary_bytes,
            is_backup: true,
        }]);
    }
    Err(EraError::IntegrityError(
        "Both primary and backup headers fail authenticated manifest digest verification".into(),
    ))
}

async fn apply_header_repairs(
    repairs: &[HeaderRepair],
    options: &RepairOptions,
    cancel_flag: &Arc<AtomicBool>,
) -> Result<()> {
    for repair in repairs {
        let target = if repair.is_backup {
            "backup"
        } else {
            "primary"
        };
        if options.dry_run {
            info!(
                "Dry run: would restore {} header for {}",
                target,
                repair.volume_path.display()
            );
        } else {
            check_cancelled(cancel_flag, "header repair")?;
            info!(
                "Restoring {} header for {}",
                target,
                repair.volume_path.display()
            );
            apply_metadata_repair(&repair.volume_path, repair.offset, repair.bytes.clone()).await?;
        }
    }
    Ok(())
}

async fn apply_footer_repairs(
    repairs: &[FooterRepair],
    options: &RepairOptions,
    cancel_flag: &Arc<AtomicBool>,
) -> Result<()> {
    for repair in repairs {
        if options.dry_run {
            info!(
                "Dry run: would restore footer copy at offset {} for {}",
                repair.offset,
                repair.volume_path.display()
            );
            if let Some(len) = repair.truncate_to {
                info!(
                    "Dry run: would truncate {} to {len} bytes",
                    repair.volume_path.display()
                );
            }
        } else {
            check_cancelled(cancel_flag, "footer repair")?;
            info!(
                "Restoring footer copy at offset {} for {}",
                repair.offset,
                repair.volume_path.display()
            );
            apply_metadata_repair(&repair.volume_path, repair.offset, repair.bytes.clone()).await?;
            if let Some(len) = repair.truncate_to {
                info!(
                    "Truncating {} to {len} bytes after footer restoration",
                    repair.volume_path.display()
                );
                truncate_volume(&repair.volume_path, len).await?;
            }
        }
    }
    Ok(())
}

/// Truncate a volume to `len` bytes. Used to drop unreferenced trailing garbage when
/// rebuilding the canonical footer layout from a floating footer.
async fn truncate_volume(path: &Path, len: u64) -> Result<()> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let file = open_regular_rw_no_follow(&path)?;
        file.set_len(len)?;
        file.sync_all()?;
        Ok(())
    })
    .await
    .map_err(|e| EraError::Other(format!("Footer repair truncation task failed: {e}")))?
}

async fn local_header_digest(
    reader: &VolumeReader<era_storage::LocalStorageReader>,
    archive: &ArchiveReader,
) -> Result<[u8; 32]> {
    let footer = reader.footer().ok_or_else(|| {
        EraError::IntegrityError("Recovered header has no footer provenance".into())
    })?;
    let header = reader.header();
    let manifest_offset = footer.manifest_offset();
    let block_id = footer.manifest_block_id();
    let location = BlockLocation::single(header.volume_id(), block_id, manifest_offset, 0);
    let (block_type, block) = reader.read_typed_block(&location).await?;
    let manifest_end = manifest_offset
        .checked_add(u64::from(block.compressed_size))
        .and_then(|end| end.checked_add(era_common::BlockHeader::SIZE as u64));
    if block_type != BlockType::Manifest
        || !manifest_end.is_some_and(|end| end <= footer.backup_header_offset())
    {
        return Err(EraError::IntegrityError(
            "Recovered header manifest is outside the finalized data region or has the wrong type"
                .into(),
        ));
    }
    let nonce = block.data.first_chunk::<NONCE_SIZE>().ok_or_else(|| {
        EraError::IntegrityError("Recovered header manifest has a truncated nonce".into())
    })?;
    let volume_key = archive.session().unwrap_volume_key(
        header.encrypted_volume_key().nonce(),
        header.encrypted_volume_key().ciphertext(),
    )?;
    let block_id = BlockId::new(u64::from(block_id));
    let block_key =
        archive
            .session()
            .derive_block_key(&volume_key, block_id.sequence(), header.salt())?;
    let aead = XChaCha20Poly1305Context::from_derived_key(&block_key.to_derived_key()?)?;
    let aad = build_aad(
        header.archive_id().0.as_bytes(),
        header.epoch_id(),
        BlockType::Manifest,
        u32::from(header.volume_sequence()),
        block_id,
    );
    let plaintext = aead.decrypt(nonce, &aad, &block.data[NONCE_SIZE..])?;
    let (manifest, header_digest) = ArchiveManifest::from_bytes_with_header_digest(&plaintext)?;
    if archive.manifest() != Some(&manifest) || manifest.epoch_id != header.epoch_id() {
        return Err(EraError::IntegrityError(
            "Recovered header manifest does not match the authenticated archive state".into(),
        ));
    }

    header_digest.ok_or_else(|| {
        EraError::IntegrityError("Manifest has no authenticated backup header digest".into())
    })
}

/// Repair an ERA archive using RS erasure coding
///
/// This function:
/// 1. Opens the archive and validates erasure coding is enabled
/// 2. Scans all erasure blocks for corrupted shards
/// 3. Uses RS decoding to reconstruct corrupted data
/// 4. Re-encodes and writes repaired shards back to the file
///
/// Returns RepairStats with details about what was repaired.
pub async fn repair_archive(
    path: &Path,
    password: &str,
    options: RepairOptions,
) -> Result<RepairStats> {
    let provider = Box::new(crate::auth::PasswordProvider::new(password.to_string()));
    repair_archive_with_providers(path, vec![provider], options).await
}

pub async fn repair_archive_with_passwords(
    path: &Path,
    passwords: &[&str],
    options: RepairOptions,
) -> Result<RepairStats> {
    let providers: Vec<Box<dyn crate::auth::AuthProvider>> = passwords
        .iter()
        .map(|p| Box::new(crate::auth::PasswordProvider::new(p.to_string())) as _)
        .collect();
    repair_archive_with_providers(path, providers, options).await
}

pub async fn repair_archive_with_private_keys(
    path: &Path,
    keypairs: &[era_crypto::EitherKeyPair],
    options: RepairOptions,
) -> Result<RepairStats> {
    let mut providers: Vec<Box<dyn crate::auth::AuthProvider>> = Vec::new();
    for kp in keypairs {
        match kp {
            era_crypto::EitherKeyPair::Legacy(k) => {
                providers.push(Box::new(crate::auth::CertificateProvider::new(k.clone())) as _);
            }
            era_crypto::EitherKeyPair::Hybrid(k) => {
                providers
                    .push(Box::new(crate::auth::HybridCertificateProvider::new(*k.clone())) as _);
            }
        }
    }
    repair_archive_with_providers(path, providers, options).await
}

pub(crate) fn normalize_base_volume_filename(
    path: &Path,
    base_filename: &std::ffi::OsStr,
) -> PathBuf {
    let is_backup = path.extension().is_some_and(|ext| ext == "bak");
    let volume_filename = if is_backup {
        path.file_stem().unwrap_or(base_filename)
    } else {
        base_filename
    };
    let base_str = volume_filename.to_string_lossy();
    if base_str.ends_with(".era") {
        PathBuf::from(volume_filename)
    } else if let Some(idx) = base_str.rfind(".era.") {
        PathBuf::from(&base_str[..idx + 4])
    } else {
        PathBuf::from(volume_filename)
    }
}

/// Inspect or recover an interrupted Phase-2 multi-volume finalize journal for `path`.
///
/// Returns `Ok(Some(journal_path))` if a sibling `.era-finalize-journal` exists
/// (rolling back pre-append snapshots and deleting uncommitted staged/new targets
/// when `apply` is `true`), or `Ok(None)` when no journal exists.
pub async fn recover_interrupted_finalize_for_archive(
    path: &Path,
    apply: bool,
) -> Result<Option<PathBuf>> {
    if path.extension().is_some_and(|ext| ext == "bak") {
        return Ok(None);
    }
    let parent_dir = path.parent().unwrap_or(Path::new("."));
    let backend = LocalStorageBackend::new(parent_dir);
    let base_filename = path.file_name().unwrap_or_default();
    let normalized_base = normalize_base_volume_filename(path, base_filename);
    let journal_name =
        VolumePool::<LocalStorageBackend>::finalize_journal_filename(&normalized_base)?;
    if !backend.exists(&journal_name).await {
        return Ok(None);
    }
    if apply {
        VolumePool::<LocalStorageBackend>::recover_interrupted_finalize(&backend, &normalized_base)
            .await?;
    }
    Ok(Some(parent_dir.join(journal_name)))
}

pub(crate) async fn inspect_interrupted_finalize_journal(path: &Path) -> Result<Option<PathBuf>> {
    recover_interrupted_finalize_for_archive(path, false).await
}

pub async fn repair_archive_with_providers(
    path: &Path,
    providers: Vec<Box<dyn crate::auth::AuthProvider>>,
    options: RepairOptions,
) -> Result<RepairStats> {
    let cancel_flag = Arc::new(AtomicBool::new(false));
    info!("Starting archive repair: {}", path.display());

    let journal_repairs =
        match recover_interrupted_finalize_for_archive(path, !options.dry_run).await? {
            Some(journal_path) if options.dry_run => {
                return Ok(RepairStats {
                    headers_repaired: 1,
                    errors: vec![format!(
                        "Dry run: would roll back interrupted Phase-2 finalize journal '{}'",
                        journal_path.display()
                    )],
                    ..Default::default()
                });
            }
            Some(journal_path) => {
                info!(
                    "Rolled back interrupted Phase-2 finalize journal: {}",
                    journal_path.display()
                );
                1u64
            }
            None => 0u64,
        };

    // Open archive for reading first
    let parent_dir = path.parent().unwrap_or(Path::new("."));
    let backend = LocalStorageBackend::new(parent_dir);
    let volume_path = path.file_name().unwrap_or_default();

    let mut volume_reader = VolumeReader::open(&backend, Path::new(volume_path)).await?;

    let mut header = volume_reader.header().clone();
    let mut erasure_config = header.config().erasure;

    // If the archive is multi-volume, use matrix-aware repair
    if header.total_volumes() > 1 {
        let mut stats = Box::pin(repair_archive_matrix_with_providers(
            path, providers, None, options,
        ))
        .await?;
        stats.headers_repaired = stats.headers_repaired.saturating_add(journal_repairs);
        return Ok(stats);
    }

    let needs_header = volume_needs_header_repair(&volume_reader).await;
    let footer_plan_res = plan_volume_footer_repairs(&volume_reader, path).await;
    let needs_footer = match &footer_plan_res {
        Ok(repairs) => !repairs.is_empty(),
        Err(_) => true,
    };
    if erasure_config.is_none() && !needs_header && !needs_footer {
        if journal_repairs > 0 {
            return Ok(RepairStats {
                headers_repaired: journal_repairs,
                ..Default::default()
            });
        }
        return Err(EraError::ErasureError(
            "Archive does not use erasure coding - repair not available".into(),
        ));
    }

    if let Some(config) = erasure_config {
        info!(
            "Erasure config: {}/{} data/parity shards",
            config.data_shards, config.parity_shards
        );
    }

    // Verify credentials before proceeding with repair
    let has_catalog = volume_reader
        .footer()
        .is_some_and(|footer| footer.has_catalog_location());
    let has_manifest = volume_reader.footer().is_some_and(Footer::has_manifest);
    let has_index = volume_reader.footer().is_some_and(Footer::has_index);
    let footer_repairs = footer_plan_res?;
    let (
        header_repairs,
        catalog_repairs,
        manifest_repairs,
        index_repairs,
        verify_stats,
        authenticated_committed_end0,
        (session, volume_key),
    ) = if needs_header || needs_footer || has_catalog || has_manifest || has_index {
        let mut archive = ArchiveReader::open_with_providers(path, providers).await?;
        if archive.header().total_volumes() > 1 || archive.expected_volume_count() > 1 {
            return Box::pin(repair_archive_matrix_with_providers(
                path,
                Vec::new(),
                Some(archive),
                options,
            ))
            .await;
        }
        let repairs = if needs_header {
            if let Some(archive_reader) = archive
                .volume_readers()
                .first()
                .filter(|r| r.header_recovered_from_backup())
            {
                volume_reader.adopt_authenticated_backup_header(archive_reader.header().clone());
            }
            plan_volume_header_repairs(&volume_reader, path, &archive).await?
        } else {
            Vec::new()
        };
        header = archive.header().clone();
        erasure_config = header.config().erasure;
        let committed_end0 = archive
            .manifest()
            .and_then(|m| m.volume_committed_ends.first().copied());
        let catalogs = if erasure_config.is_some() {
            archive.plan_catalog_repairs().await?
        } else {
            Vec::new()
        };
        let manifests = if erasure_config.is_some() {
            archive.plan_manifest_repairs()?
        } else {
            Vec::new()
        };
        let indices = if erasure_config.is_some() {
            archive.plan_index_repairs().await?
        } else {
            Vec::new()
        };
        let verify_stats = if erasure_config.is_none() {
            Some(archive.verify().await?)
        } else {
            None
        };
        let session = archive.session().try_clone()?;
        let volume_key = archive.volume_key().try_clone()?;
        (
            repairs,
            catalogs,
            manifests,
            indices,
            verify_stats,
            committed_end0,
            (session, volume_key),
        )
    } else {
        let keys = crate::auth::unlock_header_session_async(header.clone(), providers).await?;
        (
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            None,
            None,
            keys,
        )
    };
    let keys = Arc::new((session, volume_key));

    if erasure_config.is_none() && verify_stats.as_ref().is_some_and(|stats| !stats.is_ok()) {
        return Err(EraError::IntegrityError(
            "Non-erasure archive has damage beyond its recoverable headers and catalogs".into(),
        ));
    }
    let archive_id = *header.archive_id().0.as_bytes();
    let salt = *header.salt();
    let epoch = header.epoch_id();

    if erasure_config.is_none() && verify_stats.as_ref().is_some_and(|stats| !stats.is_ok()) {
        return Err(EraError::IntegrityError(
            "Non-erasure archive has damage beyond its recoverable headers".into(),
        ));
    }

    // Create backup if requested
    if options.create_backup && !options.dry_run {
        let backup_path = path.with_extension("era.bak");
        check_cancelled(&cancel_flag, "repair backup copy")?;
        let path_clone = path.to_path_buf();
        let backup_path_clone = backup_path.clone();
        let created = tokio::task::spawn_blocking(move || {
            create_repair_backup(&path_clone, &backup_path_clone)
        })
        .await
        .map_err(|e| EraError::Other(format!("Backup task failed: {e}")))??;
        if created {
            info!("Created backup: {}", backup_path.display());
        } else {
            info!("Backup already exists: {}", backup_path.display());
        }
        check_cancelled(&cancel_flag, "repair backup copy")?;
    }

    let headers_repaired = if options.dry_run {
        0
    } else {
        u64::try_from(header_repairs.len())
            .unwrap_or(u64::MAX)
            .saturating_add(journal_repairs)
    };
    let footers_repaired = if options.dry_run {
        0
    } else {
        u64::try_from(footer_repairs.len()).unwrap_or(u64::MAX)
    };
    let catalogs_repaired = if options.dry_run {
        0
    } else {
        u64::try_from(catalog_repairs.len()).unwrap_or(u64::MAX)
    };
    let manifests_repaired = if options.dry_run {
        0
    } else {
        u64::try_from(manifest_repairs.len()).unwrap_or(u64::MAX)
    };
    let indices_repaired = if options.dry_run {
        0
    } else {
        u64::try_from(index_repairs.len()).unwrap_or(u64::MAX)
    };

    apply_header_repairs(&header_repairs, &options, &cancel_flag).await?;
    apply_footer_repairs(&footer_repairs, &options, &cancel_flag).await?;
    for repair in catalog_repairs {
        apply_catalog_repair(path, repair, &options, &cancel_flag).await?;
    }
    for repair in manifest_repairs {
        apply_manifest_repair(path, repair, &options, &cancel_flag).await?;
    }
    for repair in index_repairs {
        apply_index_repair(path, repair, &options, &cancel_flag).await?;
    }

    let Some(erasure_config) = erasure_config else {
        if verify_stats.as_ref().is_some_and(|stats| !stats.is_ok()) {
            return Err(EraError::IntegrityError(
                "Non-erasure archive has damage beyond its recoverable headers".into(),
            ));
        }
        return Ok(RepairStats {
            headers_repaired,
            footers_repaired,
            catalogs_repaired,
            manifests_repaired,
            indices_repaired,
            ..Default::default()
        });
    };

    // Scan for corrupted blocks and repair
    let mut stats = RepairStats {
        headers_repaired,
        footers_repaired,
        catalogs_repaired,
        manifests_repaired,
        indices_repaired,
        ..Default::default()
    };
    let total_shards = erasure_config.data_shards as usize + erasure_config.parity_shards as usize;

    let (data_start, _) = volume_reader.data_region();
    let mut erasure_data_end = crate::erasure_scan::erasure_data_end(&volume_reader);
    if let Some(committed_end0) = authenticated_committed_end0 {
        erasure_data_end = erasure_data_end.min(committed_end0);
    }

    let mut offset = data_start;
    let mut block_index = 0u32;
    let header_prefix_len = erasure_config.data_shards as usize * 4;

    // Collect repair operations first (to do them in a batch)
    let mut repairs: Vec<ShardRepair> = Vec::new();

    'stripe_loop: while offset < erasure_data_end {
        let mut shards: Vec<(usize, Bytes)> = Vec::with_capacity(total_shards);
        let mut shard_offsets: Vec<Option<u64>> = vec![None; total_shards];
        let mut observed_prefixes: Vec<Option<(u64, Bytes)>> = vec![None; total_shards];
        let mut corrupted_indices: Vec<usize> = Vec::new();
        let mut data_lengths: Vec<Option<u32>> = vec![None; erasure_config.data_shards as usize];
        let mut max_len: usize = 0;

        // Pre-pass: collect all readable prefix copies for multi-copy reconciliation.
        // We use header lengths (falling back to validated prefix steps on single-volume
        // ShardHeader corruption) so a corrupted prefix/header cannot cause drift.
        let mut prefix_copies: Vec<Bytes> = Vec::with_capacity(total_shards);
        let mut temp_offset = offset;
        for pre_shard_idx in 0..total_shards {
            if temp_offset >= erasure_data_end {
                break;
            }
            if let Some((prefix_bytes, next_temp_offset)) = crate::erasure_scan::probe_prefix_step(
                &volume_reader,
                temp_offset,
                erasure_data_end,
                pre_shard_idx,
                Some(total_shards),
                erasure_config.data_shards as usize,
                MAX_SHARD_SIZE as u32,
            )
            .await
            {
                prefix_copies.push(prefix_bytes);
                temp_offset = next_temp_offset;
            } else {
                break;
            }
        }
        let stripe_lengths = crate::erasure_scan::reconcile_and_validate_prefixes(
            &prefix_copies,
            erasure_config.data_shards as usize,
            MAX_SHARD_SIZE as u32,
        )?;

        for shard_idx in 0..total_shards {
            let prefix_offset = offset;
            let shard_header_offset = offset + header_prefix_len as u64;

            let prefix_bytes = match volume_reader.read_raw(offset, header_prefix_len).await {
                Ok(bytes) if bytes.len() == header_prefix_len => bytes,
                _ => {
                    stats.blocks_with_corruption += 1;
                    stats.unrecoverable_blocks += 1;
                    let msg = format!(
                        "Block {block_index}: unreadable prefix for shard {shard_idx} at offset {offset}"
                    );
                    warn!("{}", msg);
                    stats.errors.push(msg);
                    if !options.continue_on_error {
                        return Err(EraError::ErasureError(format!(
                            "Block {block_index} is unrecoverable"
                        )));
                    }
                    break 'stripe_loop;
                }
            };
            observed_prefixes[shard_idx] = Some((prefix_offset, prefix_bytes));

            // Determine authoritative shard length from reconciled stripe prefix for data shards
            let is_data_shard = shard_idx < erasure_config.data_shards as usize;
            let authoritative_len = crate::erasure_scan::authoritative_shard_len(
                stripe_lengths.as_deref(),
                shard_idx,
                erasure_config.data_shards as usize,
            );

            let header_bytes = match volume_reader
                .read_raw(offset + header_prefix_len as u64, ShardHeader::SIZE)
                .await
            {
                Ok(bytes) if bytes.len() == ShardHeader::SIZE => bytes,
                _ => {
                    stats.blocks_with_corruption += 1;
                    stats.unrecoverable_blocks += 1;
                    let msg = format!(
                        "Block {block_index}: unreadable header for shard {shard_idx} at offset {offset}"
                    );
                    warn!("{}", msg);
                    stats.errors.push(msg);
                    if !options.continue_on_error {
                        return Err(EraError::ErasureError(format!(
                            "Block {block_index} is unrecoverable"
                        )));
                    }
                    break 'stripe_loop;
                }
            };

            let shard_header = ShardHeader::from_bytes(&header_bytes);

            let parity_bound =
                crate::erasure_scan::parity_bound_from_lengths(stripe_lengths.as_deref())
                    .unwrap_or(0);

            // Compute the shard length to use for reading and offset advancement
            let shard_len: usize = if let Some(auth_len) = authoritative_len {
                // Data shard: stripe prefix is authoritative
                if auth_len as u64 > MAX_SHARD_SIZE {
                    return Err(EraError::ErasureError(format!(
                        "Stripe prefix length {} exceeds maximum allowed size {}",
                        auth_len, MAX_SHARD_SIZE
                    )));
                }
                auth_len as usize
            } else if let Some(ref h) = shard_header {
                // Parity shard (or data shard without consensus prefix): sanity-check length.
                if h.length == 0 || h.length as u64 > MAX_SHARD_SIZE {
                    if let Some((header_offset, _, next_offset)) =
                        crate::erasure_scan::bounded_shard_fallback(
                            offset,
                            header_prefix_len,
                            parity_bound,
                            erasure_data_end,
                            MAX_SHARD_SIZE as u32,
                        )
                    {
                        corrupted_indices.push(shard_idx);
                        stats.corrupted_shards_found += 1;
                        shard_offsets[shard_idx] = Some(header_offset);
                        max_len = max_len.max(parity_bound as usize);
                        offset = next_offset;
                        continue;
                    } else if parity_bound > 0 && u64::from(parity_bound) <= MAX_SHARD_SIZE {
                        corrupted_indices.push(shard_idx);
                        stats.corrupted_shards_found += 1;
                        max_len = max_len.max(parity_bound as usize);
                        offset += header_prefix_len as u64
                            + ShardHeader::SIZE as u64
                            + u64::from(parity_bound);
                        continue;
                    }
                    stats.blocks_with_corruption += 1;
                    stats.unrecoverable_blocks += 1;
                    let msg = format!(
                        "Block {block_index}: shard {shard_idx} has invalid length {} outside bounds (max {})",
                        h.length, MAX_SHARD_SIZE
                    );
                    warn!("{}", msg);
                    stats.errors.push(msg);
                    if !options.continue_on_error {
                        return Err(EraError::ErasureError(format!(
                            "Shard length {} exceeds maximum allowed size {}",
                            h.length, MAX_SHARD_SIZE
                        )));
                    }
                    break 'stripe_loop;
                }
                // Harden against corrupted but in-range parity length that is too small.
                // A valid parity shard should match the padded max stripe size.
                if parity_bound > 0 && h.length < parity_bound {
                    corrupted_indices.push(shard_idx);
                    stats.corrupted_shards_found += 1;
                    let payload_end = shard_header_offset
                        .checked_add(ShardHeader::SIZE as u64)
                        .and_then(|o| o.checked_add(u64::from(parity_bound)));
                    if payload_end.is_some_and(|end| end <= erasure_data_end) {
                        shard_offsets[shard_idx] = Some(shard_header_offset);
                    }
                    max_len = max_len.max(parity_bound as usize);
                    offset += header_prefix_len as u64
                        + ShardHeader::SIZE as u64
                        + u64::from(parity_bound);
                    continue;
                }
                if parity_bound > 0 && h.length > parity_bound {
                    parity_bound as usize
                } else {
                    h.length as usize
                }
            } else {
                // No header and no authoritative length (parity with corrupt header):
                // use padded max stripe length as best estimate
                if parity_bound == 0 {
                    stats.blocks_with_corruption += 1;
                    stats.unrecoverable_blocks += 1;
                    let msg = format!(
                        "Block {block_index}: shard {shard_idx} header corrupt and stripe length unavailable at offset {offset}"
                    );
                    warn!("{}", msg);
                    stats.errors.push(msg);
                    if !options.continue_on_error {
                        return Err(EraError::ErasureError(format!(
                            "Block {block_index} is unrecoverable"
                        )));
                    }
                    break 'stripe_loop;
                }
                parity_bound as usize
            };

            let Some(shard_header) = shard_header else {
                debug!(
                    "Invalid shard header at block {}, shard {}",
                    block_index, shard_idx
                );
                corrupted_indices.push(shard_idx);
                stats.corrupted_shards_found += 1;
                let payload_end = shard_header_offset
                    .checked_add(ShardHeader::SIZE as u64)
                    .and_then(|o| o.checked_add(shard_len as u64));
                if payload_end.is_some_and(|end| end <= erasure_data_end) {
                    shard_offsets[shard_idx] = Some(shard_header_offset);
                }
                if is_data_shard {
                    data_lengths[shard_idx] = authoritative_len;
                }
                max_len = max_len.max(shard_len);
                offset += header_prefix_len as u64 + ShardHeader::SIZE as u64 + shard_len as u64;
                continue;
            };

            let payload_end = shard_header_offset
                .checked_add(ShardHeader::SIZE as u64)
                .and_then(|o| o.checked_add(shard_len as u64));
            if !payload_end.is_some_and(|end| end <= erasure_data_end) {
                corrupted_indices.push(shard_idx);
                stats.corrupted_shards_found += 1;
                if is_data_shard {
                    data_lengths[shard_idx] = authoritative_len;
                }
                max_len = max_len.max(shard_len);
                offset = erasure_data_end;
                continue;
            }

            shard_offsets[shard_idx] = Some(shard_header_offset);

            if is_data_shard {
                data_lengths[shard_idx] = authoritative_len.or(Some(shard_header.length));
            }

            if shard_len > max_len {
                max_len = shard_len;
            }

            match volume_reader
                .read_raw(
                    offset + header_prefix_len as u64 + ShardHeader::SIZE as u64,
                    shard_len,
                )
                .await
            {
                Ok(shard_data) => {
                    // When using authoritative prefix length for data shards,
                    // bypass ShardHeader.verify (which checks data.len() == header.length)
                    // since the header length field may be corrupted
                    let crc_valid = if authoritative_len.is_some() {
                        compute_shard_crc(&shard_data) == shard_header.crc
                    } else {
                        shard_header.verify(&shard_data)
                    };
                    let header_len_corrupted =
                        authoritative_len.is_some_and(|auth_len| shard_header.length != auth_len);
                    if crc_valid && !header_len_corrupted {
                        shards.push((shard_idx, shard_data));
                    } else {
                        debug!(
                            "Block {}: shard {} CRC mismatch at offset {}",
                            block_index, shard_idx, offset
                        );
                        corrupted_indices.push(shard_idx);
                        stats.corrupted_shards_found += 1;
                    }
                }
                Err(_) => {
                    corrupted_indices.push(shard_idx);
                    stats.corrupted_shards_found += 1;
                }
            }

            offset += header_prefix_len as u64 + ShardHeader::SIZE as u64 + shard_len as u64;
        }

        crate::erasure_scan::normalize_data_lengths(
            &mut data_lengths,
            stripe_lengths.as_deref(),
            &mut max_len,
        )?;
        let auth_prefix = encode_authoritative_stripe_prefix(&data_lengths);
        let stripe_had_corrupt_shards = !corrupted_indices.is_empty();

        stats.blocks_scanned += 1;

        if !corrupted_indices.is_empty() {
            stats.blocks_with_corruption += 1;

            let min_shards = erasure_config.data_shards as usize;
            if shards.len() < min_shards {
                stats.unrecoverable_blocks += 1;
                let msg = format!(
                    "Block {}: only {}/{} shards intact, need {} for recovery",
                    block_index,
                    shards.len(),
                    total_shards,
                    min_shards
                );
                warn!("{}", msg);
                stats.errors.push(msg);

                if !options.continue_on_error {
                    return Err(EraError::ErasureError(format!(
                        "Block {} is unrecoverable",
                        block_index
                    )));
                }
            } else {
                let shard_size = crate::erasure_scan::even_aligned_shard_size(max_len);

                let repaired = repair_shards_rs(
                    &shards,
                    &corrupted_indices,
                    &data_lengths,
                    &erasure_config,
                    shard_size,
                    Arc::clone(&cancel_flag),
                )
                .await;

                match repaired {
                    Ok(repaired_shards) => {
                        let data_blocks = (0..min_shards)
                            .map(|shard_idx| {
                                let ciphertext = shards
                                    .iter()
                                    .chain(&repaired_shards)
                                    .find_map(|(idx, data)| {
                                        (*idx == shard_idx).then_some(data.clone())
                                    })
                                    .ok_or_else(|| {
                                        EraError::ErasureError(format!(
                                            "Missing reconstructed data shard {shard_idx}"
                                        ))
                                    })?;
                                let block_id = BlockId::new(
                                    u64::from(block_index) * u64::from(erasure_config.data_shards)
                                        + shard_idx as u64,
                                );
                                Ok((block_id, 0u32, ciphertext))
                            })
                            .collect::<Result<Vec<_>>>()?;
                        if let Err(error) = verify_reconstructed_data_shards_aead(
                            Arc::clone(&keys),
                            archive_id,
                            salt,
                            epoch,
                            data_blocks,
                        )
                        .await
                        {
                            let message = format!(
                                "Block {block_index}: reconstructed data failed authentication: {error}"
                            );
                            if !options.continue_on_error {
                                return Err(EraError::IntegrityError(message));
                            }
                            stats.unrecoverable_blocks += 1;
                            stats.errors.push(message);
                            block_index += 1;
                            continue;
                        }
                        for (shard_idx, shard_data) in repaired_shards {
                            let shard_offset = shard_offsets.get(shard_idx).and_then(|v| *v);
                            let within_end = shard_offset.is_some_and(|off| {
                                off.checked_add(ShardHeader::SIZE as u64)
                                    .and_then(|e| e.checked_add(shard_data.len() as u64))
                                    .is_some_and(|e| e <= erasure_data_end)
                            });
                            if let (Some(off), true) = (shard_offset, within_end) {
                                repairs.push(ShardRepair {
                                    offset: off,
                                    shard_idx,
                                    data: Some(shard_data),
                                    prefix_offset: off.checked_sub(header_prefix_len as u64),
                                    prefix: auth_prefix.clone(),
                                });
                                if !options.dry_run {
                                    stats.shards_repaired += 1;
                                }
                            } else {
                                stats.unrecoverable_blocks += 1;
                                let msg = format!(
                                    "Block {}: reconstructed shard {} lacks a valid on-disk target slot",
                                    block_index, shard_idx
                                );
                                warn!("{}", msg);
                                stats.errors.push(msg);
                                if !options.continue_on_error {
                                    return Err(EraError::ErasureError(format!(
                                        "Block {} shard {} has no valid repair offset",
                                        block_index, shard_idx
                                    )));
                                }
                            }
                        }
                        info!(
                            "Block {}: recovered {} corrupted shards",
                            block_index,
                            corrupted_indices.len()
                        );
                    }
                    Err(e) => {
                        if cancel_flag.load(Ordering::Relaxed)
                            || !options.continue_on_error
                            || matches!(e, EraError::Other(ref msg) if msg.starts_with("Operation cancelled during "))
                        {
                            return Err(e);
                        }
                        stats.unrecoverable_blocks += 1;
                        let msg = format!("Block {}: RS reconstruction failed: {}", block_index, e);
                        warn!("{}", msg);
                        stats.errors.push(msg);
                    }
                }
            }
        }

        if let Some(ref expected_prefix) = auth_prefix {
            let mut prefix_damaged_any = false;
            for (shard_idx, prefix_slot) in observed_prefixes.iter().enumerate() {
                if corrupted_indices.contains(&shard_idx) {
                    continue;
                }
                if let Some((p_off, actual_prefix)) = prefix_slot {
                    if actual_prefix != expected_prefix {
                        prefix_damaged_any = true;
                        stats.corrupted_shards_found += 1;
                        repairs.push(ShardRepair {
                            offset: *p_off,
                            shard_idx,
                            data: None,
                            prefix_offset: Some(*p_off),
                            prefix: Some(expected_prefix.clone()),
                        });
                        if !options.dry_run {
                            stats.shards_repaired += 1;
                        }
                    }
                }
            }
            if prefix_damaged_any && !stripe_had_corrupt_shards {
                stats.blocks_with_corruption += 1;
            }
        }

        block_index += 1;
    }

    // Apply repairs if not dry run
    if !options.dry_run && !repairs.is_empty() {
        info!("Applying {} shard repairs...", repairs.len());
        apply_repairs(path, repairs).await?;
    } else if options.dry_run && !repairs.is_empty() {
        info!("Dry run: would have repaired {} shards", repairs.len());
    }

    let expected_volumes = usize::from(header.total_volumes().max(1));
    stats.archive_health = classify_repair_archive_health(
        expected_volumes,
        1,
        Vec::new(),
        stats.unrecoverable_blocks,
        1,
    );

    info!(
        "Repair complete: {} blocks scanned, {} corrupted, {} shards repaired, {} unrecoverable",
        stats.blocks_scanned,
        stats.blocks_with_corruption,
        stats.shards_repaired,
        stats.unrecoverable_blocks
    );

    Ok(stats)
}

fn encode_authoritative_stripe_prefix(data_lengths: &[Option<u32>]) -> Option<Bytes> {
    if data_lengths.is_empty() {
        return None;
    }
    let mut prefix = Vec::with_capacity(data_lengths.len() * 4);
    for len in data_lengths {
        prefix.extend_from_slice(&(*len)?.to_le_bytes());
    }
    Some(Bytes::from(prefix))
}

/// Represents a shard repair operation
struct ShardRepair {
    /// File offset of the shard header (or prefix for prefix-only repair)
    offset: u64,
    /// Shard index (for logging)
    shard_idx: usize,
    /// Repaired shard data (None for prefix-only repairs)
    data: Option<Bytes>,
    /// File offset of the preceding stripe_lengths prefix
    prefix_offset: Option<u64>,
    /// Canonical stripe_lengths prefix bytes
    prefix: Option<Bytes>,
}

/// Use Reed-Solomon to reconstruct missing shards
async fn repair_shards_rs(
    available_shards: &[(usize, Bytes)],
    corrupted_indices: &[usize],
    data_lengths: &[Option<u32>],
    config: &ErasureCodeConfig,
    shard_size: usize,
    cancel_flag: Arc<AtomicBool>,
) -> Result<Vec<(usize, Bytes)>> {
    check_cancelled(&cancel_flag, "Reed-Solomon shard reconstruction")?;
    let data_shards = config.data_shards as usize;
    let parity_shards = config.parity_shards as usize;
    let total_shards = data_shards + parity_shards;

    let erasure_config = ErasureConfig::new(data_shards, parity_shards)?;

    // Prepare data for spawn_blocking
    let available_shards_vec: Vec<(usize, Vec<u8>)> = available_shards
        .iter()
        .map(|(idx, data)| (*idx, data.to_vec()))
        .collect();
    let corrupted_indices_vec = corrupted_indices.to_vec();
    let data_lengths_vec = data_lengths.to_vec();
    let cancel_flag_clone = Arc::clone(&cancel_flag);

    // Wrap CPU-heavy RS reconstruction in spawn_blocking (V2-PERF-02)
    let result = tokio::task::spawn_blocking(move || {
        if cancel_flag_clone.load(Ordering::Relaxed) {
            return Err(cancellation_error("Reed-Solomon shard reconstruction"));
        }

        #[cfg(test)]
        cancel_test_hook::checkpoint();

        if cancel_flag_clone.load(Ordering::Relaxed) {
            return Err(cancellation_error("Reed-Solomon shard reconstruction"));
        }

        let coder = ErasureCoder::new(erasure_config)?;

        let mut shards: Vec<Option<Vec<u8>>> = vec![None; total_shards];
        for (idx, data) in &available_shards_vec {
            if cancel_flag_clone.load(Ordering::Relaxed) {
                return Err(cancellation_error("Reed-Solomon shard reconstruction"));
            }
            shards[*idx] = Some(data.clone());
        }

        // Recover all data shards (padded)
        let recovered_data = coder.recover_data_shards(&shards, shard_size)?;

        if cancel_flag_clone.load(Ordering::Relaxed) {
            return Err(cancellation_error("Reed-Solomon shard reconstruction"));
        }

        // Re-encode to get parity shards
        let all_shards = coder.encode_shards(&recovered_data)?;

        let mut repaired = Vec::new();
        for &idx in &corrupted_indices_vec {
            if cancel_flag_clone.load(Ordering::Relaxed) {
                return Err(cancellation_error("Reed-Solomon shard reconstruction"));
            }
            if idx >= total_shards {
                return Err(EraError::ErasureError(format!(
                    "Shard index {} out of range",
                    idx
                )));
            }

            let mut data = all_shards[idx].clone();
            if idx < data_shards {
                let original_len = data_lengths_vec.get(idx).and_then(|v| *v).ok_or_else(|| {
                    EraError::ErasureError("Missing original length for data shard".into())
                })? as usize;
                data.truncate(original_len);
            }

            repaired.push((idx, Bytes::from(data)));
        }

        Ok(repaired)
    })
    .await
    .map_err(|e| EraError::AsyncError(e.to_string()))?;

    result
}

async fn apply_catalog_repair(
    path: &Path,
    repair: CatalogRepair,
    options: &RepairOptions,
    cancel_flag: &Arc<AtomicBool>,
) -> Result<()> {
    if options.dry_run {
        info!(
            "Dry run: would restore the primary Catalog in {}",
            path.display()
        );
        return Ok(());
    }
    check_cancelled(cancel_flag, "primary Catalog repair")?;
    apply_metadata_repair(path, repair.offset, Bytes::from(repair.bytes)).await
}

async fn apply_manifest_repair(
    path: &Path,
    repair: ManifestRepair,
    options: &RepairOptions,
    cancel_flag: &Arc<AtomicBool>,
) -> Result<()> {
    if options.dry_run {
        info!(
            "Dry run: would restore the Manifest replica in {}",
            path.display()
        );
        return Ok(());
    }
    check_cancelled(cancel_flag, "Manifest replica repair")?;
    apply_metadata_repair(path, repair.offset, Bytes::from(repair.bytes)).await
}

async fn apply_index_repair(
    path: &Path,
    repair: IndexRepair,
    options: &RepairOptions,
    cancel_flag: &Arc<AtomicBool>,
) -> Result<()> {
    if options.dry_run {
        info!(
            "Dry run: would restore the embedded index replica in {}",
            path.display()
        );
        return Ok(());
    }
    check_cancelled(cancel_flag, "embedded index replica repair")?;
    apply_metadata_repair(path, repair.offset, Bytes::from(repair.bytes)).await
}

async fn apply_metadata_repair(path: &Path, offset: u64, bytes: Bytes) -> Result<()> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut file = open_regular_rw_no_follow(&path)?;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    })
    .await
    .map_err(|e| EraError::Other(format!("Metadata repair task failed: {e}")))?
}

/// Apply shard repairs to the archive file
async fn apply_repairs(path: &Path, repairs: Vec<ShardRepair>) -> Result<()> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut file = open_regular_rw_no_follow(&path)?;

        for repair in &repairs {
            if let Some(ref data) = repair.data {
                let crc = compute_shard_crc(data);
                let len = u32::try_from(data.len()).map_err(|_| {
                    EraError::InvalidFormat("Repaired shard exceeds u32::MAX".into())
                })?;
                let header = ShardHeader::new(len, crc);
                let header_bytes = header.to_bytes();
                let data_offset = repair.offset + header_bytes.len() as u64;

                file.seek(SeekFrom::Start(data_offset))?;
                file.write_all(data)?;
            file.flush()?;

            // Now write the header (which points to the data we just wrote)
            file.seek(SeekFrom::Start(repair.offset))?;
            file.write_all(&header_bytes)?;

            // V2-ROB-10: Post-write CRC validation - re-read and verify written data
            file.flush()?;
            file.seek(SeekFrom::Start(data_offset))?;

            let mut read_buffer = vec![0u8; data.len()];
            file.read_exact(&mut read_buffer)?;

            let read_crc = compute_shard_crc(&read_buffer);
            if read_crc != crc {
                return Err(EraError::IntegrityError(format!(
                    "Post-write CRC verification failed for repaired shard {} (expected {}, got {})",
                    repair.shard_idx, crc, read_crc
                )));
            }

            debug!(
                "Repaired shard {} at offset {} ({} bytes)",
                repair.shard_idx,
                repair.offset,
                data.len()
            );
            }
            if let (Some(prefix_offset), Some(ref prefix_bytes)) =
                (repair.prefix_offset, &repair.prefix)
            {
                if !prefix_bytes.is_empty() {
                    file.seek(SeekFrom::Start(prefix_offset))?;
                    file.write_all(prefix_bytes)?;
                    file.flush()?;
                    file.seek(SeekFrom::Start(prefix_offset))?;
                    let mut verify_prefix = vec![0u8; prefix_bytes.len()];
                    file.read_exact(&mut verify_prefix)?;
                    if verify_prefix != prefix_bytes.as_ref() {
                        return Err(EraError::IntegrityError(format!(
                            "Post-write prefix verification failed for shard {} at offset {}",
                            repair.shard_idx, prefix_offset
                        )));
                    }
                }
            }
        }

        file.sync_all()?;
        Ok(())
    })
    .await
    .map_err(|e| EraError::Other(format!("Shard repair task failed: {e}")))?
}

/// Repair a multi-volume ERA archive with matrix distribution
///
/// This function handles archives where shards are distributed across
/// multiple volumes using the matrix distribution pattern:
/// `volume_idx = (shard_idx + block_sequence) % volume_count`
///
/// # Arguments
/// * `path` - Path to the first volume (e.g., "archive.era")
/// * `password` - Archive password for decryption
/// * `options` - Repair options
///
/// # Returns
/// RepairStats with details about what was repaired across all volumes.
pub async fn repair_archive_matrix(
    path: &Path,
    password: &str,
    options: RepairOptions,
) -> Result<RepairStats> {
    let provider = Box::new(crate::auth::PasswordProvider::new(password.to_string()));
    repair_archive_matrix_with_providers(path, vec![provider], None, options).await
}

async fn repair_archive_matrix_with_providers(
    path: &Path,
    _providers: Vec<Box<dyn crate::auth::AuthProvider>>,
    preopened_archive: Option<ArchiveReader>,
    options: RepairOptions,
) -> Result<RepairStats> {
    let cancel_flag = Arc::new(AtomicBool::new(false));
    info!(
        "Starting matrix-distributed archive repair: {}",
        path.display()
    );

    let DiscoveredVolumes {
        mut volume_readers,
        volume_paths,
        volume_indices,
        mut expected_volume_count,
        mut missing_volume_indices,
    } = ArchiveReader::discover_volumes(path).await?;
    let volume_count = volume_readers.len();
    let mut expected_volumes = expected_volume_count.max(1);

    if volume_count < 2 {
        return Err(EraError::ErasureError(
            "Matrix-distributed archive has insufficient surviving volumes for repair".into(),
        ));
    }

    let mut header = volume_readers[0].header().clone();
    let mut erasure_config = header.config().erasure;
    let mut header_repair_needed = false;
    for reader in &volume_readers {
        if volume_needs_header_repair(reader).await {
            header_repair_needed = true;
            break;
        }
    }
    let mut planned_footer_repairs = Vec::with_capacity(volume_readers.len());
    for (reader, volume_path) in volume_readers.iter().zip(&volume_paths) {
        planned_footer_repairs.push(plan_volume_footer_repairs(reader, volume_path).await);
    }
    let footer_repair_needed = planned_footer_repairs
        .iter()
        .any(|res| !matches!(res, Ok(repairs) if repairs.is_empty()));
    let has_catalog = volume_readers.iter().any(|reader| {
        reader
            .footer()
            .is_some_and(|footer| footer.has_catalog_location())
    });
    let has_manifest = volume_readers
        .iter()
        .any(|reader| reader.footer().is_some_and(Footer::has_manifest));
    let has_index = volume_readers
        .iter()
        .any(|reader| reader.footer().is_some_and(Footer::has_index));
    if erasure_config.is_none()
        && !header_repair_needed
        && !footer_repair_needed
        && !has_catalog
        && !has_manifest
        && !has_index
    {
        return Err(EraError::ErasureError(
            "Archive does not use erasure coding".into(),
        ));
    }

    // Verify credentials before proceeding with repair
    let mut header_repairs = Vec::new();
    let mut footer_repairs = Vec::new();
    let mut catalog_repairs = Vec::new();
    let mut manifest_repairs = Vec::new();
    let mut index_repairs = Vec::new();
    let mut authenticated_committed_ends = None;
    let mut verify_stats = None;
    let ((session, volume_key), archive_id, salt, epoch) = if preopened_archive.is_some()
        || header_repair_needed
        || footer_repair_needed
        || has_catalog
        || has_manifest
        || has_index
    {
        let mut archive = match preopened_archive {
            Some(archive) => archive,
            None => ArchiveReader::open_with_providers(path, _providers).await?,
        };
        expected_volume_count = expected_volume_count.max(archive.expected_volume_count());
        expected_volumes = expected_volume_count.max(1);
        missing_volume_indices = archive.missing_volume_indices().to_vec();
        for archive_reader in archive.volume_readers() {
            if !archive_reader.header_recovered_from_backup() {
                continue;
            }
            let seq = archive_reader.header().volume_sequence();
            if let Some(local_reader) = volume_readers
                .iter_mut()
                .find(|r| r.header().volume_sequence() == seq)
            {
                local_reader.adopt_authenticated_backup_header(archive_reader.header().clone());
            }
        }
        header = archive.header().clone();
        erasure_config = header.config().erasure;
        authenticated_committed_ends = archive
            .manifest()
            .filter(|manifest| manifest.volume_committed_ends.len() == expected_volumes)
            .map(|manifest| manifest.volume_committed_ends.clone());
        for (reader, volume_path) in volume_readers.iter().zip(&volume_paths) {
            header_repairs.extend(plan_volume_header_repairs(reader, volume_path, &archive).await?);
        }
        for res in planned_footer_repairs {
            footer_repairs.extend(res?);
        }
        for repair in archive.plan_catalog_repairs().await? {
            let index = volume_indices
                .iter()
                .position(|&index| index == usize::from(repair.sequence))
                .ok_or_else(|| {
                    EraError::IntegrityError("Catalog repair volume not found".into())
                })?;
            catalog_repairs.push((index, repair));
        }
        for repair in archive.plan_manifest_repairs()? {
            let index = volume_indices
                .iter()
                .position(|&index| index == usize::from(repair.sequence))
                .ok_or_else(|| {
                    EraError::IntegrityError("Manifest repair volume not found".into())
                })?;
            manifest_repairs.push((index, repair));
        }
        for repair in archive.plan_index_repairs().await? {
            let index = volume_indices
                .iter()
                .position(|&index| index == usize::from(repair.sequence))
                .ok_or_else(|| {
                    EraError::IntegrityError("Embedded index repair volume not found".into())
                })?;
            index_repairs.push((index, repair));
        }
        if erasure_config.is_none() {
            if header_repairs.is_empty()
                && footer_repairs.is_empty()
                && catalog_repairs.is_empty()
                && manifest_repairs.is_empty()
                && index_repairs.is_empty()
            {
                return Err(EraError::ErasureError(
                    "Archive does not use erasure coding".into(),
                ));
            }
            verify_stats = Some(archive.verify().await?);
        }
        let session = archive.session().try_clone()?;
        let volume_key = archive.volume_key().try_clone()?;
        (
            (session, volume_key),
            archive.archive_id_bytes(),
            archive.nonce_context(),
            archive.epoch_id(),
        )
    } else {
        let keys = crate::auth::unlock_header_session_async(header.clone(), _providers).await?;
        (
            keys,
            *header.archive_id().0.as_bytes(),
            *header.salt(),
            header.epoch_id(),
        )
    };
    let keys = Arc::new((session, volume_key));

    if erasure_config.is_none() && verify_stats.as_ref().is_some_and(|stats| !stats.is_ok()) {
        return Err(EraError::IntegrityError(
            "Non-erasure archive has damage beyond its recoverable headers and catalogs".into(),
        ));
    }

    // Create backups if requested
    if options.create_backup && !options.dry_run {
        for vol_path in &volume_paths {
            let backup_path = vol_path.with_extension(
                vol_path
                    .extension()
                    .map(|e| format!("{}.bak", e.to_string_lossy()))
                    .unwrap_or_else(|| "bak".to_string()),
            );
            check_cancelled(&cancel_flag, "matrix repair backup copy")?;
            let vol_path_clone = vol_path.to_path_buf();
            let backup_path_clone = backup_path.clone();
            let created = tokio::task::spawn_blocking(move || {
                create_repair_backup(&vol_path_clone, &backup_path_clone)
            })
            .await
            .map_err(|e| EraError::Other(format!("Backup task failed: {e}")))??;
            if created {
                info!("Created backup: {}", backup_path.display());
            } else {
                info!("Backup already exists: {}", backup_path.display());
            }
            check_cancelled(&cancel_flag, "matrix repair backup copy")?;
        }
    }

    let headers_repaired = if options.dry_run {
        0
    } else {
        u64::try_from(header_repairs.len()).unwrap_or(u64::MAX)
    };
    let footers_repaired = if options.dry_run {
        0
    } else {
        u64::try_from(footer_repairs.len()).unwrap_or(u64::MAX)
    };
    let catalogs_repaired = if options.dry_run {
        0
    } else {
        u64::try_from(catalog_repairs.len()).unwrap_or(u64::MAX)
    };
    let manifests_repaired = if options.dry_run {
        0
    } else {
        u64::try_from(manifest_repairs.len()).unwrap_or(u64::MAX)
    };
    let indices_repaired = if options.dry_run {
        0
    } else {
        u64::try_from(index_repairs.len()).unwrap_or(u64::MAX)
    };

    apply_header_repairs(&header_repairs, &options, &cancel_flag).await?;
    apply_footer_repairs(&footer_repairs, &options, &cancel_flag).await?;
    for (index, repair) in catalog_repairs {
        apply_catalog_repair(&volume_paths[index], repair, &options, &cancel_flag).await?;
    }
    for (index, repair) in manifest_repairs {
        apply_manifest_repair(&volume_paths[index], repair, &options, &cancel_flag).await?;
    }
    for (index, repair) in index_repairs {
        apply_index_repair(&volume_paths[index], repair, &options, &cancel_flag).await?;
    }

    let Some(erasure_config) = erasure_config else {
        if verify_stats.as_ref().is_some_and(|stats| !stats.is_ok()) {
            return Err(EraError::IntegrityError(
                "Non-erasure archive has damage beyond its recoverable headers and catalogs".into(),
            ));
        }
        return Ok(RepairStats {
            headers_repaired,
            footers_repaired,
            catalogs_repaired,
            manifests_repaired,
            indices_repaired,
            archive_health: classify_repair_archive_health(
                expected_volumes,
                volume_count,
                missing_volume_indices,
                0,
                expected_volumes,
            ),
            ..Default::default()
        });
    };
    let total_shards = erasure_config.data_shards as usize + erasure_config.parity_shards as usize;

    info!(
        "Matrix repair: {}/{} erasure, {} volumes found, {} total shards",
        erasure_config.data_shards, erasure_config.parity_shards, volume_count, total_shards
    );

    let mut geometry = MatrixScanGeometry::new(
        header.config(),
        expected_volume_count,
        &volume_indices,
        header.config().distribution.strategy,
    )?;
    let committed_ends = authenticated_committed_ends.as_deref().map_or(
        CommittedDataEnds::Unknown { expected_volumes },
        CommittedDataEnds::Authenticated,
    );
    let minimum_required_volumes =
        minimum_volumes_for_repair(erasure_config, geometry.generation_width(), committed_ends);
    let mut stats = RepairStats {
        headers_repaired,
        footers_repaired,
        catalogs_repaired,
        manifests_repaired,
        indices_repaired,
        archive_health: classify_repair_archive_health(
            expected_volumes,
            volume_count,
            missing_volume_indices.clone(),
            0,
            minimum_required_volumes,
        ),
        ..Default::default()
    };
    let mut all_repairs: HashMap<usize, Vec<ShardRepair>> = HashMap::new(); // volume_idx -> repairs

    // Scan blocks using matrix distribution pattern
    // We need to iterate through block sequences and collect shards from each volume
    // Track offsets for each volume
    let mut volume_offsets: Vec<u64> = volume_readers.iter().map(|r| r.data_region().0).collect();

    let mut block_sequence: u64 = 0;

    let data_ends: Vec<u64> = volume_readers
        .iter()
        .map(|reader| {
            let end = crate::erasure_scan::erasure_data_end(reader);
            authenticated_committed_ends
                .as_deref()
                .and_then(|ends| ends.get(usize::from(reader.header().volume_sequence())))
                .map_or(end, |committed_end| end.min(*committed_end))
        })
        .collect();

    let header_prefix_len = erasure_config.data_shards as usize * 4;

    loop {
        match geometry.advance_to_data(&volume_offsets, &data_ends) {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) if options.continue_on_error => {
                stats.unrecoverable_blocks += 1;
                stats.errors.push(e.to_string());
                break;
            }
            Err(e) => return Err(e),
        }
        let mut shards: Vec<(usize, Bytes)> = Vec::with_capacity(total_shards);
        let mut shard_locations: Vec<(usize, usize, u64)> = Vec::new(); // (shard_idx, reader_idx, offset)
        let mut shard_prefix_info: Vec<Option<(usize, u64, Bytes)>> = vec![None; total_shards];
        let mut corrupted_indices: Vec<usize> = Vec::new();
        let mut data_lengths: Vec<Option<u32>> = vec![None; erasure_config.data_shards as usize];
        let mut max_len: usize = 0;
        let mut any_frame_seen = false;

        // Pre-pass: collect all readable prefix copies for multi-copy reconciliation.
        // We use header lengths (falling back to validated prefix steps on single-volume
        // ShardHeader corruption) so a corrupted prefix/header cannot cause drift.
        let prefix_copies = crate::erasure_scan::collect_matrix_stripe_prefixes(
            &geometry,
            &volume_readers,
            &volume_offsets,
            &data_ends,
            block_sequence,
            total_shards,
            erasure_config.data_shards as usize,
            MAX_SHARD_SIZE as u32,
        )
        .await?;
        let stripe_lengths = crate::erasure_scan::reconcile_and_validate_prefixes(
            &prefix_copies,
            erasure_config.data_shards as usize,
            MAX_SHARD_SIZE as u32,
        )?;

        // Scan all shards across volumes using matrix distribution
        for (shard_idx, prefix_slot) in shard_prefix_info.iter_mut().enumerate().take(total_shards)
        {
            let vol_idx = geometry.volume_sequence(shard_idx, block_sequence)?;

            let reader_idx_opt = geometry.reader_index(vol_idx);
            if let Some(reader_idx) = reader_idx_opt {
                let reader = &volume_readers[reader_idx];
                let shard_offset = volume_offsets[reader_idx];

                let is_data_shard = shard_idx < erasure_config.data_shards as usize;
                let authoritative_len = crate::erasure_scan::authoritative_shard_len(
                    stripe_lengths.as_deref(),
                    shard_idx,
                    erasure_config.data_shards as usize,
                );
                let parity_bound =
                    crate::erasure_scan::parity_bound_from_lengths(stripe_lengths.as_deref())
                        .unwrap_or(0);

                let Some((prefix_bytes, shard_header)) = read_matrix_shard_header(
                    reader,
                    shard_offset,
                    data_ends[reader_idx],
                    header_prefix_len,
                )
                .await
                else {
                    corrupted_indices.push(shard_idx);
                    stats.corrupted_shards_found += 1;
                    let expected_len = authoritative_len.unwrap_or(parity_bound);
                    if let Some((header_offset, _, next_offset)) =
                        crate::erasure_scan::bounded_shard_fallback(
                            shard_offset,
                            header_prefix_len,
                            expected_len,
                            data_ends[reader_idx],
                            MAX_SHARD_SIZE as u32,
                        )
                    {
                        any_frame_seen = true;
                        shard_locations.push((shard_idx, reader_idx, header_offset));
                        if is_data_shard {
                            if let Some(slot) = data_lengths.get_mut(shard_idx) {
                                *slot = authoritative_len;
                            }
                        }
                        max_len = max_len.max(expected_len as usize);
                        volume_offsets[reader_idx] = next_offset;
                    } else {
                        volume_offsets[reader_idx] = data_ends[reader_idx];
                    }
                    continue;
                };
                any_frame_seen = true;
                *prefix_slot = Some((reader_idx, shard_offset, prefix_bytes));
                let header_offset = shard_offset + header_prefix_len as u64;
                let payload_offset = header_offset + ShardHeader::SIZE as u64;

                // Compute the shard length to use for reading and offset advancement
                let shard_len: usize = if let Some(auth_len) = authoritative_len {
                    // Data shard: stripe prefix is authoritative
                    if auth_len as u64 > MAX_SHARD_SIZE {
                        return Err(EraError::ErasureError(format!(
                            "Stripe prefix length {} exceeds maximum allowed size {}",
                            auth_len, MAX_SHARD_SIZE
                        )));
                    }
                    auth_len as usize
                } else {
                    let h = &shard_header;
                    // Parity shard: use header length, sanity-bounded by max stripe length
                    if h.length == 0 || h.length as u64 > MAX_SHARD_SIZE {
                        if let Some((fb_header_offset, _, next_offset)) =
                            crate::erasure_scan::bounded_shard_fallback(
                                shard_offset,
                                header_prefix_len,
                                parity_bound,
                                data_ends[reader_idx],
                                MAX_SHARD_SIZE as u32,
                            )
                        {
                            corrupted_indices.push(shard_idx);
                            stats.corrupted_shards_found += 1;
                            shard_locations.push((shard_idx, reader_idx, fb_header_offset));
                            max_len = max_len.max(parity_bound as usize);
                            volume_offsets[reader_idx] = next_offset;
                            continue;
                        } else if parity_bound > 0 && u64::from(parity_bound) <= MAX_SHARD_SIZE {
                            corrupted_indices.push(shard_idx);
                            stats.corrupted_shards_found += 1;
                            max_len = max_len.max(parity_bound as usize);
                            volume_offsets[reader_idx] = data_ends[reader_idx];
                            continue;
                        }
                        if !options.continue_on_error {
                            return Err(EraError::ErasureError(format!(
                                "Shard length {} exceeds maximum allowed size {}",
                                h.length, MAX_SHARD_SIZE
                            )));
                        }
                        corrupted_indices.push(shard_idx);
                        stats.corrupted_shards_found += 1;
                        volume_offsets[reader_idx] = data_ends[reader_idx];
                        continue;
                    }
                    // Harden against corrupted but in-range parity length that is too small.
                    // A valid parity shard should match the padded max stripe size.
                    if parity_bound > 0 && h.length < parity_bound {
                        corrupted_indices.push(shard_idx);
                        stats.corrupted_shards_found += 1;
                        if u64::from(parity_bound) <= data_ends[reader_idx] - payload_offset {
                            shard_locations.push((shard_idx, reader_idx, header_offset));
                        }
                        max_len = max_len.max(parity_bound as usize);
                        volume_offsets[reader_idx] = payload_offset
                            .saturating_add(u64::from(parity_bound))
                            .min(data_ends[reader_idx]);
                        continue;
                    }
                    if parity_bound > 0 && h.length > parity_bound {
                        parity_bound as usize
                    } else {
                        h.length as usize
                    }
                };

                if shard_len as u64 > data_ends[reader_idx] - payload_offset {
                    corrupted_indices.push(shard_idx);
                    stats.corrupted_shards_found += 1;
                    let expected_len = authoritative_len.unwrap_or(parity_bound);
                    if expected_len > 0
                        && u64::from(expected_len) <= data_ends[reader_idx] - payload_offset
                    {
                        shard_locations.push((shard_idx, reader_idx, header_offset));
                        max_len = max_len.max(expected_len as usize);
                        volume_offsets[reader_idx] =
                            payload_offset.saturating_add(u64::from(expected_len));
                    } else {
                        volume_offsets[reader_idx] = data_ends[reader_idx];
                    }
                    continue;
                }

                if is_data_shard {
                    if let Some(slot) = data_lengths.get_mut(shard_idx) {
                        *slot = authoritative_len.or(Some(shard_header.length));
                    }
                }
                if shard_len > max_len {
                    max_len = shard_len;
                }

                match reader.read_raw(payload_offset, shard_len).await {
                    Ok(shard_data) if shard_data.len() == shard_len => {
                        // When using authoritative prefix length for data shards,
                        // bypass ShardHeader.verify (which checks data.len() == header.length)
                        // since the header length field may be corrupted
                        let crc_valid = if authoritative_len.is_some() {
                            compute_shard_crc(&shard_data) == shard_header.crc
                        } else {
                            shard_header.verify(&shard_data)
                        };
                        let header_len_corrupted = authoritative_len
                            .is_some_and(|auth_len| shard_header.length != auth_len);
                        if crc_valid && !header_len_corrupted {
                            shards.push((shard_idx, shard_data));
                            shard_locations.push((
                                shard_idx,
                                reader_idx,
                                shard_offset + header_prefix_len as u64,
                            ));
                        } else {
                            corrupted_indices.push(shard_idx);
                            shard_locations.push((
                                shard_idx,
                                reader_idx,
                                shard_offset + header_prefix_len as u64,
                            ));
                            stats.corrupted_shards_found += 1;
                        }
                    }
                    Ok(_) | Err(_) => {
                        corrupted_indices.push(shard_idx);
                        stats.corrupted_shards_found += 1;
                        if shard_len as u64 <= data_ends[reader_idx] - payload_offset {
                            shard_locations.push((shard_idx, reader_idx, header_offset));
                        }
                    }
                }

                volume_offsets[reader_idx] = payload_offset + shard_len as u64;
            } else {
                corrupted_indices.push(shard_idx);
                stats.corrupted_shards_found += 1;
            }
        }

        crate::erasure_scan::normalize_data_lengths(
            &mut data_lengths,
            stripe_lengths.as_deref(),
            &mut max_len,
        )?;
        let auth_prefix = encode_authoritative_stripe_prefix(&data_lengths);
        let stripe_had_corrupt_shards = !corrupted_indices.is_empty();

        if !any_frame_seen {
            let error = EraError::ErasureError(format!(
                "No readable shard frames for stripe {block_sequence}"
            ));
            if !options.continue_on_error {
                return Err(error);
            }
            stats.unrecoverable_blocks += 1;
            stats.errors.push(error.to_string());
            break;
        }

        stats.blocks_scanned += 1;

        if !corrupted_indices.is_empty() {
            stats.blocks_with_corruption += 1;

            let min_shards = erasure_config.data_shards as usize;
            if shards.len() < min_shards {
                stats.unrecoverable_blocks += 1;
                let msg = format!(
                    "Block {}: only {}/{} shards intact, need {} for recovery",
                    block_sequence,
                    shards.len(),
                    total_shards,
                    min_shards
                );
                warn!("{}", msg);
                stats.errors.push(msg);

                if !options.continue_on_error {
                    return Err(EraError::ErasureError(format!(
                        "Block {} is unrecoverable",
                        block_sequence
                    )));
                }
            } else {
                let shard_size = crate::erasure_scan::even_aligned_shard_size(max_len);

                match repair_shards_rs(
                    &shards,
                    &corrupted_indices,
                    &data_lengths,
                    &erasure_config,
                    shard_size,
                    Arc::clone(&cancel_flag),
                )
                .await
                {
                    Ok(repaired_shards) => {
                        let data_blocks = (0..min_shards)
                            .map(|shard_idx| {
                                let ciphertext = shards
                                    .iter()
                                    .chain(&repaired_shards)
                                    .find_map(|(idx, data)| {
                                        (*idx == shard_idx).then_some(data.clone())
                                    })
                                    .ok_or_else(|| {
                                        EraError::ErasureError(format!(
                                            "Missing reconstructed data shard {shard_idx}"
                                        ))
                                    })?;
                                let block_id = BlockId::new(
                                    block_sequence * u64::from(erasure_config.data_shards)
                                        + shard_idx as u64,
                                );
                                let sequence =
                                    geometry.volume_sequence(shard_idx, block_sequence)?;
                                let sequence = u32::try_from(sequence).map_err(|_| {
                                    EraError::InvalidFormat("Volume sequence exceeds u32".into())
                                })?;
                                Ok((block_id, sequence, ciphertext))
                            })
                            .collect::<Result<Vec<_>>>()?;
                        let keys = Arc::clone(&keys);
                        let authentication = verify_reconstructed_data_shards_aead(
                            keys,
                            archive_id,
                            salt,
                            epoch,
                            data_blocks,
                        )
                        .await;
                        if let Err(error) = authentication {
                            let message = format!("Stripe {block_sequence}: reconstructed data failed authentication: {error}");
                            if !options.continue_on_error {
                                return Err(EraError::IntegrityError(message));
                            }
                            stats.unrecoverable_blocks += 1;
                            stats.errors.push(message);
                            block_sequence += 1;
                            continue;
                        }
                        for (shard_idx, shard_data) in repaired_shards {
                            if let Some(&(_, reader_idx, offset)) =
                                shard_locations.iter().find(|(idx, _, _)| *idx == shard_idx)
                            {
                                let within_end = offset
                                    .checked_add(ShardHeader::SIZE as u64)
                                    .and_then(|e| e.checked_add(shard_data.len() as u64))
                                    .is_some_and(|e| e <= data_ends[reader_idx]);
                                if !within_end {
                                    stats.unrecoverable_blocks += 1;
                                    let msg = format!(
                                        "Block {}: reconstructed shard {} for volume reader {} exceeds committed data end",
                                        block_sequence, shard_idx, reader_idx
                                    );
                                    warn!("{}", msg);
                                    if !options.continue_on_error {
                                        return Err(EraError::ErasureError(msg));
                                    }
                                    stats.errors.push(msg);
                                    continue;
                                }
                                all_repairs
                                    .entry(reader_idx)
                                    .or_default()
                                    .push(ShardRepair {
                                        offset,
                                        shard_idx,
                                        data: Some(shard_data),
                                        prefix_offset: offset.checked_sub(header_prefix_len as u64),
                                        prefix: auth_prefix.clone(),
                                    });
                                if !options.dry_run {
                                    stats.shards_repaired += 1;
                                }
                            } else {
                                let vol_seq =
                                    geometry.volume_sequence(shard_idx, block_sequence)?;
                                if geometry.reader_index(vol_seq).is_some() {
                                    stats.unrecoverable_blocks += 1;
                                    let msg = format!(
                                        "Block {}: reconstructed shard {} for present volume {} lacks a valid repair slot",
                                        block_sequence, shard_idx, vol_seq
                                    );
                                    warn!("{}", msg);
                                    stats.errors.push(msg);
                                    if !options.continue_on_error {
                                        return Err(EraError::ErasureError(format!(
                                            "Block {} shard {} has no valid repair offset",
                                            block_sequence, shard_idx
                                        )));
                                    }
                                }
                            }
                        }
                        info!(
                            "Block {}: recovered {} shards",
                            block_sequence,
                            corrupted_indices.len()
                        );
                    }
                    Err(e) => {
                        if cancel_flag.load(Ordering::Relaxed)
                            || !options.continue_on_error
                            || matches!(e, EraError::Other(ref msg) if msg.starts_with("Operation cancelled during "))
                        {
                            return Err(e);
                        }
                        stats.unrecoverable_blocks += 1;
                        let msg =
                            format!("Block {}: RS reconstruction failed: {}", block_sequence, e);
                        warn!("{}", msg);
                        stats.errors.push(msg);
                    }
                }
            }
        }

        if let Some(ref expected_prefix) = auth_prefix {
            let mut prefix_damaged_any = false;
            for (shard_idx, prefix_slot) in shard_prefix_info.iter().enumerate() {
                if corrupted_indices.contains(&shard_idx) {
                    continue;
                }
                if let Some((reader_idx, p_off, actual_prefix)) = prefix_slot {
                    if actual_prefix != expected_prefix
                        && p_off
                            .checked_add(expected_prefix.len() as u64)
                            .is_some_and(|end| end <= data_ends[*reader_idx])
                    {
                        prefix_damaged_any = true;
                        stats.corrupted_shards_found += 1;
                        all_repairs
                            .entry(*reader_idx)
                            .or_default()
                            .push(ShardRepair {
                                offset: *p_off,
                                shard_idx,
                                data: None,
                                prefix_offset: Some(*p_off),
                                prefix: Some(expected_prefix.clone()),
                            });
                        if !options.dry_run {
                            stats.shards_repaired += 1;
                        }
                    }
                }
            }
            if prefix_damaged_any && !stripe_had_corrupt_shards {
                stats.blocks_with_corruption += 1;
            }
        }

        block_sequence += 1;
    }

    // Apply repairs to each volume
    if !options.dry_run && !all_repairs.is_empty() {
        for (vol_idx, repairs) in all_repairs {
            if !repairs.is_empty() {
                info!("Applying {} repairs to volume {}", repairs.len(), vol_idx);
                apply_repairs(&volume_paths[vol_idx], repairs).await?;
            }
        }
    } else if options.dry_run {
        let total_repairs: usize = all_repairs.values().map(|r| r.len()).sum();
        info!(
            "Dry run: would repair {} shards across {} volumes",
            total_repairs,
            all_repairs.len()
        );
    }

    stats.archive_health = classify_repair_archive_health(
        expected_volumes,
        volume_count,
        missing_volume_indices,
        stats.unrecoverable_blocks,
        minimum_required_volumes,
    );

    info!(
        "Matrix repair complete: {} blocks, {} corrupted, {} repaired, {} unrecoverable",
        stats.blocks_scanned,
        stats.blocks_with_corruption,
        stats.shards_repaired,
        stats.unrecoverable_blocks
    );

    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[tokio::test]
    async fn test_repair_shards_rs_respects_cancellation() {
        let cancel_flag = Arc::new(AtomicBool::new(true));
        let result = repair_shards_rs(
            &[],
            &[],
            &[],
            &ErasureCodeConfig::new(2, 1),
            16,
            cancel_flag,
        )
        .await;

        assert!(
            result.is_err(),
            "cancelled repair must return explicit error"
        );
        let msg = result.unwrap_err().to_string().to_lowercase();
        assert!(
            msg.contains("cancel"),
            "expected cancellation error message, got: {msg}"
        );
    }

    #[tokio::test]
    async fn test_repair_shards_rs_respects_inflight_cancellation() {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (proceed_tx, proceed_rx) = mpsc::channel();
        cancel_test_hook::install(cancel_test_hook::Hook {
            entered_tx,
            proceed_rx,
        });

        let cancel_flag = Arc::new(AtomicBool::new(false));
        let cancel_for_task = Arc::clone(&cancel_flag);
        let task = tokio::spawn(async move {
            repair_shards_rs(
                &[
                    (0, Bytes::from(vec![1u8; 8])),
                    (1, Bytes::from(vec![2u8; 8])),
                ],
                &[2],
                &[Some(8), Some(8)],
                &ErasureCodeConfig::new(2, 1),
                8,
                cancel_for_task,
            )
            .await
        });

        tokio::task::spawn_blocking(move || {
            entered_rx.recv_timeout(std::time::Duration::from_secs(2))
        })
        .await
        .expect("join while waiting for blocking hook")
        .expect("spawn_blocking closure should enter before cancellation");
        cancel_flag.store(true, Ordering::Relaxed);
        proceed_tx
            .send(())
            .expect("should release blocking closure hook");

        let result = task.await.expect("join should succeed");
        cancel_test_hook::clear();

        assert!(
            result.is_err(),
            "in-flight cancelled repair must return explicit error"
        );
        let msg = result.unwrap_err().to_string().to_lowercase();
        assert!(
            msg.contains("cancel"),
            "expected cancellation error message, got: {msg}"
        );
    }

    #[test]
    fn test_repair_stats_fully_repaired() {
        let mut stats = RepairStats::default();
        assert!(stats.fully_repaired());

        stats.corrupted_shards_found = 2;
        stats.shards_repaired = 2;
        assert!(stats.fully_repaired());

        stats.unrecoverable_blocks = 1;
        assert!(!stats.fully_repaired());
    }

    #[test]
    fn test_repair_options_default() {
        let opts = RepairOptions::default();
        assert!(opts.create_backup);
        assert!(!opts.dry_run);
        assert!(opts.continue_on_error);
    }

    #[test]
    fn test_minimum_volumes_for_repair() {
        assert_eq!(
            minimum_volumes_for_repair(
                ErasureCodeConfig::new(4, 2),
                3,
                CommittedDataEnds::Unknown {
                    expected_volumes: 3,
                },
            ),
            2
        );
        assert_eq!(
            minimum_volumes_for_repair(
                ErasureCodeConfig::new(5, 1),
                3,
                CommittedDataEnds::Unknown {
                    expected_volumes: 3,
                },
            ),
            3
        );
        assert_eq!(
            minimum_volumes_for_repair(
                ErasureCodeConfig::new(4, 2),
                6,
                CommittedDataEnds::Unknown {
                    expected_volumes: 6,
                },
            ),
            4
        );
        assert_eq!(
            minimum_volumes_for_repair(
                ErasureCodeConfig::new(4, 2),
                2,
                CommittedDataEnds::Unknown {
                    expected_volumes: 2,
                },
            ),
            2
        );
        assert_eq!(
            minimum_volumes_for_repair(
                ErasureCodeConfig::new(4, 2),
                1,
                CommittedDataEnds::Unknown {
                    expected_volumes: 1,
                },
            ),
            1
        );
    }

    #[test]
    fn test_minimum_volumes_for_repair_uses_generation_width() {
        assert_eq!(
            minimum_volumes_for_repair(
                ErasureCodeConfig::new(4, 2),
                3,
                CommittedDataEnds::Unknown {
                    expected_volumes: 9,
                },
            ),
            6,
            "three narrow generations need two surviving volumes each"
        );
        assert_eq!(
            minimum_volumes_for_repair(
                ErasureCodeConfig::new(4, 2),
                3,
                CommittedDataEnds::Unknown {
                    expected_volumes: 4,
                },
            ),
            3,
            "a short final generation is capped by its actual width"
        );
    }

    #[tokio::test]
    async fn test_apply_repairs_writes_verifies_on_blocking_pool() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let volume_path = temp_dir.path().join("shard_repair.era");
        let payload = Bytes::from_static(b"reconstructed-erasure-shard-data");
        let shard_offset = 64u64;
        let total_len = shard_offset as usize + ShardHeader::SIZE + payload.len();
        std::fs::write(&volume_path, vec![0u8; total_len]).unwrap();

        apply_repairs(
            &volume_path,
            vec![ShardRepair {
                offset: shard_offset,
                shard_idx: 2,
                data: Some(payload.clone()),
                prefix_offset: None,
                prefix: None,
            }],
        )
        .await
        .expect("async apply_repairs should succeed via spawn_blocking");

        let disk = std::fs::read(&volume_path).unwrap();
        let header = ShardHeader::from_bytes(&disk[shard_offset as usize..]).unwrap();
        let written = &disk[shard_offset as usize + ShardHeader::SIZE..];
        assert_eq!(header.length as usize, payload.len());
        assert!(header.verify(written));
        assert_eq!(written, payload.as_ref());
    }

    #[tokio::test]
    async fn test_read_and_verify_shard_checks_crc() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let backend = LocalStorageBackend::new(temp_dir.path());
        let file_name = Path::new("shard_check.era");

        let header = era_volume::SuperHeader::new(
            era_common::ArchiveId::new(),
            vec![era_volume::RecipientSlot::new(
                era_volume::RecipientType::Argon2idPassword,
                Some([0x12; 8]),
                vec![0xAB; 16],
                vec![0xCD; 48],
            )],
            era_common::ArchiveConfig::default(),
            [0x22; 16],
            era_volume::EncryptedVolumeKey::new(
                era_volume::KeyWrapAlgorithm::XChaCha20Poly1305,
                [0x33; 24],
                vec![0x44; 48],
            ),
            era_volume::AccessPolicy::AnyOfN,
        )
        .unwrap();

        let shard_payload = b"shard-payload";
        let shard_crc = compute_shard_crc(shard_payload);
        let shard_hdr = ShardHeader::new(shard_payload.len() as u32, shard_crc);
        let mut block_payload = vec![0xAA, 0xBB, 0xCC, 0xDD];
        block_payload.extend_from_slice(&shard_hdr.to_bytes());
        block_payload.extend_from_slice(shard_payload);

        let block = era_common::EncryptedMacroBlock {
            block_id: BlockId::new(0),
            data: Bytes::from(block_payload.clone()),
            original_size: block_payload.len() as u32,
            compressed_size: block_payload.len() as u32,
            chunk_count: 1,
        };

        let mut writer = era_volume::VolumeWriter::create(&backend, file_name, header)
            .await
            .unwrap();
        let loc = writer
            .write_canonical_block(&block, BlockType::Data)
            .await
            .unwrap();
        writer.finalize().await.unwrap();

        let shard_offset = loc.physical_offset + era_common::BlockHeader::SIZE as u64;
        let reader = VolumeReader::open(&backend, file_name).await.unwrap();
        let (data, parsed_hdr, corrupted) = read_and_verify_shard(&reader, shard_offset, 4)
            .await
            .unwrap()
            .expect("shard header should parse");
        assert!(!corrupted);
        assert_eq!(parsed_hdr.length as usize, shard_payload.len());
        assert_eq!(data.as_ref(), shard_payload);

        // Corrupt a payload byte and re-verify.
        let volume_path = temp_dir.path().join(file_name);
        let corrupt_pos = shard_offset + 4 + ShardHeader::SIZE as u64;
        let mut raw = std::fs::read(&volume_path).unwrap();
        raw[corrupt_pos as usize] ^= 0xFF;
        std::fs::write(&volume_path, raw).unwrap();

        let reader2 = VolumeReader::open(&backend, file_name).await.unwrap();
        let (_, _, corrupted2) = read_and_verify_shard(&reader2, shard_offset, 4)
            .await
            .unwrap()
            .expect("corrupted shard still parses header");
        assert!(corrupted2);
    }
}
