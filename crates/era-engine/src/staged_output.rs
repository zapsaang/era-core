//! Staged archive volume allocation, rollback-safe atomic replacement, and tail cleanup.

use crate::writer::collect_archive_volume_paths;
use era_common::{EraError, Result};
use rand::RngCore;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use tracing::warn;

fn parent_dir_or_dot(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn canonicalize_path_with_parent(path: &Path) -> Result<PathBuf> {
    let parent = parent_dir_or_dot(path);
    let canonical_parent = parent.canonicalize().map_err(EraError::Io)?;
    let Some(file_name) = path.file_name() else {
        return Err(EraError::InvalidConfig(
            "archive volume path has no file name".into(),
        ));
    };
    Ok(canonical_parent.join(file_name))
}

fn ensure_non_symlink_regular_or_absent(path: &Path, label: &str) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(EraError::Security(format!(
            "Refusing symlink {label} path: {}",
            path.display()
        ))),
        Ok(meta) if !meta.file_type().is_file() => Err(EraError::InvalidConfig(format!(
            "Existing {label} path is not a regular file: {}",
            path.display()
        ))),
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(EraError::Io(err)),
    }
}

fn unique_token() -> u64 {
    let mut bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    u64::from_le_bytes(bytes)
}

/// Allocate a unique same-directory staging archive base path (ending in `.era`)
/// using OS CSPRNG entropy so temporary volumes reside on the same filesystem as
/// `target_output` for atomic replacement.
pub fn make_staged_archive_path(target_output: &Path, tag: &str) -> Result<PathBuf> {
    let parent = parent_dir_or_dot(target_output);
    std::fs::create_dir_all(parent).map_err(EraError::Io)?;
    let vol0 = era_volume::volume_path(target_output, 0);
    let vol0_name = vol0
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| EraError::InvalidConfig("invalid archive output path".into()))?;
    let sanitized_stem = vol0_name.strip_suffix(".era").unwrap_or(vol0_name);
    let pid = std::process::id();

    for _ in 0..32 {
        let token = unique_token();
        let candidate = parent.join(format!(
            ".{sanitized_stem}.era-{tag}.{pid}.{token:016x}.era"
        ));
        let vol0_candidate = era_volume::volume_path(&candidate, 0);
        if std::fs::symlink_metadata(&candidate).is_err()
            && std::fs::symlink_metadata(&vol0_candidate).is_err()
        {
            return Ok(candidate);
        }
    }

    Err(EraError::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "failed to allocate unique staging archive path",
    )))
}

/// Remove regular non-symlink volume files belonging to a staged archive base path.
pub fn cleanup_staged_archive_files(staging_base: &Path) {
    for candidate in collect_archive_volume_paths(staging_base, Some(16)) {
        if let Ok(meta) = std::fs::symlink_metadata(&candidate) {
            if !meta.file_type().is_symlink() && meta.file_type().is_file() {
                if let Err(err) = std::fs::remove_file(&candidate) {
                    if err.kind() != std::io::ErrorKind::NotFound {
                        warn!(
                            "Failed to clean up staged volume {}: {}",
                            candidate.display(),
                            err
                        );
                    }
                }
            }
        }
    }
}

fn cleanup_backup_paths(backups: &mut [(PathBuf, PathBuf, bool)]) {
    for (dst, bak, moved) in backups.iter() {
        if *moved {
            let _ = std::fs::rename(bak, dst);
        } else {
            let _ = std::fs::remove_file(bak);
        }
    }
}

fn cleanup_remaining_backups(
    backups: &[(PathBuf, PathBuf, bool)],
    preserve_backups: &HashSet<PathBuf>,
) {
    for (dst, bak, moved) in backups {
        if preserve_backups.contains(bak) {
            continue;
        }
        if std::fs::symlink_metadata(bak).is_ok() {
            if *moved {
                let _ = std::fs::rename(bak, dst);
            } else {
                let _ = std::fs::remove_file(bak);
            }
        }
    }
}

fn remove_stale_volume_path(stale: &Path) -> Result<()> {
    match std::fs::symlink_metadata(stale) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_file() => {
            if let Err(err) = std::fs::remove_file(stale) {
                if err.kind() != std::io::ErrorKind::NotFound {
                    return Err(EraError::Io(err));
                }
            }
            Ok(())
        }
        Ok(meta) if meta.file_type().is_symlink() => Err(EraError::Security(format!(
            "Refusing to delete symlink while cleaning stale volume {}",
            stale.display()
        ))),
        Ok(_) => Err(EraError::InvalidConfig(format!(
            "Refusing to delete non-regular stale volume {}",
            stale.display()
        ))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(EraError::Io(err)),
    }
}

fn collect_staged_volumes(staging_base: &Path) -> Result<Vec<PathBuf>> {
    let mut staged = Vec::new();
    for seq in 0..=u16::MAX {
        let vol_path = era_volume::volume_path(staging_base, seq);
        match std::fs::symlink_metadata(&vol_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(EraError::Security(format!(
                    "Refusing symlink in staged volume path: {}",
                    vol_path.display()
                )));
            }
            Ok(meta) if !meta.file_type().is_file() => {
                return Err(EraError::InvalidConfig(format!(
                    "Staged volume path is not a regular file: {}",
                    vol_path.display()
                )));
            }
            Ok(_) => staged.push(vol_path),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => return Err(EraError::Io(err)),
        }
    }
    if staged.is_empty() {
        return Err(EraError::InvalidConfig(
            "No staged archive volumes produced".into(),
        ));
    }
    Ok(staged)
}

#[cfg(unix)]
fn sync_parent_dir(dir: &Path) {
    if let Ok(handle) = std::fs::File::open(dir) {
        let _ = handle.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_parent_dir(_dir: &Path) {}

/// Atomically swap all staged volumes onto `target_base`, rolling back on any
/// error and deleting stale trailing `.NNN` volumes that exceed the new count.
pub fn commit_staged_archive_volumes(
    staging_base: &Path,
    target_base: &Path,
    preexisting_targets: &HashSet<PathBuf>,
) -> Result<()> {
    let staged_paths = match collect_staged_volumes(staging_base) {
        Ok(paths) => paths,
        Err(err) => {
            cleanup_staged_archive_files(staging_base);
            return Err(err);
        }
    };

    let parent = parent_dir_or_dot(target_base);
    let canonical_parent = match parent.canonicalize() {
        Ok(p) => p,
        Err(err) => {
            cleanup_staged_archive_files(staging_base);
            return Err(EraError::Io(err));
        }
    };
    let Some(target_file_name) = target_base.file_name() else {
        cleanup_staged_archive_files(staging_base);
        return Err(EraError::InvalidConfig(
            "target archive path has no file name".into(),
        ));
    };
    let canonical_target_base = canonical_parent.join(target_file_name);

    let new_count = staged_paths.len();
    let target_paths: Vec<PathBuf> = (0..new_count)
        .filter_map(|i| u16::try_from(i).ok())
        .map(|seq| era_volume::volume_path(&canonical_target_base, seq))
        .collect();
    if target_paths.len() != new_count {
        cleanup_staged_archive_files(staging_base);
        return Err(EraError::InvalidConfig(
            "staged archive exceeds u16 volume limit".into(),
        ));
    }

    let mut known_existing = HashSet::new();
    for path in preexisting_targets {
        let canonical = match canonicalize_path_with_parent(path) {
            Ok(p) => p,
            Err(err) => {
                cleanup_staged_archive_files(staging_base);
                return Err(err);
            }
        };
        known_existing.insert(canonical);
    }
    for path in collect_archive_volume_paths(&canonical_target_base, Some(new_count.max(16))) {
        if std::fs::symlink_metadata(&path).is_ok() {
            known_existing.insert(path);
        }
    }

    // Re-verify symlinks and file types on all destinations and stale tail paths before mutating.
    for path in target_paths.iter().chain(known_existing.iter()) {
        if let Err(err) = ensure_non_symlink_regular_or_absent(path, "archive volume") {
            cleanup_staged_archive_files(staging_base);
            return Err(err);
        }
    }

    let token = unique_token();
    let pid = std::process::id();
    let mut backups: Vec<(PathBuf, PathBuf, bool)> = Vec::new();
    let mut dst_backup_map: Vec<Option<PathBuf>> = vec![None; new_count];

    for (idx, dst) in target_paths.iter().enumerate() {
        let existed = match std::fs::symlink_metadata(dst) {
            Ok(_) => true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => {
                cleanup_backup_paths(&mut backups);
                cleanup_staged_archive_files(staging_base);
                return Err(EraError::Io(err));
            }
        };
        if !existed {
            continue;
        }
        let Some(dst_name) = dst.file_name().and_then(|n| n.to_str()) else {
            cleanup_backup_paths(&mut backups);
            cleanup_staged_archive_files(staging_base);
            return Err(EraError::InvalidConfig("invalid target volume name".into()));
        };
        let bak_path =
            canonical_parent.join(format!(".{dst_name}.era-bak.{pid}.{token:016x}.{idx}"));
        let moved = match std::fs::hard_link(dst, &bak_path) {
            Ok(()) => false,
            Err(_) => {
                if let Err(err) = std::fs::rename(dst, &bak_path) {
                    cleanup_backup_paths(&mut backups);
                    cleanup_staged_archive_files(staging_base);
                    return Err(EraError::Io(err));
                }
                true
            }
        };
        dst_backup_map[idx] = Some(bak_path.clone());
        backups.push((dst.clone(), bak_path, moved));
    }

    let mut replaced_indices: Vec<usize> = Vec::with_capacity(new_count);
    for idx in 0..new_count {
        if let Err(err) = std::fs::rename(&staged_paths[idx], &target_paths[idx]) {
            // Roll back already-swapped volumes first, preserving any backup whose restore fails.
            let mut preserve_backups: HashSet<PathBuf> = HashSet::new();
            for &rev_idx in replaced_indices.iter().rev() {
                if let Some(bak) = &dst_backup_map[rev_idx] {
                    if let Err(restore_err) = std::fs::rename(bak, &target_paths[rev_idx]) {
                        warn!(
                            "Failed to restore rollback backup {} -> {}: {}; preserving backup file",
                            bak.display(),
                            target_paths[rev_idx].display(),
                            restore_err
                        );
                        preserve_backups.insert(bak.clone());
                    }
                } else {
                    let _ = std::fs::remove_file(&target_paths[rev_idx]);
                }
            }
            // Restore or remove remaining unswapped backups.
            cleanup_remaining_backups(&backups, &preserve_backups);
            cleanup_staged_archive_files(staging_base);
            return Err(EraError::Io(err));
        }
        replaced_indices.push(idx);
    }

    // Remove temporary backups now that all new volumes are safely in place.
    for (_, bak, _) in backups {
        if let Err(err) = std::fs::remove_file(&bak) {
            if err.kind() != std::io::ErrorKind::NotFound {
                warn!(
                    "Failed to remove rollback backup {}: {}",
                    bak.display(),
                    err
                );
            }
        }
    }

    sync_parent_dir(&canonical_parent);

    let new_target_set: HashSet<PathBuf> = target_paths.into_iter().collect();
    for stale in known_existing {
        if new_target_set.contains(&stale) {
            continue;
        }
        remove_stale_volume_path(&stale)?;
    }

    sync_parent_dir(&canonical_parent);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn commit_staged_swaps_cleans_tail_and_preserves_rollback_backup_invariants() {
        let temp = TempDir::new().unwrap();
        let target = temp.path().join("arc.era");
        let t0 = era_volume::volume_path(&target, 0);
        let t1 = era_volume::volume_path(&target, 1);
        let t2 = era_volume::volume_path(&target, 2);
        std::fs::write(&t0, b"old0").unwrap();
        std::fs::write(&t1, b"old1").unwrap();
        std::fs::write(&t2, b"old2").unwrap();

        let preexisting = collect_archive_volume_paths(&target, Some(3));
        let staged = make_staged_archive_path(&target, "test").unwrap();
        std::fs::write(era_volume::volume_path(&staged, 0), b"new0").unwrap();

        commit_staged_archive_volumes(&staged, &target, &preexisting).unwrap();
        assert_eq!(std::fs::read(&t0).unwrap(), b"new0");
        assert!(!t1.exists(), "stale tail .001 must be removed");
        assert!(!t2.exists(), "stale tail .002 must be removed");
        assert!(!staged.exists(), "staged vol 0 must have been renamed");
    }

    #[cfg(unix)]
    #[test]
    fn commit_staged_refuses_symlink_target_without_mutating_victim() {
        use std::os::unix::fs::symlink;

        let temp = TempDir::new().unwrap();
        let victim = temp.path().join("victim.bin");
        std::fs::write(&victim, b"keep-me").unwrap();
        let target = temp.path().join("arc.era");
        let tail_link = era_volume::volume_path(&target, 1);
        symlink(&victim, &tail_link).unwrap();

        let preexisting = collect_archive_volume_paths(&target, Some(2));
        let staged = make_staged_archive_path(&target, "sym").unwrap();
        std::fs::write(era_volume::volume_path(&staged, 0), b"new0").unwrap();

        let err = commit_staged_archive_volumes(&staged, &target, &preexisting)
            .expect_err("symlink tail volume must be rejected");
        assert!(matches!(err, EraError::Security(_)), "got {err:?}");
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep-me");
        assert!(!target.exists());
        assert!(!staged.exists(), "staged files must be cleaned on refusal");
    }

    #[test]
    fn r2_f05_cleanup_remaining_backups_preserves_failed_restores() {
        let temp = TempDir::new().unwrap();
        let dst_failed = temp.path().join("arc.era");
        let bak_failed = temp.path().join(".arc.era.bak.0");
        let dst_ok = temp.path().join("arc.era.001");
        let bak_ok = temp.path().join(".arc.era.001.bak.1");

        std::fs::write(&bak_failed, b"preserve-me").unwrap();
        std::fs::write(&bak_ok, b"remove-me").unwrap();

        let backups = vec![
            (dst_failed, bak_failed.clone(), false),
            (dst_ok, bak_ok.clone(), false),
        ];
        let mut preserve = HashSet::new();
        preserve.insert(bak_failed.clone());

        cleanup_remaining_backups(&backups, &preserve);

        assert!(
            bak_failed.exists(),
            "R2-F05: backup whose restore failed must NEVER be deleted"
        );
        assert_eq!(std::fs::read(&bak_failed).unwrap(), b"preserve-me");
        assert!(!bak_ok.exists(), "clean backup must be removed");
    }

    #[test]
    fn r2_f05_remove_stale_volume_path_rejects_non_regular_and_propagates_io_errors() {
        let temp = TempDir::new().unwrap();

        let missing = temp.path().join("missing.era.009");
        remove_stale_volume_path(&missing).expect("NotFound stale path must be a no-op");

        let dir_trap = temp.path().join("dir_trap.era.002");
        std::fs::create_dir(&dir_trap).unwrap();
        let dir_err = remove_stale_volume_path(&dir_trap)
            .expect_err("directory at stale volume path must fail");
        assert!(matches!(dir_err, EraError::InvalidConfig(_)), "{dir_err:?}");

        let blocker = temp.path().join("blocker");
        std::fs::write(&blocker, b"file").unwrap();
        let io_err = remove_stale_volume_path(&blocker.join("child.era"))
            .expect_err("non-NotFound I/O error (ENOTDIR) must propagate");
        assert!(matches!(io_err, EraError::Io(_)), "{io_err:?}");
    }

    #[cfg(unix)]
    #[test]
    fn r5_m25_commit_staged_normalizes_relative_and_symlink_preexisting_targets() {
        use std::os::unix::fs::symlink;

        let temp = TempDir::new().unwrap();
        let real_dir = temp.path().join("real_dir");
        std::fs::create_dir(&real_dir).unwrap();
        let link_dir = temp.path().join("link_dir");
        symlink(&real_dir, &link_dir).unwrap();

        // Preexisting target path uses symlink parent `link_dir/arc.era` (non-canonical!),
        // while committing onto `link_dir/arc.era`.
        let symlinked_target = link_dir.join("arc.era");
        let canonical_vol0 = real_dir.join("arc.era");
        let stale_vol1 = link_dir.join("arc.era.001");
        std::fs::write(&canonical_vol0, b"old0").unwrap();
        std::fs::write(&stale_vol1, b"old1").unwrap();

        let mut preexisting = HashSet::new();
        preexisting.insert(symlinked_target.clone());
        preexisting.insert(stale_vol1.clone());

        let staged = make_staged_archive_path(&symlinked_target, "m25").unwrap();
        std::fs::write(era_volume::volume_path(&staged, 0), b"new0").unwrap();

        commit_staged_archive_volumes(&staged, &symlinked_target, &preexisting).unwrap();

        assert!(
            canonical_vol0.exists(),
            "R5-M25: newly committed Vol 0 must NOT be deleted when preexisting_targets contains uncanonical parent path"
        );
        assert_eq!(std::fs::read(&canonical_vol0).unwrap(), b"new0");
        assert!(
            !stale_vol1.exists(),
            "stale tail .001 must still be removed"
        );
    }
}
