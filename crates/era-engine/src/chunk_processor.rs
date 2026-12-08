//! Chunk processing utilities for extraction and verification.
//!
//! This module provides shared logic for processing chunks during extraction
//! and verification across standard and erasure-coded paths.

use bytes::Bytes;
use era_common::{ChunkHash, ChunkVec, EraError, Result};
use era_packing::unpack_file;
#[cfg(unix)]
use rustix::fs::{AtFlags, Mode, OFlags};
use std::collections::{HashMap, VecDeque};
#[cfg(unix)]
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use tracing::{debug, warn};

/// Maximum number of multi-chunk output files kept open simultaneously during extraction.
const MAX_OPEN_EXTRACTION_FILES: usize = 64;

static OVERWRITE_BACKUP_SEQ: AtomicU64 = AtomicU64::new(0);
#[cfg(unix)]
static EXTRACTION_IDENTITY_SEQ: AtomicU64 = AtomicU64::new(0);
#[cfg(unix)]
static EXTRACTION_STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
static LAST_DROP_USED_SPAWN_BLOCKING: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
use std::sync::atomic::AtomicBool;

#[derive(Clone)]
struct IdentityLinkRecord {
    link_path: PathBuf,
    #[cfg(unix)]
    rel_parent: PathBuf,
    #[cfg(unix)]
    identity_name: OsString,
}

#[derive(Clone)]
pub(crate) struct OverwrittenBackupRecord {
    original_path: PathBuf,
    backup_path: PathBuf,
    #[cfg(unix)]
    rel_parent: PathBuf,
    #[cfg(unix)]
    file_name: OsString,
    #[cfg(unix)]
    backup_name: OsString,
}

struct LazyMultiChunkState {
    output_path: PathBuf,
    #[cfg(unix)]
    rel_parent: PathBuf,
    #[cfg(unix)]
    file_name: OsString,
    expected_size: u64,
    reserved_remaining: u64,
    chunks_written: Vec<bool>,
    total_chunks: usize,
    written_count: usize,
    initialized: bool,
    #[cfg(unix)]
    initial_file_id: Option<(u64, u64)>,
    /// Hardlink to the originally created inode. Keeping this link alive prevents the
    /// inode number from being reused if the output path is unlinked and recreated while
    /// the writable handle is evicted, so `(dev, ino)` comparisons remain meaningful.
    #[cfg(unix)]
    identity_link: Option<PathBuf>,
    #[cfg(unix)]
    identity_name: Option<OsString>,
}

/// Context for chunk-based extraction
/// Maintains the state needed to route chunks to their target files
pub struct ExtractionContext {
    /// Single-chunk pending: hash -> list of (file_idx, output_path)
    pub single_chunk_pending: HashMap<ChunkHash, Vec<(usize, PathBuf)>>,
    /// Chunk to files mapping: hash -> list of (file_idx, chunk_idx, offset)
    pub chunk_to_files: HashMap<ChunkHash, Vec<(usize, usize, u64)>>,
    /// Packed chunk mapping: hash -> list of (file_idx, file_index_in_pack, output_path)
    pub packed_chunks: HashMap<ChunkHash, Vec<(usize, usize, PathBuf)>>,
    /// Expected unpacked sizes for packed files
    packed_expected_sizes: HashMap<usize, u64>,
    /// Canonical output directory for path containment checking
    pub canonical_output_dir: Option<PathBuf>,
    /// Pinned root directory FD used to walk subdirectories with O_NOFOLLOW | O_DIRECTORY
    #[cfg(unix)]
    root_dir_fd: Option<OwnedFd>,
    /// Optional streaming cumulative write budget across all extracted files
    max_total_output_bytes: Option<u64>,
    /// Bytes already reserved via sparse `set_len` across active multi-chunk files
    reserved_remaining_bytes: u64,
    /// Whether existing target files/symlinks should be moved aside before extraction
    overwrite: bool,
    /// Output files created by `process_chunks`
    created_output_paths: Vec<PathBuf>,
    /// Sibling backups of pre-existing targets moved aside during `overwrite = true`
    overwritten_backups: Vec<OverwrittenBackupRecord>,
    /// Expected sizes for single-chunk non-packed files registered via `register_single_chunk_file`
    single_chunk_expected_sizes: HashMap<usize, u64>,
    /// Expected byte length for each `(file_idx, chunk_idx)` of multi-chunk files
    multi_chunk_expected_lengths: HashMap<(usize, usize), u32>,
    /// Lazy multi-chunk file states whose handles are opened on demand within an LRU bound
    lazy_multi_chunk_files: HashMap<usize, LazyMultiChunkState>,
    /// Bounded cache of open multi-chunk file handles
    open_multi_chunk_handles: HashMap<usize, File>,
    /// LRU order of open handle keys (front = least recently used)
    open_handle_lru: VecDeque<usize>,
}

impl ExtractionContext {
    /// Create a new empty extraction context
    pub fn new() -> Self {
        Self {
            single_chunk_pending: HashMap::new(),
            chunk_to_files: HashMap::new(),
            packed_chunks: HashMap::new(),
            packed_expected_sizes: HashMap::new(),
            canonical_output_dir: None,
            #[cfg(unix)]
            root_dir_fd: None,
            max_total_output_bytes: None,
            reserved_remaining_bytes: 0,
            overwrite: false,
            created_output_paths: Vec::new(),
            overwritten_backups: Vec::new(),
            single_chunk_expected_sizes: HashMap::new(),
            multi_chunk_expected_lengths: HashMap::new(),
            lazy_multi_chunk_files: HashMap::new(),
            open_multi_chunk_handles: HashMap::new(),
            open_handle_lru: VecDeque::new(),
        }
    }

    #[cfg(unix)]
    pub(crate) fn cloned_root_dir_fd(&self) -> Option<OwnedFd> {
        self.root_dir_fd
            .as_ref()
            .and_then(|fd| fd.as_fd().try_clone_to_owned().ok())
    }

    /// Set the canonical output directory for path containment checking and pin its root FD.
    pub fn set_canonical_output_dir(&mut self, path: PathBuf) -> Result<()> {
        #[cfg(unix)]
        {
            self.root_dir_fd = Some(open_root_dir_fd(&path)?);
        }
        self.canonical_output_dir = Some(path);
        Ok(())
    }

    /// Configure the optional cumulative streaming output byte budget.
    pub(crate) fn set_max_total_output_bytes(&mut self, max: Option<u64>) {
        self.max_total_output_bytes = max;
    }

    /// Configure whether existing files should be unlinked and replaced
    pub fn set_overwrite(&mut self, overwrite: bool) {
        self.overwrite = overwrite;
    }

    /// Return paths opened or overwritten during `process_chunks`
    pub(crate) fn take_created_output_paths(&mut self) -> Vec<PathBuf> {
        std::mem::take(&mut self.created_output_paths)
    }

    /// Mark newly created output files as committed so `Drop` will not unlink them.
    pub(crate) fn clear_created_output_paths(&mut self) {
        self.created_output_paths.clear();
    }

    /// Remove sibling backup files after extraction and metadata restoration succeed.
    pub(crate) async fn commit_overwritten_backups(&mut self) {
        let backups = std::mem::take(&mut self.overwritten_backups);
        if backups.is_empty() {
            return;
        }
        let canonical_dir = self.canonical_output_dir.clone();
        #[cfg(unix)]
        let root_fd = self.cloned_root_dir_fd();
        if let Err(err) = tokio::task::spawn_blocking(move || {
            #[cfg(unix)]
            let root_fd = root_fd.or_else(|| canonical_dir.as_deref().and_then(|d| open_root_dir_fd(d).ok()));
            for record in backups {
                #[cfg(unix)]
                if canonical_dir.is_some() || root_fd.is_some() {
                    let Some(ref root) = root_fd else {
                        warn!(
                            "Refusing unsafe overwrite backup cleanup without root descriptor for {}",
                            record.backup_path.display()
                        );
                        continue;
                    };
                    match open_parent_dir_no_follow(root, &record.rel_parent, false) {
                        Ok(parent_fd) => {
                            if let Err(errno) = rustix::fs::unlinkat(
                                &parent_fd,
                                &record.backup_name,
                                AtFlags::empty(),
                            ) {
                                if errno != rustix::io::Errno::NOENT {
                                    warn!(
                                        "Failed to delete overwrite backup {}: {}",
                                        record.backup_path.display(),
                                        std::io::Error::from_raw_os_error(errno.raw_os_error())
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            warn!(
                                "Refusing unsafe overwrite backup cleanup for {}: {}",
                                record.backup_path.display(),
                                e
                            );
                        }
                    }
                    continue;
                }
                #[cfg(not(unix))]
                let _ = &canonical_dir;
                if let Err(e) = fs::remove_file(&record.backup_path) {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        warn!(
                            "Failed to delete overwrite backup {}: {}",
                            record.backup_path.display(),
                            e
                        );
                    }
                }
            }
        })
        .await
        {
            warn!("Overwrite backup cleanup task failed: {}", err);
        }
    }

    /// Clean up partial created outputs, identity links, and restore overwritten backups off the Tokio worker.
    pub(crate) async fn abort_and_restore(&mut self) {
        self.close_open_handles();
        let created_paths = self.take_created_output_paths();
        let identity_records = self.take_identity_link_records();
        let backups = std::mem::take(&mut self.overwritten_backups);
        let canonical_dir = self.canonical_output_dir.clone();
        #[cfg(unix)]
        let root_fd = self.root_dir_fd.take();

        if created_paths.is_empty() && identity_records.is_empty() && backups.is_empty() {
            return;
        }
        if let Err(err) = tokio::task::spawn_blocking(move || {
            cleanup_created_paths_sync(
                &created_paths,
                canonical_dir.as_deref(),
                #[cfg(unix)]
                root_fd.as_ref(),
            );
            run_abort_cleanup(
                identity_records,
                backups,
                canonical_dir.as_deref(),
                #[cfg(unix)]
                root_fd.as_ref(),
            );
        })
        .await
        {
            warn!("Failed to join extraction abort cleanup task: {}", err);
        }
    }

    /// Register a packed small file for extraction with expected unpacked length validation.
    pub(crate) fn register_packed_file(
        &mut self,
        file_idx: usize,
        hash: ChunkHash,
        file_index_in_pack: usize,
        output_path: PathBuf,
        expected_size: u64,
    ) {
        self.packed_chunks.entry(hash).or_default().push((
            file_idx,
            file_index_in_pack,
            output_path,
        ));
        self.packed_expected_sizes.insert(file_idx, expected_size);
    }

    /// Register a non-packed single-chunk file for one-shot creation and write.
    pub(crate) fn register_single_chunk_file(
        &mut self,
        file_idx: usize,
        hash: ChunkHash,
        output_path: PathBuf,
        expected_size: u64,
    ) {
        self.single_chunk_pending
            .entry(hash)
            .or_default()
            .push((file_idx, output_path));
        self.single_chunk_expected_sizes
            .insert(file_idx, expected_size);
    }

    /// Register a multi-chunk file for bounded lazy file-descriptor extraction.
    pub(crate) fn register_multi_chunk_file(
        &mut self,
        file_idx: usize,
        output_path: PathBuf,
        expected_size: u64,
        total_chunks: usize,
    ) {
        self.lazy_multi_chunk_files.insert(
            file_idx,
            LazyMultiChunkState {
                output_path,
                #[cfg(unix)]
                rel_parent: PathBuf::new(),
                #[cfg(unix)]
                file_name: OsString::new(),
                expected_size,
                reserved_remaining: 0,
                chunks_written: vec![false; total_chunks],
                total_chunks,
                written_count: 0,
                initialized: false,
                #[cfg(unix)]
                initial_file_id: None,
                #[cfg(unix)]
                identity_link: None,
                #[cfg(unix)]
                identity_name: None,
            },
        );
    }

    /// Record expected byte length for one chunk of a multi-chunk file.
    pub(crate) fn register_multi_chunk_chunk_len(
        &mut self,
        file_idx: usize,
        chunk_idx: usize,
        expected_len: u32,
    ) {
        self.multi_chunk_expected_lengths
            .insert((file_idx, chunk_idx), expected_len);
    }

    /// Close all currently cached extraction file handles (e.g. before cleanup).
    pub(crate) fn close_open_handles(&mut self) {
        self.open_multi_chunk_handles.clear();
        self.open_handle_lru.clear();
    }

    fn take_identity_link_records(&mut self) -> Vec<IdentityLinkRecord> {
        let mut records = Vec::new();
        #[cfg(unix)]
        for state in self.lazy_multi_chunk_files.values_mut() {
            let name_opt = state.identity_name.take();
            if let Some(link_path) = state.identity_link.take() {
                if let Some(identity_name) =
                    name_opt.or_else(|| link_path.file_name().map(std::ffi::OsStr::to_os_string))
                {
                    records.push(IdentityLinkRecord {
                        link_path,
                        rel_parent: state.rel_parent.clone(),
                        identity_name,
                    });
                }
            }
        }
        records
    }

    /// Remove identity anchors left after a successful extraction pass.
    pub(crate) async fn commit_identity_links(&mut self) {
        let records = self.take_identity_link_records();
        if records.is_empty() {
            return;
        }
        let canonical_dir = self.canonical_output_dir.clone();
        #[cfg(unix)]
        let root_fd = self.cloned_root_dir_fd();
        if let Err(err) = tokio::task::spawn_blocking(move || {
            cleanup_identity_records_sync(
                records,
                canonical_dir.as_deref(),
                #[cfg(unix)]
                root_fd.as_ref(),
            );
        })
        .await
        {
            warn!("Extraction identity link cleanup task failed: {}", err);
        }
    }

    fn touch_open_handle_lru(&mut self, file_idx: usize) {
        if let Some(pos) = self.open_handle_lru.iter().position(|&id| id == file_idx) {
            self.open_handle_lru.remove(pos);
        }
        self.open_handle_lru.push_back(file_idx);
    }

    fn evict_open_handle(&mut self, file_idx: usize) {
        self.open_multi_chunk_handles.remove(&file_idx);
        if let Some(pos) = self.open_handle_lru.iter().position(|&id| id == file_idx) {
            self.open_handle_lru.remove(pos);
        }
    }

    fn ensure_lazy_handle_opened(
        &mut self,
        file_idx: usize,
        current_bytes_written: u64,
    ) -> Result<()> {
        if self.open_multi_chunk_handles.contains_key(&file_idx) {
            self.touch_open_handle_lru(file_idx);
            return Ok(());
        }

        while self.open_multi_chunk_handles.len() >= MAX_OPEN_EXTRACTION_FILES {
            let Some(evicted) = self.open_handle_lru.pop_front() else {
                break;
            };
            self.open_multi_chunk_handles.remove(&evicted);
        }

        #[cfg(unix)]
        let (
            output_path,
            state_rel_parent,
            state_file_name,
            expected_size,
            initialized,
            expected_file_id,
            identity_link,
            identity_name,
        ) = {
            let state = self.lazy_multi_chunk_files.get(&file_idx).ok_or_else(|| {
                EraError::IntegrityError(format!(
                    "Missing lazy multi-chunk state for file index {file_idx}"
                ))
            })?;
            (
                state.output_path.clone(),
                state.rel_parent.clone(),
                state.file_name.clone(),
                state.expected_size,
                state.initialized,
                state.initial_file_id,
                state.identity_link.clone(),
                state.identity_name.clone(),
            )
        };
        #[cfg(not(unix))]
        let (output_path, expected_size, initialized) = {
            let state = self.lazy_multi_chunk_files.get(&file_idx).ok_or_else(|| {
                EraError::IntegrityError(format!(
                    "Missing lazy multi-chunk state for file index {file_idx}"
                ))
            })?;
            (
                state.output_path.clone(),
                state.expected_size,
                state.initialized,
            )
        };

        #[cfg(unix)]
        let file = {
            let canonical_output_dir = self.canonical_output_dir.as_ref().ok_or_else(|| {
                EraError::Security("Canonical output directory not initialized".into())
            })?;
            if !initialized {
                check_budget_for_reservation(
                    self.max_total_output_bytes,
                    current_bytes_written,
                    self.reserved_remaining_bytes,
                    expected_size,
                )?;
            }
            if self.root_dir_fd.is_none() {
                self.root_dir_fd = Some(open_root_dir_fd(canonical_output_dir)?);
            }
            let root_fd = self.root_dir_fd.as_ref().ok_or_else(|| {
                EraError::Security("Root output directory descriptor unavailable".into())
            })?;

            if !initialized {
                let (rel_parent, file_name) =
                    relative_target_in_root(&output_path, canonical_output_dir)?;
                let parent_fd = open_parent_dir_no_follow(root_fd, &rel_parent, true)?;
                let opened = open_new_output_with_expected_size_at(
                    &parent_fd,
                    &rel_parent,
                    &file_name,
                    &output_path,
                    expected_size,
                    self.overwrite,
                )?;
                let (file, backup, id_link, id_name, meta) = opened;

                self.created_output_paths.push(output_path);
                if let Some(bak) = backup {
                    self.overwritten_backups.push(bak);
                }
                self.reserved_remaining_bytes = self
                    .reserved_remaining_bytes
                    .checked_add(expected_size)
                    .ok_or_else(|| {
                        EraError::Security(
                            "Extraction reserved output size overflow: possible decompression bomb"
                                .into(),
                        )
                    })?;
                use std::os::unix::fs::MetadataExt;
                if let Some(state) = self.lazy_multi_chunk_files.get_mut(&file_idx) {
                    state.initialized = true;
                    state.reserved_remaining = expected_size;
                    state.rel_parent = rel_parent;
                    state.file_name = file_name;
                    state.initial_file_id = Some((meta.dev(), meta.ino()));
                    state.identity_link = Some(id_link);
                    state.identity_name = Some(id_name);
                }
                file
            } else {
                let parent_fd = open_parent_dir_no_follow(root_fd, &state_rel_parent, false)?;
                let fd = rustix::fs::openat(
                    &parent_fd,
                    &state_file_name,
                    OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|errno| {
                    if errno == rustix::io::Errno::LOOP {
                        return EraError::Security(format!(
                            "Symlink detected when reopening extraction target: {}",
                            output_path.display()
                        ));
                    }
                    EraError::Io(std::io::Error::from_raw_os_error(errno.raw_os_error()))
                })?;
                let file = File::from(fd);
                let meta = file.metadata()?;
                if !meta.file_type().is_file() {
                    return Err(EraError::Security(format!(
                        "Extraction target is no longer a regular file: {}",
                        output_path.display()
                    )));
                }
                use std::os::unix::fs::MetadataExt;
                let current_file_id = (meta.dev(), meta.ino());
                if expected_file_id != Some(current_file_id) {
                    return Err(EraError::Security(format!(
                        "Extraction target inode changed while handle was evicted: {}",
                        output_path.display()
                    )));
                }
                let id_name = identity_name.ok_or_else(|| {
                    EraError::Security(format!(
                        "Extraction target identity link is missing while handle was evicted: {}",
                        output_path.display()
                    ))
                })?;
                let st = rustix::fs::statat(&parent_fd, &id_name, AtFlags::SYMLINK_NOFOLLOW)
                    .map_err(|errno| {
                        EraError::Security(format!(
                            "Extraction target identity link is unavailable for {}: {}",
                            output_path.display(),
                            std::io::Error::from_raw_os_error(errno.raw_os_error())
                        ))
                    })?;
                if rustix::fs::FileType::from_raw_mode(st.st_mode)
                    != rustix::fs::FileType::RegularFile
                    || (st.st_dev as u64, st.st_ino as u64) != current_file_id
                {
                    let _ = identity_link;
                    return Err(EraError::Security(format!(
                        "Extraction target was replaced by another file while its handle was evicted: {}",
                        output_path.display()
                    )));
                }
                file
            }
        };

        #[cfg(not(unix))]
        let file = {
            self.ensure_contained_output_target(&output_path)?;
            if !initialized {
                check_budget_for_reservation(
                    self.max_total_output_bytes,
                    current_bytes_written,
                    self.reserved_remaining_bytes,
                    expected_size,
                )?;
                let (file, backup) = open_output_for_extract(&output_path, self.overwrite)?;
                if let Err(err) = file.set_len(expected_size) {
                    drop(file);
                    let _ = fs::remove_file(&output_path);
                    if let Some(bak) = backup {
                        let _ = fs::rename(&bak.backup_path, &bak.original_path);
                    }
                    return Err(EraError::Io(err));
                }
                self.created_output_paths.push(output_path);
                if let Some(bak) = backup {
                    self.overwritten_backups.push(bak);
                }
                self.reserved_remaining_bytes = self
                    .reserved_remaining_bytes
                    .checked_add(expected_size)
                    .ok_or_else(|| {
                        EraError::Security(
                            "Extraction reserved output size overflow: possible decompression bomb"
                                .into(),
                        )
                    })?;
                if let Some(state) = self.lazy_multi_chunk_files.get_mut(&file_idx) {
                    state.initialized = true;
                    state.reserved_remaining = expected_size;
                }
                file
            } else {
                let file = fs::OpenOptions::new().write(true).open(&output_path)?;
                let meta = file.metadata()?;
                if !meta.file_type().is_file() {
                    return Err(EraError::Security(format!(
                        "Extraction target is no longer a regular file: {}",
                        output_path.display()
                    )));
                }
                file
            }
        };

        self.open_multi_chunk_handles.insert(file_idx, file);
        self.open_handle_lru.push_back(file_idx);
        Ok(())
    }

    fn ensure_contained_output_target(&self, output_path: &Path) -> Result<()> {
        let canonical_output_dir = self.canonical_output_dir.as_ref().ok_or_else(|| {
            EraError::Security("Canonical output directory not initialized".into())
        })?;
        enforce_output_containment_with_root(
            output_path,
            canonical_output_dir,
            #[cfg(unix)]
            self.root_dir_fd.as_ref(),
        )
    }

    fn write_single_shot_output(&mut self, output_path: &Path, payload: &[u8]) -> Result<()> {
        let canonical_output_dir = self
            .canonical_output_dir
            .as_ref()
            .ok_or_else(|| EraError::Security("Canonical output directory not initialized".into()))?
            .clone();

        #[cfg(unix)]
        {
            if self.root_dir_fd.is_none() {
                self.root_dir_fd = Some(open_root_dir_fd(&canonical_output_dir)?);
            }
            let root_fd = self.root_dir_fd.as_ref().ok_or_else(|| {
                EraError::Security("Root output directory descriptor unavailable".into())
            })?;
            let (rel_parent, file_name) =
                relative_target_in_root(output_path, &canonical_output_dir)?;
            let parent_fd = open_parent_dir_no_follow(root_fd, &rel_parent, true)?;

            if !self.overwrite {
                let fd = rustix::fs::openat(
                    &parent_fd,
                    &file_name,
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::from_raw_mode(0o644),
                )
                .map_err(|errno| {
                    EraError::Io(std::io::Error::from_raw_os_error(errno.raw_os_error()))
                })?;
                let mut file = File::from(fd);
                if let Err(err) = file.write_all(payload).and_then(|()| file.sync_all()) {
                    drop(file);
                    let _ = rustix::fs::unlinkat(&parent_fd, &file_name, AtFlags::empty());
                    return Err(EraError::Io(err));
                }
                self.created_output_paths.push(output_path.to_path_buf());
                return Ok(());
            }

            // Stage overwrite writes in a fresh sibling temp file first so write_all/sync_all
            // failures leave pre-existing targets completely untouched and leave no backups.
            let stage_name = allocate_unique_dotfile_at(&parent_fd, ".era_stage_")?;
            let stage_fd = rustix::fs::openat(
                &parent_fd,
                &stage_name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
            .map_err(|errno| {
                EraError::Io(std::io::Error::from_raw_os_error(errno.raw_os_error()))
            })?;
            let mut stage_file = File::from(stage_fd);
            if let Err(err) = stage_file
                .write_all(payload)
                .and_then(|()| stage_file.sync_all())
            {
                drop(stage_file);
                let _ = rustix::fs::unlinkat(&parent_fd, &stage_name, AtFlags::empty());
                return Err(EraError::Io(err));
            }
            drop(stage_file);

            let preserved = match preserve_existing_for_overwrite_at(
                &parent_fd,
                &rel_parent,
                &file_name,
                output_path,
            ) {
                Ok(p) => p,
                Err(err) => {
                    let _ = rustix::fs::unlinkat(&parent_fd, &stage_name, AtFlags::empty());
                    return Err(EraError::Io(err));
                }
            };

            if let Err(errno) =
                rustix::fs::renameat(&parent_fd, &stage_name, &parent_fd, &file_name)
            {
                let _ = rustix::fs::unlinkat(&parent_fd, &stage_name, AtFlags::empty());
                if let Some((bak, used_hardlink)) = preserved {
                    rollback_preserved_backup_at(&parent_fd, &bak, used_hardlink);
                }
                return Err(EraError::Io(std::io::Error::from_raw_os_error(
                    errno.raw_os_error(),
                )));
            }

            self.created_output_paths.push(output_path.to_path_buf());
            if let Some((bak, _)) = preserved {
                self.overwritten_backups.push(bak);
            }
            Ok(())
        }

        #[cfg(not(unix))]
        {
            enforce_output_containment(output_path, &canonical_output_dir)?;
            let (mut file, backup) = open_output_for_extract(output_path, self.overwrite)?;
            if let Err(err) = file.write_all(payload).and_then(|()| file.sync_all()) {
                drop(file);
                let _ = fs::remove_file(output_path);
                if let Some(bak) = backup {
                    let _ = fs::rename(&bak.backup_path, &bak.original_path);
                }
                return Err(EraError::Io(err));
            }
            self.created_output_paths.push(output_path.to_path_buf());
            if let Some(bak) = backup {
                self.overwritten_backups.push(bak);
            }
            Ok(())
        }
    }

    /// Check if there are any pending extractions
    pub fn has_pending(&self) -> bool {
        !self.single_chunk_pending.is_empty()
            || !self.lazy_multi_chunk_files.is_empty()
            || !self.packed_chunks.is_empty()
    }

    /// Process a batch of chunks from a decoded block
    ///
    /// This handles:
    /// - Single-chunk files: create and write file directly
    /// - Multi-chunk files: write chunk at correct offset in bounded lazy files
    ///
    /// Returns the number of files completed and bytes written
    pub fn process_chunks(&mut self, chunks: ChunkVec, stats: &mut ExtractStats) -> Result<()> {
        for (hash, data) in chunks {
            let needed = self.packed_chunks.contains_key(&hash)
                || self.single_chunk_pending.contains_key(&hash)
                || self.chunk_to_files.contains_key(&hash);
            if needed && era_crypto::hash(&data) != hash {
                return Err(EraError::IntegrityError(format!(
                    "Chunk payload BLAKE3 hash mismatch during extraction for {}",
                    hash
                )));
            }

            // Handle packed chunks first (small files packed together)
            if let Some(entries) = self.packed_chunks.remove(&hash) {
                for (file_idx, file_index_in_pack, output_path) in entries {
                    // Unpack the specific file from the packed chunk
                    let file_data = unpack_file(&data, file_index_in_pack)?;
                    if let Some(expected_size) = self.packed_expected_sizes.remove(&file_idx) {
                        if file_data.len() as u64 != expected_size {
                            return Err(EraError::InvalidFormat(format!(
                                "Packed file {} length mismatch: expected {}, got {}",
                                output_path.display(),
                                expected_size,
                                file_data.len()
                            )));
                        }
                    }

                    self.ensure_contained_output_target(&output_path)?;
                    charge_output_budget(
                        self.max_total_output_bytes,
                        stats,
                        self.reserved_remaining_bytes,
                        file_data.len() as u64,
                    )?;
                    self.write_single_shot_output(&output_path, &file_data)?;

                    debug!("Extracted (packed): {}", output_path.display());
                    stats.extracted += 1;
                    stats.extracted_paths.push(output_path);
                }
            }

            // Handle single-chunk files
            if let Some(entries) = self.single_chunk_pending.remove(&hash) {
                for (file_idx, output_path) in entries {
                    if let Some(expected_size) = self.single_chunk_expected_sizes.remove(&file_idx)
                    {
                        if data.len() as u64 != expected_size {
                            return Err(EraError::InvalidFormat(format!(
                                "Single-chunk file {} length mismatch: expected {}, got {}",
                                output_path.display(),
                                expected_size,
                                data.len()
                            )));
                        }
                    }
                    self.ensure_contained_output_target(&output_path)?;
                    charge_output_budget(
                        self.max_total_output_bytes,
                        stats,
                        self.reserved_remaining_bytes,
                        data.len() as u64,
                    )?;
                    self.write_single_shot_output(&output_path, &data)?;

                    debug!("Extracted: {}", output_path.display());
                    stats.extracted += 1;
                    stats.extracted_paths.push(output_path);
                }
            }

            // Handle multi-chunk files
            if let Some(file_refs) = self.chunk_to_files.remove(&hash) {
                for (file_idx, chunk_idx, chunk_offset) in file_refs {
                    if let Some(expected_chunk_len) = self
                        .multi_chunk_expected_lengths
                        .remove(&(file_idx, chunk_idx))
                    {
                        if data.len() as u64 != u64::from(expected_chunk_len) {
                            return Err(EraError::InvalidFormat(format!(
                                "Multi-chunk length mismatch for file {} chunk {}: expected {}, got {}",
                                file_idx,
                                chunk_idx,
                                expected_chunk_len,
                                data.len()
                            )));
                        }
                    }
                    if self.lazy_multi_chunk_files.contains_key(&file_idx) {
                        let (chunk_count_len, expected_size, output_path_display, already_written) = {
                            let state =
                                self.lazy_multi_chunk_files.get(&file_idx).ok_or_else(|| {
                                    EraError::IntegrityError(
                                        "Missing lazy multi-chunk state".into(),
                                    )
                                })?;
                            let written = state
                                .chunks_written
                                .get(chunk_idx)
                                .copied()
                                .unwrap_or(false);
                            (
                                state.chunks_written.len(),
                                state.expected_size,
                                state.output_path.display().to_string(),
                                written,
                            )
                        };
                        if chunk_idx >= chunk_count_len {
                            return Err(EraError::InvalidFormat(format!(
                                "Chunk index out of bounds for {}: index {} >= {}",
                                output_path_display, chunk_idx, chunk_count_len
                            )));
                        }
                        if chunk_offset
                            .checked_add(data.len() as u64)
                            .is_none_or(|end| end > expected_size)
                        {
                            return Err(era_common::EraError::InvalidFormat(format!(
                                "Chunk write exceeds file bounds: offset {} + size {} > expected {}",
                                chunk_offset,
                                data.len(),
                                expected_size
                            )));
                        }

                        self.ensure_lazy_handle_opened(file_idx, stats.bytes_written)?;

                        if !already_written {
                            let write_len = data.len() as u64;
                            let deduct =
                                self.lazy_multi_chunk_files
                                    .get_mut(&file_idx)
                                    .map_or(0, |state| {
                                        let d = write_len.min(state.reserved_remaining);
                                        state.reserved_remaining -= d;
                                        d
                                    });
                            self.reserved_remaining_bytes =
                                self.reserved_remaining_bytes.saturating_sub(deduct);
                            charge_output_budget(
                                self.max_total_output_bytes,
                                stats,
                                self.reserved_remaining_bytes,
                                write_len,
                            )?;
                        }

                        let file = self
                            .open_multi_chunk_handles
                            .get_mut(&file_idx)
                            .ok_or_else(|| {
                                EraError::IntegrityError(
                                    "Opened extraction file handle missing from cache".into(),
                                )
                            })?;
                        file.seek(SeekFrom::Start(chunk_offset))?;
                        file.write_all(&data)?;

                        let completed = {
                            let state = self.lazy_multi_chunk_files.get_mut(&file_idx).ok_or_else(
                                || {
                                    EraError::IntegrityError(
                                        "Missing lazy multi-chunk state".into(),
                                    )
                                },
                            )?;
                            if !state.chunks_written[chunk_idx] {
                                state.chunks_written[chunk_idx] = true;
                                state.written_count += 1;
                            }
                            state.written_count == state.total_chunks
                        };

                        if completed {
                            if let Some(file) = self.open_multi_chunk_handles.get(&file_idx) {
                                file.sync_all()?;
                            }
                            self.evict_open_handle(file_idx);
                            if let Some(state) = self.lazy_multi_chunk_files.remove(&file_idx) {
                                self.reserved_remaining_bytes = self
                                    .reserved_remaining_bytes
                                    .saturating_sub(state.reserved_remaining);
                                #[cfg(unix)]
                                if let (Some(identity_name), Some(identity_link)) =
                                    (state.identity_name, state.identity_link)
                                {
                                    let record = IdentityLinkRecord {
                                        link_path: identity_link,
                                        rel_parent: state.rel_parent,
                                        identity_name,
                                    };
                                    cleanup_identity_records_sync(
                                        vec![record],
                                        self.canonical_output_dir.as_deref(),
                                        self.root_dir_fd.as_ref(),
                                    );
                                }
                                debug!("Extracted (chunked): {}", state.output_path.display());
                                stats.extracted += 1;
                                stats.extracted_paths.push(state.output_path);
                            }
                        }
                    }
                }
            }
        }

        Ok(())
    }

    /// Log warnings for any incomplete files
    pub fn log_incomplete_files(&self) {
        for state in self.lazy_multi_chunk_files.values() {
            if state.written_count > 0 {
                debug!(
                    "Warning: Incomplete file: {} ({}/{})",
                    state.output_path.display(),
                    state.written_count,
                    state.total_chunks
                );
            }
        }
    }
}

impl Drop for ExtractionContext {
    fn drop(&mut self) {
        self.close_open_handles();
        let created_paths = self.take_created_output_paths();
        let identity_records = self.take_identity_link_records();
        let backups = std::mem::take(&mut self.overwritten_backups);
        if created_paths.is_empty() && identity_records.is_empty() && backups.is_empty() {
            return;
        }
        let canonical_dir = self.canonical_output_dir.take();
        #[cfg(unix)]
        let root_fd = self.root_dir_fd.take();

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            #[cfg(test)]
            LAST_DROP_USED_SPAWN_BLOCKING.store(true, Ordering::SeqCst);
            drop(handle.spawn_blocking(move || {
                cleanup_created_paths_sync(
                    &created_paths,
                    canonical_dir.as_deref(),
                    #[cfg(unix)]
                    root_fd.as_ref(),
                );
                run_abort_cleanup(
                    identity_records,
                    backups,
                    canonical_dir.as_deref(),
                    #[cfg(unix)]
                    root_fd.as_ref(),
                );
            }));
        } else {
            #[cfg(test)]
            LAST_DROP_USED_SPAWN_BLOCKING.store(false, Ordering::SeqCst);
            cleanup_created_paths_sync(
                &created_paths,
                canonical_dir.as_deref(),
                #[cfg(unix)]
                root_fd.as_ref(),
            );
            run_abort_cleanup(
                identity_records,
                backups,
                canonical_dir.as_deref(),
                #[cfg(unix)]
                root_fd.as_ref(),
            );
        }
    }
}

fn check_budget_for_reservation(
    max_total_output_bytes: Option<u64>,
    bytes_written: u64,
    reserved_remaining_bytes: u64,
    additional_bytes: u64,
) -> Result<()> {
    let total = bytes_written
        .checked_add(reserved_remaining_bytes)
        .and_then(|v| v.checked_add(additional_bytes))
        .ok_or_else(|| {
            EraError::Security(
                "Extraction output size overflow: possible decompression bomb".into(),
            )
        })?;
    if let Some(budget) = max_total_output_bytes {
        if total > budget {
            return Err(EraError::Security(format!(
                "Extraction output budget exceeded: committed + reserved {total} bytes exceeds configured limit {budget} bytes (possible decompression bomb, sparse file inflation, or oversized archive)"
            )));
        }
    }
    Ok(())
}

fn charge_output_budget(
    max_total_output_bytes: Option<u64>,
    stats: &mut ExtractStats,
    reserved_remaining_bytes: u64,
    write_len: u64,
) -> Result<()> {
    let next = stats.bytes_written.checked_add(write_len).ok_or_else(|| {
        EraError::Security("Extraction output size overflow: possible decompression bomb".into())
    })?;
    stats.bytes_written = next;
    let total = stats
        .bytes_written
        .checked_add(reserved_remaining_bytes)
        .ok_or_else(|| {
            EraError::Security(
                "Extraction output size overflow: possible decompression bomb".into(),
            )
        })?;
    if let Some(budget) = max_total_output_bytes {
        if total > budget {
            return Err(EraError::Security(format!(
                "Extraction output budget exceeded: wrote {} bytes (+ {} reserved) to disk in one pass, configured limit is {budget} bytes (possible decompression bomb, deduplicated fan-out, or oversized archive)",
                stats.bytes_written, reserved_remaining_bytes
            )));
        }
    }
    Ok(())
}

fn cleanup_identity_records_sync(
    records: Vec<IdentityLinkRecord>,
    canonical_output_dir: Option<&Path>,
    #[cfg(unix)] root_fd: Option<&OwnedFd>,
) {
    #[cfg(unix)]
    let owned_root = if root_fd.is_none() {
        canonical_output_dir.and_then(|d| open_root_dir_fd(d).ok())
    } else {
        None
    };
    #[cfg(unix)]
    let effective_root = root_fd.or(owned_root.as_ref());

    for record in records {
        #[cfg(unix)]
        if canonical_output_dir.is_some() || effective_root.is_some() {
            let Some(root) = effective_root else {
                warn!(
                    "Refusing unsafe identity link cleanup without root descriptor for {}",
                    record.link_path.display()
                );
                continue;
            };
            match open_parent_dir_no_follow(root, &record.rel_parent, false) {
                Ok(parent_fd) => {
                    if let Err(errno) =
                        rustix::fs::unlinkat(&parent_fd, &record.identity_name, AtFlags::empty())
                    {
                        if errno != rustix::io::Errno::NOENT {
                            warn!(
                                "Failed to remove extraction identity link {}: {}",
                                record.link_path.display(),
                                std::io::Error::from_raw_os_error(errno.raw_os_error())
                            );
                        }
                    }
                }
                Err(err) => {
                    warn!(
                        "Refusing unsafe identity link cleanup for {}: {}",
                        record.link_path.display(),
                        err
                    );
                }
            }
            continue;
        }
        #[cfg(not(unix))]
        let _ = canonical_output_dir;
        if let Err(e) = fs::remove_file(&record.link_path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                warn!(
                    "Failed to remove extraction identity link {}: {}",
                    record.link_path.display(),
                    e
                );
            }
        }
    }
}

fn cleanup_created_paths_sync(
    paths: &[PathBuf],
    canonical_output_dir: Option<&Path>,
    #[cfg(unix)] root_fd: Option<&OwnedFd>,
) {
    if paths.is_empty() {
        return;
    }
    #[cfg(unix)]
    let owned_root = if root_fd.is_none() {
        canonical_output_dir.and_then(|d| open_root_dir_fd(d).ok())
    } else {
        None
    };
    #[cfg(unix)]
    let effective_root = root_fd.or(owned_root.as_ref());

    for path in paths.iter().rev() {
        #[cfg(unix)]
        if let Some(canon_root) = canonical_output_dir {
            let Some(root) = effective_root else {
                warn!(
                    "Refusing unsafe partial cleanup without root descriptor for {}",
                    path.display()
                );
                continue;
            };
            let unlink_target =
                relative_target_in_root(path, canon_root).and_then(|(rel_parent, file_name)| {
                    let parent_fd = open_parent_dir_no_follow(root, &rel_parent, false)?;
                    Ok((parent_fd, file_name))
                });
            match unlink_target {
                Ok((parent_fd, file_name)) => {
                    if let Err(errno) =
                        rustix::fs::unlinkat(&parent_fd, &file_name, AtFlags::empty())
                    {
                        if errno != rustix::io::Errno::NOENT {
                            warn!(
                                "Failed to clean up partial extracted file {}: {}",
                                path.display(),
                                std::io::Error::from_raw_os_error(errno.raw_os_error())
                            );
                        }
                    }
                }
                Err(err) => {
                    warn!(
                        "Refusing unsafe partial cleanup for {}: {}",
                        path.display(),
                        err
                    );
                }
            }
            continue;
        }
        if let Err(err) = std::fs::remove_file(path) {
            if err.kind() != std::io::ErrorKind::NotFound {
                warn!(
                    "Failed to clean up partial extracted file {}: {}",
                    path.display(),
                    err
                );
            }
        }
    }
}

fn run_abort_cleanup(
    identity_records: Vec<IdentityLinkRecord>,
    backups: Vec<OverwrittenBackupRecord>,
    canonical_output_dir: Option<&Path>,
    #[cfg(unix)] root_fd: Option<&OwnedFd>,
) {
    cleanup_identity_records_sync(
        identity_records,
        canonical_output_dir,
        #[cfg(unix)]
        root_fd,
    );
    restore_overwritten_backups_sync(
        backups,
        canonical_output_dir,
        #[cfg(unix)]
        root_fd,
    );
}

fn restore_overwritten_backups_sync(
    backups: Vec<OverwrittenBackupRecord>,
    canonical_output_dir: Option<&Path>,
    #[cfg(unix)] root_fd: Option<&OwnedFd>,
) {
    #[cfg(unix)]
    let owned_root = if root_fd.is_none() {
        canonical_output_dir.and_then(|d| open_root_dir_fd(d).ok())
    } else {
        None
    };
    #[cfg(unix)]
    let effective_root = root_fd.or(owned_root.as_ref());
    #[cfg(not(unix))]
    let _ = canonical_output_dir;

    for record in backups.into_iter().rev() {
        #[cfg(unix)]
        if canonical_output_dir.is_some() || effective_root.is_some() {
            let Some(root) = effective_root else {
                warn!(
                    "Refusing unsafe backup restore without root descriptor for {}",
                    record.original_path.display()
                );
                continue;
            };
            match open_parent_dir_no_follow(root, &record.rel_parent, false) {
                Ok(parent_fd) => {
                    match rustix::fs::unlinkat(&parent_fd, &record.file_name, AtFlags::empty()) {
                        Ok(()) => {}
                        Err(e) if e == rustix::io::Errno::NOENT => {}
                        Err(e) => {
                            warn!(
                                "Failed to remove partial overwritten target {}: {}",
                                record.original_path.display(),
                                std::io::Error::from_raw_os_error(e.raw_os_error())
                            );
                        }
                    }
                    if let Err(errno) = rustix::fs::renameat(
                        &parent_fd,
                        &record.backup_name,
                        &parent_fd,
                        &record.file_name,
                    ) {
                        warn!(
                            "Failed to restore overwritten target {} from {}: {}",
                            record.original_path.display(),
                            record.backup_path.display(),
                            std::io::Error::from_raw_os_error(errno.raw_os_error())
                        );
                    }
                }
                Err(e) => {
                    warn!(
                        "Refusing unsafe backup restore for {}: {}",
                        record.original_path.display(),
                        e
                    );
                }
            }
            continue;
        }
        let _ = fs::remove_file(&record.original_path);
        if let Err(e) = fs::rename(&record.backup_path, &record.original_path) {
            warn!(
                "Failed to restore overwritten target {} from {}: {}",
                record.original_path.display(),
                record.backup_path.display(),
                e
            );
        }
    }
}

#[cfg(unix)]
pub(crate) fn open_root_dir_fd(canonical_output_dir: &Path) -> Result<OwnedFd> {
    rustix::fs::openat(
        rustix::fs::CWD,
        canonical_output_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| {
        EraError::Security(format!(
            "Failed to open output root {}: {}",
            canonical_output_dir.display(),
            std::io::Error::from_raw_os_error(errno.raw_os_error())
        ))
    })
}

#[cfg(unix)]
pub(crate) fn relative_target_in_root(
    output_path: &Path,
    canonical_output_dir: &Path,
) -> Result<(PathBuf, OsString)> {
    let parent = output_path.parent().ok_or_else(|| {
        EraError::Security(format!(
            "Output path has no parent directory: {}",
            output_path.display()
        ))
    })?;
    let file_name = output_path.file_name().ok_or_else(|| {
        EraError::Security(format!(
            "Output path has no file name: {}",
            output_path.display()
        ))
    })?;

    let mut ancestors: Vec<&Path> = parent.ancestors().collect();
    ancestors.reverse();
    let mut matched_tail: Option<&Path> = None;
    for anc in ancestors {
        if let Ok(canon) = fs::canonicalize(anc) {
            if canon == canonical_output_dir {
                if let Ok(tail) = parent.strip_prefix(anc) {
                    matched_tail = Some(tail);
                    break;
                }
            }
        }
    }

    let Some(rel_parent) = matched_tail else {
        return Err(EraError::Security(format!(
            "Extraction target outside output directory: {}",
            output_path.display()
        )));
    };

    for comp in rel_parent.components() {
        if !matches!(
            comp,
            std::path::Component::Normal(_) | std::path::Component::CurDir
        ) {
            return Err(EraError::Security(format!(
                "Extraction target outside output directory: {}",
                output_path.display()
            )));
        }
    }

    Ok((rel_parent.to_path_buf(), file_name.to_os_string()))
}

#[cfg(unix)]
pub(crate) fn open_parent_dir_no_follow(
    root_fd: &OwnedFd,
    rel_parent: &Path,
    create_missing: bool,
) -> Result<OwnedFd> {
    let mut cur = root_fd.as_fd().try_clone_to_owned().map_err(EraError::Io)?;
    for comp in rel_parent.components() {
        match comp {
            std::path::Component::CurDir => continue,
            std::path::Component::Normal(name) => {
                if create_missing {
                    if let Err(errno) = rustix::fs::mkdirat(&cur, name, Mode::from_raw_mode(0o755))
                    {
                        if errno != rustix::io::Errno::EXIST
                            && errno != rustix::io::Errno::LOOP
                            && errno != rustix::io::Errno::NOTDIR
                        {
                            return Err(EraError::Io(std::io::Error::from_raw_os_error(
                                errno.raw_os_error(),
                            )));
                        }
                    }
                }
                match rustix::fs::openat(
                    &cur,
                    name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                ) {
                    Ok(next) => cur = next,
                    Err(errno)
                        if errno == rustix::io::Errno::LOOP
                            || errno == rustix::io::Errno::NOTDIR =>
                    {
                        return Err(EraError::Security(format!(
                            "Symlink escape detected: component '{}' resolves outside output directory",
                            name.to_string_lossy()
                        )));
                    }
                    Err(errno) => {
                        return Err(EraError::Io(std::io::Error::from_raw_os_error(
                            errno.raw_os_error(),
                        )));
                    }
                }
            }
            _ => {
                return Err(EraError::Security(
                    "Invalid parent component outside output directory".into(),
                ));
            }
        }
    }
    Ok(cur)
}

#[cfg(unix)]
fn allocate_unique_dotfile_at(parent_fd: &OwnedFd, prefix: &str) -> std::io::Result<OsString> {
    let counter = if prefix.contains("stage") {
        &EXTRACTION_STAGE_SEQ
    } else if prefix.contains("identity") {
        &EXTRACTION_IDENTITY_SEQ
    } else {
        &OVERWRITE_BACKUP_SEQ
    };
    loop {
        let seq = counter.fetch_add(1, Ordering::Relaxed);
        let candidate = OsString::from(format!("{}{}_{}", prefix, std::process::id(), seq));
        match rustix::fs::statat(parent_fd, &candidate, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => continue,
            Err(errno) if errno == rustix::io::Errno::NOENT => return Ok(candidate),
            Err(errno) => {
                return Err(std::io::Error::from_raw_os_error(errno.raw_os_error()));
            }
        }
    }
}

#[cfg(unix)]
fn create_identity_link_at(
    parent_fd: &OwnedFd,
    target_name: &std::ffi::OsStr,
    output_path: &Path,
) -> std::io::Result<(PathBuf, OsString)> {
    let parent_path = output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    loop {
        let seq = EXTRACTION_IDENTITY_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = OsString::from(format!(
            ".era_extract_identity_{}_{}",
            std::process::id(),
            seq
        ));
        match rustix::fs::linkat(parent_fd, target_name, parent_fd, &name, AtFlags::empty()) {
            Ok(()) => return Ok((parent_path.join(&name), name)),
            Err(errno) if errno == rustix::io::Errno::EXIST => continue,
            Err(errno) => return Err(std::io::Error::from_raw_os_error(errno.raw_os_error())),
        }
    }
}

#[cfg(unix)]
fn preserve_existing_for_overwrite_at(
    parent_fd: &OwnedFd,
    rel_parent: &Path,
    file_name: &std::ffi::OsStr,
    output_path: &Path,
) -> std::io::Result<Option<(OverwrittenBackupRecord, bool)>> {
    match rustix::fs::statat(parent_fd, file_name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => {
            if rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::Directory {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::IsADirectory,
                    format!("Cannot overwrite directory '{}'", output_path.display()),
                ));
            }
            let backup_name = allocate_unique_dotfile_at(parent_fd, ".era_overwrite_backup_")?;
            let used_hardlink = match rustix::fs::linkat(
                parent_fd,
                file_name,
                parent_fd,
                &backup_name,
                AtFlags::empty(),
            ) {
                Ok(()) => true,
                Err(errno)
                    if errno == rustix::io::Errno::PERM
                        || errno == rustix::io::Errno::ACCESS
                        || errno == rustix::io::Errno::NOTSUP
                        || errno == rustix::io::Errno::OPNOTSUPP =>
                {
                    rustix::fs::renameat(parent_fd, file_name, parent_fd, &backup_name)
                        .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
                    false
                }
                Err(errno) => {
                    return Err(std::io::Error::from_raw_os_error(errno.raw_os_error()));
                }
            };
            Ok(Some((
                OverwrittenBackupRecord {
                    original_path: output_path.to_path_buf(),
                    backup_path: output_path.with_file_name(&backup_name),
                    rel_parent: rel_parent.to_path_buf(),
                    file_name: file_name.to_os_string(),
                    backup_name,
                },
                used_hardlink,
            )))
        }
        Err(errno) if errno == rustix::io::Errno::NOENT => Ok(None),
        Err(errno) => Err(std::io::Error::from_raw_os_error(errno.raw_os_error())),
    }
}

#[cfg(unix)]
fn rollback_preserved_backup_at(
    parent_fd: &OwnedFd,
    backup: &OverwrittenBackupRecord,
    used_hardlink: bool,
) {
    if used_hardlink {
        let _ = rustix::fs::unlinkat(parent_fd, &backup.backup_name, AtFlags::empty());
    } else {
        let _ = rustix::fs::renameat(parent_fd, &backup.backup_name, parent_fd, &backup.file_name);
    }
}

#[cfg(unix)]
type OpenedMultiChunkTarget = (
    File,
    Option<OverwrittenBackupRecord>,
    PathBuf,
    OsString,
    fs::Metadata,
);

#[cfg(unix)]
fn open_new_output_with_expected_size_at(
    parent_fd: &OwnedFd,
    rel_parent: &Path,
    file_name: &std::ffi::OsStr,
    output_path: &Path,
    expected_size: u64,
    overwrite: bool,
) -> std::io::Result<OpenedMultiChunkTarget> {
    if !overwrite {
        let fd = rustix::fs::openat(
            parent_fd,
            file_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o644),
        )
        .map_err(|errno| std::io::Error::from_raw_os_error(errno.raw_os_error()))?;
        let file = File::from(fd);
        if let Err(err) = file.set_len(expected_size) {
            drop(file);
            let _ = rustix::fs::unlinkat(parent_fd, file_name, AtFlags::empty());
            return Err(err);
        }
        let meta = file.metadata()?;
        let (id_link, id_name) = match create_identity_link_at(parent_fd, file_name, output_path) {
            Ok(pair) => pair,
            Err(err) => {
                drop(file);
                let _ = rustix::fs::unlinkat(parent_fd, file_name, AtFlags::empty());
                return Err(err);
            }
        };
        return Ok((file, None, id_link, id_name, meta));
    }

    // Stage the sparse file + identity anchor first, then link existing target + atomic renameat
    // so `file_name` never disappears from the output directory while replacing an existing file.
    let stage_name = allocate_unique_dotfile_at(parent_fd, ".era_stage_")?;
    let fd = rustix::fs::openat(
        parent_fd,
        &stage_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o644),
    )
    .map_err(|errno| std::io::Error::from_raw_os_error(errno.raw_os_error()))?;
    let file = File::from(fd);
    if let Err(err) = file.set_len(expected_size) {
        drop(file);
        let _ = rustix::fs::unlinkat(parent_fd, &stage_name, AtFlags::empty());
        return Err(err);
    }
    let meta = file.metadata()?;
    let (id_link, id_name) = match create_identity_link_at(parent_fd, &stage_name, output_path) {
        Ok(pair) => pair,
        Err(err) => {
            drop(file);
            let _ = rustix::fs::unlinkat(parent_fd, &stage_name, AtFlags::empty());
            return Err(err);
        }
    };

    let preserved =
        match preserve_existing_for_overwrite_at(parent_fd, rel_parent, file_name, output_path) {
            Ok(p) => p,
            Err(err) => {
                drop(file);
                let _ = rustix::fs::unlinkat(parent_fd, &id_name, AtFlags::empty());
                let _ = rustix::fs::unlinkat(parent_fd, &stage_name, AtFlags::empty());
                return Err(err);
            }
        };

    if let Err(errno) = rustix::fs::renameat(parent_fd, &stage_name, parent_fd, file_name) {
        drop(file);
        let _ = rustix::fs::unlinkat(parent_fd, &id_name, AtFlags::empty());
        let _ = rustix::fs::unlinkat(parent_fd, &stage_name, AtFlags::empty());
        if let Some((bak, used_hardlink)) = preserved {
            rollback_preserved_backup_at(parent_fd, &bak, used_hardlink);
        }
        return Err(std::io::Error::from_raw_os_error(errno.raw_os_error()));
    }

    Ok((file, preserved.map(|(bak, _)| bak), id_link, id_name, meta))
}

/// Open a new output file for extraction after output containment has been verified.
#[cfg(not(unix))]
pub(crate) fn open_output_for_extract(
    output_path: &Path,
    overwrite: bool,
) -> std::io::Result<(File, Option<OverwrittenBackupRecord>)> {
    let mut backup = None;
    if overwrite {
        match fs::symlink_metadata(output_path) {
            Ok(meta) => {
                if meta.is_dir() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::IsADirectory,
                        format!("Cannot overwrite directory '{}'", output_path.display()),
                    ));
                }
                let parent = output_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let backup_path = loop {
                    let seq = OVERWRITE_BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
                    let candidate = parent.join(format!(
                        ".era_overwrite_backup_{}_{}",
                        std::process::id(),
                        seq
                    ));
                    if matches!(
                        fs::symlink_metadata(&candidate),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound
                    ) {
                        break candidate;
                    }
                };
                fs::rename(output_path, &backup_path)?;
                backup = Some(OverwrittenBackupRecord {
                    original_path: output_path.to_path_buf(),
                    backup_path,
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output_path)
    {
        Ok(file) => Ok((file, backup)),
        Err(err) => {
            if let Some(bak) = backup {
                let _ = fs::rename(&bak.backup_path, &bak.original_path);
            }
            Err(err)
        }
    }
}

pub(crate) fn enforce_output_containment(
    output_path: &Path,
    canonical_output_dir: &Path,
) -> Result<()> {
    enforce_output_containment_with_root(
        output_path,
        canonical_output_dir,
        #[cfg(unix)]
        None,
    )
}

pub(crate) fn enforce_output_containment_with_root(
    output_path: &Path,
    canonical_output_dir: &Path,
    #[cfg(unix)] pinned_root_fd: Option<&OwnedFd>,
) -> Result<()> {
    #[cfg(unix)]
    {
        let owned_root = if pinned_root_fd.is_none() {
            Some(open_root_dir_fd(canonical_output_dir)?)
        } else {
            None
        };
        let root_fd = pinned_root_fd.or(owned_root.as_ref()).ok_or_else(|| {
            EraError::Security("Root output directory descriptor unavailable".into())
        })?;
        let (rel_parent, _file_name) = relative_target_in_root(output_path, canonical_output_dir)?;
        let _parent_fd = open_parent_dir_no_follow(root_fd, &rel_parent, true)?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let parent = output_path.parent().ok_or_else(|| {
            EraError::Security(format!(
                "Output path has no parent directory: {}",
                output_path.display()
            ))
        })?;

        let _file_name = output_path.file_name().ok_or_else(|| {
            EraError::Security(format!(
                "Output path has no file name: {}",
                output_path.display()
            ))
        })?;

        let mut existing_ancestor = parent;
        while !existing_ancestor.exists() {
            existing_ancestor = existing_ancestor.parent().ok_or_else(|| {
                EraError::Security(format!(
                    "Unable to resolve existing ancestor for output path: {}",
                    output_path.display()
                ))
            })?;
        }

        let canonical_ancestor = fs::canonicalize(existing_ancestor)?;
        if !canonical_ancestor.starts_with(canonical_output_dir) {
            return Err(EraError::Security(format!(
                "Symlink escape detected: {} resolves outside output directory",
                output_path.display()
            )));
        }

        fs::create_dir_all(parent)?;

        let canonical_parent = fs::canonicalize(parent)?;
        if !canonical_parent.starts_with(canonical_output_dir) {
            return Err(EraError::Security(format!(
                "Symlink escape detected: {} resolves outside output directory",
                output_path.display()
            )));
        }

        Ok(())
    }
}

impl Default for ExtractionContext {
    fn default() -> Self {
        Self::new()
    }
}

/// Statistics about extraction
#[derive(Debug, Default)]
pub struct ExtractStats {
    /// Number of files extracted
    pub extracted: u64,
    /// Number of files skipped (already exist)
    pub skipped: u64,
    /// Total bytes written
    pub bytes_written: u64,
    /// Paths of files that were actually written (for metadata restoration)
    pub extracted_paths: Vec<PathBuf>,
}

/// Verification metadata for a single file inside a packed chunk.
pub struct ExpectedPackedEntry {
    pub file_idx: usize,
    pub file_index_in_pack: usize,
    pub expected_file_size: u64,
}

/// Verification metadata for a packed chunk shared by one or more small files.
pub struct ExpectedPackedChunk {
    pub expected_outer_len: u64,
    pub entries: Vec<ExpectedPackedEntry>,
}

/// Context for verification
/// Tracks expected chunks and which files have received them
pub struct VerificationContext {
    /// Expected chunks: hash -> list of (file_idx, chunk_idx, expected_len)
    pub expected_chunks: HashMap<ChunkHash, Vec<(usize, usize, u64)>>,
    /// Expected packed chunks indexed by outer packed chunk hash
    pub expected_packed_chunks: HashMap<ChunkHash, ExpectedPackedChunk>,
    /// Number of chunks expected per file
    pub file_chunk_counts: Vec<usize>,
    /// Number of distinct expected chunk indices found per file
    pub file_chunks_found: Vec<usize>,
    /// Per-file bitmap tracking which `(file_idx, chunk_idx)` entries have already been verified
    file_chunks_seen: Vec<Vec<bool>>,
}

impl VerificationContext {
    /// Create a new verification context with given file count
    pub fn new(file_count: usize) -> Self {
        Self {
            expected_chunks: HashMap::new(),
            expected_packed_chunks: HashMap::new(),
            file_chunk_counts: Vec::with_capacity(file_count),
            file_chunks_found: vec![0; file_count],
            file_chunks_seen: vec![Vec::new(); file_count],
        }
    }

    fn record_verified_chunk(&mut self, file_idx: usize, chunk_idx: usize) {
        let Some(&expected_chunks) = self.file_chunk_counts.get(file_idx) else {
            return;
        };
        if chunk_idx >= expected_chunks {
            return;
        }
        if self.file_chunks_seen.len() <= file_idx {
            self.file_chunks_seen.resize_with(file_idx + 1, Vec::new);
        }
        let seen = &mut self.file_chunks_seen[file_idx];
        if seen.len() != expected_chunks {
            seen.resize(expected_chunks, false);
        }
        if !seen[chunk_idx] {
            seen[chunk_idx] = true;
            if self.file_chunks_found.len() <= file_idx {
                self.file_chunks_found.resize(file_idx + 1, 0);
            }
            self.file_chunks_found[file_idx] += 1;
        }
    }

    /// Process a batch of chunks from a decoded block for verification
    ///
    /// Returns the number of bytes verified in this batch
    pub fn process_chunks(
        &mut self,
        chunks: &[(ChunkHash, Bytes)],
        block_index: u32,
        stats: &mut VerifyStats,
    ) {
        for (hash, data) in chunks {
            stats.bytes_verified += data.len() as u64;

            // Verify chunk hash matches content
            let computed_hash = era_crypto::hash(data);
            if computed_hash != *hash {
                stats.errors.push(format!(
                    "Block {}: chunk hash mismatch (expected {:?}, got {:?})",
                    block_index, hash, computed_hash
                ));
                continue;
            }

            // Track which files got their distinct chunk indices
            if let Some(file_refs) = self.expected_chunks.get(hash).cloned() {
                for (file_idx, chunk_idx, expected_len) in file_refs {
                    if data.len() as u64 == expected_len {
                        self.record_verified_chunk(file_idx, chunk_idx);
                    } else {
                        stats.errors.push(format!(
                            "Block {}: chunk length mismatch for file {} (expected {}, got {})",
                            block_index,
                            file_idx,
                            expected_len,
                            data.len()
                        ));
                    }
                }
            }

            // Verify packed chunk outer length and each packed file's unpacked length
            if let Some(packed_entries) = self.expected_packed_chunks.get(hash).map(|packed| {
                (
                    packed.expected_outer_len,
                    packed
                        .entries
                        .iter()
                        .map(|e| (e.file_idx, e.file_index_in_pack, e.expected_file_size))
                        .collect::<Vec<_>>(),
                )
            }) {
                let (expected_outer_len, entries) = packed_entries;
                if data.len() as u64 != expected_outer_len {
                    stats.errors.push(format!(
                        "Block {}: packed chunk length mismatch (expected {}, got {})",
                        block_index,
                        expected_outer_len,
                        data.len()
                    ));
                    continue;
                }
                for (file_idx, file_index_in_pack, expected_file_size) in entries {
                    match unpack_file(data, file_index_in_pack) {
                        Ok(unpacked) => {
                            if unpacked.len() as u64 == expected_file_size {
                                self.record_verified_chunk(file_idx, 0);
                            } else {
                                stats.errors.push(format!(
                                    "Block {}: packed file {} unpacked length mismatch (expected {}, got {})",
                                    block_index,
                                    file_idx,
                                    expected_file_size,
                                    unpacked.len()
                                ));
                            }
                        }
                        Err(err) => {
                            stats.errors.push(format!(
                                "Block {}: failed to unpack packed file {}: {}",
                                block_index, file_idx, err
                            ));
                        }
                    }
                }
            }
        }
    }

    /// Check file completeness and update stats
    pub fn check_file_completeness<F: Fn(usize) -> String>(
        &self,
        stats: &mut VerifyStats,
        get_file_path: F,
    ) {
        for file_idx in 0..self.file_chunk_counts.len() {
            let expected = self.file_chunk_counts[file_idx];
            let found = self.file_chunks_found[file_idx];

            if expected == 0 {
                continue;
            }

            if found == expected {
                stats.files_verified += 1;
            } else if found > expected {
                stats.files_verified += 1;
                stats.warnings.push(format!(
                    "File '{}': found {} chunks but expected {} (possible dedup leak)",
                    get_file_path(file_idx),
                    found,
                    expected
                ));
            } else {
                stats.files_incomplete += 1;
                stats.errors.push(format!(
                    "File '{}': missing {} of {} chunks",
                    get_file_path(file_idx),
                    expected.saturating_sub(found),
                    expected
                ));
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ArchiveHealthStatus {
    #[default]
    Healthy,
    Degraded {
        expected_volumes: usize,
        found_volumes: usize,
        missing_indices: Vec<usize>,
    },
    Incomplete {
        expected_volumes: usize,
        found_volumes: usize,
        missing_indices: Vec<usize>,
        reason: String,
    },
}

impl ArchiveHealthStatus {
    pub fn is_healthy(&self) -> bool {
        matches!(self, Self::Healthy)
    }

    pub fn is_degraded(&self) -> bool {
        matches!(self, Self::Degraded { .. })
    }

    pub fn is_incomplete(&self) -> bool {
        matches!(self, Self::Incomplete { .. })
    }
}

/// Statistics about verification
#[derive(Debug, Default)]
pub struct VerifyStats {
    /// Number of blocks verified
    pub blocks_verified: u64,
    /// Number of blocks with errors
    pub blocks_failed: u64,
    /// Number of files verified
    pub files_verified: u64,
    /// Number of files with missing chunks
    pub files_incomplete: u64,
    /// Total bytes verified
    pub bytes_verified: u64,
    /// List of errors encountered (unrecoverable failures)
    pub errors: Vec<String>,
    /// List of warnings (recovered issues, e.g. corrupted shards that were repaired via RS)
    pub warnings: Vec<String>,
    /// Overall archive health, including physical volume-set completeness.
    pub archive_health: ArchiveHealthStatus,
}

impl VerifyStats {
    /// Check if verification passed with no errors
    pub fn is_ok(&self) -> bool {
        self.blocks_failed == 0 && self.files_incomplete == 0 && self.errors.is_empty()
    }

    /// Check if there are any warnings (recovered issues that indicate degraded redundancy)
    pub fn has_warnings(&self) -> bool {
        !self.warnings.is_empty()
    }

    pub fn is_healthy(&self) -> bool {
        matches!(self.archive_health, ArchiveHealthStatus::Healthy)
    }

    pub fn is_degraded(&self) -> bool {
        matches!(self.archive_health, ArchiveHealthStatus::Degraded { .. })
    }

    pub fn is_incomplete(&self) -> bool {
        matches!(self.archive_health, ArchiveHealthStatus::Incomplete { .. })
    }

    /// Check if the archive needs repair or operator attention.
    pub fn needs_repair(&self) -> bool {
        !self.is_healthy()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extraction_context_new() {
        let ctx = ExtractionContext::new();
        assert!(ctx.single_chunk_pending.is_empty());
        assert!(ctx.lazy_multi_chunk_files.is_empty());
        assert!(ctx.chunk_to_files.is_empty());
        assert!(!ctx.has_pending());
    }

    #[test]
    fn test_verification_context_new() {
        let ctx = VerificationContext::new(10);
        assert!(ctx.expected_chunks.is_empty());
        assert_eq!(ctx.file_chunks_found.len(), 10);
    }

    #[test]
    fn test_verify_stats_is_ok() {
        let stats = VerifyStats::default();
        assert!(stats.is_ok());

        let failed_stats = VerifyStats {
            blocks_failed: 1,
            ..Default::default()
        };
        assert!(!failed_stats.is_ok());
    }

    #[test]
    fn test_verify_stats_has_warnings() {
        let stats = VerifyStats::default();
        assert!(!stats.has_warnings());

        let warned_stats = VerifyStats {
            warnings: vec!["Block 0: recovered from 1 corrupted shards".to_string()],
            ..Default::default()
        };
        assert!(warned_stats.has_warnings());
        assert!(warned_stats.is_ok());
    }

    #[test]
    fn test_verify_stats_archive_health_helpers() {
        let healthy = VerifyStats::default();
        assert!(healthy.is_healthy());
        assert!(!healthy.is_degraded());
        assert!(!healthy.is_incomplete());

        let degraded = VerifyStats {
            archive_health: ArchiveHealthStatus::Degraded {
                expected_volumes: 6,
                found_volumes: 5,
                missing_indices: vec![2],
            },
            ..Default::default()
        };
        assert!(degraded.is_degraded());
        assert!(!degraded.is_healthy());

        let incomplete = VerifyStats {
            archive_health: ArchiveHealthStatus::Incomplete {
                expected_volumes: 6,
                found_volumes: 3,
                missing_indices: vec![1, 3, 5],
                reason: "not enough shards".into(),
            },
            ..Default::default()
        };
        assert!(incomplete.is_incomplete());
        assert!(!incomplete.is_healthy());
    }

    #[test]
    fn test_verify_stats_needs_repair() {
        let clean = VerifyStats::default();
        assert!(!clean.needs_repair());

        let degraded = VerifyStats {
            warnings: vec!["Block 0: recovered from 1 corrupted shards".to_string()],
            archive_health: ArchiveHealthStatus::Degraded {
                expected_volumes: 1,
                found_volumes: 1,
                missing_indices: Vec::new(),
            },
            ..Default::default()
        };
        assert!(degraded.needs_repair());
        assert!(degraded.is_ok());

        let broken = VerifyStats {
            blocks_failed: 1,
            errors: vec!["Block logic error: AEAD failure".to_string()],
            archive_health: ArchiveHealthStatus::Incomplete {
                expected_volumes: 1,
                found_volumes: 1,
                missing_indices: Vec::new(),
                reason: "logical verification failed".into(),
            },
            ..Default::default()
        };
        assert!(broken.needs_repair());
        assert!(!broken.is_ok());

        let both = VerifyStats {
            blocks_failed: 1,
            errors: vec!["Block logic error".to_string()],
            warnings: vec!["Block 1: recovered from 2 corrupted shards".to_string()],
            archive_health: ArchiveHealthStatus::Incomplete {
                expected_volumes: 6,
                found_volumes: 3,
                missing_indices: vec![1, 3, 5],
                reason: "missing expected volumes".into(),
            },
            ..Default::default()
        };
        assert!(both.needs_repair());
    }

    #[test]
    fn test_archive_health_status_helpers() {
        let healthy = ArchiveHealthStatus::Healthy;
        assert!(healthy.is_healthy());
        assert!(!healthy.is_degraded());
        assert!(!healthy.is_incomplete());

        let degraded = ArchiveHealthStatus::Degraded {
            expected_volumes: 6,
            found_volumes: 5,
            missing_indices: vec![2],
        };
        assert!(!degraded.is_healthy());
        assert!(degraded.is_degraded());
        assert!(!degraded.is_incomplete());

        let incomplete = ArchiveHealthStatus::Incomplete {
            expected_volumes: 6,
            found_volumes: 2,
            missing_indices: vec![1, 2, 3, 4],
            reason: "not enough shards for full verification".to_string(),
        };
        assert!(!incomplete.is_healthy());
        assert!(!incomplete.is_degraded());
        assert!(incomplete.is_incomplete());
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn test_r4_m28_drop_inside_tokio_runtime_offloads_rollback() {
        let temp = tempfile::TempDir::new().unwrap();
        let out_dir = temp.path().join("out");
        fs::create_dir_all(&out_dir).unwrap();
        let target = out_dir.join("target.bin");
        fs::write(&target, b"original").unwrap();

        LAST_DROP_USED_SPAWN_BLOCKING.store(false, Ordering::SeqCst);
        {
            let mut ctx = ExtractionContext::new();
            ctx.set_canonical_output_dir(fs::canonicalize(&out_dir).unwrap())
                .unwrap();
            ctx.set_overwrite(true);
            let payload = Bytes::from_static(b"updated");
            let hash = era_crypto::hash(&payload);
            ctx.register_single_chunk_file(0, hash, target.clone(), payload.len() as u64);
            let mut stats = ExtractStats::default();
            ctx.process_chunks(vec![(hash, payload)].into(), &mut stats)
                .unwrap();
        }
        assert!(
            LAST_DROP_USED_SPAWN_BLOCKING.load(Ordering::SeqCst),
            "R4-M28: Drop inside Tokio runtime must offload backup restore via spawn_blocking"
        );
        for _ in 0..50 {
            if fs::read(&target).ok().as_deref() == Some(b"original".as_slice()) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(fs::read(&target).unwrap(), b"original");
    }

    #[test]
    fn r4_m30_verification_context_does_not_mask_missing_chunk_with_duplicate() {
        let mut ctx = VerificationContext::new(1);
        ctx.file_chunk_counts.push(2);

        let d1 = Bytes::from_static(b"chunk-one-bytes");
        let h1 = era_crypto::hash(&d1);
        let d2 = Bytes::from_static(b"chunk-two-bytes");
        let h2 = era_crypto::hash(&d2);

        ctx.expected_chunks
            .entry(h1)
            .or_default()
            .push((0, 0, d1.len() as u64));
        ctx.expected_chunks
            .entry(h2)
            .or_default()
            .push((0, 1, d2.len() as u64));

        let mut stats = VerifyStats::default();
        // Deliver H1 twice, never deliver H2
        ctx.process_chunks(&[(h1, d1.clone()), (h1, d1)], 0, &mut stats);
        ctx.check_file_completeness(&mut stats, |_| "dup_mask.bin".to_string());

        assert_eq!(
            stats.files_incomplete, 1,
            "R4-M30: duplicate delivery of chunk 0 must NOT mask missing chunk 1: {stats:?}"
        );
        assert_eq!(stats.files_verified, 0);
        assert!(!stats.is_ok());
    }

    #[test]
    fn r5_m20_extract_and_verify_reject_chunk_hash_mismatch() {
        let temp = tempfile::TempDir::new().unwrap();
        let out_dir = temp.path().join("out");
        fs::create_dir_all(&out_dir).unwrap();
        let target = out_dir.join("tampered.bin");

        let legit = Bytes::from_static(b"expected-chunk-content");
        let expected_hash = era_crypto::hash(&legit);
        let tampered = Bytes::from_static(b"corrupted-chunk-conten"); // same len, different hash
        assert_eq!(legit.len(), tampered.len());

        // Extraction must fail closed on BLAKE3 hash mismatch rather than writing tampered payload.
        {
            let mut ctx = ExtractionContext::new();
            ctx.set_canonical_output_dir(fs::canonicalize(&out_dir).unwrap())
                .unwrap();
            ctx.register_single_chunk_file(0, expected_hash, target.clone(), legit.len() as u64);
            let mut stats = ExtractStats::default();
            let err = ctx
                .process_chunks(vec![(expected_hash, tampered.clone())].into(), &mut stats)
                .expect_err("R5-M20: ExtractionContext must verify BLAKE3 hash before writing");
            assert!(matches!(err, EraError::IntegrityError(_)), "{err:?}");
        }
        assert!(!target.exists());

        // Verification must NOT call record_verified_chunk when hash mismatches.
        let mut vctx = VerificationContext::new(1);
        vctx.file_chunk_counts.push(1);
        vctx.expected_chunks
            .entry(expected_hash)
            .or_default()
            .push((0, 0, legit.len() as u64));
        let mut vstats = VerifyStats::default();
        vctx.process_chunks(&[(expected_hash, tampered)], 0, &mut vstats);
        vctx.check_file_completeness(&mut vstats, |_| "tampered.bin".to_string());
        assert_eq!(
            vstats.files_verified, 0,
            "R5-M20: hash mismatch must NOT increment files_verified: {vstats:?}"
        );
        assert_eq!(vstats.files_incomplete, 1);
    }

    #[test]
    fn r5_m21_drop_cleans_up_created_output_paths_without_explicit_abort() {
        let temp = tempfile::TempDir::new().unwrap();
        let out_dir = temp.path().join("out");
        fs::create_dir_all(&out_dir).unwrap();
        let target = out_dir.join("new_partial.bin");

        {
            let mut ctx = ExtractionContext::new();
            ctx.set_canonical_output_dir(fs::canonicalize(&out_dir).unwrap())
                .unwrap();
            let payload = Bytes::from_static(b"new-file-payload");
            let hash = era_crypto::hash(&payload);
            ctx.register_single_chunk_file(0, hash, target.clone(), payload.len() as u64);
            let mut stats = ExtractStats::default();
            ctx.process_chunks(vec![(hash, payload)].into(), &mut stats)
                .unwrap();
            assert!(target.exists());
            // Dropped without commit/clear -> simulates async cancel / early return!
        }

        assert!(
            !target.exists(),
            "R5-M21: Drop for ExtractionContext must unlink uncommitted created_output_paths"
        );
    }
}
