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

    /// Set the canonical output directory for path containment checking
    pub fn set_canonical_output_dir(&mut self, path: PathBuf) {
        #[cfg(unix)]
        {
            self.root_dir_fd = open_root_dir_fd(&path).ok();
        }
        self.canonical_output_dir = Some(path);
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

    /// Remove sibling backup files after extraction and metadata restoration succeed.
    pub(crate) async fn commit_overwritten_backups(&mut self) {
        let backups = std::mem::take(&mut self.overwritten_backups);
        if backups.is_empty() {
            return;
        }
        #[cfg(unix)]
        let canonical_dir = self.canonical_output_dir.clone();
        if let Err(err) = tokio::task::spawn_blocking(move || {
            #[cfg(unix)]
            let root_fd = canonical_dir
                .as_deref()
                .and_then(|d| open_root_dir_fd(d).ok());
            for record in backups {
                #[cfg(unix)]
                if let Some(ref root) = root_fd {
                    if let Ok(parent_fd) =
                        open_parent_dir_no_follow(root, &record.rel_parent, false)
                    {
                        if let Err(errno) =
                            rustix::fs::unlinkat(&parent_fd, &record.backup_name, AtFlags::empty())
                        {
                            if errno != rustix::io::Errno::NOENT {
                                warn!(
                                    "Failed to delete overwrite backup {}: {}",
                                    record.backup_path.display(),
                                    std::io::Error::from_raw_os_error(errno.raw_os_error())
                                );
                            }
                        }
                        continue;
                    }
                }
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

    /// Restore sibling backups back to their original paths after failed extraction cleanup.
    pub(crate) async fn restore_overwritten_backups(&mut self) {
        let backups = std::mem::take(&mut self.overwritten_backups);
        if backups.is_empty() {
            return;
        }
        #[cfg(unix)]
        let canonical_dir = self.canonical_output_dir.clone();
        if let Err(err) = tokio::task::spawn_blocking(move || {
            restore_overwritten_backups_sync(backups, canonical_dir.as_deref());
        })
        .await
        {
            warn!("Overwrite backup restore task failed: {}", err);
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

    /// Take the hardlink identity anchors that still belong to incomplete output files.
    pub(crate) fn take_identity_links(&mut self) -> Vec<PathBuf> {
        let mut links = Vec::new();
        #[cfg(unix)]
        for state in self.lazy_multi_chunk_files.values_mut() {
            state.identity_name = None;
            if let Some(link) = state.identity_link.take() {
                links.push(link);
            }
        }
        links
    }

    /// Remove identity anchors left after a successful extraction pass.
    pub(crate) async fn commit_identity_links(&mut self) {
        let links = self.take_identity_links();
        if links.is_empty() {
            return;
        }
        if let Err(err) = tokio::task::spawn_blocking(move || {
            for link in links {
                if let Err(e) = fs::remove_file(&link) {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        warn!(
                            "Failed to remove extraction identity link {}: {}",
                            link.display(),
                            e
                        );
                    }
                }
            }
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

    fn open_or_get_lazy_handle(&mut self, file_idx: usize) -> Result<&mut File> {
        if self.open_multi_chunk_handles.contains_key(&file_idx) {
            self.touch_open_handle_lru(file_idx);
            return self
                .open_multi_chunk_handles
                .get_mut(&file_idx)
                .ok_or_else(|| {
                    EraError::IntegrityError(
                        "Open extraction file handle missing from cache".into(),
                    )
                });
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
                let (file, backup) = open_new_output_at(
                    &parent_fd,
                    &rel_parent,
                    &file_name,
                    &output_path,
                    self.overwrite,
                )?;
                if let Err(err) = file.set_len(expected_size) {
                    drop(file);
                    let _ = rustix::fs::unlinkat(&parent_fd, &file_name, AtFlags::empty());
                    if let Some(bak) = backup {
                        let _ = rustix::fs::renameat(
                            &parent_fd,
                            &bak.backup_name,
                            &parent_fd,
                            &bak.file_name,
                        );
                    }
                    return Err(EraError::Io(err));
                }

                use std::os::unix::fs::MetadataExt;
                let meta = file.metadata()?;
                let (id_link, id_name) =
                    match create_identity_link_at(&parent_fd, &file_name, &output_path) {
                        Ok(pair) => pair,
                        Err(err) => {
                            drop(file);
                            let _ = rustix::fs::unlinkat(&parent_fd, &file_name, AtFlags::empty());
                            if let Some(bak) = backup {
                                let _ = rustix::fs::renameat(
                                    &parent_fd,
                                    &bak.backup_name,
                                    &parent_fd,
                                    &bak.file_name,
                                );
                            }
                            return Err(EraError::Io(err));
                        }
                    };

                self.created_output_paths.push(output_path);
                if let Some(bak) = backup {
                    self.overwritten_backups.push(bak);
                }
                if let Some(state) = self.lazy_multi_chunk_files.get_mut(&file_idx) {
                    state.initialized = true;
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
                if let Some(state) = self.lazy_multi_chunk_files.get_mut(&file_idx) {
                    state.initialized = true;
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
        self.open_multi_chunk_handles
            .get_mut(&file_idx)
            .ok_or_else(|| {
                EraError::IntegrityError("Newly opened extraction handle missing from cache".into())
            })
    }

    fn ensure_contained_output_target(&self, output_path: &Path) -> Result<()> {
        let canonical_output_dir = self.canonical_output_dir.as_ref().ok_or_else(|| {
            EraError::Security("Canonical output directory not initialized".into())
        })?;
        enforce_output_containment(output_path, canonical_output_dir)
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

            let backup = match rustix::fs::statat(&parent_fd, &file_name, AtFlags::SYMLINK_NOFOLLOW)
            {
                Ok(st) => {
                    if rustix::fs::FileType::from_raw_mode(st.st_mode)
                        == rustix::fs::FileType::Directory
                    {
                        let _ = rustix::fs::unlinkat(&parent_fd, &stage_name, AtFlags::empty());
                        return Err(EraError::Io(std::io::Error::new(
                            std::io::ErrorKind::IsADirectory,
                            format!("Cannot overwrite directory '{}'", output_path.display()),
                        )));
                    }
                    let backup_name =
                        allocate_unique_dotfile_at(&parent_fd, ".era_overwrite_backup_")?;
                    if let Err(errno) =
                        rustix::fs::renameat(&parent_fd, &file_name, &parent_fd, &backup_name)
                    {
                        let _ = rustix::fs::unlinkat(&parent_fd, &stage_name, AtFlags::empty());
                        return Err(EraError::Io(std::io::Error::from_raw_os_error(
                            errno.raw_os_error(),
                        )));
                    }
                    Some(OverwrittenBackupRecord {
                        original_path: output_path.to_path_buf(),
                        backup_path: output_path.with_file_name(&backup_name),
                        rel_parent,
                        file_name: file_name.clone(),
                        backup_name,
                    })
                }
                Err(errno) if errno == rustix::io::Errno::NOENT => None,
                Err(errno) => {
                    let _ = rustix::fs::unlinkat(&parent_fd, &stage_name, AtFlags::empty());
                    return Err(EraError::Io(std::io::Error::from_raw_os_error(
                        errno.raw_os_error(),
                    )));
                }
            };

            if let Err(errno) =
                rustix::fs::renameat(&parent_fd, &stage_name, &parent_fd, &file_name)
            {
                let _ = rustix::fs::unlinkat(&parent_fd, &stage_name, AtFlags::empty());
                if let Some(bak) = backup {
                    let _ = rustix::fs::renameat(
                        &parent_fd,
                        &bak.backup_name,
                        &parent_fd,
                        &bak.file_name,
                    );
                }
                return Err(EraError::Io(std::io::Error::from_raw_os_error(
                    errno.raw_os_error(),
                )));
            }

            self.created_output_paths.push(output_path.to_path_buf());
            if let Some(bak) = backup {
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
                    charge_output_budget(self.max_total_output_bytes, stats, data.len() as u64)?;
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

                        if !already_written {
                            charge_output_budget(
                                self.max_total_output_bytes,
                                stats,
                                data.len() as u64,
                            )?;
                        }

                        let file = self.open_or_get_lazy_handle(file_idx)?;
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
                                #[cfg(unix)]
                                if let Some(identity_name) = state.identity_name.as_ref() {
                                    let unlinked_via_fd = self
                                        .root_dir_fd
                                        .as_ref()
                                        .and_then(|root| {
                                            open_parent_dir_no_follow(
                                                root,
                                                &state.rel_parent,
                                                false,
                                            )
                                            .ok()
                                        })
                                        .is_some_and(|parent_fd| {
                                            rustix::fs::unlinkat(
                                                &parent_fd,
                                                identity_name,
                                                AtFlags::empty(),
                                            )
                                            .is_ok()
                                        });
                                    if !unlinked_via_fd {
                                        if let Some(identity_link) = state.identity_link.as_ref() {
                                            if let Err(err) = fs::remove_file(identity_link) {
                                                if err.kind() != std::io::ErrorKind::NotFound {
                                                    warn!(
                                                        "Failed to remove extraction identity link {}: {}",
                                                        identity_link.display(),
                                                        err
                                                    );
                                                }
                                            }
                                        }
                                    }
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
        #[cfg(unix)]
        for state in self.lazy_multi_chunk_files.values_mut() {
            if let Some(identity_name) = state.identity_name.take() {
                if let Some(ref root) = self.root_dir_fd {
                    if let Ok(parent_fd) = open_parent_dir_no_follow(root, &state.rel_parent, false)
                    {
                        let _ = rustix::fs::unlinkat(&parent_fd, identity_name, AtFlags::empty());
                    }
                }
            }
            if let Some(link) = state.identity_link.take() {
                let _ = fs::remove_file(link);
            }
        }
        let backups = std::mem::take(&mut self.overwritten_backups);
        if !backups.is_empty() {
            restore_overwritten_backups_sync(backups, self.canonical_output_dir.as_deref());
        }
    }
}

fn charge_output_budget(
    max_total_output_bytes: Option<u64>,
    stats: &mut ExtractStats,
    write_len: u64,
) -> Result<()> {
    let next = stats.bytes_written.checked_add(write_len).ok_or_else(|| {
        EraError::Security("Extraction output size overflow: possible decompression bomb".into())
    })?;
    stats.bytes_written = next;
    if let Some(budget) = max_total_output_bytes {
        if stats.bytes_written > budget {
            return Err(EraError::Security(format!(
                "Extraction output budget exceeded: wrote {} bytes to disk in one pass, configured limit is {budget} bytes (possible decompression bomb, deduplicated fan-out, or oversized archive)",
                stats.bytes_written
            )));
        }
    }
    Ok(())
}

fn restore_overwritten_backups_sync(
    backups: Vec<OverwrittenBackupRecord>,
    canonical_output_dir: Option<&Path>,
) {
    #[cfg(unix)]
    let root_fd = canonical_output_dir.and_then(|d| open_root_dir_fd(d).ok());
    #[cfg(not(unix))]
    let _ = canonical_output_dir;

    for record in backups.into_iter().rev() {
        #[cfg(unix)]
        if let Some(ref root) = root_fd {
            if let Ok(parent_fd) = open_parent_dir_no_follow(root, &record.rel_parent, false) {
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
                continue;
            }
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
fn open_new_output_at(
    parent_fd: &OwnedFd,
    rel_parent: &Path,
    file_name: &std::ffi::OsStr,
    output_path: &Path,
    overwrite: bool,
) -> std::io::Result<(File, Option<OverwrittenBackupRecord>)> {
    let mut backup = None;
    if overwrite {
        match rustix::fs::statat(parent_fd, file_name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => {
                if rustix::fs::FileType::from_raw_mode(st.st_mode)
                    == rustix::fs::FileType::Directory
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::IsADirectory,
                        format!("Cannot overwrite directory '{}'", output_path.display()),
                    ));
                }
                let backup_name = allocate_unique_dotfile_at(parent_fd, ".era_overwrite_backup_")?;
                rustix::fs::renameat(parent_fd, file_name, parent_fd, &backup_name)
                    .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
                backup = Some(OverwrittenBackupRecord {
                    original_path: output_path.to_path_buf(),
                    backup_path: output_path.with_file_name(&backup_name),
                    rel_parent: rel_parent.to_path_buf(),
                    file_name: file_name.to_os_string(),
                    backup_name,
                });
            }
            Err(errno) if errno == rustix::io::Errno::NOENT => {}
            Err(errno) => return Err(std::io::Error::from_raw_os_error(errno.raw_os_error())),
        }
    }
    match rustix::fs::openat(
        parent_fd,
        file_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o644),
    ) {
        Ok(fd) => Ok((File::from(fd), backup)),
        Err(errno) => {
            if let Some(bak) = backup {
                let _ =
                    rustix::fs::renameat(parent_fd, &bak.backup_name, parent_fd, &bak.file_name);
            }
            Err(std::io::Error::from_raw_os_error(errno.raw_os_error()))
        }
    }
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
    #[cfg(unix)]
    {
        let root_fd = open_root_dir_fd(canonical_output_dir)?;
        let (rel_parent, _file_name) = relative_target_in_root(output_path, canonical_output_dir)?;
        let _parent_fd = open_parent_dir_no_follow(&root_fd, &rel_parent, true)?;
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
    /// Number of chunks found per file
    pub file_chunks_found: Vec<usize>,
}

impl VerificationContext {
    /// Create a new verification context with given file count
    pub fn new(file_count: usize) -> Self {
        Self {
            expected_chunks: HashMap::new(),
            expected_packed_chunks: HashMap::new(),
            file_chunk_counts: Vec::with_capacity(file_count),
            file_chunks_found: vec![0; file_count],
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
            }

            // Track which files got their chunks
            if let Some(file_refs) = self.expected_chunks.get(hash) {
                for (file_idx, _, expected_len) in file_refs {
                    if data.len() as u64 == *expected_len {
                        self.file_chunks_found[*file_idx] += 1;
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
            if let Some(packed) = self.expected_packed_chunks.get(hash) {
                if data.len() as u64 != packed.expected_outer_len {
                    stats.errors.push(format!(
                        "Block {}: packed chunk length mismatch (expected {}, got {})",
                        block_index,
                        packed.expected_outer_len,
                        data.len()
                    ));
                    continue;
                }
                for entry in &packed.entries {
                    match unpack_file(data, entry.file_index_in_pack) {
                        Ok(unpacked) => {
                            if unpacked.len() as u64 == entry.expected_file_size {
                                self.file_chunks_found[entry.file_idx] += 1;
                            } else {
                                stats.errors.push(format!(
                                    "Block {}: packed file {} unpacked length mismatch (expected {}, got {})",
                                    block_index,
                                    entry.file_idx,
                                    entry.expected_file_size,
                                    unpacked.len()
                                ));
                            }
                        }
                        Err(err) => {
                            stats.errors.push(format!(
                                "Block {}: failed to unpack packed file {}: {}",
                                block_index, entry.file_idx, err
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
}
