//! File entry metadata.

use era_common::proto::{
    file_entry::FileType as ProtoFileType, Catalog as ProtoCatalog, ChunkRef as ProtoChunkRef,
    FileEntry as ProtoFileEntry, PackedChunkInfo as ProtoPackedChunkInfo,
};
use era_common::ChunkHash;
use prost::Message;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Type of file entry
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileType {
    /// Regular file
    File,
    /// Directory
    Directory,
    /// Symbolic link
    Symlink,
}

impl From<FileType> for ProtoFileType {
    fn from(t: FileType) -> Self {
        match t {
            FileType::File => ProtoFileType::File,
            FileType::Directory => ProtoFileType::Directory,
            FileType::Symlink => ProtoFileType::Symlink,
        }
    }
}

impl From<ProtoFileType> for FileType {
    fn from(t: ProtoFileType) -> Self {
        match t {
            ProtoFileType::File => FileType::File,
            ProtoFileType::Directory => FileType::Directory,
            ProtoFileType::Symlink => FileType::Symlink,
        }
    }
}

/// A chunk reference with offset information for multi-chunk files
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkRef {
    /// Hash of the chunk
    pub hash: ChunkHash,
    /// Offset within the file (for multi-chunk files)
    pub offset: u64,
    /// Length of the chunk
    pub length: u32,
    /// Packed chunk metadata (if this chunk contains multiple small files)
    #[serde(default)]
    pub packed_info: Option<PackedChunkInfo>,
}

impl TryFrom<&ChunkRef> for ProtoChunkRef {
    type Error = era_common::EraError;

    fn try_from(c: &ChunkRef) -> Result<Self, Self::Error> {
        let packed_info = match &c.packed_info {
            Some(p) => {
                let file_index = u32::try_from(p.file_index).map_err(|_| {
                    era_common::EraError::InvalidFormat("packed file_index exceeds u32".into())
                })?;
                let total_files = u32::try_from(p.total_files).map_err(|_| {
                    era_common::EraError::InvalidFormat("packed total_files exceeds u32".into())
                })?;
                if total_files == 0 || file_index >= total_files {
                    return Err(era_common::EraError::InvalidFormat(format!(
                        "invalid packed_info: file_index {file_index} >= total_files {total_files}"
                    )));
                }
                Some(ProtoPackedChunkInfo {
                    file_index,
                    total_files,
                })
            }
            None => None,
        };
        Ok(Self {
            hash: Some(c.hash.into()),
            offset: c.offset,
            length: c.length,
            packed_info,
        })
    }
}

impl TryFrom<ProtoChunkRef> for ChunkRef {
    type Error = era_common::EraError;

    fn try_from(p: ProtoChunkRef) -> Result<Self, Self::Error> {
        let packed_info = match p.packed_info {
            Some(i) => {
                if i.total_files == 0 || i.file_index >= i.total_files {
                    return Err(era_common::EraError::Deserialization(format!(
                        "invalid packed_info: file_index {} >= total_files {}",
                        i.file_index, i.total_files
                    )));
                }
                Some(PackedChunkInfo {
                    file_index: i.file_index as usize,
                    total_files: i.total_files as usize,
                })
            }
            None => None,
        };
        Ok(Self {
            hash: p
                .hash
                .ok_or_else(|| era_common::EraError::Deserialization("Missing chunk hash".into()))?
                .try_into()?,
            offset: p.offset,
            length: p.length,
            packed_info,
        })
    }
}

/// Information for packed chunks (multiple small files in one chunk)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackedChunkInfo {
    /// Index of this file within the packed chunk
    pub file_index: usize,
    /// Total number of files in this packed chunk
    pub total_files: usize,
}

impl ChunkRef {
    /// Create a new chunk reference for a standalone chunk
    pub fn new(hash: ChunkHash, offset: u64, length: u32) -> Self {
        Self {
            hash,
            offset,
            length,
            packed_info: None,
        }
    }

    /// Create a new chunk reference for a file in a packed chunk
    pub fn new_packed(
        hash: ChunkHash,
        offset: u64,
        length: u32,
        file_index: usize,
        total_files: usize,
    ) -> Self {
        Self {
            hash,
            offset,
            length,
            packed_info: Some(PackedChunkInfo {
                file_index,
                total_files,
            }),
        }
    }

    /// Check if this is a packed chunk reference
    pub fn is_packed(&self) -> bool {
        self.packed_info.is_some()
    }
}

/// Metadata for a file entry in the archive
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    /// Relative path within the archive
    pub path: PathBuf,
    /// Type of entry
    pub file_type: FileType,
    /// Size in bytes (0 for directories)
    pub size: u64,
    /// POSIX permissions (Unix mode bits)
    #[cfg(unix)]
    pub permissions: u32,
    #[cfg(not(unix))]
    pub permissions: u32,
    /// Modification time
    pub mtime: Option<u64>,
    /// Symlink target (if applicable)
    pub symlink_target: Option<PathBuf>,
    /// Owner UID (Unix)
    #[serde(default)]
    pub uid: Option<u32>,
    /// Owner GID (Unix)
    #[serde(default)]
    pub gid: Option<u32>,
    /// Extended attributes
    #[serde(default)]
    pub xattrs: BTreeMap<String, Vec<u8>>,
    /// Access Control List (Platform specific)
    #[serde(default)]
    pub acl: Option<Vec<u8>>,
    /// List of chunks for file content
    #[serde(default)]
    pub chunks: Vec<ChunkRef>,
}

impl FileEntry {
    /// Create a new file entry from filesystem metadata
    pub fn from_path(
        path: &std::path::Path,
        relative_to: &std::path::Path,
    ) -> std::io::Result<Self> {
        Self::from_path_with_meta(path, relative_to).map(|(entry, _)| entry)
    }

    /// Create a file entry from `path` relative to `relative_to`, returning the captured
    /// `symlink_metadata` so callers can pin subsequent metadata reads to the same inode.
    pub(crate) fn from_path_with_meta(
        path: &std::path::Path,
        relative_to: &std::path::Path,
    ) -> std::io::Result<(Self, std::fs::Metadata)> {
        let metadata = std::fs::symlink_metadata(path)?;
        let rel = path.strip_prefix(relative_to).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "path {} is outside archive root {}",
                    path.display(),
                    relative_to.display()
                ),
            )
        })?;

        let ft = metadata.file_type();
        let file_type = if ft.is_file() {
            FileType::File
        } else if ft.is_dir() {
            FileType::Directory
        } else if ft.is_symlink() {
            FileType::Symlink
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("unsupported special file type: {}", path.display()),
            ));
        };

        let relative_path = if rel.as_os_str().is_empty() && file_type == FileType::File {
            path.file_name().map(PathBuf::from).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("single-file path has no filename: {}", path.display()),
                )
            })?
        } else {
            rel.to_path_buf()
        };

        if relative_path.as_os_str().is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("relative archive path cannot be empty: {}", path.display()),
            ));
        }
        for comp in relative_path.components() {
            if matches!(
                comp,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            ) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "relative archive path contains disallowed traversal/root component: {}",
                        relative_path.display()
                    ),
                ));
            }
        }

        #[cfg(unix)]
        let permissions = {
            use std::os::unix::fs::PermissionsExt;
            metadata.permissions().mode()
        };
        #[cfg(not(unix))]
        let permissions = if metadata.permissions().readonly() {
            0o444
        } else {
            0o644
        };

        let mtime = metadata
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs());

        #[cfg(unix)]
        let (uid, gid) = {
            use std::os::unix::fs::MetadataExt;
            (Some(metadata.uid()), Some(metadata.gid()))
        };
        #[cfg(not(unix))]
        let (uid, gid) = (None, None);

        let symlink_target = if file_type == FileType::Symlink {
            std::fs::read_link(path).ok()
        } else {
            None
        };

        let entry = Self {
            path: relative_path,
            file_type,
            size: if file_type == FileType::File {
                metadata.len()
            } else {
                0
            },
            permissions,
            mtime,
            symlink_target,
            uid,
            gid,
            xattrs: BTreeMap::new(),
            acl: None,
            chunks: Vec::new(),
        };
        Ok((entry, metadata))
    }

    /// Create a file entry for a regular file
    pub fn file(path: PathBuf, size: u64) -> Self {
        Self {
            path,
            file_type: FileType::File,
            size,
            permissions: 0o644,
            mtime: None,
            symlink_target: None,
            uid: None,
            gid: None,
            xattrs: BTreeMap::new(),
            acl: None,
            chunks: Vec::new(),
        }
    }

    /// Set the chunk list
    pub fn with_chunks(mut self, chunks: Vec<ChunkRef>) -> Self {
        self.chunks = chunks;
        self
    }

    /// Check if this file has chunks
    pub fn is_chunked(&self) -> bool {
        !self.chunks.is_empty()
    }

    /// Get all chunk hashes for this file
    pub fn all_chunk_hashes(&self) -> Vec<ChunkHash> {
        self.chunks.iter().map(|c| c.hash).collect()
    }

    /// Check if this is a regular file
    pub fn is_file(&self) -> bool {
        self.file_type == FileType::File
    }

    /// Check if this is a directory
    pub fn is_dir(&self) -> bool {
        self.file_type == FileType::Directory
    }
}

impl TryFrom<&FileEntry> for ProtoFileEntry {
    type Error = era_common::EraError;

    fn try_from(e: &FileEntry) -> Result<Self, Self::Error> {
        let path = e
            .path
            .to_str()
            .ok_or_else(|| {
                era_common::EraError::InvalidFormat(format!(
                    "non-UTF-8 file path cannot be encoded losslessly: {}",
                    e.path.display()
                ))
            })?
            .to_owned();
        let symlink_target = match &e.symlink_target {
            Some(target) => Some(
                target
                    .to_str()
                    .ok_or_else(|| {
                        era_common::EraError::InvalidFormat(format!(
                            "non-UTF-8 symlink target cannot be encoded losslessly: {}",
                            target.display()
                        ))
                    })?
                    .to_owned(),
            ),
            None => None,
        };
        let chunks = e
            .chunks
            .iter()
            .map(ProtoChunkRef::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            path,
            file_type: ProtoFileType::from(e.file_type) as i32,
            size: e.size,
            permissions: e.permissions,
            mtime: e.mtime,
            symlink_target,
            uid: e.uid,
            gid: e.gid,
            xattrs: e
                .xattrs
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            acl: e.acl.clone(),
            chunks,
        })
    }
}

impl TryFrom<ProtoFileEntry> for FileEntry {
    type Error = era_common::EraError;

    fn try_from(p: ProtoFileEntry) -> Result<Self, Self::Error> {
        Ok(Self {
            path: PathBuf::from(p.path),
            file_type: ProtoFileType::try_from(p.file_type)
                .map(FileType::from)
                .map_err(|_| era_common::EraError::Deserialization("Invalid file type".into()))?,
            size: p.size,
            permissions: p.permissions,
            mtime: p.mtime,
            symlink_target: p.symlink_target.map(PathBuf::from),
            uid: p.uid,
            gid: p.gid,
            xattrs: p.xattrs.into_iter().collect(),
            acl: p.acl,
            chunks: p
                .chunks
                .into_iter()
                .map(|c| c.try_into())
                .collect::<Result<_, _>>()?,
        })
    }
}

/// Catalog of all entries in an archive
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Catalog {
    /// All file entries
    pub entries: Vec<FileEntry>,
    /// Physical location of each block in the archive.
    /// block_locations[i] corresponds to logical block index i.
    /// For non-erasure archives: length = block_count
    /// For erasure archives: length = logical block count (= stripe_count)
    ///     BlockLocation.shard_layout::Erasure already contains all shard metadata.
    #[serde(default)]
    pub block_locations: Vec<era_common::BlockLocation>,
    /// Total size of all files
    pub total_size: u64,
    /// Number of files
    pub file_count: u64,
    /// Number of directories
    pub dir_count: u64,
}

impl Catalog {
    /// Create a new empty catalog
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            block_locations: Vec::new(),
            total_size: 0,
            file_count: 0,
            dir_count: 0,
        }
    }

    /// Add an entry to the catalog
    pub fn add(&mut self, entry: FileEntry) {
        // Push first so that if allocation panics, counters remain consistent.
        let file_type = entry.file_type;
        let size = entry.size;
        self.entries.push(entry);
        match file_type {
            FileType::File => {
                self.total_size = self.total_size.saturating_add(size);
                self.file_count = self.file_count.saturating_add(1);
            }
            FileType::Directory => {
                self.dir_count = self.dir_count.saturating_add(1);
            }
            FileType::Symlink => {
                self.file_count = self.file_count.saturating_add(1);
            }
        }
    }

    /// Reserve capacity for at least `additional` more entries
    ///
    /// This is useful for batch operations where the number of entries is known upfront,
    /// reducing the number of reallocations.
    pub fn reserve(&mut self, additional: usize) {
        self.entries.reserve(additional);
        self.block_locations.reserve(additional);
    }

    /// Serialize the catalog to bytes
    pub fn to_bytes(&self) -> era_common::Result<Vec<u8>> {
        let proto = ProtoCatalog::try_from(self)?;
        Ok(proto.encode_to_vec())
    }

    /// Deserialize a catalog from bytes
    ///
    /// Uses safe deserialization with size limits to prevent DoS attacks.
    /// Maximum catalog size: 1 GB.
    pub fn from_bytes(data: &[u8]) -> era_common::Result<Self> {
        const MAX_CATALOG_SIZE: u64 = 1024 * 1024 * 1024;
        let proto =
            era_common::deserialize_proto_with_limit::<ProtoCatalog>(data, MAX_CATALOG_SIZE)
                .map_err(|e| {
                    era_common::EraError::Deserialization(format!(
                        "Failed to decode catalog: {}",
                        e
                    ))
                })?;
        proto.try_into()
    }
}

impl TryFrom<&Catalog> for ProtoCatalog {
    type Error = era_common::EraError;

    fn try_from(c: &Catalog) -> Result<Self, Self::Error> {
        let entries = c
            .entries
            .iter()
            .map(ProtoFileEntry::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            entries,
            block_locations: c.block_locations.iter().cloned().map(Into::into).collect(),
            total_size: c.total_size,
            file_count: c.file_count,
            dir_count: c.dir_count,
        })
    }
}

impl TryFrom<ProtoCatalog> for Catalog {
    type Error = era_common::EraError;

    fn try_from(p: ProtoCatalog) -> Result<Self, Self::Error> {
        const MAX_ENTRIES: usize = 10_000_000;
        const MAX_BLOCK_LOCATIONS: usize = 10_000_000;

        if p.entries.len() > MAX_ENTRIES {
            return Err(era_common::EraError::Deserialization(format!(
                "Catalog contains {} entries, exceeding maximum {}",
                p.entries.len(),
                MAX_ENTRIES
            )));
        }
        if p.block_locations.len() > MAX_BLOCK_LOCATIONS {
            return Err(era_common::EraError::Deserialization(format!(
                "Catalog contains {} block_locations, exceeding maximum {}",
                p.block_locations.len(),
                MAX_BLOCK_LOCATIONS
            )));
        }

        let block_locations = p
            .block_locations
            .into_iter()
            .map(|loc| loc.try_into())
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            entries: p
                .entries
                .into_iter()
                .map(|e| e.try_into())
                .collect::<Result<_, _>>()?,
            block_locations,
            total_size: p.total_size,
            file_count: p.file_count,
            dir_count: p.dir_count,
        })
    }
}

impl Default for Catalog {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r4_m20_from_path_rejects_outside_root_and_catalog_add_no_overflow() {
        let dir_a = tempfile::TempDir::new().unwrap();
        let dir_b = tempfile::TempDir::new().unwrap();
        let file = dir_a.path().join("outside.txt");
        std::fs::write(&file, b"hello").unwrap();

        assert!(
            FileEntry::from_path(&file, dir_b.path()).is_err(),
            "FileEntry::from_path outside relative_to must fail rather than leak host path"
        );

        let mut catalog = Catalog::new();
        catalog.add(FileEntry::file(PathBuf::from("big"), u64::MAX));
        catalog.add(FileEntry::file(PathBuf::from("one"), 1));
        assert_eq!(catalog.total_size, u64::MAX);
        assert_eq!(catalog.file_count, 2);
    }

    #[test]
    fn r5_m11_file_entry_from_path_rejects_parent_dir_traversal() {
        let dir = tempfile::TempDir::new().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(dir.path().join("outside.txt"), b"secret").unwrap();

        let escaped = root.join("../outside.txt");
        assert!(
            FileEntry::from_path(&escaped, &root).is_err(),
            "lexical strip_prefix must not permit `..` traversal in relative archive paths"
        );
    }

    #[cfg(unix)]
    #[test]
    fn r5_m12_non_utf8_file_entries_do_not_collide_via_lossy_encoding() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let p1 = PathBuf::from(OsString::from_vec(b"dup_\x80".to_vec()));
        let p2 = PathBuf::from(OsString::from_vec(b"dup_\x81".to_vec()));

        let mut c1 = Catalog::new();
        c1.add(FileEntry::file(p1, 5));
        let mut c2 = Catalog::new();
        c2.add(FileEntry::file(p2, 5));

        assert!(
            c1.to_bytes().is_err() && c2.to_bytes().is_err(),
            "non-UTF-8 paths must fail closed rather than silently colliding via lossy UTF-8"
        );
    }
}
