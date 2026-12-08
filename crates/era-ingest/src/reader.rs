//! File reading utilities.

use crate::chunker::{Chunker, ChunkerConfig, StreamingChunker};
use crate::entry::{FileEntry, FileType};
use bytes::Bytes;
use era_common::{ChunkHash, EraError, Result, UniqueChunk};
use futures::stream::{Stream, StreamExt};
use glob::Pattern;
use ignore::WalkBuilder;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use tokio::fs::File;
use tokio::io::{AsyncReadExt, BufReader};
// use tracing::{debug, warn};

/// Threshold for using CDC chunking (files larger than this use chunking)
const CDC_THRESHOLD: usize = 256 * 1024; // 256KB

/// Configuration for directory scanning
#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Root directory to scan
    pub root: PathBuf,
    /// Glob patterns to include
    pub include_patterns: Vec<String>,
    /// Glob patterns to exclude
    pub exclude_patterns: Vec<String>,
    /// Whether to extract extended attributes
    pub extract_xattrs: bool,
    /// Whether to extract ACLs (platform specific)
    pub extract_acls: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            root: PathBuf::from("."),
            include_patterns: Vec::new(),
            exclude_patterns: Vec::new(),
            extract_xattrs: true,
            extract_acls: true,
        }
    }
}

/// Scanner for traversing directories and collecting metadata
pub struct DirectoryScanner {
    options: ScanOptions,
    include_globs: Vec<Pattern>,
    exclude_globs: Vec<Pattern>,
}

impl DirectoryScanner {
    /// Create a new directory scanner
    pub fn new(mut options: ScanOptions) -> Result<Self> {
        let compile_globs = |raw: &[String]| -> Result<Vec<Pattern>> {
            raw.iter()
                .map(|p| {
                    let normalized = p.strip_prefix("./").unwrap_or(p);
                    Pattern::new(normalized).map_err(|e| EraError::InvalidFormat(e.to_string()))
                })
                .collect()
        };
        let include_globs = compile_globs(&options.include_patterns)?;
        let exclude_globs = compile_globs(&options.exclude_patterns)?;

        // Canonicalize root path if possible
        if let Ok(canon) = options.root.canonicalize() {
            options.root = canon;
        }

        Ok(Self {
            options,
            include_globs,
            exclude_globs,
        })
    }

    /// Scan the directory tree and return an iterator of file entries
    pub fn scan(&self) -> impl Iterator<Item = Result<FileEntry>> + '_ {
        WalkBuilder::new(&self.options.root)
            .standard_filters(true)
            .add_custom_ignore_filename(".gitignore")
            .add_custom_ignore_filename(".ignore")
            .add_custom_ignore_filename(".eraignore")
            .build()
            .filter_map(move |entry| {
                let entry = match entry {
                    Ok(e) => e,
                    Err(e) => {
                        let io_err = std::io::Error::other(e);
                        return Some(Err(EraError::Io(io_err)));
                    }
                };

                // Skip the root directory itself so we never emit an empty relative path entry.
                if entry.path() == self.options.root {
                    return None;
                }

                let path = entry.path();
                let Ok(rel_path) = path.strip_prefix(&self.options.root) else {
                    return Some(Err(EraError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "scanned path {} escaped root {}",
                            path.display(),
                            self.options.root.display()
                        ),
                    ))));
                };

                // Match globs against the relative path (never exposing host parent components).
                if !self.should_include(rel_path) {
                    return None;
                }

                // Metadata extraction
                match self.create_file_entry(path) {
                    Ok(file_entry) => Some(Ok(file_entry)),
                    Err(e) => Some(Err(e)),
                }
            })
    }

    /// Check if a relative path matches any compiled glob pattern.
    /// Falls back to lossy UTF-8 matching so non-UTF-8 filenames cannot bypass excludes.
    fn matches_rel_globs(globs: &[Pattern], rel_path: &Path) -> bool {
        if rel_path.to_str().is_some() {
            globs.iter().any(|p| p.matches_path(rel_path))
        } else {
            let lossy = rel_path.to_string_lossy();
            globs.iter().any(|p| p.matches(&lossy))
        }
    }

    /// Check if a relative path should be included based on globs.
    fn should_include(&self, rel_path: &Path) -> bool {
        // If includes are specified, path must match at least one
        if !self.include_globs.is_empty() && !Self::matches_rel_globs(&self.include_globs, rel_path)
        {
            return false;
        }

        // Must not match any excludes
        !Self::matches_rel_globs(&self.exclude_globs, rel_path)
    }

    /// Create a FileEntry with full metadata
    fn create_file_entry(&self, path: &Path) -> Result<FileEntry> {
        let (mut entry, lmeta) =
            FileEntry::from_path_with_meta(path, &self.options.root).map_err(EraError::Io)?;

        // Skip xattrs/ACLs for symlinks and eliminate symlink-swap TOCTOU via FD-pinned extraction on Unix.
        if entry.file_type != FileType::Symlink
            && (self.options.extract_xattrs || self.options.extract_acls)
        {
            #[cfg(unix)]
            {
                self.extract_unix_metadata_pinned(path, &lmeta, &mut entry)?;
            }
            #[cfg(not(unix))]
            {
                let _ = lmeta;
                if self.options.extract_xattrs {
                    entry.xattrs = self.extract_xattrs(path)?;
                }
                if self.options.extract_acls {
                    entry.acl = self.extract_acls(path);
                }
            }
        }

        Ok(entry)
    }

    #[cfg(unix)]
    fn extract_unix_metadata_pinned(
        &self,
        path: &Path,
        lmeta: &std::fs::Metadata,
        entry: &mut FileEntry,
    ) -> Result<()> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        if lmeta.file_type().is_symlink() {
            return Ok(());
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        let flags = libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | if entry.file_type == FileType::Directory {
                libc::O_DIRECTORY
            } else {
                0
            };
        opts.custom_flags(flags);
        let Ok(file) = opts.open(path) else {
            return Ok(());
        };
        let Ok(fmeta) = file.metadata() else {
            return Ok(());
        };
        let type_matches = match entry.file_type {
            FileType::File => fmeta.is_file(),
            FileType::Directory => fmeta.is_dir(),
            FileType::Symlink => false,
        };
        if !type_matches || fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
            return Err(EraError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "file identity or type changed during pinned metadata extraction: {}",
                    path.display()
                ),
            )));
        }

        if self.options.extract_xattrs {
            use xattr::FileExt;
            let mut xattrs = BTreeMap::new();
            if let Ok(iter) = file.list_xattr() {
                for name in iter {
                    let Some(name_str) = name.to_str() else {
                        return Err(EraError::InvalidFormat(format!(
                            "non-UTF-8 xattr name on {}",
                            path.display()
                        )));
                    };
                    if let Ok(Some(val)) = file.get_xattr(name_str) {
                        xattrs.insert(name_str.to_string(), val);
                    }
                }
            }
            entry.xattrs = xattrs;
        }

        if self.options.extract_acls {
            #[cfg(target_os = "linux")]
            {
                use std::os::fd::AsRawFd;
                let fd_path = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
                entry.acl = self.extract_acls(&fd_path);
            }
            #[cfg(not(target_os = "linux"))]
            {
                let acl = self.extract_acls(path);
                if let Ok(post_lmeta) = std::fs::symlink_metadata(path) {
                    if post_lmeta.dev() == fmeta.dev() && post_lmeta.ino() == fmeta.ino() {
                        entry.acl = acl;
                    }
                }
            }
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn extract_xattrs(&self, path: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
        let mut xattrs = BTreeMap::new();
        if let Ok(iter) = xattr::list(path) {
            for name in iter {
                let Some(name_str) = name.to_str() else {
                    return Err(EraError::InvalidFormat(format!(
                        "non-UTF-8 xattr name on {}",
                        path.display()
                    )));
                };
                if let Ok(Some(val)) = xattr::get(path, name_str) {
                    xattrs.insert(name_str.to_string(), val);
                }
            }
        }
        Ok(xattrs)
    }

    /// Extract Access Control Lists (ACLs)
    fn extract_acls(&self, path: &Path) -> Option<Vec<u8>> {
        use crate::acl::AclData;
        use exacl::{getfacl, AclOption};

        match getfacl(path, AclOption::ACCESS_ACL) {
            Ok(entries) => {
                if entries.is_empty() {
                    return None;
                }
                AclData::from_exacl(&entries).to_bytes()
            }
            Err(_) => None,
        }
    }
}

/// Open a regular file safely without following symlinks or blocking on FIFOs/devices.
pub(crate) fn open_regular_file_std(path: &Path) -> std::io::Result<(std::fs::File, u64)> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("not a regular file: {}", path.display()),
        ));
    }
    Ok((file, metadata.len()))
}

/// Reader for ingesting files
pub struct FileReader {
    /// Buffer size for reading
    buffer_size: usize,
    /// Whether to use CDC for large files
    use_cdc: bool,
    /// CDC configuration
    chunker_config: ChunkerConfig,
}

impl FileReader {
    /// Create a new file reader
    pub fn new() -> Self {
        Self {
            buffer_size: 64 * 1024, // 64KB default
            use_cdc: false,         // MVP compatibility: disabled by default
            chunker_config: ChunkerConfig::default(),
        }
    }

    /// Create a file reader with CDC enabled
    pub fn with_cdc() -> Self {
        Self {
            buffer_size: 64 * 1024,
            use_cdc: true,
            chunker_config: ChunkerConfig::default(),
        }
    }

    /// Set the buffer size
    pub fn with_buffer_size(mut self, size: usize) -> Self {
        self.buffer_size = size.max(1);
        self
    }

    /// Enable or disable CDC chunking
    pub fn enable_cdc(mut self, enable: bool) -> Self {
        self.use_cdc = enable;
        self
    }

    /// Set custom CDC configuration.
    ///
    /// The configuration is validated when chunking runs; invalid sizes are
    /// reported as `EraError::InvalidConfig` instead of panicking.
    pub fn with_chunker_config(mut self, config: ChunkerConfig) -> Self {
        self.chunker_config = config;
        self
    }

    /// Read an entire file as a single chunk
    ///
    /// This is the original MVP behavior, kept for backward compatibility.
    /// For large files, consider using `read_file_chunked` instead.
    ///
    /// Note: Hashing is offloaded to a blocking thread to avoid blocking
    /// the async runtime with CPU-intensive work.
    async fn open_regular_file(path: &Path) -> Result<(File, u64)> {
        let owned = path.to_path_buf();
        let (std_file, len) = tokio::task::spawn_blocking(move || open_regular_file_std(&owned))
            .await
            .map_err(|e| EraError::AsyncError(format!("Open task failed: {e}")))?
            .map_err(EraError::Io)?;
        Ok((File::from_std(std_file), len))
    }

    async fn read_opened_bytes(&self, file: File, file_len: u64) -> Result<Vec<u8>> {
        const MAX_INITIAL_READ_CAP: usize = 16 * 1024 * 1024;
        let cap = usize::try_from(file_len)
            .unwrap_or(self.buffer_size)
            .min(MAX_INITIAL_READ_CAP);
        let mut reader = BufReader::with_capacity(self.buffer_size, file);
        let mut data = Vec::with_capacity(cap);
        reader.read_to_end(&mut data).await.map_err(EraError::Io)?;
        Ok(data)
    }

    pub async fn read_file(&self, path: &Path) -> Result<UniqueChunk> {
        let (file, file_len) = Self::open_regular_file(path).await?;
        let data = self.read_opened_bytes(file, file_len).await?;

        // Offload CPU-bound hashing to blocking thread
        let chunk = tokio::task::spawn_blocking(move || {
            let hash = era_crypto::hash(&data);
            UniqueChunk::new(Bytes::from(data), hash)
        })
        .await
        .map_err(|e| EraError::AsyncError(format!("Hash task failed: {}", e)))?;

        Ok(chunk)
    }

    /// Read a file with automatic chunking for large files (Async Stream)
    ///
    /// With CDC enabled, files exceeding the smaller of `CDC_THRESHOLD` and
    /// the configured maximum chunk size are split using streaming FastCDC.
    pub async fn read_file_chunked_stream(
        &self,
        path: &Path,
    ) -> Result<std::pin::Pin<Box<dyn Stream<Item = Result<UniqueChunk>> + Send>>> {
        self.chunker_config.validate()?;
        let (file, file_len) = Self::open_regular_file(path).await?;
        self.read_file_chunked_stream_opened(file, file_len).await
    }

    pub(crate) async fn read_file_chunked_stream_opened(
        &self,
        file: File,
        file_len: u64,
    ) -> Result<std::pin::Pin<Box<dyn Stream<Item = Result<UniqueChunk>> + Send>>> {
        let single_chunk_limit = CDC_THRESHOLD.min(self.chunker_config.max_size);
        if !self.use_cdc {
            let data = self.read_opened_bytes(file, file_len).await?;
            let chunk = tokio::task::spawn_blocking(move || {
                let hash = era_crypto::hash(&data);
                UniqueChunk::new(Bytes::from(data), hash)
            })
            .await
            .map_err(|e| EraError::AsyncError(format!("Hash task failed: {}", e)))?;
            return Ok(Box::pin(futures::stream::once(async move {
                Ok::<UniqueChunk, EraError>(chunk)
            })));
        }

        let buf_reader = BufReader::with_capacity(self.buffer_size, file);
        if usize::try_from(file_len).is_ok_and(|size| size <= single_chunk_limit) {
            let cap = (file_len as usize)
                .min(single_chunk_limit)
                .saturating_add(1);
            let mut reader = buf_reader;
            let mut data = Vec::with_capacity(cap);
            (&mut reader)
                .take((single_chunk_limit as u64).saturating_add(1))
                .read_to_end(&mut data)
                .await
                .map_err(EraError::Io)?;
            if data.len() <= single_chunk_limit {
                let chunk = tokio::task::spawn_blocking(move || {
                    let hash = era_crypto::hash(&data);
                    UniqueChunk::new(Bytes::from(data), hash)
                })
                .await
                .map_err(|e| EraError::AsyncError(format!("Hash task failed: {}", e)))?;
                return Ok(Box::pin(futures::stream::once(async move {
                    Ok::<UniqueChunk, EraError>(chunk)
                })));
            }
            // Concurrent append grew the file past `single_chunk_limit` after `open()`;
            // stitch already-read prefix with remaining FD bytes into StreamingChunker.
            let combined = AsyncReadExt::chain(std::io::Cursor::new(data), reader);
            let streaming = StreamingChunker::new(combined, self.chunker_config.clone());
            return Ok(Box::pin(streaming.into_stream()));
        }

        let streaming = StreamingChunker::new(buf_reader, self.chunker_config.clone());

        Ok(Box::pin(streaming.into_stream()))
    }

    /// Async method returning Vec (for compatibility)
    pub async fn read_file_chunked(&self, path: &Path) -> Result<Vec<UniqueChunk>> {
        let mut stream = self.read_file_chunked_stream(path).await?;
        let mut chunks = Vec::new();
        while let Some(res) = stream.next().await {
            chunks.push(res?);
        }
        Ok(chunks)
    }

    /// Read a file and split into chunks using FastCDC
    ///
    /// Always uses CDC chunking regardless of file size.
    /// Note: Chunking and hashing are offloaded to a blocking thread.
    pub async fn read_file_cdc(&self, path: &Path) -> Result<Vec<UniqueChunk>> {
        let config = self.chunker_config.clone();
        let data = self.read_bytes(path).await?;

        // Offload CPU-bound chunking + hashing to blocking thread. An invalid
        // configuration is reported as an error instead of panicking.
        tokio::task::spawn_blocking(move || -> Result<Vec<UniqueChunk>> {
            let chunker = Chunker::try_new(config)?;
            Ok(chunker.chunk_all(&data))
        })
        .await
        .map_err(|e| EraError::AsyncError(format!("Chunking task failed: {}", e)))?
    }

    /// Read and hash a regular file in streaming fashion without loading all data into memory.
    ///
    /// Note: I/O and hashing are offloaded to a blocking thread.
    pub async fn hash_file(&self, path: &Path) -> Result<ChunkHash> {
        let owned = path.to_path_buf();
        tokio::task::spawn_blocking(move || -> Result<ChunkHash> {
            let (file, _) = open_regular_file_std(&owned).map_err(EraError::Io)?;
            era_crypto::hash_reader(file).map_err(EraError::Io)
        })
        .await
        .map_err(|e| EraError::AsyncError(format!("Hash task failed: {e}")))?
    }

    /// Read file contents into memory
    pub async fn read_bytes(&self, path: &Path) -> Result<Bytes> {
        let (file, file_len) = Self::open_regular_file(path).await?;
        let data = self.read_opened_bytes(file, file_len).await?;
        Ok(Bytes::from(data))
    }
}

impl Default for FileReader {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[tokio::test]
    async fn test_read_file() {
        let mut temp = NamedTempFile::new().unwrap();
        let data = b"Hello, ERA file reader!";
        temp.write_all(data).unwrap();
        temp.flush().unwrap();

        let reader = FileReader::new();
        let chunk = reader.read_file(temp.path()).await.unwrap();

        assert_eq!(chunk.data.as_ref(), data);
        assert!(!chunk.hash.as_bytes().iter().all(|&b| b == 0));
    }

    #[tokio::test]
    async fn test_hash_file() {
        let mut temp = NamedTempFile::new().unwrap();
        let data = b"Test data for hashing";
        temp.write_all(data).unwrap();
        temp.flush().unwrap();

        let reader = FileReader::new();
        let hash1 = reader.hash_file(temp.path()).await.unwrap();
        let hash2 = era_crypto::hash(data);

        assert_eq!(hash1, hash2);
    }
}
#[cfg(test)]
mod scanner_tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;
    use tempfile::TempDir;

    #[test]
    fn test_directory_scanner() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();

        // Create directory structure
        std::fs::create_dir(root.join("subdir")).unwrap();
        {
            let mut f = File::create(root.join("file1.txt")).unwrap();
            f.write_all(b"content").unwrap();
        }
        {
            let mut f = File::create(root.join("subdir/file2.txt")).unwrap();
            f.write_all(b"content2").unwrap();
        }
        {
            let mut f = File::create(root.join("ignored.log")).unwrap();
            f.write_all(b"log").unwrap();
        }

        let options = ScanOptions {
            root: root.to_path_buf(),
            include_patterns: vec![],
            exclude_patterns: vec!["**/*.log".to_string()],
            extract_xattrs: true,
            extract_acls: true,
        };

        let scanner = DirectoryScanner::new(options).expect("Failed to create scanner");
        let entries: Vec<FileEntry> = scanner.scan().map(|r| r.expect("Scan failed")).collect();

        // Debug output
        for e in &entries {
            println!("Found entry: {:?} ({:?})", e.path, e.file_type);
        }

        // Verify counts
        // Expect: root(.), subdir, file1.txt, subdir/file2.txt = 4
        // ignored.log is excluded.

        // Implementation check: Do I filter "."?
        // if entry.path() == root ... I had a comment but no code to return None.
        // So root is included.

        assert!(entries.iter().any(|e| e.path == Path::new("file1.txt")));
        assert!(entries.iter().any(|e| e.path == Path::new("subdir")));
        assert!(entries
            .iter()
            .any(|e| e.path == Path::new("subdir/file2.txt")));
        assert!(!entries
            .iter()
            .any(|e| e.path.to_string_lossy().ends_with("ignored.log")));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_entry_rejects_special_files_and_reader_rejects_non_regular() {
        use std::os::unix::fs::PermissionsExt;

        let null_path = Path::new("/dev/null");
        assert!(
            FileEntry::from_path(null_path, Path::new("/dev")).is_err(),
            "special device files must not be misclassified as Symlink"
        );
        let reader = FileReader::new();
        assert!(
            reader.read_file_chunked_stream(null_path).await.is_err(),
            "FileReader must reject non-regular files like /dev/null"
        );

        let temp = TempDir::new().unwrap();
        let secret = temp.path().join("target_file");
        std::fs::write(&secret, b"secret").unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = temp.path().join("sym");
        std::os::unix::fs::symlink(&secret, &link).unwrap();

        let scanner = DirectoryScanner::new(ScanOptions {
            root: temp.path().to_path_buf(),
            include_patterns: vec![],
            exclude_patterns: vec![],
            extract_xattrs: true,
            extract_acls: true,
        })
        .unwrap();
        let sym_entry = scanner
            .scan()
            .filter_map(|r| r.ok())
            .find(|e| e.path == Path::new("sym"))
            .expect("symlink entry");
        assert!(sym_entry.acl.is_none());
        assert!(sym_entry.xattrs.is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn r4_h04_reader_and_chunker_reject_symlinks_and_nonblocking_fifo() {
        use std::time::Duration;

        let temp = TempDir::new().unwrap();
        let target = temp.path().join("real.txt");
        std::fs::write(&target, b"secret target bytes").unwrap();

        let sym = temp.path().join("link.txt");
        std::os::unix::fs::symlink(&target, &sym).unwrap();

        let reader = FileReader::new();
        assert!(
            reader.read_file(&sym).await.is_err(),
            "FileReader::read_file must reject symlink via O_NOFOLLOW"
        );
        assert!(
            reader.hash_file(&sym).await.is_err(),
            "FileReader::hash_file must reject symlink via O_NOFOLLOW"
        );
        let chunker = Chunker::default_config();
        assert!(
            chunker.chunk_file(&sym).await.is_err(),
            "Chunker::chunk_file must reject symlink via O_NOFOLLOW"
        );

        let fifo = temp.path().join("pipe.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo command failed");
        assert!(status.success(), "mkfifo failed with status {status}");

        let read_res = tokio::time::timeout(Duration::from_millis(500), reader.read_file(&fifo))
            .await
            .expect("FileReader::read_file timed out on FIFO (missing O_NONBLOCK)");
        assert!(read_res.is_err(), "FileReader must reject FIFO");

        let chunk_res = tokio::time::timeout(Duration::from_millis(500), chunker.chunk_file(&fifo))
            .await
            .expect("Chunker::chunk_file timed out on FIFO");
        assert!(chunk_res.is_err(), "Chunker must reject FIFO");
    }

    #[test]
    fn r4_m20_scanner_skips_empty_root_and_matches_globs_rel_only() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().join("archive_root_marker");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("README.md"), b"hi").unwrap();
        std::fs::create_dir(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/nested.md"), b"nested").unwrap();

        let rel_scanner = DirectoryScanner::new(ScanOptions {
            root: root.clone(),
            include_patterns: vec!["**/*.md".to_string()],
            exclude_patterns: vec![],
            extract_xattrs: false,
            extract_acls: false,
        })
        .unwrap();
        let rel_entries: Vec<FileEntry> = rel_scanner.scan().map(|r| r.unwrap()).collect();
        assert!(
            !rel_entries.iter().any(|e| e.path.as_os_str().is_empty()),
            "DirectoryScanner must not emit empty root entry"
        );
        assert!(rel_entries.iter().any(|e| e.path == Path::new("README.md")));
        assert!(rel_entries
            .iter()
            .any(|e| e.path == Path::new("sub/nested.md")));

        // Host parent directory component must NEVER match relative include patterns.
        let host_glob_scanner = DirectoryScanner::new(ScanOptions {
            root: root.clone(),
            include_patterns: vec!["**/archive_root_marker/**".to_string()],
            exclude_patterns: vec![],
            extract_xattrs: false,
            extract_acls: false,
        })
        .unwrap();
        let leaked: Vec<FileEntry> = host_glob_scanner.scan().map(|r| r.unwrap()).collect();
        assert!(
            leaked.is_empty(),
            "host path outside root matched relative glob: {:?}",
            leaked.iter().map(|e| &e.path).collect::<Vec<_>>()
        );
    }

    #[cfg(unix)]
    #[test]
    fn r5_h20_exclude_dotstar_keeps_normal_files_and_filters_non_utf8() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let temp = TempDir::new().unwrap();
        let root = temp.path();
        std::fs::write(root.join("normal.txt"), b"ok").unwrap();
        std::fs::write(root.join(".hidden.env"), b"secret").unwrap();
        let non_utf8_secret = OsString::from_vec(b"bad_\x80.secret".to_vec());
        std::fs::write(root.join(&non_utf8_secret), b"secret").unwrap();

        let dot_scanner = DirectoryScanner::new(ScanOptions {
            root: root.to_path_buf(),
            include_patterns: vec![],
            exclude_patterns: vec![".*".to_string()],
            extract_xattrs: false,
            extract_acls: false,
        })
        .unwrap();
        let dot_entries: Vec<FileEntry> = dot_scanner.scan().map(|r| r.unwrap()).collect();
        assert!(
            dot_entries
                .iter()
                .any(|e| e.path == Path::new("normal.txt")),
            "exclude `.*` must not drop normal.txt"
        );
        assert!(
            !dot_entries
                .iter()
                .any(|e| e.path == Path::new(".hidden.env")),
            "exclude `.*` must still exclude .hidden.env"
        );

        let glob_scanner = DirectoryScanner::new(ScanOptions {
            root: root.to_path_buf(),
            include_patterns: vec![],
            exclude_patterns: vec!["*.secret".to_string()],
            extract_xattrs: false,
            extract_acls: false,
        })
        .unwrap();
        let glob_entries: Vec<FileEntry> = glob_scanner.scan().map(|r| r.unwrap()).collect();
        assert!(
            !glob_entries
                .iter()
                .any(|e| e.path.as_os_str() == non_utf8_secret.as_os_str()),
            "non-UTF-8 filename must not bypass *.secret exclude glob"
        );
    }

    #[tokio::test]
    async fn r5_m14_read_file_chunked_stream_handles_concurrent_growth() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("growing.bin");
        let initial = vec![0x11u8; 1024];
        std::fs::write(&path, &initial).unwrap();

        let (file, observed_len) = FileReader::open_regular_file(&path).await.unwrap();
        assert_eq!(observed_len, 1024);

        // Concurrent append grows the file past CDC_THRESHOLD / max_size (256 KiB).
        let extra = vec![0x22u8; 512 * 1024];
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            f.write_all(&extra).unwrap();
            f.sync_all().unwrap();
        }

        // Wait until fix extracts `read_file_chunked_stream_opened`; in RED test use
        // StreamingChunker comparison? No — we test via open helper added for testability.
        // Wait: to run RED before helper exists, use `read_file_chunked_stream`? Can't inject between open & read without helper.
        // So we add a minimal pub(crate) seam only after verifying if we want RED first: actually we add the seam together with this test!
        let reader = FileReader::with_cdc();
        let mut stream = reader
            .read_file_chunked_stream_opened(file, observed_len)
            .await
            .unwrap();
        let mut reassembled = Vec::new();
        let mut max_chunk_len = 0usize;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.unwrap();
            max_chunk_len = max_chunk_len.max(chunk.data.len());
            reassembled.extend_from_slice(&chunk.data);
        }
        assert!(
            max_chunk_len <= ChunkerConfig::default().max_size,
            "chunk size {max_chunk_len} exceeded CDC max_size after concurrent append"
        );
        let mut expected = initial;
        expected.extend_from_slice(&extra);
        assert_eq!(reassembled, expected);
    }

    #[cfg(unix)]
    #[test]
    fn r5_m09_pinned_metadata_rejects_mismatched_dev_ino_or_type() {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        let path_a = root.join("a.txt");
        let path_b = root.join("b.txt");
        std::fs::write(&path_a, b"aaa").unwrap();
        std::fs::write(&path_b, b"bbb").unwrap();

        let (mut entry, _lmeta_a) = FileEntry::from_path_with_meta(&path_a, root).unwrap();
        let lmeta_b = std::fs::symlink_metadata(&path_b).unwrap();
        let scanner = DirectoryScanner::new(ScanOptions {
            root: root.to_path_buf(),
            include_patterns: vec![],
            exclude_patterns: vec![],
            extract_xattrs: true,
            extract_acls: false,
        })
        .unwrap();

        // Opening path_a while pinned lmeta is path_b simulates swap TOCTOU: must reject.
        assert!(
            scanner
                .extract_unix_metadata_pinned(&path_a, &lmeta_b, &mut entry)
                .is_err(),
            "extract_unix_metadata_pinned must reject dev/ino mismatch against initial stat"
        );
    }
}
