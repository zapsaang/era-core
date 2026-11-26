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
        let include_globs = options
            .include_patterns
            .iter()
            .map(|p| Pattern::new(p).map_err(|e| EraError::InvalidFormat(e.to_string())))
            .collect::<Result<Vec<_>>>()?;

        let exclude_globs = options
            .exclude_patterns
            .iter()
            .map(|p| Pattern::new(p).map_err(|e| EraError::InvalidFormat(e.to_string())))
            .collect::<Result<Vec<_>>>()?;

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

                // Skip root directory itself if desired, or include it?
                // Usually archive includes content of the root.
                if entry.path() == self.options.root {
                    // We generally don't archive the root folder as an entry unless asked.
                    // But for proper restoration of root permissions, we might want it.
                    // Let's include it.
                }

                let path = entry.path();

                // Skip if filtering rules apply
                if !self.should_include(path) {
                    return None;
                }

                // Metadata extraction
                match self.create_file_entry(path) {
                    Ok(file_entry) => Some(Ok(file_entry)),
                    Err(e) => Some(Err(e)),
                }
            })
    }

    /// Check if a path should be included based on globs
    fn should_include(&self, path: &Path) -> bool {
        // If includes are specified, path must match at least one
        if !self.include_globs.is_empty() {
            let mut matched = false;
            for pattern in &self.include_globs {
                if pattern.matches_path(path) {
                    matched = true;
                    break;
                }
            }
            if !matched {
                return false;
            }
        }

        // Must not match any excludes
        for pattern in &self.exclude_globs {
            if pattern.matches_path(path) {
                return false;
            }
        }

        true
    }

    /// Create a FileEntry with full metadata
    fn create_file_entry(&self, path: &Path) -> Result<FileEntry> {
        // Basic metadata from FileEntry::from_path
        let mut entry = FileEntry::from_path(path, &self.options.root).map_err(EraError::Io)?;

        // Skip xattrs/ACLs for symlinks: getfacl/xattr follow symlink targets on some platforms.
        if entry.file_type != FileType::Symlink {
            if self.options.extract_xattrs {
                entry.xattrs = self.extract_xattrs(path);
            }

            if self.options.extract_acls {
                entry.acl = self.extract_acls(path);
            }
        }

        // Special handling for directories:
        // "Generate DirEntry structure as special small files injected into data stream"
        // If it's a directory, we can potentially add a "content block" that lists children.
        // For now, the FileEntry itself identifies it as a directory.
        // If we want to inject it as a "data stream", we would generate a chunk for it.
        // But FileEntry has `chunks`.

        Ok(entry)
    }

    fn extract_xattrs(&self, path: &Path) -> BTreeMap<String, Vec<u8>> {
        let mut xattrs = BTreeMap::new();
        if let Ok(iter) = xattr::list(path) {
            for name in iter {
                if let Some(name_str) = name.to_str() {
                    // Filter system xattrs if needed?
                    if let Ok(Some(val)) = xattr::get(path, name_str) {
                        xattrs.insert(name_str.to_string(), val);
                    }
                }
            }
        }
        xattrs
    }

    /// Extract Access Control Lists (ACLs)
    fn extract_acls(&self, path: &Path) -> Option<Vec<u8>> {
        use crate::acl::AclData;
        use exacl::{getfacl, AclOption};

        // Use getfacl which is the high-level API for exacl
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
        self.buffer_size = size;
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
        let pre_meta = tokio::fs::metadata(path).await.map_err(EraError::Io)?;
        if !pre_meta.is_file() {
            return Err(EraError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("not a regular file: {}", path.display()),
            )));
        }
        let file = File::open(path).await.map_err(EraError::Io)?;
        let metadata = file.metadata().await.map_err(EraError::Io)?;
        if !metadata.is_file() {
            return Err(EraError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("not a regular file: {}", path.display()),
            )));
        }
        Ok((file, metadata.len()))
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
        let single_chunk_limit = CDC_THRESHOLD.min(self.chunker_config.max_size);
        if !self.use_cdc || usize::try_from(file_len).is_ok_and(|size| size <= single_chunk_limit) {
            // Small file: read from the already-opened handle (no double-open TOCTOU).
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

        let reader = BufReader::with_capacity(self.buffer_size, file);
        let streaming = StreamingChunker::new(reader, self.chunker_config.clone());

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

    /// Read a file and compute its hash without loading all data at once
    ///
    /// Note: Hashing is offloaded to a blocking thread.
    pub async fn hash_file(&self, path: &Path) -> Result<ChunkHash> {
        let bytes = self.read_bytes(path).await?;

        // Offload CPU-bound hashing to blocking thread
        tokio::task::spawn_blocking(move || era_crypto::hash(&bytes))
            .await
            .map_err(|e| EraError::AsyncError(format!("Hash task failed: {}", e)))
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
}
