//! # Packed Chunk - Small File Packing
//!
//! Pack multiple small files into a single chunk to reduce encryption and KDF overhead.
//!
//! ## Format Layout
//!
//! ```text
//! +------------------+
//! | PackedHeader     | 17 bytes
//! +------------------+
//! | PackedEntry[0]   | 48 bytes
//! | PackedEntry[1]   |
//! | ...              |
//! +------------------+
//! | File[0] data     |
//! | File[1] data     |
//! | ...              |
//! +------------------+
//! ```

use std::io::{self, Cursor, Read, Write};

const PACKED_MAGIC: &[u8; 4] = b"PACK";
const PACKED_VERSION: u8 = 1;
const PACKED_HEADER_SIZE: usize = 17;
const PACKED_ENTRY_SIZE: usize = 48;
const MAX_PACKED_ENTRIES: usize = 65_536;
const MAX_PACKED_DATA_SIZE: usize = 256 * 1024 * 1024;

/// Packed chunk header (17 bytes on wire, canonical little-endian).
#[derive(Debug, Clone, Copy)]
#[repr(C, packed)]
pub struct PackedHeader {
    pub magic: [u8; 4],
    pub version: u8,
    pub entry_count: u32,
    pub total_data_size: u64,
}

impl PackedHeader {
    pub fn new(entry_count: u32, total_data_size: u64) -> Self {
        Self {
            magic: *PACKED_MAGIC,
            version: PACKED_VERSION,
            entry_count,
            total_data_size,
        }
    }

    /// Encode header in canonical little-endian byte order.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; PACKED_HEADER_SIZE] {
        let mut buf = [0u8; PACKED_HEADER_SIZE];
        let entry_count = self.entry_count;
        let total_data_size = self.total_data_size;
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5..9].copy_from_slice(&entry_count.to_le_bytes());
        buf[9..17].copy_from_slice(&total_data_size.to_le_bytes());
        buf
    }

    /// Deserialize from a byte slice (canonical little-endian).
    pub fn from_bytes(data: &[u8]) -> io::Result<Self> {
        if data.len() < PACKED_HEADER_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Packed header too short",
            ));
        }

        let magic: [u8; 4] = data[0..4]
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid magic slice"))?;
        let version = data[4];
        let entry_count = u32::from_le_bytes(data[5..9].try_into().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid entry_count slice")
        })?);
        let total_data_size = u64::from_le_bytes(data[9..17].try_into().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid total_data_size slice")
        })?);

        if &magic != PACKED_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid packed magic: {:?}", magic),
            ));
        }

        if version != PACKED_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unsupported packed version: {}", version),
            ));
        }

        Ok(Self {
            magic,
            version,
            entry_count,
            total_data_size,
        })
    }
}

/// Single file entry inside a packed chunk (48 bytes on wire, canonical little-endian).
#[derive(Debug, Clone, Copy)]
#[repr(C, packed)]
pub struct PackedEntry {
    /// Offset in the data section
    pub offset: u64,
    /// File size
    pub size: u64,
    /// BLAKE3 checksum
    pub checksum: [u8; 32],
}

impl PackedEntry {
    pub fn new(offset: u64, size: u64, checksum: [u8; 32]) -> Self {
        Self {
            offset,
            size,
            checksum,
        }
    }

    /// Encode entry in canonical little-endian byte order.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; PACKED_ENTRY_SIZE] {
        let mut buf = [0u8; PACKED_ENTRY_SIZE];
        let offset = self.offset;
        let size = self.size;
        buf[0..8].copy_from_slice(&offset.to_le_bytes());
        buf[8..16].copy_from_slice(&size.to_le_bytes());
        buf[16..48].copy_from_slice(&self.checksum);
        buf
    }

    /// Deserialize from a byte slice (canonical little-endian).
    pub fn from_bytes(data: &[u8]) -> io::Result<Self> {
        if data.len() < PACKED_ENTRY_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Packed entry too short",
            ));
        }

        let offset = u64::from_le_bytes(
            data[0..8]
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid offset slice"))?,
        );
        let size = u64::from_le_bytes(
            data[8..16]
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid size slice"))?,
        );
        let checksum: [u8; 32] = data[16..48]
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid checksum slice"))?;

        Ok(Self {
            offset,
            size,
            checksum,
        })
    }
}

/// Packed chunk
#[derive(Debug)]
pub struct PackedChunk {
    header: PackedHeader,
    entries: Vec<PackedEntry>,
    data: Vec<u8>,
}

impl PackedChunk {
    /// Create a new empty packed chunk
    pub fn new() -> Self {
        Self {
            header: PackedHeader::new(0, 0),
            entries: Vec::new(),
            data: Vec::new(),
        }
    }

    /// Add a file to the pack
    pub fn add_file(&mut self, file_data: &[u8]) -> io::Result<()> {
        if self.entries.len() >= MAX_PACKED_ENTRIES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("PackedChunk entry limit exceeded (max {MAX_PACKED_ENTRIES})"),
            ));
        }
        let new_data_len = self
            .data
            .len()
            .checked_add(file_data.len())
            .filter(|&len| len <= MAX_PACKED_DATA_SIZE)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("PackedChunk total data size exceeds maximum {MAX_PACKED_DATA_SIZE}"),
                )
            })?;
        let offset = u64::try_from(self.data.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "PackedChunk offset overflow")
        })?;
        let size = u64::try_from(file_data.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "PackedChunk size overflow")
        })?;

        // Compute BLAKE3 checksum
        let checksum = blake3::hash(file_data);

        // Add entry
        self.entries
            .push(PackedEntry::new(offset, size, *checksum.as_bytes()));

        // Append data
        self.data.extend_from_slice(file_data);

        // Update header
        self.header.entry_count = u32::try_from(self.entries.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "entry_count exceeds u32"))?;
        self.header.total_data_size = new_data_len as u64;

        Ok(())
    }

    /// Serialize the entire packed chunk
    pub fn serialize(&self) -> io::Result<Vec<u8>> {
        let header_size = std::mem::size_of::<PackedHeader>();
        let entries_size = self
            .entries
            .len()
            .checked_mul(std::mem::size_of::<PackedEntry>())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "entries size overflow"))?;
        let total_size = header_size
            .checked_add(entries_size)
            .and_then(|s| s.checked_add(self.data.len()))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "total size overflow"))?;

        let mut buf = Vec::with_capacity(total_size);

        // Write header (canonical little-endian)
        buf.write_all(&self.header.to_bytes())?;

        // Write all entries (canonical little-endian)
        for entry in &self.entries {
            buf.write_all(&entry.to_bytes())?;
        }

        // Write data
        buf.write_all(&self.data)?;

        Ok(buf)
    }

    /// Deserialize a packed chunk
    pub fn deserialize(data: &[u8]) -> io::Result<Self> {
        let mut cursor = Cursor::new(data);

        // Read header
        let mut header_bytes = [0u8; std::mem::size_of::<PackedHeader>()];
        cursor.read_exact(&mut header_bytes)?;
        let header = PackedHeader::from_bytes(&header_bytes)?;

        // Copy packed fields to avoid unaligned access
        let entry_count = header.entry_count;
        let total_data_size = header.total_data_size;

        let entry_count_usize = usize::try_from(entry_count)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "entry_count exceeds usize"))?;
        // Validate bounds before allocation
        if entry_count_usize > MAX_PACKED_ENTRIES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "entry_count {} exceeds maximum of {}",
                    entry_count, MAX_PACKED_ENTRIES
                ),
            ));
        }
        let entries_size = entry_count_usize
            .checked_mul(std::mem::size_of::<PackedEntry>())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "entries_size overflow"))?;
        let total_data_usize = usize::try_from(total_data_size).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "total_data_size exceeds usize")
        })?;
        if total_data_usize > MAX_PACKED_DATA_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "total_data_size {} exceeds maximum {}",
                    total_data_size, MAX_PACKED_DATA_SIZE
                ),
            ));
        }
        let required_remaining = entries_size
            .checked_add(total_data_usize)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "payload length overflow"))?;
        let remaining = data.len().saturating_sub(cursor.position() as usize);
        if required_remaining != remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "declared entries + data ({required_remaining}) does not match remaining length {remaining}"
                ),
            ));
        }

        // Read entries (must be strictly contiguous and cover [0..total_data_size) with no gaps/overlaps)
        let mut entries = Vec::with_capacity(entry_count_usize);
        let mut expected_offset = 0u64;
        for _ in 0..entry_count_usize {
            let mut entry_bytes = [0u8; std::mem::size_of::<PackedEntry>()];
            cursor.read_exact(&mut entry_bytes)?;
            let entry = PackedEntry::from_bytes(&entry_bytes)?;
            if entry.offset != expected_offset {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Packed entry offset is not contiguous (overlap or gap)",
                ));
            }
            let end = entry.offset.checked_add(entry.size).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Packed entry offset+size overflow",
                )
            })?;
            if end > total_data_size {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Packed entry exceeds declared total_data_size",
                ));
            }
            expected_offset = end;
            entries.push(entry);
        }
        if expected_offset != total_data_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Packed entries do not cover declared total_data_size",
            ));
        }

        // Read data
        let mut file_data = vec![0u8; total_data_usize];
        cursor.read_exact(&mut file_data)?;

        Ok(Self {
            header,
            entries,
            data: file_data,
        })
    }

    /// Extract data for a specific file
    pub fn extract_file(&self, file_index: usize) -> io::Result<Vec<u8>> {
        if file_index >= self.entries.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("File index {} out of bounds", file_index),
            ));
        }

        let entry = &self.entries[file_index];
        // Copy packed fields to avoid unaligned access
        let offset = entry.offset;
        let size = entry.size;
        let start = usize::try_from(offset).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "Packed offset exceeds usize")
        })?;
        let size_usize = usize::try_from(size)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Packed size exceeds usize"))?;
        let end = start.checked_add(size_usize).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "Packed offset + size overflow")
        })?;

        if end > self.data.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "File data extends beyond packed chunk",
            ));
        }

        let file_data = self.data[start..end].to_vec();

        // Verify checksum
        let checksum = blake3::hash(&file_data);
        if checksum.as_bytes() != &entry.checksum {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Checksum mismatch",
            ));
        }

        Ok(file_data)
    }

    /// Get file count
    pub fn file_count(&self) -> usize {
        self.entries.len()
    }

    /// Get total data size
    pub fn total_size(&self) -> u64 {
        // Copy packed fields to avoid unaligned access
        self.header.total_data_size
    }
}

impl Default for PackedChunk {
    fn default() -> Self {
        Self::new()
    }
}

/// Convenience: pack multiple files
pub fn pack_files(files: &[&[u8]]) -> io::Result<Vec<u8>> {
    let mut packed = PackedChunk::new();

    for file_data in files {
        packed.add_file(file_data)?;
    }

    packed.serialize()
}

/// Convenience: extract a file from packed data
pub fn unpack_file(packed_data: &[u8], file_index: usize) -> io::Result<Vec<u8>> {
    let packed = PackedChunk::deserialize(packed_data)?;
    packed.extract_file(file_index)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_packed_header_roundtrip() {
        let header = PackedHeader::new(10, 1024);
        let serialized = header.to_bytes();
        let deserialized = PackedHeader::from_bytes(&serialized).unwrap();

        assert_eq!(header.magic, deserialized.magic);
        assert_eq!(header.version, deserialized.version);
        // Copy packed fields to avoid unaligned access
        let orig_entry_count = header.entry_count;
        let orig_total_data_size = header.total_data_size;
        let new_entry_count = deserialized.entry_count;
        let new_total_data_size = deserialized.total_data_size;
        assert_eq!(orig_entry_count, new_entry_count);
        assert_eq!(orig_total_data_size, new_total_data_size);
    }

    #[test]
    fn test_packed_entry_roundtrip() {
        let checksum = blake3::hash(b"test data");
        let entry = PackedEntry::new(0, 100, *checksum.as_bytes());
        let serialized = entry.to_bytes();
        let deserialized = PackedEntry::from_bytes(&serialized).unwrap();

        // Copy packed fields to avoid unaligned access
        let orig_offset = entry.offset;
        let orig_size = entry.size;
        let new_offset = deserialized.offset;
        let new_size = deserialized.size;
        assert_eq!(orig_offset, new_offset);
        assert_eq!(orig_size, new_size);
        assert_eq!(entry.checksum, deserialized.checksum);
    }

    #[test]
    fn test_pack_single_file() {
        let mut packed = PackedChunk::new();
        let data = b"Hello, world!";
        packed.add_file(data).unwrap();

        assert_eq!(packed.file_count(), 1);
        assert_eq!(packed.total_size(), data.len() as u64);

        let extracted = packed.extract_file(0).unwrap();
        assert_eq!(&extracted, data);
    }

    #[test]
    fn test_pack_multiple_files() {
        let mut packed = PackedChunk::new();
        let files = vec![
            b"file1".as_slice(),
            b"file2".as_slice(),
            b"file3".as_slice(),
        ];

        for file in &files {
            packed.add_file(file).unwrap();
        }

        assert_eq!(packed.file_count(), 3);

        for (i, expected) in files.iter().enumerate() {
            let extracted = packed.extract_file(i).unwrap();
            assert_eq!(&extracted, expected);
        }
    }

    #[test]
    fn test_pack_roundtrip() {
        let mut packed = PackedChunk::new();
        packed.add_file(b"file1").unwrap();
        packed.add_file(b"file2").unwrap();

        let serialized = packed.serialize().unwrap();
        let deserialized = PackedChunk::deserialize(&serialized).unwrap();

        assert_eq!(packed.file_count(), deserialized.file_count());
        assert_eq!(packed.total_size(), deserialized.total_size());

        let extracted1 = deserialized.extract_file(0).unwrap();
        let extracted2 = deserialized.extract_file(1).unwrap();
        assert_eq!(&extracted1, b"file1");
        assert_eq!(&extracted2, b"file2");
    }

    #[test]
    fn test_pack_files_convenience() {
        let files = &[b"file1".as_slice(), b"file2".as_slice()];
        let packed_data = pack_files(files).unwrap();

        let file1 = unpack_file(&packed_data, 0).unwrap();
        let file2 = unpack_file(&packed_data, 1).unwrap();

        assert_eq!(&file1, b"file1");
        assert_eq!(&file2, b"file2");
    }

    #[test]
    fn test_checksum_verification() {
        let mut packed = PackedChunk::new();
        packed.add_file(b"test data").unwrap();

        let mut serialized = packed.serialize().unwrap();

        // Tamper with data
        let data_offset = 17 + 48; // header + entry
        serialized[data_offset] ^= 0xFF;

        let deserialized = PackedChunk::deserialize(&serialized).unwrap();
        let result = deserialized.extract_file(0);

        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn test_packed_chunk_rejects_excess_entries_and_offset_overflow() {
        let mut packed = PackedChunk::new();
        for _ in 0..65_536 {
            packed.add_file(b"").unwrap();
        }
        assert!(
            packed.add_file(b"").is_err(),
            "add_file must reject >65536 entries symmetrically with deserialize"
        );

        let forged = PackedChunk {
            header: PackedHeader::new(1, 4),
            entries: vec![PackedEntry::new(u64::MAX - 5, 10, [0u8; 32])],
            data: vec![1, 2, 3, 4],
        };
        assert!(
            forged.extract_file(0).is_err(),
            "extract_file must reject offset+size overflow without panicking"
        );
    }

    #[test]
    fn r4_m19b_packed_chunk_rejects_trailing_garbage_and_uses_canonical_le() {
        let mut packed = PackedChunk::new();
        packed.add_file(b"hello").unwrap();
        let mut serialized = packed.serialize().unwrap();
        // Verify canonical LE fields directly at wire offsets: entry_count @ 5..9, total_data_size @ 9..17
        assert_eq!(u32::from_le_bytes(serialized[5..9].try_into().unwrap()), 1);
        assert_eq!(u64::from_le_bytes(serialized[9..17].try_into().unwrap()), 5);
        serialized.extend_from_slice(b"TRAILING");
        assert!(
            PackedChunk::deserialize(&serialized).is_err(),
            "PackedChunk::deserialize must reject trailing unauthenticated bytes"
        );
    }

    #[test]
    fn r5_m10_packed_chunk_rejects_overlapping_and_gap_entries() {
        // Overlapping amplification: two entries both pointing to [0..4] in a 4-byte data section.
        let header = PackedHeader::new(2, 4);
        let hash = *blake3::hash(b"abcd").as_bytes();
        let entry = PackedEntry::new(0, 4, hash);
        let mut overlapping = Vec::new();
        overlapping.extend_from_slice(&header.to_bytes());
        overlapping.extend_from_slice(&entry.to_bytes());
        overlapping.extend_from_slice(&entry.to_bytes());
        overlapping.extend_from_slice(b"abcd");
        let err = PackedChunk::deserialize(&overlapping)
            .expect_err("overlapping PackedEntry offsets must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Unreferenced gap: entry covers [1..4] instead of [0..4].
        let gapped_entry = PackedEntry::new(1, 3, *blake3::hash(b"bcd").as_bytes());
        let mut gapped = Vec::new();
        gapped.extend_from_slice(&PackedHeader::new(1, 4).to_bytes());
        gapped.extend_from_slice(&gapped_entry.to_bytes());
        gapped.extend_from_slice(b"abcd");
        let err = PackedChunk::deserialize(&gapped)
            .expect_err("non-contiguous PackedEntry offsets leaving gaps must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
