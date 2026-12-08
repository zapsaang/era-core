//! MacroBlock-related types.

use bytes::Bytes;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use serde::{Deserialize, Serialize};

use super::{BlockId, ChunkHash, VolumeId};

/// Default MacroBlock size: 4MB
pub const DEFAULT_MACRO_BLOCK_SIZE: usize = 4 * 1024 * 1024;

/// A packed MacroBlock before compression/encryption
#[derive(Debug, Clone)]
pub struct PackedMacroBlock {
    /// Block ID
    pub block_id: BlockId,
    /// Serialized data (chunk index + chunk data)
    pub data: Bytes,
    /// Number of chunks in this block
    pub chunk_count: u16,
    /// List of chunk hashes in order
    pub chunk_hashes: Vec<ChunkHash>,
}

/// An encrypted MacroBlock ready for storage
#[derive(Debug, Clone)]
pub struct EncryptedMacroBlock {
    /// Block ID
    pub block_id: BlockId,
    /// Encrypted data
    pub data: Bytes,
    /// Original (uncompressed) size
    pub original_size: u32,
    /// Compressed size (before encryption)
    pub compressed_size: u32,
    /// Number of chunks
    pub chunk_count: u16,
}

impl EncryptedMacroBlock {
    /// Get the size of the encrypted data
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Check if the block is empty
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

/// Shard layout for a block — makes invalid states unrepresentable.
///
/// A block is either stored as a single copy (non-erasure) or has explicit
/// erasure-coded shard locations. There is no intermediate "maybe erasure" state.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvDeserialize,
    RkyvSerialize,
    bytecheck::CheckBytes,
)]
#[repr(u8)]
pub enum ShardLayout {
    /// Non-erasure-coded block (single copy on one volume).
    Single,
    /// Erasure-coded block with mandatory shard locations.
    ///
    /// Shard 0 is at `BlockLocation::physical_offset` on `BlockLocation::volume_id`.
    /// Remaining shards are at the offsets/volumes listed here.
    Erasure {
        /// Erasure coding parameters
        info: ErasureBlockInfo,
        /// Physical offsets for shards 1..N (length = total_shards - 1)
        shard_offsets: Vec<u64>,
        /// Volume sequences for shards 1..N (length = total_shards - 1)
        shard_volumes: Vec<u16>,
    },
}

/// Location of a block in the archive
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvDeserialize,
    RkyvSerialize,
    bytecheck::CheckBytes,
)]
pub struct BlockLocation {
    /// Volume containing this block (or shard 0 for erasure-coded blocks)
    pub volume_id: VolumeId,
    /// Slot index within the volume
    pub slot_index: u32,
    /// Physical offset in the volume file
    pub physical_offset: u64,
    /// Size of the encrypted block (or first shard if erasure-coded)
    pub encrypted_size: u32,
    /// Shard layout — either `Single` or `Erasure { .. }`.
    /// Deserialized instances must still pass [`BlockLocation::validate`].
    pub shard_layout: ShardLayout,
}

/// Information about an erasure-coded block
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvDeserialize,
    RkyvSerialize,
    bytecheck::CheckBytes,
)]
pub struct ErasureBlockInfo {
    /// Number of data shards
    pub data_shards: u8,
    /// Number of parity shards  
    pub parity_shards: u8,
    /// Size of each shard (all shards are same size)
    pub shard_size: u32,
    /// Original data length before padding
    pub original_len: u32,
}

impl ErasureBlockInfo {
    /// Maximum Reed-Solomon total shard count in GF(2^8).
    pub const MAX_TOTAL_SHARDS: usize = 255;
    /// Maximum supported shard payload size (16 MiB).
    pub const MAX_SHARD_SIZE_BYTES: u32 = 16 * 1024 * 1024;

    /// Validate erasure block geometry and length bounds.
    pub fn validate(&self) -> crate::Result<()> {
        if self.data_shards == 0 {
            return Err(crate::EraError::InvalidConfig(
                "ErasureBlockInfo data_shards must be at least 1".into(),
            ));
        }
        if self.parity_shards == 0 {
            return Err(crate::EraError::InvalidConfig(
                "ErasureBlockInfo parity_shards must be at least 1".into(),
            ));
        }
        let total_shards = usize::from(self.data_shards) + usize::from(self.parity_shards);
        if total_shards > Self::MAX_TOTAL_SHARDS {
            return Err(crate::EraError::InvalidConfig(format!(
                "ErasureBlockInfo total shards ({total_shards}) exceeds maximum {}",
                Self::MAX_TOTAL_SHARDS
            )));
        }
        if self.shard_size == 0 || self.shard_size > Self::MAX_SHARD_SIZE_BYTES {
            return Err(crate::EraError::InvalidConfig(format!(
                "ErasureBlockInfo shard_size {} is out of bounds [1..={}]",
                self.shard_size,
                Self::MAX_SHARD_SIZE_BYTES
            )));
        }
        let max_original_len = u64::from(self.shard_size) * u64::from(self.data_shards);
        if u64::from(self.original_len) > max_original_len {
            return Err(crate::EraError::InvalidConfig(format!(
                "ErasureBlockInfo original_len {} exceeds shard_size * data_shards ({max_original_len})",
                self.original_len
            )));
        }
        Ok(())
    }
}

impl BlockLocation {
    /// Create a non-erasure block location.
    pub fn single(
        volume_id: VolumeId,
        slot_index: u32,
        physical_offset: u64,
        encrypted_size: u32,
    ) -> Self {
        Self {
            volume_id,
            slot_index,
            physical_offset,
            encrypted_size,
            shard_layout: ShardLayout::Single,
        }
    }

    /// Create an erasure-coded block location with explicit shard locations.
    ///
    /// Returns an error if `info` is invalid or shard layout counts mismatch.
    pub fn erasure(
        volume_id: VolumeId,
        slot_index: u32,
        physical_offset: u64,
        encrypted_size: u32,
        info: ErasureBlockInfo,
        shard_offsets: Vec<u64>,
        shard_volumes: Vec<u16>,
    ) -> crate::Result<Self> {
        let loc = Self {
            volume_id,
            slot_index,
            physical_offset,
            encrypted_size,
            shard_layout: ShardLayout::Erasure {
                info,
                shard_offsets,
                shard_volumes,
            },
        };
        loc.validate()?;
        Ok(loc)
    }

    /// Check if this block is erasure-coded.
    pub fn is_erasure_coded(&self) -> bool {
        matches!(self.shard_layout, ShardLayout::Erasure { .. })
    }

    /// Validate block location and any erasure shard layout invariants.
    pub fn validate(&self) -> crate::Result<()> {
        match &self.shard_layout {
            ShardLayout::Single => Ok(()),
            ShardLayout::Erasure {
                info,
                shard_offsets,
                shard_volumes,
            } => {
                info.validate()?;
                if shard_offsets.len() != shard_volumes.len() {
                    return Err(crate::EraError::InvalidConfig(format!(
                        "shard_offsets length ({}) must equal shard_volumes length ({})",
                        shard_offsets.len(),
                        shard_volumes.len()
                    )));
                }
                let expected_siblings =
                    usize::from(info.data_shards) + usize::from(info.parity_shards) - 1;
                if !shard_offsets.is_empty() && shard_offsets.len() != expected_siblings {
                    return Err(crate::EraError::InvalidConfig(format!(
                        "shard_offsets length ({}) must be 0 or total_shards - 1 ({expected_siblings})",
                        shard_offsets.len()
                    )));
                }
                Ok(())
            }
        }
    }

    /// Get erasure info, if this block is erasure-coded.
    pub fn erasure_info(&self) -> Option<&ErasureBlockInfo> {
        match &self.shard_layout {
            ShardLayout::Single => None,
            ShardLayout::Erasure { info, .. } => Some(info),
        }
    }

    /// Get shard offsets (empty for single-copy blocks).
    pub fn shard_offsets(&self) -> &[u64] {
        match &self.shard_layout {
            ShardLayout::Single => &[],
            ShardLayout::Erasure { shard_offsets, .. } => shard_offsets,
        }
    }

    /// Get shard volumes (empty for single-copy blocks).
    pub fn shard_volumes(&self) -> &[u16] {
        match &self.shard_layout {
            ShardLayout::Single => &[],
            ShardLayout::Erasure { shard_volumes, .. } => shard_volumes,
        }
    }

    /// Get total number of shards (data + parity), or 1 for single-copy blocks.
    pub fn total_shards(&self) -> usize {
        match &self.shard_layout {
            ShardLayout::Single => 1,
            ShardLayout::Erasure { info, .. } => {
                info.data_shards as usize + info.parity_shards as usize
            }
        }
    }
}

/// Chunk index entry within a MacroBlock
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ChunkIndexEntry {
    /// Hash of the chunk
    pub hash: ChunkHash,
    /// Offset within the block data
    pub offset: u32,
    /// Length of the chunk
    pub length: u32,
}

/// Index of all chunks within a MacroBlock
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockChunkIndex {
    /// Number of chunks
    pub count: u16,
    /// Chunk entries
    pub entries: Vec<ChunkIndexEntry>,
}

/// Configuration for erasure coding
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ErasureCodeConfig {
    /// Number of data shards
    pub data_shards: u8,
    /// Number of parity shards
    pub parity_shards: u8,
}

impl Default for ErasureCodeConfig {
    fn default() -> Self {
        Self {
            data_shards: 4,
            parity_shards: 2,
        }
    }
}

impl ErasureCodeConfig {
    /// Create a new erasure configuration
    pub fn new(data_shards: u8, parity_shards: u8) -> Self {
        Self {
            data_shards,
            parity_shards,
        }
    }

    /// Validate that shard counts are non-zero and fit within Reed-Solomon's
    /// 255-shard GF(2^8) maximum.
    pub fn validate(&self) -> crate::Result<()> {
        if self.data_shards == 0 {
            return Err(crate::EraError::InvalidConfig(
                "Erasure data_shards must be >= 1".into(),
            ));
        }
        if self.parity_shards == 0 {
            return Err(crate::EraError::InvalidConfig(
                "Erasure parity_shards must be >= 1".into(),
            ));
        }
        let total = self.total_shards();
        if total > 255 {
            return Err(crate::EraError::InvalidConfig(format!(
                "Total erasure shards ({total}) exceeds maximum 255"
            )));
        }
        Ok(())
    }

    /// Total number of shards
    pub fn total_shards(&self) -> usize {
        usize::from(self.data_shards) + usize::from(self.parity_shards)
    }
}

/// An erasure-coded block with data and parity shards
#[derive(Debug, Clone)]
pub struct ErasureShardedBlock {
    /// Block ID
    pub block_id: BlockId,
    /// Erasure configuration
    pub config: ErasureCodeConfig,
    /// Original data length (before padding)
    pub original_len: u32,
    /// Shards (data shards first, then parity shards)
    pub shards: Vec<Bytes>,
}

/// Location of all shards for a block
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShardLocations {
    /// Block ID
    pub block_id: BlockId,
    /// Erasure configuration
    pub config: ErasureCodeConfig,
    /// Original data length
    pub original_len: u32,
    /// Locations of each shard (indexed by shard number)
    pub shard_locations: Vec<ShardLocation>,
}

/// Location of a single shard
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ShardLocation {
    /// Shard index (0..data_shards for data, data_shards..total for parity)
    pub shard_index: u8,
    /// Volume containing this shard
    pub volume_id: VolumeId,
    /// Physical offset in the volume
    pub physical_offset: u64,
    /// Size of the shard
    pub shard_size: u32,
}

/// CRC32 checksum for shard integrity validation
pub fn compute_shard_crc(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

/// A shard with its CRC verification status.
///
/// Used by the resilient AEAD recovery pipeline to identify corrupted shards
/// without re-reading from disk. The `expected_crc` is the CRC stored in the
/// ShardHeader at write time; `crc_valid` indicates whether the shard data
/// matched that CRC when it was read.
#[derive(Debug, Clone)]
pub struct VerifiedShard {
    /// Shard index in the erasure coding scheme
    pub index: usize,
    /// Shard data bytes
    pub data: bytes::Bytes,
    /// CRC32 from the ShardHeader (computed at write time)
    pub expected_crc: u32,
    /// Whether the shard data matched the expected CRC at read time
    pub crc_valid: bool,
}

/// Shard header containing metadata and CRC for integrity
#[derive(Debug, Clone, Copy)]
pub struct ShardHeader {
    /// Shard data length
    pub length: u32,
    /// CRC32 checksum of shard data
    pub crc: u32,
}

impl ShardHeader {
    /// Size of serialized shard header in bytes
    pub const SIZE: usize = 8; // 4 bytes length + 4 bytes CRC

    /// Create a new shard header
    pub fn new(length: u32, crc: u32) -> Self {
        Self { length, crc }
    }

    /// Serialize to bytes
    pub fn to_bytes(&self) -> [u8; 8] {
        let mut buf = [0u8; 8];
        buf[0..4].copy_from_slice(&self.length.to_le_bytes());
        buf[4..8].copy_from_slice(&self.crc.to_le_bytes());
        buf
    }

    /// Deserialize from bytes
    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < 8 {
            return None;
        }
        let length = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let crc = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        Some(Self { length, crc })
    }

    /// Verify shard data against stored CRC
    pub fn verify(&self, data: &[u8]) -> bool {
        if data.len() != self.length as usize {
            return false;
        }
        compute_shard_crc(data) == self.crc
    }
}

/// Block type identifier for self-describing volume structure
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum BlockType {
    /// Standard data block containing encrypted chunks
    Data = 0x01,
    /// Index page containing chunk→location mappings (V2.1)
    IndexPage = 0x02,
    /// Index manifest root (MetaIndex)
    IndexManifest = 0x03,
    /// File catalog containing metadata
    Catalog = 0x04,
    /// LSM manifest (legacy RocksDB index)
    LsmManifest = 0x05,
    /// Checkpoint block for crash recovery (WAL)
    Checkpoint = 0x06,
    /// Archive manifest (v8.2) — authenticated global metadata
    Manifest = 0x07,
    /// Reserved for future use
    Reserved = 0xFF,
}

impl BlockType {
    /// Convert to raw byte value
    pub fn to_u8(self) -> u8 {
        self as u8
    }

    /// Parse from raw byte value
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(Self::Data),
            0x02 => Some(Self::IndexPage),
            0x03 => Some(Self::IndexManifest),
            0x04 => Some(Self::Catalog),
            0x05 => Some(Self::LsmManifest),
            0x06 => Some(Self::Checkpoint),
            0x07 => Some(Self::Manifest),
            0xFF => Some(Self::Reserved),
            _ => None,
        }
    }

    /// Check if this block type is an index-related block
    pub fn is_index_block(self) -> bool {
        matches!(self, Self::IndexPage | Self::IndexManifest)
    }

    /// Check if this block type is a manifest block (v8.2)
    pub fn is_manifest_block(self) -> bool {
        matches!(self, Self::Manifest)
    }

    /// Check if this block type is a metadata block (Catalog, Index, or Manifest)
    pub fn is_metadata_block(self) -> bool {
        matches!(
            self,
            Self::Catalog | Self::IndexPage | Self::IndexManifest | Self::Manifest
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{BlockHeader, BlockType};
    use crate::compute_shard_crc;

    #[test]
    fn manifest_block_type_round_trips_and_is_metadata() {
        let block_type = BlockType::from_u8(0x07).expect("manifest block type should parse");

        assert_eq!(block_type, BlockType::Manifest);
        assert!(block_type.is_manifest_block());
        assert!(block_type.is_metadata_block());
        assert!(!block_type.is_index_block());
    }

    #[test]
    fn metadata_helper_matches_existing_metadata_blocks() {
        assert!(BlockType::Catalog.is_metadata_block());
        assert!(BlockType::IndexPage.is_metadata_block());
        assert!(BlockType::IndexManifest.is_metadata_block());
        assert!(BlockType::Manifest.is_metadata_block());
        assert!(!BlockType::Data.is_metadata_block());
    }

    #[test]
    fn block_header_roundtrip() {
        let header = BlockHeader::new(BlockType::Catalog, 1024, 0xDEADBEEF);
        let bytes = header.to_bytes();
        let parsed = BlockHeader::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.version, BlockHeader::VERSION);
        assert_eq!(parsed.block_type, BlockType::Catalog);
        assert_eq!(parsed.length, 1024);
        assert_eq!(parsed.crc, 0xDEADBEEF);
    }

    #[test]
    fn block_header_rejects_unknown_version() {
        let mut bytes = BlockHeader::new(BlockType::Data, 100, 0).to_bytes();
        bytes[0] = 0xFF; // unknown version
        assert!(BlockHeader::from_bytes(&bytes).is_none());
    }

    #[test]
    fn block_header_rejects_short_buffer() {
        assert!(BlockHeader::from_bytes(&[0u8; 15]).is_none());
    }

    #[test]
    fn block_header_verify_matches() {
        let data = b"test payload";
        let crc = compute_shard_crc(data);
        let header = BlockHeader::new(BlockType::Data, data.len() as u32, crc);
        assert!(header.verify(data));
    }

    #[test]
    fn block_header_verify_mismatched_length() {
        let header = BlockHeader::new(BlockType::Data, 10, 0);
        assert!(!header.verify(b"short"));
    }

    #[test]
    fn deserialized_block_location_with_zero_data_shards_fails_validate() {
        let json = r#"{
            "volume_id": "00000000-0000-0000-0000-000000000000",
            "slot_index": 0,
            "physical_offset": 4224,
            "encrypted_size": 128,
            "shard_layout": {
                "Erasure": {
                    "info": {
                        "data_shards": 0,
                        "parity_shards": 2,
                        "shard_size": 1024,
                        "original_len": 0
                    },
                    "shard_offsets": [],
                    "shard_volumes": []
                }
            }
        }"#;
        let loc: super::BlockLocation =
            serde_json::from_str(json).expect("JSON deserializes structurally");
        assert!(
            loc.validate().is_err(),
            "BlockLocation::validate() must reject data_shards = 0"
        );
    }
}

/// Block header for self-identifying blocks
/// Replaces ShardHeader with type discrimination
#[derive(Debug, Clone, Copy)]
pub struct BlockHeader {
    /// Block format version (current: 1)
    pub version: u8,
    /// Block type identifier
    pub block_type: BlockType,
    /// Reserved for alignment (2 bytes)
    pub reserved: [u8; 2],
    /// Encrypted payload length
    pub length: u32,
    /// CRC32 checksum of encrypted payload
    pub crc: u32,
    /// Reserved for future expansion (4 bytes)
    pub reserved2: [u8; 4],
}

impl BlockHeader {
    /// Size of serialized block header (16 bytes for cache alignment)
    pub const SIZE: usize = 16;

    /// Current header version
    pub const VERSION: u8 = 1;

    /// Create a new block header
    pub fn new(block_type: BlockType, length: u32, crc: u32) -> Self {
        Self {
            version: Self::VERSION,
            block_type,
            reserved: [0u8; 2],
            length,
            crc,
            reserved2: [0u8; 4],
        }
    }

    /// Serialize to bytes
    pub fn to_bytes(&self) -> [u8; 16] {
        let mut buf = [0u8; 16];
        buf[0] = self.version;
        buf[1] = self.block_type.to_u8();
        buf[2..4].copy_from_slice(&self.reserved);
        buf[4..8].copy_from_slice(&self.length.to_le_bytes());
        buf[8..12].copy_from_slice(&self.crc.to_le_bytes());
        buf[12..16].copy_from_slice(&self.reserved2);
        buf
    }

    /// Deserialize from bytes
    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < 16 {
            return None;
        }
        let version = buf[0];
        if version != Self::VERSION {
            return None;
        }
        let block_type = BlockType::from_u8(buf[1])?;
        let reserved = [buf[2], buf[3]];
        let length = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let crc = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let reserved2 = [buf[12], buf[13], buf[14], buf[15]];

        Some(Self {
            version,
            block_type,
            reserved,
            length,
            crc,
            reserved2,
        })
    }

    /// Verify payload against stored CRC
    pub fn verify(&self, data: &[u8]) -> bool {
        if data.len() != self.length as usize {
            return false;
        }
        compute_shard_crc(data) == self.crc
    }
}
