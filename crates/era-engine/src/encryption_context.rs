//! Encryption context module.
//!
//! Encapsulates the cryptographic state needed for archive encryption,
//! including the key session, volume key, nonce context, and block ID counter.
//!
//! This module is part of the God Object decomposition effort (Phase 2).

use era_codec::Compressor;
use era_common::EraError;
use era_crypto::{KeySession, VolumeKey};
use era_packing::SessionBlockBuilder;
use std::sync::atomic::{AtomicU64, Ordering};

/// Reserved starting block ID for non-Data metadata blocks (`Checkpoint`, `Catalog`, `Index`,
/// `Manifest`), keeping Data block IDs (`0 .. METADATA_BLOCK_ID_BASE`) strictly disjoint from
/// metadata block IDs under deterministic nonce derivation.
pub const METADATA_BLOCK_ID_BASE: u64 = 1u64 << 31;

/// Maximum Data block index before entering the metadata block ID namespace.
const MAX_DATA_BLOCK_INDEX: u64 = METADATA_BLOCK_ID_BASE - 1;

/// Maximum block index value — block IDs are stored as u32 in volume
/// headers and footer fields, so the counter must not exceed u32::MAX.
/// Note: u32::MAX (4,294,967,295) is a valid block index, not a sentinel.
/// If the counter reaches this value, subsequent blocks will fail with
/// EraError::IntegrityError to prevent overflow.
const MAX_BLOCK_INDEX: u64 = u32::MAX as u64;

/// Encryption context for archive operations.
///
/// Holds all cryptographic state needed to encrypt blocks:
/// - `session`: The KeySession with the master key (mlock-protected)
/// - `volume_key`: Pre-derived volume key for efficiency
/// - `nonce_context`: Salt-based context for AEAD nonce derivation
/// - `next_block_id`: Counter for per-block key derivation
///
/// ## Security Model
///
/// This context implements the HKDF "Onion Model":
/// - Master Key (MK) → Volume Key (VK) → Block Key (BK)
/// - Each block gets a unique key derived from the volume key
/// - Keys are stored in mlock-protected memory via KeySession
pub struct EncryptionContext {
    /// The KeySession holds the master key, protected by mlock
    session: KeySession,
    /// Pre-derived volume key for the primary volume (volume 0)
    volume_key: VolumeKey,
    /// Salt-based nonce context for AEAD operations (16 bytes from Salt)
    nonce_context: [u8; 16],
    archive_id: [u8; 16],
    epoch_id: u32,
    volume_index: u32,
    /// Block ID counter for `BlockType::Data` per-block key derivation
    next_block_id: AtomicU64,
    /// Initial metadata cursor at session start (for accurate total_blocks_written accounting)
    initial_metadata_block_id: u64,
    /// Block ID counter for metadata blocks (`Checkpoint`/`Catalog`/`Index*`/`Manifest`)
    next_metadata_block_id: AtomicU64,
}

impl EncryptionContext {
    /// Create a new encryption context.
    ///
    /// # Arguments
    /// * `session` - The KeySession with master key
    /// * `volume_key` - Pre-derived volume key for volume 0
    /// * `nonce_context` - 16-byte salt-based context for nonce derivation
    pub fn new(
        session: KeySession,
        volume_key: VolumeKey,
        nonce_context: [u8; 16],
        archive_id: [u8; 16],
        epoch_id: u32,
        volume_index: u32,
    ) -> Self {
        Self::with_starting_block_ids(
            session,
            volume_key,
            nonce_context,
            archive_id,
            epoch_id,
            volume_index,
            0,
            METADATA_BLOCK_ID_BASE,
        )
    }

    /// Create a new encryption context with explicit starting Data and Metadata block IDs.
    ///
    /// Use this when resuming from a checkpoint or appending to an existing archive.
    #[allow(clippy::too_many_arguments)]
    pub fn with_starting_block_ids(
        session: KeySession,
        volume_key: VolumeKey,
        nonce_context: [u8; 16],
        archive_id: [u8; 16],
        epoch_id: u32,
        volume_index: u32,
        data_block_id: u64,
        metadata_block_id: u64,
    ) -> Self {
        let clamped_meta = metadata_block_id.max(METADATA_BLOCK_ID_BASE);
        Self {
            session,
            volume_key,
            nonce_context,
            archive_id,
            epoch_id,
            volume_index,
            next_block_id: AtomicU64::new(data_block_id),
            initial_metadata_block_id: clamped_meta,
            next_metadata_block_id: AtomicU64::new(clamped_meta),
        }
    }

    /// Get the next Data block ID and increment the counter.
    ///
    /// Rejects crossing into [`METADATA_BLOCK_ID_BASE`] so Data block keys and nonces stay
    /// strictly disjoint from metadata blocks.
    pub fn next_block_id(&self) -> era_common::Result<u64> {
        loop {
            let current = self.next_block_id.load(Ordering::Acquire);
            if current > MAX_DATA_BLOCK_INDEX {
                return Err(EraError::IntegrityError(format!(
                    "Data block index {} reaches metadata namespace ({})",
                    current, METADATA_BLOCK_ID_BASE
                )));
            }
            match self.next_block_id.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(current),
                Err(_) => continue,
            }
        }
    }

    /// Get total Data + this-session Metadata blocks allocated.
    pub fn total_blocks_written(&self) -> u64 {
        let data = self.next_block_id.load(Ordering::Acquire);
        let meta = self
            .next_metadata_block_id
            .load(Ordering::Acquire)
            .saturating_sub(self.initial_metadata_block_id);
        data.saturating_add(meta)
    }

    /// Allocate the next monotonic metadata block ID in `[METADATA_BLOCK_ID_BASE ..= u32::MAX]`.
    pub fn next_metadata_block_id(&self) -> era_common::Result<u64> {
        loop {
            let current = self.next_metadata_block_id.load(Ordering::Acquire);
            if current > MAX_BLOCK_INDEX {
                return Err(EraError::IntegrityError(format!(
                    "Metadata block index {} exceeds maximum u32 capacity ({})",
                    current, MAX_BLOCK_INDEX
                )));
            }
            match self.next_metadata_block_id.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(current),
                Err(_) => continue,
            }
        }
    }

    /// Return the current metadata block ID cursor without incrementing.
    pub fn metadata_block_id_cursor(&self) -> u64 {
        self.next_metadata_block_id.load(Ordering::Acquire)
    }

    /// Advance the metadata block ID counter by `n` after writing a fanout sequence (e.g. index).
    pub fn advance_metadata_block_id(&self, n: u64) -> era_common::Result<()> {
        loop {
            let current = self.next_metadata_block_id.load(Ordering::Acquire);
            let new = current.checked_add(n).ok_or_else(|| {
                EraError::IntegrityError("Metadata block index addition overflow".into())
            })?;
            if new > MAX_BLOCK_INDEX + 1 {
                return Err(EraError::IntegrityError(format!(
                    "Metadata block index {} + {} exceeds maximum u32 capacity ({})",
                    current, n, MAX_BLOCK_INDEX
                )));
            }
            match self.next_metadata_block_id.compare_exchange_weak(
                current,
                new,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(_) => continue,
            }
        }
    }

    /// Get a reference to the key session.
    pub fn session(&self) -> &KeySession {
        &self.session
    }

    /// Get a reference to the volume key.
    pub fn volume_key(&self) -> &VolumeKey {
        &self.volume_key
    }

    /// Get the nonce context.
    pub fn nonce_context(&self) -> [u8; 16] {
        self.nonce_context
    }

    pub fn archive_id(&self) -> [u8; 16] {
        self.archive_id
    }

    pub fn epoch_id(&self) -> u32 {
        self.epoch_id
    }

    pub fn set_volume_index(&mut self, volume_index: u32) {
        self.volume_index = volume_index;
    }

    /// Clone key material into a `Send + 'static` snapshot for `spawn_blocking` workers.
    pub(crate) fn to_owned_context(&self) -> era_common::Result<OwnedEncryptionContext> {
        Ok(OwnedEncryptionContext {
            session: self.session.try_clone()?,
            volume_key: self.volume_key.try_clone()?,
            nonce_context: self.nonce_context,
            archive_id: self.archive_id,
            epoch_id: self.epoch_id,
            volume_index: self.volume_index,
        })
    }

    /// Create a SessionBlockBuilder configured with this context's Data block ID counter.
    #[cfg(test)]
    pub fn create_block_builder<'a>(
        &'a self,
        compressor: Box<dyn Compressor>,
    ) -> era_common::Result<SessionBlockBuilder<'a>> {
        let block_id = self.next_block_id()?;
        Ok(SessionBlockBuilder::new(
            &self.session,
            &self.volume_key,
            self.nonce_context,
            self.archive_id,
            self.epoch_id,
            self.volume_index,
            compressor,
        )
        .with_starting_block_id(block_id))
    }

    /// Create a SessionBlockBuilder configured with the metadata block ID counter (`>= 2^31`).
    pub fn create_metadata_block_builder<'a>(
        &'a self,
        compressor: Box<dyn Compressor>,
    ) -> era_common::Result<SessionBlockBuilder<'a>> {
        let block_id = self.next_metadata_block_id()?;
        Ok(SessionBlockBuilder::new(
            &self.session,
            &self.volume_key,
            self.nonce_context,
            self.archive_id,
            self.epoch_id,
            self.volume_index,
            compressor,
        )
        .with_starting_block_id(block_id))
    }

    /// Create a SessionBlockBuilder for an explicit volume/block pairing.
    ///
    /// This is used when the write path must rebind a block to a rotated volume
    /// without consuming a new logical block ID.
    #[cfg(test)]
    pub fn create_block_builder_with_block_id<'a>(
        &'a self,
        compressor: Box<dyn Compressor>,
        volume_index: u32,
        block_id: u64,
    ) -> era_common::Result<SessionBlockBuilder<'a>> {
        if block_id > MAX_BLOCK_INDEX {
            return Err(EraError::IntegrityError(format!(
                "Block index {} exceeds maximum u32 capacity ({})",
                block_id, MAX_BLOCK_INDEX
            )));
        }
        Ok(SessionBlockBuilder::new(
            &self.session,
            &self.volume_key,
            self.nonce_context,
            self.archive_id,
            self.epoch_id,
            volume_index,
            compressor,
        )
        .with_starting_block_id(block_id))
    }
}

/// Owned, `Send + 'static` snapshot of [`EncryptionContext`] key material for blocking crypto workers.
pub(crate) struct OwnedEncryptionContext {
    session: KeySession,
    volume_key: VolumeKey,
    nonce_context: [u8; 16],
    archive_id: [u8; 16],
    epoch_id: u32,
    volume_index: u32,
}

impl OwnedEncryptionContext {
    pub(crate) fn block_builder<'a>(
        &'a self,
        compressor: Box<dyn Compressor>,
        volume_index: Option<u32>,
        block_id: u64,
    ) -> era_common::Result<SessionBlockBuilder<'a>> {
        if block_id > MAX_BLOCK_INDEX {
            return Err(EraError::IntegrityError(format!(
                "Block index {} exceeds maximum u32 capacity ({})",
                block_id, MAX_BLOCK_INDEX
            )));
        }
        Ok(SessionBlockBuilder::new(
            &self.session,
            &self.volume_key,
            self.nonce_context,
            self.archive_id,
            self.epoch_id,
            volume_index.unwrap_or(self.volume_index),
            compressor,
        )
        .with_starting_block_id(block_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use era_crypto::{KdfParams, Salt};

    fn create_test_context() -> EncryptionContext {
        let salt = Salt::generate();
        let params = KdfParams::default();
        let session = KeySession::new(b"test_password", &salt, &params).unwrap();
        let volume_key = session.generate_and_wrap_volume_key().unwrap().0;
        let nonce_context = salt.as_bytes()[..16].try_into().unwrap();
        EncryptionContext::new(session, volume_key, nonce_context, [0x11; 16], 1, 0)
    }

    #[test]
    fn test_next_block_id_increments() {
        let ctx = create_test_context();
        assert_eq!(ctx.next_block_id().unwrap(), 0);
        assert_eq!(ctx.next_block_id().unwrap(), 1);
        assert_eq!(ctx.next_block_id().unwrap(), 2);
        assert_eq!(ctx.total_blocks_written(), 3);
    }

    #[test]
    fn test_with_starting_block_id() {
        let salt = Salt::generate();
        let params = KdfParams::default();
        let session = KeySession::new(b"test_password", &salt, &params).unwrap();
        let volume_key = session.generate_and_wrap_volume_key().unwrap().0;
        let nonce_context = salt.as_bytes()[..16].try_into().unwrap();

        let ctx = EncryptionContext::with_starting_block_ids(
            session,
            volume_key,
            nonce_context,
            [0x22; 16],
            2,
            0,
            100,
            METADATA_BLOCK_ID_BASE,
        );
        assert_eq!(ctx.next_block_id().unwrap(), 100);
        assert_eq!(ctx.next_block_id().unwrap(), 101);
    }

    #[test]
    fn test_next_block_id_rejects_overflow_into_metadata_namespace_and_u32_max() {
        let salt = Salt::generate();
        let params = KdfParams::default();
        let session = KeySession::new(b"test_password", &salt, &params).unwrap();
        let volume_key = session.generate_and_wrap_volume_key().unwrap().0;
        let nonce_context = salt.as_bytes()[..16].try_into().unwrap();

        let ctx = EncryptionContext::with_starting_block_ids(
            session,
            volume_key,
            nonce_context,
            [0x33; 16],
            3,
            0,
            MAX_DATA_BLOCK_INDEX,
            MAX_BLOCK_INDEX,
        );

        assert_eq!(ctx.next_block_id().unwrap(), MAX_DATA_BLOCK_INDEX);
        assert!(ctx.next_block_id().is_err());

        assert_eq!(ctx.next_metadata_block_id().unwrap(), MAX_BLOCK_INDEX);
        assert!(ctx.next_metadata_block_id().is_err());
    }

    #[test]
    fn test_accessors() {
        let ctx = create_test_context();

        // Verify accessors don't panic and builders bind distinct block IDs
        let _ = ctx.session();
        let _ = ctx.volume_key();
        let _ = ctx.nonce_context();
        let _ = ctx.archive_id();
        let _ = ctx.epoch_id();
        let b0 = ctx
            .create_block_builder(Box::new(era_codec::NoCompressor))
            .unwrap();
        assert_eq!(b0.blocks_created(), 0);
        let b1 = ctx
            .create_block_builder_with_block_id(Box::new(era_codec::NoCompressor), 0, 7)
            .unwrap();
        assert_eq!(b1.blocks_created(), 7);
        assert!(ctx
            .create_block_builder_with_block_id(
                Box::new(era_codec::NoCompressor),
                0,
                MAX_BLOCK_INDEX + 1
            )
            .is_err());
    }
}
