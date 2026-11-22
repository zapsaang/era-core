//! AEAD Context abstraction for ERA Crypto
//!
//! This module provides a trait-based abstraction for AEAD ciphers,
//! eliminating code duplication and enabling support for multiple algorithms.

use crate::DerivedKey;
use era_common::{BlockId, BlockType, EraError, Result};

/// Size of the nonce in bytes (24 bytes for XChaCha20)
pub const NONCE_SIZE: usize = 24;

/// A unified interface for AEAD cipher operations
pub trait AeadContext {
    /// Encrypt plaintext with optional authenticated data
    fn encrypt(&self, nonce: &[u8; NONCE_SIZE], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>>;

    /// Decrypt ciphertext with optional authenticated data
    fn decrypt(&self, nonce: &[u8; NONCE_SIZE], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>>;

    /// Check if this algorithm is available on the current platform
    fn is_available() -> bool;

    /// Get the algorithm name for logging/reporting
    fn algorithm_name() -> &'static str;

    /// Encrypt with implicit nonce derivation (for backward compatibility)
    fn encrypt_with_context(
        &self,
        nonce_context: &[u8; 16],
        archive_id: &[u8; 16],
        epoch_id: u32,
        volume_index: u32,
        block_id: BlockId,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        self.encrypt_with_context_for_type(
            nonce_context,
            archive_id,
            epoch_id,
            volume_index,
            BlockType::Data,
            block_id,
            plaintext,
        )
    }

    /// Encrypt with implicit nonce derivation and explicit typed-block AAD binding.
    #[allow(clippy::too_many_arguments)]
    fn encrypt_with_context_for_type(
        &self,
        nonce_context: &[u8; 16],
        archive_id: &[u8; 16],
        epoch_id: u32,
        volume_index: u32,
        block_type: BlockType,
        block_id: BlockId,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let nonce = derive_nonce_with_volume_index(nonce_context, block_id, volume_index);

        let aad = build_aad(archive_id, epoch_id, block_type, volume_index, block_id);

        self.encrypt(&nonce, &aad, plaintext)
    }

    /// Decrypt with implicit nonce derivation (for backward compatibility)
    fn decrypt_with_context(
        &self,
        nonce_context: &[u8; 16],
        archive_id: &[u8; 16],
        epoch_id: u32,
        volume_index: u32,
        block_id: BlockId,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        self.decrypt_with_context_for_type(
            nonce_context,
            archive_id,
            epoch_id,
            volume_index,
            BlockType::Data,
            block_id,
            ciphertext,
        )
    }

    /// Decrypt with implicit nonce derivation and explicit typed-block AAD binding.
    #[allow(clippy::too_many_arguments)]
    fn decrypt_with_context_for_type(
        &self,
        nonce_context: &[u8; 16],
        archive_id: &[u8; 16],
        epoch_id: u32,
        volume_index: u32,
        block_type: BlockType,
        block_id: BlockId,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        let nonce = derive_nonce_with_volume_index(nonce_context, block_id, volume_index);

        let aad = build_aad(archive_id, epoch_id, block_type, volume_index, block_id);

        self.decrypt(&nonce, &aad, ciphertext)
    }

    /// Derive a nonce from context and block ID
    fn derive_nonce_with_context(context: &[u8; 16], block_id: BlockId) -> [u8; NONCE_SIZE] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ERA-NONCE-V2");
        hasher.update(context);
        hasher.update(&block_id.sequence().to_le_bytes());

        let hash = hasher.finalize();
        let mut nonce = [0u8; NONCE_SIZE];
        nonce.copy_from_slice(&hash.as_bytes()[..NONCE_SIZE]);
        nonce
    }
}

/// Build AEAD AAD: archive_id ‖ epoch_id ‖ type_identifier ‖ volume_index ‖ block_id.
///
/// The type identifier prevents cross-type replay between typed metadata blocks
/// (for example replaying an Index block as a Manifest block) while preserving
/// the existing archive/epoch/volume/block context binding.
pub fn build_aad(
    archive_id: &[u8; 16],
    epoch_id: u32,
    block_type: BlockType,
    volume_index: u32,
    block_id: BlockId,
) -> Vec<u8> {
    let type_id = match block_type {
        BlockType::Data => b"DATA".as_slice(),
        BlockType::IndexPage => b"INDEX_PAGE".as_slice(),
        BlockType::IndexManifest => b"INDEX".as_slice(),
        BlockType::Catalog => b"CATALOG".as_slice(),
        BlockType::LsmManifest => b"LSM_MANIFEST".as_slice(),
        BlockType::Manifest => b"MANIFEST".as_slice(),
        BlockType::Checkpoint => b"CHECKPOINT".as_slice(),
        BlockType::Reserved => b"RESERVED".as_slice(),
    };

    let mut aad = Vec::with_capacity(16 + 4 + type_id.len() + 4 + 8);
    aad.extend_from_slice(archive_id);
    aad.extend_from_slice(&epoch_id.to_le_bytes());
    aad.extend_from_slice(type_id);
    aad.extend_from_slice(&volume_index.to_le_bytes());
    aad.extend_from_slice(&block_id.sequence().to_le_bytes());
    aad
}

/// Derive a nonce from context, block ID, and volume index.
pub fn derive_nonce_with_volume_index(
    context: &[u8; 16],
    block_id: BlockId,
    volume_index: u32,
) -> [u8; NONCE_SIZE] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ERA-NONCE-V2");
    hasher.update(context);
    hasher.update(&block_id.sequence().to_le_bytes());
    hasher.update(&volume_index.to_le_bytes());

    let hash = hasher.finalize();
    let mut nonce = [0u8; NONCE_SIZE];
    nonce.copy_from_slice(&hash.as_bytes()[..NONCE_SIZE]);
    nonce
}

/// XChaCha20-Poly1305 context implementation
#[derive(Clone)]
pub struct XChaCha20Poly1305Context {
    cipher: chacha20poly1305::XChaCha20Poly1305,
}

impl XChaCha20Poly1305Context {
    /// Create a new XChaCha20-Poly1305 context from a key
    pub fn new(key: &[u8; 32]) -> Result<Self> {
        use chacha20poly1305::KeyInit;
        Ok(Self {
            cipher: chacha20poly1305::XChaCha20Poly1305::new(key.into()),
        })
    }

    /// Create from DerivedKey
    pub fn from_derived_key(key: &DerivedKey) -> Result<Self> {
        Self::new(key.as_bytes())
    }
}

impl AeadContext for XChaCha20Poly1305Context {
    fn encrypt(&self, nonce: &[u8; NONCE_SIZE], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        use chacha20poly1305::aead::{Aead, Payload};
        use chacha20poly1305::XNonce;

        let xnonce = XNonce::from(*nonce);

        let payload = Payload {
            msg: plaintext,
            aad,
        };

        self.cipher
            .encrypt(&xnonce, payload)
            .map_err(|e| EraError::encryption(e.to_string()))
    }

    fn decrypt(&self, nonce: &[u8; NONCE_SIZE], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        use chacha20poly1305::aead::{Aead, Payload};
        use chacha20poly1305::XNonce;

        let xnonce = XNonce::from(*nonce);

        let payload = Payload {
            msg: ciphertext,
            aad,
        };

        self.cipher
            .decrypt(&xnonce, payload)
            .map_err(|e| EraError::decryption(e.to_string()))
    }

    fn is_available() -> bool {
        true
    }

    fn algorithm_name() -> &'static str {
        "XChaCha20-Poly1305"
    }
}

/// Ciphertext packet wrapper for better metadata management
#[derive(Clone)]
pub struct CiphertextPacket {
    /// 24-byte nonce
    nonce: [u8; NONCE_SIZE],
    /// Encrypted data
    ciphertext: Vec<u8>,
}

impl CiphertextPacket {
    /// Create from components
    pub fn new(nonce: [u8; NONCE_SIZE], ciphertext: Vec<u8>) -> Self {
        Self { nonce, ciphertext }
    }

    /// Get nonce
    pub fn nonce(&self) -> &[u8; NONCE_SIZE] {
        &self.nonce
    }

    /// Get ciphertext
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Serialize to bytes (nonce || ciphertext)
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut result = Vec::with_capacity(NONCE_SIZE + self.ciphertext.len());
        result.extend_from_slice(&self.nonce);
        result.extend_from_slice(&self.ciphertext);
        result
    }

    /// Deserialize from bytes (nonce || ciphertext)
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.len() < NONCE_SIZE {
            return Err(EraError::InvalidFormat(
                "Ciphertext packet too short".into(),
            ));
        }

        let mut nonce = [0u8; NONCE_SIZE];
        nonce.copy_from_slice(&data[..NONCE_SIZE]);

        Ok(Self {
            nonce,
            ciphertext: data[NONCE_SIZE..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_VOLUME_INDEX: u32 = 0;

    #[test]
    fn frozen_aad_type_identifiers_and_layout() {
        // FROZEN: these bytes authenticate every typed block. Changing a label or
        // the concatenation order silently breaks every existing archive, so pin
        // the exact encoding (archive_id | epoch LE | type id | volume LE | id LE).
        let archive_id = [0x11u8; 16];
        let epoch_id = 0x0102_0304u32;
        let volume_index = 7u32;
        let block_id = BlockId::new(0x0102_0304_0506_0708);

        let expected = |type_id: &[u8]| {
            let mut aad = Vec::new();
            aad.extend_from_slice(&archive_id);
            aad.extend_from_slice(&epoch_id.to_le_bytes());
            aad.extend_from_slice(type_id);
            aad.extend_from_slice(&volume_index.to_le_bytes());
            aad.extend_from_slice(&block_id.sequence().to_le_bytes());
            aad
        };

        let cases: [(BlockType, &[u8]); 8] = [
            (BlockType::Data, b"DATA"),
            (BlockType::IndexPage, b"INDEX_PAGE"),
            (BlockType::IndexManifest, b"INDEX"),
            (BlockType::Catalog, b"CATALOG"),
            (BlockType::LsmManifest, b"LSM_MANIFEST"),
            (BlockType::Manifest, b"MANIFEST"),
            (BlockType::Checkpoint, b"CHECKPOINT"),
            (BlockType::Reserved, b"RESERVED"),
        ];
        for (block_type, type_id) in cases {
            assert_eq!(
                build_aad(&archive_id, epoch_id, block_type, volume_index, block_id),
                expected(type_id),
                "frozen AAD layout/type identifier changed for {block_type:?}"
            );
        }
    }

    #[test]
    fn frozen_nonce_derivation_prefix_and_layout() {
        // FROZEN: nonce = BLAKE3("ERA-NONCE-V2" | context | block_id LE | volume LE)[..24]
        let context = [0x22u8; 16];
        let block_id = BlockId::new(0x0102_0304_0506_0708u64);
        let volume_index = 3u32;

        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ERA-NONCE-V2");
        hasher.update(&context);
        hasher.update(&block_id.sequence().to_le_bytes());
        hasher.update(&volume_index.to_le_bytes());
        let digest = hasher.finalize();
        let expected: [u8; NONCE_SIZE] = digest.as_bytes()[..NONCE_SIZE].try_into().unwrap();

        assert_eq!(
            derive_nonce_with_volume_index(&context, block_id, volume_index),
            expected,
            "frozen nonce derivation prefix/layout changed"
        );
    }

    #[test]
    fn test_xchacha20_context() {
        let key = [0x42u8; 32];
        let _context = XChaCha20Poly1305Context::new(&key).unwrap();

        assert_eq!(
            XChaCha20Poly1305Context::algorithm_name(),
            "XChaCha20-Poly1305"
        );
        assert!(XChaCha20Poly1305Context::is_available());
    }

    #[test]
    fn test_ciphertext_packet_roundtrip() {
        let nonce = [0x42u8; NONCE_SIZE];
        let ciphertext = vec![1, 2, 3, 4, 5];

        let packet = CiphertextPacket::new(nonce, ciphertext.clone());
        let bytes = packet.to_bytes();
        let packet2 = CiphertextPacket::from_bytes(&bytes).unwrap();

        assert_eq!(packet2.nonce(), &nonce);
        assert_eq!(packet2.ciphertext(), ciphertext.as_slice());
    }

    #[test]
    fn test_derive_nonce_with_volume_index_changes_per_volume() {
        let context = [0x11u8; 16];
        let block_id = BlockId::new(7);

        let nonce0 = derive_nonce_with_volume_index(&context, block_id, 0);
        let nonce1 = derive_nonce_with_volume_index(&context, block_id, 1);

        assert_ne!(nonce0, nonce1);
    }

    #[test]
    fn test_aad_binding_prevents_block_id_tampering() {
        // CRITICAL: Test that AAD binding prevents block ID manipulation
        let key = [0x42u8; 32];
        let context = XChaCha20Poly1305Context::new(&key).unwrap();

        let test_archive_id = [0x42u8; 16];
        let test_epoch_id = 1u32;
        let plaintext = b"secret data";
        let block_id_100 = BlockId::new(100);
        let block_id_200 = BlockId::new(200);
        let nonce_context = [0x11; 16];

        // Encrypt with block_id 100
        let ciphertext = context
            .encrypt_with_context(
                &nonce_context,
                &test_archive_id,
                test_epoch_id,
                TEST_VOLUME_INDEX,
                block_id_100,
                plaintext,
            )
            .unwrap();

        // ATTACK: Try to decrypt with different block_id 200 - should FAIL
        let result = context.decrypt_with_context(
            &nonce_context,
            &test_archive_id,
            test_epoch_id,
            TEST_VOLUME_INDEX,
            block_id_200,
            &ciphertext,
        );

        assert!(
            result.is_err(),
            "AAD mismatch should cause decryption failure"
        );

        // Legitimate: Decrypt with correct block_id 100 - should SUCCEED
        let decrypted = context
            .decrypt_with_context(
                &nonce_context,
                &test_archive_id,
                test_epoch_id,
                TEST_VOLUME_INDEX,
                block_id_100,
                &ciphertext,
            )
            .unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_volume_index_binding_prevents_cross_volume_attack() {
        let key = [0x42u8; 32];
        let context = XChaCha20Poly1305Context::new(&key).unwrap();

        let test_archive_id = [0x42u8; 16];
        let test_epoch_id = 1u32;
        let plaintext = b"secret data";
        let block_id = BlockId::new(100);
        let nonce_context = [0x11; 16];

        let ciphertext = context
            .encrypt_with_context(
                &nonce_context,
                &test_archive_id,
                test_epoch_id,
                0,
                block_id,
                plaintext,
            )
            .unwrap();

        let result = context.decrypt_with_context(
            &nonce_context,
            &test_archive_id,
            test_epoch_id,
            1,
            block_id,
            &ciphertext,
        );

        assert!(
            result.is_err(),
            "AAD mismatch should cause cross-volume decryption failure"
        );
    }
}
