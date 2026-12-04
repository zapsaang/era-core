//! Key types for encryption.

use rand::RngCore;

use crate::secure_memory::{SecureBuffer, SecureMemoryConfig, SecureMemoryError};
use era_common::EraError;

/// A derived encryption key (32 bytes for XChaCha20)
///
/// This key uses `SecureBuffer` internally to provide:
/// - mlock protection to prevent swapping to disk
/// - Automatic zeroization on drop
/// - Debug output redaction
///
/// # Security
///
/// Keys are protected from:
/// - Swap partition leakage (via mlock)
/// - Memory reuse attacks (via zeroize on drop)
/// - Accidental logging (via redacted Debug impl)
pub struct DerivedKey {
    buffer: SecureBuffer<32>,
}

impl DerivedKey {
    /// Create a new derived key from bytes.
    ///
    /// Uses default secure memory configuration (mlock enabled, non-strict).
    pub fn from_bytes(bytes: [u8; 32]) -> era_common::Result<Self> {
        let z = zeroize::Zeroizing::new(bytes);
        Self::from_slice(&z)
    }

    /// Create a new derived key by copying from a borrowed 32-byte slice.
    pub fn from_slice(bytes: &[u8; 32]) -> era_common::Result<Self> {
        Self::from_slice_with_config(bytes, SecureMemoryConfig::default()).map_err(|e| {
            EraError::Encryption(format!(
                "Failed to allocate secure memory for DerivedKey: {}",
                e
            ))
        })
    }

    /// Create a new derived key from bytes with custom memory configuration.
    pub fn from_bytes_with_config(
        bytes: [u8; 32],
        config: SecureMemoryConfig,
    ) -> Result<Self, SecureMemoryError> {
        let z = zeroize::Zeroizing::new(bytes);
        Self::from_slice_with_config(&z, config)
    }

    /// Create a new derived key from a borrowed 32-byte slice with custom memory configuration.
    pub(crate) fn from_slice_with_config(
        bytes: &[u8; 32],
        config: SecureMemoryConfig,
    ) -> Result<Self, SecureMemoryError> {
        let mut buffer = SecureBuffer::with_config(config)?;
        buffer.as_mut().copy_from_slice(bytes);
        Ok(Self { buffer })
    }

    /// Get the key bytes
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.buffer.as_ref()
    }

    /// Check if the key memory is locked (protected from swapping)
    pub fn is_memory_locked(&self) -> bool {
        self.buffer.is_locked()
    }
}

impl DerivedKey {
    /// Clone the key, preserving its secure memory config and returning Result if allocation fails.
    pub fn try_clone(&self) -> era_common::Result<Self> {
        let buffer = self.buffer.try_clone().map_err(|e| {
            EraError::Encryption(format!(
                "Failed to allocate secure memory for DerivedKey clone: {}",
                e
            ))
        })?;
        Ok(Self { buffer })
    }
}

impl std::fmt::Debug for DerivedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DerivedKey")
            .field("bytes", &"[REDACTED]")
            .field("is_locked", &self.buffer.is_locked())
            .finish()
    }
}

/// Salt for key derivation (16 bytes)
#[derive(Clone, Debug)]
pub struct Salt {
    bytes: [u8; 16],
}

impl Salt {
    /// Generate a new random salt
    pub fn generate() -> Self {
        let mut bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        Self { bytes }
    }

    /// Create from existing bytes
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self { bytes }
    }

    /// Get the salt bytes
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.bytes
    }
}
