//! Hybrid certificate and keypair adapter for post-quantum archive auth.
//!
//! Bridges the low-level `hybrid_kem` module with the engine's slot-based
//! auth contract: `params` holds the KEM ciphertext, `encrypted_master_key`
//! holds the AEAD-wrapped plaintext.

use crate::aead::{AeadCipher, Nonce};
use crate::hybrid_kem::{self, HybridPublicKey, HybridSecretKey};
use era_common::Result;

/// FROZEN: domain separator for the hybrid certificate MK encapsulation
/// construction. Never change; a changed construction gets a new label.
const HYBRID_ENCAPS_AAD: &[u8] = b"ERA_HYBRID_CERT_ENCAPS_v8.1";

/// Post-quantum public certificate containing a hybrid KEM public key.
#[derive(Clone, Debug)]
pub struct HybridCertificate {
    public_key: HybridPublicKey,
}

impl HybridCertificate {
    /// Create a certificate from a raw hybrid public key.
    pub fn new(public_key: HybridPublicKey) -> Self {
        Self { public_key }
    }

    /// Serialize the public key to bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.public_key.to_bytes()
    }

    /// Deserialize a certificate from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let public_key = HybridPublicKey::from_bytes(bytes)?;
        Ok(Self { public_key })
    }

    /// Return a reference to the underlying hybrid public key.
    pub fn public_key(&self) -> &HybridPublicKey {
        &self.public_key
    }

    /// Derive the recipient-slot key identifier from the public key.
    ///
    /// `BLAKE3(public_key_bytes)[..8]`, matching the legacy certificate
    /// convention (`compute_key_id`, first 8 bytes of which go into slots).
    /// Derived on demand — never stored — so it stays a pure public function.
    pub fn key_id(&self) -> [u8; 8] {
        let hash = crate::hash(&self.public_key.to_bytes());
        let mut key_id = [0u8; 8];
        key_id.copy_from_slice(&hash.as_bytes()[..8]);
        key_id
    }
}

/// Hybrid keypair with automatic zeroization on drop.
pub struct HybridKeyPair {
    secret_key: std::sync::Arc<HybridSecretKey>,
    public_key: HybridPublicKey,
}

impl Clone for HybridKeyPair {
    fn clone(&self) -> Self {
        Self {
            secret_key: std::sync::Arc::clone(&self.secret_key),
            public_key: self.public_key.clone(),
        }
    }
}

impl std::fmt::Debug for HybridKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridKeyPair")
            .field("public_key", &"[REDACTED]")
            .field("secret_key", &"[REDACTED]")
            .finish()
    }
}

impl HybridKeyPair {
    /// Generate a new hybrid keypair.
    pub fn generate() -> Self {
        let (public_key, secret_key) = hybrid_kem::generate_keypair();
        Self {
            secret_key: std::sync::Arc::new(secret_key),
            public_key,
        }
    }

    /// Create a keypair from separate secret and public key byte slices.
    pub fn from_secret_and_public_bytes(secret_bytes: &[u8], public_bytes: &[u8]) -> Result<Self> {
        use pqcrypto_mlkem::mlkem768;
        use pqcrypto_traits::kem::{PublicKey as _, SecretKey as _, SharedSecret as _};
        use subtle::ConstantTimeEq;
        use x25519_dalek::PublicKey as X25519PublicKey;

        let secret_key = HybridSecretKey::from_bytes(secret_bytes)?;
        let public_key = HybridPublicKey::from_bytes(public_bytes)?;

        // Verify X25519 component matches the secret key.
        let expected_x25519 = X25519PublicKey::from(&secret_key.x25519);
        if !bool::from(
            expected_x25519
                .as_bytes()
                .ct_eq(public_key.x25519.as_bytes()),
        ) {
            return Err(era_common::EraError::InvalidKey(
                "Hybrid X25519 public key does not match secret key".into(),
            ));
        }

        // Verify ML-KEM-768 embedded public key and run an encap/decap check
        // so corrupted H(ek) or mismatched dk_PKE cannot sneak through.
        if !bool::from(secret_key.kyber_bytes[1152..2336].ct_eq(public_key.kyber.as_bytes())) {
            return Err(era_common::EraError::InvalidKey(
                "Hybrid ML-KEM public key does not match secret key".into(),
            ));
        }
        let kyber_sk = mlkem768::SecretKey::from_bytes(&*secret_key.kyber_bytes).map_err(|e| {
            era_common::EraError::InvalidKey(format!("Invalid ML-KEM secret key: {e}"))
        })?;
        let (ss_enc, ct) = mlkem768::encapsulate(&public_key.kyber);
        let ss_dec = mlkem768::decapsulate(&ct, &kyber_sk);
        if !bool::from(ss_enc.as_bytes().ct_eq(ss_dec.as_bytes())) {
            return Err(era_common::EraError::InvalidKey(
                "Hybrid ML-KEM keypair failed consistency verification".into(),
            ));
        }

        Ok(Self {
            secret_key: std::sync::Arc::new(secret_key),
            public_key,
        })
    }

    /// Export the public certificate.
    pub fn certificate(&self) -> HybridCertificate {
        HybridCertificate {
            public_key: self.public_key.clone(),
        }
    }

    /// Derive the recipient-slot key identifier; see [`HybridCertificate::key_id`].
    pub fn key_id(&self) -> [u8; 8] {
        self.certificate().key_id()
    }

    /// Encapsulate the master key for a hybrid certificate recipient.
    ///
    /// Returns `(params, encrypted_master_key)` where:
    /// - `params` is the 1120-byte hybrid KEM ciphertext
    /// - `encrypted_master_key` is the AEAD-wrapped master key
    pub fn encapsulate_for(
        recipient: &HybridCertificate,
        master_key: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let (ciphertext, aead_key) = hybrid_kem::encapsulate(recipient.public_key())?;

        let aead = AeadCipher::new();
        let nonce = Nonce::zero();
        let aad = HYBRID_ENCAPS_AAD;
        let encrypted_master_key = aead.encrypt(&aead_key, &nonce, aad, master_key)?;

        Ok((ciphertext, encrypted_master_key))
    }

    /// Decapsulate the master key from a hybrid recipient slot.
    ///
    /// Takes the 1120-byte `params` (hybrid KEM ciphertext) and the
    /// AEAD-wrapped `encrypted_master_key`.
    pub fn decapsulate(&self, params: &[u8], encrypted_master_key: &[u8]) -> Result<Vec<u8>> {
        self.decapsulate_zeroizing(params, encrypted_master_key)
            .map(|mut z| std::mem::take(&mut *z))
    }

    /// Decapsulate the master key into a `Zeroizing<Vec<u8>>` buffer.
    pub fn decapsulate_zeroizing(
        &self,
        params: &[u8],
        encrypted_master_key: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let aead_key = hybrid_kem::decapsulate(&self.secret_key, &self.public_key, params)?;

        let aead = AeadCipher::new();
        let nonce = Nonce::zero();
        let aad = HYBRID_ENCAPS_AAD;
        aead.decrypt(&aead_key, &nonce, aad, encrypted_master_key)
            .map(zeroize::Zeroizing::new)
    }

    /// Serialize the secret key to bytes.
    pub fn secret_key_bytes(&self) -> zeroize::Zeroizing<Vec<u8>> {
        self.secret_key.to_bytes()
    }

    /// Serialize the public key to bytes.
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key.to_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FROZEN — changing this value breaks all existing archives.
    #[test]
    fn frozen_aad_hybrid_encaps() {
        assert_eq!(HYBRID_ENCAPS_AAD, b"ERA_HYBRID_CERT_ENCAPS_v8.1");
    }

    #[test]
    fn test_hybrid_certificate_wraps_and_unwraps_master_key_roundtrip() {
        let keypair = HybridKeyPair::generate();
        let cert = keypair.certificate();
        let master_key = [0xABu8; 32];

        let (params, encrypted_master_key) =
            HybridKeyPair::encapsulate_for(&cert, &master_key).unwrap();

        assert_eq!(params.len(), 1120);
        assert!(!encrypted_master_key.is_empty());

        let decrypted = keypair.decapsulate(&params, &encrypted_master_key).unwrap();
        assert_eq!(decrypted, master_key);
    }

    #[test]
    fn hybrid_key_id_is_deterministic_and_public_derived() {
        let keypair = HybridKeyPair::generate();
        let cert = keypair.certificate();

        assert_eq!(keypair.key_id(), keypair.key_id());
        assert_eq!(cert.key_id(), cert.key_id());
        assert_eq!(keypair.key_id(), cert.key_id());

        let other = HybridKeyPair::generate();
        assert_ne!(keypair.key_id(), other.key_id());
        assert_ne!(cert.key_id(), other.certificate().key_id());
    }

    #[test]
    fn test_hybrid_wrong_key_fails_decapsulation() {
        let keypair1 = HybridKeyPair::generate();
        let cert1 = keypair1.certificate();
        let keypair2 = HybridKeyPair::generate();
        let master_key = [0xABu8; 32];

        let (params, encrypted_master_key) =
            HybridKeyPair::encapsulate_for(&cert1, &master_key).unwrap();

        // Wrong key should produce garbage or fail authentication
        let result = keypair2.decapsulate(&params, &encrypted_master_key);
        assert!(result.is_err() || result.unwrap() != master_key);
    }
}
