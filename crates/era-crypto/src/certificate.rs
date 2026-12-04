//! # ERA Certificate Key Module
//!
//! Provides an X25519-based key exchange flow as a high-performance alternative
//! to Argon2 password-derived keys.
//!
//! ## Performance Comparison
//!
//! | Scheme | Key Derivation Time |
//! |--------|---------------------|
//! | Argon2 (64MB) | ~80ms |
//! | Argon2 (256MB) | ~343ms |
//! | X25519 | ~0.05ms |
//!
//! ## Usage
//!
//! ```rust,ignore
//! use era_crypto::certificate::{EraKeyPair, EraCertificate};
//!
//! // Generate a keypair
//! let keypair = EraKeyPair::generate()?;
//!
//! // Export the public certificate (safe to distribute)
//! let cert = keypair.certificate();
//!
//! // Export the private key as a passphrase-protected PKCS#8 PEM
//! let pem = era_crypto::export_private_key_as_encrypted_pem(&keypair, "key_password")?;
//!
//! // Load it back
//! let keypair = era_crypto::load_private_key_from_pem_string(&pem, Some("key_password"))?;
//! ```

use crate::aead::{AeadCipher, AeadKey, Nonce};
use crate::timestamp::{OptionalTimestamp, Timestamp};
use era_common::proto::KeyEncapsulation as ProtoKeyEncapsulation;
use era_common::{EraError, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use time::OffsetDateTime;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

const CERT_KEY_WRAP_INFO: &[u8] = b"ERA-KEY-WRAP-V1";

/// Validate that a 32-byte X25519 public key is non-zero and outside the small-order subgroup.
pub(crate) fn validate_x25519_public_key(bytes: &[u8; KEY_LEN]) -> Result<()> {
    if bytes.iter().all(|&b| b == 0) {
        return Err(EraError::InvalidKey("Public key is all zeros".into()));
    }
    // Diffie-Hellman with any clamped non-zero scalar yields the all-zero identity
    // iff the peer point is in the Curve25519 8-torsion small-order subgroup.
    let probe = StaticSecret::from([0x42u8; KEY_LEN]);
    let shared = probe.diffie_hellman(&PublicKey::from(*bytes));
    if !shared.was_contributory() {
        return Err(EraError::InvalidKey(
            "Non-contributory X25519 public key".into(),
        ));
    }
    Ok(())
}

/// Key ID length (16 bytes = 128 bits)
pub const KEY_ID_LEN: usize = 16;

/// X25519 key length
pub const KEY_LEN: usize = 32;

/// Certificate file magic bytes
const CERT_FILE_MAGIC: &[u8; 4] = b"ERAC";

/// Key file version
const KEY_FILE_VERSION: u8 = 1;

/// FROZEN: domain separator for the certificate MK encapsulation construction.
/// Never change; a changed construction gets a new label.
const CERT_ENCAPS_AAD: &[u8] = b"ERA_CERT_ENCAPS_v8.1";

/// ERA keypair
///
/// Holds the private and public key used to create and decrypt archives.
/// The private key is protected in secure memory and zeroized on drop.
#[derive(ZeroizeOnDrop)]
pub struct EraKeyPair {
    /// Private key (32 bytes)
    #[zeroize(skip)] // StaticSecret has its own zeroize
    pub(crate) secret_key: StaticSecret,
    /// Public key (32 bytes)
    public_key: PublicKey,
    /// Key ID (identifier)
    key_id: [u8; KEY_ID_LEN],
    /// Creation time (Unix timestamp)
    created_at: u64,
}

impl Clone for EraKeyPair {
    fn clone(&self) -> Self {
        let mut sb = self.secret_key.to_bytes();
        let sk = StaticSecret::from(sb);
        sb.zeroize();
        Self {
            secret_key: sk,
            public_key: self.public_key,
            key_id: self.key_id,
            created_at: self.created_at,
        }
    }
}

/// ERA public certificate (v0.2.0+)
///
/// Contains only public key data and is safe to distribute. Used to create
/// archives that only the corresponding private key holder can decrypt.
///
/// Timestamps are stored in ISO 8601 format (OffsetDateTime).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EraCertificate {
    /// Public key (32 bytes)
    public_key: [u8; KEY_LEN],
    /// Key ID
    key_id: [u8; KEY_ID_LEN],
    /// Creation time (ISO 8601 UTC)
    created_at: Timestamp,
    /// Optional expiration time (ISO 8601 UTC)
    expires_at: OptionalTimestamp,
    /// Optional label
    label: Option<String>,
}

/// Ephemeral keypair (for ECDH)
#[derive(ZeroizeOnDrop)]
pub struct EphemeralKeyPair {
    #[zeroize(skip)]
    secret: StaticSecret,
    public: PublicKey,
}

/// Key encapsulation result
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct KeyEncapsulation {
    /// Ephemeral public key (stored in the archive)
    pub ephemeral_public: [u8; KEY_LEN],
    /// Encrypted master key
    pub encrypted_master_key: Vec<u8>,
}

impl KeyEncapsulation {
    pub fn to_proto(&self) -> ProtoKeyEncapsulation {
        ProtoKeyEncapsulation {
            ephemeral_public: self.ephemeral_public.to_vec(),
            encrypted_master_key: self.encrypted_master_key.clone(),
        }
    }

    pub fn from_proto(proto: ProtoKeyEncapsulation) -> Result<Self> {
        let ephemeral_public = proto
            .ephemeral_public
            .try_into()
            .map_err(|_| EraError::InvalidKey("Invalid ephemeral public key length".into()))?;

        Ok(Self {
            ephemeral_public,
            encrypted_master_key: proto.encrypted_master_key,
        })
    }
}

/// Decapsulated master key
pub struct DecapsulatedKey {
    /// Master key (32 bytes), zeroized on drop
    master_key: Vec<u8>,
}

impl DecapsulatedKey {
    /// Get master key bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.master_key
    }

    /// Get a 32-byte array copy wrapped in Zeroizing to ensure cleanup
    pub fn to_array(&self) -> zeroize::Zeroizing<[u8; KEY_LEN]> {
        let mut arr = zeroize::Zeroizing::new([0u8; KEY_LEN]);
        arr.copy_from_slice(&self.master_key);
        arr
    }
}

impl Drop for DecapsulatedKey {
    fn drop(&mut self) {
        self.master_key.zeroize();
    }
}

impl EraKeyPair {
    /// Generate a new keypair
    pub fn generate() -> Result<Self> {
        // Generate X25519 keypair
        let secret_key = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let public_key = PublicKey::from(&secret_key);

        // Generate key ID (first 16 bytes of the public key hash)
        let key_id = Self::compute_key_id(&public_key);

        // Capture current timestamp
        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        Ok(Self {
            secret_key,
            public_key,
            key_id,
            created_at,
        })
    }

    /// Create a keypair from raw bytes
    pub fn from_bytes(secret_bytes: &[u8; KEY_LEN]) -> Result<Self> {
        let secret_key = StaticSecret::from(*secret_bytes);
        let public_key = PublicKey::from(&secret_key);
        let key_id = Self::compute_key_id(&public_key);

        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        Ok(Self {
            secret_key,
            public_key,
            key_id,
            created_at,
        })
    }

    /// Compute key ID (first 16 bytes of the public key BLAKE3 hash)
    fn compute_key_id(public_key: &PublicKey) -> [u8; KEY_ID_LEN] {
        let hash = crate::hash(public_key.as_bytes());
        let mut key_id = [0u8; KEY_ID_LEN];
        key_id.copy_from_slice(&hash.0[..KEY_ID_LEN]);
        key_id
    }

    /// Get key ID
    pub fn key_id(&self) -> &[u8; KEY_ID_LEN] {
        &self.key_id
    }

    /// Get public key
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Get public key bytes
    pub fn public_key_bytes(&self) -> [u8; KEY_LEN] {
        *self.public_key.as_bytes()
    }

    /// Get creation time
    pub fn created_at(&self) -> u64 {
        self.created_at
    }

    /// Export public certificate
    pub fn certificate(&self) -> EraCertificate {
        EraCertificate {
            public_key: *self.public_key.as_bytes(),
            key_id: self.key_id,
            created_at: Timestamp::from_unix_timestamp(self.created_at)
                .unwrap_or_else(|_| Timestamp::now()),
            expires_at: OptionalTimestamp(None),
            label: None,
        }
    }

    /// Encapsulate the master key with the recipient's public key.
    ///
    /// Generates an ephemeral keypair, performs ECDH with the recipient key,
    /// then encrypts the master key.
    pub fn encapsulate_for(
        recipient: &EraCertificate,
        master_key: &[u8],
    ) -> Result<KeyEncapsulation> {
        if recipient.is_expired() {
            return Err(EraError::InvalidKey(
                "Recipient certificate has expired".into(),
            ));
        }
        if master_key.len() != KEY_LEN {
            return Err(EraError::InvalidKey("Master key must be 32 bytes".into()));
        }

        // Generate ephemeral keypair
        let ephemeral = EphemeralKeyPair::generate();

        // Perform ECDH with recipient public key
        let recipient_public = PublicKey::from(recipient.public_key);
        let shared_secret = ephemeral.secret.diffie_hellman(&recipient_public);
        if !shared_secret.was_contributory() {
            return Err(EraError::InvalidKey(
                "Non-contributory X25519 recipient public key".into(),
            ));
        }

        // Derive wrapping key via HKDF
        let wrap_key = Self::derive_wrap_key(shared_secret.as_bytes())?;

        // Encrypt master key with recipient key_id as AAD context
        let aead = AeadCipher::new();
        let nonce = Nonce::zero(); // One-time wrap key allows a zero nonce
        let aad = [CERT_ENCAPS_AAD, recipient.key_id()].concat();
        let encrypted = aead.encrypt(&wrap_key, &nonce, &aad, master_key)?;

        Ok(KeyEncapsulation {
            ephemeral_public: *ephemeral.public.as_bytes(),
            encrypted_master_key: encrypted,
        })
    }

    /// Decapsulate the master key.
    ///
    /// Uses the private key and the ephemeral public key for ECDH, then
    /// decrypts the master key.
    pub fn decapsulate(&self, encapsulation: &KeyEncapsulation) -> Result<DecapsulatedKey> {
        // Restore ephemeral public key
        let ephemeral_public = PublicKey::from(encapsulation.ephemeral_public);

        // Perform ECDH
        let shared_secret = self.secret_key.diffie_hellman(&ephemeral_public);
        if !shared_secret.was_contributory() {
            return Err(EraError::InvalidKey(
                "Non-contributory X25519 ephemeral public key".into(),
            ));
        }

        // Derive unwrapping key via HKDF
        let wrap_key = Self::derive_wrap_key(shared_secret.as_bytes())?;

        // Decrypt master key with our key_id as AAD context
        let aead = AeadCipher::new();
        let nonce = Nonce::zero();
        let aad = [CERT_ENCAPS_AAD, &self.key_id[..]].concat();
        let mut decrypted =
            aead.decrypt(&wrap_key, &nonce, &aad, &encapsulation.encrypted_master_key)?;

        if decrypted.len() != KEY_LEN {
            decrypted.zeroize();
            return Err(EraError::InvalidKey(
                "Decrypted key has wrong length".into(),
            ));
        }

        Ok(DecapsulatedKey {
            master_key: decrypted,
        })
    }

    /// Derive the key wrapping key via HKDF
    fn derive_wrap_key(shared_secret: &[u8]) -> Result<AeadKey> {
        use hkdf::Hkdf;
        use sha2::Sha256;

        let hkdf = Hkdf::<Sha256>::new(None, shared_secret);
        let mut okm = zeroize::Zeroizing::new([0u8; 32]);
        // FROZEN: HKDF info label for X25519 recipient MK wrapping. Never change;
        // a changed construction gets a new label.
        hkdf.expand(CERT_KEY_WRAP_INFO, &mut *okm)
            .map_err(|_| EraError::KeyDerivation("HKDF expand failed".into()))?;

        Ok(AeadKey(*okm))
    }

    /// Get creation time as OffsetDateTime.
    ///
    /// Converts the stored Unix timestamp to OffsetDateTime.
    ///
    /// # Errors
    /// Returns `EraError` if the Unix timestamp is invalid.
    pub fn created_at_datetime(&self) -> Result<OffsetDateTime> {
        let ts = i64::try_from(self.created_at).map_err(|_| {
            EraError::InvalidKey(format!("Timestamp {} out of range", self.created_at))
        })?;
        OffsetDateTime::from_unix_timestamp(ts)
            .map_err(|e| EraError::InvalidKey(format!("Invalid timestamp: {}", e)))
    }

    /// Get key age in seconds (creation to now)
    pub fn age_seconds(&self) -> u64 {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        now.saturating_sub(self.created_at)
    }
}

impl EraCertificate {
    /// Create a new certificate, validating the X25519 key, `key_id` binding, and timestamp.
    pub fn new(
        public_key: [u8; KEY_LEN],
        key_id: [u8; KEY_ID_LEN],
        created_at: u64,
    ) -> Result<Self> {
        use subtle::ConstantTimeEq;

        validate_x25519_public_key(&public_key)?;
        let expected_hash = crate::hash(&public_key);
        if !bool::from(key_id.ct_eq(&expected_hash.0[..KEY_ID_LEN])) {
            return Err(EraError::InvalidKey(
                "Certificate key_id does not match public key".into(),
            ));
        }

        Ok(Self {
            public_key,
            key_id,
            created_at: Timestamp::from_unix_timestamp(created_at)?,
            expires_at: OptionalTimestamp(None),
            label: None,
        })
    }

    /// Create from public key bytes
    pub fn from_public_key(public_key: &[u8; KEY_LEN]) -> Self {
        let hash = crate::hash(public_key);
        let mut key_id = [0u8; KEY_ID_LEN];
        key_id.copy_from_slice(&hash.0[..KEY_ID_LEN]);

        Self {
            public_key: *public_key,
            key_id,
            created_at: Timestamp::now(),
            expires_at: OptionalTimestamp(None),
            label: None,
        }
    }

    /// Set expiration time (clamps out-of-range future timestamps rather than
    /// silently clearing expiration).
    pub fn with_expiry(mut self, expires_at: u64) -> Self {
        const MAX_TIME_TIMESTAMP: u64 = 253_402_300_799; // 9999-12-31T23:59:59Z
        let clamped = if expires_at == u64::MAX {
            // Legacy sentinel: treat u64::MAX as year 2100.
            4_102_444_800
        } else {
            expires_at.min(MAX_TIME_TIMESTAMP)
        };
        if let Ok(ts) = Timestamp::from_unix_timestamp(clamped) {
            self.expires_at = OptionalTimestamp(Some(ts));
        }
        self
    }

    /// Set label
    pub fn with_label(mut self, label: String) -> Self {
        self.label = Some(label);
        self
    }

    /// Get public key
    pub fn public_key(&self) -> &[u8; KEY_LEN] {
        &self.public_key
    }

    /// Get key ID
    pub fn key_id(&self) -> &[u8; KEY_ID_LEN] {
        &self.key_id
    }

    /// Get creation time
    pub fn created_at(&self) -> Timestamp {
        self.created_at
    }

    /// Check whether expired
    pub fn is_expired(&self) -> bool {
        self.expires_at.is_expired()
    }

    /// Save certificate to file
    pub fn save<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let mut file_data = Vec::with_capacity(128);
        file_data.extend_from_slice(CERT_FILE_MAGIC);
        file_data.push(KEY_FILE_VERSION);

        // Serialize with Protobuf
        let proto = self.to_proto();
        let cert_data = era_common::serialize_proto(&proto)?;

        let cert_len = u32::try_from(cert_data.len()).map_err(|_| {
            EraError::Serialization("Certificate payload exceeds u32 length".into())
        })?;
        file_data.extend_from_slice(&cert_len.to_le_bytes());
        file_data.extend_from_slice(&cert_data);

        let mut file = fs::File::create(path)?;
        file.write_all(&file_data)?;

        Ok(())
    }

    /// Load certificate from file
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        const MAX_CERT_FILE_SIZE: usize = 1024 * 1024;
        let file = fs::File::open(path)?;
        let mut file_data = Vec::new();
        file.take((MAX_CERT_FILE_SIZE + 1) as u64)
            .read_to_end(&mut file_data)?;
        if file_data.len() > MAX_CERT_FILE_SIZE {
            return Err(EraError::InvalidFormat(format!(
                "Certificate file exceeds maximum allowed size of {} bytes",
                MAX_CERT_FILE_SIZE
            )));
        }

        if file_data.len() < 9 {
            return Err(EraError::InvalidFormat("Certificate file too short".into()));
        }

        if &file_data[0..4] != CERT_FILE_MAGIC {
            return Err(EraError::InvalidFormat(
                "Invalid certificate file magic".into(),
            ));
        }

        if file_data[4] != KEY_FILE_VERSION {
            return Err(EraError::InvalidFormat(
                "Unsupported certificate file version".into(),
            ));
        }

        let cert_len = u32::from_le_bytes(
            file_data[5..9]
                .try_into()
                .map_err(|_| EraError::InvalidFormat("Invalid certificate length field".into()))?,
        ) as usize;
        let end = 9usize
            .checked_add(cert_len)
            .ok_or_else(|| EraError::InvalidFormat("Certificate length overflow".into()))?;
        if file_data.len() < end {
            return Err(EraError::InvalidFormat("Certificate file truncated".into()));
        }
        if file_data.len() != end {
            return Err(EraError::InvalidFormat(
                "Certificate file contains unexpected trailing bytes".into(),
            ));
        }

        let proto: era_common::proto::EraCertificate =
            era_common::deserialize_proto(&file_data[9..end])?;
        Self::from_proto(proto)
    }

    pub fn to_proto(&self) -> era_common::proto::EraCertificate {
        era_common::proto::EraCertificate {
            public_key: self.public_key.to_vec(),
            key_id: self.key_id.to_vec(),
            created_at: self.created_at.to_unix_timestamp() as i64,
            expires_at: self.expires_at.0.map(|t| t.to_unix_timestamp() as i64),
            label: self.label.clone(),
        }
    }

    pub fn from_proto(proto: era_common::proto::EraCertificate) -> Result<Self> {
        use subtle::ConstantTimeEq;

        let created_u64 = u64::try_from(proto.created_at).map_err(|_| {
            EraError::Deserialization("Negative created_at timestamp in certificate".into())
        })?;
        let created_at = Timestamp::from_unix_timestamp(created_u64)?;
        let expires_at = match proto.expires_at {
            Some(ts) => {
                let expires_u64 = u64::try_from(ts).map_err(|_| {
                    EraError::Deserialization("Negative expires_at timestamp in certificate".into())
                })?;
                OptionalTimestamp(Some(Timestamp::from_unix_timestamp(expires_u64)?))
            }
            None => OptionalTimestamp(None),
        };
        let public_key: [u8; KEY_LEN] = proto
            .public_key
            .try_into()
            .map_err(|_| EraError::Deserialization("Invalid public key length".into()))?;
        validate_x25519_public_key(&public_key)?;
        let key_id: [u8; KEY_ID_LEN] = proto
            .key_id
            .try_into()
            .map_err(|_| EraError::Deserialization("Invalid key ID length".into()))?;
        let expected_hash = crate::hash(&public_key);
        if !bool::from(key_id.ct_eq(&expected_hash.0[..KEY_ID_LEN])) {
            return Err(EraError::InvalidKey(
                "Certificate key_id does not match public key".into(),
            ));
        }

        Ok(Self {
            public_key,
            key_id,
            created_at,
            expires_at,
            label: proto.label,
        })
    }

    /// Get creation time as OffsetDateTime.
    ///
    /// Returns the OffsetDateTime stored in the Timestamp struct.
    pub fn created_at_datetime(&self) -> OffsetDateTime {
        self.created_at.to_datetime()
    }

    /// Get expiration time as OffsetDateTime (if set).
    ///
    /// Returns the OffsetDateTime stored in OptionalTimestamp (if set).
    pub fn expires_at_datetime(&self) -> Option<OffsetDateTime> {
        self.expires_at.0.as_ref().map(|ts| ts.to_datetime())
    }
}

impl EphemeralKeyPair {
    /// Generate a new ephemeral keypair
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }
}

impl std::fmt::Debug for EraKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EraKeyPair")
            .field("key_id", &hex::encode(self.key_id))
            .field("public_key", &hex::encode(self.public_key.as_bytes()))
            .field("created_at", &self.created_at)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngCore;
    use tempfile::TempDir;

    /// FROZEN — changing this value breaks all existing archives.
    #[test]
    fn frozen_aad_cert_encaps() {
        assert_eq!(CERT_ENCAPS_AAD, b"ERA_CERT_ENCAPS_v8.1");
        assert_eq!(CERT_KEY_WRAP_INFO, b"ERA-KEY-WRAP-V1");
    }

    #[test]
    fn test_keypair_generation() {
        let keypair = EraKeyPair::generate().unwrap();
        assert_eq!(keypair.key_id().len(), KEY_ID_LEN);
        assert_eq!(keypair.public_key_bytes().len(), KEY_LEN);
    }

    #[test]
    fn test_certificate_export() {
        let keypair = EraKeyPair::generate().unwrap();
        let cert = keypair.certificate();

        assert_eq!(cert.key_id(), keypair.key_id());
        assert_eq!(cert.public_key(), &keypair.public_key_bytes());
    }

    #[test]
    fn test_key_encapsulation_roundtrip() {
        let recipient = EraKeyPair::generate().unwrap();
        let cert = recipient.certificate();

        // Master key to encapsulate
        let mut master_key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut master_key);

        // Encapsulate
        let encapsulation = EraKeyPair::encapsulate_for(&cert, &master_key).unwrap();

        // Decapsulate
        let decapsulated = recipient.decapsulate(&encapsulation).unwrap();

        assert_eq!(decapsulated.master_key.as_slice(), &master_key);
    }

    #[test]
    fn test_certificate_save_load() {
        let temp_dir = TempDir::new().unwrap();
        let cert_path = temp_dir.path().join("test.era-cert");

        let keypair = EraKeyPair::generate().unwrap();
        let original = keypair.certificate().with_label("Test Key".to_string());
        original.save(&cert_path).unwrap();

        let loaded = EraCertificate::load(&cert_path).unwrap();

        assert_eq!(loaded.key_id(), original.key_id());
        assert_eq!(loaded.public_key(), original.public_key());
        assert_eq!(loaded.label, Some("Test Key".to_string()));
    }

    #[test]
    fn test_certificate_expiry() {
        let keypair = EraKeyPair::generate().unwrap();

        // Not expired
        let cert = keypair.certificate().with_expiry(u64::MAX);
        assert!(!cert.is_expired());

        // Expired
        let cert = keypair.certificate().with_expiry(0);
        assert!(cert.is_expired());
    }

    #[test]
    fn test_certificate_created_at_datetime() {
        let keypair = EraKeyPair::generate().unwrap();
        let cert = keypair.certificate();

        let datetime = cert.created_at_datetime();
        // Validate the datetime is recent
        let now = time::OffsetDateTime::now_utc();
        let diff = (now - datetime).whole_seconds().abs();
        assert!(diff < 5); // Should be within 5 seconds
    }

    #[test]
    fn test_keypair_created_at_datetime() {
        let keypair = EraKeyPair::generate().unwrap();

        let datetime = keypair.created_at_datetime().unwrap();
        let now = time::OffsetDateTime::now_utc();
        let diff = (now - datetime).whole_seconds().abs();
        assert!(diff < 5);
    }

    #[test]
    fn test_keypair_age_seconds() {
        let keypair = EraKeyPair::generate().unwrap();
        let initial_age = keypair.age_seconds();

        // Wait 1 second
        std::thread::sleep(std::time::Duration::from_secs(1));

        let later_age = keypair.age_seconds();
        assert!(later_age >= initial_age);
        assert!(later_age - initial_age >= 1);
    }

    #[test]
    fn test_certificate_expires_at_datetime() {
        let keypair = EraKeyPair::generate().unwrap();

        // No expiration
        let cert = keypair.certificate();
        assert!(cert.expires_at_datetime().is_none());

        // With expiration
        let future_ts =
            (time::OffsetDateTime::now_utc() + time::Duration::days(30)).unix_timestamp() as u64;
        let cert_with_expiry = keypair.certificate().with_expiry(future_ts);
        let expires = cert_with_expiry.expires_at_datetime();
        assert!(expires.is_some());
    }
}
