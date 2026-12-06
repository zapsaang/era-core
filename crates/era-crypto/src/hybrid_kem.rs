//! # Hybrid Post-Quantum Key Encapsulation Mechanism (KEM)
//!
//! **Security Model:** X25519 + ML-KEM-768 (FIPS 203) hybrid construction
//!
//! ## Design Philosophy
//!
//! "Paranoid Security" - Both KEMs must succeed for encryption/decryption:
//! - **X25519**: 128-bit classical security (ECDH on Curve25519)
//! - **ML-KEM-768**: NIST Level 3 post-quantum security (~192-bit classical equivalent)
//! - **Combined**: Secure against both classical AND quantum adversaries
//!
//! ## Key Derivation
//!
//! ```text
//! shared_secret_x25519 = X25519(ephemeral_sk, recipient_pk)
//! shared_secret_mlkem = ml_kem_768.Decaps(ct, recipient_sk)
//!
//! combined_secret = HKDF-SHA256(
//!     salt: None,
//!     ikm: shared_secret_x25519 || shared_secret_mlkem,
//!     info: "ERA-v2.2-Hybrid-KEM",
//!     output_len: 32 bytes
//! )
//! ```
//!
//! ## Ciphertext Format
//!
//! ```text
//! [X25519 ephemeral public key: 32 bytes]
//! [ML-KEM-768 ciphertext: 1088 bytes]
//! Total: 1120 bytes
//! ```
//!
//! ## Security Properties
//!
//! - **Confidentiality**: IND-CCA2 secure under both classical and quantum attacks
//! - **Forward Secrecy**: Ephemeral X25519 keys provide perfect forward secrecy
//! - **Quantum Resistance**: ML-KEM-768 provides post-quantum security
//! - **Key Zeroization**: `fips203 0.5` implements FIPS 203 §3.3 zeroization on
//!   `DecapsKey`, `SharedSecretKey`, and internal K-PKE/ML-KEM/SHA3 buffers

use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::AeadKey;
use era_common::{EraError, Result};

/// Size of X25519 public key (32 bytes)
pub const X25519_PUBLIC_KEY_SIZE: usize = 32;

/// Size of ML-KEM-768 ciphertext (1088 bytes)
pub const MLKEM768_CIPHERTEXT_SIZE: usize = ml_kem_768::CT_LEN;

/// Total size of hybrid KEM ciphertext
pub const HYBRID_CIPHERTEXT_SIZE: usize = X25519_PUBLIC_KEY_SIZE + MLKEM768_CIPHERTEXT_SIZE;

/// FROZEN: HKDF info string for combining X25519 and ML-KEM-768 shared secrets.
/// Never change; a changed construction gets a new label.
const HYBRID_KEM_HKDF_INFO: &[u8] = b"ERA-v2.2-Hybrid-KEM";

/// Hybrid public key containing both X25519 and ML-KEM-768 components
#[derive(Clone)]
pub struct HybridPublicKey {
    /// X25519 public key (32 bytes)
    pub x25519: X25519PublicKey,
    /// ML-KEM-768 encapsulation key (1184 bytes)
    pub(crate) kyber: ml_kem_768::EncapsKey,
}

impl std::fmt::Debug for HybridPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridPublicKey")
            .field("x25519", &self.x25519)
            .field("kyber_len", &ml_kem_768::EK_LEN)
            .finish()
    }
}

/// Hybrid secret key with automatic zeroization on drop.
///
/// Both the X25519 `StaticSecret` and the pure-Rust `fips203::ml_kem_768::DecapsKey`
/// implement `Zeroize` and `ZeroizeOnDrop`. `fips203 0.5` wipes internal K-PKE/ML-KEM/SHA3
/// buffers during decapsulation, eliminating the C FFI transient-residue boundary of
/// `pqcrypto-mlkem`. Honest boundary: by-value Rust moves (e.g. `into_bytes` /
/// `keygen_from_seed`) remain subject to language-level best-effort stack-frame semantics,
/// so exported byte arrays are immediately wrapped in `zeroize::Zeroizing`.
pub struct HybridSecretKey {
    /// X25519 secret key (32 bytes, zeroized on drop)
    pub(crate) x25519: StaticSecret,
    /// ML-KEM-768 decapsulation key (2400 bytes, zeroized on drop)
    pub(crate) kyber: ml_kem_768::DecapsKey,
}

impl zeroize::Zeroize for HybridSecretKey {
    fn zeroize(&mut self) {
        self.x25519.zeroize();
        self.kyber.zeroize();
    }
}

impl Drop for HybridSecretKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl zeroize::ZeroizeOnDrop for HybridSecretKey {}

impl HybridPublicKey {
    /// Serialize the public key to bytes
    ///
    /// Format: [X25519 PK: 32 bytes][ML-KEM-768 PK: 1184 bytes]
    /// Total: 1216 bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(32 + ml_kem_768::EK_LEN);
        bytes.extend_from_slice(self.x25519.as_bytes());
        bytes.extend_from_slice(&self.kyber.clone().into_bytes());
        bytes
    }

    /// Deserialize a public key from bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 32 + ml_kem_768::EK_LEN {
            return Err(EraError::Deserialization(format!(
                "Invalid hybrid public key length: expected {}, got {}",
                32 + ml_kem_768::EK_LEN,
                bytes.len()
            )));
        }

        let x25519_bytes: [u8; 32] = bytes[..32]
            .try_into()
            .map_err(|_| EraError::Deserialization("Failed to parse X25519 public key".into()))?;
        crate::certificate::validate_x25519_public_key(&x25519_bytes)?;
        let x25519 = X25519PublicKey::from(x25519_bytes);

        let ek_arr = <[u8; ml_kem_768::EK_LEN]>::try_from(&bytes[32..])
            .map_err(|_| EraError::Deserialization("Invalid ML-KEM public key slice".into()))?;
        let kyber = ml_kem_768::EncapsKey::try_from_bytes(ek_arr).map_err(|e| {
            EraError::InvalidKey(format!("Invalid ML-KEM-768 encapsulation key: {e}"))
        })?;

        Ok(Self { x25519, kyber })
    }
}

impl HybridSecretKey {
    /// Serialize the secret key to bytes
    ///
    /// Format: [X25519 SK: 32 bytes][ML-KEM-768 SK: 2400 bytes]
    /// Total: 2432 bytes
    pub fn to_bytes(&self) -> zeroize::Zeroizing<Vec<u8>> {
        let kyber_bytes = zeroize::Zeroizing::new(self.kyber.clone().into_bytes());
        let mut bytes = Vec::with_capacity(32 + ml_kem_768::DK_LEN);
        bytes.extend_from_slice(self.x25519.as_bytes());
        bytes.extend_from_slice(&*kyber_bytes);
        zeroize::Zeroizing::new(bytes)
    }

    /// Deserialize a secret key from bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        const EXPECTED_LEN: usize = 32 + ml_kem_768::DK_LEN;
        if bytes.len() != EXPECTED_LEN {
            return Err(EraError::Deserialization(format!(
                "Invalid hybrid secret key length: expected {}, got {}",
                EXPECTED_LEN,
                bytes.len()
            )));
        }

        let x25519_bytes =
            zeroize::Zeroizing::new(<[u8; 32]>::try_from(&bytes[..32]).map_err(|_| {
                EraError::Deserialization("Failed to parse X25519 secret key".into())
            })?);
        let x25519 = StaticSecret::from(*x25519_bytes);

        let kyber_arr = zeroize::Zeroizing::new(
            <[u8; ml_kem_768::DK_LEN]>::try_from(&bytes[32..])
                .map_err(|_| EraError::Deserialization("Invalid ML-KEM secret key slice".into()))?,
        );
        let kyber = ml_kem_768::DecapsKey::try_from_bytes(*kyber_arr).map_err(|e| {
            EraError::InvalidKey(format!("Invalid ML-KEM-768 decapsulation key: {e}"))
        })?;

        Ok(Self { x25519, kyber })
    }
}

/// Generate a new hybrid keypair
///
/// This creates both X25519 and ML-KEM-768 keypairs.
/// The secret keys are automatically zeroized on drop.
pub fn generate_keypair() -> (HybridPublicKey, HybridSecretKey) {
    // Generate X25519 keypair
    let x25519_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let x25519_public = X25519PublicKey::from(&x25519_secret);

    // Generate ML-KEM-768 keypair from fresh OsRng seeds
    let mut d = zeroize::Zeroizing::new([0u8; 32]);
    let mut z = zeroize::Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut *d);
    rand::rngs::OsRng.fill_bytes(&mut *z);
    let (kyber_public, kyber_secret) = ml_kem_768::KG::keygen_from_seed(*d, *z);

    let public_key = HybridPublicKey {
        x25519: x25519_public,
        kyber: kyber_public,
    };

    let secret_key = HybridSecretKey {
        x25519: x25519_secret,
        kyber: kyber_secret,
    };

    (public_key, secret_key)
}

/// Encapsulate a shared secret using the recipient's public key
///
/// Returns:
/// - Ciphertext (1120 bytes): [X25519 ephemeral PK][ML-KEM-768 ciphertext]
/// - Shared AeadKey (32 bytes): Derived from combined secrets
///
/// ## Process
/// 1. Generate ephemeral X25519 keypair
/// 2. Perform X25519 ECDH with recipient's public key
/// 3. Encapsulate using ML-KEM-768 with recipient's public key
/// 4. Combine both shared secrets using HKDF
/// 5. Zeroize intermediate secrets
pub fn encapsulate(recipient_pk: &HybridPublicKey) -> Result<(Vec<u8>, AeadKey)> {
    // Step 1: Generate ephemeral X25519 keypair
    let ephemeral_secret = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
    let ephemeral_public = X25519PublicKey::from(&ephemeral_secret);

    // Step 2: X25519 ECDH
    let x25519_shared = ephemeral_secret.diffie_hellman(&recipient_pk.x25519);
    if !x25519_shared.was_contributory() {
        return Err(EraError::InvalidKey(
            "Non-contributory X25519 recipient public key".into(),
        ));
    }

    // Step 3: ML-KEM-768 encapsulation
    let (kyber_shared, kyber_ciphertext) = recipient_pk
        .kyber
        .try_encaps_with_rng(&mut rand::rngs::OsRng)
        .map_err(|e| EraError::Encryption(format!("ML-KEM-768 encapsulation failed: {e}")))?;
    // SECURITY: SharedSecretKey derives Debug upstream; never log or format it,
    // and wrap its serialized bytes immediately in Zeroizing.
    let kyber_ss = zeroize::Zeroizing::new(kyber_shared.into_bytes());

    // Step 4: Combine shared secrets using HKDF
    let aead_key = combine_shared_secrets(x25519_shared.as_bytes(), &*kyber_ss)?;

    // Step 5: Construct ciphertext
    let mut ciphertext = Vec::with_capacity(HYBRID_CIPHERTEXT_SIZE);
    ciphertext.extend_from_slice(ephemeral_public.as_bytes());
    ciphertext.extend_from_slice(&kyber_ciphertext.into_bytes());

    Ok((ciphertext, aead_key))
}

/// Decapsulate a shared secret using the recipient's secret key
///
/// Takes:
/// - Ciphertext (1120 bytes): [X25519 ephemeral PK][ML-KEM-768 ciphertext]
/// - Recipient's secret key
///
/// Returns:
/// - Shared AeadKey (32 bytes): Same key as encapsulation
///
/// ## Process
/// 1. Parse ciphertext into X25519 PK and ML-KEM-768 CT
/// 2. Perform X25519 ECDH with ephemeral public key
/// 3. Decapsulate ML-KEM-768 ciphertext
/// 4. Combine both shared secrets using HKDF
/// 5. Zeroize intermediate secrets
pub fn decapsulate(
    recipient_sk: &HybridSecretKey,
    _recipient_pk: &HybridPublicKey,
    ciphertext: &[u8],
) -> Result<AeadKey> {
    // Step 1: Validate ciphertext length
    if ciphertext.len() != HYBRID_CIPHERTEXT_SIZE {
        return Err(EraError::Decryption(format!(
            "Invalid hybrid ciphertext length: expected {}, got {}",
            HYBRID_CIPHERTEXT_SIZE,
            ciphertext.len()
        )));
    }

    // Step 2: Parse X25519 ephemeral public key
    let ephemeral_pk_bytes: [u8; 32] = ciphertext[..32]
        .try_into()
        .map_err(|_| EraError::Decryption("Failed to parse ephemeral X25519 public key".into()))?;
    let ephemeral_pk = X25519PublicKey::from(ephemeral_pk_bytes);

    // Step 3: X25519 ECDH
    let x25519_shared = recipient_sk.x25519.diffie_hellman(&ephemeral_pk);
    if !x25519_shared.was_contributory() {
        return Err(EraError::InvalidKey(
            "Non-contributory X25519 ephemeral public key".into(),
        ));
    }

    // Step 4: Parse ML-KEM-768 ciphertext
    let ct_arr = <[u8; ml_kem_768::CT_LEN]>::try_from(&ciphertext[32..])
        .map_err(|_| EraError::Deserialization("Invalid ML-KEM ciphertext slice".into()))?;
    let kyber_ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
        .map_err(|e| EraError::Decryption(format!("Failed to parse ML-KEM-768 ciphertext: {e}")))?;

    // Step 5: ML-KEM-768 decapsulation (borrows owned ZeroizeOnDrop DecapsKey directly)
    let kyber_shared = recipient_sk
        .kyber
        .try_decaps(&kyber_ct)
        .map_err(|e| EraError::Decryption(format!("ML-KEM-768 decapsulation failed: {e}")))?;
    let kyber_ss = zeroize::Zeroizing::new(kyber_shared.into_bytes());

    // Step 6: Combine shared secrets using HKDF
    let aead_key = combine_shared_secrets(x25519_shared.as_bytes(), &*kyber_ss)?;

    Ok(aead_key)
}

/// Combine X25519 and ML-KEM-768 shared secrets using HKDF
///
/// Uses HKDF-SHA256 with:
/// - Salt: None (all-zero salt of hash output length)
/// - IKM: x25519_shared || kyber_shared
/// - Info: "ERA-v2.2-Hybrid-KEM"
/// - Output: 32 bytes (XChaCha20-Poly1305 AEAD key)
fn combine_shared_secrets(x25519_shared: &[u8], kyber_shared: &[u8]) -> Result<AeadKey> {
    // Concatenate shared secrets inside Zeroizing so error paths also wipe IKM.
    let mut ikm =
        zeroize::Zeroizing::new(Vec::with_capacity(x25519_shared.len() + kyber_shared.len()));
    ikm.extend_from_slice(x25519_shared);
    ikm.extend_from_slice(kyber_shared);

    // HKDF-SHA256 derivation
    let hkdf = Hkdf::<Sha256>::new(None, &ikm);
    let mut key_material = zeroize::Zeroizing::new([0u8; 32]);
    hkdf.expand(HYBRID_KEM_HKDF_INFO, &mut *key_material)
        .map_err(|e| EraError::KeyDerivation(format!("HKDF failed: {}", e)))?;

    // Create AeadKey from derived material
    AeadKey::from_bytes(&*key_material)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FROZEN — changing this value breaks all existing archives.
    #[test]
    fn frozen_info_hybrid_kem() {
        assert_eq!(HYBRID_KEM_HKDF_INFO, b"ERA-v2.2-Hybrid-KEM");
    }

    #[test]
    fn test_keypair_generation() {
        let (public_key, _secret_key) = generate_keypair();

        // Verify public key serialization roundtrip
        let serialized = public_key.to_bytes();
        assert_eq!(serialized.len(), 32 + ml_kem_768::EK_LEN);

        let deserialized = HybridPublicKey::from_bytes(&serialized).unwrap();
        assert_eq!(public_key.x25519.as_bytes(), deserialized.x25519.as_bytes());
    }

    #[test]
    fn test_encapsulate_decapsulate() {
        // Generate recipient keypair
        let (recipient_pk, recipient_sk) = generate_keypair();

        // Encapsulate
        let (ciphertext, encap_key) = encapsulate(&recipient_pk).unwrap();
        assert_eq!(ciphertext.len(), HYBRID_CIPHERTEXT_SIZE);

        // Decapsulate
        let decap_key = decapsulate(&recipient_sk, &recipient_pk, &ciphertext).unwrap();

        // Keys should match
        assert_eq!(encap_key.as_bytes(), decap_key.as_bytes());
    }

    #[test]
    fn test_invalid_ciphertext_length() {
        let (recipient_pk, recipient_sk) = generate_keypair();

        // Too short
        let invalid_ct = vec![0u8; 100];
        let result = decapsulate(&recipient_sk, &recipient_pk, &invalid_ct);
        assert!(result.is_err());

        // Too long
        let invalid_ct = vec![0u8; HYBRID_CIPHERTEXT_SIZE + 100];
        let result = decapsulate(&recipient_sk, &recipient_pk, &invalid_ct);
        assert!(result.is_err());
    }

    #[test]
    fn test_secret_key_byte_format_roundtrip() {
        let (_pk, sk) = generate_keypair();

        let bytes = sk.to_bytes();
        assert_eq!(bytes.len(), 32 + 2400);

        let sk_restored = HybridSecretKey::from_bytes(&bytes).unwrap();
        let bytes_restored = sk_restored.to_bytes();

        assert_eq!(bytes, bytes_restored);
    }

    #[test]
    fn test_wrong_secret_key() {
        let (recipient_pk1, _recipient_sk1) = generate_keypair();
        let (_recipient_pk2, recipient_sk2) = generate_keypair();

        // Encapsulate with pk1
        let (ciphertext, encap_key) = encapsulate(&recipient_pk1).unwrap();

        // Try to decapsulate with sk2 (wrong key)
        let decap_key = decapsulate(&recipient_sk2, &recipient_pk1, &ciphertext).unwrap();

        // Keys should NOT match (Kyber decapsulation will produce random shared secret)
        assert_ne!(encap_key.as_bytes(), decap_key.as_bytes());
    }

    #[test]
    fn test_secret_types_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

        assert_zeroize_on_drop::<HybridSecretKey>();
    }

    #[test]
    fn mlkem_underlying_secret_types_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

        assert_zeroize_on_drop::<ml_kem_768::DecapsKey>();
        assert_zeroize_on_drop::<fips203::SharedSecretKey>();
    }

    #[test]
    fn secret_key_from_bytes_rejects_corrupted_h_ek_and_noncanonical_s_hat() {
        let (_pk, sk) = generate_keypair();
        let base = sk.to_bytes();

        // Case A: corrupted H(ek) inside 2400B ML-KEM-768 decapsulation key (offset 32 + 2336).
        let mut bad_h = base.clone();
        bad_h[32 + 2336] ^= 0x01;
        let Err(err_h) = HybridSecretKey::from_bytes(&bad_h) else {
            panic!("corrupted H(ek) in secret key must be rejected");
        };
        assert!(
            matches!(err_h, EraError::InvalidKey(_)),
            "expected InvalidKey for corrupted H(ek), got: {err_h:?}"
        );

        // Case B: s_hat canonical modulus boundary (q = 3329) at coefficients (0, 0) and (2, 255).
        // Even coefficient (0, 0) lives at bytes 32..34 (low nibble of byte 33).
        let mut ok_boundary_first = base.clone();
        ok_boundary_first[32] = 0x00;
        ok_boundary_first[33] = (ok_boundary_first[33] & 0xF0) | 0x0D; // 3328 = 0xD00 (< q)
        assert!(
            HybridSecretKey::from_bytes(&ok_boundary_first).is_ok(),
            "canonical s_hat boundary q-1 (3328) at (0, 0) must be accepted"
        );

        let mut bad_boundary_first = ok_boundary_first.clone();
        bad_boundary_first[32] = 0x01; // 3329 = 0xD01 (== q)
        let Err(err_q_first) = HybridSecretKey::from_bytes(&bad_boundary_first) else {
            panic!("non-canonical s_hat == q (3329) at (0, 0) must be rejected");
        };
        assert!(
            matches!(err_q_first, EraError::InvalidKey(_)),
            "expected InvalidKey for s_hat == 3329 at (0, 0), got: {err_q_first:?}"
        );

        // Odd last coefficient (2, 255) lives at bytes 32+1150..32+1152 (high nibble of 1150, byte 1151).
        let mut ok_boundary_last = base.clone();
        ok_boundary_last[32 + 1150] &= 0x0F;
        ok_boundary_last[32 + 1151] = 0xD0; // 3328 = 0xD00 (< q)
        assert!(
            HybridSecretKey::from_bytes(&ok_boundary_last).is_ok(),
            "canonical s_hat boundary q-1 (3328) at (2, 255) must be accepted"
        );

        let mut bad_boundary_last = ok_boundary_last.clone();
        bad_boundary_last[32 + 1150] = (bad_boundary_last[32 + 1150] & 0x0F) | 0x10; // 3329 = 0xD01
        let Err(err_q_last) = HybridSecretKey::from_bytes(&bad_boundary_last) else {
            panic!("non-canonical s_hat == q (3329) at (2, 255) must be rejected");
        };
        assert!(
            matches!(err_q_last, EraError::InvalidKey(_)),
            "expected InvalidKey for s_hat == 3329 at (2, 255), got: {err_q_last:?}"
        );

        // Case C: non-canonical s_hat 12-bit coefficient 4095 (>= q = 3329) at offset 32..34.
        let mut bad_s = base;
        bad_s[32] = 0xFF;
        bad_s[33] = 0x0F;
        let Err(err_s) = HybridSecretKey::from_bytes(&bad_s) else {
            panic!("non-canonical s_hat coefficient >= 3329 must be rejected");
        };
        assert!(
            matches!(err_s, EraError::InvalidKey(_)),
            "expected InvalidKey for non-canonical s_hat, got: {err_s:?}"
        );
    }

    #[test]
    fn mlkem_768_fips203_internal_kat_and_acvp_vectors() {
        use sha2::{Digest, Sha256};

        // Official NIST ACVP ML-KEM-keyGen-FIPS203 (ML-KEM-768) final vectors (tcId=26, tcId=27),
        // cross-checked with Encaps_internal (m = 0x42^32), Decaps_internal, and implicit rejection
        // KBar = J(z || 0^1088).
        let vectors = [
            (
                "e582b7d75e6c80b05ae392a1fc9f7153b12390fd99930368cc67a768baebc8a0",
                "1cdacb8740c0b87c4a379575f187b367cbfa3b300bf591b109f79816e9cbe8f0",
                "4158f6afb5e516c99f1da07da8c651348422b17c1f4e9a08ad73fb1f91249b3e",
                "7aab35839207f72b310abe36e2daa1cc7ff6f7fa8941e439967cd47d9b437079",
                "a35ce1e0118fefd3e62f07198db9ce1f79bed87b4b32c861f09aa35ba965c1fb",
                "1171c9db43cb10a721df969d14b158c9296b7f81d5c42948cd3a4af8804a514a",
            ),
            (
                "3e5848db624613f7ac144457cc1375f006fa8cb953e767dc9e7428d00f5dad8b",
                "012dd6c2f0918b9eb6182474eb86d848f65974759d59ce151a396deee4ca10d1",
                "26eb7b8190b6038f6acca606bf563fd15425f3659b5170f10cd4cfadfcad084d",
                "87908625991831229045ef4931ddc20c007993d02ce5abe643fc101bfa702c88",
                "46108f70430cbe844238b005b32aeed85e87c66eb2ca45becbb135d7ceda3618",
                "8b5740dbefaee250d84fe108c44b5c0c427ae3509e86340da4bb77ba5eecafde",
            ),
        ];

        let m = [0x42u8; 32];
        let zero_ct = ml_kem_768::CipherText::try_from_bytes([0u8; ml_kem_768::CT_LEN]).unwrap();

        for (d_hex, z_hex, ek_sha256, dk_sha256, expected_k_hex, expected_kbar_hex) in vectors {
            let d: [u8; 32] = hex::decode(d_hex).unwrap().try_into().unwrap();
            let z: [u8; 32] = hex::decode(z_hex).unwrap().try_into().unwrap();
            let expected_k: [u8; 32] = hex::decode(expected_k_hex).unwrap().try_into().unwrap();
            let expected_kbar: [u8; 32] =
                hex::decode(expected_kbar_hex).unwrap().try_into().unwrap();

            let (ek, dk) = ml_kem_768::KG::keygen_from_seed(d, z);
            let ek_bytes = ek.clone().into_bytes();
            let dk_bytes = zeroize::Zeroizing::new(dk.clone().into_bytes());
            assert_eq!(hex::encode(Sha256::digest(ek_bytes)), ek_sha256);
            assert_eq!(hex::encode(Sha256::digest(dk_bytes.as_slice())), dk_sha256);

            assert_eq!(
                ml_kem_768::EncapsKey::try_from_bytes(ek_bytes)
                    .unwrap()
                    .into_bytes(),
                ek_bytes
            );
            let dk_rt = zeroize::Zeroizing::new(
                ml_kem_768::DecapsKey::try_from_bytes(*dk_bytes)
                    .unwrap()
                    .into_bytes(),
            );
            assert_eq!(*dk_rt, *dk_bytes);

            let (k_enc, ct) = ek.encaps_from_seed(&m);
            let k_enc_bytes = zeroize::Zeroizing::new(k_enc.into_bytes());
            assert_eq!(*k_enc_bytes, expected_k);

            let ct_parsed = ml_kem_768::CipherText::try_from_bytes(ct.into_bytes()).unwrap();
            let k_dec_bytes =
                zeroize::Zeroizing::new(dk.try_decaps(&ct_parsed).unwrap().into_bytes());
            assert_eq!(*k_dec_bytes, expected_k);

            // Implicit rejection for malformed ciphertext yields J(z || zero_ct).
            let k_rej_bytes =
                zeroize::Zeroizing::new(dk.try_decaps(&zero_ct).unwrap().into_bytes());
            assert_eq!(*k_rej_bytes, expected_kbar);
        }
    }
}
