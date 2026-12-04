use era_common::{EraError, Result};
use era_crypto::certificate::{EraKeyPair, KeyEncapsulation};
use era_crypto::hybrid_certificate::HybridKeyPair;
use era_crypto::{AeadContext, XChaCha20Poly1305Context, NONCE_SIZE};
use era_crypto::{KdfParams, Salt};
use era_volume::{AccessPolicy, RecipientSlot, RecipientType, SuperHeader};
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;
use zeroize::Zeroizing;

/// AAD domain separator for password-based Master Key encryption.
/// Used by all password recipient slots to bind MK encryption to its purpose,
/// preventing cross-context ciphertext splicing attacks.
///
/// FROZEN: domain separator for the password-slot MK wrap construction.
/// Never change; a changed construction gets a new label.
pub const MK_WRAP_AAD_DOMAIN: &[u8] = b"ERA_MK_WRAP_v8.1";

/// Abstract identity provider for authentication.
///
/// # Security Note
/// Rate-limiting and brute-force protection are the caller's responsibility.
/// This trait performs a single unlock attempt per call without any built-in
/// throttling or lockout mechanism.
pub trait AuthProvider: Send + Sync {
    /// Attempt to unlock a recipient slot.
    /// Returns the decrypted Master Key wrapped in `Zeroizing` if successful.
    fn try_unlock(&self, slot: &RecipientSlot) -> Result<Option<Zeroizing<Vec<u8>>>>;
}

#[derive(Archive, RkyvDeserialize, RkyvSerialize, bytecheck::CheckBytes)]
pub struct PasswordSlotParams {
    pub salt: [u8; 16],
    pub kdf_memory_cost: u32,
    pub kdf_time_cost: u32,
    pub kdf_parallelism: u32,
}

pub struct PasswordProvider {
    password: Zeroizing<String>,
}

impl PasswordProvider {
    pub fn new(password: String) -> Self {
        Self {
            password: Zeroizing::new(password),
        }
    }
}

impl AuthProvider for PasswordProvider {
    fn try_unlock(&self, slot: &RecipientSlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        if slot.r_type() != RecipientType::Argon2idPassword {
            return Ok(None);
        }

        // Deserialize parameters using rkyv zero-copy
        let archived =
            rkyv::access::<rkyv::Archived<PasswordSlotParams>, rkyv::rancor::Error>(slot.params())
                .map_err(|e| EraError::Deserialization(e.to_string()))?;

        // Derive KEK (Key Encryption Key)
        let kdf_params = KdfParams {
            memory_cost: archived.kdf_memory_cost.into(),
            time_cost: archived.kdf_time_cost.into(),
            parallelism: archived.kdf_parallelism.into(),
            // Output length is implicit 32
        };
        // SECURITY: these parameters come from the unauthenticated archive header.
        // Bound them before Argon2 can allocate attacker-chosen amounts of memory.
        kdf_params.validate().map_err(|e| {
            EraError::CorruptedHeader(format!(
                "invalid password KDF parameters in recipient slot: {e}"
            ))
        })?;

        let salt = Salt::from_bytes(archived.salt);

        let derived_key = era_crypto::derive_key(self.password.as_bytes(), &salt, &kdf_params)?;

        // Decrypt the Master Key
        // Format of encrypted_master_key: [Nonce (24) | Ciphertext]

        let encrypted = slot.encrypted_master_key();
        if encrypted.len() < NONCE_SIZE + 16 {
            // Minimal size (nonce + minimal ciphertext/tag)
            return Ok(None);
        }

        let mut nonce = [0u8; NONCE_SIZE];
        nonce.copy_from_slice(&encrypted[0..NONCE_SIZE]);
        let ciphertext = &encrypted[NONCE_SIZE..];

        let ctx = XChaCha20Poly1305Context::from_derived_key(&derived_key)?;

        match ctx.decrypt(&nonce, MK_WRAP_AAD_DOMAIN, ciphertext) {
            Ok(mk) => Ok(Some(Zeroizing::new(mk))),
            Err(EraError::Decryption(_)) => Ok(None),
            Err(other) => Err(other),
        }
    }
}

pub struct CertificateProvider {
    keypair: EraKeyPair,
}

impl CertificateProvider {
    pub fn new(keypair: EraKeyPair) -> Self {
        Self { keypair }
    }
}

impl AuthProvider for CertificateProvider {
    fn try_unlock(&self, slot: &RecipientSlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        if slot.r_type() != RecipientType::X25519PubKey {
            return Ok(None);
        }

        // Optional optimization: Check key_id
        if let Some(slot_kid) = slot.key_id() {
            let my_kid = self.keypair.key_id();
            if my_kid.len() >= 8 && !bool::from(slot_kid.as_ref().ct_eq(&my_kid[..8])) {
                return Ok(None);
            }
        }

        let ephemeral_public: [u8; 32] =
            slot.params().to_vec().try_into().map_err(|e: Vec<u8>| {
                EraError::InvalidKey(format!(
                    "Invalid ephemeral public: expected 32 bytes, got {}",
                    e.len()
                ))
            })?;

        let encapsulation = KeyEncapsulation {
            ephemeral_public,
            encrypted_master_key: slot.encrypted_master_key().to_vec(),
        };

        match self.keypair.decapsulate(&encapsulation) {
            Ok(dk) => Ok(Some(Zeroizing::new(dk.as_bytes().to_vec()))),
            Err(EraError::Decryption(_)) => Ok(None),
            Err(other) => Err(other),
        }
    }
}

pub struct HybridCertificateProvider {
    keypair: HybridKeyPair,
}

impl HybridCertificateProvider {
    pub fn new(keypair: HybridKeyPair) -> Self {
        Self { keypair }
    }
}

impl AuthProvider for HybridCertificateProvider {
    fn try_unlock(&self, slot: &RecipientSlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        if slot.r_type() != RecipientType::HybridKem {
            return Ok(None);
        }

        // Fast-reject mismatched recipients by key_id, mirroring
        // CertificateProvider above. The key_id is only a 64-bit filter hint,
        // not an authentication basis: a collision merely costs one extra
        // decapsulation, and authenticity is still enforced by the AEAD tag.
        // Slots without a key_id (pre-key_id archives) fall through to full
        // decapsulation.
        if let Some(slot_kid) = slot.key_id() {
            let kid = self.keypair.key_id();
            if !bool::from(slot_kid.as_ref().ct_eq(&kid[..])) {
                return Ok(None);
            }
        }

        match self
            .keypair
            .decapsulate(slot.params(), slot.encrypted_master_key())
        {
            Ok(mk) => Ok(Some(mk)),
            Err(EraError::Decryption(_)) => Ok(None),
            Err(other) => Err(other),
        }
    }
}

/// Unlock an archive `SuperHeader` using the supplied credential providers,
/// returning an initialized `(KeySession, VolumeKey)` and zeroizing temporary key buffers.
pub(crate) fn unlock_header_session(
    header: &SuperHeader,
    providers: &[Box<dyn AuthProvider>],
) -> Result<(era_crypto::KeySession, era_crypto::VolumeKey)> {
    let mut mk_array: Zeroizing<[u8; 32]> = match header.access_policy() {
        AccessPolicy::AnyOfN => {
            let mut master_key = None;
            'outer: for slot in header.recipients() {
                for provider in providers {
                    if let Ok(Some(mk)) = provider.try_unlock(slot) {
                        master_key = Some(mk);
                        break 'outer;
                    }
                }
            }
            let master_key_bytes = master_key
                .ok_or_else(|| EraError::InvalidKey("No valid credentials found".into()))?;
            let mk: [u8; 32] = master_key_bytes
                .as_slice()
                .try_into()
                .map_err(|_| EraError::InvalidKey("Invalid master key length".into()))?;
            Zeroizing::new(mk)
        }
        AccessPolicy::Threshold(t) => {
            if t < 2 {
                return Err(EraError::InvalidConfig("Threshold must be >= 2".into()));
            }
            let t_u8 = u8::try_from(t)
                .map_err(|_| EraError::InvalidConfig(format!("Threshold {t} exceeds u8::MAX")))?;
            let mut shares: Vec<Zeroizing<Vec<u8>>> = Vec::new();
            for slot in header.recipients() {
                for provider in providers {
                    if let Ok(Some(share)) = provider.try_unlock(slot) {
                        shares.push(share);
                        break;
                    }
                }
            }
            let reconstruct_res = if (shares.len() as u32) < t {
                Err(EraError::ThresholdNotMet {
                    required: t,
                    provided: shares.len() as u32,
                })
            } else {
                era_crypto::reconstruct_master_key(&shares, t_u8)
            };
            shares.iter_mut().for_each(|s| s.zeroize());
            reconstruct_res?
        }
        _ => {
            return Err(EraError::InvalidConfig("Unsupported access policy".into()));
        }
    };

    let session = era_crypto::KeySession::from_master_key(&mk_array)?;
    mk_array.zeroize();
    let volume_key = session.unwrap_volume_key(
        header.encrypted_volume_key().nonce(),
        header.encrypted_volume_key().ciphertext(),
    )?;
    Ok((session, volume_key))
}

/// Offload `unlock_header_session` (Argon2id / KEM decapsulation) onto Tokio's blocking pool
/// so async runtime worker threads are never stalled by KDF work.
pub(crate) async fn unlock_header_session_async(
    header: SuperHeader,
    providers: Vec<Box<dyn AuthProvider>>,
) -> Result<(era_crypto::KeySession, era_crypto::VolumeKey)> {
    tokio::task::spawn_blocking(move || unlock_header_session(&header, &providers))
        .await
        .map_err(|e| EraError::Other(format!("Header unlock task failed: {e}")))?
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FROZEN — changing this value breaks all existing archives.
    #[test]
    fn frozen_aad_mk_wrap() {
        assert_eq!(MK_WRAP_AAD_DOMAIN, b"ERA_MK_WRAP_v8.1");
    }

    #[test]
    fn password_provider_rejects_unbounded_kdf_params_before_argon2() {
        // SECURITY: the params blob is plaintext header data; a crafted archive
        // must not be able to make the open path allocate attacker-chosen memory.
        let params = PasswordSlotParams {
            salt: [0x11; 16],
            kdf_memory_cost: u32::MAX,
            kdf_time_cost: 1,
            kdf_parallelism: 1,
        };
        let params_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&params)
            .expect("serialize password slot params")
            .to_vec();
        let slot = RecipientSlot::new(
            RecipientType::Argon2idPassword,
            None,
            params_bytes,
            vec![0u8; 24 + 16],
        );
        let provider = PasswordProvider::new("correct horse battery staple".to_string());
        let err = provider
            .try_unlock(&slot)
            .expect_err("unbounded KDF params must be rejected before derivation");
        assert!(matches!(err, EraError::CorruptedHeader(_)), "{err:?}");
    }
}
