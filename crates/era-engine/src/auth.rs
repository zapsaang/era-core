use era_common::{EraError, Result};
use era_crypto::certificate::{EraKeyPair, KeyEncapsulation};
use era_crypto::hybrid_certificate::HybridKeyPair;
use era_crypto::{AeadContext, XChaCha20Poly1305Context, NONCE_SIZE};
use era_crypto::{KdfParams, Salt};
use era_volume::{AccessPolicy, RecipientSlot, RecipientType, SuperHeader};
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use std::collections::HashSet;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;
use zeroize::Zeroizing;

/// Upper bound on cumulative unauthenticated Argon2id work (`memory_cost_kib * time_cost`)
/// permitted in a single `unlock_header_session` call. Allows ~10 full `production()`
/// (`256 MiB, t=3`) or ~40 `default()` (`64 MiB, t=3`) unlocks while blocking forged
/// `256 x 1 GiB` header amplification DoS.
const MAX_UNLOCK_KDF_WORK_UNITS: u64 = 8_000_000;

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

    /// Estimated Argon2id work units (`memory_cost_kib * time_cost`) this provider
    /// would spend unlocking `slot`, or `0` if non-KDF / skipped.
    fn kdf_work_units(&self, _slot: &RecipientSlot) -> Result<u64> {
        Ok(0)
    }
}

fn parse_password_slot_kdf(slot: &RecipientSlot) -> Result<(KdfParams, Salt)> {
    let archived =
        rkyv::access::<rkyv::Archived<PasswordSlotParams>, rkyv::rancor::Error>(slot.params())
            .map_err(|e| EraError::Deserialization(e.to_string()))?;

    let kdf_params = KdfParams {
        memory_cost: archived.kdf_memory_cost.into(),
        time_cost: archived.kdf_time_cost.into(),
        parallelism: archived.kdf_parallelism.into(),
    };
    // SECURITY: these parameters come from the unauthenticated archive header.
    // Bound them before Argon2 can allocate attacker-chosen amounts of memory.
    kdf_params.validate().map_err(|e| {
        EraError::CorruptedHeader(format!(
            "invalid password KDF parameters in recipient slot: {e}"
        ))
    })?;

    Ok((kdf_params, Salt::from_bytes(archived.salt)))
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
    fn kdf_work_units(&self, slot: &RecipientSlot) -> Result<u64> {
        if slot.r_type() != RecipientType::Argon2idPassword {
            return Ok(0);
        }
        let (kdf_params, _) = parse_password_slot_kdf(slot)?;
        Ok(u64::from(kdf_params.memory_cost).saturating_mul(u64::from(kdf_params.time_cost)))
    }

    fn try_unlock(&self, slot: &RecipientSlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        if slot.r_type() != RecipientType::Argon2idPassword {
            return Ok(None);
        }

        let (kdf_params, salt) = parse_password_slot_kdf(slot)?;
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

fn charge_kdf_budget(
    budget: &mut u64,
    provider: &dyn AuthProvider,
    slot: &RecipientSlot,
) -> Result<()> {
    let work = provider.kdf_work_units(slot)?;
    if work > 0 {
        let next = budget.saturating_add(work);
        if next > MAX_UNLOCK_KDF_WORK_UNITS {
            return Err(EraError::CorruptedHeader(format!(
                "recipient slot unlock KDF work ({next}) exceeds safe budget ({MAX_UNLOCK_KDF_WORK_UNITS})"
            )));
        }
        *budget = next;
    }
    Ok(())
}

type SlotIdentity<'a> = (u8, Option<[u8; 8]>, &'a [u8], &'a [u8]);

fn slot_identity(slot: &RecipientSlot) -> SlotIdentity<'_> {
    (
        slot.r_type() as u8,
        slot.key_id().copied(),
        slot.params(),
        slot.encrypted_master_key(),
    )
}

fn unlock_any_of_n(
    header: &SuperHeader,
    providers: &[Box<dyn AuthProvider>],
) -> Result<Zeroizing<[u8; 32]>> {
    let mut kdf_work_spent = 0u64;
    let mut seen_slots = HashSet::new();
    let mut master_key = None;
    'outer: for slot in header.recipients() {
        if !seen_slots.insert(slot_identity(slot)) {
            continue;
        }
        for provider in providers {
            charge_kdf_budget(&mut kdf_work_spent, provider.as_ref(), slot)?;
            if let Some(mk) = provider.try_unlock(slot)? {
                master_key = Some(mk);
                break 'outer;
            }
        }
    }
    let master_key_bytes =
        master_key.ok_or_else(|| EraError::InvalidKey("No valid credentials found".into()))?;
    let mk: [u8; 32] = master_key_bytes
        .as_slice()
        .try_into()
        .map_err(|_| EraError::InvalidKey("Invalid master key length".into()))?;
    Ok(Zeroizing::new(mk))
}

fn try_unlock_threshold_slot<'a>(
    slot: &'a RecipientSlot,
    providers: &[Box<dyn AuthProvider>],
    used_providers: &mut [bool],
    seen_slots: &mut HashSet<SlotIdentity<'a>>,
    seen_share_x: &mut HashSet<u8>,
    kdf_work_spent: &mut u64,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    if !seen_slots.insert(slot_identity(slot)) {
        return Ok(None);
    }
    for (p_idx, provider) in providers.iter().enumerate() {
        if used_providers[p_idx] {
            continue;
        }
        charge_kdf_budget(kdf_work_spent, provider.as_ref(), slot)?;
        if let Some(mut share) = provider.try_unlock(slot)? {
            let Some(&share_x) = share.first() else {
                share.zeroize();
                return Err(EraError::InvalidKey("Empty threshold share".into()));
            };
            if !seen_share_x.insert(share_x) {
                share.zeroize();
                continue;
            }
            used_providers[p_idx] = true;
            return Ok(Some(share));
        }
    }
    Ok(None)
}

fn collect_threshold_shares(
    header: &SuperHeader,
    providers: &[Box<dyn AuthProvider>],
    threshold: u32,
) -> Result<Vec<Zeroizing<Vec<u8>>>> {
    let (mut kdf_work_spent, mut seen_slots, mut seen_share_x) =
        (0u64, HashSet::new(), HashSet::new());
    let mut used_providers = vec![false; providers.len()];
    let mut shares: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    for slot in header.recipients() {
        if (shares.len() as u32) >= threshold {
            break;
        }
        if let Some(share) = try_unlock_threshold_slot(
            slot,
            providers,
            &mut used_providers,
            &mut seen_slots,
            &mut seen_share_x,
            &mut kdf_work_spent,
        )? {
            shares.push(share);
        }
    }
    Ok(shares)
}

/// Unlock an archive `SuperHeader` using the supplied credential providers,
/// returning an initialized `(KeySession, VolumeKey)` and zeroizing temporary key buffers.
pub(crate) fn unlock_header_session(
    header: &SuperHeader,
    providers: &[Box<dyn AuthProvider>],
) -> Result<(era_crypto::KeySession, era_crypto::VolumeKey)> {
    let mut mk_array: Zeroizing<[u8; 32]> = match header.access_policy() {
        AccessPolicy::AnyOfN => unlock_any_of_n(header, providers)?,
        AccessPolicy::Threshold(t) => {
            if t < 2 {
                return Err(EraError::InvalidConfig("Threshold must be >= 2".into()));
            }
            let t_u8 = u8::try_from(t)
                .map_err(|_| EraError::InvalidConfig(format!("Threshold {t} exceeds u8::MAX")))?;
            let mut shares = collect_threshold_shares(header, providers, t)?;
            let res = if (shares.len() as u32) < t {
                Err(EraError::ThresholdNotMet {
                    required: t,
                    provided: shares.len() as u32,
                })
            } else {
                era_crypto::reconstruct_master_key(&shares, t_u8)
            };
            shares.iter_mut().for_each(|s| s.zeroize());
            res?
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

    fn make_password_slot(mk_or_share: &[u8], password: &str) -> RecipientSlot {
        let salt = Salt::generate();
        let params = KdfParams::fast();
        let dk = era_crypto::derive_key(password.as_bytes(), &salt, &params).unwrap();
        let ctx = XChaCha20Poly1305Context::from_derived_key(&dk).unwrap();
        let nonce = [0x24u8; NONCE_SIZE];
        let ct = ctx
            .encrypt(&nonce, MK_WRAP_AAD_DOMAIN, mk_or_share)
            .unwrap();
        let mut wrapped = nonce.to_vec();
        wrapped.extend_from_slice(&ct);
        let p = PasswordSlotParams {
            salt: *salt.as_bytes(),
            kdf_memory_cost: params.memory_cost,
            kdf_time_cost: params.time_cost,
            kdf_parallelism: params.parallelism,
        };
        let p_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&p).unwrap().to_vec();
        RecipientSlot::new(RecipientType::Argon2idPassword, None, p_bytes, wrapped)
    }

    #[test]
    fn r5_h07_single_provider_cannot_unlock_multiple_threshold_slots() {
        let mk = [0x5Au8; 32];
        let session = era_crypto::KeySession::from_master_key(&mk).unwrap();
        let (vk, wrapped_vk) = session.generate_and_wrap_volume_key().unwrap();
        drop(vk);
        let shares = era_crypto::split_master_key(&mk, 2, 2).unwrap();

        // Both distinct Shamir shares encrypted under the SAME password ("same-pw").
        let s0 = make_password_slot(&shares[0], "same-pw");
        let s1 = make_password_slot(&shares[1], "same-pw");
        let header = SuperHeader::new(
            era_common::ArchiveId::new(),
            vec![s0.clone(), s1],
            era_common::ArchiveConfig::default(),
            [0x11; 16],
            era_volume::EncryptedVolumeKey::new(
                era_volume::KeyWrapAlgorithm::XChaCha20Poly1305,
                wrapped_vk.nonce,
                wrapped_vk.ciphertext.clone(),
            ),
            AccessPolicy::Threshold(2),
        )
        .unwrap();

        let single_provider: Vec<Box<dyn AuthProvider>> =
            vec![Box::new(PasswordProvider::new("same-pw".to_string()))];
        let err = unlock_header_session(&header, &single_provider)
            .expect_err("a single credential provider must never satisfy Threshold(2)");
        assert!(
            matches!(
                err,
                EraError::ThresholdNotMet {
                    required: 2,
                    provided: 1
                }
            ),
            "{err:?}"
        );

        // Even with two separate PasswordProviders of the same password against duplicated identical slot,
        // deduplicated slots/shares must fail Threshold(2).
        let header_dup = SuperHeader::new(
            era_common::ArchiveId::new(),
            vec![s0.clone(), s0],
            era_common::ArchiveConfig::default(),
            [0x11; 16],
            era_volume::EncryptedVolumeKey::new(
                era_volume::KeyWrapAlgorithm::XChaCha20Poly1305,
                wrapped_vk.nonce,
                wrapped_vk.ciphertext,
            ),
            AccessPolicy::Threshold(2),
        )
        .unwrap();
        let two_same_pw: Vec<Box<dyn AuthProvider>> = vec![
            Box::new(PasswordProvider::new("same-pw".to_string())),
            Box::new(PasswordProvider::new("same-pw".to_string())),
        ];
        assert!(
            unlock_header_session(&header_dup, &two_same_pw).is_err(),
            "duplicated identical threshold slots must never reconstruct master key"
        );
    }

    #[test]
    fn r5_m24_unlock_propagates_corrupt_slot_errors_and_exits_early_on_threshold() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        // Part A: CorruptedHeader / Deserialization must NOT be swallowed into generic InvalidKey.
        let bad_slot = RecipientSlot::new(
            RecipientType::Argon2idPassword,
            None,
            vec![0xFFu8; 12], // malformed PasswordSlotParams rkyv
            vec![0u8; 40],
        );
        let bad_header = SuperHeader::new(
            era_common::ArchiveId::new(),
            vec![bad_slot],
            era_common::ArchiveConfig::default(),
            [0x22; 16],
            era_volume::EncryptedVolumeKey::new(
                era_volume::KeyWrapAlgorithm::XChaCha20Poly1305,
                [0u8; 24],
                vec![0u8; 48],
            ),
            AccessPolicy::AnyOfN,
        )
        .unwrap();
        let pw_provider: Vec<Box<dyn AuthProvider>> =
            vec![Box::new(PasswordProvider::new("pw".to_string()))];
        let err = unlock_header_session(&bad_header, &pw_provider)
            .expect_err("malformed PasswordSlotParams must fail loudly");
        assert!(
            matches!(
                err,
                EraError::Deserialization(_) | EraError::CorruptedHeader(_)
            ),
            "expected structural header/deser error, got {err:?}"
        );

        // Part B: Threshold(2) with 4 slots must exit early after unlocking 2 shares without touching slots 2..4.
        struct CountingProvider {
            inner: PasswordProvider,
            calls: Arc<AtomicUsize>,
        }
        impl AuthProvider for CountingProvider {
            fn try_unlock(&self, slot: &RecipientSlot) -> Result<Option<Zeroizing<Vec<u8>>>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.inner.try_unlock(slot)
            }

            fn kdf_work_units(&self, slot: &RecipientSlot) -> Result<u64> {
                self.inner.kdf_work_units(slot)
            }
        }

        let mk = [0x7Bu8; 32];
        let session = era_crypto::KeySession::from_master_key(&mk).unwrap();
        let (_vk, wrapped_vk) = session.generate_and_wrap_volume_key().unwrap();
        let shares = era_crypto::split_master_key(&mk, 2, 4).unwrap();
        let header4 = SuperHeader::new(
            era_common::ArchiveId::new(),
            vec![
                make_password_slot(&shares[0], "p0"),
                make_password_slot(&shares[1], "p1"),
                make_password_slot(&shares[2], "p2"),
                make_password_slot(&shares[3], "p3"),
            ],
            era_common::ArchiveConfig::default(),
            [0x33; 16],
            era_volume::EncryptedVolumeKey::new(
                era_volume::KeyWrapAlgorithm::XChaCha20Poly1305,
                wrapped_vk.nonce,
                wrapped_vk.ciphertext.clone(),
            ),
            AccessPolicy::Threshold(2),
        )
        .unwrap();

        let calls_p0 = Arc::new(AtomicUsize::new(0));
        let calls_p1 = Arc::new(AtomicUsize::new(0));
        let calls_p2 = Arc::new(AtomicUsize::new(0));
        let providers: Vec<Box<dyn AuthProvider>> = vec![
            Box::new(CountingProvider {
                inner: PasswordProvider::new("p0".to_string()),
                calls: Arc::clone(&calls_p0),
            }),
            Box::new(CountingProvider {
                inner: PasswordProvider::new("p1".to_string()),
                calls: Arc::clone(&calls_p1),
            }),
            Box::new(CountingProvider {
                inner: PasswordProvider::new("p2".to_string()),
                calls: Arc::clone(&calls_p2),
            }),
        ];
        unlock_header_session(&header4, &providers).expect("Threshold(2) should succeed cleanly");
        assert_eq!(
            calls_p2.load(Ordering::SeqCst),
            0,
            "once p0 unlocks slot 0 and p1 unlocks slot 1 (Threshold 2 met), later slots 2..3 must never be probed"
        );

        // Part C: Duplicate forged recipient slots must be deduplicated instead of repeating KDF 256x.
        let dup_slot = make_password_slot(&[0x99u8; 32], "other-pw");
        let dup_header = SuperHeader::new(
            era_common::ArchiveId::new(),
            vec![dup_slot; 64],
            era_common::ArchiveConfig::default(),
            [0x44; 16],
            era_volume::EncryptedVolumeKey::new(
                era_volume::KeyWrapAlgorithm::XChaCha20Poly1305,
                wrapped_vk.nonce,
                wrapped_vk.ciphertext,
            ),
            AccessPolicy::AnyOfN,
        )
        .unwrap();
        let dup_calls = Arc::new(AtomicUsize::new(0));
        let wrong_provider: Vec<Box<dyn AuthProvider>> = vec![Box::new(CountingProvider {
            inner: PasswordProvider::new("wrong-pw".to_string()),
            calls: Arc::clone(&dup_calls),
        })];
        assert!(unlock_header_session(&dup_header, &wrong_provider).is_err());
        assert_eq!(
            dup_calls.load(Ordering::SeqCst),
            1,
            "64 identical forged slots must be deduplicated to a single unlock attempt"
        );

        // Part D: Forged 1 GiB / t=10 Argon2id header must fail closed BEFORE running Argon2.
        let high_kdf = PasswordSlotParams {
            salt: [0x55; 16],
            kdf_memory_cost: era_common::MAX_KDF_MEMORY_COST_KIB,
            kdf_time_cost: era_common::MAX_KDF_TIME_COST,
            kdf_parallelism: 4,
        };
        let high_kdf_slot = RecipientSlot::new(
            RecipientType::Argon2idPassword,
            None,
            rkyv::to_bytes::<rkyv::rancor::Error>(&high_kdf)
                .unwrap()
                .to_vec(),
            vec![0u8; 40],
        );
        let dos_header = SuperHeader::new(
            era_common::ArchiveId::new(),
            vec![high_kdf_slot],
            era_common::ArchiveConfig::default(),
            [0x55; 16],
            era_volume::EncryptedVolumeKey::new(
                era_volume::KeyWrapAlgorithm::XChaCha20Poly1305,
                [0u8; 24],
                vec![0u8; 48],
            ),
            AccessPolicy::AnyOfN,
        )
        .unwrap();
        let dos_calls = Arc::new(AtomicUsize::new(0));
        let dos_provider: Vec<Box<dyn AuthProvider>> = vec![Box::new(CountingProvider {
            inner: PasswordProvider::new("wrong".to_string()),
            calls: Arc::clone(&dos_calls),
        })];
        let dos_err = unlock_header_session(&dos_header, &dos_provider)
            .expect_err("1 GiB / t=10 forged slot must be rejected by unlock KDF work budget");
        assert!(
            matches!(dos_err, EraError::CorruptedHeader(_)),
            "{dos_err:?}"
        );
        assert_eq!(dos_calls.load(Ordering::SeqCst), 0);
    }
}
