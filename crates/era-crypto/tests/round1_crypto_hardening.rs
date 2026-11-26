use der::Encode;
use era_common::EraError;
use era_crypto::certificate::{EraCertificate, EraKeyPair, KeyEncapsulation};
use era_crypto::hybrid_certificate::HybridKeyPair;
use era_crypto::hybrid_kem::{
    decapsulate as hybrid_decapsulate, encapsulate as hybrid_encapsulate, HybridPublicKey,
    HYBRID_CIPHERTEXT_SIZE,
};
use era_crypto::pem_support::{
    export_hybrid_private_key_as_encrypted_pem, export_hybrid_private_key_as_pem,
    load_hybrid_private_key_from_pem_string, load_hybrid_private_key_from_pem_string_encrypted,
    load_private_key_from_pem, load_private_key_from_pem_string,
};
use pkcs5::pbes2::{EncryptionScheme, Kdf, Parameters as Pbes2Params, Pbkdf2Params, ScryptParams};
use pkcs8::{EncryptedPrivateKeyInfo, PrivateKeyInfo};
use spki::AlgorithmIdentifierRef;
use tempfile::TempDir;
use x25519_dalek::PublicKey as X25519PublicKey;

const X25519_OID: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("1.3.101.110");

fn encode_crafted_pbes2_pem(kdf: Kdf<'_>) -> String {
    let iv = [0x11u8; 16];
    let pbes2 = Pbes2Params {
        kdf,
        encryption: EncryptionScheme::Aes256Cbc { iv: &iv },
    };
    let info = EncryptedPrivateKeyInfo {
        encryption_algorithm: pkcs5::EncryptionScheme::Pbes2(pbes2),
        encrypted_data: &[0x22u8; 32],
    };
    let der = info.to_der().expect("encode crafted pkcs8 der");
    pem::encode(&pem::Pem::new("ENCRYPTED PRIVATE KEY", der))
}

#[test]
fn pkcs8_pbes2_rejects_unbounded_scrypt_and_zero_cost_before_kdf() {
    // cost_parameter = 0 previously caused debug subtraction underflow or huge shift in pkcs5
    let zero_cost_pem = encode_crafted_pbes2_pem(Kdf::Scrypt(ScryptParams {
        salt: b"saltsalt",
        cost_parameter: 0,
        block_size: 8,
        parallelization: 1,
        key_length: None,
    }));
    let err = load_private_key_from_pem_string(&zero_cost_pem, Some("pass"))
        .expect_err("scrypt cost_parameter=0 must be rejected");
    assert!(
        matches!(err, EraError::InvalidFormat(_)),
        "expected InvalidFormat for zero scrypt cost, got: {err:?}"
    );

    // Multi-gigabyte scrypt memory allocation (N = 1 << 24, r = 8 => 16 GiB)
    let huge_scrypt_pem = encode_crafted_pbes2_pem(Kdf::Scrypt(ScryptParams {
        salt: b"saltsalt",
        cost_parameter: 1 << 24,
        block_size: 8,
        parallelization: 1,
        key_length: None,
    }));
    let err = load_private_key_from_pem_string(&huge_scrypt_pem, Some("pass"))
        .expect_err("excessive scrypt cost must be rejected before allocation");
    assert!(
        matches!(err, EraError::InvalidFormat(_)),
        "expected InvalidFormat for huge scrypt cost, got: {err:?}"
    );
}

#[test]
fn pkcs8_pbes2_rejects_unbounded_pbkdf2_iterations_before_kdf() {
    let huge_pbkdf2_pem = encode_crafted_pbes2_pem(Kdf::Pbkdf2(
        Pbkdf2Params::hmac_with_sha256(50_000_000, b"saltsalt").unwrap(),
    ));
    let err = load_private_key_from_pem_string(&huge_pbkdf2_pem, Some("pass"))
        .expect_err("excessive PBKDF2 iterations must be rejected before CPU burn");
    assert!(
        matches!(err, EraError::InvalidFormat(_)),
        "expected InvalidFormat for huge pbkdf2 iterations, got: {err:?}"
    );
}

#[test]
fn x25519_rejects_low_order_points_in_legacy_and_hybrid_kems() {
    // Low-order Curve25519 point (1, 0, ..., 0) produces all-zero DH output.
    let mut low_order_pk = [0u8; 32];
    low_order_pk[0] = 1;

    let forged_cert = EraCertificate::from_public_key(&low_order_pk);
    let err = EraKeyPair::encapsulate_for(&forged_cert, &[0xAB; 32])
        .expect_err("legacy encapsulate_for must reject non-contributory low-order pk");
    assert!(
        matches!(err, EraError::InvalidKey(_)),
        "expected InvalidKey, got: {err:?}"
    );

    let victim = EraKeyPair::generate().unwrap();
    let forged_encap = KeyEncapsulation {
        ephemeral_public: low_order_pk,
        encrypted_master_key: vec![0u8; 48],
    };
    let err = victim
        .decapsulate(&forged_encap)
        .err()
        .expect("legacy decapsulate must reject non-contributory ephemeral pk");
    assert!(
        matches!(err, EraError::InvalidKey(_)),
        "expected InvalidKey, got: {err:?}"
    );

    let (valid_hybrid_pk, valid_hybrid_sk) = era_crypto::hybrid_kem::generate_keypair();
    let low_order_hybrid_pk = HybridPublicKey {
        x25519: X25519PublicKey::from(low_order_pk),
        kyber: valid_hybrid_pk.kyber,
    };
    let err = hybrid_encapsulate(&low_order_hybrid_pk)
        .err()
        .expect("hybrid encapsulate must reject non-contributory X25519 pk");
    assert!(
        matches!(err, EraError::InvalidKey(_)),
        "expected InvalidKey, got: {err:?}"
    );

    let mut forged_ct = vec![0u8; HYBRID_CIPHERTEXT_SIZE];
    forged_ct[..32].copy_from_slice(&low_order_pk);
    let err = hybrid_decapsulate(&valid_hybrid_sk, &valid_hybrid_pk, &forged_ct)
        .err()
        .expect("hybrid decapsulate must reject non-contributory ephemeral X25519 pk");
    assert!(
        matches!(err, EraError::InvalidKey(_)),
        "expected InvalidKey, got: {err:?}"
    );
}

#[test]
fn hybrid_keypair_rejects_mismatched_public_and_secret_keys_including_pem_substitution() {
    let victim = HybridKeyPair::generate();
    let attacker = HybridKeyPair::generate();

    let err = HybridKeyPair::from_secret_and_public_bytes(
        &victim.secret_key_bytes(),
        &attacker.public_key_bytes(),
    )
    .expect_err("mismatched hybrid secret and public keys must be rejected");
    assert!(
        matches!(err, EraError::InvalidKey(_)),
        "expected InvalidKey, got: {err:?}"
    );

    // Replace plaintext ERA HYBRID PUBLIC KEY block in an encrypted hybrid PEM
    let victim_enc_pem = export_hybrid_private_key_as_encrypted_pem(&victim, "secret").unwrap();
    let attacker_pub_pem =
        era_crypto::pem_support::export_hybrid_public_key_as_pem(&attacker.certificate()).unwrap();
    let enc_priv_only = victim_enc_pem
        .split("-----BEGIN ERA HYBRID PUBLIC KEY-----")
        .next()
        .unwrap();
    let substituted_pem = format!("{enc_priv_only}{attacker_pub_pem}");

    let err = load_hybrid_private_key_from_pem_string_encrypted(&substituted_pem, "secret")
        .expect_err("substituted public key block in encrypted hybrid PEM must be rejected");
    assert!(
        matches!(err, EraError::InvalidKey(_)),
        "expected InvalidKey, got: {err:?}"
    );

    // Same substitution in plaintext hybrid PEM
    let victim_plain_pem = export_hybrid_private_key_as_pem(&victim).unwrap();
    let plain_priv_only = victim_plain_pem
        .split("-----BEGIN ERA HYBRID PUBLIC KEY-----")
        .next()
        .unwrap();
    let substituted_plain_pem = format!("{plain_priv_only}{attacker_pub_pem}");
    let err = load_hybrid_private_key_from_pem_string(&substituted_plain_pem)
        .expect_err("substituted public key block in plaintext hybrid PEM must be rejected");
    assert!(
        matches!(err, EraError::InvalidKey(_)),
        "expected InvalidKey, got: {err:?}"
    );
}

#[test]
fn certificate_from_proto_rejects_zero_key_and_mismatched_key_id() {
    let kp = EraKeyPair::generate().unwrap();
    let mut proto = kp.certificate().to_proto();
    proto.key_id = vec![0xAA; 16];
    let err = EraCertificate::from_proto(proto)
        .expect_err("certificate with mismatched key_id must be rejected");
    assert!(
        matches!(err, EraError::InvalidKey(_) | EraError::Deserialization(_)),
        "{err:?}"
    );

    let mut zero_proto = kp.certificate().to_proto();
    zero_proto.public_key = vec![0u8; 32];
    let err = EraCertificate::from_proto(zero_proto)
        .expect_err("certificate with all-zero public key must be rejected");
    assert!(
        matches!(err, EraError::InvalidKey(_) | EraError::Deserialization(_)),
        "{err:?}"
    );
}

#[test]
fn pkcs8_rejects_oversized_private_key_and_mismatched_v2_public_key() {
    let oversized_secret = [0x55u8; 64];
    let pki = PrivateKeyInfo {
        algorithm: AlgorithmIdentifierRef {
            oid: X25519_OID,
            parameters: None,
        },
        private_key: &oversized_secret,
        public_key: None,
    };
    let oversized_pem = pem::encode(&pem::Pem::new("PRIVATE KEY", pki.to_der().unwrap()));
    assert!(
        load_private_key_from_pem_string(&oversized_pem, None).is_err(),
        "oversized PKCS#8 private key must not be silently truncated"
    );

    let kp1 = EraKeyPair::generate().unwrap();
    let kp2 = EraKeyPair::generate().unwrap();
    let mut wrapped_secret = Vec::with_capacity(34);
    wrapped_secret.extend_from_slice(&[0x04, 0x20]);
    wrapped_secret.extend_from_slice(&kp1.certificate().public_key()[..]); // content arbitrary 32B
    let wrong_pub = kp2.public_key_bytes();
    let pki_v2 = PrivateKeyInfo {
        algorithm: AlgorithmIdentifierRef {
            oid: X25519_OID,
            parameters: None,
        },
        private_key: &wrapped_secret,
        public_key: Some(&wrong_pub),
    };
    let mismatched_v2_pem = pem::encode(&pem::Pem::new("PRIVATE KEY", pki_v2.to_der().unwrap()));
    assert!(
        load_private_key_from_pem_string(&mismatched_v2_pem, None).is_err(),
        "PKCS#8 v2 mismatched embedded public_key must be rejected"
    );
}

#[test]
fn hybrid_pem_rejects_duplicate_blocks_and_noncanonical_mlkem_coefficients() {
    let kp1 = HybridKeyPair::generate();
    let kp2 = HybridKeyPair::generate();
    let dup_pem = format!(
        "{}\n{}",
        export_hybrid_private_key_as_pem(&kp1).unwrap(),
        era_crypto::pem_support::export_hybrid_public_key_as_pem(&kp2.certificate()).unwrap()
    );
    assert!(
        load_hybrid_private_key_from_pem_string(&dup_pem).is_err(),
        "duplicate ERA HYBRID PUBLIC KEY block must be rejected"
    );

    let mut bad_pk_bytes = kp1.public_key_bytes();
    // Set first 12-bit ML-KEM coefficient to 4095 (>= q = 3329)
    bad_pk_bytes[32] = 0xFF;
    bad_pk_bytes[33] = 0x0F;
    assert!(
        HybridPublicKey::from_bytes(&bad_pk_bytes).is_err(),
        "non-canonical ML-KEM coefficient >= 3329 must be rejected"
    );
}

#[test]
fn pem_and_cert_file_loaders_reject_oversized_files() {
    let dir = TempDir::new().unwrap();
    let kp = EraKeyPair::generate().unwrap();
    let valid_pem = era_crypto::pem_support::export_private_key_as_pem(&kp).unwrap();
    let mut big_pem_content = "# ".to_string();
    big_pem_content.push_str(&"A".repeat(1_500_000));
    big_pem_content.push('\n');
    big_pem_content.push_str(&valid_pem);

    let big_pem = dir.path().join("huge.pem");
    std::fs::write(&big_pem, big_pem_content.as_bytes()).unwrap();
    let err =
        load_private_key_from_pem(&big_pem, None).expect_err("oversized PEM file must be rejected");
    assert!(matches!(err, EraError::InvalidFormat(_)), "{err:?}");

    let cert_path = dir.path().join("huge.era-cert");
    kp.certificate().save(&cert_path).unwrap();
    let mut cert_bytes = std::fs::read(&cert_path).unwrap();
    cert_bytes.extend(std::iter::repeat_n(0u8, 1_500_000));
    std::fs::write(&cert_path, &cert_bytes).unwrap();
    let err =
        EraCertificate::load(&cert_path).expect_err("oversized certificate file must be rejected");
    assert!(matches!(err, EraError::InvalidFormat(_)), "{err:?}");
}

#[test]
fn shamir_reconstruct_rejects_duplicate_x_zero_x_and_threshold_below_two() {
    let mk = [0x42u8; 32];
    let shares = era_crypto::split_master_key(&mk, 2, 3).unwrap();

    // Duplicate x-coordinate previously caused GF(256) cancellation -> wrong key Ok(...)
    let dup_shares = vec![shares[0].clone(), shares[1].clone(), shares[0].clone()];
    let err = era_crypto::reconstruct_master_key(&dup_shares, 2)
        .expect_err("duplicate Shamir share x-coordinate must be rejected");
    assert!(
        matches!(err, EraError::InvalidKey(_) | EraError::Security(_)),
        "{err:?}"
    );

    // x == 0 share previously collapsed Lagrange interpolation
    let mut zero_x_share = shares[0].clone();
    zero_x_share[0] = 0;
    let bad_shares = vec![zero_x_share, shares[1].clone()];
    let err = era_crypto::reconstruct_master_key(&bad_shares, 2)
        .expect_err("Shamir share with x == 0 must be rejected");
    assert!(
        matches!(err, EraError::InvalidKey(_) | EraError::Security(_)),
        "{err:?}"
    );

    // threshold < 2 must be rejected symmetrically with split_master_key
    for bad_threshold in [0u8, 1u8] {
        let err = era_crypto::reconstruct_master_key(&shares[..1], bad_threshold)
            .expect_err("threshold < 2 must be rejected");
        assert!(matches!(err, EraError::InvalidConfig(_)), "{err:?}");
    }
}

#[test]
fn timestamp_rejects_overflow_and_negative_proto_and_optional_is_valid_works() {
    assert!(
        era_crypto::timestamp::Timestamp::from_unix_timestamp(u64::MAX).is_err(),
        "u64::MAX must not wrap to negative i64 timestamp"
    );

    let kp = EraKeyPair::generate().unwrap();
    let mut proto = kp.certificate().to_proto();
    proto.created_at = -10;
    assert!(
        EraCertificate::from_proto(proto).is_err(),
        "negative protobuf created_at must be rejected"
    );

    let future_ts = era_crypto::timestamp::Timestamp::from_datetime(
        time::OffsetDateTime::now_utc() + time::Duration::days(7),
    );
    let past_ts = era_crypto::timestamp::Timestamp::from_datetime(
        time::OffsetDateTime::now_utc() - time::Duration::days(7),
    );
    assert!(era_crypto::timestamp::OptionalTimestamp::none().is_valid());
    assert!(era_crypto::timestamp::OptionalTimestamp::some(future_ts).is_valid());
    assert!(!era_crypto::timestamp::OptionalTimestamp::some(past_ts).is_valid());
}

#[test]
fn secure_buffer_zero_length_is_safe_without_locking_dangling_pointer() {
    let buf = era_crypto::SecureBuffer::<0>::new().unwrap();
    assert!(!buf.is_locked());
}
