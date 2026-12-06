use der::Encode;
use era_common::EraError;
use era_crypto::certificate::{EraCertificate, EraKeyPair, KeyEncapsulation};
use era_crypto::hybrid_certificate::HybridKeyPair;
use era_crypto::hybrid_kem::{
    decapsulate as hybrid_decapsulate, encapsulate as hybrid_encapsulate, HybridPublicKey,
    HybridSecretKey, HYBRID_CIPHERTEXT_SIZE,
};
use era_crypto::pem_support::{
    export_hybrid_private_key_as_encrypted_pem, export_hybrid_private_key_as_pem,
    export_public_key_as_pem, load_any_private_key_from_pem_string,
    load_hybrid_private_key_from_pem_string, load_hybrid_private_key_from_pem_string_encrypted,
    load_private_key_from_pem, load_private_key_from_pem_string, load_public_key_from_pem_string,
};
use pkcs5::pbes2::{EncryptionScheme, Kdf, Parameters as Pbes2Params, Pbkdf2Params, ScryptParams};
use pkcs8::{EncryptedPrivateKeyInfo, PrivateKeyInfo};
use spki::{AlgorithmIdentifierOwned, AlgorithmIdentifierRef, SubjectPublicKeyInfoOwned};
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
    let mut low_order_hybrid_pk = valid_hybrid_pk.clone();
    low_order_hybrid_pk.x25519 = X25519PublicKey::from(low_order_pk);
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
        export_hybrid_private_key_as_pem(&kp1).unwrap().as_str(),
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
    big_pem_content.push_str(valid_pem.as_str());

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

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if value.len() < 128 {
        out.push(value.len() as u8);
    } else if value.len() <= 0xFF {
        out.push(0x81);
        out.push(value.len() as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(value);
    out
}

fn encode_test_x509_pem(
    public_key: &[u8; 32],
    not_before_utctime: &[u8],
    not_after_utctime: &[u8],
    include_null_param: bool,
    unused_bits: u8,
) -> String {
    let serial = der_tlv(0x02, &[0x01]);
    // Dummy signature algorithm OID (Ed25519 1.3.101.112)
    let ed_oid = der_tlv(0x06, &[0x2B, 0x65, 0x70]);
    let sig_alg = der_tlv(0x30, &ed_oid);
    // RDN with CN="test" (2.5.4.3 = 55 04 03)
    let cn_atv = der_tlv(
        0x30,
        &[der_tlv(0x06, &[0x55, 0x04, 0x03]), der_tlv(0x13, b"test")].concat(),
    );
    let name = der_tlv(0x30, &der_tlv(0x31, &cn_atv));
    let validity = der_tlv(
        0x30,
        &[
            der_tlv(0x17, not_before_utctime),
            der_tlv(0x17, not_after_utctime),
        ]
        .concat(),
    );

    let x25519_oid = der_tlv(0x06, &[0x2B, 0x65, 0x6E]);
    let alg_inner = if include_null_param {
        [x25519_oid, vec![0x05, 0x00]].concat()
    } else {
        x25519_oid
    };
    let alg_id = der_tlv(0x30, &alg_inner);
    let mut bit_string_val = Vec::with_capacity(33);
    bit_string_val.push(unused_bits);
    bit_string_val.extend_from_slice(public_key);
    let spki = der_tlv(0x30, &[alg_id, der_tlv(0x03, &bit_string_val)].concat());

    let tbs_inner = [serial, sig_alg.clone(), name.clone(), validity, name, spki].concat();
    let tbs = der_tlv(0x30, &tbs_inner);
    let dummy_sig = der_tlv(0x03, &[0x00; 65]);
    let cert_der = der_tlv(0x30, &[tbs, sig_alg, dummy_sig].concat());
    pem::encode(&pem::Pem::new("CERTIFICATE", cert_der))
}

#[test]
fn pkcs8_pbes2_scrypt_total_work_bounds_parallelism_factor() {
    // 128 * 8 * (1 << 20) * 16 = 16 GiB total sequential scrypt work -> must fail pre-KDF
    let excessive_p_pem = encode_crafted_pbes2_pem(Kdf::Scrypt(ScryptParams {
        salt: b"saltsalt",
        cost_parameter: 1 << 20,
        block_size: 8,
        parallelization: 16,
        key_length: None,
    }));
    let err = load_private_key_from_pem_string(&excessive_p_pem, Some("pass"))
        .expect_err("scrypt with 128*r*N*p > 1 GiB must be rejected before derivation");
    assert!(matches!(err, EraError::InvalidFormat(_)), "{err:?}");
}

#[test]
fn encapsulate_for_rejects_expired_era_certificate() {
    let kp = EraKeyPair::generate().unwrap();
    let expired_cert = kp.certificate().with_expiry(1_000_000_000);
    assert!(expired_cert.is_expired());
    let err = EraKeyPair::encapsulate_for(&expired_cert, &[0x55; 32])
        .expect_err("expired EraCertificate must be rejected by encapsulate_for");
    assert!(matches!(err, EraError::InvalidKey(_)), "{err:?}");
}

#[test]
fn low_order_x25519_points_rejected_at_parse_and_load_time() {
    let mut low_order_pk = [0u8; 32];
    low_order_pk[0] = 1;

    // 1. EraCertificate::from_proto
    let hash = era_crypto::hash(&low_order_pk);
    let mut proto = era_crypto::EraKeyPair::generate()
        .unwrap()
        .certificate()
        .to_proto();
    proto.public_key = low_order_pk.to_vec();
    proto.key_id = hash.as_bytes()[..16].to_vec();
    let err = EraCertificate::from_proto(proto)
        .expect_err("EraCertificate::from_proto must reject low-order X25519 key");
    assert!(matches!(err, EraError::InvalidKey(_)), "{err:?}");

    // 2. HybridPublicKey::from_bytes
    let (valid_hybrid_pk, _) = era_crypto::hybrid_kem::generate_keypair();
    let mut low_order_hybrid = valid_hybrid_pk.to_bytes();
    low_order_hybrid[..32].copy_from_slice(&low_order_pk);
    let err = HybridPublicKey::from_bytes(&low_order_hybrid)
        .expect_err("HybridPublicKey::from_bytes must reject low-order X25519 component");
    assert!(matches!(err, EraError::InvalidKey(_)), "{err:?}");

    // 3. SPKI PEM
    let spki = SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: X25519_OID,
            parameters: None,
        },
        subject_public_key: der::asn1::BitString::new(0, low_order_pk.to_vec()).unwrap(),
    };
    let spki_pem = pem::encode(&pem::Pem::new("PUBLIC KEY", spki.to_der().unwrap()));
    let err = load_public_key_from_pem_string(&spki_pem)
        .expect_err("SPKI loader must reject low-order X25519 public key");
    assert!(matches!(err, EraError::InvalidKey(_)), "{err:?}");
}

#[test]
fn certificate_load_rejects_trailing_bytes() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("trailing.era-cert");
    let kp = EraKeyPair::generate().unwrap();
    kp.certificate().save(&path).unwrap();

    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(b"TRAILING_GARBAGE");
    std::fs::write(&path, bytes).unwrap();

    let err = EraCertificate::load(&path)
        .expect_err("EraCertificate::load must reject trailing unparsed bytes");
    assert!(matches!(err, EraError::InvalidFormat(_)), "{err:?}");
}

#[test]
fn spki_and_x509_reject_nonzero_unused_bits_and_rfc8410_parameters() {
    let kp = EraKeyPair::generate().unwrap();
    let pk = kp.public_key_bytes();

    // SPKI with non-zero unused_bits
    let der_unused = {
        let alg = der_tlv(0x30, &der_tlv(0x06, &[0x2B, 0x65, 0x6E]));
        let mut bs = vec![3u8]; // unused_bits = 3!
        bs.extend_from_slice(&pk);
        der_tlv(0x30, &[alg, der_tlv(0x03, &bs)].concat())
    };
    let pem_unused = pem::encode(&pem::Pem::new("PUBLIC KEY", der_unused));
    assert!(
        load_public_key_from_pem_string(&pem_unused).is_err(),
        "SPKI with unused_bits != 0 must be rejected"
    );

    // SPKI with non-absent NULL parameter (violates RFC 8410)
    let der_null_param = {
        let oid = der_tlv(0x06, &[0x2B, 0x65, 0x6E]);
        let alg = der_tlv(0x30, &[oid, vec![0x05, 0x00]].concat());
        let mut bs = vec![0u8];
        bs.extend_from_slice(&pk);
        der_tlv(0x30, &[alg, der_tlv(0x03, &bs)].concat())
    };
    let pem_null = pem::encode(&pem::Pem::new("PUBLIC KEY", der_null_param));
    assert!(
        load_public_key_from_pem_string(&pem_null).is_err(),
        "SPKI with RFC 8410 prohibited NULL parameter must be rejected"
    );

    // X.509 with NULL param and non-zero unused bits
    let x509_null = encode_test_x509_pem(&pk, b"200101000000Z", b"490101000000Z", true, 0);
    assert!(
        load_public_key_from_pem_string(&x509_null).is_err(),
        "X.509 X25519 with NULL param must be rejected"
    );
    let x509_unused = encode_test_x509_pem(&pk, b"200101000000Z", b"490101000000Z", false, 1);
    assert!(
        load_public_key_from_pem_string(&x509_unused).is_err(),
        "X.509 X25519 with unused_bits != 0 must be rejected"
    );
}

#[test]
fn x509_certificate_propagates_not_after_and_rejects_future_not_before() {
    let kp = EraKeyPair::generate().unwrap();
    let pk = kp.public_key_bytes();

    // Valid window: 2020-01-01 to 2040-01-01
    let valid_x509 = encode_test_x509_pem(&pk, b"200101000000Z", b"400101000000Z", false, 0);
    let cert = load_public_key_from_pem_string(&valid_x509).expect("valid X.509 must load");
    assert!(
        cert.expires_at_datetime().is_some(),
        "X.509 not_after must be propagated into EraCertificate.expires_at"
    );

    // Expired window: 2010-01-01 to 2015-01-01
    let expired_x509 = encode_test_x509_pem(&pk, b"100101000000Z", b"150101000000Z", false, 0);
    let exp_cert = load_public_key_from_pem_string(&expired_x509).unwrap();
    assert!(
        exp_cert.is_expired(),
        "expired X.509 cert must preserve expired not_after"
    );

    // Future not_before: 2045-01-01 to 2048-01-01
    let future_x509 = encode_test_x509_pem(&pk, b"450101000000Z", b"480101000000Z", false, 0);
    assert!(
        load_public_key_from_pem_string(&future_x509).is_err(),
        "X.509 with not_before in the future must be rejected"
    );
}

#[test]
fn pem_loaders_reject_conflicting_duplicate_and_mixed_private_blocks() {
    let kp1 = EraKeyPair::generate().unwrap();
    let kp2 = EraKeyPair::generate().unwrap();

    // Duplicate PRIVATE KEY blocks
    let dup_priv = format!(
        "{}\n{}",
        era_crypto::pem_support::export_private_key_as_pem(&kp1)
            .unwrap()
            .as_str(),
        era_crypto::pem_support::export_private_key_as_pem(&kp2)
            .unwrap()
            .as_str(),
    );
    assert!(
        load_private_key_from_pem_string(&dup_priv, None).is_err(),
        "duplicate PRIVATE KEY blocks must be rejected"
    );

    // Conflicting PUBLIC KEY blocks
    let conflict_pub = format!(
        "{}\n{}",
        export_public_key_as_pem(&kp1.certificate()).unwrap(),
        export_public_key_as_pem(&kp2.certificate()).unwrap(),
    );
    assert!(
        load_public_key_from_pem_string(&conflict_pub).is_err(),
        "conflicting PUBLIC KEY blocks must be rejected"
    );

    // Mixed hybrid + legacy private key blocks
    let hybrid = HybridKeyPair::generate();
    let mixed = format!(
        "{}\n{}",
        export_hybrid_private_key_as_pem(&hybrid).unwrap().as_str(),
        era_crypto::pem_support::export_private_key_as_pem(&kp1)
            .unwrap()
            .as_str(),
    );
    assert!(
        load_any_private_key_from_pem_string(&mixed, None).is_err(),
        "mixed hybrid and legacy private key blocks must be rejected"
    );
}

#[test]
fn sensitive_crypto_apis_return_zeroizing_wrappers() {
    let mk = [0x33u8; 32];
    let shares: Vec<zeroize::Zeroizing<Vec<u8>>> = era_crypto::split_master_key(&mk, 2, 3).unwrap();
    let reconstructed: zeroize::Zeroizing<[u8; 32]> =
        era_crypto::reconstruct_master_key(&shares[..2], 2).unwrap();
    assert_eq!(*reconstructed, mk);

    let derived: zeroize::Zeroizing<[u8; 32]> =
        era_crypto::derive_key_hkdf_32(&mk, None, b"zeroize-check").unwrap();
    assert_ne!(*derived, [0u8; 32]);

    let kp = EraKeyPair::generate().unwrap();
    let pem_z: zeroize::Zeroizing<String> =
        era_crypto::pem_support::export_private_key_as_pem(&kp).unwrap();
    assert!(pem_z.contains("PRIVATE KEY"));

    let hybrid = HybridKeyPair::generate();
    let hybrid_pem_z: zeroize::Zeroizing<String> =
        export_hybrid_private_key_as_pem(&hybrid).unwrap();
    assert!(hybrid_pem_z.contains("ERA HYBRID PRIVATE KEY"));
}

#[test]
fn pqcrypto_pre_migration_hybrid_kem_and_pem_interop() {
    // Generated with pqcrypto-mlkem 0.1.1 before migrating to pure-Rust fips203 0.5.0 (test-only).
    const PK_HEX: &str = "9c37f69d72099035fabb40c48ecfbf402edc231e65765c27921d651be0811230c2119342b936ed4b8e1066a39bf33da8e1a0c4060927781776a0b7e19c79b24a428e3146aeb31bddccc4784a6ebd614d4e77406da725bcaa9b502074c4bcbeadf19ae4ab54ecfc84b3140b64a2cb6f1ac9b72613b45c0974115aa18aa1b119b14cd9881e44a177d975824a0da4e78255fc46c5b3596171b688594a7c573766ec63a396c090680b91f51aa28bbd513a4c7b0ccde2c069540732dd2662bbb642e70bbd61c4919582253832711c8982794b140ee8c6d53a5a7450140f1b03c92690218c4d963663d21a3c21753d2c534b6ef4874c3c32e9374c6bf243b5c9025811b73b8588e3e3a10a1a89ca5c0d5782484403a52a8378bf8294dc406cda93a932410f5f019d35c9a4d5408262c14111e66bc129a89508100342a74d0b1f4102905fcb0d44200227f30194813ef26725f0d024703202dd0a58bc62bad6c537870c3e12823196319784116df552a057ac3ba3faccbe0091c4ab68657cb1f7e238ec052a8af65e4d21b0d45971cad52c896bc8d5183c55264129d56f667280ddd44041109f3781276f0635e5024dafa5a50c2650e70b0701d720fa980135c69e4537018b733ec4730114e097f28837e5e9129b588ceed90f9143a2d39204efac7359866259e726e27073cea364b1acccfb043f185c130c2b4e9418b15c0308fa1ac2cfb29e878487cc4cb8abdba9bb3a6e246a428a123e1f405285bc0182b01c9e4572d1ab114a2390212b52a122550df7c04072340952ba6a947693aa2df7eb767e0534237771490254790680fd40b7dd08aa535a5e1c66b176b3b864793209178f98f41c7631a283136aafb84fdce91c891874ccc10ba8514e8d8b3592aab99928c26694b2ac22b2d43b2c1d68910bb895cd7c2f1df85a10eb0a12664582761b6bea5160468ad78a45192b78996c65152871892a2160b0ab1abb457d58713a363e1ed20d5a311ed461cb71f134492bb22966b1384b3842a8441c400ccd14ce40c64fc143585c751cf721ab05710d9012c568d5af7b85b07359c95121846264c4e6e60daf4cab0425a06c5aa218080094f5594edcb0053ca11a35b565509101e81d5e3c732dd8742b94a039330c02e176dc6188ec0bbbf6b86f5cfb727eba197824c0d82a6329f430c809cf89d9a82a33c0014a28ee162e50884576f71572e247fa253e3e1835a7d511a35353b1e14ee78ca8cfd6405fdc8301918938659a1dcccb86ca04f9b32401114218ac7d883b207d4194dcd0015b7948ac978c8de2745a320e0848a3b7704465d45a7986bb03b3117865aeaccc91787823c4238822e664360b3d5b4c4f34b4027c64c7045a2d5bf105fa60014eeb1f0f6a9a6d295af763b6b550a0f6d91bfbea9388d5242f0a572046993b4abaa67400777b508cf6bf92754a176875cd980c6588a34890809450b51983211718a8b9941210a4a975ecb95d84adf4c97b711a5daf4c5e2c7a1a9f4b77a0dc705d350e226241fef762fb61091269c42483b39c1c57b16c146adc85bb4ab5edba858c9bc8b623589131a9cf0ca2a3c6b07e22743c5364e9a689e71b05144796e32a98b1f351cf7a11b4d4078023b93b91aac7eb5946b18c59510e9f93818bd9a4a09bb6769558c18c948bb5038605e98dc01486c03ce2f77e44ffb5d717ff57b44b3b3987e7fe38116ff392ca";
    const SK_HEX: &str = "ad99f4768f435c525d651b7337cb89dd065e0d3470a4b6e9959ba0c96da355028663c8b1096598fa6f7a0016b24b4f73983a6d64b3783ac565c24b4e091266a36b4d072d855382df59566b0815dc181403ec8012bb88846b176cd969e29b089b647c00c9a2920b3981f56fc0f7103bb23fdd1434097c8e85d7bcadf5a5b0e82c2c0081007c7d1433269acc2d219aae2d8156eb60c5ecbc376cc8415f458ec97831f8c0af3aa3497ec29c760b628e6aa24f73c5460644198c1c5f66392440c33efcb368ac5427007d02005bd8495e539a180a086aa8b2c924859ee48b1f5a359648fc2c7dbb9bf2008c7426c51a49b2c8c4b6aaf48362fc4e81475a4ef58e44850958a3297ee31c9c5c973452bc02825a0548c602b494dabb421e5b799c72328a81bc5302702a920ad5a39d87e039de173ed20ab5b1c292667c807e987fb76518bc0a9d62531daa7cbf0a612d89e148abfa0b5c0c836356693009c67c4ac5f79c82f88a881674952fd89fe05250f36886e3f571589b5d4d19346d888a6d663fadb47003565bddf845a2945f569b219712551b921b2c704dce0449626a49c772c71f8c9b23442ac267c45e9873b201afb787778ad5110d53b48a687c955b1a5352622139b98433c63821352454b5fec8670df9b881ba26269c2f1c3642b2809295360ca1108fc320bcc4c8b73d70c4ba192bc8059a1b298cf88b4f0e554ba4563fba8687be114fe339ce42c10e2a606aa2c18b43409f70203c8646a4fe37644e464141595191b18d7a5302b5f98c6480155be19615a2a57c81cc3b647f8abb8d5892588ba78876356e8f65497bf74bfb164f4ec8488cc94917aba46e1c3603427189f4475027389724b76145b02bbb11ae2709af194715f9bfcb2acbe02270447649fad97253457f6324c266856a80867ed982b1eadbccf1e5acf8ab372853bc24833dcff00ab201c8f09179f8d65d8c738c03b2804a587211b4986e8157abf30ce7835cbdd57054152692528b52725432d94f5228cc2564a15995a2c3e53afb81051ed188f9d261e274c7bd929dca78330ba6c8b382a5a801565f135a4478b1a03ba3361008fe8a898296cfa8f699dfaa5bdce64eccd8b484a1465d8098fccb58c260580353af29327418b80ef3c859635c9e9cd5a7458a60c1f555d723843b56298fbc49ccc77bf02b5384d881fe2c7ebc325f0ad30e2ea97c1632ae3dabc102d46033c456a84a20f05878b37a6001640844ba0dc8c262253b4b97bca1d68ab8b8d27241a9485a0c7cc950637667b912da44aa6b76eba2606529b120397699818b6f431357c00c18986082fc5b1ffa12f6581bdfba431bb4c502b1cde5a53a3762a2b2249221fb32a9a54b4ea600a4cb5df7743d82ea46ed86aeecf81d9eaa8e5c637296b8a74ee9803afc21bdba516741458b485b3d206403732885612af3a700aab1bc85a6280614b9d44a8d581ac323905b13e94ebee980dcdab75b2a044dd21e90473eea37b06dc103eb66bcebf85ee39a9d2ed4203d578556f61945fc44e33b4f3a44b6c6ea99d8010a11c35c33b29b828389d50580b7078df8f7cffe78a3fd15088b09b7532120d27b66e34a1397856bd1c69982f587c8b006b7e97a24329d7fab3b184c5058d311081746f78859f030321dd6888197b392c12f3176ccc2119342b936ed4b8e1066a39bf33da8e1a0c4060927781776a0b7e19c79b24a428e3146aeb31bddccc4784a6ebd614d4e77406da725bcaa9b502074c4bcbeadf19ae4ab54ecfc84b3140b64a2cb6f1ac9b72613b45c0974115aa18aa1b119b14cd9881e44a177d975824a0da4e78255fc46c5b3596171b688594a7c573766ec63a396c090680b91f51aa28bbd513a4c7b0ccde2c069540732dd2662bbb642e70bbd61c4919582253832711c8982794b140ee8c6d53a5a7450140f1b03c92690218c4d963663d21a3c21753d2c534b6ef4874c3c32e9374c6bf243b5c9025811b73b8588e3e3a10a1a89ca5c0d5782484403a52a8378bf8294dc406cda93a932410f5f019d35c9a4d5408262c14111e66bc129a89508100342a74d0b1f4102905fcb0d44200227f30194813ef26725f0d024703202dd0a58bc62bad6c537870c3e12823196319784116df552a057ac3ba3faccbe0091c4ab68657cb1f7e238ec052a8af65e4d21b0d45971cad52c896bc8d5183c55264129d56f667280ddd44041109f3781276f0635e5024dafa5a50c2650e70b0701d720fa980135c69e4537018b733ec4730114e097f28837e5e9129b588ceed90f9143a2d39204efac7359866259e726e27073cea364b1acccfb043f185c130c2b4e9418b15c0308fa1ac2cfb29e878487cc4cb8abdba9bb3a6e246a428a123e1f405285bc0182b01c9e4572d1ab114a2390212b52a122550df7c04072340952ba6a947693aa2df7eb767e0534237771490254790680fd40b7dd08aa535a5e1c66b176b3b864793209178f98f41c7631a283136aafb84fdce91c891874ccc10ba8514e8d8b3592aab99928c26694b2ac22b2d43b2c1d68910bb895cd7c2f1df85a10eb0a12664582761b6bea5160468ad78a45192b78996c65152871892a2160b0ab1abb457d58713a363e1ed20d5a311ed461cb71f134492bb22966b1384b3842a8441c400ccd14ce40c64fc143585c751cf721ab05710d9012c568d5af7b85b07359c95121846264c4e6e60daf4cab0425a06c5aa218080094f5594edcb0053ca11a35b565509101e81d5e3c732dd8742b94a039330c02e176dc6188ec0bbbf6b86f5cfb727eba197824c0d82a6329f430c809cf89d9a82a33c0014a28ee162e50884576f71572e247fa253e3e1835a7d511a35353b1e14ee78ca8cfd6405fdc8301918938659a1dcccb86ca04f9b32401114218ac7d883b207d4194dcd0015b7948ac978c8de2745a320e0848a3b7704465d45a7986bb03b3117865aeaccc91787823c4238822e664360b3d5b4c4f34b4027c64c7045a2d5bf105fa60014eeb1f0f6a9a6d295af763b6b550a0f6d91bfbea9388d5242f0a572046993b4abaa67400777b508cf6bf92754a176875cd980c6588a34890809450b51983211718a8b9941210a4a975ecb95d84adf4c97b711a5daf4c5e2c7a1a9f4b77a0dc705d350e226241fef762fb61091269c42483b39c1c57b16c146adc85bb4ab5edba858c9bc8b623589131a9cf0ca2a3c6b07e22743c5364e9a689e71b05144796e32a98b1f351cf7a11b4d4078023b93b91aac7eb5946b18c59510e9f93818bd9a4a09bb6769558c18c948bb5038605e98dc01486c03ce2f77e44ffb5d717ff57b44b3b3987e7fe38116ff392cac7c2f561603ca9bfa484daab7996b50680ecc9c182592acd107967d21ab5776046a69a55df8bbb0bf867d5013e3bf52b79a979f13c7c76a94d6de6f9dd4fc1e2";
    const CT_HEX: &str = "6bca4a22d77878bc1ea263b15307a26acbee34e51510ba390641863785ac9808aa3b71e0c686a36d5febbf4b3a820a70bd2cc313b5419c903bd6107d92202006683e3df535fa449632d6cfa0fc713bb1655a54f84ba12180123e46ee486a763b22e033d8dfd23d1e0c39f77eed0350a45f22762c12db78fdb23bcaa3a667676a1f8e6d3f762c16048735bbbb05124ef3abd9a55cf319236c37f1ee262aa0e06045247791f3c6a186b1fbaafeb2aeec1fbfdf72cedd11843906aa8c30c12e5b6b15e61e458bfb06e770ee4938455d5118d1180a9c582dc1785bfb62d48e1dbf8ad7761cd518bab12e2366f6a4e089ccb89b3711f07f6e54631aafc4759ec3881b6141e3af4a067ae44db3181513fc66e328d1d1b1538fa607fac6d125e20106379fcf237bed4416a1482d562521bb85f500bf15009fb0dbe32863bff8a5e75ca5aa46a0ffc41ab9156800876ce69371b03e7bdf881e5971230d74ffca9fff374f773776b698fa889bd189631f5314332c6f0b4f4cc2740a39e41667f2b3ec9542e7837033b8328fa23643158bfa76062d8c23825379ef1ce25fd61c03ea9a6bc8b563e47e2be33bc0169c072ec9a2b1e85002cbbbf2facdb5bf532b005562ef0571730d455f125e0ebc8194f7b5cab85b91ad99c58d178aa5c0dc9e509ff286eb4708da47c4302043548291d8c65832ec1cb4909fc2d96eb880eb422de3b4ce74d5596f693c105841936398011ca003d5317b85ed9367713e44eda30d4b8f4de49989472870cd81017d2ae21005cb362550654149b06344a6cd5e76d94e7aaec4432b7c2a6b76e708584b209c784389af81eaa77fd886eccbe1fa24081d8681c12a2eb2726ecd83e93dccc6428b1e655c971fac4233919795add90c46b3a6357375ffd53aff77c5e3fcc349774f3ceed5fd161f83a75df845d7aa665eda5a16e87177906b952912520e768f44b3b7aab68d7befb159368c6f075687ba4c272bf5dcd8d0bcf8ee0691c95d73e9207d5509f4f188f2d87c952b752e0e35a9e29bc937d3273c11eb835e1d881bba3797ac71179fe56161cddd813e3585a492e7d24cc1e233e68d526525b30a8c1205bad1037cc89613d83af1477df79155f81baef7e9a11e79a186ed705a024fff884cb695588eb8790d4c6f8bd93de47bbcbd8d2e7cc123d02f94bdfe37a6014da0c3b594a0d97d683ca29a872afd1b0ef7e78260d33044a5c83944005e731998b66fa249c1633c18f4ab12c7a309fa3e0e3ec7c7695e32f74231a319b4ecd041851c1b86721b8da9f17893e8e3d9a36fe9903958b623d0c839b547b0f10faf9d822a1e4382a01e9467c46d245ec1b94bfd7040aa0dbbd8b8c5a81faa17f9a876b18712052cc487a796b6ae2c251f18dd892ecf814aa25cda7ff4fa28d04f04db0b8be831c4bdd0fe46077c965f29b080225a1b21fc1c092bfdfce2e9a19e38346fca1705844abae3268c1c56f96f37061b9fd152b99bc161ca9bae3b3f31b0d1c6a88a500fa9d4463e9337af8115cf4d3949f0a71f84710cd6f8e9917c7e7523b45518f31e0f8bc406c8d6213291572ed1ce8ef8";
    const EXPECTED_KEY_HEX: &str =
        "894e761b7750f05ed21d260158b30b9a3bb9c42550f28887aa9c8d52e922aa49";
    const ERHK_PEM: &str = "\
-----BEGIN ERA ENCRYPTED HYBRID PRIVATE KEY-----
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
2hrYr0be2rZT
-----END ERA ENCRYPTED HYBRID PRIVATE KEY-----

-----BEGIN ERA HYBRID PUBLIC KEY-----
nDf2nXIJkDX6u0DEjs+/QC7cIx5ldlwnkh1lG+CBEjDCEZNCuTbtS44QZqOb8z2o
4aDEBgkneBd2oLfhnHmySkKOMUausxvdzMR4Sm69YU1Od0BtpyW8qptQIHTEvL6t
8Zrkq1Ts/ISzFAtkostvGsm3JhO0XAl0EVqhiqGxGbFM2YgeRKF32XWCSg2k54JV
/EbFs1lhcbaIWUp8Vzdm7GOjlsCQaAuR9Rqii71ROkx7DM3iwGlUBzLdJmK7tkLn
C71hxJGVgiU4MnEciYJ5SxQO6MbVOlp0UBQPGwPJJpAhjE2WNmPSGjwhdT0sU0tu
9IdMPDLpN0xr8kO1yQJYEbc7hYjj46EKGonKXA1XgkhEA6Uqg3i/gpTcQGzak6ky
QQ9fAZ01yaTVQIJiwUER5mvBKaiVCBADQqdNCx9BApBfyw1EIAIn8wGUgT7yZyXw
0CRwMgLdCli8YrrWxTeHDD4SgjGWMZeEEW31UqBXrDuj+sy+AJHEq2hlfLH34jjs
BSqK9l5NIbDUWXHK1SyJa8jVGDxVJkEp1W9mcoDd1EBBEJ83gSdvBjXlAk2vpaUM
JlDnCwcB1yD6mAE1xp5FNwGLcz7EcwEU4JfyiDfl6RKbWIzu2Q+RQ6LTkgTvrHNZ
hmJZ5ybicHPOo2SxrMz7BD8YXBMMK06UGLFcAwj6GsLPsp6HhIfMTLir26m7Om4k
akKKEj4fQFKFvAGCsByeRXLRqxFKI5AhK1KhIlUN98BAcjQJUrpqlHaTqi3363Z+
BTQjd3FJAlR5BoD9QLfdCKpTWl4cZrF2s7hkeTIJF4+Y9Bx2MaKDE2qvuE/c6RyJ
GHTMwQuoUU6NizWSqrmZKMJmlLKsIrLUOywdaJELuJXNfC8d+FoQ6woSZkWCdhtr
6lFgRorXikUZK3iZbGUVKHGJKiFgsKsau0V9WHE6Nj4e0g1aMR7UYctx8TRJK7Ip
ZrE4SzhCqEQcQAzNFM5Axk/BQ1hcdRz3IasFcQ2QEsVo1a97hbBzWclRIYRiZMTm
5g2vTKsEJaBsWqIYCACU9VlO3LAFPKEaNbVlUJEB6B1ePHMt2HQrlKA5MwwC4Xbc
YYjsC7v2uG9c+3J+uhl4JMDYKmMp9DDICc+J2agqM8ABSijuFi5QiEV29xVy4kf6
JT4+GDWn1RGjU1Ox4U7njKjP1kBf3IMBkYk4ZZodzMuGygT5syQBEUIYrH2IOyB9
QZTc0AFbeUisl4yN4nRaMg4ISKO3cERl1Fp5hrsDsxF4Za6szJF4eCPEI4gi5mQ2
Cz1bTE80tAJ8ZMcEWi1b8QX6YAFO6x8PapptKVr3Y7a1UKD22Rv76pOI1SQvClcg
Rpk7SrqmdAB3e1CM9r+SdUoXaHXNmAxliKNIkICUULUZgyEXGKi5lBIQpKl17Lld
hK30yXtxGl2vTF4sehqfS3eg3HBdNQ4iYkH+92L7YQkSacQkg7OcHFexbBRq3IW7
SrXtuoWMm8i2I1iRManPDKKjxrB+InQ8U2TpponnGwUUR5bjKpix81HPehG01AeA
I7k7karH61lGsYxZUQ6fk4GL2aSgm7Z2lVjBjJSLtQOGBemNwBSGwDzi935E/7XX
F/9XtEs7OYfn/jgRb/OSyg==
-----END ERA HYBRID PUBLIC KEY-----
";

    let pk_bytes = hex::decode(PK_HEX).unwrap();
    let sk_bytes = zeroize::Zeroizing::new(hex::decode(SK_HEX).unwrap());
    let ct_bytes = hex::decode(CT_HEX).unwrap();
    let expected_key = hex::decode(EXPECTED_KEY_HEX).unwrap();

    assert_eq!(pk_bytes.len(), 1216);
    assert_eq!(sk_bytes.len(), 2432);
    assert_eq!(ct_bytes.len(), 1120);
    assert_eq!(expected_key.len(), 32);

    let pk = HybridPublicKey::from_bytes(&pk_bytes).unwrap();
    let sk = HybridSecretKey::from_bytes(&sk_bytes).unwrap();
    let kp = HybridKeyPair::from_secret_and_public_bytes(&sk_bytes, &pk_bytes).unwrap();

    let dec_key = hybrid_decapsulate(&sk, &pk, &ct_bytes).unwrap();
    assert_eq!(dec_key.as_bytes(), expected_key.as_slice());

    let loaded =
        load_any_private_key_from_pem_string(ERHK_PEM, Some("pre-migration-fixture-pass")).unwrap();
    let loaded_hybrid = match loaded {
        era_crypto::EitherKeyPair::Hybrid(h) => h,
        era_crypto::EitherKeyPair::Legacy(_) => panic!("expected hybrid keypair"),
    };
    assert_eq!(loaded_hybrid.public_key_bytes(), pk_bytes);
    assert_eq!(
        loaded_hybrid.secret_key_bytes().as_slice(),
        sk_bytes.as_slice()
    );

    let loaded_sk = HybridSecretKey::from_bytes(&loaded_hybrid.secret_key_bytes()).unwrap();
    let dec_key_pem = hybrid_decapsulate(&loaded_sk, &pk, &ct_bytes).unwrap();
    assert_eq!(dec_key_pem.as_bytes(), expected_key.as_slice());

    let cert = kp.certificate();
    let (slot_params, slot_ct) =
        HybridKeyPair::encapsulate_for(&cert, b"interop-mk-32bytes-padded-000001").unwrap();
    let unwrapped = loaded_hybrid.decapsulate(&slot_params, &slot_ct).unwrap();
    assert_eq!(unwrapped.as_slice(), b"interop-mk-32bytes-padded-000001");
}

#[test]
fn hybrid_keypair_from_secret_and_public_rejects_corrupted_h_ek() {
    let kp = HybridKeyPair::generate();
    let pk_bytes = kp.public_key_bytes();
    let mut sk_bytes = kp.secret_key_bytes();
    // Flip first byte of embedded H(ek) inside 2400B ML-KEM-768 decapsulation key (offset 32 + 2336).
    sk_bytes[32 + 2336] ^= 0x01;

    let err = HybridKeyPair::from_secret_and_public_bytes(&sk_bytes, &pk_bytes)
        .expect_err("corrupted H(ek) inside secret key must be rejected");
    assert!(
        matches!(err, EraError::InvalidKey(_)),
        "expected InvalidKey, got: {err:?}"
    );
}
