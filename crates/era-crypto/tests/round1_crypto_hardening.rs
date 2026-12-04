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
