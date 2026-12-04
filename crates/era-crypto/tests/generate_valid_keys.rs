use era_crypto::certificate::EraKeyPair;
use era_crypto::hybrid_certificate::HybridKeyPair;
use era_crypto::pem_support::{
    export_hybrid_private_key_as_pem, export_hybrid_public_key_as_pem, export_private_key_as_pem,
    export_public_key_as_pem, load_hybrid_private_key_from_pem, load_hybrid_public_key_from_pem,
    load_private_key_from_pem, load_public_key_from_pem,
};
use std::fs;
use tempfile::TempDir;

#[test]
fn generate_valid_keys() {
    let temp_dir = TempDir::new().expect("create TempDir");
    let keypair = EraKeyPair::generate().expect("Failed to generate");
    let cert = keypair.certificate();

    let public_pem = export_public_key_as_pem(&cert).expect("Export public");
    let private_pem = export_private_key_as_pem(&keypair).expect("Export private");

    let pub_path = temp_dir.path().join("public_new.pem");
    let priv_path = temp_dir.path().join("private_new.pem");
    fs::write(&pub_path, &public_pem).expect("Write public");
    fs::write(&priv_path, private_pem.as_bytes()).expect("Write private");

    let loaded_cert = load_public_key_from_pem(&pub_path).expect("Reload public PEM");
    let loaded_keypair = load_private_key_from_pem(&priv_path, None).expect("Reload private PEM");
    assert_eq!(loaded_cert.public_key(), cert.public_key());
    assert_eq!(loaded_keypair.certificate().public_key(), cert.public_key());

    let secret = [0x42u8; 32];
    let enc = EraKeyPair::encapsulate_for(&loaded_cert, &secret).expect("Encapsulate");
    let dec = loaded_keypair.decapsulate(&enc).expect("Decapsulate");
    assert_eq!(dec.as_bytes(), &secret);
}

#[test]
fn generate_valid_hybrid_keys() {
    let temp_dir = TempDir::new().expect("create TempDir");
    let keypair = HybridKeyPair::generate();
    let cert = keypair.certificate();

    let public_pem = export_hybrid_public_key_as_pem(&cert).expect("Export hybrid public");
    let private_pem = export_hybrid_private_key_as_pem(&keypair).expect("Export hybrid private");

    let pub_path = temp_dir.path().join("hybrid_public.pem");
    let priv_path = temp_dir.path().join("hybrid_private.pem");
    fs::write(&pub_path, &public_pem).expect("Write hybrid public");
    fs::write(&priv_path, private_pem.as_bytes()).expect("Write hybrid private");

    let loaded_cert = load_hybrid_public_key_from_pem(&pub_path).expect("Reload hybrid public PEM");
    let loaded_keypair =
        load_hybrid_private_key_from_pem(&priv_path).expect("Reload hybrid private PEM");
    assert_eq!(loaded_cert.to_bytes(), cert.to_bytes());
    assert_eq!(loaded_keypair.certificate().to_bytes(), cert.to_bytes());

    let secret = [0xA5u8; 32];
    let (params, ct) = HybridKeyPair::encapsulate_for(&loaded_cert, &secret).expect("Encapsulate");
    let dec = loaded_keypair
        .decapsulate(&params, &ct)
        .expect("Decapsulate");
    assert_eq!(dec.as_slice(), &secret);
}
