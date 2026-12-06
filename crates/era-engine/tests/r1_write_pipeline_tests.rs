use bytes::Bytes;
use era_common::{ArchiveConfig, ArchiveId, CompressionAlgorithm, EncryptedMacroBlock, EraError};
use era_crypto::hybrid_certificate::HybridKeyPair;
use era_crypto::Nonce;
use era_crypto::{AeadContext, KdfParams, KeySession, Salt, XChaCha20Poly1305Context};
use era_engine::{
    ArchiveReader, ArchiveWriter, AuthMode, Checkpoint, CheckpointManager, ExtractOptions,
    GenericArchiveWriterBuilder, RecoveryOptions, RecoveryStrategy,
};
use era_index::IndexReader;
use era_packing::SessionBlockBuilder;
use era_storage::{LocalStorageBackend, MemoryStorageBackend};
use era_volume::{
    AccessPolicy, EncryptedVolumeKey, KeyWrapAlgorithm, RecipientSlot, RecipientType, SuperHeader,
    VolumeReader, VolumeWriter,
};
use std::collections::HashMap;
use std::fs;
use tempfile::TempDir;

fn fast_config() -> ArchiveConfig {
    let mut cfg = ArchiveConfig {
        erasure: None,
        ..Default::default()
    };
    cfg.encryption.kdf_memory_cost = 1024;
    cfg.encryption.kdf_time_cost = 1;
    cfg.compression.algorithm = CompressionAlgorithm::None;
    cfg
}

#[tokio::test]
async fn r1_09_new_ew_01_threshold_rejects_unsupported_and_mixed_auth_modes() {
    let temp = TempDir::new().unwrap();
    let legacy_kp = era_crypto::certificate::EraKeyPair::generate().unwrap();
    let hybrid_kp = HybridKeyPair::generate();

    let cert_res = ArchiveWriter::builder(temp.path().join("thresh_cert.era"))
        .config(fast_config())
        .enable_erasure(false)
        .certificate(legacy_kp.certificate())
        .access_policy(AccessPolicy::Threshold(2))
        .build()
        .await;
    assert!(
        matches!(cert_res, Err(EraError::InvalidConfig(_))),
        "Threshold with legacy Certificate auth must be rejected with InvalidConfig"
    );

    let hybrid_res = ArchiveWriter::builder(temp.path().join("thresh_hybrid.era"))
        .config(fast_config())
        .enable_erasure(false)
        .auth_mode(AuthMode::Hybrid {
            password: zeroize::Zeroizing::new("secret-1".into()),
            certificate: legacy_kp.certificate(),
        })
        .add_password("secret-2")
        .access_policy(AccessPolicy::Threshold(2))
        .build()
        .await;
    assert!(
        matches!(hybrid_res, Err(EraError::InvalidConfig(_))),
        "Threshold with AuthMode::Hybrid must be rejected cleanly"
    );

    let pq_mixed_archive = temp.path().join("thresh_pq_mixed.era");
    let input_file = temp.path().join("mixed.txt");
    fs::write(&input_file, b"r1 mixed pq threshold").unwrap();

    let mut writer = ArchiveWriter::builder(&pq_mixed_archive)
        .config(fast_config())
        .enable_erasure(false)
        .auth_mode(AuthMode::HybridKemWithPassword {
            password: zeroize::Zeroizing::new("secret-1".into()),
            certificate: hybrid_kp.certificate(),
        })
        .access_policy(AccessPolicy::Threshold(2))
        .build()
        .await
        .expect("Threshold(2) with HybridKemWithPassword must succeed");
    writer.add_file(&input_file).await.unwrap();
    writer.finalize().await.unwrap();

    let cert_only_err = match ArchiveReader::open_with_providers(
        &pq_mixed_archive,
        vec![Box::new(era_engine::auth::HybridCertificateProvider::new(
            hybrid_kp.clone(),
        ))],
    )
    .await
    {
        Err(e) => e,
        Ok(_) => panic!("hybrid cert alone must not unlock 2-of-2 mixed threshold"),
    };
    assert!(
        matches!(
            cert_only_err,
            EraError::ThresholdNotMet {
                required: 2,
                provided: 1
            }
        ),
        "expected ThresholdNotMet(2, 1), got: {cert_only_err:?}"
    );

    let pw_only_err = match ArchiveReader::open_with_providers(
        &pq_mixed_archive,
        vec![Box::new(era_engine::auth::PasswordProvider::new(
            "secret-1".to_string(),
        ))],
    )
    .await
    {
        Err(e) => e,
        Ok(_) => panic!("password alone must not unlock 2-of-2 mixed threshold"),
    };
    assert!(
        matches!(
            pw_only_err,
            EraError::ThresholdNotMet {
                required: 2,
                provided: 1
            }
        ),
        "expected ThresholdNotMet(2, 1), got: {pw_only_err:?}"
    );

    let out_dir = temp.path().join("mixed_out");
    let mut reader = ArchiveReader::open_with_providers(
        &pq_mixed_archive,
        vec![
            Box::new(era_engine::auth::HybridCertificateProvider::new(hybrid_kp)),
            Box::new(era_engine::auth::PasswordProvider::new(
                "secret-1".to_string(),
            )),
        ],
    )
    .await
    .expect("hybrid cert + password must unlock 2-of-2 mixed threshold");
    reader.load_catalog().await.unwrap();
    reader
        .extract_all(&ExtractOptions::new(&out_dir))
        .await
        .unwrap();
    assert_eq!(
        fs::read(out_dir.join("mixed.txt")).unwrap(),
        b"r1 mixed pq threshold"
    );
}

#[tokio::test]
async fn r1_09_new_ew_02_validates_config_threshold_u8_bounds_and_additional_passwords() {
    let temp = TempDir::new().unwrap();

    // Invalid compression level must be rejected via full ArchiveConfig::validate()
    let mut bad_cfg = fast_config();
    bad_cfg.compression.algorithm = CompressionAlgorithm::Zstd;
    bad_cfg.compression.level = 99;
    let cfg_res = ArchiveWriter::builder(temp.path().join("bad_cfg.era"))
        .config(bad_cfg)
        .password("pw")
        .enable_erasure(false)
        .build()
        .await;
    assert!(
        matches!(cfg_res, Err(EraError::InvalidConfig(_))),
        "Invalid ArchiveConfig must be rejected at ArchiveWriterBuilder::build()"
    );

    // 258 total passwords must fail via u8::try_from rather than truncating `258 as u8 == 2`
    let mut builder = ArchiveWriter::builder(temp.path().join("too_many_shares.era"))
        .config(fast_config())
        .password("share-0")
        .enable_erasure(false)
        .access_policy(AccessPolicy::Threshold(2));
    for idx in 1..258 {
        builder = builder.add_password(format!("share-{idx}"));
    }
    let share_overflow_res = builder.build().await;
    assert!(
        matches!(share_overflow_res, Err(EraError::InvalidConfig(_))),
        "258 passwords must not wrap around as u8 to 2 shares"
    );

    // Whitespace-only additional password in threshold mode must be rejected
    let ws_res = ArchiveWriter::builder(temp.path().join("ws_additional.era"))
        .config(fast_config())
        .password("valid-first-pw")
        .add_password("   \t ")
        .enable_erasure(false)
        .access_policy(AccessPolicy::Threshold(2))
        .build()
        .await;
    assert!(
        matches!(ws_res, Err(EraError::InvalidConfig(_))),
        "Whitespace-only additional password must be rejected"
    );
}

#[tokio::test]
async fn r1_09_r3_015_create_mode_resume_reuses_keys_and_preserves_committed_blocks() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("resumable.era");
    let password = "create-resume-password";
    let cfg = fast_config();

    // Build an interrupted unfinalized volume containing block_id 0 ("file1.bin") + durable checkpoint (block_id 1).
    let file1_bytes = b"pre-interrupt payload preserved on resume";
    let file1_hash = era_crypto::hash(file1_bytes);
    let archive_id = ArchiveId::new();
    let archive_id_bytes = *archive_id.0.as_bytes();
    let salt = Salt::generate();
    let nonce_context = *salt.as_bytes();
    let kdf = KdfParams {
        memory_cost: cfg.encryption.kdf_memory_cost,
        time_cost: cfg.encryption.kdf_time_cost,
        parallelism: 4,
    };

    let mut mk = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut mk);
    let kek = era_crypto::derive_key(password.as_bytes(), &salt, &kdf).unwrap();
    let wrap_ctx = XChaCha20Poly1305Context::from_derived_key(&kek).unwrap();
    let wrap_nonce = Nonce::generate();
    let wrapped_mk = wrap_ctx
        .encrypt(
            wrap_nonce.as_bytes(),
            era_engine::auth::MK_WRAP_AAD_DOMAIN,
            &mk,
        )
        .unwrap();
    let mut slot_ct = wrap_nonce.as_bytes().to_vec();
    slot_ct.extend_from_slice(&wrapped_mk);
    let slot_params = era_engine::auth::PasswordSlotParams {
        salt: *salt.as_bytes(),
        kdf_memory_cost: kdf.memory_cost,
        kdf_time_cost: kdf.time_cost,
        kdf_parallelism: kdf.parallelism,
    };
    let slot = RecipientSlot::new(
        RecipientType::Argon2idPassword,
        None,
        rkyv::to_bytes::<rkyv::rancor::Error>(&slot_params)
            .unwrap()
            .to_vec(),
        slot_ct,
    );
    let session = KeySession::from_master_key(&mk).unwrap();
    let (vk, wrapped_vk) = session.generate_and_wrap_volume_key().unwrap();
    let mut header = SuperHeader::new(
        archive_id,
        vec![slot],
        cfg.clone(),
        nonce_context,
        EncryptedVolumeKey::new(
            KeyWrapAlgorithm::XChaCha20Poly1305,
            wrapped_vk.nonce,
            wrapped_vk.ciphertext,
        ),
        AccessPolicy::AnyOfN,
    )
    .unwrap();
    header.set_total_volumes(1);
    let epoch_id = header.epoch_id();

    let backend = LocalStorageBackend::new(temp.path());
    let mut vol_writer = VolumeWriter::create(&backend, "resumable.era".as_ref(), header)
        .await
        .unwrap();

    let builder = SessionBlockBuilder::new(
        &session,
        &vk,
        nonce_context,
        archive_id_bytes,
        epoch_id,
        0,
        Box::new(era_codec::NoCompressor),
    )
    .with_starting_block_id(0);
    let data_block: EncryptedMacroBlock = builder
        .pack_chunks(vec![era_common::UniqueChunk::new(
            Bytes::from_static(file1_bytes),
            file1_hash,
        )])
        .unwrap();
    let loc0 = vol_writer
        .write_canonical_block(&data_block, era_common::BlockType::Data)
        .await
        .unwrap();

    let mut written_chunks = HashMap::new();
    written_chunks.insert(file1_hash, loc0.clone());
    let mut mgr = CheckpointManager::load_or_create(&archive_path).unwrap();
    *mgr.checkpoint_mut() = Checkpoint::new(
        0,
        vol_writer.current_size(),
        file1_bytes.len() as u64,
        1,
        1,
        written_chunks,
    );
    mgr.mark_file_completed("file1.bin").unwrap();
    mgr.commit_to_volume(
        &mut vol_writer,
        &session,
        &vk,
        nonce_context,
        archive_id_bytes,
        epoch_id,
        1,
    )
    .await
    .unwrap();
    drop(vol_writer);

    // Resume in create mode with the original password.
    let mut resumed = ArchiveWriter::builder(&archive_path)
        .password(password)
        .config(cfg)
        .enable_erasure(false)
        .enable_cdc(false)
        .enable_small_file_packing(false)
        .recovery_options(RecoveryOptions::resume())
        .build()
        .await
        .expect("resuming an interrupted checkpointed archive must succeed");
    assert_eq!(
        resumed.archive_id(),
        archive_id,
        "Resumed archive writer must reuse the original ArchiveId/MK/VK instead of generating fresh keys"
    );

    resumed.add_bytes("file1.bin", file1_bytes).await.unwrap();
    resumed
        .add_bytes("file2.bin", b"post-resume new payload")
        .await
        .unwrap();
    resumed.finalize().await.unwrap();

    let out_dir = temp.path().join("extracted");
    let mut reader = ArchiveReader::open(&archive_path, password).await.unwrap();
    let verify = reader.verify().await.unwrap();
    assert!(verify.is_healthy(), "{:?}", verify);
    reader
        .extract_all(&ExtractOptions::new(&out_dir))
        .await
        .unwrap();
    assert_eq!(fs::read(out_dir.join("file1.bin")).unwrap(), file1_bytes);
    assert_eq!(
        fs::read(out_dir.join("file2.bin")).unwrap(),
        b"post-resume new payload"
    );
}

#[tokio::test]
async fn r1_09_r3_015_create_mode_resume_rejects_already_finalized_archive() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("finalized.era");
    let mut writer = ArchiveWriter::builder(&archive_path)
        .password("final-pw")
        .config(fast_config())
        .enable_erasure(false)
        .enable_checkpoint(true)
        .build()
        .await
        .unwrap();
    writer
        .add_bytes("hello.txt", b"hello finalized")
        .await
        .unwrap();
    writer.finalize().await.unwrap();
    let before_bytes = fs::read(&archive_path).unwrap();

    let err = match ArchiveWriter::builder(&archive_path)
        .password("final-pw")
        .config(fast_config())
        .enable_erasure(false)
        .recovery_options(RecoveryOptions {
            strategy: RecoveryStrategy::Resume,
            ..Default::default()
        })
        .build()
        .await
    {
        Ok(_) => panic!("create-mode Resume must reject an already-finalized archive"),
        Err(e) => e,
    };
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("finalized") || msg.contains("append"),
        "expected finalized/append guidance in error, got: {err}"
    );
    assert_eq!(
        fs::read(&archive_path).unwrap(),
        before_bytes,
        "Rejected create-mode Resume must not truncate or mutate finalized archive"
    );
}

#[tokio::test]
async fn r1_09_new_ew_07_add_bytes_rejects_traversal_and_internal_paths() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("paths.era");
    let mut writer = ArchiveWriter::builder(&archive_path)
        .password("pw")
        .config(fast_config())
        .enable_erasure(false)
        .build()
        .await
        .unwrap();

    for bad in ["../escape.txt", "/abs/path.txt", ".era/meta/forged", ""] {
        let res = writer.add_bytes(bad, b"data").await;
        assert!(
            matches!(res, Err(EraError::InvalidConfig(_))),
            "ArchiveWriter::add_bytes({bad:?}) must be rejected, got {res:?}"
        );
    }

    let backend = MemoryStorageBackend::new();
    let mut gwriter = GenericArchiveWriterBuilder::new(backend, "g.era")
        .password("pw")
        .config(fast_config())
        .build()
        .await
        .unwrap();
    for bad in ["../escape.txt", "/abs/path.txt", ".era/meta/forged", ""] {
        let res = gwriter.add_bytes(bad, b"data").await;
        assert!(
            matches!(res, Err(EraError::InvalidConfig(_))),
            "GenericArchiveWriter::add_bytes({bad:?}) must be rejected, got {res:?}"
        );
    }
}

#[tokio::test]
async fn r1_09_r3_015_start_fresh_clears_stale_siblings_and_abort_preserves_archive() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("lifecycle.era");
    let cfg = fast_config();

    let mut initial = ArchiveWriter::builder(&archive_path)
        .password("pw")
        .config(cfg.clone())
        .enable_erasure(false)
        .enable_checkpoint(true)
        .build()
        .await
        .unwrap();
    initial.add_bytes("a.txt", b"initial").await.unwrap();
    initial.finalize().await.unwrap();
    let before = fs::read(&archive_path).unwrap();

    // Abort must fail cleanly without touching archive on disk.
    let abort_err = ArchiveWriter::builder(&archive_path)
        .password("pw")
        .config(cfg.clone())
        .enable_erasure(false)
        .recovery_options(RecoveryOptions {
            strategy: RecoveryStrategy::Abort,
            ..Default::default()
        })
        .build()
        .await;
    assert!(matches!(abort_err, Err(EraError::CheckpointError(_))));
    assert_eq!(fs::read(&archive_path).unwrap(), before);

    // Plant a synthetic stale sibling matching archive_id so StartFresh proves cleanup.
    let backend = LocalStorageBackend::new(temp.path());
    let vol0 = VolumeReader::open(&backend, "lifecycle.era".as_ref())
        .await
        .unwrap();
    let mut stale_hdr = vol0.header().clone();
    stale_hdr.set_volume_sequence(1);
    stale_hdr.set_total_volumes(2);
    let stale_sib = era_volume::volume_path(&archive_path, 1);
    let stale_sib_name = stale_sib.file_name().unwrap().to_str().unwrap();
    let w1 = VolumeWriter::create(&backend, stale_sib_name.as_ref(), stale_hdr)
        .await
        .unwrap();
    w1.finalize().await.unwrap();
    assert!(stale_sib.exists());

    let mut fresh = ArchiveWriter::builder(&archive_path)
        .password("pw")
        .config(cfg)
        .enable_erasure(false)
        .recovery_options(RecoveryOptions::start_fresh())
        .build()
        .await
        .unwrap();
    assert!(
        !stale_sib.exists(),
        "StartFresh must remove stale same-archive siblings"
    );
    fresh.add_bytes("b.txt", b"recreated").await.unwrap();
    fresh.finalize().await.unwrap();

    let out = temp.path().join("out");
    let mut reader = ArchiveReader::open(&archive_path, "pw").await.unwrap();
    reader
        .extract_all(&ExtractOptions::new(&out))
        .await
        .unwrap();
    assert_eq!(fs::read(out.join("b.txt")).unwrap(), b"recreated");
    assert!(!out.join("a.txt").exists());
}

#[tokio::test]
async fn r1_09_new_ew_09_manifest_index_commitment_uses_canonical_offset_normalized_bytes() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("commit_norm.era");
    let mut writer = ArchiveWriter::builder(&archive_path)
        .password("pw")
        .config(fast_config())
        .enable_erasure(false)
        .volume_count(2)
        .build()
        .await
        .unwrap();
    writer
        .add_bytes("item1.bin", &vec![0x5Au8; 64 * 1024])
        .await
        .unwrap();
    writer
        .add_bytes("item2.bin", &vec![0xA5u8; 64 * 1024])
        .await
        .unwrap();
    writer.finalize().await.unwrap();

    let mut reader = ArchiveReader::open(&archive_path, "pw").await.unwrap();
    reader.preflight_metadata_recovery().await.unwrap();
    let manifest = reader.manifest().unwrap().clone();

    let backend = LocalStorageBackend::new(temp.path());
    let vol0_path = era_volume::volume_path(&archive_path, 0);
    let vol1_path = era_volume::volume_path(&archive_path, 1);
    let vol0_name = vol0_path.file_name().unwrap();
    let vol1_name = vol1_path.file_name().unwrap();
    let vol0 = VolumeReader::open(&backend, vol0_name.as_ref())
        .await
        .unwrap();
    let vol1 = VolumeReader::open(&backend, vol1_name.as_ref())
        .await
        .unwrap();
    IndexReader::recover_from_volume_with_commitment(
        &vol0,
        reader.session(),
        reader.volume_key(),
        *vol0.header().salt(),
        None,
        Some(&manifest.index_commitment),
    )
    .await
    .expect("manifest.index_commitment must verify against canonical MetaIndex on volume 0");
    IndexReader::recover_from_volume_with_commitment(
        &vol1,
        reader.session(),
        reader.volume_key(),
        *vol1.header().salt(),
        None,
        Some(&manifest.index_commitment),
    )
    .await
    .expect("manifest.index_commitment must verify against canonical MetaIndex on volume 1");

    let mismatch = IndexReader::recover_from_volume_with_commitment(
        &vol1,
        reader.session(),
        reader.volume_key(),
        *vol1.header().salt(),
        None,
        Some(&[0xEEu8; 32]),
    )
    .await;
    assert!(
        mismatch.is_err(),
        "tampered index_commitment must be rejected"
    );
}
