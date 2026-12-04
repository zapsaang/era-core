use bytes::Bytes;
use era_common::{
    ArchiveConfig, ArchiveId, ArchiveManifest, BlockHeader, BlockId, BlockType, ChunkHash,
    CompressionAlgorithm, EraError, ErasureCodeConfig, VolumeId,
};
use era_crypto::{
    compute_catalog_commitment, AeadContext, KeySession, Nonce, Salt, XChaCha20Poly1305Context,
};
use era_engine::{
    auth::{PasswordSlotParams, MK_WRAP_AAD_DOMAIN},
    repair_archive, ArchiveHealthStatus, ArchiveReader, ArchiveWriter, RepairOptions,
};
use era_index::{IndexBuilder, IndexEntry};
use era_ingest::Catalog;
use era_packing::SessionBlockBuilder;
use era_storage::LocalStorageBackend;
use era_volume::{
    AccessPolicy, EncryptedVolumeKey, Footer, KeyWrapAlgorithm, RecipientSlot, RecipientType,
    SuperHeader, VolumeReader, VolumeWriter, FOOTER_SIZE, HEADER_SIZE,
};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use tempfile::TempDir;

const PASSWORD: &str = "r4-step8-manifest-index-pw";

fn fast_non_ec_config() -> ArchiveConfig {
    let mut cfg = ArchiveConfig {
        erasure: None,
        ..Default::default()
    };
    cfg.encryption.kdf_memory_cost = 1024;
    cfg.encryption.kdf_time_cost = 1;
    cfg.compression.algorithm = CompressionAlgorithm::None;
    cfg
}

fn fast_ec_config(data_shards: u8, parity_shards: u8) -> ArchiveConfig {
    let mut cfg = fast_non_ec_config();
    cfg.erasure = Some(ErasureCodeConfig::new(data_shards, parity_shards));
    cfg
}

fn overwrite_both_footers(path: &Path, footer: &Footer) {
    let bytes = footer.to_bytes().unwrap();
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let len = f.metadata().unwrap().len();
    f.seek(SeekFrom::Start(HEADER_SIZE as u64)).unwrap();
    f.write_all(&bytes).unwrap();
    f.seek(SeekFrom::Start(len - FOOTER_SIZE as u64)).unwrap();
    f.write_all(&bytes).unwrap();
    f.sync_all().unwrap();
}

fn corrupt_payload_byte(path: &Path, block_offset: u64) {
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let payload_off = block_offset + BlockHeader::SIZE as u64;
    f.seek(SeekFrom::Start(payload_off)).unwrap();
    let mut byte = [0u8; 1];
    f.read_exact(&mut byte).unwrap();
    f.seek(SeekFrom::Start(payload_off)).unwrap();
    f.write_all(&[byte[0] ^ 0xFF]).unwrap();
    f.sync_all().unwrap();
}

#[tokio::test]
async fn r4_c01_zeroing_footer_manifest_offset_fails_closed() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r4_c01_stripped_manifest.era");

    let mut writer = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(fast_non_ec_config())
        .enable_erasure(false)
        .build()
        .await
        .unwrap();
    writer
        .add_bytes("secret.txt", b"authenticated v8.2 archive payload")
        .await
        .unwrap();
    writer.finalize().await.unwrap();

    let backend = LocalStorageBackend::new(temp.path());
    let vol = VolumeReader::open(&backend, Path::new("r4_c01_stripped_manifest.era"))
        .await
        .unwrap();
    let orig = vol.footer().unwrap().clone();
    assert!(orig.has_manifest());
    drop(vol);

    // Strip manifest pointers and recompute the unkeyed BLAKE3 footer checksum.
    let mut stripped = Footer::builder(
        orig.data_end_offset(),
        orig.block_count(),
        orig.sequence_number(),
    )
    .catalog(
        orig.catalog_offset(),
        orig.catalog_size(),
        orig.catalog_block_id(),
    )
    .checkpoint(
        orig.last_checkpoint_offset(),
        orig.last_checkpoint_block_id(),
    )
    .index(
        orig.index_offset(),
        orig.index_size(),
        orig.index_block_id(),
    )
    .backup_header(orig.backup_header_offset())
    .build();
    overwrite_both_footers(&archive_path, &stripped);
    let _ = &mut stripped;

    let res = ArchiveReader::open(&archive_path, PASSWORD).await;
    assert!(
        matches!(res, Err(EraError::IntegrityError(_))),
        "R4-C01: zeroing manifest_offset in footer of finalized v8.2 archive must fail closed, got {:?}",
        res.err()
    );
}

#[tokio::test]
async fn r4_h08_plan_index_repairs_rejects_zero_manifest_and_shifted_offsets() {
    // Subcase A: target footer keeps manifest_block_id matching source while setting manifest_offset = 0.
    {
        let temp = TempDir::new().unwrap();
        let archive_path = temp.path().join("r4_h08_zero_manifest.era");
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(fast_non_ec_config())
            .enable_erasure(false)
            .volume_count(2)
            .build()
            .await
            .unwrap();
        writer
            .add_bytes("data.bin", b"volume repair test")
            .await
            .unwrap();
        writer.finalize().await.unwrap();

        let vol1_path = era_volume::volume_path(&archive_path, 1);
        let backend = LocalStorageBackend::new(temp.path());
        let vol1_name = Path::new(vol1_path.file_name().unwrap());
        let vol1 = VolumeReader::open(&backend, vol1_name).await.unwrap();
        let orig = vol1.footer().unwrap().clone();
        drop(vol1);

        corrupt_payload_byte(&vol1_path, orig.index_offset());
        let tampered_footer = Footer::builder(
            orig.data_end_offset(),
            orig.block_count(),
            orig.sequence_number(),
        )
        .catalog(
            orig.catalog_offset(),
            orig.catalog_size(),
            orig.catalog_block_id(),
        )
        .checkpoint(
            orig.last_checkpoint_offset(),
            orig.last_checkpoint_block_id(),
        )
        .manifest(0, orig.manifest_block_id())
        .index(
            orig.index_offset(),
            orig.index_size(),
            orig.index_block_id(),
        )
        .backup_header(orig.backup_header_offset())
        .build();
        overwrite_both_footers(&vol1_path, &tampered_footer);

        let res = repair_archive(&archive_path, PASSWORD, RepairOptions::default()).await;
        assert!(
            matches!(res, Err(EraError::IntegrityError(_))),
            "R4-H08: repair must reject target footer with zero manifest_offset, got {:?}",
            res
        );
    }
}

#[tokio::test]
async fn r4_h08_plan_index_repairs_rejects_shifted_offsets() {
    // Subcase B: attacker relocates valid encrypted Manifest block back by 64 bytes and shifts both
    // index_offset and manifest_offset back by 64 bytes (preserving index_end == manifest_offset so
    // unpatched plan_index_repairs accepts it and re-encrypts IndexManifest with reused nonce).
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r4_h08_shifted_offsets.era");
    let mut writer = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(fast_non_ec_config())
        .enable_erasure(false)
        .volume_count(2)
        .build()
        .await
        .unwrap();
    writer
        .add_bytes("data.bin", b"volume repair nonce shift test")
        .await
        .unwrap();
    writer.finalize().await.unwrap();

    let vol1_path = era_volume::volume_path(&archive_path, 1);
    let backend = LocalStorageBackend::new(temp.path());
    let vol1_name = Path::new(vol1_path.file_name().unwrap());
    let vol1 = VolumeReader::open(&backend, vol1_name).await.unwrap();
    let orig = vol1.footer().unwrap().clone();
    drop(vol1);

    // Relocate the encrypted Manifest block back by 64 bytes so load_manifest() still succeeds,
    // then corrupt IndexManifest so plan_index_repairs runs on Vol 1.
    let raw = fs::read(&vol1_path).unwrap();
    let manifest_start = usize::try_from(orig.manifest_offset()).unwrap();
    let manifest_end = usize::try_from(orig.backup_header_offset()).unwrap();
    let manifest_block_bytes = raw[manifest_start..manifest_end].to_vec();
    let shifted_manifest = orig.manifest_offset() - 64;
    let shifted_index = orig.index_offset() - 64;

    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&vol1_path)
            .unwrap();
        f.seek(SeekFrom::Start(shifted_manifest)).unwrap();
        f.write_all(&manifest_block_bytes).unwrap();
        f.sync_all().unwrap();
    }
    corrupt_payload_byte(&vol1_path, shifted_index);

    let tampered_footer = Footer::builder(
        orig.data_end_offset(),
        orig.block_count(),
        orig.sequence_number(),
    )
    .catalog(
        orig.catalog_offset(),
        orig.catalog_size(),
        orig.catalog_block_id(),
    )
    .checkpoint(
        orig.last_checkpoint_offset(),
        orig.last_checkpoint_block_id(),
    )
    .manifest(shifted_manifest, orig.manifest_block_id())
    .index(shifted_index, orig.index_size(), orig.index_block_id())
    .backup_header(orig.backup_header_offset())
    .build();
    overwrite_both_footers(&vol1_path, &tampered_footer);

    let res = repair_archive(&archive_path, PASSWORD, RepairOptions::default()).await;
    assert!(
        matches!(res, Err(EraError::IntegrityError(_))),
        "R4-H08: repair must reject shifted index_offset/manifest_offset, got {:?}",
        res
    );
}

#[tokio::test]
async fn r4_h08_plan_index_repairs_rejects_backup_catalog_overlap() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r4_h08_ec_backup_cat.era");
    let mut writer = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(fast_ec_config(1, 1))
        .volume_count(2)
        .build()
        .await
        .unwrap();
    // Add enough distinct files so EC catalog (+ backup catalog) is larger than the index span.
    for i in 0..40u32 {
        writer
            .add_bytes(
                &format!("dir/subdir/long_entry_name_{i:03}.bin"),
                b"ec archive with backup catalog copy",
            )
            .await
            .unwrap();
    }
    writer.finalize().await.unwrap();

    let vol1_path = era_volume::volume_path(&archive_path, 1);
    let backend = LocalStorageBackend::new(temp.path());
    let vol1_name = Path::new(vol1_path.file_name().unwrap());
    let vol1 = VolumeReader::open(&backend, vol1_name).await.unwrap();
    let orig = vol1.footer().unwrap().clone();
    drop(vol1);

    // Move index_offset so target_index_start >= primary_catalog_end yet INSIDE the backup
    // catalog block that follows the primary catalog, relocating the Manifest block with it.
    let backup_cat_offset =
        orig.catalog_offset() + BlockHeader::SIZE as u64 + u64::from(orig.catalog_size());
    let backup_cat_end =
        backup_cat_offset + BlockHeader::SIZE as u64 + u64::from(orig.catalog_size());
    let shifted_index = backup_cat_end - 16;
    let delta = orig.index_offset() - shifted_index;
    assert!(delta > 0 && shifted_index > backup_cat_offset);

    let raw = fs::read(&vol1_path).unwrap();
    let manifest_start = usize::try_from(orig.manifest_offset()).unwrap();
    let manifest_end = usize::try_from(orig.backup_header_offset()).unwrap();
    let manifest_block_bytes = raw[manifest_start..manifest_end].to_vec();
    let shifted_manifest = orig.manifest_offset() - delta;
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&vol1_path)
            .unwrap();
        f.seek(SeekFrom::Start(shifted_manifest)).unwrap();
        f.write_all(&manifest_block_bytes).unwrap();
        f.sync_all().unwrap();
    }
    corrupt_payload_byte(&vol1_path, shifted_index);

    let tampered_footer = Footer::builder(
        orig.data_end_offset(),
        orig.block_count(),
        orig.sequence_number(),
    )
    .catalog(
        orig.catalog_offset(),
        orig.catalog_size(),
        orig.catalog_block_id(),
    )
    .checkpoint(
        orig.last_checkpoint_offset(),
        orig.last_checkpoint_block_id(),
    )
    .manifest(shifted_manifest, orig.manifest_block_id())
    .index(shifted_index, orig.index_size(), orig.index_block_id())
    .backup_header(orig.backup_header_offset())
    .build();
    overwrite_both_footers(&vol1_path, &tampered_footer);

    let res = repair_archive(&archive_path, PASSWORD, RepairOptions::default()).await;
    assert!(
        matches!(res, Err(EraError::IntegrityError(_))),
        "R4-H08: repair must reject index_offset overlapping EC backup catalog, got {:?}",
        res
    );
}

#[tokio::test]
async fn r4_m24_zero_index_commitment_rejects_injected_index() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r4_m24_zero_commit.era");
    let cfg = fast_non_ec_config();
    let salt = Salt::generate();
    let kdf_params = era_crypto::KdfParams {
        memory_cost: cfg.encryption.kdf_memory_cost,
        time_cost: cfg.encryption.kdf_time_cost,
        parallelism: 4,
    };
    let mut mk = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut mk);
    let session = KeySession::from_master_key(&mk).unwrap();
    let kek = era_crypto::derive_key(PASSWORD.as_bytes(), &salt, &kdf_params).unwrap();
    let kek_ctx = XChaCha20Poly1305Context::from_derived_key(&kek).unwrap();
    let wrap_nonce = Nonce::generate();
    let encrypted_mk = kek_ctx
        .encrypt(wrap_nonce.as_bytes(), MK_WRAP_AAD_DOMAIN, &mk)
        .unwrap();
    let mut combined = wrap_nonce.as_bytes().to_vec();
    combined.extend_from_slice(&encrypted_mk);
    let p_params = PasswordSlotParams {
        salt: *salt.as_bytes(),
        kdf_memory_cost: kdf_params.memory_cost,
        kdf_time_cost: kdf_params.time_cost,
        kdf_parallelism: kdf_params.parallelism,
    };
    let recipient = RecipientSlot::new(
        RecipientType::Argon2idPassword,
        None,
        rkyv::to_bytes::<rkyv::rancor::Error>(&p_params)
            .unwrap()
            .to_vec(),
        combined,
    );
    let (vk, wrapped_vk) = session.generate_and_wrap_volume_key().unwrap();
    let evk = EncryptedVolumeKey::new(
        KeyWrapAlgorithm::XChaCha20Poly1305,
        wrapped_vk.nonce,
        wrapped_vk.ciphertext,
    );
    let archive_id = ArchiveId::new();
    let mut header = SuperHeader::new(
        archive_id,
        vec![recipient],
        cfg,
        *salt.as_bytes(),
        evk,
        AccessPolicy::AnyOfN,
    )
    .unwrap();
    header.set_volume_sequence(0);
    header.set_total_volumes(1);
    let header_digest = era_crypto::hash(&header.to_bytes().unwrap())
        .as_bytes()
        .to_owned();

    let backend = LocalStorageBackend::new(temp.path());
    let mut vw = VolumeWriter::create(
        &backend,
        Path::new(archive_path.file_name().unwrap()),
        header.clone(),
    )
    .await
    .unwrap();

    // Write valid empty Catalog (block_id = 0)
    let catalog = Catalog::new();
    let cat_raw = catalog.to_bytes().unwrap();
    let mut framed = Vec::with_capacity(12 + cat_raw.len());
    framed.extend_from_slice(&1u32.to_le_bytes());
    framed.extend_from_slice(&(cat_raw.len() as u64).to_le_bytes());
    framed.extend_from_slice(&cat_raw);
    let cat_hash = era_crypto::hash(&framed);
    let cat_chunk = era_common::UniqueChunk::new(Bytes::from(framed), cat_hash);
    let cat_builder = SessionBlockBuilder::new(
        &session,
        &vk,
        *salt.as_bytes(),
        *archive_id.0.as_bytes(),
        header.epoch_id(),
        0,
        Box::new(era_codec::ZstdCompressor::new(3)),
    );
    let cat_block = cat_builder
        .pack_single_with_type(cat_chunk, BlockType::Catalog)
        .unwrap();
    let cat_loc = vw
        .write_canonical_block(&cat_block, BlockType::Catalog)
        .await
        .unwrap();
    let committed_end = vw.current_size();

    // Write an attacker-forged encrypted IndexPage + IndexManifest using valid keys
    let mut idx_builder =
        IndexBuilder::new_default_with_context(*archive_id.0.as_bytes(), header.epoch_id())
            .unwrap();
    idx_builder
        .insert(
            IndexEntry::new(
                ChunkHash::from_bytes([0x77; 32]),
                VolumeId::new(),
                BlockId::new(999),
                0,
                1024,
            )
            .unwrap(),
        )
        .unwrap();
    let (_meta, index_loc) = idx_builder
        .finalize(&mut vw, &session, &vk, *salt.as_bytes())
        .await
        .unwrap();

    // Write an AUTHENTICATED ArchiveManifest whose index_commitment is [0u8; 32] (no index!).
    let manifest = ArchiveManifest::new(
        header.epoch_id(),
        1,
        committed_end,
        compute_catalog_commitment(&cat_raw),
        [0u8; 32],
        vec![committed_end],
    );
    let manifest_bytes = manifest
        .to_bytes_with_header_digests(0, &[header_digest])
        .unwrap();
    let manifest_block_id = BlockId::new(10);
    let mkey = session
        .derive_block_key(&vk, manifest_block_id.sequence(), salt.as_bytes())
        .unwrap()
        .to_derived_key()
        .unwrap();
    let m_nonce = Nonce::generate();
    let m_aad = era_crypto::build_aad(
        archive_id.0.as_bytes(),
        header.epoch_id(),
        BlockType::Manifest,
        0,
        manifest_block_id,
    );
    let m_aead = XChaCha20Poly1305Context::from_derived_key(&mkey).unwrap();
    let m_ct = m_aead
        .encrypt(m_nonce.as_bytes(), &m_aad, &manifest_bytes)
        .unwrap();
    let mut m_payload = m_nonce.as_bytes().to_vec();
    m_payload.extend_from_slice(&m_ct);
    let manifest_loc = vw
        .write_canonical_block(
            &era_common::EncryptedMacroBlock {
                block_id: manifest_block_id,
                data: Bytes::from(m_payload),
                original_size: manifest_bytes.len() as u32,
                compressed_size: manifest_bytes.len() as u32,
                chunk_count: 0,
            },
            BlockType::Manifest,
        )
        .await
        .unwrap();
    vw.set_manifest_info(
        manifest_loc.physical_offset,
        manifest_block_id.sequence() as u32,
    )
    .unwrap();

    // Point the unauthenticated footer to the forged index while manifest insists index_commitment == [0u8; 32].
    vw.finalize_with_catalog(
        cat_loc.physical_offset,
        cat_loc.encrypted_size,
        0,
        index_loc.physical_offset,
        index_loc.encrypted_size,
        index_loc.slot_index,
    )
    .await
    .unwrap();
    let _ = fs::metadata(&archive_path).unwrap();

    let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let err = reader.ensure_embedded_index_recovered().await;
    assert!(
        matches!(err, Err(EraError::IndexCommitmentMismatch)),
        "R4-M24: [0;32] index_commitment must reject attacker-injected embedded index, got {:?}",
        err
    );
}

#[tokio::test]
async fn r4_c01_partial_manifest_stripping_on_active_ec_volume_degrades_verify() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r4_c01_ec_partial_strip.era");
    let mut writer = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(fast_ec_config(1, 1))
        .volume_count(2)
        .build()
        .await
        .unwrap();
    writer
        .add_bytes("ec.txt", b"ec multi-volume manifest stripping detection")
        .await
        .unwrap();
    writer.finalize().await.unwrap();

    // Strip manifest pointers from Vol 1 only while Vol 0 still has an intact manifest.
    let vol1_path = era_volume::volume_path(&archive_path, 1);
    let backend = LocalStorageBackend::new(temp.path());
    let vol1_name = Path::new(vol1_path.file_name().unwrap());
    let vol1 = VolumeReader::open(&backend, vol1_name).await.unwrap();
    let orig = vol1.footer().unwrap().clone();
    assert!(orig.has_manifest());
    drop(vol1);

    let stripped_vol1 = Footer::builder(
        orig.data_end_offset(),
        orig.block_count(),
        orig.sequence_number(),
    )
    .catalog(
        orig.catalog_offset(),
        orig.catalog_size(),
        orig.catalog_block_id(),
    )
    .checkpoint(
        orig.last_checkpoint_offset(),
        orig.last_checkpoint_block_id(),
    )
    .index(
        orig.index_offset(),
        orig.index_size(),
        orig.index_block_id(),
    )
    .backup_header(orig.backup_header_offset())
    .build();
    overwrite_both_footers(&vol1_path, &stripped_vol1);

    let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let verify_stats = reader.verify().await.unwrap();
    assert!(
        matches!(
            verify_stats.archive_health,
            ArchiveHealthStatus::Degraded { .. }
        ),
        "partial manifest stripping on active volume 1 must degrade verify, got {:?}",
        verify_stats
    );
    assert!(
        verify_stats
            .warnings
            .iter()
            .any(|w| w.contains("manifest replica damaged")),
        "expected manifest replica damaged warning, got {:?}",
        verify_stats.warnings
    );
}
