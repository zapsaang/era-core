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

#[tokio::test]
async fn r5_c01_plan_index_repairs_rejects_forward_shifted_catalog_and_index_delta() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r5_c01_forward_shift.era");
    let mut writer = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(fast_non_ec_config())
        .enable_erasure(false)
        .volume_count(2)
        .build()
        .await
        .unwrap();
    writer
        .add_bytes("data.bin", b"forward shift nonce reuse check payload")
        .await
        .unwrap();
    writer.finalize().await.unwrap();

    let vol1_path = era_volume::volume_path(&archive_path, 1);
    let backend = LocalStorageBackend::new(temp.path());
    let vol1_name = Path::new(vol1_path.file_name().unwrap());
    let vol1 = VolumeReader::open(&backend, vol1_name).await.unwrap();
    let orig = vol1.footer().unwrap().clone();
    drop(vol1);

    // Attacker shifts Catalog..EOF forward by +64 bytes (leaving a 64-byte gap after committed_end).
    // Note: header digest is unchanged, Manifest decrypts cleanly, only offsets move +64,
    // which would trick unpatched plan_index_repairs into re-encrypting rebased IndexManifest under SAME (Key, Nonce)!
    const DELTA: u64 = 64;
    let raw = fs::read(&vol1_path).unwrap();
    let cat_start = usize::try_from(orig.catalog_offset()).unwrap();
    let data_end = usize::try_from(orig.data_end_offset()).unwrap();
    let metadata_slice = raw[cat_start..data_end].to_vec();

    let mut shifted_raw = raw[..cat_start].to_vec();
    shifted_raw.extend(std::iter::repeat_n(0u8, DELTA as usize));
    shifted_raw.extend_from_slice(&metadata_slice);

    let shifted_data_end = orig.data_end_offset() + DELTA;
    let shifted_footer =
        Footer::builder(shifted_data_end, orig.block_count(), orig.sequence_number())
            .catalog(
                orig.catalog_offset() + DELTA,
                orig.catalog_size(),
                orig.catalog_block_id(),
            )
            .checkpoint(
                orig.last_checkpoint_offset(),
                orig.last_checkpoint_block_id(),
            )
            .manifest(orig.manifest_offset() + DELTA, orig.manifest_block_id())
            .index(
                orig.index_offset() + DELTA,
                orig.index_size(),
                orig.index_block_id(),
            )
            .backup_header(0)
            .build();
    let footer_bytes = shifted_footer.to_bytes().unwrap();
    shifted_raw[HEADER_SIZE..HEADER_SIZE + FOOTER_SIZE].copy_from_slice(&footer_bytes);
    shifted_raw.extend_from_slice(&footer_bytes);
    fs::write(&vol1_path, &shifted_raw).unwrap();

    corrupt_payload_byte(&vol1_path, orig.index_offset() + DELTA);

    let res = repair_archive(&archive_path, PASSWORD, RepairOptions::default()).await;
    assert!(
        matches!(res, Err(EraError::IntegrityError(_))),
        "R5-C01: forward +64B shift must fail closed rather than reusing deterministic IndexManifest nonce, got {:?}",
        res
    );
}

#[tokio::test]
async fn r5_h05_tampered_footer_with_checkpoint_or_erased_ec_footers_fails_closed() {
    // Case A: strip metadata pointers, set block_count=0 and nonzero last_checkpoint_offset.
    {
        let temp = TempDir::new().unwrap();
        let archive_path = temp.path().join("r5_h05_ckpt_bypass.era");
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(fast_non_ec_config())
            .enable_erasure(false)
            .build()
            .await
            .unwrap();
        writer
            .add_bytes("a.bin", b"r5-h05 bypass payload")
            .await
            .unwrap();
        writer.finalize().await.unwrap();

        let backend = LocalStorageBackend::new(temp.path());
        let vol = VolumeReader::open(&backend, Path::new("r5_h05_ckpt_bypass.era"))
            .await
            .unwrap();
        let orig = vol.footer().unwrap().clone();
        drop(vol);

        let spoofed = Footer::builder(orig.data_end_offset(), 0, orig.sequence_number())
            .checkpoint(era_volume::DATA_REGION_START, 0)
            .build();
        overwrite_both_footers(&archive_path, &spoofed);

        let res = ArchiveReader::open(&archive_path, PASSWORD).await;
        assert!(
            matches!(res, Err(EraError::IntegrityError(_))),
            "R5-H05: tampered footer (block_count=0, ckpt!=0) must fail closed instead of leaving manifest=None, got {:?}",
            res.err()
        );
    }

    // Case B: erase both footers on an EC archive.
    {
        let temp = TempDir::new().unwrap();
        let archive_path = temp.path().join("r5_h05_erased_ec.era");
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(fast_ec_config(1, 1))
            .volume_count(2)
            .build()
            .await
            .unwrap();
        writer
            .add_bytes("ec.bin", b"ec dual footer erase")
            .await
            .unwrap();
        writer.finalize().await.unwrap();

        for seq in 0..2u16 {
            let p = era_volume::volume_path(&archive_path, seq);
            let mut raw = fs::read(&p).unwrap();
            let len = raw.len();
            raw[HEADER_SIZE..HEADER_SIZE + FOOTER_SIZE].fill(0);
            raw[len - FOOTER_SIZE..len].fill(0);
            fs::write(&p, raw).unwrap();
        }

        let res = ArchiveReader::open(&archive_path, PASSWORD).await;
        assert!(
            matches!(res, Err(EraError::IntegrityError(_))),
            "R5-H05: erasing both footers on EC archive must fail closed instead of skipping manifest verification, got {:?}",
            res.err()
        );
    }
}

#[tokio::test]
async fn r5_h16_verify_never_reports_healthy_when_ec_footers_erased_or_active_pointers_stripped() {
    // Case A: EC archive with dual-footer erasure on vol 1.
    {
        let temp = TempDir::new().unwrap();
        let archive_path = temp.path().join("r5_h16_ec_erase.era");
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(fast_ec_config(1, 1))
            .volume_count(2)
            .build()
            .await
            .unwrap();
        writer
            .add_bytes("ec.bin", b"verify footer check")
            .await
            .unwrap();
        writer.finalize().await.unwrap();

        let p1 = era_volume::volume_path(&archive_path, 1);
        let mut raw = fs::read(&p1).unwrap();
        let len = raw.len();
        raw[HEADER_SIZE..HEADER_SIZE + FOOTER_SIZE].fill(0);
        raw[len - FOOTER_SIZE..len].fill(0);
        fs::write(&p1, raw).unwrap();

        let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
        let stats = reader.verify().await.unwrap();
        assert!(
            !stats.is_healthy(),
            "R5-H16: verify must not report Healthy when EC vol 1 has both footers erased: {stats:?}"
        );
    }

    // Case B: 2-volume non-EC archive with vol 0 metadata pointers stripped.
    {
        let temp = TempDir::new().unwrap();
        let archive_path = temp.path().join("r5_h16_non_ec_2vol.era");
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(fast_non_ec_config())
            .enable_erasure(false)
            .volume_count(2)
            .build()
            .await
            .unwrap();
        writer
            .add_bytes("v.bin", b"2vol active check")
            .await
            .unwrap();
        writer.finalize().await.unwrap();

        let p0 = era_volume::volume_path(&archive_path, 0);
        let backend = LocalStorageBackend::new(temp.path());
        let v0 = VolumeReader::open(&backend, Path::new(p0.file_name().unwrap()))
            .await
            .unwrap();
        let orig = v0.footer().unwrap().clone();
        drop(v0);

        let stripped_v0 = Footer::builder(
            orig.data_end_offset(),
            orig.block_count(),
            orig.sequence_number(),
        )
        .backup_header(orig.backup_header_offset())
        .build();
        overwrite_both_footers(&p0, &stripped_v0);

        let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
        let stats = reader.verify().await.unwrap();
        assert!(
            !stats.is_healthy(),
            "R5-H16: verify must not report Healthy when active vol 0 of 2-vol non-EC archive has pointers stripped: {stats:?}"
        );
    }
}

#[tokio::test]
async fn r5_m22_load_manifest_rejects_same_seq_fork_and_flags_stale_replica() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r5_m22_manifest_conflict.era");
    let mut writer = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(fast_non_ec_config())
        .enable_erasure(false)
        .volume_count(2)
        .build()
        .await
        .unwrap();
    writer
        .add_bytes("f.bin", b"manifest fork check")
        .await
        .unwrap();
    writer.finalize().await.unwrap();

    // Open legitimately to clone its crypto session/keys, then rewrite vol 1's Manifest block
    // with same finalize_sequence yet modified committed_horizon -> fork attack!
    let reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let orig_manifest = reader.manifest().unwrap().clone();
    let header_digests: Vec<[u8; 32]> = (0..2u16)
        .map(|s| {
            let p = era_volume::volume_path(&archive_path, s);
            let h = &fs::read(&p).unwrap()[..HEADER_SIZE];
            *era_crypto::hash(h).as_bytes()
        })
        .collect();
    let backend = LocalStorageBackend::new(temp.path());
    let p1 = era_volume::volume_path(&archive_path, 1);
    let v1 = VolumeReader::open(&backend, Path::new(p1.file_name().unwrap()))
        .await
        .unwrap();
    let v1_footer = v1.footer().unwrap().clone();
    drop(v1);

    let rewrite_vol1_manifest = |new_manifest: &ArchiveManifest| {
        let m_bytes = new_manifest
            .to_bytes_with_header_digests(1, &header_digests)
            .unwrap();
        let m_bid = BlockId::new(u64::from(v1_footer.manifest_block_id()));
        let key = reader
            .session()
            .derive_block_key(
                reader.volume_key(),
                m_bid.sequence(),
                &reader.nonce_context(),
            )
            .unwrap()
            .to_derived_key()
            .unwrap();
        let aead = XChaCha20Poly1305Context::from_derived_key(&key).unwrap();
        let nonce = Nonce::generate();
        let aad = era_crypto::build_aad(
            &reader.archive_id_bytes(),
            reader.epoch_id(),
            BlockType::Manifest,
            1,
            m_bid,
        );
        let ct = aead.encrypt(nonce.as_bytes(), &aad, &m_bytes).unwrap();
        let mut payload = nonce.as_bytes().to_vec();
        payload.extend_from_slice(&ct);
        let hdr = BlockHeader::new(
            BlockType::Manifest,
            payload.len() as u32,
            era_common::compute_shard_crc(&payload),
        );
        let mut raw = fs::read(&p1).unwrap();
        let m_off = v1_footer.manifest_offset() as usize;
        raw.truncate(m_off);
        raw.extend_from_slice(&hdr.to_bytes());
        raw.extend_from_slice(&payload);
        let new_data_end = raw.len() as u64;
        let updated_footer = Footer::builder(
            new_data_end,
            v1_footer.block_count(),
            v1_footer.sequence_number(),
        )
        .catalog(
            v1_footer.catalog_offset(),
            v1_footer.catalog_size(),
            v1_footer.catalog_block_id(),
        )
        .checkpoint(
            v1_footer.last_checkpoint_offset(),
            v1_footer.last_checkpoint_block_id(),
        )
        .manifest(v1_footer.manifest_offset(), v1_footer.manifest_block_id())
        .index(
            v1_footer.index_offset(),
            v1_footer.index_size(),
            v1_footer.index_block_id(),
        )
        .backup_header(0)
        .build();
        let f_bytes = updated_footer.to_bytes().unwrap();
        raw[HEADER_SIZE..HEADER_SIZE + FOOTER_SIZE].copy_from_slice(&f_bytes);
        raw.extend_from_slice(&f_bytes);
        fs::write(&p1, &raw).unwrap();
    };

    // Subcase A: identical finalize_sequence, different committed_horizon => must fail closed.
    let mut forked = orig_manifest.clone();
    forked.committed_horizon += 1;
    rewrite_vol1_manifest(&forked);
    let open_forked = ArchiveReader::open(&archive_path, PASSWORD).await;
    assert!(
        matches!(open_forked, Err(EraError::IntegrityError(_))),
        "R5-M22: conflicting manifests sharing finalize_sequence must fail closed, got {:?}",
        open_forked.err()
    );

    // Subcase B: higher finalize_sequence on vol 1 => vol 0 stale replica must degrade verify().
    let mut newer = orig_manifest;
    newer.finalize_sequence += 1;
    rewrite_vol1_manifest(&newer);
    drop(reader);
    let mut reader2 = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let stats = reader2.verify().await.unwrap();
    assert!(
        !stats.is_healthy()
            && stats
                .warnings
                .iter()
                .any(|w| w.contains("manifest replica damaged")),
        "R5-M22: stale manifest replica on vol 0 must degrade verify(), got {stats:?}"
    );
}
