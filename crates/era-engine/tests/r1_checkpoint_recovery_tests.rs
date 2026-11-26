use era_common::{
    ArchiveConfig, ArchiveId, BlockHeader, BlockLocation, BlockType, ChunkHash, VolumeId,
};
use era_crypto::{AeadContext, KeySession, WrappedVolumeKey};
use era_engine::{
    read_checkpoint, ArchiveWriterBuilder, Checkpoint, CheckpointManager, RecoveryManager,
};
use era_storage::LocalStorageBackend;
use era_volume::{
    AccessPolicy, EncryptedVolumeKey, Footer, KeyWrapAlgorithm, RecipientSlot, RecipientType,
    SuperHeader, VolumeReader, VolumeWriter, DATA_REGION_START, FOOTER_SIZE, HEADER_SIZE,
};
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use tempfile::TempDir;

fn test_header(
    archive_id: ArchiveId,
    seq: u16,
    total_volumes: u16,
    nonce_context: [u8; 16],
    wrapped_vk: &WrappedVolumeKey,
) -> SuperHeader {
    let mut header = SuperHeader::new(
        archive_id,
        vec![RecipientSlot::new(
            RecipientType::Argon2idPassword,
            Some([0x12; 8]),
            vec![0xAB; 16],
            vec![0xCD; 48],
        )],
        ArchiveConfig::default(),
        nonce_context,
        EncryptedVolumeKey::new(
            KeyWrapAlgorithm::XChaCha20Poly1305,
            wrapped_vk.nonce,
            wrapped_vk.ciphertext.clone(),
        ),
        AccessPolicy::AnyOfN,
    )
    .unwrap();
    header.set_volume_sequence(seq);
    header.set_total_volumes(total_volumes);
    header
}

#[tokio::test]
async fn r1_08_5cc8340_stale_vol0_discovers_rotated_checkpoint_and_delete_clears_all() {
    let temp = TempDir::new().unwrap();
    let backend = LocalStorageBackend::new(temp.path());
    let vol0_name = Path::new("archive.era");
    let vol1_name = Path::new("archive.era.001");
    let vol0_path = temp.path().join(vol0_name);
    let vol1_path = temp.path().join(vol1_name);

    let archive_id = ArchiveId::new();
    let archive_id_bytes = *archive_id.0.as_bytes();
    let nonce_context = [0x44u8; 16];
    let epoch_id = 0u32;
    let session = KeySession::from_master_key(&[0x55u8; 32]).unwrap();
    let (volume_key, wrapped_vk) = session.generate_and_wrap_volume_key().unwrap();

    // Volume 0 has an older checkpoint AND stale header `total_volumes = 1` (crash before vol0 finalize!).
    let mut w0 = VolumeWriter::create(
        &backend,
        vol0_name,
        test_header(archive_id, 0, 1, nonce_context, &wrapped_vk),
    )
    .await
    .unwrap();
    let mut mgr0 = CheckpointManager::load_or_create(&vol0_path).unwrap();
    *mgr0.checkpoint_mut() = Checkpoint::new(0, 4224, 1024, 1, 10, HashMap::new());
    mgr0.commit_to_volume(
        &mut w0,
        &session,
        &volume_key,
        nonce_context,
        archive_id_bytes,
        epoch_id,
        0,
    )
    .await
    .unwrap();
    w0.finalize().await.unwrap();

    // Volume 1 has the same archive_id, seq=1, total_volumes=2, and newer checkpoint chunks_written=77.
    let mut w1 = VolumeWriter::create(
        &backend,
        vol1_name,
        test_header(archive_id, 1, 2, nonce_context, &wrapped_vk),
    )
    .await
    .unwrap();
    let mut mgr1 = CheckpointManager::load_or_create(&vol1_path).unwrap();
    *mgr1.checkpoint_mut() = Checkpoint::new(1, 4224, 8192, 5, 77, HashMap::new());
    mgr1.commit_to_volume(
        &mut w1,
        &session,
        &volume_key,
        nonce_context,
        archive_id_bytes,
        epoch_id,
        1,
    )
    .await
    .unwrap();
    w1.finalize().await.unwrap();

    // Must discover volume 1's newer checkpoint despite stale total_volumes=1 on volume 0!
    let loaded = CheckpointManager::load_from_durable_checkpoint(
        &vol0_path,
        &session,
        &volume_key,
        nonce_context,
        archive_id_bytes,
        epoch_id,
    )
    .await
    .unwrap();
    assert_eq!(
        loaded.checkpoint().chunks_written,
        77,
        "must discover rotated volume 1 checkpoint even when volume 0 header still says total_volumes=1"
    );

    // Deleting via CheckpointManager must clear BOTH volume 0 and volume 1 checkpoint pointers.
    loaded.delete().unwrap();
    assert!(
        !CheckpointManager::exists(&vol0_path).await.unwrap(),
        "CheckpointManager::delete must clear checkpoint pointers across all archive volumes"
    );
}

#[tokio::test]
async fn r1_08_r3_012_large_checkpoint_over_16mib_roundtrips() {
    let temp = TempDir::new().unwrap();
    let backend = LocalStorageBackend::new(temp.path());
    let file_name = Path::new("huge_ckpt.era");
    let full_path = temp.path().join(file_name);

    let archive_id = ArchiveId::new();
    let archive_id_bytes = *archive_id.0.as_bytes();
    let nonce_context = [0x66u8; 16];
    let session = KeySession::from_master_key(&[0x77u8; 32]).unwrap();
    let (volume_key, wrapped_vk) = session.generate_and_wrap_volume_key().unwrap();

    // Build a Checkpoint whose serialized uncompressed bytes exceed era_volume::MAX_SHARD_SIZE (16 MiB).
    let mut written_chunks = HashMap::with_capacity(220_000);
    let vol_id = VolumeId::new();
    for i in 0..220_000u64 {
        let mut h = [0u8; 32];
        let v = i.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        h[0..8].copy_from_slice(&v.to_le_bytes());
        h[8..16].copy_from_slice(&i.to_le_bytes());
        written_chunks.insert(
            ChunkHash::from_bytes(h),
            BlockLocation::single(vol_id, 0, i * 64, 64),
        );
    }
    let cp = Checkpoint::new(0, 8192, 1024 * 1024, 50, 220_000, written_chunks);
    assert!(
        cp.serialized_size().unwrap() > era_volume::MAX_SHARD_SIZE,
        "test prerequisite: uncompressed checkpoint > 16 MiB"
    );

    let mut writer = VolumeWriter::create(
        &backend,
        file_name,
        test_header(archive_id, 0, 1, nonce_context, &wrapped_vk),
    )
    .await
    .unwrap();
    let mut mgr = CheckpointManager::load_or_create(&full_path).unwrap();
    *mgr.checkpoint_mut() = cp;
    let ckpt_offset = mgr
        .commit_to_volume(
            &mut writer,
            &session,
            &volume_key,
            nonce_context,
            archive_id_bytes,
            0,
            0,
        )
        .await
        .expect("checkpoint > 16 MiB must compress/chunk cleanly without failing MAX_SHARD_SIZE");
    writer.finalize().await.unwrap();

    let reader = VolumeReader::open(&backend, file_name).await.unwrap();
    let restored = read_checkpoint(
        &reader,
        &session,
        &volume_key,
        nonce_context,
        archive_id_bytes,
        0,
        ckpt_offset,
        Some(0),
    )
    .await
    .expect("compressed/chunked checkpoint > 16 MiB must decrypt and restore cleanly");
    assert_eq!(restored.chunks_written, 220_000);
    assert_eq!(restored.written_chunks.len(), 220_000);
}

#[tokio::test]
async fn r1_08_r3_013_finalized_archive_does_not_report_recovery_needed() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("finalized_with_cp.era");

    {
        let mut writer = ArchiveWriterBuilder::new(&archive_path)
            .password("pw")
            .enable_checkpoint(true)
            .build()
            .await
            .unwrap();
        writer
            .add_bytes("hello.txt", b"finalized content")
            .await
            .unwrap();
        writer.finalize().await.unwrap();
    }

    let status = RecoveryManager::analyze(&archive_path).await.unwrap();
    assert!(
        !status.recovery_needed,
        "a finalized archive with manifest/catalog must report recovery_needed = false"
    );
}

#[tokio::test]
async fn r1_08_r3_016_legacy_zero_block_id_and_zero_len_header_flood() {
    let temp = TempDir::new().unwrap();
    let backend = LocalStorageBackend::new(temp.path());
    let file_name = Path::new("legacy_zero_id_and_flood.era");
    let full_path = temp.path().join(file_name);

    let archive_id = ArchiveId::new();
    let archive_id_bytes = *archive_id.0.as_bytes();
    let nonce_context = [0x88u8; 16];
    let session = KeySession::from_master_key(&[0x99u8; 32]).unwrap();
    let (volume_key, wrapped_vk) = session.generate_and_wrap_volume_key().unwrap();

    // Case A: valid legacy checkpoint stored at block_id = 0, but footer has artificially large block_count = 100_000.
    let mut writer = VolumeWriter::create(
        &backend,
        file_name,
        test_header(archive_id, 0, 1, nonce_context, &wrapped_vk),
    )
    .await
    .unwrap();
    let mut mgr = CheckpointManager::load_or_create(&full_path).unwrap();
    *mgr.checkpoint_mut() = Checkpoint::new(0, DATA_REGION_START, 512, 2, 9, HashMap::new());
    let ckpt_offset = mgr
        .commit_to_volume(
            &mut writer,
            &session,
            &volume_key,
            nonce_context,
            archive_id_bytes,
            0,
            0,
        )
        .await
        .unwrap();
    writer.finalize().await.unwrap();

    // Patch primary and backup footers to block_count = 100_000 and last_checkpoint_block_id = 0 (legacy).
    {
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&full_path)
            .unwrap();
        let len = f.metadata().unwrap().len();
        let primary_pos = len - FOOTER_SIZE as u64;
        f.seek(SeekFrom::Start(primary_pos)).unwrap();
        let mut buf = [0u8; FOOTER_SIZE];
        f.read_exact(&mut buf).unwrap();
        let old = Footer::from_bytes(&buf).unwrap();
        let patched = Footer::builder(old.data_end_offset(), 100_000, old.sequence_number())
            .checkpoint(ckpt_offset, 0)
            .backup_header(old.backup_header_offset())
            .build()
            .to_bytes()
            .unwrap();
        f.seek(SeekFrom::Start(primary_pos)).unwrap();
        f.write_all(&patched).unwrap();
        f.seek(SeekFrom::Start(HEADER_SIZE as u64)).unwrap();
        f.write_all(&patched).unwrap();
        f.sync_all().unwrap();
    }

    let reader = VolumeReader::open(&backend, file_name).await.unwrap();
    let recovered = read_checkpoint(
        &reader,
        &session,
        &volume_key,
        nonce_context,
        archive_id_bytes,
        0,
        ckpt_offset,
        None,
    )
    .await
    .expect("legacy scan with block_id = None must recover checkpoint at block_id = 0 even if block_count = 100_000");
    assert_eq!(recovered.chunks_written, 9);

    // Case B: corrupt leading BlockHeader with length = 0 before ckpt_offset (zero-length header flood)
    // must abort scan cleanly via length < TAG_SIZE guard without reading payloads or hanging.
    let zero_hdr_file = Path::new("legacy_zero_flood.era");
    let zero_hdr_full = temp.path().join(zero_hdr_file);
    let mut writer2 = VolumeWriter::create(
        &backend,
        zero_hdr_file,
        test_header(archive_id, 0, 1, nonce_context, &wrapped_vk),
    )
    .await
    .unwrap();
    // Write a preceding canonical data block at DATA_REGION_START so checkpoint sits after it.
    let pad_block = era_common::EncryptedMacroBlock {
        block_id: era_common::BlockId::new(0),
        data: bytes::Bytes::from(vec![0u8; 48]),
        original_size: 32,
        compressed_size: 48,
        chunk_count: 1,
    };
    writer2
        .write_canonical_block(&pad_block, BlockType::Data)
        .await
        .unwrap();
    let mut mgr2 = CheckpointManager::load_or_create(&zero_hdr_full).unwrap();
    *mgr2.checkpoint_mut() = Checkpoint::new(0, DATA_REGION_START + 64, 512, 2, 11, HashMap::new());
    let ckpt2_offset = mgr2
        .commit_to_volume(
            &mut writer2,
            &session,
            &volume_key,
            nonce_context,
            archive_id_bytes,
            0,
            0,
        )
        .await
        .unwrap();
    writer2.finalize().await.unwrap();

    // Corrupt the leading block header at DATA_REGION_START to length = 0 and set legacy block_id = 0.
    let zero_hdr = BlockHeader::new(BlockType::Data, 0, 0).to_bytes();
    {
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&zero_hdr_full)
            .unwrap();
        f.seek(SeekFrom::Start(DATA_REGION_START)).unwrap();
        f.write_all(&zero_hdr).unwrap();
        let len = f.metadata().unwrap().len();
        let primary_pos = len - FOOTER_SIZE as u64;
        f.seek(SeekFrom::Start(primary_pos)).unwrap();
        let mut buf = [0u8; FOOTER_SIZE];
        f.read_exact(&mut buf).unwrap();
        let old = Footer::from_bytes(&buf).unwrap();
        let patched = Footer::builder(old.data_end_offset(), 100_000, old.sequence_number())
            .checkpoint(ckpt2_offset, 0)
            .backup_header(old.backup_header_offset())
            .build()
            .to_bytes()
            .unwrap();
        f.seek(SeekFrom::Start(primary_pos)).unwrap();
        f.write_all(&patched).unwrap();
        f.seek(SeekFrom::Start(HEADER_SIZE as u64)).unwrap();
        f.write_all(&patched).unwrap();
        f.sync_all().unwrap();
    }
    let flooded_reader = VolumeReader::open(&backend, zero_hdr_file).await.unwrap();
    let flooded_recovered = read_checkpoint(
        &flooded_reader,
        &session,
        &volume_key,
        nonce_context,
        archive_id_bytes,
        0,
        ckpt2_offset,
        None,
    )
    .await
    .expect(
        "zero-length corrupt leading header must stop header scan safely and still try block_id=0",
    );
    assert_eq!(flooded_recovered.chunks_written, 11);
}

#[tokio::test]
async fn r1_08_r3_013_recovery_manager_open_loads_authenticated_checkpoint() {
    let temp = TempDir::new().unwrap();
    let backend = LocalStorageBackend::new(temp.path());
    let file_name = Path::new("unfinalized_ckpt.era");
    let full_path = temp.path().join(file_name);

    let archive_id = ArchiveId::new();
    let archive_id_bytes = *archive_id.0.as_bytes();
    let salt = [0x21u8; 16];
    let params = era_crypto::KdfParams::fast();
    let master_key = [0x42u8; 32];
    let session = KeySession::from_master_key(&master_key).unwrap();
    let (volume_key, wrapped_vk) = session.generate_and_wrap_volume_key().unwrap();

    // Wrap MK for PasswordProvider slot.
    let kek =
        era_crypto::derive_key(b"secret", &era_crypto::Salt::from_bytes(salt), &params).unwrap();
    let ctx = era_crypto::XChaCha20Poly1305Context::from_derived_key(&kek).unwrap();
    let nonce = [0x31u8; era_crypto::NONCE_SIZE];
    let enc_mk = ctx
        .encrypt(&nonce, era_engine::auth::MK_WRAP_AAD_DOMAIN, &master_key)
        .unwrap();
    let mut slot_payload = nonce.to_vec();
    slot_payload.extend_from_slice(&enc_mk);
    let pw_params = era_engine::auth::PasswordSlotParams {
        salt,
        kdf_memory_cost: params.memory_cost,
        kdf_time_cost: params.time_cost,
        kdf_parallelism: params.parallelism,
    };
    let pw_params_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&pw_params)
        .unwrap()
        .to_vec();

    let mut header = SuperHeader::new(
        archive_id,
        vec![RecipientSlot::new(
            RecipientType::Argon2idPassword,
            None,
            pw_params_bytes,
            slot_payload,
        )],
        ArchiveConfig::default(),
        salt,
        EncryptedVolumeKey::new(
            KeyWrapAlgorithm::XChaCha20Poly1305,
            wrapped_vk.nonce,
            wrapped_vk.ciphertext,
        ),
        AccessPolicy::AnyOfN,
    )
    .unwrap();
    header.set_volume_sequence(0);
    header.set_total_volumes(1);

    let mut writer = VolumeWriter::create(&backend, file_name, header)
        .await
        .unwrap();
    let mut mgr = CheckpointManager::load_or_create(&full_path).unwrap();
    mgr.mark_file_completed("done.bin").unwrap();
    mgr.update_stats(4096, 1);
    mgr.commit_to_volume(
        &mut writer,
        &session,
        &volume_key,
        salt,
        archive_id_bytes,
        0,
        0,
    )
    .await
    .unwrap();
    writer.finalize().await.unwrap();

    // Unauthenticated new() discovers presence but refuses to claim can_recover()
    let discovery = RecoveryManager::new(&full_path).await.unwrap();
    assert!(discovery.has_checkpoint());
    assert!(!discovery.can_recover());

    // Authenticated open() restores completed files and sets recovery_needed = true (no manifest/catalog)
    let auth_mgr = RecoveryManager::open(&full_path, "secret").await.unwrap();
    assert!(auth_mgr.can_recover());
    assert!(auth_mgr.is_file_completed(Path::new("done.bin")));
    let status = RecoveryManager::analyze(&full_path).await.unwrap();
    assert!(status.recovery_needed);
}
