use bytes::Bytes;
use era_codec::{ErasureCoder, ErasureConfig, NoCompressor};
use era_common::{
    compute_shard_crc, ArchiveConfig, ArchiveId, BlockId, ChunkHash, CompressionAlgorithm,
    ErasureCodeConfig, ShardHeader, UniqueChunk, VolumeId,
};
use era_crypto::{AeadContext, KdfParams, KeySession, Nonce, Salt, XChaCha20Poly1305Context};
use era_engine::auth::{PasswordSlotParams, MK_WRAP_AAD_DOMAIN};
use era_engine::{
    repair_archive_matrix, ArchiveReader, ArchiveWriterBuilder, ExtractOptions, RepairOptions,
};
use era_packing::SessionBlockBuilder;
use era_storage::LocalStorageBackend;
use era_volume::{
    AccessPolicy, DistributionCalculator, EncryptedVolumeKey, KeyWrapAlgorithm, RecipientSlot,
    RecipientType, SuperHeader, VolumeReader, VolumeWriter,
};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const PASSWORD: &str = "matrix-repair-test";
const ERASURE_4_PLUS_2: ErasureCodeConfig = ErasureCodeConfig {
    data_shards: 4,
    parity_shards: 2,
};

const STRIPES_PER_GENERATION: usize = 2;

#[tokio::test]
async fn writer_generations_full_width_roundtrip_and_repair() {
    assert_writer_generations(6, 1024 * 1024).await;
}

#[tokio::test]
async fn writer_generations_colocated_shards_roundtrip_and_repair() {
    assert_writer_generations(3, 1536 * 1024).await;
}

async fn assert_writer_generations(width: usize, cap: u64) {
    let dir = TempDir::new().unwrap();
    let base = dir.path().join("rotated.era");
    let mut config = ArchiveConfig {
        erasure: Some(ERASURE_4_PLUS_2),
        ..Default::default()
    };
    config.compression.algorithm = CompressionAlgorithm::None;
    let files: Vec<_> = (1..=15u8)
        .map(|i| (format!("{i}.bin"), vec![i; 640 * 1024 - usize::from(i % 2)]))
        .collect();
    let mut writer = ArchiveWriterBuilder::new(&base)
        .password(PASSWORD)
        .config(config)
        .volume_count(width)
        .max_volume_size(cap)
        .target_block_size(640 * 1024)
        .enable_cdc(false)
        .build()
        .await
        .unwrap();
    for (name, bytes) in &files {
        writer.add_bytes(name, bytes).await.unwrap();
    }
    writer.finalize().await.unwrap();

    // Each generation has room for one stripe with these payloads and caps.
    let total = u16::try_from(4 * width).unwrap();
    let last = era_volume::volume_path(&base, total - 1);
    for (path, output) in [(&base, "first"), (&last, "last")] {
        let mut reader = ArchiveReader::open(path, PASSWORD).await.unwrap();
        let stats = reader.verify().await.unwrap();
        assert!(stats.is_healthy(), "{}: {stats:?}", path.display());
        assert_eq!(reader.header().total_volumes(), total);
        assert_eq!(reader.header().config().distribution.target_volumes, width);
        let output = dir.path().join(output);
        reader
            .extract_all(&ExtractOptions::new(&output))
            .await
            .unwrap();
        for (name, expected) in &files {
            assert!(fs::read(output.join(name)).unwrap() == *expected, "{name}");
        }
    }

    // In generation 1, stripe 1, damage shard 0 and parity shard 4. At W=3
    // shard 4 follows shard 1 on the same volume, so step over that frame.
    let mut damaged_volumes = Vec::new();
    for shard in [0, 4] {
        let sequence = u16::try_from(width + (1 + shard) % width).unwrap();
        let path = era_volume::volume_path(&base, sequence);
        let pristine = fs::read(&path).unwrap();
        let mut damaged = pristine.clone();
        let mut header_offset = usize::try_from(era_volume::DATA_REGION_START).unwrap() + 16;
        if shard == 4 && width == 3 {
            let preceding =
                ShardHeader::from_bytes(&pristine[header_offset..][..ShardHeader::SIZE]).unwrap();
            header_offset += ShardHeader::SIZE + usize::try_from(preceding.length).unwrap() + 16;
        }
        damaged[header_offset + ShardHeader::SIZE] ^= 0xff;
        fs::write(&path, damaged).unwrap();
        damaged_volumes.push((path, pristine));
    }
    let stats = repair_archive_matrix(
        &last,
        PASSWORD,
        RepairOptions {
            create_backup: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(stats.corrupted_shards_found, 2);
    assert_eq!(stats.shards_repaired, 2);
    assert_eq!(stats.unrecoverable_blocks, 0);
    for (path, pristine) in damaged_volumes {
        assert!(fs::read(&path).unwrap() == pristine, "{}", path.display());
    }
}

fn synthetic_password_slot(master_key: &[u8; 32]) -> RecipientSlot {
    let params = KdfParams::fast();
    let salt = Salt::generate();
    let key = era_crypto::derive_key(PASSWORD.as_bytes(), &salt, &params).unwrap();
    let context = XChaCha20Poly1305Context::from_derived_key(&key).unwrap();
    let nonce = Nonce::generate();
    let wrapped = context
        .encrypt(nonce.as_bytes(), MK_WRAP_AAD_DOMAIN, master_key)
        .unwrap();
    let mut encrypted = nonce.as_bytes().to_vec();
    encrypted.extend_from_slice(&wrapped);
    let slot_params = rkyv::to_bytes::<rkyv::rancor::Error>(&PasswordSlotParams {
        salt: *salt.as_bytes(),
        kdf_memory_cost: params.memory_cost,
        kdf_time_cost: params.time_cost,
        kdf_parallelism: params.parallelism,
    })
    .unwrap();
    RecipientSlot::new(
        RecipientType::Argon2idPassword,
        None,
        slot_params.to_vec(),
        encrypted,
    )
}

async fn synthetic_generations(
    dir: &TempDir,
    width: usize,
    generation_count: usize,
) -> (Vec<PathBuf>, Vec<ChunkHash>) {
    let fixture_master_key = [0x39; 32];
    let session = KeySession::from_master_key(&fixture_master_key).unwrap();
    let (volume_key, wrapped) = session.generate_and_wrap_volume_key().unwrap();
    let archive_id = ArchiveId::new();
    let salt = Salt::generate();
    let mut config = ArchiveConfig {
        erasure: Some(ERASURE_4_PLUS_2),
        ..Default::default()
    };
    config.compression.algorithm = CompressionAlgorithm::None;
    config.distribution.target_volumes = width;
    let mut header = SuperHeader::new(
        archive_id,
        vec![synthetic_password_slot(&fixture_master_key)],
        config,
        *salt.as_bytes(),
        EncryptedVolumeKey::new(
            KeyWrapAlgorithm::XChaCha20Poly1305,
            wrapped.nonce,
            wrapped.ciphertext,
        ),
        AccessPolicy::AnyOfN,
    )
    .unwrap();
    if generation_count == 1 {
        // Simulate a legacy narrow archive header written before target_volumes validation.
        let mut proto_hdr: era_common::proto::SuperHeader = header.into();
        if let Some(ref mut dist) = proto_hdr.config.as_mut().unwrap().distribution {
            dist.target_volumes = 0;
        }
        header = SuperHeader::try_from(proto_hdr).unwrap();
    }
    let builder = SessionBlockBuilder::new(
        &session,
        &volume_key,
        *salt.as_bytes(),
        *archive_id.0.as_bytes(),
        header.epoch_id(),
        0,
        Box::new(NoCompressor),
    );
    let backend = LocalStorageBackend::new(dir.path());
    let mut paths = Vec::new();
    let mut volumes = Vec::new();
    for sequence in 0..generation_count * width {
        let name = if sequence == 0 {
            "generations.era".into()
        } else {
            format!("generations.era.{sequence:03}")
        };
        header.set_volume_sequence(u16::try_from(sequence).unwrap());
        header.set_volume_id(VolumeId(uuid::Uuid::from_u128(
            u128::try_from(sequence + 1).unwrap(),
        )));
        // Old generation headers can report their then-current total.
        header.set_total_volumes(u16::try_from((sequence / width + 1) * width).unwrap());
        volumes.push(
            VolumeWriter::create(&backend, Path::new(&name), header.clone())
                .await
                .unwrap(),
        );
        paths.push(dir.path().join(name));
    }

    let coder = ErasureCoder::new(ErasureConfig::new(4, 2).unwrap()).unwrap();
    let mut hashes = Vec::new();
    for stripe in 0..generation_count * STRIPES_PER_GENERATION {
        // Independent format oracle. Each volume receives its frames in shard order.
        let sequence = |shard| (stripe / STRIPES_PER_GENERATION) * width + (stripe + shard) % width;
        let mut data = Vec::new();
        for shard in 0..4 {
            let payload = Bytes::from(vec![
                u8::try_from(stripe * 4 + shard).unwrap();
                25 + 2 * stripe + shard
            ]);
            let hash = era_crypto::hash(&payload);
            hashes.push(hash);
            let prepared = builder
                .prepare_chunks(&[UniqueChunk::new(payload, hash)])
                .unwrap();
            let sealed = builder
                .seal_prepared(&prepared, u32::try_from(sequence(shard)).unwrap())
                .unwrap();
            data.push(sealed.data.to_vec());
        }
        let prefix: Vec<_> = data
            .iter()
            .flat_map(|shard| u32::try_from(shard.len()).unwrap().to_le_bytes())
            .collect();
        let encoded = coder.encode_shards(&data).unwrap();
        for (shard, payload) in data.iter().chain(&encoded[4..]).enumerate() {
            let shard_header = ShardHeader::new(
                u32::try_from(payload.len()).unwrap(),
                compute_shard_crc(payload),
            );
            let writer = &mut volumes[sequence(shard)];
            writer.write_raw(&prefix).await.unwrap();
            writer.write_raw(&shard_header.to_bytes()).await.unwrap();
            writer.write_raw(payload).await.unwrap();
        }
    }
    for writer in volumes {
        writer.finalize().await.unwrap();
    }
    (paths, hashes)
}

async fn assert_generation_block_ids(width: usize, generation_count: usize) {
    let dir = TempDir::new().unwrap();
    let (paths, hashes) = synthetic_generations(&dir, width, generation_count).await;
    let (stripes, remainder) = hashes.as_chunks::<4>();
    assert!(
        remainder.is_empty(),
        "hash list must contain only complete four-hash stripes"
    );
    for path in [&paths[0], paths.last().unwrap()] {
        let reader = ArchiveReader::open(path, PASSWORD).await.unwrap();
        for (stripe, stripe_hashes) in stripes.iter().enumerate() {
            let ids = reader
                .live_data_block_ids_from_hashes_via_iterator(stripe_hashes)
                .await
                .unwrap();
            let expected: Vec<_> = (stripe * 4..(stripe + 1) * 4)
                .map(|id| BlockId::new(u64::try_from(id).unwrap()))
                .collect();
            assert_eq!(ids, expected, "width {width}, stripe {stripe}");
        }
    }
}

#[tokio::test]
async fn generation_geometry_reads_full_width() {
    assert_generation_block_ids(6, 2).await;
}

#[tokio::test]
async fn generation_geometry_reads_colocated_shards() {
    assert_generation_block_ids(3, 2).await;
}

#[tokio::test]
async fn generation_geometry_reads_legacy_narrow_archive_without_width_field() {
    assert_generation_block_ids(3, 1).await;
}

#[tokio::test]
async fn generation_geometry_repairs_full_width() {
    assert_generation_repair(6).await;
}

#[tokio::test]
async fn generation_geometry_repairs_colocated_shards() {
    assert_generation_repair(3).await;
}

async fn assert_generation_repair(width: usize) {
    let dir = TempDir::new().unwrap();
    let (paths, _) = synthetic_generations(&dir, width, 2).await;
    // Stripe 2, shard 1 is the first frame on this volume. More frames follow it.
    let damaged_path = &paths[width + 3 % width];
    let pristine = fs::read(damaged_path).unwrap();
    let payload_offset =
        usize::try_from(era_volume::DATA_REGION_START).unwrap() + 4 * 4 + ShardHeader::SIZE;
    let mut damaged = pristine.clone();
    damaged[payload_offset] ^= 0xff;
    fs::write(damaged_path, damaged).unwrap();

    let stats = repair_archive_matrix(
        &paths[0],
        PASSWORD,
        RepairOptions {
            create_backup: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(
        stats.blocks_scanned,
        u64::try_from(2 * STRIPES_PER_GENERATION).unwrap(),
        "width {width}"
    );
    assert_eq!(stats.corrupted_shards_found, 1, "width {width}");
    assert_eq!(stats.shards_repaired, 1, "width {width}");
    assert_eq!(stats.unrecoverable_blocks, 0, "width {width}");
    assert!(
        fs::read(damaged_path).unwrap() == pristine,
        "repaired volume differs at width {width}"
    );
}

fn deterministic_payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|idx| ((idx as u32).wrapping_mul(29) ^ 0x5Au32) as u8)
        .collect()
}

async fn create_matrix_archive(
    temp_dir: &TempDir,
    name: &str,
    payload_len: usize,
    enable_checkpoint: bool,
) -> (PathBuf, Vec<u8>) {
    let archive_path = temp_dir.path().join(name);
    let payload = deterministic_payload(payload_len);

    let mut builder = ArchiveWriterBuilder::new(&archive_path)
        .password(PASSWORD)
        .enable_erasure(true)
        .erasure_config(ERASURE_4_PLUS_2)
        .volume_count(6);

    if enable_checkpoint {
        builder = builder.enable_checkpoint(true);
    }

    let mut writer = builder.build().await.unwrap();
    writer.add_bytes("payload.bin", &payload).await.unwrap();
    writer.finalize().await.unwrap();

    (archive_path, payload)
}

async fn corrupt_shard_header_field(volume_path: &Path, field_offset: u64, new_value: u32) {
    let backend = LocalStorageBackend::new(volume_path.parent().unwrap());
    let filename = volume_path.file_name().unwrap();
    let reader = VolumeReader::open(&backend, Path::new(filename))
        .await
        .unwrap();

    let (data_start, _) = reader.data_region();
    let header_offset = data_start + (ERASURE_4_PLUS_2.data_shards as u64 * 4) + field_offset;

    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(volume_path)
        .unwrap();
    file.seek(SeekFrom::Start(header_offset)).unwrap();
    let mut buf = [0u8; 4];
    file.read_exact(&mut buf).unwrap();
    buf.copy_from_slice(&new_value.to_le_bytes());
    file.seek(SeekFrom::Start(header_offset)).unwrap();
    file.write_all(&buf).unwrap();
    file.flush().unwrap();
}

async fn corrupt_matrix_shard_prefix(volume_path: &Path, new_shard_0_length: u32) {
    let backend = LocalStorageBackend::new(volume_path.parent().unwrap());
    let filename = volume_path.file_name().unwrap();
    let reader = VolumeReader::open(&backend, Path::new(filename))
        .await
        .unwrap();
    let (data_start, _) = reader.data_region();

    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(volume_path)
        .unwrap();
    file.seek(SeekFrom::Start(data_start)).unwrap();
    file.write_all(&new_shard_0_length.to_le_bytes()).unwrap();
    file.flush().unwrap();
}

#[tokio::test]
async fn test_matrix_repair_with_checkpoint_boundary() {
    let temp_dir = TempDir::new().unwrap();
    let (archive_path, payload) =
        create_matrix_archive(&temp_dir, "matrix_ckpt.era", 512 * 1024, true).await;

    for i in 0..6 {
        let vol_path = if i == 0 {
            archive_path.clone()
        } else {
            archive_path.with_extension(format!("era.{:03}", i))
        };
        assert!(vol_path.exists(), "Volume {} missing", i);
    }

    let backend = LocalStorageBackend::new(archive_path.parent().unwrap());
    let reader = VolumeReader::open(&backend, Path::new(archive_path.file_name().unwrap()))
        .await
        .unwrap();
    let footer = reader.footer().expect("footer should exist");
    assert!(
        footer.last_checkpoint_offset() > 0,
        "expected checkpoint in primary volume"
    );

    eprintln!("Opening archive for verify before repair...");
    let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    eprintln!("Running verify before repair...");
    let verify_before = reader.verify().await.unwrap();
    eprintln!("Verify before: {:?}", verify_before);
    drop(reader);

    let vol1 = archive_path.with_extension("era.001");
    corrupt_shard_header_field(&vol1, 4, 0xDEAD_BEEF).await;

    eprintln!("Running repair...");
    let repair_stats = repair_archive_matrix(
        &archive_path,
        PASSWORD,
        RepairOptions {
            create_backup: false,
            dry_run: false,
            continue_on_error: true,
        },
    )
    .await
    .unwrap();

    assert!(
        repair_stats.corrupted_shards_found > 0,
        "repair should detect injected corruption"
    );
    assert_eq!(
        repair_stats.unrecoverable_blocks, 0,
        "archive should be fully recoverable"
    );
    assert!(
        repair_stats.fully_repaired(),
        "repair should fully restore the archive"
    );

    eprintln!("REPAIR_STATS: {:?}", repair_stats);
    eprintln!("Opening archive for verify after repair...");
    let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    eprintln!("Running verify after repair...");
    let verify_stats = reader.verify().await.unwrap();
    eprintln!("Verify after: {:?}", verify_stats);
    assert!(verify_stats.is_ok(), "archive should verify after repair");
    assert!(!verify_stats.needs_repair(), "no repair needed after fix");

    let extract_dir = temp_dir.path().join("extract");
    reader
        .extract_all(&ExtractOptions::new(&extract_dir))
        .await
        .unwrap();
    assert_eq!(fs::read(extract_dir.join("payload.bin")).unwrap(), payload);
}

#[tokio::test]
async fn test_matrix_repair_corrupted_data_shard_header_length_roundtrip() {
    let temp_dir = TempDir::new().unwrap();
    let (archive_path, payload) =
        create_matrix_archive(&temp_dir, "matrix_header.era", 256 * 1024, false).await;

    let strategy = era_common::MatrixDistributionStrategy::RotatingOffset;
    let vol_idx = strategy.calculate_volume(0, 0, 6).unwrap();
    assert_eq!(vol_idx, 0, "block 0 shard 0 should be on volume 0");

    let vol0 = &archive_path;
    // Damage the length field of the data-shard header. Repair uses the
    // stripe-prefix length as authoritative for data shards, so it must not
    // drift and must not report unrecoverable blocks.
    corrupt_shard_header_field(vol0, 0, 1024).await;

    let repair_stats = repair_archive_matrix(
        &archive_path,
        PASSWORD,
        RepairOptions {
            create_backup: false,
            dry_run: false,
            continue_on_error: true,
        },
    )
    .await
    .unwrap();

    assert_eq!(
        repair_stats.unrecoverable_blocks, 0,
        "must not drift or mis-advance offsets"
    );
    assert!(
        repair_stats.errors.is_empty(),
        "no repair errors: {:?}",
        repair_stats.errors
    );

    // Re-run repair: if offset advancement were wrong, the second pass
    // would encounter garbled data and report new problems.
    let second_pass = repair_archive_matrix(
        &archive_path,
        PASSWORD,
        RepairOptions {
            create_backup: false,
            dry_run: false,
            continue_on_error: true,
        },
    )
    .await
    .unwrap();

    assert_eq!(
        second_pass.unrecoverable_blocks, 0,
        "second pass must also be clean"
    );
    assert!(
        second_pass.errors.is_empty(),
        "second pass errors: {:?}",
        second_pass.errors
    );

    // End-to-end: verify and extract must succeed because the authoritative
    // stripe-prefix length prevents reader drift for data shards.
    let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let verify_stats = reader.verify().await.unwrap();
    assert!(verify_stats.is_ok(), "must verify after repair");
    assert!(!verify_stats.needs_repair(), "must not need repair");

    let extract_dir = temp_dir.path().join("extract");
    reader
        .extract_all(&ExtractOptions::new(&extract_dir))
        .await
        .unwrap();
    assert_eq!(fs::read(extract_dir.join("payload.bin")).unwrap(), payload);
}

#[tokio::test]
async fn test_matrix_repair_large_layout_payload_corruption_roundtrip() {
    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("matrix_large.era");
    let payload = deterministic_payload(16 * 1024 * 1024);

    let mut writer = ArchiveWriterBuilder::new(&archive_path)
        .password(PASSWORD)
        .enable_erasure(true)
        .erasure_config(ERASURE_4_PLUS_2)
        .volume_count(6)
        .build()
        .await
        .unwrap();

    writer.add_bytes("payload.bin", &payload).await.unwrap();
    writer.finalize().await.unwrap();

    let strategy = era_common::MatrixDistributionStrategy::RotatingOffset;
    let vol_idx = strategy.calculate_volume(0, 0, 6).unwrap();
    let vol0_path = if vol_idx == 0 {
        archive_path.clone()
    } else {
        archive_path.with_extension(format!("era.{:03}", vol_idx))
    };

    let backend = LocalStorageBackend::new(vol0_path.parent().unwrap());
    let reader = VolumeReader::open(&backend, Path::new(vol0_path.file_name().unwrap()))
        .await
        .unwrap();
    let (data_start, _) = reader.data_region();
    let header_prefix_len = ERASURE_4_PLUS_2.data_shards as u64 * 4;

    let header_bytes = reader
        .read_raw(
            data_start + header_prefix_len,
            era_common::ShardHeader::SIZE,
        )
        .await
        .unwrap();
    let shard_header = era_common::ShardHeader::from_bytes(&header_bytes).unwrap();

    let payload_offset = data_start + header_prefix_len + era_common::ShardHeader::SIZE as u64;
    let payload_len = shard_header.length as u64;

    let original_bytes = reader
        .read_raw(payload_offset, payload_len.min(1024) as usize)
        .await
        .unwrap();

    let corrupt_offset = payload_offset + (payload_len / 2);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&vol0_path)
        .unwrap();
    file.seek(SeekFrom::Start(corrupt_offset)).unwrap();
    let mut byte = [0u8; 1];
    file.read_exact(&mut byte).unwrap();
    byte[0] ^= 0xFF;
    file.seek(SeekFrom::Start(corrupt_offset)).unwrap();
    file.write_all(&byte).unwrap();
    file.flush().unwrap();
    drop(file);

    let repair_stats = repair_archive_matrix(
        &archive_path,
        PASSWORD,
        RepairOptions {
            create_backup: false,
            dry_run: false,
            continue_on_error: true,
        },
    )
    .await
    .unwrap();

    assert!(
        repair_stats.corrupted_shards_found > 0,
        "repair should detect injected corruption"
    );
    assert_eq!(
        repair_stats.unrecoverable_blocks, 0,
        "archive should be fully recoverable"
    );

    let backend_after = LocalStorageBackend::new(vol0_path.parent().unwrap());
    let reader_after =
        VolumeReader::open(&backend_after, Path::new(vol0_path.file_name().unwrap()))
            .await
            .unwrap();
    let repaired_bytes = reader_after
        .read_raw(payload_offset, payload_len.min(1024) as usize)
        .await
        .unwrap();

    assert_eq!(
        repaired_bytes, original_bytes,
        "repaired bytes should exactly match original"
    );

    let mut archive_reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let verify_stats = archive_reader.verify().await.unwrap();
    assert!(verify_stats.is_ok(), "archive should verify after repair");
    assert!(!verify_stats.needs_repair(), "should not need repair");

    let extract_dir = temp_dir.path().join("extract");
    archive_reader
        .extract_all(&ExtractOptions::new(&extract_dir))
        .await
        .unwrap();
    assert_eq!(
        fs::read(extract_dir.join("payload.bin")).unwrap(),
        payload,
        "extracted payload should match original"
    );
}

#[tokio::test]
async fn test_matrix_repair_cli_style_offset_5000_corruption() {
    let temp_dir = TempDir::new().unwrap();
    let archive_path = temp_dir.path().join("matrix_cli.era");
    let payload = deterministic_payload(128 * 1024 * 1024);

    let mut writer = ArchiveWriterBuilder::new(&archive_path)
        .password(PASSWORD)
        .enable_erasure(true)
        .erasure_config(ERASURE_4_PLUS_2)
        .volume_count(6)
        .build()
        .await
        .unwrap();

    writer.add_bytes("payload.bin", &payload).await.unwrap();
    writer.finalize().await.unwrap();

    let vol0_path = &archive_path;

    let backend = LocalStorageBackend::new(vol0_path.parent().unwrap());
    let reader = VolumeReader::open(&backend, Path::new(vol0_path.file_name().unwrap()))
        .await
        .unwrap();
    drop(reader);

    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(vol0_path)
        .unwrap();
    file.seek(SeekFrom::Start(5000)).unwrap();
    let mut buf = vec![0u8; 100];
    let n = file.read(&mut buf).unwrap();
    for b in &mut buf[..n] {
        *b = !*b;
    }
    file.seek(SeekFrom::Start(5000)).unwrap();
    file.write_all(&buf[..n]).unwrap();
    file.flush().unwrap();
    drop(file);

    let repair_stats = repair_archive_matrix(
        &archive_path,
        PASSWORD,
        RepairOptions {
            create_backup: false,
            dry_run: false,
            continue_on_error: true,
        },
    )
    .await
    .unwrap();

    assert_eq!(
        repair_stats.unrecoverable_blocks, 0,
        "archive should be fully recoverable"
    );

    let mut archive_reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let verify_stats = archive_reader.verify().await.unwrap();
    assert!(verify_stats.is_ok(), "archive should verify after repair");
    assert!(!verify_stats.needs_repair(), "should not need repair");

    let extract_dir = temp_dir.path().join("extract");
    archive_reader
        .extract_all(&ExtractOptions::new(&extract_dir))
        .await
        .unwrap();
    assert_eq!(
        fs::read(extract_dir.join("payload.bin")).unwrap(),
        payload,
        "extracted payload should match original"
    );
}

#[tokio::test]
async fn test_matrix_repair_corrupted_parity_length_does_not_drift() {
    let temp_dir = TempDir::new().unwrap();
    let (archive_path, payload) =
        create_matrix_archive(&temp_dir, "matrix_parity.era", 256 * 1024, false).await;

    let strategy = era_common::MatrixDistributionStrategy::RotatingOffset;
    let vol_idx = strategy.calculate_volume(4, 0, 6).unwrap();
    assert_eq!(vol_idx, 4, "block 0 shard 4 should be on volume 4");

    let vol4 = archive_path.with_extension("era.004");
    corrupt_shard_header_field(&vol4, 0, 1).await;

    eprintln!("Starting parity repair...");
    let repair_stats = repair_archive_matrix(
        &archive_path,
        PASSWORD,
        RepairOptions {
            create_backup: false,
            dry_run: false,
            continue_on_error: true,
        },
    )
    .await
    .unwrap();
    eprintln!("Parity repair stats: {:?}", repair_stats);

    assert_eq!(
        repair_stats.unrecoverable_blocks, 0,
        "archive should remain recoverable"
    );

    eprintln!("Opening for verify...");
    let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let verify_stats = reader.verify().await.unwrap();
    assert!(verify_stats.is_ok(), "archive should verify");
    assert!(!verify_stats.needs_repair(), "should not need repair");

    let extract_dir = temp_dir.path().join("extract");
    reader
        .extract_all(&ExtractOptions::new(&extract_dir))
        .await
        .unwrap();
    assert_eq!(fs::read(extract_dir.join("payload.bin")).unwrap(), payload);
}

#[tokio::test]
async fn test_matrix_repair_reconciles_corrupted_first_prefix_copy() {
    let temp_dir = TempDir::new().unwrap();
    let (archive_path, payload) =
        create_matrix_archive(&temp_dir, "matrix_prefix.era", 256 * 1024, false).await;

    let strategy = era_common::MatrixDistributionStrategy::RotatingOffset;
    let vol_idx = strategy.calculate_volume(0, 0, 6).unwrap();
    assert_eq!(vol_idx, 0, "block 0 shard 0 should be on volume 0");

    let vol0 = &archive_path;
    corrupt_matrix_shard_prefix(vol0, 1024).await;

    let repair_stats = repair_archive_matrix(
        &archive_path,
        PASSWORD,
        RepairOptions {
            create_backup: false,
            dry_run: false,
            continue_on_error: true,
        },
    )
    .await
    .unwrap();

    assert_eq!(
        repair_stats.unrecoverable_blocks, 0,
        "must not drift or report unrecoverable blocks"
    );
    assert!(
        repair_stats.errors.is_empty(),
        "no repair errors: {:?}",
        repair_stats.errors
    );

    let second_pass = repair_archive_matrix(
        &archive_path,
        PASSWORD,
        RepairOptions {
            create_backup: false,
            dry_run: false,
            continue_on_error: true,
        },
    )
    .await
    .unwrap();

    assert_eq!(
        second_pass.unrecoverable_blocks, 0,
        "second pass must also be clean"
    );
    assert!(
        second_pass.errors.is_empty(),
        "second pass errors: {:?}",
        second_pass.errors
    );

    let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let verify_stats = reader.verify().await.unwrap();
    assert!(verify_stats.is_ok(), "must verify after repair");
    assert!(!verify_stats.needs_repair(), "must not need repair");

    let extract_dir = temp_dir.path().join("extract");
    reader
        .extract_all(&ExtractOptions::new(&extract_dir))
        .await
        .unwrap();
    assert_eq!(fs::read(extract_dir.join("payload.bin")).unwrap(), payload);
}

#[tokio::test]
async fn test_matrix_repair_does_not_trust_non_consensus_prefixes() {
    let temp_dir = TempDir::new().unwrap();
    let (archive_path, payload) =
        create_matrix_archive(&temp_dir, "matrix_prefix_consensus.era", 256 * 1024, false).await;

    let strategy = era_common::MatrixDistributionStrategy::RotatingOffset;
    let total_volumes = 6;

    for shard_idx in
        0..(ERASURE_4_PLUS_2.data_shards as usize + ERASURE_4_PLUS_2.parity_shards as usize)
    {
        let vol_idx = strategy
            .calculate_volume(shard_idx, 0, total_volumes)
            .unwrap();
        let vol_path = if vol_idx == 0 {
            archive_path.clone()
        } else {
            archive_path.with_extension(format!("era.{:03}", vol_idx))
        };
        let bogus_len = 1024u32 * (shard_idx as u32 + 1);
        corrupt_matrix_shard_prefix(&vol_path, bogus_len).await;
    }

    let repair_stats = repair_archive_matrix(
        &archive_path,
        PASSWORD,
        RepairOptions {
            create_backup: false,
            dry_run: false,
            continue_on_error: true,
        },
    )
    .await
    .unwrap();

    assert_eq!(
        repair_stats.unrecoverable_blocks, 0,
        "must fall back to headers and not drift"
    );
    assert!(
        repair_stats.errors.is_empty(),
        "no repair errors: {:?}",
        repair_stats.errors
    );

    let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let verify_stats = reader.verify().await.unwrap();
    assert!(verify_stats.is_ok(), "must verify after repair");
    assert!(!verify_stats.needs_repair(), "must not need repair");

    let extract_dir = temp_dir.path().join("extract");
    reader
        .extract_all(&ExtractOptions::new(&extract_dir))
        .await
        .unwrap();
    assert_eq!(fs::read(extract_dir.join("payload.bin")).unwrap(), payload);
}
