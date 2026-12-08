use era_common::{
    compute_shard_crc, ArchiveConfig, BlockHeader, BlockId, BlockType, CompressionAlgorithm,
    EraError, ErasureCodeConfig, ShardHeader,
};
use era_crypto::{
    compute_catalog_commitment, encrypt_with_context_for_type, AeadContext,
    XChaCha20Poly1305Context, NONCE_SIZE,
};
use era_engine::{
    repack_archive_with_builder, repair_archive, ArchiveReader, ArchiveWriter, ExtractOptions,
    RepairOptions,
};
use era_storage::LocalStorageBackend;
use era_volume::{Footer, VolumeReader, DATA_REGION_START, FOOTER_SIZE, HEADER_SIZE};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use tempfile::TempDir;

const PASSWORD: &str = "r1-11-read-verify-repair-pw";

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

#[tokio::test]
async fn r1_11_r3_007_embedded_index_commitment_checked_and_damage_reports_degraded() {
    let temp = TempDir::new().unwrap();

    // Case A: Single-volume archive whose embedded MetaIndex is valid AEAD ciphertext
    // (attacker or stale generation) whose content mismatches manifest.index_commitment.
    {
        let archive_path = temp.path().join("tampered_index.era");
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(fast_non_ec_config())
            .enable_erasure(false)
            .enable_small_file_packing(false)
            .build()
            .await
            .unwrap();
        let p1 = b"alpha-chunk-for-index-commitment";
        let p2 = b"beta-chunk-for-index-commitment";
        writer.add_bytes("a.bin", p1).await.unwrap();
        writer.add_bytes("b.bin", p2).await.unwrap();
        writer.finalize().await.unwrap();

        let h1 = era_crypto::hash(p1);
        let h2 = era_crypto::hash(p2);
        let max_hash = if h1 > h2 { h1 } else { h2 };

        let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
        reader.load_catalog().await.unwrap();
        let backend = LocalStorageBackend::new(temp.path());
        let vol = VolumeReader::open(&backend, Path::new("tampered_index.era"))
            .await
            .unwrap();
        let footer = vol.footer().unwrap().clone();
        let hdr = vol.header().clone();
        assert!(footer.has_index(), "fixture must carry embedded index");

        let index_offset = footer.index_offset();
        let enc_len = usize::try_from(footer.index_size()).unwrap();
        let raw_bytes = fs::read(&archive_path).unwrap();
        let block_start = usize::try_from(index_offset).unwrap() + BlockHeader::SIZE;
        let encrypted_payload = &raw_bytes[block_start..block_start + enc_len];

        let mut index_nonce_context = *hdr.salt();
        index_nonce_context[0..4].copy_from_slice(b"IDX\x01");
        let block_id = BlockId::new(u64::from(footer.index_block_id()));
        let volume_index = u32::from(hdr.volume_sequence());
        let derived_key = reader
            .session()
            .derive_block_key(
                reader.volume_key(),
                block_id.sequence(),
                &index_nonce_context,
            )
            .unwrap()
            .to_derived_key()
            .unwrap();

        let mut plaintext = era_crypto::decrypt_with_context_for_type(
            &derived_key,
            &index_nonce_context,
            hdr.archive_id().0.as_bytes(),
            hdr.epoch_id(),
            volume_index,
            BlockType::IndexManifest,
            block_id,
            encrypted_payload,
        )
        .unwrap()
        .to_vec();

        let pos = plaintext
            .windows(32)
            .position(|w| w == max_hash.as_bytes())
            .expect("max_hash must appear inside MetaIndex PagePointer");
        plaintext[pos..pos + 32].copy_from_slice(&[0xFF; 32]);

        let reencrypted = encrypt_with_context_for_type(
            &derived_key,
            &index_nonce_context,
            hdr.archive_id().0.as_bytes(),
            hdr.epoch_id(),
            volume_index,
            BlockType::IndexManifest,
            block_id,
            &plaintext,
        )
        .unwrap();
        assert_eq!(reencrypted.len(), enc_len);

        let new_block_hdr = BlockHeader::new(
            BlockType::IndexManifest,
            footer.index_size(),
            compute_shard_crc(&reencrypted),
        );
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&archive_path)
            .unwrap();
        f.seek(SeekFrom::Start(index_offset)).unwrap();
        f.write_all(&new_block_hdr.to_bytes()).unwrap();
        f.write_all(&reencrypted).unwrap();
        f.sync_all().unwrap();
        drop(vol);
        drop(reader);

        let mut check_reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
        let err = check_reader
            .ensure_embedded_index_recovered()
            .await
            .expect_err("ensure_embedded_index_recovered must verify manifest index_commitment");
        assert!(
            matches!(err, EraError::IndexCommitmentMismatch),
            "expected IndexCommitmentMismatch, got {err:?}"
        );

        let mut verify_reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
        let stats = verify_reader.verify().await.unwrap();
        assert!(
            !stats.archive_health.is_healthy(),
            "verify must not report Healthy when embedded index fails commitment, got {stats:?}"
        );
    }

    // Case B: 2-volume archive where Volume 0's embedded index is corrupted (Volume 1 fallback succeeds):
    // verify() must warn and report Degraded instead of silently returning Healthy.
    {
        let archive_path = temp.path().join("vol0_bad_index.era");
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(fast_non_ec_config())
            .enable_erasure(false)
            .volume_count(2)
            .build()
            .await
            .unwrap();
        writer
            .add_bytes("hello.bin", b"multi-volume index redundancy check")
            .await
            .unwrap();
        writer.finalize().await.unwrap();

        let backend = LocalStorageBackend::new(temp.path());
        let vol0 = VolumeReader::open(&backend, Path::new("vol0_bad_index.era"))
            .await
            .unwrap();
        let index_offset = vol0.footer().unwrap().index_offset();
        drop(vol0);

        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&archive_path)
            .unwrap();
        let payload_offset = index_offset + BlockHeader::SIZE as u64;
        f.seek(SeekFrom::Start(payload_offset)).unwrap();
        let mut b = [0u8; 1];
        f.read_exact(&mut b).unwrap();
        f.seek(SeekFrom::Start(payload_offset)).unwrap();
        f.write_all(&[b[0] ^ 0xFF]).unwrap();
        f.sync_all().unwrap();

        let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
        let stats = reader.verify().await.unwrap();
        assert!(
            stats.archive_health.is_degraded(),
            "verify must report Degraded when Volume 0 embedded index is corrupted, got {:?}",
            stats.archive_health
        );
        drop(reader);

        repair_archive(&archive_path, PASSWORD, RepairOptions::default())
            .await
            .expect("repair_archive must restore Volume 0 embedded index from sibling volume 1");

        let mut repaired_reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
        let repaired_stats = repaired_reader.verify().await.unwrap();
        assert!(
            repaired_stats.archive_health.is_healthy()
                && repaired_stats.warnings.is_empty()
                && repaired_stats.errors.is_empty(),
            "verify after embedded index repair must be Healthy with zero warnings/errors, got {repaired_stats:?}"
        );
    }
}

#[tokio::test]
async fn r1_11_r3_009_damaged_manifest_replica_reports_degraded() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("bad_manifest_replica.era");
    let mut writer = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(fast_non_ec_config())
        .enable_erasure(false)
        .volume_count(2)
        .build()
        .await
        .unwrap();
    writer
        .add_bytes("item.txt", b"manifest replica check")
        .await
        .unwrap();
    writer.finalize().await.unwrap();

    let backend = LocalStorageBackend::new(temp.path());
    let vol0 = VolumeReader::open(&backend, Path::new("bad_manifest_replica.era"))
        .await
        .unwrap();
    let manifest_offset = vol0.footer().unwrap().manifest_offset();
    drop(vol0);

    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&archive_path)
        .unwrap();
    let payload_offset = manifest_offset + BlockHeader::SIZE as u64;
    f.seek(SeekFrom::Start(payload_offset)).unwrap();
    let mut b = [0u8; 1];
    f.read_exact(&mut b).unwrap();
    f.seek(SeekFrom::Start(payload_offset)).unwrap();
    f.write_all(&[b[0] ^ 0xFF]).unwrap();
    f.sync_all().unwrap();

    let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let stats = reader.verify().await.unwrap();
    assert!(
        stats.archive_health.is_degraded(),
        "verify must report Degraded when Volume 0 manifest replica is damaged, got {:?}",
        stats.archive_health
    );

    let repair = repair_archive(&archive_path, PASSWORD, RepairOptions::default())
        .await
        .unwrap();
    assert!(repair.fully_repaired());

    let mut repaired_reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let repaired_stats = repaired_reader.verify().await.unwrap();
    assert!(
        repaired_stats.is_healthy(),
        "verify must report Healthy after manifest replica repair, got {:?}",
        repaired_stats.archive_health
    );
    assert!(repaired_stats.warnings.is_empty());
    assert!(repaired_stats.errors.is_empty());
}

#[tokio::test]
async fn r1_11_r3_008_local_manifest_header_digest_is_enforced_when_by_sequence_empty() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("local_digest_only.era");
    let mut writer = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(fast_non_ec_config())
        .enable_erasure(false)
        .build()
        .await
        .unwrap();
    writer
        .add_bytes("a.txt", b"hello local digest")
        .await
        .unwrap();
    writer.finalize().await.unwrap();

    // Tamper padding byte at offset 4090 inside BOTH primary and backup SuperHeaders,
    // and replace the manifest with a local-digest-only replica committed to the untampered header.
    let raw = fs::read(&archive_path).unwrap();
    let header_bytes = raw[..HEADER_SIZE].to_vec();
    let header = era_volume::SuperHeader::from_bytes(&header_bytes).unwrap();
    let footer = Footer::from_bytes(&raw[raw.len() - FOOTER_SIZE..]).unwrap();
    let original_digest: [u8; 32] = *blake3::hash(&header_bytes).as_bytes();

    let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    reader.load_catalog().await.unwrap();
    let catalog_bytes = reader.catalog().unwrap().to_bytes().unwrap();
    let mut manifest = reader.manifest().unwrap().clone();
    manifest.catalog_commitment = compute_catalog_commitment(&catalog_bytes);

    let legacy_manifest_bytes = manifest.to_bytes_with_header_digest(original_digest);
    let man_offset = usize::try_from(footer.manifest_offset()).unwrap();
    let man_block_id = BlockId::new(u64::from(footer.manifest_block_id()));
    let bk = reader
        .session()
        .derive_block_key(reader.volume_key(), man_block_id.sequence(), header.salt())
        .unwrap()
        .to_derived_key()
        .unwrap();
    let nonce = [0x42u8; NONCE_SIZE];
    let aad = era_crypto::build_aad(
        header.archive_id().0.as_bytes(),
        header.epoch_id(),
        BlockType::Manifest,
        0,
        man_block_id,
    );
    let cipher = XChaCha20Poly1305Context::from_derived_key(&bk)
        .unwrap()
        .encrypt(&nonce, &aad, &legacy_manifest_bytes)
        .unwrap();
    let mut payload = Vec::with_capacity(NONCE_SIZE + cipher.len());
    payload.extend_from_slice(&nonce);
    payload.extend_from_slice(&cipher);

    let man_hdr = BlockHeader::new(
        BlockType::Manifest,
        u32::try_from(payload.len()).unwrap(),
        compute_shard_crc(&payload),
    );
    let backup_offset = man_offset + BlockHeader::SIZE + payload.len();
    let mut tampered_header = header_bytes.clone();
    tampered_header[4090] ^= 0xFF;

    let mut out = raw[..man_offset].to_vec();
    out[..HEADER_SIZE].copy_from_slice(&tampered_header);
    out.extend_from_slice(&man_hdr.to_bytes());
    out.extend_from_slice(&payload);
    out.extend_from_slice(&tampered_header);

    let new_footer = Footer::with_catalog(
        u64::try_from(backup_offset).unwrap(),
        footer.block_count(),
        footer.sequence_number(),
        footer.catalog_offset(),
        footer.catalog_size(),
        footer.catalog_block_id(),
        footer.last_checkpoint_offset(),
        footer.last_checkpoint_block_id(),
        footer.manifest_block_id(),
        footer.index_offset(),
        footer.index_size(),
        footer.index_block_id(),
        u64::try_from(backup_offset).unwrap(),
        u64::try_from(man_offset).unwrap(),
    );
    let footer_bytes = new_footer.to_bytes().unwrap();
    if out.len() >= HEADER_SIZE + FOOTER_SIZE && &out[HEADER_SIZE..HEADER_SIZE + 4] == b"ERAF" {
        out[HEADER_SIZE..HEADER_SIZE + FOOTER_SIZE].copy_from_slice(&footer_bytes);
    }
    out.extend_from_slice(&footer_bytes);
    fs::write(&archive_path, out).unwrap();
    drop(reader);

    let err = ArchiveReader::open(&archive_path, PASSWORD)
        .await
        .err()
        .expect("local header digest must reject tampered primary/backup headers");
    assert!(
        matches!(err, EraError::IntegrityError(_)),
        "expected IntegrityError for local digest mismatch, got {err:?}"
    );
}

#[tokio::test]
async fn r1_11_r2_08_repair_and_extract_reject_shard_over_16_mib() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("oversized_ec.era");
    let mut writer = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(fast_ec_config(2, 1))
        .erasure_config(ErasureCodeConfig::new(2, 1))
        .volume_count(1)
        .target_block_size(4096)
        .build()
        .await
        .unwrap();
    writer
        .add_bytes("small.bin", b"shard limit check")
        .await
        .unwrap();
    writer.finalize().await.unwrap();

    // First shard prefix in single-volume 2:1 archive is at DATA_REGION_START;
    // overwrite reconciled prefix[0] copies across the stripe to claim 17 MiB (> 16 MiB, < 256 MiB).
    let oversized: u32 = 17 * 1024 * 1024;
    let raw = fs::read(&archive_path).unwrap();
    let mut pos = usize::try_from(DATA_REGION_START).unwrap();
    let mut prefix = Vec::with_capacity(8);
    prefix.extend_from_slice(&oversized.to_le_bytes());
    prefix.extend_from_slice(&raw[pos + 4..pos + 8]);

    let mut mutated = raw.clone();
    for _ in 0..3 {
        let hdr_start = pos + 8;
        let hdr = ShardHeader::from_bytes(&raw[hdr_start..hdr_start + ShardHeader::SIZE]).unwrap();
        mutated[pos..pos + 8].copy_from_slice(&prefix);
        mutated[hdr_start..hdr_start + 4].copy_from_slice(&oversized.to_le_bytes());
        pos = hdr_start + ShardHeader::SIZE + usize::try_from(hdr.length).unwrap();
    }
    fs::write(&archive_path, mutated).unwrap();

    let repair_err = repair_archive(
        &archive_path,
        PASSWORD,
        RepairOptions {
            create_backup: false,
            dry_run: true,
            continue_on_error: false,
        },
    )
    .await
    .expect_err("repair must reject shards exceeding 16 MiB");
    let msg = repair_err.to_string();
    assert!(
        msg.contains("16777216")
            || matches!(
                repair_err,
                EraError::ShardTooLarge {
                    max_size: 16_777_216,
                    ..
                }
            ),
        "repair must enforce 16 MiB MAX_SHARD_SIZE, got {repair_err:?}"
    );

    let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let extract_err = reader
        .extract_all(&ExtractOptions::new(temp.path().join("out")))
        .await
        .expect_err("extract must reject shards exceeding 16 MiB");
    assert!(
        matches!(
            extract_err,
            EraError::ShardTooLarge {
                max_size: 16_777_216,
                ..
            }
        ),
        "extract must enforce 16 MiB MAX_SHARD_SIZE, got {extract_err:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn r1_11_new_repair_03_refuses_symlink_archive_and_symlink_backup() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new().unwrap();
    let real_archive = temp.path().join("damaged.era");
    let mut writer = ArchiveWriter::builder(&real_archive)
        .password(PASSWORD)
        .config(fast_ec_config(2, 1))
        .erasure_config(ErasureCodeConfig::new(2, 1))
        .volume_count(1)
        .build()
        .await
        .unwrap();
    writer
        .add_bytes("a.txt", b"repair symlink safety")
        .await
        .unwrap();
    writer.finalize().await.unwrap();

    // Corrupt byte in shard 0 payload so repair actually needs to write.
    let mut raw = fs::read(&real_archive).unwrap();
    let payload_byte = usize::try_from(DATA_REGION_START).unwrap() + 8 + ShardHeader::SIZE;
    raw[payload_byte] ^= 0xFF;
    fs::write(&real_archive, &raw).unwrap();

    // 1) Symlink at .era.bak destination (even broken symlink or pointing to victim) must be refused.
    let victim_bak = temp.path().join("victim_bak.txt");
    fs::write(&victim_bak, b"precious victim").unwrap();
    let bak_link = real_archive.with_extension("era.bak");
    symlink(&victim_bak, &bak_link).unwrap();

    let bak_err = repair_archive(
        &real_archive,
        PASSWORD,
        RepairOptions {
            create_backup: true,
            dry_run: false,
            continue_on_error: true,
        },
    )
    .await
    .expect_err("repair must refuse writing backup through a symlink");
    assert!(
        matches!(bak_err, EraError::Security(_)),
        "expected Security error for symlink backup target, got {bak_err:?}"
    );
    assert_eq!(fs::read(&victim_bak).unwrap(), b"precious victim");
    fs::remove_file(&bak_link).unwrap();

    // 2) Symlink archive path itself must be refused when applying in-place repairs.
    let link_archive = temp.path().join("symlink_archive.era");
    symlink(&real_archive, &link_archive).unwrap();
    let archive_before = fs::read(&real_archive).unwrap();

    let link_err = repair_archive(
        &link_archive,
        PASSWORD,
        RepairOptions {
            create_backup: false,
            dry_run: false,
            continue_on_error: true,
        },
    )
    .await
    .expect_err("repair must refuse modifying archive through a symlink path");
    assert!(
        matches!(
            link_err,
            EraError::Security(_) | EraError::PermissionDenied { .. }
        ) || matches!(link_err, EraError::Io(ref e) if e.kind() == std::io::ErrorKind::PermissionDenied),
        "expected Security or PermissionDenied error for symlink archive path, got {link_err:?}"
    );
    assert_eq!(fs::read(&real_archive).unwrap(), archive_before);
}

#[tokio::test]
async fn r1_11_new_repair_04_dry_run_leaves_archive_and_backup_untouched() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("dry_run.era");
    let mut writer = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(fast_ec_config(2, 1))
        .erasure_config(ErasureCodeConfig::new(2, 1))
        .volume_count(1)
        .build()
        .await
        .unwrap();
    writer
        .add_bytes("a.txt", b"dry run repair verification")
        .await
        .unwrap();
    writer.finalize().await.unwrap();

    let mut raw = fs::read(&archive_path).unwrap();
    let payload_byte = usize::try_from(DATA_REGION_START).unwrap() + 8 + ShardHeader::SIZE;
    raw[payload_byte] ^= 0xFF;
    fs::write(&archive_path, &raw).unwrap();

    let stats = repair_archive(
        &archive_path,
        PASSWORD,
        RepairOptions {
            create_backup: true,
            dry_run: true,
            continue_on_error: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(stats.corrupted_shards_found, 1);
    assert_eq!(stats.shards_repaired, 0);
    assert!(stats.is_repairable());
    assert!(!stats.fully_repaired());
    assert_eq!(fs::read(&archive_path).unwrap(), raw);
    assert!(!archive_path.with_extension("era.bak").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn r1_11_new_repack_02_03_rejects_symlinks_collisions_and_cleans_partials() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new().unwrap();
    let src_base = temp.path().join("source.era");
    let mut writer = ArchiveWriter::builder(&src_base)
        .password(PASSWORD)
        .config(fast_non_ec_config())
        .enable_erasure(false)
        .volume_count(2)
        .build()
        .await
        .unwrap();
    writer
        .add_bytes("file1.bin", &vec![0x5Au8; 64 * 1024])
        .await
        .unwrap();
    writer.finalize().await.unwrap();
    let src_vol1 = era_volume::volume_path(&src_base, 1);
    assert!(
        src_vol1.exists(),
        "multi-volume source fixture must create .001"
    );

    // 1) Refuse symlink output target without touching victim
    let victim = temp.path().join("repack_victim.era");
    fs::write(&victim, b"do not clobber").unwrap();
    let symlink_out = temp.path().join("out_link.era");
    symlink(&victim, &symlink_out).unwrap();
    let dest_builder = ArchiveWriter::builder(&symlink_out)
        .password(PASSWORD)
        .config(fast_non_ec_config());
    let providers = vec![Box::new(era_engine::auth::PasswordProvider::new(
        PASSWORD.to_string(),
    )) as _];
    let sym_err = repack_archive_with_builder(&src_base, &symlink_out, providers, dest_builder)
        .await
        .expect_err("repack must refuse symlink output path");
    assert!(
        matches!(sym_err, EraError::Security(_) | EraError::InvalidConfig(_)),
        "expected Security or InvalidConfig for symlink output, got {sym_err:?}"
    );
    assert_eq!(fs::read(&victim).unwrap(), b"do not clobber");

    // 2) Refuse output colliding with secondary volume of multi-volume source
    let before_vol1 = fs::read(&src_vol1).unwrap();
    let dest_builder = ArchiveWriter::builder(&src_vol1)
        .password(PASSWORD)
        .config(fast_non_ec_config());
    let providers = vec![Box::new(era_engine::auth::PasswordProvider::new(
        PASSWORD.to_string(),
    )) as _];
    let col_err = repack_archive_with_builder(&src_base, &src_vol1, providers, dest_builder)
        .await
        .expect_err("repack must refuse output colliding with source volume .001");
    assert!(
        matches!(col_err, EraError::InvalidConfig(_)),
        "expected InvalidConfig collision error, got {col_err:?}"
    );
    assert_eq!(fs::read(&src_vol1).unwrap(), before_vol1);

    // 3) Mid-write repack failure removes partial volume files created during this run,
    //    while leaving pre-existing directory trap untouched.
    let partial_src = temp.path().join("big_src.era");
    let mut cfg = fast_non_ec_config();
    cfg.block.target_size = 512 * 1024;
    let mut bw = ArchiveWriter::builder(&partial_src)
        .password(PASSWORD)
        .config(cfg.clone())
        .enable_erasure(false)
        .enable_cdc(false)
        .enable_small_file_packing(false)
        .build()
        .await
        .unwrap();
    // 1.5 MiB non-repeating payload forces volume rotation once max_volume_size is 1 MiB.
    let mut big_payload = vec![0u8; 1_572_864];
    let mut rng_state: u64 = 0x9E37_79B9_7F4A_7C15;
    for chunk in big_payload.chunks_mut(8) {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        let bytes = rng_state.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    bw.add_bytes("large.bin", &big_payload).await.unwrap();
    bw.finalize().await.unwrap();

    let out_base = temp.path().join("partial_out.era");
    let out_vol1_trap = era_volume::volume_path(&out_base, 1);
    fs::create_dir_all(&out_vol1_trap).unwrap();

    let dest_builder = ArchiveWriter::builder(&out_base)
        .password(PASSWORD)
        .config(cfg)
        .enable_erasure(false)
        .enable_cdc(false)
        .enable_small_file_packing(false)
        .max_volume_size(1_048_576);
    let providers = vec![Box::new(era_engine::auth::PasswordProvider::new(
        PASSWORD.to_string(),
    )) as _];
    let fail_res =
        repack_archive_with_builder(&partial_src, &out_base, providers, dest_builder).await;
    assert!(
        fail_res.is_err(),
        "rotation into directory trap must fail repack mid-write"
    );
    assert!(
        !out_base.exists(),
        "partial output volume 0 must be cleaned up when repack fails after build()"
    );
    assert!(
        out_vol1_trap.is_dir(),
        "pre-existing path must not be removed during partial repack cleanup"
    );
}
