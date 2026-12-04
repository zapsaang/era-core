use bytes::Bytes;
use era_common::{
    compute_shard_crc, ArchiveConfig, BlockHeader, BlockId, BlockType, CompressionAlgorithm,
    EraError, ErasureCodeConfig, ShardHeader,
};
use era_crypto::{
    compute_catalog_commitment, compute_index_commitment, AeadContext, Nonce,
    XChaCha20Poly1305Context,
};
use era_engine::{
    repair_archive, ArchiveReader, ArchiveWriter, ExtractOptions, RepairOptions,
    MIN_ARCHIVE_VOLUME_SIZE,
};
use era_ingest::FileEntry;
use era_packing::SessionBlockBuilder;
use era_storage::LocalStorageBackend;
use era_volume::{
    volume_path, Footer, SuperHeader, VolumeReader, DATA_REGION_START, FOOTER_SIZE, HEADER_SIZE,
};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use tempfile::TempDir;

const PASSWORD: &str = "r4-step10-read-verify-repair-pw";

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

fn deterministic_bytes(seed: u8, len: usize) -> Vec<u8> {
    let mut state = u64::from(seed).wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push((state >> 24) as u8);
    }
    out
}

fn overwrite_both_footers(vol_path: &Path, footer: &Footer) {
    let bytes = footer.to_bytes().unwrap();
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(vol_path)
        .unwrap();
    let len = f.metadata().unwrap().len();
    f.seek(SeekFrom::Start(HEADER_SIZE as u64)).unwrap();
    f.write_all(&bytes).unwrap();
    f.seek(SeekFrom::Start(len - FOOTER_SIZE as u64)).unwrap();
    f.write_all(&bytes).unwrap();
    f.sync_all().unwrap();
}

#[tokio::test]
async fn r4_h10_oversized_stripe_prefix_with_missing_volume_is_rejected_without_oom() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r4_h10_oom_prefix.era");

    let mut cfg = fast_ec_config(2, 1);
    cfg.block.target_size = 4096;
    let mut writer = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(cfg)
        .erasure_config(ErasureCodeConfig::new(2, 1))
        .volume_count(3)
        .enable_cdc(false)
        .enable_small_file_packing(false)
        .target_block_size(4096)
        .build()
        .await
        .unwrap();
    let d1 = deterministic_bytes(0x11, 4096);
    let d2 = deterministic_bytes(0x22, 4096);
    writer.add_bytes("f1.bin", &d1).await.unwrap();
    writer.add_bytes("f2.bin", &d2).await.unwrap();
    writer.finalize().await.unwrap();

    // Remove volume 0 so shard 0 (data shard 0) is missing from surviving prefix reads,
    // and inflate stripe-0 prefix word 0 (length of missing shard 0) to 32 MiB (> MAX_SHARD_SIZE)
    // on BOTH surviving volumes 1 and 2 so reconcile_stripe_prefixes agrees on 32 MiB.
    let bogus_len: u32 = 32 * 1024 * 1024;
    fs::remove_file(volume_path(&archive_path, 0)).unwrap();
    for seq in [1u16, 2u16] {
        let p = volume_path(&archive_path, seq);
        let mut f = OpenOptions::new().read(true).write(true).open(&p).unwrap();
        f.seek(SeekFrom::Start(DATA_REGION_START)).unwrap();
        f.write_all(&bogus_len.to_le_bytes()).unwrap();
        f.sync_all().unwrap();
    }

    let vol1 = volume_path(&archive_path, 1);
    let mut reader = ArchiveReader::open(&vol1, PASSWORD).await.unwrap();
    let vstats = reader.verify().await.unwrap();
    assert!(
        !vstats.is_ok()
            && vstats.errors.iter().any(|e| {
                e.contains("exceeds maximum")
                    || e.contains("ShardTooLarge")
                    || e.contains("Shard too large")
                    || e.contains("Shard length")
            }),
        "R4-H10: verify must reject >MAX_SHARD_SIZE arbitrated stripe length cleanly, got {vstats:?}"
    );

    let rep = repair_archive(&vol1, PASSWORD, RepairOptions::default()).await;
    assert!(
        matches!(
            rep,
            Err(EraError::ShardTooLarge { .. } | EraError::ErasureError(_))
        ),
        "R4-H10: repair must reject >MAX_SHARD_SIZE stripe length cleanly, got {rep:?}"
    );
}

#[tokio::test]
async fn r4_h11_retired_volume_after_inline_checkpoint_preserves_post_checkpoint_blocks() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r4_h11_retired_ckpt.era");
    let mut cfg = fast_non_ec_config();
    cfg.block.target_size = 64 * 1024;

    let before = deterministic_bytes(0x31, 300 * 1024);
    let after1 = deterministic_bytes(0x41, 512 * 1024);
    let after2 = deterministic_bytes(0x51, 512 * 1024);
    let after3 = deterministic_bytes(0x61, 512 * 1024);

    let mut writer = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(cfg)
        .enable_erasure(false)
        .enable_cdc(false)
        .enable_small_file_packing(false)
        .enable_checkpoint(true)
        .max_volume_size(MIN_ARCHIVE_VOLUME_SIZE)
        .build()
        .await
        .unwrap();
    writer.add_bytes("before.bin", &before).await.unwrap();
    writer.commit_checkpoint().await.unwrap();
    // Write enough additional blocks on Vol 0 and rotate into Vol 1 before finalize().
    writer.add_bytes("after1.bin", &after1).await.unwrap();
    writer.add_bytes("after2.bin", &after2).await.unwrap();
    writer.add_bytes("after3.bin", &after3).await.unwrap();
    writer.finalize().await.unwrap();

    assert!(
        volume_path(&archive_path, 1).exists(),
        "test requires multi-volume rotation after checkpoint on Vol 0"
    );

    // Ensure Vol 0 footer still carries last_checkpoint_offset < data_end_offset as observed in retired volumes,
    // OR check directly: if writer kept last_checkpoint_offset on Vol 0 or if we verify with a footer carrying
    // last_checkpoint_offset from Vol 0's inline checkpoint.
    let backend = LocalStorageBackend::new(temp.path());
    let vol0_name = archive_path.file_name().unwrap();
    let r0 = VolumeReader::open(&backend, Path::new(vol0_name))
        .await
        .unwrap();
    let orig_f0 = r0.footer().unwrap().clone();
    drop(r0);
    if orig_f0.last_checkpoint_offset() == 0 {
        // Scan Vol 0 data region to find the real inline Checkpoint block offset and record it in Vol 0 footer
        // to reproduce retired-volume last_checkpoint_offset < data_end_offset deterministically.
        let raw0 = fs::read(&archive_path).unwrap();
        let mut off = DATA_REGION_START as usize;
        let mut ckpt_off = 0u64;
        while off + BlockHeader::SIZE <= orig_f0.data_end_offset() as usize {
            let hdr = BlockHeader::from_bytes(&raw0[off..off + BlockHeader::SIZE]).unwrap();
            if hdr.block_type == BlockType::Checkpoint {
                ckpt_off = off as u64;
                break;
            }
            off += BlockHeader::SIZE + hdr.length as usize;
        }
        assert!(
            ckpt_off > DATA_REGION_START,
            "Vol 0 must contain the inline checkpoint block"
        );
        let patched_f0 = Footer::builder(
            orig_f0.data_end_offset(),
            orig_f0.block_count(),
            orig_f0.sequence_number(),
        )
        .catalog(
            orig_f0.catalog_offset(),
            orig_f0.catalog_size(),
            orig_f0.catalog_block_id(),
        )
        .checkpoint(ckpt_off, 1)
        .manifest(orig_f0.manifest_offset(), orig_f0.manifest_block_id())
        .index(
            orig_f0.index_offset(),
            orig_f0.index_size(),
            orig_f0.index_block_id(),
        )
        .backup_header(orig_f0.backup_header_offset())
        .build();
        overwrite_both_footers(&archive_path, &patched_f0);
    }

    let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let vstats = reader.verify().await.unwrap();
    assert!(
        vstats.is_healthy() && vstats.is_ok(),
        "R4-H11: post-checkpoint data blocks on retired volume must not be truncated: {vstats:?}"
    );
    let out = temp.path().join("out");
    reader
        .extract_all(&ExtractOptions::new(&out))
        .await
        .unwrap();
    assert_eq!(fs::read(out.join("before.bin")).unwrap(), before);
    assert_eq!(fs::read(out.join("after1.bin")).unwrap(), after1);
    assert_eq!(fs::read(out.join("after2.bin")).unwrap(), after2);
    assert_eq!(fs::read(out.join("after3.bin")).unwrap(), after3);
}

#[tokio::test]
async fn r4_h12_verify_caps_errors_and_stops_on_unbounded_corrupt_blocks() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r4_h12_many_errors.era");

    let cfg = fast_non_ec_config();
    let mut writer = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(cfg)
        .enable_erasure(false)
        .enable_small_file_packing(false)
        .build()
        .await
        .unwrap();
    writer.add_bytes("a.txt", b"hello").await.unwrap();
    writer.finalize().await.unwrap();

    // Craft a valid v8.2 archive whose data region contains 3000 zero-length corrupt BlockHeaders
    // so SessionBlockIterator yields 3000 consecutive block errors in bounded time;
    // verify_with_iterator must trip its circuit breaker well before pushing all 3000 errors.
    let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let catalog = reader.load_catalog().await.unwrap().clone();
    let backend = LocalStorageBackend::new(temp.path());
    let vol0 = VolumeReader::open(&backend, Path::new("r4_h12_many_errors.era"))
        .await
        .unwrap();
    let header = vol0.header().clone();
    let session = reader.session();
    let vk = reader.volume_key();
    let salt = *header.salt();

    let forged_path = temp.path().join("r4_h12_forged.era");
    let mut vw =
        era_volume::VolumeWriter::create(&backend, Path::new("r4_h12_forged.era"), header.clone())
            .await
            .unwrap();
    // Write 1500 zero-length headers (16 bytes each) directly into Data region
    let zero_hdr = BlockHeader::new(BlockType::Data, 0, 0).to_bytes();
    for _ in 0..1500 {
        vw.write_raw(&zero_hdr).await.unwrap();
    }
    let committed_end = vw.current_size();
    let cat_bytes = catalog.to_bytes().unwrap();
    let mut cat_framed = Vec::with_capacity(12 + cat_bytes.len());
    cat_framed.extend_from_slice(&1u32.to_le_bytes());
    cat_framed.extend_from_slice(&(cat_bytes.len() as u64).to_le_bytes());
    cat_framed.extend_from_slice(&cat_bytes);
    let cat_block = SessionBlockBuilder::new(
        session,
        vk,
        salt,
        *header.archive_id().0.as_bytes(),
        header.epoch_id(),
        0,
        Box::new(era_codec::NoCompressor),
    )
    .pack_single_with_type(
        era_common::UniqueChunk::new(
            Bytes::from(cat_framed.clone()),
            era_crypto::hash(&cat_framed),
        ),
        BlockType::Catalog,
    )
    .unwrap();
    let cat_loc = vw
        .write_canonical_block(&cat_block, BlockType::Catalog)
        .await
        .unwrap();

    let manifest = era_common::ArchiveManifest::new(
        header.epoch_id(),
        1,
        committed_end,
        compute_catalog_commitment(&cat_bytes),
        compute_index_commitment(&[]),
        vec![committed_end],
    );
    let hdr_digest = *era_crypto::hash(&header.to_bytes().unwrap()).as_bytes();
    let mbytes = manifest
        .to_bytes_with_header_digests(0, &[hdr_digest])
        .unwrap();
    let mid = BlockId::new(10);
    let mkey = session
        .derive_block_key(vk, 10, &salt)
        .unwrap()
        .to_derived_key()
        .unwrap();
    let mnonce = Nonce::generate();
    let maad = era_crypto::build_aad(
        header.archive_id().0.as_bytes(),
        header.epoch_id(),
        BlockType::Manifest,
        0,
        mid,
    );
    let mct = XChaCha20Poly1305Context::from_derived_key(&mkey)
        .unwrap()
        .encrypt(mnonce.as_bytes(), &maad, &mbytes)
        .unwrap();
    let mut mpayload = mnonce.as_bytes().to_vec();
    mpayload.extend_from_slice(&mct);
    let mloc = vw
        .write_canonical_block(
            &era_common::EncryptedMacroBlock {
                block_id: mid,
                data: Bytes::from(mpayload),
                original_size: mbytes.len() as u32,
                compressed_size: mbytes.len() as u32,
                chunk_count: 0,
            },
            BlockType::Manifest,
        )
        .await
        .unwrap();
    vw.set_manifest_info(mloc.physical_offset, 10).unwrap();
    vw.finalize_with_catalog(cat_loc.physical_offset, cat_loc.encrypted_size, 0, 0, 0, 0)
        .await
        .unwrap();
    drop(reader);

    let mut check_reader = ArchiveReader::open(&forged_path, PASSWORD).await.unwrap();
    let stats = check_reader.verify().await.unwrap();
    assert!(
        stats.errors.len() <= 1050,
        "R4-H12: verify_with_iterator must enforce circuit-breaker cap, got {} errors",
        stats.errors.len()
    );
    assert!(
        stats
            .errors
            .iter()
            .any(|e| e.contains("aborting") || e.contains("limit")),
        "R4-H12: expected explicit error-cap notice in stats.errors, got trailing {:?}",
        &stats.errors[stats.errors.len().saturating_sub(3)..]
    );
}

#[tokio::test]
async fn r4_h13_single_volume_ec_repairs_corrupt_shard0_length_and_flags_early_break_unrecoverable()
{
    // Subcase A: Corrupt Shard 0's ShardHeader.length to u32::MAX in single-volume 2+1 EC archive;
    // repair_archive must recover via Shard 0's prefix / sibling shards rather than aborting.
    {
        let temp = TempDir::new().unwrap();
        let archive_path = temp.path().join("r4_h13_shard0_corrupt.era");
        let mut cfg = fast_ec_config(2, 1);
        cfg.block.target_size = 4096;

        let p1 = deterministic_bytes(0x61, 4096);
        let p2 = deterministic_bytes(0x62, 4096);
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg)
            .erasure_config(ErasureCodeConfig::new(2, 1))
            .volume_count(1)
            .enable_cdc(false)
            .enable_small_file_packing(false)
            .target_block_size(4096)
            .build()
            .await
            .unwrap();
        writer.add_bytes("p1.bin", &p1).await.unwrap();
        writer.add_bytes("p2.bin", &p2).await.unwrap();
        writer.finalize().await.unwrap();

        // Overwrite Shard 0's ShardHeader.length (offset = DATA_REGION_START + prefix_len) with u32::MAX.
        let prefix_len = 2u64 * 4;
        let shard0_hdr_off = DATA_REGION_START + prefix_len;
        {
            let mut f = OpenOptions::new().write(true).open(&archive_path).unwrap();
            f.seek(SeekFrom::Start(shard0_hdr_off)).unwrap();
            f.write_all(&u32::MAX.to_le_bytes()).unwrap();
            f.sync_all().unwrap();
        }

        let rep = repair_archive(&archive_path, PASSWORD, RepairOptions::default())
            .await
            .expect("R4-H13: single-volume EC repair must recover when Shard 0 length is corrupt");
        assert!(
            rep.fully_repaired() && rep.shards_repaired >= 1,
            "expected full repair of shard 0, got {rep:?}"
        );

        let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
        let vstats = reader.verify().await.unwrap();
        assert!(vstats.is_healthy() && vstats.is_ok(), "{vstats:?}");
        let out = temp.path().join("out");
        reader
            .extract_all(&ExtractOptions::new(&out))
            .await
            .unwrap();
        assert_eq!(fs::read(out.join("p1.bin")).unwrap(), p1);
        assert_eq!(fs::read(out.join("p2.bin")).unwrap(), p2);
    }

    // Subcase B: Unrecoverable stripe 0 breaking early out of 'stripe_loop must increment unrecoverable_blocks!
    {
        let temp = TempDir::new().unwrap();
        let archive_path = temp.path().join("r4_h13_early_break.era");
        let mut cfg = fast_ec_config(2, 1);
        cfg.block.target_size = 4096;

        let p1 = deterministic_bytes(0x71, 4096);
        let p2 = deterministic_bytes(0x72, 4096);
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg)
            .erasure_config(ErasureCodeConfig::new(2, 1))
            .volume_count(1)
            .enable_cdc(false)
            .enable_small_file_packing(false)
            .target_block_size(4096)
            .build()
            .await
            .unwrap();
        writer.add_bytes("p1.bin", &p1).await.unwrap();
        writer.add_bytes("p2.bin", &p2).await.unwrap();
        writer.finalize().await.unwrap();

        // Wipe prefix_bytes + ShardHeader of stripe 0 so pre-pass gets 0 copies and stripe_loop breaks early.
        {
            let mut f = OpenOptions::new().write(true).open(&archive_path).unwrap();
            f.seek(SeekFrom::Start(DATA_REGION_START)).unwrap();
            f.write_all(&[0u8; 32]).unwrap();
            f.sync_all().unwrap();
        }

        let rep = repair_archive(
            &archive_path,
            PASSWORD,
            RepairOptions {
                continue_on_error: true,
                ..Default::default()
            },
        )
        .await
        .expect("continue_on_error=true returns RepairStats instead of Err");
        assert!(
            rep.unrecoverable_blocks >= 1 && !rep.is_healthy() && !rep.errors.is_empty(),
            "R4-H13: early break from 'stripe_loop must mark unrecoverable_blocks and non-Healthy, got {rep:?}"
        );
    }
}

#[tokio::test]
async fn r4_m29_backup_header_adoption_updates_reader_and_matrix_repair_state() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r4_m29_header_adopt.era");
    let payload = deterministic_bytes(0x88, 8192);

    let mut cfg = fast_ec_config(1, 1);
    cfg.block.target_size = 4096;
    let mut writer = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(cfg)
        .erasure_config(ErasureCodeConfig::new(1, 1))
        .volume_count(2)
        .enable_cdc(false)
        .enable_small_file_packing(false)
        .target_block_size(4096)
        .build()
        .await
        .unwrap();
    writer.add_bytes("data.bin", &payload).await.unwrap();
    writer.finalize().await.unwrap();

    // Tamper ONLY Vol 0 PRIMARY header's epoch_id (so backup header & Vol 1 keep epoch=0,
    // primary header unlocks VK normally, manifest AAD retries with backup header, and
    // repair_archive must NOT keep pre-preflight tampered epoch_id=999!).
    let raw0 = fs::read(&archive_path).unwrap();
    let mut tampered_hdr = SuperHeader::from_bytes(&raw0[..HEADER_SIZE]).unwrap();
    let orig_epoch = tampered_hdr.epoch_id();
    tampered_hdr.set_epoch_id(orig_epoch.wrapping_add(999));
    let tampered_bytes = tampered_hdr.to_bytes().unwrap();
    {
        let mut f = OpenOptions::new().write(true).open(&archive_path).unwrap();
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(&tampered_bytes).unwrap();
        // Also corrupt 1 byte inside Vol 1's first shard payload so matrix repair MUST run AEAD auth!
        let vol1_path = volume_path(&archive_path, 1);
        let mut f1 = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&vol1_path)
            .unwrap();
        let corrupt_pos = DATA_REGION_START + 4 + ShardHeader::SIZE as u64 + 4;
        f1.seek(SeekFrom::Start(corrupt_pos)).unwrap();
        let mut b = [0u8; 1];
        f1.read_exact(&mut b).unwrap();
        f1.seek(SeekFrom::Start(corrupt_pos)).unwrap();
        f1.write_all(&[b[0] ^ 0xAA]).unwrap();
        f1.sync_all().unwrap();
        f.sync_all().unwrap();
    }

    let rep = repair_archive(&archive_path, PASSWORD, RepairOptions::default())
        .await
        .expect("R4-M29: repair_archive must adopt recovered Vol 0 backup header before matrix AEAD verification");
    assert!(rep.fully_repaired(), "expected full repair, got {rep:?}");
}

#[tokio::test]
async fn r4_m31_verify_rejects_traversal_catalog_path_and_total_index_failure() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r4_m31_catalog_path.era");

    let mut writer = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(fast_non_ec_config())
        .enable_erasure(false)
        .enable_small_file_packing(false)
        .build()
        .await
        .unwrap();
    writer.add_bytes("safe.txt", b"safe content").await.unwrap();
    writer.finalize().await.unwrap();

    // Case A: rewrite authenticated Catalog & Manifest adding an empty FileEntry with traversal path
    {
        let bytes = fs::read(&archive_path).unwrap();
        let header_bytes = bytes[..HEADER_SIZE].to_vec();
        let header = SuperHeader::from_bytes(&header_bytes).unwrap();
        let footer = Footer::from_bytes(&bytes[bytes.len() - FOOTER_SIZE..]).unwrap();

        let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
        let mut catalog = reader.load_catalog().await.unwrap().clone();
        let mut manifest = reader.manifest().unwrap().clone();
        catalog.add(FileEntry::file("../escape.txt".into(), 0));
        let new_cat = catalog.to_bytes().unwrap();
        manifest.catalog_commitment = compute_catalog_commitment(&new_cat);
        manifest.index_commitment = compute_index_commitment(&[]);

        let mut framed = Vec::with_capacity(12 + new_cat.len());
        framed.extend_from_slice(&1u32.to_le_bytes());
        framed.extend_from_slice(&(new_cat.len() as u64).to_le_bytes());
        framed.extend_from_slice(&new_cat);
        let cat_block = SessionBlockBuilder::new(
            reader.session(),
            reader.volume_key(),
            *header.salt(),
            *header.archive_id().0.as_bytes(),
            header.epoch_id(),
            0,
            Box::new(era_codec::NoCompressor),
        )
        .with_starting_block_id(u64::from(footer.catalog_block_id()))
        .pack_single_with_type(
            era_common::UniqueChunk::new(Bytes::from(framed.clone()), era_crypto::hash(&framed)),
            BlockType::Catalog,
        )
        .unwrap();
        let cat_off = usize::try_from(footer.catalog_offset()).unwrap();
        let cat_len = u32::try_from(cat_block.data.len()).unwrap();
        let cat_hdr = BlockHeader::new(
            BlockType::Catalog,
            cat_len,
            compute_shard_crc(&cat_block.data),
        );

        let man_off = cat_off + BlockHeader::SIZE + cat_block.data.len();
        let hdr_digest = [*blake3::hash(&header_bytes).as_bytes()];
        let mkey = reader
            .session()
            .derive_block_key(
                reader.volume_key(),
                u64::from(footer.manifest_block_id()),
                header.salt(),
            )
            .unwrap()
            .to_derived_key()
            .unwrap();
        drop(reader);
        let maad = era_crypto::build_aad(
            header.archive_id().0.as_bytes(),
            header.epoch_id(),
            BlockType::Manifest,
            0,
            BlockId::new(u64::from(footer.manifest_block_id())),
        );
        let maead = XChaCha20Poly1305Context::from_derived_key(&mkey).unwrap();
        let mnonce = Nonce::generate();
        let mut backup_off = footer.backup_header_offset();
        let mut mpayload = Vec::new();
        for _ in 0..4 {
            manifest.volume_committed_ends = vec![footer.catalog_offset()];
            manifest.committed_horizon = footer.catalog_offset();
            let mbytes = manifest
                .to_bytes_with_header_digests(0, &hdr_digest)
                .unwrap();
            let mct = maead.encrypt(mnonce.as_bytes(), &maad, &mbytes).unwrap();
            mpayload.clear();
            mpayload.extend_from_slice(mnonce.as_bytes());
            mpayload.extend_from_slice(&mct);
            let next = u64::try_from(man_off + BlockHeader::SIZE + mpayload.len()).unwrap();
            if next == backup_off {
                break;
            }
            backup_off = next;
        }
        let mlen = u32::try_from(mpayload.len()).unwrap();
        let mhdr = BlockHeader::new(BlockType::Manifest, mlen, compute_shard_crc(&mpayload));
        let new_footer = Footer::with_catalog(
            backup_off,
            footer.block_count(),
            footer.sequence_number(),
            footer.catalog_offset(),
            cat_len,
            footer.catalog_block_id(),
            footer.last_checkpoint_offset(),
            footer.last_checkpoint_block_id(),
            footer.manifest_block_id(),
            0,
            0,
            0,
            backup_off,
            u64::try_from(man_off).unwrap(),
        );
        let fbytes = new_footer.to_bytes().unwrap();
        let mut out = bytes[..cat_off].to_vec();
        if out.len() >= HEADER_SIZE + FOOTER_SIZE {
            out[HEADER_SIZE..HEADER_SIZE + FOOTER_SIZE].copy_from_slice(&fbytes);
        }
        out.extend_from_slice(&cat_hdr.to_bytes());
        out.extend_from_slice(&cat_block.data);
        out.extend_from_slice(&mhdr.to_bytes());
        out.extend_from_slice(&mpayload);
        out.extend_from_slice(&header_bytes);
        out.extend_from_slice(&fbytes);
        fs::write(&archive_path, out).unwrap();
    }

    let mut verify_reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let vstats = verify_reader.verify().await.unwrap();
    assert!(
        !vstats.is_ok()
            && !vstats.is_healthy()
            && vstats.errors.iter().any(|e| e.contains("unsafe path")),
        "R4-M31: verify must fail is_ok on catalog path traversal entry, got {vstats:?}"
    );
    drop(verify_reader);

    // Case B: Embedded index fails across ALL volumes -> verify must fail is_ok() (not warning-only)
    {
        let idx_archive = temp.path().join("r4_m31_all_indices_bad.era");
        let mut w = ArchiveWriter::builder(&idx_archive)
            .password(PASSWORD)
            .config(fast_ec_config(1, 1))
            .volume_count(2)
            .build()
            .await
            .unwrap();
        w.add_bytes("item.bin", b"indexed payload item")
            .await
            .unwrap();
        w.finalize().await.unwrap();

        for seq in [0u16, 1u16] {
            let vp = volume_path(&idx_archive, seq);
            let backend = LocalStorageBackend::new(temp.path());
            let vr = VolumeReader::open(&backend, Path::new(vp.file_name().unwrap()))
                .await
                .unwrap();
            let idx_off = vr.footer().unwrap().index_offset();
            drop(vr);
            let mut f = OpenOptions::new().read(true).write(true).open(&vp).unwrap();
            f.seek(SeekFrom::Start(idx_off + BlockHeader::SIZE as u64))
                .unwrap();
            let mut b = [0u8; 1];
            f.read_exact(&mut b).unwrap();
            f.seek(SeekFrom::Start(idx_off + BlockHeader::SIZE as u64))
                .unwrap();
            f.write_all(&[b[0] ^ 0xFF]).unwrap();
            f.sync_all().unwrap();
        }

        let mut vr = ArchiveReader::open(&idx_archive, PASSWORD).await.unwrap();
        let stats = vr.verify().await.unwrap();
        assert!(
            !stats.is_ok() && !stats.errors.is_empty(),
            "R4-M31: all embedded indices failing must mark stats.errors / !is_ok(), got {stats:?}"
        );
    }
}

#[tokio::test]
async fn r4_m32_all_zero_corrupted_shard_and_corrupt_data_shard_len_are_detected() {
    // Subcase A: Overwrite Data Shard 0 payload with all zeroes AND recompute valid CRC over zeroes
    // in a 2+1 EC archive. verify() must recover via parity (emitting warning/Degraded), NOT silently
    // return Healthy as an empty padding shard!
    {
        let temp = TempDir::new().unwrap();
        let archive_path = temp.path().join("r4_m32_zero_shard.era");
        let mut cfg = fast_ec_config(2, 1);
        cfg.block.target_size = 4096;

        let p1 = deterministic_bytes(0x91, 4096);
        let p2 = deterministic_bytes(0x92, 4096);
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg)
            .erasure_config(ErasureCodeConfig::new(2, 1))
            .volume_count(1)
            .enable_cdc(false)
            .enable_small_file_packing(false)
            .target_block_size(4096)
            .build()
            .await
            .unwrap();
        writer.add_bytes("p1.bin", &p1).await.unwrap();
        writer.add_bytes("p2.bin", &p2).await.unwrap();
        writer.finalize().await.unwrap();

        let prefix_len = 8usize;
        let hdr_off = DATA_REGION_START as usize + prefix_len;
        let mut raw = fs::read(&archive_path).unwrap();
        let hdr = ShardHeader::from_bytes(&raw[hdr_off..hdr_off + ShardHeader::SIZE]).unwrap();
        let zeros = vec![0u8; hdr.length as usize];
        let zero_crc = compute_shard_crc(&zeros);
        raw[hdr_off..hdr_off + ShardHeader::SIZE]
            .copy_from_slice(&ShardHeader::new(hdr.length, zero_crc).to_bytes());
        raw[hdr_off + ShardHeader::SIZE..hdr_off + ShardHeader::SIZE + zeros.len()]
            .copy_from_slice(&zeros);
        fs::write(&archive_path, raw).unwrap();

        let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
        let vstats = reader.verify().await.unwrap();
        assert!(
            vstats.is_degraded() && !vstats.warnings.is_empty(),
            "R4-M32: all-zero corrupted data shard must trigger parity RS recovery & warning, got {vstats:?}"
        );
    }

    // Subcase B: Corrupt Data Shard 0's ShardHeader.length while keeping prefix_bytes and payload intact;
    // verify() must report Degraded (warnings non-empty), NOT false Healthy!
    {
        let temp = TempDir::new().unwrap();
        let archive_path = temp.path().join("r4_m32_corrupt_data_len.era");
        let mut cfg = fast_ec_config(2, 1);
        cfg.block.target_size = 4096;

        let p1 = deterministic_bytes(0x93, 4096);
        let p2 = deterministic_bytes(0x94, 4096);
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg)
            .erasure_config(ErasureCodeConfig::new(2, 1))
            .volume_count(1)
            .enable_cdc(false)
            .enable_small_file_packing(false)
            .target_block_size(4096)
            .build()
            .await
            .unwrap();
        writer.add_bytes("p1.bin", &p1).await.unwrap();
        writer.add_bytes("p2.bin", &p2).await.unwrap();
        writer.finalize().await.unwrap();

        let prefix_len = 8usize;
        let hdr_off = DATA_REGION_START as usize + prefix_len;
        let mut raw = fs::read(&archive_path).unwrap();
        let hdr = ShardHeader::from_bytes(&raw[hdr_off..hdr_off + ShardHeader::SIZE]).unwrap();
        // Flip ShardHeader.length on Data Shard 0 while leaving ShardHeader.crc unchanged.
        raw[hdr_off..hdr_off + 4].copy_from_slice(&(hdr.length + 17).to_le_bytes());
        fs::write(&archive_path, raw).unwrap();

        let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
        let vstats = reader.verify().await.unwrap();
        assert!(
            vstats.is_degraded() && !vstats.warnings.is_empty(),
            "R4-M32: corrupt Data ShardHeader.length must report Degraded warning, got {vstats:?}"
        );
    }
}

#[tokio::test]
async fn r4_l08_repair_stats_tracks_metadata_repairs() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r4_l08_meta_counts.era");
    let mut cfg = fast_ec_config(1, 1);
    cfg.block.target_size = 4096;

    let mut writer = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(cfg)
        .erasure_config(ErasureCodeConfig::new(1, 1))
        .volume_count(2)
        .build()
        .await
        .unwrap();
    writer
        .add_bytes("meta.bin", b"metadata counter tracking test")
        .await
        .unwrap();
    writer.finalize().await.unwrap();

    // Corrupt Vol 0: primary header byte, primary footer byte, primary catalog, manifest, index.
    let backend = LocalStorageBackend::new(temp.path());
    let vol0 = VolumeReader::open(&backend, Path::new("r4_l08_meta_counts.era"))
        .await
        .unwrap();
    let orig_f0 = vol0.footer().unwrap().clone();
    drop(vol0);

    let flip = |off: u64| {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&archive_path)
            .unwrap();
        f.seek(SeekFrom::Start(off)).unwrap();
        let mut b = [0u8; 1];
        f.read_exact(&mut b).unwrap();
        f.seek(SeekFrom::Start(off)).unwrap();
        f.write_all(&[b[0] ^ 0xFF]).unwrap();
        f.sync_all().unwrap();
    };
    let size0 = fs::metadata(&archive_path).unwrap().len();
    flip(0); // primary header magic
    flip(size0 - FOOTER_SIZE as u64); // primary footer magic
    flip(orig_f0.catalog_offset() + BlockHeader::SIZE as u64);
    flip(orig_f0.manifest_offset() + BlockHeader::SIZE as u64);
    flip(orig_f0.index_offset() + BlockHeader::SIZE as u64);

    let rep = repair_archive(&archive_path, PASSWORD, RepairOptions::default())
        .await
        .expect("R4-L08: metadata repair must succeed");
    assert!(
        rep.headers_repaired >= 1,
        "expected headers_repaired >= 1: {rep:?}"
    );
    assert!(
        rep.footers_repaired >= 1,
        "expected footers_repaired >= 1: {rep:?}"
    );
    assert!(
        rep.catalogs_repaired >= 1,
        "expected catalogs_repaired >= 1: {rep:?}"
    );
    assert!(
        rep.manifests_repaired >= 1,
        "expected manifests_repaired >= 1: {rep:?}"
    );
    assert!(
        rep.indices_repaired >= 1,
        "expected indices_repaired >= 1: {rep:?}"
    );
}
