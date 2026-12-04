use era_common::{
    compute_shard_crc, ArchiveConfig, BlockHeader, BlockId, BlockType, ChunkHash,
    CompressionAlgorithm, EraError,
};
use era_crypto::{
    build_aad, compute_catalog_commitment, derive_nonce_with_volume_index, AeadContext,
    XChaCha20Poly1305Context, NONCE_SIZE,
};
use era_engine::{ArchiveReader, ArchiveWriter, ExtractOptions};
use era_ingest::{ChunkRef, FileEntry};
use era_packing::SessionBlockBuilder;
use era_volume::{Footer, SuperHeader, DATA_REGION_START, FOOTER_SIZE, HEADER_SIZE};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

#[allow(dead_code)]
#[path = "../src/chunk_processor.rs"]
mod r1_10_chunk_processor;

const PASSWORD: &str = "r1-10-extraction-secret";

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

fn find_dotfiles(root: &Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                dirs.push(path);
            } else {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name.starts_with(".era_overwrite_backup_")
                    || name.starts_with(".era_extract_identity_")
                    || name.starts_with(".era_stage_")
                {
                    found.push(path);
                }
            }
        }
    }
    found
}

async fn rewrite_catalog_and_manifest(
    archive_path: &Path,
    mutator: impl FnOnce(&mut era_ingest::Catalog),
) {
    let bytes = fs::read(archive_path).unwrap();
    let header_bytes = bytes[..HEADER_SIZE].to_vec();
    let header = SuperHeader::from_bytes(&header_bytes).unwrap();
    let footer = Footer::from_bytes(&bytes[bytes.len() - FOOTER_SIZE..]).unwrap();

    let mut reader = ArchiveReader::open(archive_path, PASSWORD).await.unwrap();
    let mut catalog = reader.load_catalog().await.unwrap().clone();
    let mut manifest = reader.manifest().unwrap().clone();

    mutator(&mut catalog);
    let new_catalog_bytes = catalog.to_bytes().unwrap();
    manifest.catalog_commitment = compute_catalog_commitment(&new_catalog_bytes);
    manifest.index_commitment = [0u8; 32];

    let mut framed_catalog = Vec::with_capacity(12 + new_catalog_bytes.len());
    framed_catalog.extend_from_slice(&1u32.to_le_bytes());
    framed_catalog.extend_from_slice(&(new_catalog_bytes.len() as u64).to_le_bytes());
    framed_catalog.extend_from_slice(&new_catalog_bytes);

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
        era_common::UniqueChunk::new(
            bytes::Bytes::from(framed_catalog.clone()),
            era_crypto::hash(&framed_catalog),
        ),
        BlockType::Catalog,
    )
    .unwrap();

    let cat_offset = usize::try_from(footer.catalog_offset()).unwrap();
    let cat_len = u32::try_from(cat_block.data.len()).unwrap();
    let cat_hdr = BlockHeader::new(
        BlockType::Catalog,
        cat_len,
        compute_shard_crc(&cat_block.data),
    );

    let man_offset = cat_offset + BlockHeader::SIZE + cat_block.data.len();
    let header_digest = [*blake3::hash(&header_bytes).as_bytes()];
    let man_block_id = BlockId::new(u64::from(footer.manifest_block_id()));
    let man_key = reader
        .session()
        .derive_block_key(
            reader.volume_key(),
            u64::from(footer.manifest_block_id()),
            header.salt(),
        )
        .unwrap();
    drop(reader);
    let man_aead =
        XChaCha20Poly1305Context::from_derived_key(&man_key.to_derived_key().unwrap()).unwrap();
    let man_nonce = derive_nonce_with_volume_index(header.salt(), man_block_id, 0);
    let man_aad = build_aad(
        header.archive_id().0.as_bytes(),
        header.epoch_id(),
        BlockType::Manifest,
        0,
        man_block_id,
    );

    let mut backup_offset = footer.backup_header_offset();
    let mut man_payload = Vec::new();
    for _ in 0..4 {
        manifest.volume_committed_ends = vec![backup_offset];
        manifest.committed_horizon = backup_offset;
        let manifest_bytes = manifest
            .to_bytes_with_header_digests(0, &header_digest)
            .unwrap();
        let man_cipher = man_aead
            .encrypt(&man_nonce, &man_aad, &manifest_bytes)
            .unwrap();
        man_payload.clear();
        man_payload.reserve(NONCE_SIZE + man_cipher.len());
        man_payload.extend_from_slice(&man_nonce);
        man_payload.extend_from_slice(&man_cipher);
        let computed = u64::try_from(man_offset + BlockHeader::SIZE + man_payload.len()).unwrap();
        if computed == backup_offset {
            break;
        }
        backup_offset = computed;
    }
    let man_len = u32::try_from(man_payload.len()).unwrap();
    let man_hdr = BlockHeader::new(
        BlockType::Manifest,
        man_len,
        compute_shard_crc(&man_payload),
    );
    let new_footer = Footer::with_catalog(
        backup_offset,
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
        backup_offset,
        u64::try_from(man_offset).unwrap(),
    );
    let footer_bytes = new_footer.to_bytes().unwrap();

    let mut out = bytes[..cat_offset].to_vec();
    if out.len() >= HEADER_SIZE + FOOTER_SIZE && &out[HEADER_SIZE..HEADER_SIZE + 4] == b"ERAF" {
        out[HEADER_SIZE..HEADER_SIZE + FOOTER_SIZE].copy_from_slice(&footer_bytes);
    }
    out.extend_from_slice(&cat_hdr.to_bytes());
    out.extend_from_slice(&cat_block.data);
    out.extend_from_slice(&man_hdr.to_bytes());
    out.extend_from_slice(&man_payload);
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&footer_bytes);
    fs::write(archive_path, out).unwrap();
}

#[tokio::test]
async fn r1_10_r3_003_streaming_multi_chunk_budget_aborts_before_final_chunk() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("streaming_budget.era");

    // Create a multi-chunk file across 4 distinct Data blocks (64 KiB each).
    let mut cfg = fast_non_ec_config();
    cfg.block.target_size = 64 * 1024;
    let mut writer = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(cfg)
        .target_block_size(64 * 1024)
        .enable_erasure(false)
        .enable_cdc(false)
        .enable_small_file_packing(false)
        .build()
        .await
        .unwrap();

    let payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
    writer.add_bytes("big.bin", &payload).await.unwrap();
    writer.finalize().await.unwrap();

    // Flip bytes inside the 4th Data block so if extraction continues past the
    // 2nd chunk without charging streaming bytes_written, it hits corruption / missing chunks
    // instead of failing immediately with Security("budget exceeded").
    let mut raw = fs::read(&archive_path).unwrap();
    let mut offset = DATA_REGION_START as usize;
    let mut data_seen = 0usize;
    while offset + BlockHeader::SIZE < raw.len() {
        let hdr = BlockHeader::from_bytes(&raw[offset..offset + BlockHeader::SIZE]).unwrap();
        let next = offset + BlockHeader::SIZE + hdr.length as usize;
        if hdr.block_type == BlockType::Data {
            if data_seen == 3 {
                raw[offset + BlockHeader::SIZE + 8] ^= 0xFF;
                break;
            }
            data_seen += 1;
        }
        offset = next;
    }
    assert_eq!(data_seen, 3, "expected 4 distinct Data blocks");
    fs::write(&archive_path, raw).unwrap();

    let out_dir = temp.path().join("out");
    let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let err = reader
        .extract_all(&ExtractOptions::new(&out_dir).max_total_output_bytes(Some(96 * 1024)))
        .await
        .expect_err("budget must trigger on streaming multi-chunk writes before block 3");
    assert!(
        matches!(err, EraError::Security(ref m) if m.contains("budget")),
        "expected Security budget error at chunk 1, got {err:?}"
    );
    assert!(!out_dir.join("big.bin").exists());
    assert!(find_dotfiles(&out_dir).is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn r1_10_r3_004_process_chunks_offloaded_to_spawn_blocking() {
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    };

    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("async_extract.era");
    let mut expected_files = Vec::new();
    let mut cfg = fast_non_ec_config();
    cfg.block.target_size = 64 * 1024;
    let mut writer = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(cfg)
        .enable_erasure(false)
        .enable_cdc(false)
        .enable_small_file_packing(false)
        .build()
        .await
        .unwrap();
    for idx in 0..16usize {
        let mut payload = vec![0u8; 32 * 1024];
        let mut s = 0x5EED_0001u64.wrapping_add(idx as u64);
        for chunk in payload.chunks_mut(8) {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            let bytes = s.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        let name = format!("f_{idx:02}.bin");
        writer.add_bytes(&name, &payload).await.unwrap();
        expected_files.push((name, payload));
    }
    writer.finalize().await.unwrap();

    let out_dir = temp.path().join("extracted");
    let stop = Arc::new(AtomicBool::new(false));
    let yields = Arc::new(AtomicUsize::new(0));
    let stop_bg = Arc::clone(&stop);
    let yields_bg = Arc::clone(&yields);
    let ticker = tokio::spawn(async move {
        while !stop_bg.load(Ordering::Relaxed) {
            yields_bg.fetch_add(1, Ordering::Relaxed);
            tokio::task::yield_now().await;
        }
    });

    let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let stats = reader
        .extract_all(&ExtractOptions::new(&out_dir))
        .await
        .expect("async extraction must succeed");
    stop.store(true, Ordering::Release);
    ticker.await.unwrap();

    assert_eq!(stats.extracted, expected_files.len() as u64);
    assert!(
        yields.load(Ordering::Acquire) >= 5,
        "peer async task must continue scheduling concurrently on current_thread runtime during extract_all"
    );
    for (name, payload) in expected_files {
        assert_eq!(fs::read(out_dir.join(name)).unwrap(), payload);
    }
}

#[cfg(unix)]
#[test]
fn r1_10_r3_006_overwrite_drop_without_commit_restores_target_and_leaves_zero_dotfiles() {
    use bytes::Bytes;
    use r1_10_chunk_processor::{ExtractStats, ExtractionContext};

    let temp = TempDir::new().unwrap();
    let out_dir = temp.path().join("out");
    fs::create_dir_all(&out_dir).unwrap();
    let existing = out_dir.join("keep.txt");
    fs::write(&existing, b"precious original data").unwrap();

    let chunk = Bytes::from_static(b"overwriting bytes");
    let hash = era_crypto::hash(&chunk);

    {
        let mut ctx = ExtractionContext::new();
        ctx.set_canonical_output_dir(fs::canonicalize(&out_dir).unwrap())
            .unwrap();
        ctx.set_overwrite(true);
        ctx.register_single_chunk_file(0, hash, existing.clone(), chunk.len() as u64);

        let mut stats = ExtractStats::default();
        ctx.process_chunks(vec![(hash, chunk)].into(), &mut stats)
            .unwrap();
        // Drop ExtractionContext without committing (simulating mid-pass failure / cancel).
    }

    assert_eq!(
        fs::read(&existing).unwrap(),
        b"precious original data",
        "dropping uncommitted ExtractionContext must restore overwritten targets"
    );
    assert_eq!(
        find_dotfiles(&out_dir),
        Vec::<std::path::PathBuf>::new(),
        "no .era_overwrite_backup_* or identity/stage dotfiles may remain after failure/drop"
    );
}

#[tokio::test]
async fn r1_10_r3_027_rejects_non_regular_catalog_entries_with_chunks_or_size() {
    let temp = TempDir::new().unwrap();

    // Case A: Directory entry claiming non-empty chunks / size > 0
    {
        let archive_path = temp.path().join("dir_with_chunks.era");
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(fast_non_ec_config())
            .enable_erasure(false)
            .build()
            .await
            .unwrap();
        writer.add_bytes("ok.txt", b"hello").await.unwrap();
        writer.finalize().await.unwrap();

        rewrite_catalog_and_manifest(&archive_path, |catalog| {
            let mut forged_dir = FileEntry::file("evil_dir".into(), 5);
            forged_dir.file_type = era_ingest::FileType::Directory;
            forged_dir.chunks = vec![ChunkRef::new(ChunkHash::from_bytes([0x11; 32]), 0, 5)];
            catalog.add(forged_dir);
        })
        .await;

        let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
        let verify_stats = reader.verify().await.unwrap();
        assert!(
            !verify_stats.is_ok(),
            "verify must reject Directory entry carrying size/chunks, got {verify_stats:?}"
        );
        let extract_err = reader
            .extract_all(&ExtractOptions::new(temp.path().join("out_dir")))
            .await
            .expect_err("extract must reject Directory entry carrying size/chunks");
        assert!(
            matches!(extract_err, EraError::InvalidFormat(_)),
            "{extract_err:?}"
        );
    }

    // Case B: Symlink entry claiming size > 0 without chunks
    {
        let archive_path = temp.path().join("symlink_with_size.era");
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(fast_non_ec_config())
            .enable_erasure(false)
            .build()
            .await
            .unwrap();
        writer.add_bytes("ok.txt", b"hello").await.unwrap();
        writer.finalize().await.unwrap();

        rewrite_catalog_and_manifest(&archive_path, |catalog| {
            let mut forged_sym = FileEntry::file("evil_link".into(), 123);
            forged_sym.file_type = era_ingest::FileType::Symlink;
            catalog.add(forged_sym);
        })
        .await;

        let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
        let verify_stats = reader.verify().await.unwrap();
        assert!(
            !verify_stats.is_ok(),
            "verify must reject Symlink entry declaring size > 0, got {verify_stats:?}"
        );
        let extract_err = reader
            .extract_all(&ExtractOptions::new(temp.path().join("out_sym")))
            .await
            .expect_err("extract must reject Symlink entry declaring size > 0");
        assert!(
            matches!(extract_err, EraError::InvalidFormat(_)),
            "{extract_err:?}"
        );
    }
}
