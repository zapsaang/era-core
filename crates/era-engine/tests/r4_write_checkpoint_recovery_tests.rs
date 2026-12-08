use era_common::{
    ArchiveConfig, BlockHeader, BlockType, CompressionAlgorithm, EraError, ErasureCodeConfig,
};
use era_engine::{
    ArchiveReader, ArchiveWriter, ExtractOptions, GenericArchiveWriterBuilder, RecoveryManager,
    RecoveryOptions, MIN_ARCHIVE_VOLUME_SIZE,
};
use era_storage::{LocalStorageBackend, MemoryStorageBackend};
use era_volume::{Footer, VolumeReader, DATA_REGION_START, FOOTER_SIZE, HEADER_SIZE};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tempfile::TempDir;

const PASSWORD: &str = "r4-step11-write-ckpt-pw";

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

fn prng_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push((state >> 24) as u8);
    }
    out
}

fn scan_volume_blocks(
    raw: &[u8],
    data_start: usize,
    data_end: usize,
) -> Vec<(usize, BlockType, usize)> {
    let mut blocks = Vec::new();
    let mut off = data_start;
    while off + BlockHeader::SIZE <= data_end {
        let hdr = BlockHeader::from_bytes(&raw[off..off + BlockHeader::SIZE]).unwrap();
        blocks.push((off, hdr.block_type, hdr.length as usize));
        off += BlockHeader::SIZE + hdr.length as usize;
    }
    blocks
}

#[tokio::test]
async fn r4_h14_create_resume_retains_post_checkpoint_data_blocks_without_nonce_reuse() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r4_h14_create_resume.era");
    let cfg = fast_non_ec_config();

    let f1 = prng_bytes(0x11, 32 * 1024);
    let uncommitted = prng_bytes(0x22, 48 * 1024);
    let f2 = prng_bytes(0x33, 48 * 1024);

    {
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg.clone())
            .enable_erasure(false)
            .enable_cdc(false)
            .enable_small_file_packing(false)
            .target_block_size(32 * 1024)
            .enable_checkpoint(true)
            .build()
            .await
            .unwrap();
        writer.add_bytes("f1.bin", &f1).await.unwrap();
        writer.commit_checkpoint().await.unwrap();
        // Exceed target_block_size (64 KiB) so uncommitted.bin flushes a Data block onto disk after checkpoint!
        writer
            .add_bytes("uncommitted.bin", &uncommitted)
            .await
            .unwrap();
        // Simulated crash before second checkpoint or finalize.
    }

    let raw_crashed = fs::read(&archive_path).unwrap();
    let crashed_blocks =
        scan_volume_blocks(&raw_crashed, DATA_REGION_START as usize, raw_crashed.len());
    let data_blocks_before: Vec<_> = crashed_blocks
        .iter()
        .filter(|(_, bt, _)| *bt == BlockType::Data)
        .copied()
        .collect();
    assert_eq!(
        data_blocks_before.len(),
        2,
        "expected committed block 0 + uncommitted post-checkpoint block 1"
    );
    let (burned_off, _, burned_len) = data_blocks_before[1];
    let burned_slice =
        raw_crashed[burned_off..burned_off + BlockHeader::SIZE + burned_len].to_vec();

    {
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg)
            .enable_erasure(false)
            .enable_cdc(false)
            .enable_small_file_packing(false)
            .target_block_size(32 * 1024)
            .recovery_options(RecoveryOptions::resume())
            .build()
            .await
            .unwrap();
        writer.add_bytes("f1.bin", &f1).await.unwrap();
        writer.add_bytes("f2.bin", &f2).await.unwrap();
        writer.finalize().await.unwrap();
    }

    let raw_final = fs::read(&archive_path).unwrap();
    assert_eq!(
        &raw_final[burned_off..burned_off + BlockHeader::SIZE + burned_len],
        burned_slice.as_slice(),
        "R4-H14: burned post-checkpoint Data block must stay untouched on disk (no overwrite / no block_id+nonce reuse)"
    );

    let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let vstats = reader.verify().await.unwrap();
    assert!(vstats.is_healthy() && vstats.is_ok(), "{vstats:?}");

    let out = temp.path().join("extracted");
    reader
        .extract_all(&ExtractOptions::new(&out))
        .await
        .unwrap();
    assert_eq!(fs::read(out.join("f1.bin")).unwrap(), f1);
    assert_eq!(fs::read(out.join("f2.bin")).unwrap(), f2);
    assert!(!out.join("uncommitted.bin").exists());
}

#[tokio::test]
async fn r4_h14_corrupt_post_checkpoint_tail_fails_closed() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r4_h14_corrupt_tail.era");
    let cfg = fast_non_ec_config();
    let f1 = prng_bytes(0x44, 16 * 1024);

    {
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg.clone())
            .enable_erasure(false)
            .enable_cdc(false)
            .enable_small_file_packing(false)
            .target_block_size(32 * 1024)
            .enable_checkpoint(true)
            .build()
            .await
            .unwrap();
        writer.add_bytes("f1.bin", &f1).await.unwrap();
        writer.commit_checkpoint().await.unwrap();
    }

    // Append partial/corrupted trailing bytes beyond the checkpoint boundary.
    {
        let mut f = OpenOptions::new().append(true).open(&archive_path).unwrap();
        f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4]).unwrap();
        f.sync_all().unwrap();
    }

    let res = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(cfg)
        .enable_erasure(false)
        .recovery_options(RecoveryOptions::resume())
        .build()
        .await;
    assert!(
        res.is_err(),
        "R4-H14: resume must fail closed when post-checkpoint tail contains partial/corrupt bytes"
    );
}

#[tokio::test]
async fn r4_h14_stale_era_tmp_aborts_cow_append() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r4_h14_stale_tmp.era");
    let cfg = fast_non_ec_config();

    let mut w = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(cfg.clone())
        .enable_erasure(false)
        .build()
        .await
        .unwrap();
    w.add_bytes("base.bin", b"baseline").await.unwrap();
    w.finalize().await.unwrap();

    // Simulate an aborted prior COW append leaving behind its staged `.era-tmp` sibling.
    fs::write(
        temp.path().join("r4_h14_stale_tmp.era.era-tmp.99999.1"),
        b"aborted cow",
    )
    .unwrap();

    let err = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(cfg)
        .enable_erasure(false)
        .append_existing(true)
        .build()
        .await
        .err()
        .expect("R4-H14: stale .era-tmp sibling must fail closed before reusing COW deterministic nonces");
    assert!(!err.to_string().is_empty(), "{err}");
}

#[tokio::test]
async fn r4_h15_resumed_commit_checkpoint_persists_to_disk_across_second_crash() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r4_h15_double_crash.era");
    let cfg = fast_non_ec_config();

    let f1 = prng_bytes(0x51, 24 * 1024);
    let f2 = prng_bytes(0x52, 24 * 1024);
    let f3 = prng_bytes(0x53, 24 * 1024);

    // Session 1: f1 + commit_checkpoint + crash
    {
        let mut w1 = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg.clone())
            .enable_erasure(false)
            .enable_cdc(false)
            .enable_small_file_packing(false)
            .enable_checkpoint(true)
            .build()
            .await
            .unwrap();
        w1.add_bytes("f1.bin", &f1).await.unwrap();
        w1.commit_checkpoint().await.unwrap();
    }

    // Session 2 (Resume #1): f1 dedup + f2 + commit_checkpoint + SECOND crash
    {
        let mut w2 = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg.clone())
            .enable_erasure(false)
            .enable_cdc(false)
            .enable_small_file_packing(false)
            .recovery_options(RecoveryOptions::resume())
            .build()
            .await
            .unwrap();
        w2.add_bytes("f1.bin", &f1).await.unwrap();
        w2.add_bytes("f2.bin", &f2).await.unwrap();
        w2.commit_checkpoint().await.unwrap();
    }

    // Prove Session 2's commit_checkpoint() actually persisted to disk before Resume #2!
    let status_after_s2 = RecoveryManager::open(&archive_path, PASSWORD)
        .await
        .unwrap();
    let completed_after_s2 = status_after_s2.completed_files();
    assert!(
        completed_after_s2.iter().any(|p| p.ends_with("f2.bin")),
        "R4-H15: resumed commit_checkpoint must persist f2.bin to disk across second crash, got {completed_after_s2:?}"
    );

    // Session 3 (Resume #2): skip re-adding f2 (or re-submit knowing checkpoint persisted) -> add f3 + finalize
    {
        let mut w3 = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg)
            .enable_erasure(false)
            .enable_cdc(false)
            .enable_small_file_packing(false)
            .recovery_options(RecoveryOptions::resume())
            .build()
            .await
            .unwrap();
        w3.add_bytes("f1.bin", &f1).await.unwrap();
        w3.add_bytes("f2.bin", &f2).await.unwrap();
        w3.add_bytes("f3.bin", &f3).await.unwrap();
        w3.finalize().await.unwrap();
    }

    let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let vstats = reader.verify().await.unwrap();
    assert!(vstats.is_healthy() && vstats.is_ok(), "{vstats:?}");

    let out = temp.path().join("out");
    reader
        .extract_all(&ExtractOptions::new(&out))
        .await
        .unwrap();
    assert_eq!(fs::read(out.join("f1.bin")).unwrap(), f1);
    assert_eq!(fs::read(out.join("f2.bin")).unwrap(), f2);
    assert_eq!(fs::read(out.join("f3.bin")).unwrap(), f3);
}

#[test]
fn r4_h17_writer_build_does_not_starve_current_thread_runtime() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let mut cfg = fast_non_ec_config();
        // ~100-250ms Argon2id cost so blocking vs spawn_blocking is unambiguous via event ticks
        cfg.encryption.kdf_memory_cost = 65536;
        cfg.encryption.kdf_time_cost = 6;

        // 1. GenericArchiveWriterBuilder::build with MemoryStorageBackend (no blocking FS before derive_key)
        {
            let mem = MemoryStorageBackend::new();
            let ticks = Arc::new(AtomicUsize::new(0));
            let ticks_bg = Arc::clone(&ticks);
            let ticker = tokio::spawn(async move {
                loop {
                    ticks_bg.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            });
            let _gw = GenericArchiveWriterBuilder::new(mem, "nonblocking.era")
                .password(PASSWORD)
                .config(cfg.clone())
                .build()
                .await
                .unwrap();
            ticker.abort();
            assert!(
                ticks.load(Ordering::SeqCst) >= 3,
                "R4-H17: GenericArchiveWriterBuilder::build must offload Argon2id to spawn_blocking (ticks={})",
                ticks.load(Ordering::SeqCst)
            );
        }

        // 2. ArchiveWriterBuilder::build (AnyOfN) on current_thread runtime
        {
            let temp = TempDir::new().unwrap();
            let path = temp.path().join("nonblocking_std.era");
            let ticks = Arc::new(AtomicUsize::new(0));
            let ticks_bg = Arc::clone(&ticks);
            let ticker = tokio::spawn(async move {
                loop {
                    ticks_bg.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            });
            let _w = ArchiveWriter::builder(&path)
                .password(PASSWORD)
                .config(cfg)
                .enable_erasure(false)
                .build()
                .await
                .unwrap();
            ticker.abort();
            assert!(
                ticks.load(Ordering::SeqCst) >= 3,
                "R4-H17: ArchiveWriterBuilder::build must offload Argon2id to spawn_blocking (ticks={})",
                ticks.load(Ordering::SeqCst)
            );
        }
    });
}

#[tokio::test]
async fn r4_m33_analyze_multivolume_finalized_archive_reports_no_recovery_needed() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r4_m33_mv_ckpt.era");
    let mut cfg = fast_non_ec_config();
    cfg.block.target_size = 64 * 1024;

    let mut w = ArchiveWriter::builder(&archive_path)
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
    w.add_bytes("a.bin", &prng_bytes(1, 300 * 1024))
        .await
        .unwrap();
    w.commit_checkpoint().await.unwrap();
    w.add_bytes("b.bin", &prng_bytes(2, 1024 * 1024))
        .await
        .unwrap();
    w.finalize().await.unwrap();

    // Ensure retired Vol 0 reflects a prior checkpoint pointer as can happen across finalized multi-volume histories:
    let vol1_path = era_volume::volume_path(&archive_path, 1);
    assert!(vol1_path.exists());
    let backend = LocalStorageBackend::new(temp.path());
    let vr0 = VolumeReader::open(&backend, Path::new("r4_m33_mv_ckpt.era"))
        .await
        .unwrap();
    let f0 = vr0.footer().unwrap().clone();
    drop(vr0);

    // Find inline checkpoint offset on Vol 0
    let raw0 = fs::read(&archive_path).unwrap();
    let blocks0 = scan_volume_blocks(
        &raw0,
        DATA_REGION_START as usize,
        f0.data_end_offset() as usize,
    );
    let ckpt0 = blocks0
        .iter()
        .find(|(_, bt, _)| *bt == BlockType::Checkpoint)
        .map(|(o, _, _)| *o as u64)
        .unwrap();

    let patched_f0 = Footer::builder(f0.data_end_offset(), f0.block_count(), f0.sequence_number())
        .checkpoint(ckpt0, 0)
        .backup_header(f0.backup_header_offset())
        .build();
    let fbytes = patched_f0.to_bytes().unwrap();
    let mut mut_raw0 = raw0;
    let len0 = mut_raw0.len();
    mut_raw0[HEADER_SIZE..HEADER_SIZE + FOOTER_SIZE].copy_from_slice(&fbytes);
    mut_raw0[len0 - FOOTER_SIZE..].copy_from_slice(&fbytes);
    fs::write(&archive_path, mut_raw0).unwrap();

    // Also clear last_checkpoint_offset on finalized Vol 1 so find_checkpoint_volume hits retired Vol 0
    let vr1 = VolumeReader::open(&backend, Path::new(vol1_path.file_name().unwrap()))
        .await
        .unwrap();
    let f1 = vr1.footer().unwrap().clone();
    drop(vr1);
    let patched_f1 = Footer::builder(f1.data_end_offset(), f1.block_count(), f1.sequence_number())
        .catalog(
            f1.catalog_offset(),
            f1.catalog_size(),
            f1.catalog_block_id(),
        )
        .checkpoint(0, 0)
        .manifest(f1.manifest_offset(), f1.manifest_block_id())
        .index(f1.index_offset(), f1.index_size(), f1.index_block_id())
        .backup_header(f1.backup_header_offset())
        .build();
    let fbytes1 = patched_f1.to_bytes().unwrap();
    let mut mut_raw1 = fs::read(&vol1_path).unwrap();
    let len1 = mut_raw1.len();
    mut_raw1[HEADER_SIZE..HEADER_SIZE + FOOTER_SIZE].copy_from_slice(&fbytes1);
    mut_raw1[len1 - FOOTER_SIZE..].copy_from_slice(&fbytes1);
    fs::write(&vol1_path, mut_raw1).unwrap();

    let status = RecoveryManager::analyze(&archive_path).await.unwrap();
    assert!(
        status.checkpoint_exists && !status.recovery_needed,
        "R4-M33: finalized multi-volume archive with retired checkpoint pointer must report checkpoint_exists && !recovery_needed, got {status:?}"
    );
}

#[tokio::test]
async fn r4_m34_m39_invalid_config_generic_writer_and_append_max_size_consistent() {
    // GenericArchiveWriterBuilder must run config.validate()
    let mut bad_cfg = fast_non_ec_config();
    bad_cfg.chunking.min_size = 0;
    let mem = MemoryStorageBackend::new();
    let err = GenericArchiveWriterBuilder::new(mem, "bad_cfg.era")
        .password(PASSWORD)
        .config(bad_cfg)
        .build()
        .await
        .err()
        .expect("R4-M39: GenericArchiveWriterBuilder must reject invalid ArchiveConfig");
    assert!(matches!(err, EraError::InvalidConfig(_)), "{err:?}");

    // Appending with max_volume_size smaller than existing volume content must fail cleanly
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r4_m34_shrink.era");
    let mut cfg = fast_non_ec_config();
    cfg.block.target_size = 64 * 1024;
    let mut w = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(cfg)
        .enable_erasure(false)
        .enable_cdc(false)
        .enable_small_file_packing(false)
        .build()
        .await
        .unwrap();
    w.add_bytes("big.bin", &prng_bytes(9, 1500 * 1024))
        .await
        .unwrap();
    w.finalize().await.unwrap();

    let err = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .max_volume_size(MIN_ARCHIVE_VOLUME_SIZE)
        .append_existing(true)
        .build()
        .await
        .err()
        .expect("R4-M34: append with max_volume_size < existing volume size must fail cleanly");
    assert!(
        matches!(
            err,
            EraError::InvalidConfig(_) | EraError::VolumeFull { .. }
        ),
        "{err:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn r4_m35_m36_checkpoint_recovery_rejects_symlinks_and_recoverable_writer_async() {
    use std::os::unix::fs::symlink;
    let temp = TempDir::new().unwrap();
    let real = temp.path().join("real_ckpt.era");
    let link = temp.path().join("link_ckpt.era");

    let cfg = fast_non_ec_config();
    {
        let mut w = ArchiveWriter::builder(&real)
            .password(PASSWORD)
            .config(cfg)
            .enable_erasure(false)
            .enable_checkpoint(true)
            .build()
            .await
            .unwrap();
        w.add_bytes("a.txt", b"real checkpoint content")
            .await
            .unwrap();
        w.commit_checkpoint().await.unwrap();
    }
    symlink(&real, &link).unwrap();

    let real_before = fs::read(&real).unwrap();
    let status = RecoveryManager::analyze(&link).await.unwrap();
    assert_eq!(fs::read(&real).unwrap(), real_before);
    assert!(
        !status.checkpoint_exists,
        "R4-M35: symlink path must not be treated as a valid checkpoint volume"
    );

    // Calling RecoveryManager::open on a symlink must fail closed rather than following it
    let open_res = RecoveryManager::open(&link, PASSWORD).await;
    assert!(
        open_res.is_err(),
        "R4-M35: RecoveryManager::open on symlink must fail closed"
    );
}

#[tokio::test]
async fn r4_m40_small_file_packer_not_marked_completed_before_flush() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r4_m40_packer.era");
    let small_path = temp.path().join("tiny.txt");
    fs::write(&small_path, b"tiny-buffered-file").unwrap();

    let mut cfg = fast_non_ec_config();
    cfg.packing.k_factor = 32;
    cfg.packing.flush_threshold = 90;

    {
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg.clone())
            .enable_erasure(false)
            .enable_cdc(false)
            .enable_small_file_packing(true)
            .enable_checkpoint(true)
            .build()
            .await
            .unwrap();

        writer.add_file(&small_path).await.unwrap();
        // Calling commit_checkpoint() must flush small_file_packer first and persist tiny.txt cleanly!
        writer.commit_checkpoint().await.unwrap();
        // Crash without finalize()!
    }

    // Resume must see tiny.txt recorded as completed AFTER commit_checkpoint flushed it, and extract after finalize.
    let mgr_after = RecoveryManager::open(&archive_path, PASSWORD)
        .await
        .unwrap();
    assert!(
        mgr_after
            .completed_files()
            .iter()
            .any(|p| p.ends_with("tiny.txt")),
        "R4-M40: commit_checkpoint must flush and persist buffered tiny.txt as completed, got {:?}",
        mgr_after.completed_files()
    );
    {
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg)
            .enable_erasure(false)
            .enable_cdc(false)
            .recovery_options(RecoveryOptions::resume())
            .build()
            .await
            .unwrap();
        writer.add_file(&small_path).await.unwrap();
        writer.finalize().await.unwrap();
    }

    let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let stats = reader.verify().await.unwrap();
    assert!(stats.is_healthy(), "{stats:?}");
    let out = temp.path().join("out");
    reader
        .extract_all(&ExtractOptions::new(&out))
        .await
        .unwrap();
    assert_eq!(
        fs::read(out.join("tiny.txt")).unwrap(),
        b"tiny-buffered-file"
    );
}

#[tokio::test]
async fn r5_h02_dot_prefixed_era_tmp_aborts_cow_append() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r5_h02_arc.era");
    let cfg = fast_non_ec_config();

    let mut w = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(cfg.clone())
        .enable_erasure(false)
        .build()
        .await
        .unwrap();
    w.add_bytes("base.bin", b"baseline").await.unwrap();
    w.finalize().await.unwrap();

    // LocalStorageBackend creates dot-prefixed .{name}.era-tmp.{pid}.{seq}.{rand}
    fs::write(
        temp.path().join(".r5_h02_arc.era.era-tmp.99999.0.deadbeef"),
        b"tmp0",
    )
    .unwrap();
    let Err(err0) = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(cfg.clone())
        .enable_erasure(false)
        .append_existing(true)
        .build()
        .await
    else {
        panic!("R5-H02: dot-prefixed .arc.era.era-tmp.* must abort COW append");
    };
    assert!(matches!(err0, EraError::IntegrityError(_)), "{err0:?}");

    fs::remove_file(temp.path().join(".r5_h02_arc.era.era-tmp.99999.0.deadbeef")).unwrap();
    fs::write(
        temp.path()
            .join(".r5_h02_arc.era.001.era-tmp.99999.1.cafebabe"),
        b"tmp1",
    )
    .unwrap();
    let Err(err1) = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(cfg)
        .enable_erasure(false)
        .append_existing(true)
        .build()
        .await
    else {
        panic!("R5-H02: dot-prefixed .arc.era.001.era-tmp.* must abort COW append");
    };
    assert!(matches!(err1, EraError::IntegrityError(_)), "{err1:?}");
}

#[tokio::test]
async fn r5_h06_truncate_to_checkpoint_with_manifest_blocks_zeroed_manifest_offset() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r5_h06_truncate.era");
    let cfg = fast_non_ec_config();

    let mut w = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(cfg)
        .enable_erasure(false)
        .build()
        .await
        .unwrap();
    w.add_bytes("data.bin", &prng_bytes(0x56, 32 * 1024))
        .await
        .unwrap();
    w.finalize().await.unwrap();

    let reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let manifest = reader.manifest().unwrap().clone();
    drop(reader);

    // Tamper both primary and backup footers: zero manifest_offset & set data_end_offset = 4224.
    let mut raw = fs::read(&archive_path).unwrap();
    let forged_footer = Footer::builder(4224, 0, 1).build().to_bytes().unwrap();
    raw[HEADER_SIZE..HEADER_SIZE + FOOTER_SIZE].copy_from_slice(&forged_footer);
    let tail_off = raw.len() - FOOTER_SIZE;
    raw[tail_off..].copy_from_slice(&forged_footer);
    fs::write(&archive_path, &raw).unwrap();

    let mgr = RecoveryManager::new(&archive_path).await.unwrap();
    let err = mgr
        .truncate_to_checkpoint_with_manifest(Some(&manifest))
        .await
        .expect_err("R5-H06: zeroing footer.manifest_offset must NOT bypass volume_committed_ends");
    assert!(matches!(err, EraError::IntegrityError(_)), "{err:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn r5_h10_small_file_and_add_path_reject_symlink_and_fifo_without_blocking() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;
    use std::time::Duration;

    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r5_h10_symlink_fifo.era");
    let secret = temp.path().join("secret_small.txt");
    let link = temp.path().join("link_small.txt");
    let fifo = temp.path().join("pipe_fifo");

    fs::write(&secret, b"top-secret-under-16kib").unwrap();
    symlink(&secret, &link).unwrap();

    let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());

    let cfg = fast_non_ec_config();
    let mut w = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(cfg)
        .enable_erasure(false)
        .enable_small_file_packing(true)
        .build()
        .await
        .unwrap();

    assert!(
        w.add_file(&link).await.is_err(),
        "R5-H10: add_file(<16KiB symlink) must fail closed"
    );
    assert!(
        w.add_path(&link, false).await.is_err(),
        "R5-H10: add_path(<16KiB symlink) must fail closed"
    );

    let fifo_res = tokio::time::timeout(Duration::from_secs(1), w.add_file(&fifo))
        .await
        .expect("R5-H10: add_file on FIFO must not hang");
    assert!(fifo_res.is_err(), "R5-H10: FIFO add_file must fail");

    let fifo_path_res = tokio::time::timeout(Duration::from_secs(1), w.add_path(&fifo, false))
        .await
        .expect("R5-H10: add_path on FIFO must not hang");
    assert!(fifo_path_res.is_err(), "R5-H10: FIFO add_path must fail");
}

#[cfg(unix)]
#[tokio::test]
async fn r5_h11_checkpoint_exists_and_start_fresh_do_not_hang_on_fifo_sibling() {
    use era_engine::CheckpointManager;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::time::Duration;

    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r5_h11_fifo_sib.era");
    let cfg = fast_non_ec_config();

    {
        let mut w = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg.clone())
            .enable_erasure(false)
            .enable_checkpoint(true)
            .build()
            .await
            .unwrap();
        w.add_bytes("a.bin", b"ckpt-payload").await.unwrap();
        w.commit_checkpoint().await.unwrap();
    }

    let fifo_sib = temp.path().join("r5_h11_fifo_sib.era.001");
    let c_fifo = CString::new(fifo_sib.as_os_str().as_bytes()).unwrap();
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());

    let exists = tokio::time::timeout(
        Duration::from_secs(1),
        CheckpointManager::exists(&archive_path),
    )
    .await
    .expect("R5-H11: CheckpointManager::exists must not hang on FIFO sibling")
    .unwrap();
    assert!(exists);

    let fresh = tokio::time::timeout(
        Duration::from_secs(2),
        ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg)
            .enable_erasure(false)
            .enable_checkpoint(true)
            .recovery_options(RecoveryOptions::start_fresh())
            .build(),
    )
    .await
    .expect("R5-H11: StartFresh sibling discovery must not hang on FIFO sibling");
    assert!(fresh.is_ok(), "{:?}", fresh.err());
}

#[tokio::test]
async fn r5_h12_and_m27_stem_without_era_ext_works_across_append_abort_resume_and_start_fresh() {
    use era_engine::RecoveryStrategy;

    let temp = TempDir::new().unwrap();
    let stem_path = temp.path().join("stem_no_ext");
    let era_path = temp.path().join("stem_no_ext.era");
    let sib1_path = temp.path().join("stem_no_ext.era.001");
    let mut cfg = fast_non_ec_config();
    cfg.compression.algorithm = CompressionAlgorithm::None;

    // 1. Create 2-volume finalized archive passing stem without .era suffix
    {
        let mut w = ArchiveWriter::builder(&stem_path)
            .password(PASSWORD)
            .config(cfg.clone())
            .enable_erasure(false)
            .enable_cdc(false)
            .max_volume_size(MIN_ARCHIVE_VOLUME_SIZE)
            .target_block_size(300 * 1024)
            .build()
            .await
            .unwrap();
        for i in 0..5 {
            w.add_bytes(&format!("f{i}.bin"), &prng_bytes(100 + i, 260 * 1024))
                .await
                .unwrap();
        }
        w.finalize().await.unwrap();
    }
    assert!(era_path.exists());
    assert!(sib1_path.exists());

    // 2. Append passing stem_no_ext must append rather than overwrite Vol 0
    {
        let mut w = ArchiveWriter::builder(&stem_path)
            .password(PASSWORD)
            .config(cfg.clone())
            .enable_erasure(false)
            .append_existing(true)
            .build()
            .await
            .unwrap();
        w.add_bytes("appended.bin", b"appended via stem")
            .await
            .unwrap();
        w.finalize().await.unwrap();
    }
    let mut reader = ArchiveReader::open(&era_path, PASSWORD).await.unwrap();
    let files = reader.list_files().await.unwrap();
    assert!(files.iter().any(|f| f.path.ends_with("f0.bin")));
    assert!(files.iter().any(|f| f.path.ends_with("appended.bin")));
    drop(reader);

    // 3. StartFresh passing stem_no_ext must clean stale .001 sibling and overwrite Vol 0
    {
        let mut w = ArchiveWriter::builder(&stem_path)
            .password(PASSWORD)
            .config(cfg.clone())
            .enable_erasure(false)
            .enable_checkpoint(true)
            .recovery_options(RecoveryOptions::start_fresh())
            .build()
            .await
            .unwrap();
        w.add_bytes("fresh.bin", b"fresh-ckpt").await.unwrap();
        w.commit_checkpoint().await.unwrap();
    }
    assert!(
        !sib1_path.exists(),
        "R5-H12: StartFresh with stem path must remove stale .001 sibling"
    );

    // 4. Abort with stem_no_ext must fail with CheckpointError instead of overwriting
    let Err(abort_err) = ArchiveWriter::builder(&stem_path)
        .password(PASSWORD)
        .config(cfg.clone())
        .enable_erasure(false)
        .enable_checkpoint(true)
        .recovery_options(RecoveryOptions {
            strategy: RecoveryStrategy::Abort,
            ..Default::default()
        })
        .build()
        .await
    else {
        panic!("R5-H12: Abort with stem path must detect checkpoint");
    };
    assert!(
        matches!(abort_err, EraError::CheckpointError(_)),
        "{abort_err:?}"
    );

    // 5. Resume with stem_no_ext must resume and produce healthy archive
    {
        let mut w = ArchiveWriter::builder(&stem_path)
            .password(PASSWORD)
            .config(cfg)
            .enable_erasure(false)
            .enable_small_file_packing(false)
            .recovery_options(RecoveryOptions::resume())
            .build()
            .await
            .unwrap();
        w.add_bytes("fresh.bin", b"fresh-ckpt").await.unwrap();
        w.add_bytes("after_resume.bin", b"resumed").await.unwrap();
        w.finalize().await.unwrap();
    }
    let mut reader2 = ArchiveReader::open(&era_path, PASSWORD).await.unwrap();
    let files2 = reader2.list_files().await.unwrap();
    assert!(files2.iter().any(|f| f.path.ends_with("fresh.bin")));
    assert!(files2.iter().any(|f| f.path.ends_with("after_resume.bin")));
    let out = temp.path().join("extracted_resumed");
    reader2
        .extract_all(&ExtractOptions::new(&out))
        .await
        .unwrap();
    assert_eq!(fs::read(out.join("fresh.bin")).unwrap(), b"fresh-ckpt");
    assert_eq!(fs::read(out.join("after_resume.bin")).unwrap(), b"resumed");
}

#[tokio::test]
async fn r5_m28_generic_writer_rejects_whitespace_only_password() {
    let backend = MemoryStorageBackend::new();
    let Err(err) = GenericArchiveWriterBuilder::new(backend, "generic_ws.era")
        .password("   \t\n ")
        .build()
        .await
    else {
        panic!("R5-M28: GenericArchiveWriterBuilder must reject whitespace-only passwords");
    };
    assert!(matches!(err, EraError::InvalidConfig(_)), "{err:?}");
}

async fn measure_executor_lag<F, Fut>(op: F) -> std::time::Duration
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    use std::time::{Duration, Instant};

    let done = Arc::new(AtomicBool::new(false));
    let done_hb = Arc::clone(&done);
    let hb = tokio::spawn(async move {
        let mut max_lag = Duration::ZERO;
        while !done_hb.load(Ordering::Acquire) {
            let start = Instant::now();
            tokio::time::sleep(Duration::from_millis(10)).await;
            let elapsed = start.elapsed();
            let lag = elapsed.saturating_sub(Duration::from_millis(10));
            if lag > max_lag {
                max_lag = lag;
            }
        }
        max_lag
    });

    op().await;
    done.store(true, Ordering::Release);
    hb.await.expect("heartbeat task panicked")
}

#[tokio::test(flavor = "current_thread")]
async fn r5_h21_checkpoint_commit_non_blocking_on_single_thread_runtime() {
    use std::time::Duration;

    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r5_h21_ckpt_async.era");
    let mut cfg = fast_non_ec_config();
    cfg.compression.algorithm = era_common::CompressionAlgorithm::None;
    cfg.chunking.min_size = 256;
    cfg.chunking.avg_size = 512;
    cfg.chunking.max_size = 1024;
    cfg.block.target_size = 256 * 1024;
    cfg.encryption.kdf_memory_cost = 1024;
    cfg.encryption.kdf_time_cost = 1;

    let mut writer = ArchiveWriter::builder(&archive_path)
        .password(PASSWORD)
        .config(cfg)
        .enable_erasure(false)
        .enable_checkpoint(true)
        .enable_cdc(true)
        .enable_small_file_packing(false)
        .build()
        .await
        .unwrap();

    // Write ~12 MiB of pseudo-random incompressible data with ~512B average chunks
    // (~24,000 unique chunks) so checkpoint encoding + Zstd compression takes well over 100ms.
    let mut data = vec![0u8; 12 * 1024 * 1024];
    let mut x = 0xD1CE_5EED_u64;
    for chunk in data.as_chunks_mut::<8>().0 {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        chunk.copy_from_slice(&x.to_le_bytes());
    }
    writer.add_bytes("chunks.bin", &data).await.unwrap();

    let max_lag = measure_executor_lag(|| async {
        writer.commit_checkpoint().await.unwrap();
    })
    .await;
    assert!(
        max_lag < Duration::from_millis(100),
        "R5-H21: precheck_durable_checkpoint_space/commit_checkpoint stalled single-thread executor for {max_lag:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn r5_m15_write_pipeline_and_finalize_non_blocking_on_single_thread_runtime() {
    use std::time::Duration;

    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("r5_m15_ec_zstd.era");
    let mut cfg = fast_ec_config(2, 1);
    cfg.compression.algorithm = era_common::CompressionAlgorithm::Zstd;
    cfg.compression.level = 6;
    cfg.block.target_size = 1024 * 1024;

    // 16 MiB pseudo-random/structured payload compressing + RS encoding + AEAD encrypting.
    let mut payload = vec![0u8; 16 * 1024 * 1024];
    let mut x = 0x5A17_9876_u64;
    for chunk in payload.as_chunks_mut::<8>().0 {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        chunk.copy_from_slice(&x.to_le_bytes());
    }

    let max_lag = measure_executor_lag(|| async {
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg)
            .erasure_config(ErasureCodeConfig::new(2, 1))
            .volume_count(3)
            .enable_cdc(false)
            .build()
            .await
            .unwrap();
        for i in 0..16usize {
            let slice = &payload[i * 1024 * 1024..(i + 1) * 1024 * 1024];
            writer
                .add_bytes(&format!("seg_{i}.bin"), slice)
                .await
                .unwrap();
        }
        writer.finalize().await.unwrap();
    })
    .await;

    assert!(
        max_lag < Duration::from_millis(100),
        "R5-M15: write pipeline/finalize blocked single-thread executor for {max_lag:?}"
    );
}
