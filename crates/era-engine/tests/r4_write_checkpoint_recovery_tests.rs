use era_common::{ArchiveConfig, BlockHeader, BlockType, CompressionAlgorithm, EraError};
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
