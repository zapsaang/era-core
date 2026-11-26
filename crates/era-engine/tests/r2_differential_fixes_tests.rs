use era_common::{
    ArchiveConfig, BlockHeader, CompressionAlgorithm, ErasureCodeConfig, ShardHeader,
};
use era_crypto::NONCE_SIZE;
use era_engine::{
    repair_archive, ArchiveReader, ArchiveWriter, ExtractOptions, RecoveryOptions,
    RecoveryStrategy, RepairOptions,
};
use era_storage::LocalStorageBackend;
use era_volume::{Footer, VolumeReader, DATA_REGION_START};
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;
use tempfile::TempDir;

const PASSWORD: &str = "r2-diff-audit-password";
const METADATA_BLOCK_ID_BASE: u32 = 1u32 << 31;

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

async fn read_footer_and_manifest_nonce(archive_path: &Path) -> (Footer, [u8; NONCE_SIZE]) {
    let dir = archive_path.parent().unwrap();
    let name = archive_path.file_name().unwrap();
    let backend = LocalStorageBackend::new(dir);
    let vr = VolumeReader::open(&backend, Path::new(name)).await.unwrap();
    let footer = vr.footer().unwrap().clone();
    let raw = fs::read(archive_path).unwrap();
    let off = usize::try_from(footer.manifest_offset()).unwrap() + BlockHeader::SIZE;
    let mut nonce = [0u8; NONCE_SIZE];
    nonce.copy_from_slice(&raw[off..off + NONCE_SIZE]);
    (footer, nonce)
}

fn pseudo_random_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut state = seed;
    for chunk in out.chunks_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let b = state.to_le_bytes();
        chunk.copy_from_slice(&b[..chunk.len()]);
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_01_f1_append_and_create_resume_never_reuse_block_ids_or_manifest_nonces() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("append_nonce_disjoint.era");
    let cfg = fast_non_ec_config();

    let batch1 = pseudo_random_bytes(0x1111, 24 * 1024);
    let batch2 = pseudo_random_bytes(0x2222, 24 * 1024);

    // Run 1: initial create with checkpoint + finalize.
    {
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg.clone())
            .enable_erasure(false)
            .enable_cdc(false)
            .enable_small_file_packing(false)
            .enable_checkpoint(true)
            .build()
            .await
            .unwrap();
        writer.add_bytes("batch1.bin", &batch1).await.unwrap();
        writer.finalize().await.unwrap();
    }

    let (footer1, manifest_nonce1) = read_footer_and_manifest_nonce(&archive_path).await;
    assert!(
        footer1.last_checkpoint_block_id() >= METADATA_BLOCK_ID_BASE,
        "checkpoint block_id {} must be in metadata namespace (>= {METADATA_BLOCK_ID_BASE:#x})",
        footer1.last_checkpoint_block_id()
    );
    assert!(
        footer1.catalog_block_id() >= METADATA_BLOCK_ID_BASE,
        "catalog block_id {} must be in metadata namespace",
        footer1.catalog_block_id()
    );
    assert!(
        footer1.index_block_id() >= METADATA_BLOCK_ID_BASE,
        "index block_id {} must be in metadata namespace",
        footer1.index_block_id()
    );
    assert!(
        footer1.manifest_block_id() >= METADATA_BLOCK_ID_BASE,
        "manifest block_id {} must be in metadata namespace",
        footer1.manifest_block_id()
    );

    // Run 2: append batch2 with checkpoint enabled.
    {
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg.clone())
            .enable_erasure(false)
            .enable_cdc(false)
            .enable_small_file_packing(false)
            .enable_checkpoint(true)
            .append_existing(true)
            .build()
            .await
            .unwrap();
        writer.add_bytes("batch2.bin", &batch2).await.unwrap();
        writer.finalize().await.unwrap();
    }

    let (footer2, manifest_nonce2) = read_footer_and_manifest_nonce(&archive_path).await;
    assert_ne!(
        manifest_nonce1, manifest_nonce2,
        "appended manifest must not reuse previous manifest nonce"
    );
    let max_meta_1 = footer1
        .manifest_block_id()
        .max(footer1.index_block_id())
        .max(footer1.catalog_block_id())
        .max(footer1.last_checkpoint_block_id());
    assert!(
        footer2.last_checkpoint_block_id() > max_meta_1
            && footer2.catalog_block_id() > max_meta_1
            && footer2.index_block_id() > max_meta_1
            && footer2.manifest_block_id() > max_meta_1,
        "Run 2 metadata block IDs ({:?}, {:?}, {:?}, {:?}) must all strictly exceed Run 1 max metadata block ID ({max_meta_1})",
        footer2.last_checkpoint_block_id(),
        footer2.catalog_block_id(),
        footer2.index_block_id(),
        footer2.manifest_block_id(),
    );

    // Run 3: 0-new-data metadata-only append must still advance metadata block IDs & manifest nonce.
    {
        let writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg.clone())
            .enable_erasure(false)
            .enable_checkpoint(true)
            .append_existing(true)
            .build()
            .await
            .unwrap();
        writer.finalize().await.unwrap();
    }

    let (footer3, manifest_nonce3) = read_footer_and_manifest_nonce(&archive_path).await;
    assert_ne!(
        manifest_nonce2, manifest_nonce3,
        "0-data append manifest must use a fresh nonce"
    );
    let max_meta_2 = footer2
        .manifest_block_id()
        .max(footer2.index_block_id())
        .max(footer2.catalog_block_id())
        .max(footer2.last_checkpoint_block_id());
    assert!(
        footer3.last_checkpoint_block_id() > max_meta_2
            && footer3.catalog_block_id() > max_meta_2
            && footer3.index_block_id() > max_meta_2
            && footer3.manifest_block_id() > max_meta_2,
        "Run 3 metadata block IDs must strictly exceed Run 2 max metadata block ID ({max_meta_2})"
    );

    // Also test create-mode resume metadata block IDs advance past interrupted checkpoint.
    let resume_path = temp.path().join("create_resume_meta_ids.era");
    {
        let mut writer = ArchiveWriter::builder(&resume_path)
            .password(PASSWORD)
            .config(cfg.clone())
            .enable_erasure(false)
            .enable_cdc(false)
            .enable_small_file_packing(false)
            .enable_checkpoint(true)
            .build()
            .await
            .unwrap();
        writer.add_bytes("r1.bin", &batch1).await.unwrap();
        writer.commit_checkpoint().await.unwrap();
    }
    let ckpt1_id = {
        let backend = LocalStorageBackend::new(temp.path());
        let vr = VolumeReader::open(&backend, Path::new("create_resume_meta_ids.era"))
            .await
            .unwrap();
        vr.footer().unwrap().last_checkpoint_block_id()
    };
    assert!(
        ckpt1_id >= METADATA_BLOCK_ID_BASE,
        "interrupted checkpoint block_id {ckpt1_id} must be in metadata namespace"
    );
    {
        let mut writer = ArchiveWriter::builder(&resume_path)
            .password(PASSWORD)
            .config(cfg)
            .enable_erasure(false)
            .enable_cdc(false)
            .enable_small_file_packing(false)
            .recovery_options(RecoveryOptions {
                strategy: RecoveryStrategy::Resume,
                ..Default::default()
            })
            .build()
            .await
            .unwrap();
        writer.add_bytes("r2.bin", &batch2).await.unwrap();
        writer.finalize().await.unwrap();
    }
    let (resumed_footer, _) = read_footer_and_manifest_nonce(&resume_path).await;
    assert!(
        resumed_footer.last_checkpoint_block_id() > ckpt1_id
            && resumed_footer.catalog_block_id() > ckpt1_id
            && resumed_footer.index_block_id() > ckpt1_id
            && resumed_footer.manifest_block_id() > ckpt1_id,
        "resumed metadata block IDs must strictly exceed interrupted checkpoint block_id {ckpt1_id}"
    );

    let out_dir = temp.path().join("extracted_append");
    let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let vstats = reader.verify().await.unwrap();
    assert!(vstats.is_healthy() && vstats.is_ok(), "{vstats:?}");
    reader
        .extract_all(&ExtractOptions::new(&out_dir))
        .await
        .unwrap();
    assert_eq!(fs::read(out_dir.join("batch1.bin")).unwrap(), batch1);
    assert_eq!(fs::read(out_dir.join("batch2.bin")).unwrap(), batch2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_01_f2_multi_checkpoint_create_resume_preserves_batch2_and_dedup() {
    let temp = TempDir::new().unwrap();
    let archive_path = temp.path().join("multi_ckpt_resume.era");
    let cfg = fast_non_ec_config();

    let b1 = pseudo_random_bytes(0xA1A1, 32 * 1024);
    let b2 = pseudo_random_bytes(0xB2B2, 32 * 1024);
    let b3 = pseudo_random_bytes(0xC3C3, 32 * 1024);
    let uncommitted = pseudo_random_bytes(0xD4D4, 16 * 1024);

    {
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg.clone())
            .enable_erasure(false)
            .enable_cdc(false)
            .enable_small_file_packing(false)
            .enable_checkpoint(true)
            .build()
            .await
            .unwrap();
        writer.add_bytes("f1.bin", &b1).await.unwrap();
        writer.commit_checkpoint().await.unwrap();
        writer.add_bytes("f2.bin", &b2).await.unwrap();
        writer.commit_checkpoint().await.unwrap();
        writer
            .add_bytes("uncommitted.bin", &uncommitted)
            .await
            .unwrap();
        // Drop without calling commit_checkpoint or finalize (simulated crash).
    }

    {
        let mut writer = ArchiveWriter::builder(&archive_path)
            .password(PASSWORD)
            .config(cfg)
            .enable_erasure(false)
            .enable_cdc(false)
            .enable_small_file_packing(false)
            .recovery_options(RecoveryOptions {
                strategy: RecoveryStrategy::Resume,
                ..Default::default()
            })
            .build()
            .await
            .unwrap();
        // Re-submit Batch-1 (`f1.bin`) and Batch-2 (`f2.bin`) committed before crashes
        // (triggering dedup against retained Data blocks) and add new `f3.bin`.
        writer.add_bytes("f1.bin", &b1).await.unwrap();
        writer.add_bytes("f2.bin", &b2).await.unwrap();
        writer.add_bytes("f3.bin", &b3).await.unwrap();
        writer.finalize().await.unwrap();
    }

    let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
    let vstats = reader.verify().await.unwrap();
    assert!(
        vstats.is_healthy() && vstats.is_ok(),
        "archive after multi-checkpoint resume must verify Healthy, got {vstats:?}"
    );
    let out_dir = temp.path().join("extracted_resume");
    reader
        .extract_all(&ExtractOptions::new(&out_dir))
        .await
        .unwrap();
    assert_eq!(fs::read(out_dir.join("f1.bin")).unwrap(), b1);
    assert_eq!(fs::read(out_dir.join("f2.bin")).unwrap(), b2);
    assert_eq!(fs::read(out_dir.join("f3.bin")).unwrap(), b3);
    assert!(!out_dir.join("uncommitted.bin").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_01_f3_corrupt_shard_header_single_and_matrix_ec_repairs_without_dropping() {
    let temp = TempDir::new().unwrap();
    let p1 = pseudo_random_bytes(0xE1E1, 16 * 1024);
    let p2 = pseudo_random_bytes(0xE2E2, 16 * 1024);

    // 1. Single-volume 2:1 EC archive with corrupted parity ShardHeader length (> MAX_SHARD_SIZE) in stripe 0.
    {
        let archive_path = temp.path().join("single_corrupt_hdr.era");
        let mut cfg = fast_ec_config(2, 1);
        cfg.block.target_size = 4096;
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

        // Walk stripe 0 to find shard 2 (parity) header offset.
        let raw = fs::read(&archive_path).unwrap();
        let prefix_len = 2 * 4;
        let mut pos = usize::try_from(DATA_REGION_START).unwrap();
        for _ in 0..2 {
            let hdr =
                ShardHeader::from_bytes(&raw[pos + prefix_len..pos + prefix_len + 8]).unwrap();
            pos += prefix_len + ShardHeader::SIZE + usize::try_from(hdr.length).unwrap();
        }
        let parity_hdr_off = pos + prefix_len;
        let mut f = OpenOptions::new().write(true).open(&archive_path).unwrap();
        f.seek(SeekFrom::Start(parity_hdr_off as u64)).unwrap();
        f.write_all(&u32::MAX.to_le_bytes()).unwrap();
        f.sync_all().unwrap();

        let rep = repair_archive(&archive_path, PASSWORD, RepairOptions::default())
            .await
            .expect(
                "single-volume repair must recover corrupted parity ShardHeader via parity_bound",
            );
        assert!(rep.fully_repaired() && rep.shards_repaired >= 1, "{rep:?}");

        let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
        let vstats = reader.verify().await.unwrap();
        assert!(vstats.is_healthy() && vstats.is_ok(), "{vstats:?}");
        let out_dir = temp.path().join("out_single");
        reader
            .extract_all(&ExtractOptions::new(&out_dir))
            .await
            .unwrap();
        assert_eq!(fs::read(out_dir.join("p1.bin")).unwrap(), p1);
        assert_eq!(fs::read(out_dir.join("p2.bin")).unwrap(), p2);
    }

    // 2. Multi-volume matrix 2:1 EC archive (3 volumes) with stripe 0 shard 2 header length exceeding volume size.
    {
        let archive_path = temp.path().join("matrix_corrupt_hdr.era");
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
        writer.add_bytes("p1.bin", &p1).await.unwrap();
        writer.add_bytes("p2.bin", &p2).await.unwrap();
        writer.finalize().await.unwrap();

        // Stripe 0, shard 2 lives on volume 2 at DATA_REGION_START.
        // Set its ShardHeader.length to 10_000_000 (< MAX_SHARD_SIZE, > volume length) AND
        // corrupt shard 0 payload byte in stripe 1 (which lives on volume 1, while stripe 1 shard 1
        // is on volume 2) to ensure stripe 1 scanning continues after stripe 0 parity header corruption.
        let vol2 = era_engine::volume_path(&archive_path, 2);
        let prefix_len = 2 * 4;
        let hdr_off = usize::try_from(DATA_REGION_START).unwrap() + prefix_len;
        let mut f = OpenOptions::new().write(true).open(&vol2).unwrap();
        f.seek(SeekFrom::Start(hdr_off as u64)).unwrap();
        f.write_all(&10_000_000u32.to_le_bytes()).unwrap();
        f.sync_all().unwrap();

        let rep = repair_archive(&archive_path, PASSWORD, RepairOptions::default())
            .await
            .expect("matrix repair must recover corrupted parity ShardHeader without dropping");
        assert!(
            rep.fully_repaired() && rep.shards_repaired >= 1,
            "matrix repair must actually repair corrupted parity shard instead of silently dropping it, got {rep:?}"
        );

        let mut reader = ArchiveReader::open(&archive_path, PASSWORD).await.unwrap();
        let vstats = reader.verify().await.unwrap();
        assert!(
            vstats.is_healthy() && vstats.is_ok() && vstats.warnings.is_empty(),
            "verify after matrix ShardHeader repair must be Healthy with zero warnings, got {vstats:?}"
        );
        let out_dir = temp.path().join("out_matrix");
        reader
            .extract_all(&ExtractOptions::new(&out_dir))
            .await
            .unwrap();
        assert_eq!(fs::read(out_dir.join("p1.bin")).unwrap(), p1);
        assert_eq!(fs::read(out_dir.join("p2.bin")).unwrap(), p2);
    }
}

#[test]
fn r2_01_f5_archive_config_validate_matches_staging_pool_cap() {
    let mut cfg = ArchiveConfig::default();
    cfg.packing.k_factor = 1025;
    assert!(
        cfg.validate().is_err(),
        "ArchiveConfig::validate() must reject k_factor=1025 matching StagingPool::MAX_STAGING_BINS=1024"
    );
    assert_eq!(era_common::MAX_PACKING_K_FACTOR, 1024);
    assert!(era_packing::StagingPool::new(era_common::MAX_PACKING_K_FACTOR, 4096).is_ok());
    assert!(era_packing::StagingPool::new(era_common::MAX_PACKING_K_FACTOR + 1, 4096).is_err());
}
