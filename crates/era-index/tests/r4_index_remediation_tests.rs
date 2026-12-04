use bloomfilter::Bloom;
use bytes::Bytes;
use era_common::{
    ArchiveConfig, ArchiveId, BlockId, BlockType, ChunkHash, EncryptedMacroBlock, VolumeId,
};
use era_crypto::{KeySession, Salt};
use era_index::{BloomFilterData, IndexBuilder, IndexEntry, IndexReader, IndexStore};
use era_storage::LocalStorageBackend;
use era_volume::{
    AccessPolicy, EncryptedVolumeKey, KeyWrapAlgorithm, RecipientSlot, RecipientType, SuperHeader,
    VolumeReader, VolumeWriter,
};
use redb::TableDefinition;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

const TABLE_CHUNKS: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("chunks_v1");

fn test_hash(value: u64) -> ChunkHash {
    let mut bytes = [0u8; 32];
    bytes[24..32].copy_from_slice(&value.to_be_bytes());
    ChunkHash::from_bytes(bytes)
}

fn test_header(archive_id: ArchiveId, nonce_context: [u8; 16]) -> SuperHeader {
    SuperHeader::new(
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
            [0u8; 24],
            vec![0u8; 48],
        ),
        AccessPolicy::AnyOfN,
    )
    .unwrap()
}

#[test]
fn r4_h05_index_builder_get_first_write_wins_buffered_and_flushed() {
    // Unflushed duplicate entries in buffer: first write must win.
    let mut builder = IndexBuilder::new_default().unwrap().with_batch_size(16);
    let hash = test_hash(42);
    let first = IndexEntry::new(hash, VolumeId::new(), BlockId::new(1), 0, 111).unwrap();
    let second = IndexEntry::new(hash, VolumeId::new(), BlockId::new(2), 64, 222).unwrap();

    builder.insert(first).unwrap();
    builder.insert(second).unwrap();
    let got_buffered = builder
        .get(&hash)
        .unwrap()
        .expect("entry must be present in buffer");
    assert_eq!(
        got_buffered.block_id(),
        BlockId::new(1),
        "R4-H05: buffered duplicate lookup must preserve first-write-wins"
    );
    assert_eq!(got_buffered.length(), 111);

    // Flushed entry + later duplicate in buffer: flushed first write must win.
    assert_eq!(builder.entry_count(), 1);
    let third = IndexEntry::new(hash, VolumeId::new(), BlockId::new(3), 128, 333).unwrap();
    builder.insert(third).unwrap();
    let got_after_flush = builder
        .get(&hash)
        .unwrap()
        .expect("entry must remain lookupable");
    assert_eq!(
        got_after_flush.block_id(),
        BlockId::new(1),
        "R4-H05: committed store entry must beat newer duplicate sitting in buffer"
    );
    assert_eq!(got_after_flush.length(), 111);
}

#[test]
fn r4_m21_with_batch_size_preserves_buffered_entries() {
    let mut builder = IndexBuilder::new_default().unwrap();
    let entry = IndexEntry::new(test_hash(99), VolumeId::new(), BlockId::new(5), 0, 512).unwrap();
    builder.insert(entry).unwrap();

    let mut builder = builder.with_batch_size(8);
    assert_eq!(
        builder.get(&test_hash(99)).unwrap(),
        Some(entry),
        "R4-M21: with_batch_size must not drop already-buffered entries"
    );
    assert_eq!(builder.entry_count(), 1);
}

#[cfg(unix)]
#[test]
fn r4_m21_open_readonly_works_on_0444_file_without_truncating_or_mutating() {
    use std::os::unix::fs::PermissionsExt;

    struct ModeReset<'a>(&'a Path);
    impl Drop for ModeReset<'_> {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o600));
        }
    }

    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("readonly_stage.redb");
    let entry = IndexEntry::new(test_hash(7), VolumeId::new(), BlockId::new(0), 0, 2048).unwrap();

    {
        let mut store = IndexStore::create(&db_path, 1024).unwrap();
        store.insert(&entry).unwrap();
        store.keep_on_drop();
    }

    let before_bytes = std::fs::read(&db_path).unwrap();
    std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o444)).unwrap();
    let _reset = ModeReset(&db_path);

    let store = IndexStore::open_readonly(&db_path)
        .expect("R4-M21: open_readonly must open 0444 read-only Redb without write lock");
    assert_eq!(store.entry_count(), 1);
    assert_eq!(store.get(&test_hash(7)).unwrap(), Some(entry));
    assert_eq!(store.read_sorted().unwrap(), vec![entry]);
    drop(store);

    let after_bytes = std::fs::read(&db_path).unwrap();
    assert_eq!(
        before_bytes, after_bytes,
        "R4-M21: open_readonly must never modify or truncate the backing Redb file"
    );
}

#[test]
fn r4_h06_store_rejects_key_hash_mismatch() {
    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("mismatch_hash.redb");

    let key_hash = test_hash(1);
    let wrong_value_entry =
        IndexEntry::new(test_hash(2), VolumeId::new(), BlockId::new(0), 0, 4096).unwrap();
    let value_bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&wrong_value_entry).unwrap();

    {
        let db = redb::Database::create(&db_path).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut table = txn.open_table(TABLE_CHUNKS).unwrap();
            table
                .insert(key_hash.as_bytes(), value_bytes.as_slice())
                .unwrap();
        }
        txn.commit().unwrap();
    }

    let store = IndexStore::open_readonly(&db_path).unwrap();
    assert!(
        store.get(&key_hash).is_err(),
        "R4-H06: IndexStore::get must reject row whose value hash differs from Redb key"
    );
    assert!(
        store.for_each_sorted_page(|_, _| Ok(())).is_err(),
        "R4-H06: IndexStore::for_each_sorted_page must reject mismatched entry.hash != key"
    );
    assert!(
        store.read_sorted().is_err(),
        "R4-H06: IndexStore::read_sorted must reject mismatched entry.hash != key"
    );
}

#[tokio::test]
async fn r4_h07_cold_recovery_beyond_2048_metadata_ids() {
    let temp_dir = TempDir::new().unwrap();
    let backend = LocalStorageBackend::new(temp_dir.path());
    let volume_path = Path::new("meta_id_beyond_2048.era");

    let salt = Salt::generate();
    let session = KeySession::new(b"pw", &salt, &era_crypto::KdfParams::fast()).unwrap();
    let volume_key = session.generate_and_wrap_volume_key().unwrap().0;
    let nonce_context = *salt.as_bytes();
    let archive_id = ArchiveId::new();
    let header = test_header(archive_id, nonce_context);

    {
        let mut writer = VolumeWriter::create(&backend, volume_path, header)
            .await
            .unwrap();
        let mut builder =
            IndexBuilder::new_default_with_context(*archive_id.0.as_bytes(), 0).unwrap();
        let entry =
            IndexEntry::new(test_hash(555), VolumeId::new(), BlockId::new(10), 0, 1024).unwrap();
        builder.insert(entry).unwrap();
        // Starting block ID well beyond old 2048 metadata ceiling, with 1 page so page_count_hint=1.
        let starting_block_id = (1u64 << 31) + 2500;
        builder
            .finalize_with_starting_block_id(
                &mut writer,
                &session,
                &volume_key,
                nonce_context,
                starting_block_id,
            )
            .await
            .unwrap();
        // Omit writer.finalize() to force footer-less slow-path manifest discovery.
    }

    let reader = VolumeReader::open(&backend, volume_path).await.unwrap();
    assert!(reader.footer().is_none());
    let recovered = IndexReader::recover_from_volume(
        &reader,
        &session,
        &volume_key,
        nonce_context,
        Some(Duration::from_secs(10)),
    )
    .await
    .expect("R4-H07: cold recovery must discover metadata manifest IDs beyond 2^31 + 2048");
    assert!(recovered.lookup(&test_hash(555)).unwrap().is_some());
}

#[tokio::test]
async fn r4_h07_bogus_manifest_recovery_offloads_async_executor_and_stays_bounded() {
    let temp_dir = TempDir::new().unwrap();
    let backend = LocalStorageBackend::new(temp_dir.path());
    let volume_path = Path::new("bogus_manifests.era");

    let salt = Salt::generate();
    let session = KeySession::new(b"pw", &salt, &era_crypto::KdfParams::fast()).unwrap();
    let volume_key = session.generate_and_wrap_volume_key().unwrap().0;
    let nonce_context = *salt.as_bytes();
    let archive_id = ArchiveId::new();
    let header = test_header(archive_id, nonce_context);

    {
        let mut writer = VolumeWriter::create(&backend, volume_path, header)
            .await
            .unwrap();
        // Write 100 data blocks to enlarge candidate scan range, plus 4 unreadable IndexManifest blocks.
        for i in 0..100u64 {
            writer
                .write_canonical_block(
                    &EncryptedMacroBlock {
                        block_id: BlockId::new(i),
                        data: Bytes::from(vec![0x11; 64]),
                        original_size: 24,
                        compressed_size: 24,
                        chunk_count: 1,
                    },
                    BlockType::Data,
                )
                .await
                .unwrap();
        }
        for i in 0..32u64 {
            writer
                .write_canonical_block(
                    &EncryptedMacroBlock {
                        block_id: BlockId::new(10_000 + i),
                        data: Bytes::from(vec![0xDE; 128]),
                        original_size: 80,
                        compressed_size: 80,
                        chunk_count: 0,
                    },
                    BlockType::IndexManifest,
                )
                .await
                .unwrap();
        }
    }

    let reader = VolumeReader::open(&backend, volume_path).await.unwrap();
    let max_stall_ms = Arc::new(AtomicUsize::new(0));
    let max_stall_bg = Arc::clone(&max_stall_ms);
    let stop = Arc::new(AtomicUsize::new(0));
    let stop_bg = Arc::clone(&stop);

    let heartbeat = tokio::spawn(async move {
        let mut last = std::time::Instant::now();
        while stop_bg.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
            let now = std::time::Instant::now();
            let gap = now.duration_since(last).as_millis() as usize;
            max_stall_bg.fetch_max(gap, Ordering::Relaxed);
            last = now;
        }
    });

    tokio::time::sleep(Duration::from_millis(15)).await;
    let start = std::time::Instant::now();
    let res =
        IndexReader::recover_from_volume(&reader, &session, &volume_key, nonce_context, None).await;
    let elapsed = start.elapsed();
    stop.store(1, Ordering::Relaxed);
    heartbeat.await.unwrap();

    assert!(res.is_err(), "bogus manifests must fail recovery");
    assert!(
        max_stall_ms.load(Ordering::Relaxed) < 80,
        "R4-H07: candidate decryption loop stalled Tokio executor for {}ms (expected spawn_blocking)",
        max_stall_ms.load(Ordering::Relaxed)
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "R4-H07: bogus manifest probing must stay bounded even with timeout=None (took {:?})",
        elapsed
    );
}

#[test]
fn r4_m22_bloom_from_bytes_accepts_unaligned_and_bounds_before_alloc() {
    let mut bloom = Bloom::<ChunkHash>::new_for_fp_rate(128, 0.01).unwrap();
    bloom.set(&test_hash(1234));
    let raw = BloomFilterData::new(bloom.to_bytes())
        .unwrap()
        .to_bytes()
        .unwrap();

    // Shift by 1, 2, and 3 bytes to guarantee misaligned slices.
    for offset in 1..=3usize {
        let mut unaligned = vec![0xA5; raw.len() + 8];
        unaligned[offset..offset + raw.len()].copy_from_slice(&raw);
        let decoded = BloomFilterData::from_bytes(&unaligned[offset..offset + raw.len()])
            .expect("R4-M22: BloomFilterData::from_bytes must accept unaligned slices");
        let rt: Bloom<ChunkHash> = decoded.to_bloom().unwrap();
        assert!(rt.check(&test_hash(1234)));
    }

    assert!(BloomFilterData::from_bytes(&[]).is_err());
    assert!(BloomFilterData::from_bytes(&[0u8; 4]).is_err());
}
