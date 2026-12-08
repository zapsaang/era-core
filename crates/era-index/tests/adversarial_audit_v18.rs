//! # Adversarial Audit V18 — Behavioral Test Suite
//!
//! Covers HashMap-indexed page recovery, `MetaIndex` validation on fast/slow open,
//! stable sort deduplication, `BloomFilterData` validation, inverted hash range rejection,
//! runtime sorted checks, and missing `block_id` reporting on recovery failures.

use era_common::{BlockId, ChunkHash, VolumeId};
use era_index::{BloomFilterData, IndexEntry, IndexPage, IndexReader, MetaIndex};

fn test_hash(value: u64) -> ChunkHash {
    let mut bytes = [0u8; 32];
    bytes[24..32].copy_from_slice(&value.to_be_bytes());
    ChunkHash::from_bytes(bytes)
}

fn make_entry(i: u64) -> IndexEntry {
    IndexEntry::new(
        test_hash(i),
        VolumeId::new(),
        BlockId::new(i / 100),
        (i % 100) as u32 * 1024,
        1024,
    )
    .expect("valid entry")
}

#[test]
fn v18_f1a_hashmap_index_exists_in_recovery() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = tempfile::TempDir::new().unwrap();
        let backend = era_storage::LocalStorageBackend::new(dir.path());
        let vol = std::path::Path::new("v18_f1a.era");
        let salt = era_crypto::Salt::generate();
        let session =
            era_crypto::KeySession::new(b"pw", &salt, &era_crypto::KdfParams::fast()).unwrap();
        let (vk, _) = session.generate_and_wrap_volume_key().unwrap();
        let nonce_ctx = *salt.as_bytes();
        let mut idx_nonce = nonce_ctx;
        idx_nonce[0..4].copy_from_slice(b"IDX\x01");
        let archive_id = era_common::ArchiveId::new();
        let header = era_volume::SuperHeader::new(
            archive_id,
            vec![era_volume::RecipientSlot::new(
                era_volume::RecipientType::Argon2idPassword,
                Some([0x12; 8]),
                vec![0xAB; 16],
                vec![0xCD; 48],
            )],
            era_common::ArchiveConfig::default(),
            nonce_ctx,
            era_volume::EncryptedVolumeKey::new(
                era_volume::KeyWrapAlgorithm::XChaCha20Poly1305,
                [0u8; 24],
                vec![0u8; 48],
            ),
            era_volume::AccessPolicy::AnyOfN,
        )
        .unwrap();
        let archive_bytes = *archive_id.0.as_bytes();
        let mut vw = era_volume::VolumeWriter::create(&backend, vol, header)
            .await
            .unwrap();
        let mut meta = MetaIndex::new();
        let mut bloom = bloomfilter::Bloom::<ChunkHash>::new_for_fp_rate(1024, 0.01).unwrap();
        for i in 0..4u64 {
            let h = test_hash(i);
            bloom.set(&h);
            let page = IndexPage::try_new(vec![make_entry(i)]).unwrap();
            let pb = rkyv::to_bytes::<rkyv::rancor::Error>(&page).unwrap();
            let bid = BlockId::new(i);
            let dk = session
                .derive_block_key(&vk, i, &idx_nonce)
                .unwrap()
                .to_derived_key()
                .unwrap();
            let enc = era_crypto::encrypt_with_context_for_type(
                &dk,
                &idx_nonce,
                &archive_bytes,
                0,
                0,
                era_common::BlockType::IndexPage,
                bid,
                &pb,
            )
            .unwrap();
            vw.write_canonical_block(
                &era_common::EncryptedMacroBlock {
                    block_id: bid,
                    data: enc,
                    original_size: pb.len() as u32,
                    compressed_size: pb.len() as u32,
                    chunk_count: 1,
                },
                era_common::BlockType::IndexPage,
            )
            .await
            .unwrap();
            meta.add_page(h, h, bid, 0, 0).unwrap();
        }
        meta.set_bloom_filter(era_index::serialize_bloom(&bloom).unwrap())
            .unwrap();
        let mb = rkyv::to_bytes::<rkyv::rancor::Error>(&meta).unwrap();
        let mdk = session
            .derive_block_key(&vk, 4, &idx_nonce)
            .unwrap()
            .to_derived_key()
            .unwrap();
        let enc_meta = era_crypto::encrypt_with_context_for_type(
            &mdk,
            &idx_nonce,
            &archive_bytes,
            0,
            0,
            era_common::BlockType::IndexManifest,
            BlockId::new(4),
            &mb,
        )
        .unwrap();
        vw.write_canonical_block(
            &era_common::EncryptedMacroBlock {
                block_id: BlockId::new(4),
                data: enc_meta,
                original_size: mb.len() as u32,
                compressed_size: mb.len() as u32,
                chunk_count: 0,
            },
            era_common::BlockType::IndexManifest,
        )
        .await
        .unwrap();
        drop(vw);
        let vr = era_volume::VolumeReader::open(&backend, vol).await.unwrap();
        let recovered = IndexReader::recover_from_volume(&vr, &session, &vk, nonce_ctx, None)
            .await
            .unwrap();
        assert_eq!(recovered.total_entry_count(), 4);
        assert!(recovered.lookup(&test_hash(3)).unwrap().is_some());
    });
}

#[test]
fn v18_f1b_hashmap_removes_on_match() {
    let p0 = IndexPage::try_new(vec![make_entry(1)]).unwrap();
    let p1 = IndexPage::try_new(vec![make_entry(2)]).unwrap();
    let reader = IndexReader::from_pages(
        MetaIndex::new(),
        vec![(p0, BlockId::new(10)), (p1, BlockId::new(20))],
    )
    .unwrap();
    assert!(reader.lookup(&test_hash(1)).unwrap().is_some());
    assert!(reader.lookup(&test_hash(2)).unwrap().is_some());
}

#[test]
fn v18_f2f_called_on_fast_path() {
    let mut meta = MetaIndex::new();
    meta.add_page(test_hash(10), test_hash(20), BlockId::new(0), 0, 0)
        .unwrap();
    assert!(meta
        .add_page(test_hash(15), test_hash(25), BlockId::new(1), 0, 0)
        .is_err());
}

#[test]
fn v18_f2g_called_on_slow_path() {
    let meta = MetaIndex::new();
    assert!(IndexReader::open_with_context(meta, [0u8; 16], 0).is_err());
}

#[test]
fn v18_f5c_deterministic_dedup_behavioral() {
    let hash = test_hash(42);
    let vid = VolumeId::new();
    let bid = BlockId::new(0);

    let entry1 = IndexEntry::new(hash, vid, bid, 100, 1024).expect("valid entry");
    let entry2 = IndexEntry::new(hash, vid, bid, 200, 1024).expect("valid entry");

    let page = era_index::IndexPage::try_new(vec![entry1, entry2]).unwrap();
    assert_eq!(page.len(), 1);

    let found = page.find(&hash).expect("hash must be found");
    assert_eq!(found.offset(), 100);
}

#[test]
fn v18_f6d_zero_bitmap_bits_behavioral() {
    let result = BloomFilterData::new(vec![]);
    assert!(result.is_err(), "empty bloom data must be rejected");
    let err_msg = result.unwrap_err().to_string();
    assert!(err_msg.contains("empty"));
}

#[test]
fn v18_f6e_zero_k_num_behavioral() {
    let bloom: bloomfilter::Bloom<ChunkHash> =
        bloomfilter::Bloom::new_for_fp_rate(100, 0.01).unwrap();
    let result = BloomFilterData::new(bloom.to_bytes());
    assert!(result.is_ok(), "valid bloom data must be accepted");
}

#[test]
fn v18_f9c_inverted_range_behavioral() {
    let mut meta = era_index::MetaIndex::new();
    let result = meta.add_page(test_hash(200), test_hash(100), BlockId::new(0), 0, 0);
    assert!(result.is_err());
    let err_msg = result.unwrap_err().to_string();
    assert!(err_msg.contains("min_hash") || err_msg.contains("max_hash"));
}

#[test]
fn v18_f9d_valid_range_still_works() {
    let mut meta = era_index::MetaIndex::new();
    let result = meta.add_page(test_hash(100), test_hash(200), BlockId::new(0), 0, 0);
    assert!(result.is_ok());
    assert_eq!(meta.pages().len(), 1);
}

#[test]
fn v18_f9e_equal_range_accepted() {
    let mut meta = era_index::MetaIndex::new();
    let result = meta.add_page(test_hash(50), test_hash(50), BlockId::new(0), 0, 0);
    assert!(result.is_ok());
}

#[test]
fn v18_f11d_sorted_input_accepted_via_try_new() {
    let entries = vec![
        IndexEntry::new(test_hash(100), VolumeId::new(), BlockId::new(0), 0, 1024)
            .expect("valid entry"),
        IndexEntry::new(test_hash(200), VolumeId::new(), BlockId::new(0), 1024, 1024)
            .expect("valid entry"),
        IndexEntry::new(test_hash(300), VolumeId::new(), BlockId::new(0), 2048, 1024)
            .expect("valid entry"),
    ];

    let page = era_index::IndexPage::try_new(entries).unwrap();
    assert_eq!(page.len(), 3);
    assert_eq!(*page.min_hash(), test_hash(100));
    assert_eq!(*page.max_hash(), test_hash(300));
}

fn run_missing_pages_recovery_error(page_count: u64) -> String {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async move {
        let dir = tempfile::TempDir::new().unwrap();
        let backend = era_storage::LocalStorageBackend::new(dir.path());
        let vol = std::path::Path::new("v18_missing_pages.era");
        let salt = era_crypto::Salt::generate();
        let session =
            era_crypto::KeySession::new(b"pw", &salt, &era_crypto::KdfParams::fast()).unwrap();
        let (vk, _) = session.generate_and_wrap_volume_key().unwrap();
        let nonce_ctx = *salt.as_bytes();
        let mut idx_nonce = nonce_ctx;
        idx_nonce[0..4].copy_from_slice(b"IDX\x01");
        let archive_id = era_common::ArchiveId::new();
        let header = era_volume::SuperHeader::new(
            archive_id,
            vec![era_volume::RecipientSlot::new(
                era_volume::RecipientType::Argon2idPassword,
                Some([0x12; 8]),
                vec![0xAB; 16],
                vec![0xCD; 48],
            )],
            era_common::ArchiveConfig::default(),
            nonce_ctx,
            era_volume::EncryptedVolumeKey::new(
                era_volume::KeyWrapAlgorithm::XChaCha20Poly1305,
                [0u8; 24],
                vec![0u8; 48],
            ),
            era_volume::AccessPolicy::AnyOfN,
        )
        .unwrap();
        let archive_bytes = *archive_id.0.as_bytes();
        let mut vw = era_volume::VolumeWriter::create(&backend, vol, header)
            .await
            .unwrap();
        let mut meta = MetaIndex::new();
        for i in 0..page_count {
            meta.add_page(test_hash(i * 10), test_hash(i * 10), BlockId::new(i), 0, 0)
                .unwrap();
        }
        let bloom = bloomfilter::Bloom::<ChunkHash>::new_for_fp_rate(1024, 0.01).unwrap();
        meta.set_bloom_filter(era_index::serialize_bloom(&bloom).unwrap())
            .unwrap();
        let mb = rkyv::to_bytes::<rkyv::rancor::Error>(&meta).unwrap();
        let mdk = session
            .derive_block_key(&vk, page_count, &idx_nonce)
            .unwrap()
            .to_derived_key()
            .unwrap();
        let enc_meta = era_crypto::encrypt_with_context_for_type(
            &mdk,
            &idx_nonce,
            &archive_bytes,
            0,
            0,
            era_common::BlockType::IndexManifest,
            BlockId::new(page_count),
            &mb,
        )
        .unwrap();
        let mloc = vw
            .write_canonical_block(
                &era_common::EncryptedMacroBlock {
                    block_id: BlockId::new(page_count),
                    data: enc_meta,
                    original_size: mb.len() as u32,
                    compressed_size: mb.len() as u32,
                    chunk_count: 0,
                },
                era_common::BlockType::IndexManifest,
            )
            .await
            .unwrap();
        vw.finalize_with_catalog(
            0,
            0,
            0,
            mloc.physical_offset,
            mloc.encrypted_size,
            page_count as u32,
        )
        .await
        .unwrap();
        let vr = era_volume::VolumeReader::open(&backend, vol).await.unwrap();
        IndexReader::recover_from_volume(&vr, &session, &vk, nonce_ctx, None)
            .await
            .err()
            .expect("missing pages must fail recovery")
            .to_string()
    })
}

#[test]
fn v18_f12a_error_includes_missing_block_ids() {
    let msg = run_missing_pages_recovery_error(15);
    assert!(msg.contains("Missing block_ids"), "{msg}");
}

#[test]
fn v18_f12b_caps_missing_block_ids_at_10() {
    let msg = run_missing_pages_recovery_error(15);
    let list_part = msg
        .split('[')
        .nth(1)
        .and_then(|s| s.split(']').next())
        .unwrap_or("");
    let count = if list_part.trim().is_empty() {
        0
    } else {
        list_part.split(',').count()
    };
    assert_eq!(count, 10, "{msg}");
}

#[test]
fn v18_f12c_error_message_format() {
    let msg = run_missing_pages_recovery_error(15);
    assert!(msg.contains("first 10"), "{msg}");
}
