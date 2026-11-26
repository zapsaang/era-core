use era_common::{
    ArchiveConfig, ArchiveId, BlockId, BlockType, ChunkHash, EncryptedMacroBlock, VolumeId,
};
use era_crypto::{KeySession, Salt};
use era_index::{IndexBuilder, IndexEntry, IndexReader};
use era_storage::LocalStorageBackend;
use era_volume::{
    AccessPolicy, EncryptedVolumeKey, KeyWrapAlgorithm, RecipientSlot, RecipientType, SuperHeader,
    VolumeReader, VolumeWriter,
};
use std::path::Path;
use tempfile::TempDir;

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

#[tokio::test]
async fn r1_07_zero_chunk_archive_slow_path_recovers() {
    let temp_dir = TempDir::new().unwrap();
    let backend = LocalStorageBackend::new(temp_dir.path());
    let volume_path = Path::new("empty_slow_path.era");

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
        let (meta, _) = builder
            .finalize(&mut writer, &session, &volume_key, nonce_context)
            .await
            .unwrap();
        assert!(meta.pages().is_empty());
        // Drop writer without finalizing footer -> footer-less slow-path recovery.
    }

    let reader = VolumeReader::open(&backend, volume_path).await.unwrap();
    assert!(reader.footer().is_none());
    let recovered =
        IndexReader::recover_from_volume(&reader, &session, &volume_key, nonce_context, None)
            .await
            .expect("empty zero-chunk archive without footer must recover cleanly");
    assert_eq!(recovered.total_entry_count(), 0);
}

#[tokio::test]
async fn r1_07_slow_path_falls_back_past_corrupt_trailing_manifest() {
    let temp_dir = TempDir::new().unwrap();
    let backend = LocalStorageBackend::new(temp_dir.path());
    let volume_path = Path::new("trailing_corrupt_manifest.era");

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
            IndexEntry::new(test_hash(123), VolumeId::new(), BlockId::new(0), 0, 512).unwrap();
        builder.insert(entry).unwrap();
        builder
            .finalize(&mut writer, &session, &volume_key, nonce_context)
            .await
            .unwrap();

        // Append a bogus IndexManifest block after the valid manifest, without finalizing footer.
        writer
            .write_canonical_block(
                &EncryptedMacroBlock {
                    block_id: BlockId::new(99),
                    data: vec![0xDE; 128].into(),
                    original_size: 80,
                    compressed_size: 80,
                    chunk_count: 0,
                },
                BlockType::IndexManifest,
            )
            .await
            .unwrap();
    }

    let reader = VolumeReader::open(&backend, volume_path).await.unwrap();
    let recovered = IndexReader::recover_from_volume(
        &reader,
        &session,
        &volume_key,
        nonce_context,
        None,
    )
    .await
    .expect("slow path must fall back to earlier valid IndexManifest if trailing one is corrupt");
    assert!(recovered.lookup(&test_hash(123)).unwrap().is_some());
}

#[tokio::test]
async fn r1_07_recover_from_volume_with_commitment_verifies_canonical_and_rejects_mismatch() {
    let temp_dir = TempDir::new().unwrap();
    let backend = LocalStorageBackend::new(temp_dir.path());
    let volume_path = Path::new("commit_verify.era");

    let salt = Salt::generate();
    let session = KeySession::new(b"pw", &salt, &era_crypto::KdfParams::fast()).unwrap();
    let volume_key = session.generate_and_wrap_volume_key().unwrap().0;
    let nonce_context = *salt.as_bytes();
    let archive_id = ArchiveId::new();
    let header = test_header(archive_id, nonce_context);

    let mut writer = VolumeWriter::create(&backend, volume_path, header)
        .await
        .unwrap();
    let mut builder = IndexBuilder::new_default_with_context(*archive_id.0.as_bytes(), 0).unwrap();
    for i in 0..17_000u64 {
        builder
            .insert(
                IndexEntry::new(
                    test_hash(i),
                    VolumeId::new(),
                    BlockId::new(i / 100),
                    0,
                    1024,
                )
                .unwrap(),
            )
            .unwrap();
    }
    let estimated = builder.estimated_finalized_disk_size().unwrap();
    let before = writer.current_size();
    let (meta, loc) = builder
        .finalize(&mut writer, &session, &volume_key, nonce_context)
        .await
        .unwrap();
    assert_eq!(writer.current_size() - before, estimated);
    writer
        .finalize_with_catalog(
            0,
            0,
            0,
            loc.physical_offset,
            loc.encrypted_size,
            loc.slot_index,
        )
        .await
        .unwrap();

    let commitment = era_crypto::compute_index_commitment(&meta.commitment_bytes().unwrap());
    let reader = VolumeReader::open(&backend, volume_path).await.unwrap();
    let recovered = IndexReader::recover_from_volume_with_commitment(
        &reader,
        &session,
        &volume_key,
        nonce_context,
        None,
        Some(&commitment),
    )
    .await
    .expect("canonical commitment must validate");
    assert_eq!(recovered.total_entry_count(), 17_000);

    let wrong = [0xFF; 32];
    let err = IndexReader::recover_from_volume_with_commitment(
        &reader,
        &session,
        &volume_key,
        nonce_context,
        None,
        Some(&wrong),
    )
    .await;
    assert!(matches!(
        err,
        Err(era_common::EraError::IndexCommitmentMismatch)
    ));
}
