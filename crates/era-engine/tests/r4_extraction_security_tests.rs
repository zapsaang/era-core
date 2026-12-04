#![cfg(unix)]

use bytes::Bytes;
use era_common::{ChunkHash, EraError};
use std::fs;
use std::os::unix::fs::symlink;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::TempDir;

#[allow(dead_code)]
#[path = "../src/chunk_processor.rs"]
mod chunk_proc;

use chunk_proc::{ExtractStats, ExtractionContext};

fn test_hash(seed: u8, data: &[u8]) -> ChunkHash {
    let mut h = *era_crypto::hash(data).as_bytes();
    h[0] ^= seed;
    ChunkHash::from_bytes(h)
}

#[tokio::test]
async fn r4_h09_symlink_parent_swap_never_unlinks_or_overwrites_victim_on_cleanup() {
    // Subcase A: commit_overwritten_backups after parent becomes symlink
    {
        let temp = TempDir::new().unwrap();
        let out_root = temp.path().join("out");
        let sub_dir = out_root.join("sub");
        let victim_dir = temp.path().join("victim");
        fs::create_dir_all(&sub_dir).unwrap();
        fs::create_dir_all(&victim_dir).unwrap();
        fs::write(sub_dir.join("target.bin"), b"original").unwrap();

        let mut ctx = ExtractionContext::new();
        ctx.set_canonical_output_dir(fs::canonicalize(&out_root).unwrap())
            .unwrap();
        ctx.set_overwrite(true);

        let payload = Bytes::from_static(b"replacement");
        let h = era_crypto::hash(&payload);
        ctx.register_single_chunk_file(0, h, sub_dir.join("target.bin"), payload.len() as u64);
        let mut stats = ExtractStats::default();
        ctx.process_chunks(vec![(h, payload)].into(), &mut stats)
            .unwrap();

        // Find the backup dotfile name created inside sub_dir and place a matching file in victim_dir.
        let backup_name = fs::read_dir(&sub_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name())
            .find(|n| n.to_string_lossy().starts_with(".era_overwrite_backup_"))
            .expect("backup dotfile must exist before commit");
        let victim_file = victim_dir.join(&backup_name);
        fs::write(&victim_file, b"victim must stay").unwrap();

        // Swap out_root/sub -> victim_dir via symlink.
        let moved = temp.path().join("sub_moved");
        fs::rename(&sub_dir, &moved).unwrap();
        symlink(&victim_dir, &sub_dir).unwrap();

        ctx.commit_overwritten_backups().await;
        assert!(
            victim_file.exists(),
            "R4-H09: commit_overwritten_backups fell back to raw fs::remove_file through symlink"
        );
    }

    // Subcase B: uncommitted Drop restore_overwritten_backups after parent becomes symlink
    {
        let temp = TempDir::new().unwrap();
        let out_root = temp.path().join("out");
        let sub_dir = out_root.join("sub");
        let victim_dir = temp.path().join("victim");
        fs::create_dir_all(&sub_dir).unwrap();
        fs::create_dir_all(&victim_dir).unwrap();
        fs::write(sub_dir.join("target.bin"), b"original").unwrap();

        let victim_target = victim_dir.join("target.bin");
        fs::write(&victim_target, b"victim sentinel").unwrap();

        {
            let mut ctx = ExtractionContext::new();
            ctx.set_canonical_output_dir(fs::canonicalize(&out_root).unwrap())
                .unwrap();
            ctx.set_overwrite(true);

            let payload = Bytes::from_static(b"replacement");
            let h = era_crypto::hash(&payload);
            ctx.register_single_chunk_file(0, h, sub_dir.join("target.bin"), payload.len() as u64);
            let mut stats = ExtractStats::default();
            ctx.process_chunks(vec![(h, payload)].into(), &mut stats)
                .unwrap();

            let moved = temp.path().join("sub_moved");
            fs::rename(&sub_dir, &moved).unwrap();
            symlink(&victim_dir, &sub_dir).unwrap();
            // Drop without commit
        }
        // Allow background cleanup (if any) a brief turn to settle
        tokio::task::yield_now().await;
        std::thread::sleep(std::time::Duration::from_millis(50));

        assert_eq!(
            fs::read(&victim_target).unwrap(),
            b"victim sentinel",
            "R4-H09: uncommitted restore_overwritten_backups fell back to raw fs::remove_file/rename through symlink"
        );
    }

    // Subcase C: multi-chunk completion unlink of identity link after parent becomes symlink
    {
        let temp = TempDir::new().unwrap();
        let out_root = temp.path().join("out");
        let sub_dir = out_root.join("sub");
        let victim_dir = temp.path().join("victim");
        fs::create_dir_all(&sub_dir).unwrap();
        fs::create_dir_all(&victim_dir).unwrap();

        let mut ctx = ExtractionContext::new();
        ctx.set_canonical_output_dir(fs::canonicalize(&out_root).unwrap())
            .unwrap();
        ctx.set_overwrite(false);

        let c0 = Bytes::from_static(b"AAAA");
        let c1 = Bytes::from_static(b"BBBB");
        let h0 = test_hash(1, &c0);
        let h1 = test_hash(2, &c1);
        ctx.register_multi_chunk_file(0, sub_dir.join("multi.bin"), 8, 2);
        ctx.chunk_to_files.insert(h0, vec![(0, 0, 0)]);
        ctx.chunk_to_files.insert(h1, vec![(0, 1, 4)]);

        let mut stats = ExtractStats::default();
        ctx.process_chunks(vec![(h0, c0)].into(), &mut stats)
            .unwrap();

        let id_name = fs::read_dir(&sub_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name())
            .find(|n| n.to_string_lossy().starts_with(".era_extract_identity_"))
            .expect("identity link must exist after first chunk");
        let victim_id_file = victim_dir.join(&id_name);
        fs::write(&victim_id_file, b"victim identity file").unwrap();

        let moved = temp.path().join("sub_moved");
        fs::rename(&sub_dir, &moved).unwrap();
        symlink(&victim_dir, &sub_dir).unwrap();

        // Second chunk should either fail with Security or refuse to unlink via raw path
        let _ = ctx.process_chunks(vec![(h1, c1)].into(), &mut stats);
        drop(ctx);
        tokio::task::yield_now().await;
        std::thread::sleep(std::time::Duration::from_millis(50));

        assert!(
            victim_id_file.exists(),
            "R4-H09: multi-chunk completion or Drop unlinked victim file via raw identity_link path through symlink"
        );
    }
}

#[test]
fn r4_m25_sparse_multi_chunk_set_len_enforces_max_total_output_bytes() {
    let temp = TempDir::new().unwrap();
    let out_dir = temp.path().join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let mut ctx = ExtractionContext::new();
    ctx.set_canonical_output_dir(fs::canonicalize(&out_dir).unwrap())
        .unwrap();
    ctx.set_max_total_output_bytes(Some(4096));

    // Declare a 64 MiB multi-chunk file, but deliver only a 16-byte chunk.
    let target = out_dir.join("sparse_bomb.bin");
    let c0 = Bytes::from_static(b"0123456789abcdef");
    let h0 = era_crypto::hash(&c0);
    ctx.register_multi_chunk_file(0, target.clone(), 64 * 1024 * 1024, 2);
    ctx.register_multi_chunk_chunk_len(0, 0, 16);
    ctx.chunk_to_files.insert(h0, vec![(0, 0, 0)]);

    let mut stats = ExtractStats::default();
    let err = ctx
        .process_chunks(vec![(h0, c0)].into(), &mut stats)
        .expect_err(
            "R4-M25: sparse 64 MiB expected_size must be rejected against 4096-byte budget",
        );
    assert!(
        matches!(err, EraError::Security(ref msg) if msg.contains("budget")),
        "expected budget Security error, got {err:?}"
    );
    assert!(
        !target.exists(),
        "R4-M25: target must NOT be sparse-allocated on disk before budget validation"
    );
}

#[tokio::test]
async fn r4_m26_output_root_symlink_swap_after_init_does_not_redirect_backups() {
    let temp = TempDir::new().unwrap();
    let out_dir = temp.path().join("out_real");
    let victim_dir = temp.path().join("victim");
    fs::create_dir_all(&out_dir).unwrap();
    fs::create_dir_all(&victim_dir).unwrap();

    fs::write(out_dir.join("file.bin"), b"initial").unwrap();
    fs::write(victim_dir.join("file.bin"), b"victim intact").unwrap();

    let mut ctx = ExtractionContext::new();
    ctx.set_canonical_output_dir(fs::canonicalize(&out_dir).unwrap())
        .unwrap();
    ctx.set_overwrite(true);

    let payload = Bytes::from_static(b"updated");
    let h = era_crypto::hash(&payload);
    ctx.register_single_chunk_file(0, h, out_dir.join("file.bin"), payload.len() as u64);
    let mut stats = ExtractStats::default();
    ctx.process_chunks(vec![(h, payload)].into(), &mut stats)
        .unwrap();

    // Attacker renames out_dir aside and puts a symlink out_dir -> victim_dir AFTER init.
    let moved_out = temp.path().join("out_moved");
    fs::rename(&out_dir, &moved_out).unwrap();
    symlink(&victim_dir, &out_dir).unwrap();

    // Rolling back must target the pinned root_dir_fd (moved_out), NOT follow out_dir symlink into victim_dir!
    ctx.abort_and_restore().await;

    assert_eq!(
        fs::read(victim_dir.join("file.bin")).unwrap(),
        b"victim intact",
        "R4-M26: backup restore reopened out_dir path instead of pinned root_dir_fd"
    );
    assert_eq!(
        fs::read(moved_out.join("file.bin")).unwrap(),
        b"initial",
        "R4-M26: pinned root_dir_fd must restore the real directory's original file"
    );
}

#[test]
fn r4_m27_overwrite_target_never_vanishes_during_atomic_replace() {
    let temp = TempDir::new().unwrap();
    let out_dir = temp.path().join("out");
    fs::create_dir_all(&out_dir).unwrap();
    let target = out_dir.join("watched.bin");
    fs::write(&target, b"initial contents").unwrap();

    // Multi-chunk target triggers open_new_output_at overwrite path; single-shot covers write_single_shot_output.
    let stop = Arc::new(AtomicBool::new(false));
    let missing = Arc::new(AtomicUsize::new(0));
    let watch_target = target.clone();
    let watch_stop = Arc::clone(&stop);
    let watch_missing = Arc::clone(&missing);

    let observer = std::thread::spawn(move || {
        while !watch_stop.load(Ordering::Relaxed) {
            if fs::symlink_metadata(&watch_target).is_err() {
                watch_missing.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    for iter in 0..80u8 {
        let mut ctx = ExtractionContext::new();
        ctx.set_canonical_output_dir(fs::canonicalize(&out_dir).unwrap())
            .unwrap();
        ctx.set_overwrite(true);
        let mut stats = ExtractStats::default();
        if iter % 2 == 0 {
            let payload = Bytes::from(vec![iter; 64]);
            let h = era_crypto::hash(&payload);
            ctx.register_single_chunk_file(0, h, target.clone(), payload.len() as u64);
            ctx.process_chunks(vec![(h, payload)].into(), &mut stats)
                .unwrap();
        } else {
            let c0 = Bytes::from(vec![iter; 32]);
            let c1 = Bytes::from(vec![iter.wrapping_add(1); 32]);
            let h0 = test_hash(1, &c0);
            let h1 = test_hash(2, &c1);
            ctx.register_multi_chunk_file(0, target.clone(), 64, 2);
            ctx.chunk_to_files.insert(h0, vec![(0, 0, 0)]);
            ctx.chunk_to_files.insert(h1, vec![(0, 1, 32)]);
            ctx.process_chunks(vec![(h0, c0), (h1, c1)].into(), &mut stats)
                .unwrap();
        }
        // Drop or commit backups synchronously between iterations
        let mut rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _ = &mut rt;
        // Manually clear backups via Drop? No, we want target to retain latest write so commit via block_on:
        rt.block_on(async {
            ctx.commit_identity_links().await;
            ctx.commit_overwritten_backups().await;
        });
    }

    stop.store(true, Ordering::Relaxed);
    observer.join().unwrap();

    assert_eq!(
        missing.load(Ordering::Relaxed),
        0,
        "R4-M27: overwrite target temporarily vanished during renameat swap"
    );
}

#[test]
fn r4_m26_set_canonical_output_dir_fails_closed_on_missing_dir() {
    let temp = TempDir::new().unwrap();
    let missing_dir = temp.path().join("does_not_exist");
    let mut ctx = ExtractionContext::new();
    let err = ctx
        .set_canonical_output_dir(missing_dir)
        .expect_err("R4-M26: set_canonical_output_dir must fail closed when root FD cannot open");
    assert!(
        matches!(err, EraError::Security(_)),
        "expected EraError::Security, got {err:?}"
    );
}
