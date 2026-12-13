# Engine Source

Orchestration layer for archive create/extract/verify/repair/repack. This file owns the source-tree map; crate-wide rules stay in parent docs.

## FILES

| File | Lines | Purpose |
|------|------:|---------|
| `lib.rs` | 97 | Crate facade. Re-exports archive APIs, iterators, checkpoint types, recovery, repair, and repack entrypoints. |
| `writer.rs` | 4349 | Archive creation (+ `writer/build.rs` 1323 LOC + `writer/checkpoint_append.rs` 500 LOC). MK generation, auth modes, VK wrapping, CDC→pack→encode→encrypt→volume. Append + create state machine. |
| `reader.rs` | 5126 | Archive extraction (+ `reader/catalog_repair.rs` 749 LOC). Multi-volume discovery, VK unwrap, per-block HKDF key derivation, index/catalog replica repair, chunk reassembly. |
| `block_iter.rs` | 2378 | 5 iterator types (`StandardBlockIterator`, `ErasureBlockIterator`, `SessionBlockIterator`, `MultiVolumeSessionBlockIterator`, `SessionErasureBlockIterator`; + `multi_volume_session_tests.rs` 187 LOC). |
| `repair.rs` | 3148 | RS-based shard recovery. Scans volumes for CRC/header failures, reconstructs via Reed-Solomon, applies O_NOFOLLOW repairs on blocking pool. |
| `checkpoint.rs` | 2443 | WAL-based binary checkpoints. V2.2+ stores as multi-chunk typed blocks in-volume. `commit()`, `sync()`, `save()`, `with_hmac_key()`, `load_or_create()`, `load_or_create_with_key()` DEPRECATED in favor of `new()` + `commit_to_volume()`. |
| `recovery.rs` | 1109 | Crash recovery: checkpoint detection, in-progress file tracking, resume logic. |
| `write_pipeline.rs` | 784 | Pipeline orchestration: encryption→erasure buffering→volume→index stages. |
| `volume_stage.rs` | 673 | Physical persistence and volume rotation. |
| `staged_output.rs` | 492 | Staged archive volume directory staging and atomic handoff. |
| `chunk_processor.rs` | 2399 | Shared extraction/verification logic: MultiChunkState, openat containment, incremental streaming output budget, blocking offload. |
| `repack.rs` | 810 | Extract-to-tempdir then re-create with new config (`repack_archive_with_options`, `repack_archive_from_reader`). |
| `chunk_index.rs` | 678 | Dedup index glue between engine and era-index (bounded lookup cache + Redb fallback). |
| `encryption_context.rs` | 442 | Per-block crypto state (+ `next_metadata_block_id`). |
| `erasure_scan.rs` | 748 | Shared erasure stripe prefix parsing, reconciliation, bounded fallback, and matrix pre-pass. |
| `erasure_stage.rs` | 248 | Stripe buffering / parity handoff. |
| `small_file_packer.rs` | 235 | Small-file aggregation into packed blocks. |
| `packing_stage.rs` | 203 | Pre-encryption chunk aggregation. |
| `auth.rs` | 668 | Password, certificate, threshold auth-mode handling (+ `unlock_header_session_async` via `spawn_blocking`). |
| `index_stage.rs` | 105 | Dedup + checkpoint synchronization stage. |
| `volume_capacity.rs` | 294 | Volume size capacity validation and minimum volume bounds. |
| `sequence.rs` | 72 | Finalize sequence tracking. |

## PIPELINE

```
Write: files → FastCDC chunks → dedup check → k-BFF pack → Zstd compress → AEAD encrypt → RS encode → volume distribute
Read:  volumes → CRC verify → RS decode → AEAD decrypt → decompress → unpack → reassemble files
```

## STAGE SPLIT

- `packing_stage.rs` — pre-encryption aggregation
- `encryption_context.rs` — per-block crypto state
- `erasure_stage.rs` — stripe buffering / parity handoff
- `volume_stage.rs` — physical persistence and rotation
- `index_stage.rs` — dedup + checkpoint synchronization

## KEY PATTERNS

- Checkpoint-based crash recovery and resume
- Multi-auth: password, certificate, threshold
- Matrix shard distribution across multiple volumes
- Stage decomposition exists to keep `writer.rs` from growing further

## TEST

```bash
cargo test -p era-engine
cargo test -p era-engine --test fourth_audit
```
