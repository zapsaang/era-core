# Engine Source

Orchestration layer for archive create/extract/verify/repair/repack. This file owns the source-tree map; crate-wide rules stay in parent docs.

## FILES

| File | Lines | Purpose |
|------|------:|---------|
| `lib.rs` | 92 | Crate facade. Re-exports archive APIs, iterators, checkpoint types, recovery, repair, and repack entrypoints. |
| `writer.rs` | 5082 | Archive creation. MK generation, auth modes, VK wrapping, CDC→pack→encode→encrypt→volume. Append + create state machine (+ `writer/checkpoint_append.rs` 199 LOC). Stage split prevents further growth. |
| `reader.rs` | 4759 | Archive extraction (+ `reader/catalog_repair.rs` 591 LOC). Multi-volume discovery, VK unwrap, per-block HKDF key derivation, index/catalog replica repair, chunk reassembly. |
| `block_iter.rs` | 1945 | 5 iterator types: `StandardBlockIterator`, `ErasureBlockIterator`, `SessionBlockIterator`, `MultiVolumeSessionBlockIterator`, `SessionErasureBlockIterator`. Virtual striping with `MAX_PROBE_ATTEMPTS = 256` (see `block_iter.rs:69`). |
| `repair.rs` | 2586 | RS-based shard recovery. Scans volumes for CRC/header failures, reconstructs via Reed-Solomon, applies O_NOFOLLOW repairs on blocking pool. |
| `checkpoint.rs` | 1880 | WAL-based binary checkpoints. V2.2+ stores as multi-chunk typed blocks in-volume. Bounded canonical header scan fallback. `commit()`/`sync()` DEPRECATED in favor of `commit_to_volume()`. |
| `recovery.rs` | 934 | Crash recovery: checkpoint detection, in-progress file tracking, resume logic. |
| `write_pipeline.rs` | 675 | Pipeline orchestration: encryption→erasure buffering→volume→index stages. |
| `volume_stage.rs` | 673 | Physical persistence and volume rotation. |
| `chunk_processor.rs` | 1800 | Shared extraction/verification logic: MultiChunkState, openat containment, incremental streaming output budget, blocking offload. |
| `repack.rs` | 580 | Extract-to-tempdir then re-create with new config. Password and keypair auth modes. |
| `async_pipeline.rs` | 488 | Async pipeline scaffolding for write path. |
| `chunk_index.rs` | 547 | Dedup index glue between engine and era-index (bounded lookup cache + Redb fallback). |
| `encryption_context.rs` | 377 | Per-block crypto state (+ `next_metadata_block_id`). |
| `erasure_scan.rs` | 466 | Shared erasure stripe prefix parsing and multi-copy reconciliation. |
| `erasure_stage.rs` | 248 | Stripe buffering / parity handoff. |
| `small_file_packer.rs` | 226 | Small-file aggregation into packed blocks. |
| `packing_stage.rs` | 203 | Pre-encryption chunk aggregation. |
| `metrics_collector.rs` | 194 | Pipeline metrics collection. |
| `auth.rs` | 301 | Password, certificate, threshold auth-mode handling (+ `unlock_header_session_async` via `spawn_blocking`). |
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
