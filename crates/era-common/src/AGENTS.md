# Common Source

Shared types, EraError, Result, protobuf codegen, config types. L0. Bottom of stack.

## FILES

| File | LOC | Purpose |
|------|-----|---------|
| `lib.rs` | 21 | facade, re-exports of error/config/serde/types |
| `config.rs` | 580 | `ArchiveConfig` etc., typed config structs and unified validation |
| `conversion.rs` | 958 | bounded protobuf `From`/`TryFrom` conversions |
| `error.rs` | 220 | `EraError` (37 variants), most cross-cut type in workspace |
| `serde.rs` | 41 | bounded `deserialize_proto` helpers |
| `build.rs` | 9 | prost codegen over `proto/` |

## PROTO

`proto/era_common.proto` (272 LOC), compiled by `build.rs` into OUT_DIR. Schema changes require `cargo build` regen.

## TYPES/ SUBDIR

Block, chunk, id, manifest, matrix, typed-block types. Split as:

| File | LOC | Purpose |
|------|-----|---------|
| `types/mod.rs` | 15 | re-exports |
| `types/block.rs` | 711 | `BlockType`, `BlockHeader`, `BlockLocation`, `ShardLayout`, `VerifiedShard`, `compute_shard_crc()` |
| `types/chunk.rs` | 88 | `RawChunk`, `UniqueChunk`, `ChunkLocation` |
| `types/ids.rs` | 183 | `ChunkHash`, `ArchiveId`, `VolumeId`, `BlockId` (rkyv/bytecheck) |
| `types/manifest.rs` | 526 | v8.2 `ArchiveManifest`, epoch/finalize sequencing, committed horizons, commitments |
| `types/matrix.rs` | 213 | `MatrixDistributionConfig`, `MatrixBlockLocation` |
| `types/typed_block.rs` | 56 | `TypedBlockKind` (Manifest/Catalog/Index) |

## TEST

Integration tests: `tests/compact_proto_schema.rs` (60 LOC, protobuf schema validation) and `tests/manifest_header_digests.rs` (74 LOC, manifest/header digest checks).

```bash
cargo test -p era-common
```

See `crates/era-common/AGENTS.md` for crate boundary docs.
