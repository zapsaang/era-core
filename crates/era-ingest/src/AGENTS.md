# Ingest Source

File ingestion, FastCDC content-defined chunking, and directory scanning. L3.

## FILES

| File | Lines | Purpose |
|------|-------|---------|
| `lib.rs` | 26 | Facade. Re-exports: Chunker, StreamingChunker, DirectoryScanner, FileReader |
| `chunker.rs` | 528 | FastCDC chunking (16KB-64KB-256KB) + `chunker/config.rs` (152 LOC) |
| `entry.rs` | 660 | Ingest entry types: Catalog/FileEntry/ChunkRef |
| `reader.rs` | 880 | FileReader/DirectoryScanner |
| `acl.rs` | 267 | POSIX ACL handling, unix cfg-gated |

## UNIQUE STYLES

- Streaming and non-streaming chunkers share the same FastCDC parameters
- ACL code is `#[cfg(unix)]`-gated; non-unix targets get no-op stubs

## TESTS

- `../tests/acl_support.rs` 55 — macOS early-return guard
- `../tests/chunker_config_validation.rs` 176 — chunker config bounds and validation
- `../tests/directory_scanning_test.rs` 138
- `../tests/ignore_support.rs` 60
- `../tests/test_streaming_chunker.rs` 64 — /dev/urandom incompressible stream
- `../tests/zerocopy_integration.rs` 144 — `Chunker` vs `StreamingChunker` parity
- Benches: `../benches/ingest_bench.rs`, `../benches/streaming_memory_bench.rs`

## TEST

```bash
cargo test -p era-ingest
cargo bench -p era-ingest
```

See `crates/era-ingest/AGENTS.md` for crate boundary docs.
