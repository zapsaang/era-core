# Storage Source

Async storage backend abstraction. L1. Only dep: era-common.

## FILES

| File | LOC | Purpose |
|------|-----|---------|
| `lib.rs` | 16 | facade, re-exports |
| `traits.rs` | 123 | `StorageBackend`/`StorageReader`/`StorageWriter` async traits (incl. `staged_path`) |
| `local.rs` | 717 | filesystem backend (`pread`, `O_NOFOLLOW`/`O_NONBLOCK`, staged atomic replace) |
| `memory.rs` | 523 | in-memory backend (tests) |
| `config.rs` | 337 | backend config types |

## NOTES

- `src/cache/` exists but is an EMPTY placeholder directory — no code yet
- All I/O is async; blocking I/O in storage paths violates the contract
- New backends (S3, MinIO) implement the `StorageBackend` trait

## TEST

Tests: `tests/pwrite_test.rs` (69 LOC, write/read compliance) and `tests/local_backend_hardening.rs` (350 LOC, `pread` race-freedom, `O_NOFOLLOW`/`O_NONBLOCK`, staged atomic replace).

```bash
cargo test -p era-storage
```

See `crates/era-storage/AGENTS.md` for crate boundary docs.
