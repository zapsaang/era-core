# era-storage crate

Async storage backend abstraction. L1.

## SURFACES
- `src/AGENTS.md` — `StorageBackend` trait, `LocalStorageBackend`, `MemoryStorageBackend` internals
- `tests/pwrite_test.rs` & `tests/local_backend_hardening.rs` — storage backend write/read compliance and race-freedom hardening

## STRUCTURE

```
era-storage/src/
├── lib.rs     # Re-exports: StorageBackend, LocalStorageBackend, MemoryStorageBackend
├── traits.rs  # StorageBackend trait (async read/write/pflush, 349 LOC)
├── local.rs   # Filesystem backend (1163 LOC)
└── memory.rs  # In-memory backend (620 LOC)
```

## WHEN CHANGING
- New storage backends (S3, MinIO) should implement the `StorageBackend` trait (`traits.rs`: `StorageBackend`/`StorageReader`/`StorageWriter` async traits).
- Async I/O is mandatory; blocking I/O in storage paths violates the async contract.
- `src/cache/` is planned but does not exist in the working tree; treat any cache work as greenfield.

## VALIDATION
```bash
cargo test -p era-storage
```

See root `AGENTS.md` for workspace-wide rules and anti-patterns.