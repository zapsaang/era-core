# era-codec crate

Compression (Zstd/LZ4) and Reed-Solomon erasure coding. L2.

## SURFACES
- `src/AGENTS.md` — `Compressor` trait, `ErasureCoder`, `ErasureConfig` internals
- `tests/` — adversarial compression and erasure coding coverage
- `benches/codec_bench.rs`, `benches/erasure_bench.rs` — throughput benchmarks

## STRUCTURE

```
era-codec/src/
├── lib.rs          # Re-exports: ZstdCompressor, LZ4Compressor, ErasureCoder
├── compression.rs  # Compressor trait + Zstd/LZ4/NoCompressor (440 LOC)
└── erasure.rs      # Reed-Solomon encode/decode, ErasureConfig (795 LOC)
```

Tests: `adversarial_audit_v2.rs` (155 LOC), `adversarial_audit_v9.rs` (279 LOC). Audit numbering is workspace-global.

## WHEN CHANGING
- Compression algorithm or level changes affect era-engine write throughput and archive size.
- Erasure coding parameter changes (n data shards, n parity shards) affect data redundancy and repair capabilities.
- Test with both small and large inputs; compression behavior differs significantly by input size.
- Never silently drop failed shards (report `EraError::ErasureError`); always validate `data + parity ≤ 255` in `ErasureConfig`.

## VALIDATION
```bash
cargo test -p era-codec
cargo bench -p era-codec
```

See root `AGENTS.md` for workspace-wide rules and anti-patterns.