# Engine Integration Tests

82 Rust test files plus sub-modules and this `AGENTS.md` in the era-engine integration/audit surface. Per convention, files are grouped by role rather than enumerated individually.

## Audit Suites (numbered rounds)

| File | Lines | Focus |
|------|------:|-------|
| `competitor_audit.rs` | 1200 | Core crypto, nonce safety, AEAD correctness |
| `second_audit.rs` | 668 | Key wrapping, Shamir secret sharing, multi-party access |
| `third_audit.rs` | 701 | Memory zeroization, TryFrom bounds, source patterns |
| `fourth_audit.rs` | 530 | Context-bound AAD, path traversal, allocation limits, VK resilience |

## Adversarial Waves

- `adversarial_audit_v1, v2, v3, v5, v9.rs` — successive adversarial baselines retained for regression lock-in (workspace-global numbering; v4, v6, v7, v8 live in `crates/era-index/tests/`; v5: state machine integrity, resume provenance; v9: splicing/corruption end-to-end; v2: skeptical baseline 5 cases)
- `adversarial_e2e.rs`, `adversarial_resilience_tests.rs`, `aead_resilience_tests.rs`, `v81_adversarial_resilience.rs` — mixed corruption, random bit-flips, AEAD recovery, V8.1 format corruption

## Matrix Cluster

- `matrix_distribution_tests.rs` (664), `matrix_repair_scan_tests.rs` (941), `matrix_validation_test.rs` (247), `matrix_repro_panic.rs` (53) — shard matrix distribution, repair scans, validation, panic repro

## Multi-Volume

- `multi_volume_tests.rs` (1509), `volume_adjustment_test.rs` (183), `volume_expansion_test.rs` (79) — volume rotation, size adjustment, expansion

## Repair / Recovery

- `single_volume_repair_scan_tests.rs` (501), `cold_recovery_bulletproof.rs` (298), `fault_tolerance_test.rs` (182), `simple_fault_test.rs` (86), `find04_catalog_recovery.rs` (210) — RS repair scans, cold recovery, EC Catalog backup recovery, failure-mode handling

## Round 1, Round 2 & Hygiene Gates

- `r1_checkpoint_recovery_tests.rs` (482), `r1_write_pipeline_tests.rs` (581), `r1_extraction_security_tests.rs` (432), `r1_read_verify_repair_tests.rs` (708) — Round 1 write/resume/extraction/commitment/repair security regression suites
- `r2_differential_fixes_tests.rs` (444), `r2_debt_remediation_tests.rs` (477) — Round 2 append/resume nonce isolation, multi-checkpoint resume, corrupt shard header repair, multi-volume non-EC append, bounded Redb cache, KDF offloading, Phase-2 finalize journal recovery
- `r4_extraction_security_tests.rs`, `r4_manifest_and_index_repair_tests.rs`, `r4_read_verify_repair_tests.rs`, `r4_repack_security_tests.rs`, `r4_write_checkpoint_recovery_tests.rs` — Round 4/5 security and atomic recovery regression suites
- `hygiene_guards_test.rs` (1798) — CI/fuzz/README PQ invariants, whole-workspace zero constant-true assertions, zero source-grep/suppression allows, zero production `thread_rng` and `dead_code`/`unused*`/`warnings`/`clippy::all` suppression

## Resilience / Auth / Core Topics

- `integration_tests.rs` (946), `engine_gap_tests.rs` (956) — roundtrips and pipeline gap coverage
- `envelope_adversarial.rs` (559), `key_session_tests.rs` (406), `security_tests.rs` (340), `certificate_auth_tests.rs` (1524) — envelope lifecycle, KeySession invariants, auth paths
- `virtual_striping_tests.rs` (386), `deep_verification_test.rs` (298), `dedup_pending_tests.rs` (278) — striping resilience, verification, dedup
- `batch_api_tests.rs` (255), `append_committed_end_invariant.rs` (358), `manifest_roundtrip.rs` (426), `small_file_packing_tests.rs` (240) — batch API, append invariants, manifest, packing
- `root_cause_analysis_test.rs` (236), `overhaul_integration.rs` (192), `checkpoint_block_id_test.rs` (170), `self_inclusion_test.rs` (206) — diagnosis and resume continuity
- `archive_health_status_test.rs` (129), `distributed_storage_tests.rs` (115), `zero_drift_append_tests.rs` (111), `catalog_debug_test.rs` (86), `concurrency_torture.rs` (93) — health reporting, storage backends, append drift, concurrency
- `native_recursion_test.rs` (57), `mandatory_defaults.rs` (112), `shard_analysis_test.rs` (253), `preflight_manifest_dedup_test.rs` (48) — recursion, config defaults, shard analysis, preflight dedup

## Running Tests

```bash
cargo test -p era-engine
cargo test -p era-engine --test fourth_audit
cargo test -p era-engine --test adversarial_audit_v5
```

## Test Pattern

Most tests use `#[tokio::test]` + `tempfile::TempDir`:
1. Create `ArchiveWriter` with TempDir output
2. Add files or raw buffers
3. `finalize()` to commit volumes + headers
4. Open with `ArchiveReader` using password/key
5. Extract and compare hashes against source

## Notes

- Audit waves lock in historical fixes; do not remove them just because a newer suite overlaps.
- When adding a new test file, extend the grouped bullet instead of enumerating every file.
