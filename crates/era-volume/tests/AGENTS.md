# era-volume tests

Large integration surface for format parsing, footer/header recovery, atomicity, and DoS hardening.

## Groups

18 test files. Audit numbering is workspace-global; v28 was skipped, so there is no `adversarial_audit_v28.rs` here.

- Security/regression audits (8): `adversarial_audit_v2.rs` 294, `adversarial_audit_v26.rs` 952, `adversarial_audit_v27.rs` 735, `adversarial_audit_v29.rs` 456, `adversarial_audit_v30.rs` 682, `competitor_vulnerability_audit.rs` 576, `coverage_gap_audit.rs` 744, `find03_header_recovery.rs` 151
- Parser and recovery edge cases (3): `header_adversarial.rs` 338, `floating_footer.rs` 81, `resilient_footer_reconstruction.rs` 170
- Write/finalization guarantees (4): `append_finalize_atomicity_tests.rs` 1333, `atomicity_failure_full.rs` 229, `atomicity_stress.rs` 74, `property_tests.rs` 507
- Stress, traffic-shape, and perf checks (3): `security_dos_tests.rs` 345, `traffic_analysis.rs` 183, `performance.rs` 105

`property_tests.rs` is the only proptest suite in the workspace (with saved seeds in `property_tests.proptest-regressions`).

## Run

```bash
cargo test -p era-volume
cargo test -p era-volume --test adversarial_audit_v30
cargo test -p era-volume --test property_tests
```

## Notes

- Keep format-level explanation in `../src/AGENTS.md`; this file only owns the test surface.
- If you add a new audit wave, extend the grouped bullet instead of enumerating every file in the crate root.
