//! Repository hygiene meta-gates (Round-1 H-03/H-05/H-08, Round-2 R2-HYG).
//!
//! META-GATE EXCEPTION: this file intentionally reads repository configuration
//! (.github/workflows/ci.yml, README.md) and the *source text of test files*. It
//! inspects no production source and asserts no product behaviour; every check
//! here is repository governance. Behaviour suites must call production APIs
//! instead (see the matrix tests: a source-text gate must never replace them).
//! This exception is the answer to H-04: it is confined to tests/ + repo config
//! and is explicitly labelled.
//!
//! Round-2 R2-HYG-01 hardening:
//! - the scanner classifies a body instead of matching substrings: print-only and
//!   empty bodies have no failure channel, assert!(true) / assert_eq!(x, x) are
//!   trivial channels, and only a behavioural assertion (or an explicit failure /
//!   expected-error helper) passes the gate;
//! - CI/README invariants live in the labelled meta_gates module and are matched
//!   structurally (per job, single statistics source), so legitimate job or
//!   wording changes do not turn the gate red.

use std::path::{Path, PathBuf};

/// Test functions whose failure channel was audited (H-03 / R2-04).
/// Each entry must classify as FailureChannel::Behavioral.
const AUDITED_TESTS: &[(&str, &str)] = &[
    (
        "crates/era-engine/tests/mandatory_defaults.rs",
        "test_mandatory_cdc_enabled",
    ),
    (
        "crates/era-engine/tests/shard_analysis_test.rs",
        "test_shard_distribution_analysis",
    ),
    (
        "crates/era-engine/tests/fault_tolerance_test.rs",
        "test_precise_fault_tolerance_limits",
    ),
    (
        "crates/era-engine/tests/root_cause_analysis_test.rs",
        "test_volume_requirements_strict",
    ),
    (
        "crates/era-engine/tests/deep_verification_test.rs",
        "test_sharding_math_verification",
    ),
    (
        "crates/era-engine/tests/security_tests.rs",
        "test_disable_core_dumps",
    ),
    (
        "crates/era-codec/tests/adversarial_audit_v9.rs",
        "v9_d2d_lz4_malformed_input",
    ),
    (
        "crates/era-crypto/tests/adversarial_audit_v9.rs",
        "v9_c6b_hybrid_kem_wrong_key_fails",
    ),
    (
        "crates/era-engine/tests/adversarial_audit_v9.rs",
        "v9_e6b_bit_flipped_archive",
    ),
    (
        "crates/era-engine/tests/fourth_audit.rs",
        "h5b_missing_encryption_config_defaults",
    ),
    (
        "crates/era-index/tests/adversarial_audit_v3.rs",
        "test_o1_exclusive_lock_on_same_path",
    ),
    (
        "crates/era-index/tests/adversarial_audit_v8.rs",
        "f4a_bloom_fp_rate_degrades_before_resize_threshold",
    ),
    (
        "crates/era-crypto/tests/generate_valid_keys.rs",
        "generate_valid_keys",
    ),
    (
        "crates/era-crypto/tests/generate_valid_keys.rs",
        "generate_valid_hybrid_keys",
    ),
    (
        "crates/era-engine/tests/catalog_debug_test.rs",
        "test_catalog_recovery_debug",
    ),
    (
        "crates/era-engine/tests/simple_fault_test.rs",
        "test_simple_multivolume_read",
    ),
    (
        "crates/era-engine/tests/matrix_validation_test.rs",
        "test_matrix_recovery_scenario",
    ),
    (
        "crates/era-engine/tests/adversarial_audit_v9.rs",
        "v9_e3a_empty_archive",
    ),
    (
        "crates/era-engine/tests/cold_recovery_bulletproof.rs",
        "test_cold_recovery_large_dataset",
    ),
    (
        "crates/era-engine/tests/competitor_audit.rs",
        "memory_01_volume_key_locked",
    ),
    (
        "crates/era-engine/tests/competitor_audit.rs",
        "memory_02_session_memory_locked",
    ),
    (
        "crates/era-engine/tests/r1_extraction_security_tests.rs",
        "r1_10_r3_004_process_chunks_offloaded_to_spawn_blocking",
    ),
    (
        "crates/era-volume/tests/adversarial_audit_v2.rs",
        "test_write_at_then_append_position_correctness",
    ),
    (
        "crates/era-engine/tests/cold_recovery_bulletproof.rs",
        "test_cold_recovery_basic",
    ),
];

/// The four matrix-distribution tests that R2-04 found to be self-proving.
const MATRIX_AUDIT_TESTS: &[&str] = &[
    "crates/era-engine/tests/shard_analysis_test.rs",
    "crates/era-engine/tests/fault_tolerance_test.rs",
    "crates/era-engine/tests/root_cause_analysis_test.rs",
    "crates/era-engine/tests/deep_verification_test.rs",
];

/// Production distribution entry points the matrix tests must reach. A test that
/// re-implements the algorithm locally cannot contain any of these and fails the
/// gate below.
const PRODUCTION_DISTRIBUTION_SYMBOLS: &[&str] = &[
    "calculate_volume",
    "DistributionCalculator",
    "validate_canonical_erasure_volume_count",
    "validate_erasure_volume_count",
    "VolumePool",
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("crates/era-engine must live two levels below the repo root")
        .to_path_buf()
}

fn read_repo_file(relative_path: &str) -> String {
    let path = repo_root().join(relative_path);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()))
}

/// How a test body can fail when the behaviour it describes regresses.
#[derive(Debug, PartialEq, Eq)]
enum FailureChannel {
    /// No assertion at all (print-only or empty body): green no matter what.
    None,
    /// An assertion that can never fail: assert!(true), assert_eq!(x, x), ...
    Trivial,
    /// At least one assertion or explicit failure path that can turn red.
    Behavioral,
}

/// Consume a Rust raw string (`r"..."`, `r#"..."#`, `br#"..."#`) starting at `bytes[idx]` (`r` or `b`).
/// Returns the byte index immediately after the closing delimiter, or `None` if not a raw string.
fn scan_raw_string(bytes: &[u8], idx: usize) -> Option<usize> {
    let mut cursor = idx;
    if bytes.get(cursor) == Some(&b'b') {
        cursor += 1;
    }
    if bytes.get(cursor) != Some(&b'r') {
        return None;
    }
    if idx > 0 && is_identifier_byte(bytes[idx - 1]) {
        return None;
    }
    cursor += 1;
    let mut hashes = 0usize;
    while bytes.get(cursor) == Some(&b'#') {
        hashes += 1;
        cursor += 1;
    }
    if bytes.get(cursor) != Some(&b'"') {
        return None;
    }
    cursor += 1;
    while cursor < bytes.len() {
        if bytes[cursor] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && bytes.get(cursor + 1 + matched) == Some(&b'#') {
                matched += 1;
            }
            if matched == hashes {
                return Some(cursor + 1 + hashes);
            }
        }
        cursor += 1;
    }
    Some(bytes.len())
}

/// Consume a char or byte-char literal (`'a'`, `'\''`, `'\u{1F600}'`, `b'\n'`),
/// without misclassifying `'a` lifetimes.
fn scan_char_literal(s: &str, idx: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let quote_idx = if bytes.get(idx) == Some(&b'b') && bytes.get(idx + 1) == Some(&b'\'') {
        if idx > 0 && is_identifier_byte(bytes[idx - 1]) {
            return None;
        }
        idx + 1
    } else if bytes.get(idx) == Some(&b'\'') {
        idx
    } else {
        return None;
    };
    let rest = &s[quote_idx + 1..];
    let mut chars = rest.char_indices();
    let (_, first) = chars.next()?;
    if first == '\\' {
        let (_, esc) = chars.next()?;
        if esc == 'x' {
            let _ = chars.next()?;
            let _ = chars.next()?;
        } else if esc == 'u' {
            let (_, open) = chars.next()?;
            if open != '{' {
                return None;
            }
            for (_, ch) in chars.by_ref() {
                if ch == '}' {
                    break;
                }
            }
        }
        let (close_off, close_ch) = chars.next()?;
        if close_ch == '\'' {
            return Some(quote_idx + 1 + close_off + 1);
        }
        return None;
    }
    if first == '\'' || first == '\n' {
        return None;
    }
    let (close_off, close_ch) = chars.next()?;
    if close_ch == '\'' {
        return Some(quote_idx + 1 + close_off + 1);
    }
    None
}

fn scan_quoted_string(bytes: &[u8], quote_idx: usize) -> usize {
    let mut cursor = quote_idx + 1;
    let mut escaped = false;
    while cursor < bytes.len() {
        let b = bytes[cursor];
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            return cursor + 1;
        }
        cursor += 1;
    }
    bytes.len()
}

fn push_preserving_newlines(out: &mut String, slice: &str) {
    for ch in slice.chars() {
        if ch == '\n' {
            out.push('\n');
        } else {
            out.push(' ');
        }
    }
}

/// Rust-aware comment stripper supporting `//`, nested `/* ... */`, char literals,
/// quoted strings, and raw strings (`r#"..."#`). When `mask_string_bodies` is
/// `true`, string contents are replaced with spaces (preserving newlines).
fn strip_rust_lexical(source: &str, mask_string_bodies: bool) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx] == b'/' && bytes.get(idx + 1) == Some(&b'/') {
            let start = idx;
            idx += 2;
            while idx < bytes.len() && bytes[idx] != b'\n' {
                idx += 1;
            }
            push_preserving_newlines(&mut out, &source[start..idx]);
            continue;
        }
        if bytes[idx] == b'/' && bytes.get(idx + 1) == Some(&b'*') {
            let start = idx;
            idx += 2;
            let mut depth = 1usize;
            while idx < bytes.len() && depth > 0 {
                if bytes[idx] == b'/' && bytes.get(idx + 1) == Some(&b'*') {
                    depth += 1;
                    idx += 2;
                } else if bytes[idx] == b'*' && bytes.get(idx + 1) == Some(&b'/') {
                    depth -= 1;
                    idx += 2;
                } else {
                    idx += 1;
                }
            }
            push_preserving_newlines(&mut out, &source[start..idx]);
            continue;
        }
        if let Some(end) = scan_raw_string(bytes, idx) {
            if mask_string_bodies {
                out.push_str("\"\"");
                push_preserving_newlines(&mut out, &source[idx..end]);
            } else {
                out.push_str(&source[idx..end]);
            }
            idx = end;
            continue;
        }
        if bytes[idx] == b'b'
            && bytes.get(idx + 1) == Some(&b'"')
            && (idx == 0 || !is_identifier_byte(bytes[idx - 1]))
        {
            let end = scan_quoted_string(bytes, idx + 1);
            if mask_string_bodies {
                out.push_str("\"\"");
                push_preserving_newlines(&mut out, &source[idx + 2..end]);
            } else {
                out.push_str(&source[idx..end]);
            }
            idx = end;
            continue;
        }
        if bytes[idx] == b'"' {
            let end = scan_quoted_string(bytes, idx);
            if mask_string_bodies {
                out.push('"');
                push_preserving_newlines(&mut out, &source[idx + 1..end.saturating_sub(1)]);
                out.push('"');
            } else {
                out.push_str(&source[idx..end]);
            }
            idx = end;
            continue;
        }
        if let Some(end) = scan_char_literal(source, idx) {
            if mask_string_bodies {
                out.push_str("' '");
            } else {
                out.push_str(&source[idx..end]);
            }
            idx = end;
            continue;
        }
        let ch = source[idx..].chars().next().expect("valid utf-8 boundary");
        out.push(ch);
        idx += ch.len_utf8();
    }
    out
}

/// Extract the full body `{ ... }` of `fn <name>(...)` using balanced brace depth
/// while ignoring braces in comments, char literals, strings, and raw strings.
fn fn_body<'a>(source: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!("fn {name}");
    let bytes = source.as_bytes();
    let mut search = 0usize;
    let body_open = loop {
        let rel = source[search..].find(&needle)?;
        let fn_start = search + rel;
        let before_ok = fn_start == 0 || !is_identifier_byte(bytes[fn_start - 1]);
        let mut after_name = fn_start + needle.len();
        while after_name < bytes.len() && bytes[after_name].is_ascii_whitespace() {
            after_name += 1;
        }
        let after_ok = matches!(bytes.get(after_name), Some(b'(' | b'<'));
        if !(before_ok && after_ok) {
            search = fn_start + needle.len();
            continue;
        }
        // Scan signature until balanced '(' ... ')' closes, then find the body's '{'.
        let mut cursor = after_name;
        let mut paren_depth = 0usize;
        let mut saw_params = false;
        while cursor < bytes.len() {
            if bytes[cursor] == b'/' && bytes.get(cursor + 1) == Some(&b'/') {
                while cursor < bytes.len() && bytes[cursor] != b'\n' {
                    cursor += 1;
                }
                continue;
            }
            if bytes[cursor] == b'/' && bytes.get(cursor + 1) == Some(&b'*') {
                cursor += 2;
                let mut depth = 1usize;
                while cursor < bytes.len() && depth > 0 {
                    if bytes[cursor] == b'/' && bytes.get(cursor + 1) == Some(&b'*') {
                        depth += 1;
                        cursor += 2;
                    } else if bytes[cursor] == b'*' && bytes.get(cursor + 1) == Some(&b'/') {
                        depth -= 1;
                        cursor += 2;
                    } else {
                        cursor += 1;
                    }
                }
                continue;
            }
            if let Some(end) = scan_raw_string(bytes, cursor) {
                cursor = end;
                continue;
            }
            if bytes[cursor] == b'"' {
                cursor = scan_quoted_string(bytes, cursor);
                continue;
            }
            if let Some(end) = scan_char_literal(source, cursor) {
                cursor = end;
                continue;
            }
            match bytes[cursor] {
                b'(' => {
                    paren_depth += 1;
                    saw_params = true;
                }
                b')' => paren_depth = paren_depth.saturating_sub(1),
                b'{' if saw_params && paren_depth == 0 => break,
                b';' if saw_params && paren_depth == 0 => break,
                _ => {}
            }
            cursor += 1;
        }
        if bytes.get(cursor) == Some(&b'{') {
            break (fn_start, cursor);
        }
        search = cursor.saturating_add(1);
    };

    let (fn_start, open_brace) = body_open;
    let mut cursor = open_brace;
    let mut depth = 0usize;
    while cursor < bytes.len() {
        if bytes[cursor] == b'/' && bytes.get(cursor + 1) == Some(&b'/') {
            while cursor < bytes.len() && bytes[cursor] != b'\n' {
                cursor += 1;
            }
            continue;
        }
        if bytes[cursor] == b'/' && bytes.get(cursor + 1) == Some(&b'*') {
            cursor += 2;
            let mut comment_depth = 1usize;
            while cursor < bytes.len() && comment_depth > 0 {
                if bytes[cursor] == b'/' && bytes.get(cursor + 1) == Some(&b'*') {
                    comment_depth += 1;
                    cursor += 2;
                } else if bytes[cursor] == b'*' && bytes.get(cursor + 1) == Some(&b'/') {
                    comment_depth -= 1;
                    cursor += 2;
                } else {
                    cursor += 1;
                }
            }
            continue;
        }
        if let Some(end) = scan_raw_string(bytes, cursor) {
            cursor = end;
            continue;
        }
        if bytes[cursor] == b'"' {
            cursor = scan_quoted_string(bytes, cursor);
            continue;
        }
        if let Some(end) = scan_char_literal(source, cursor) {
            cursor = end;
            continue;
        }
        match bytes[cursor] {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&source[fn_start..=cursor]);
                }
            }
            _ => {}
        }
        cursor += 1;
    }
    None
}

fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Given a slice that starts with '(', return its inner text and the number of
/// bytes consumed, respecting nested brackets, char literals, strings, and raw strings.
fn paren_inner(input: &str) -> Option<(&str, usize)> {
    let bytes = input.as_bytes();
    let mut depth = 0usize;
    let mut idx = 0usize;
    while idx < bytes.len() {
        if let Some(end) = scan_raw_string(bytes, idx) {
            idx = end;
            continue;
        }
        if bytes[idx] == b'"' {
            idx = scan_quoted_string(bytes, idx);
            continue;
        }
        if let Some(end) = scan_char_literal(input, idx) {
            idx = end;
            continue;
        }
        match bytes[idx] {
            b'(' => depth += 1,
            b')' => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
                if depth == 0 {
                    return Some((&input[1..idx], idx + 1));
                }
            }
            _ => {}
        }
        idx += 1;
    }
    None
}

/// Split macro arguments on top-level commas (brackets, chars, strings, and raw strings respected).
fn split_top_level_args(inner: &str) -> Vec<&str> {
    let bytes = inner.as_bytes();
    let mut args = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut idx = 0usize;
    while idx < bytes.len() {
        if let Some(end) = scan_raw_string(bytes, idx) {
            idx = end;
            continue;
        }
        if bytes[idx] == b'"' {
            idx = scan_quoted_string(bytes, idx);
            continue;
        }
        if let Some(end) = scan_char_literal(inner, idx) {
            idx = end;
            continue;
        }
        match bytes[idx] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                args.push(inner[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
        idx += 1;
    }
    args.push(inner[start..].trim());
    args
}

fn normalize(tokens: &str) -> String {
    tokens
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect()
}

fn is_self_comparison(condition: &str) -> bool {
    let Some((left, right)) = condition.split_once("==") else {
        return false;
    };
    let left = normalize(left);
    let right = normalize(right);
    !left.is_empty() && left == right
}

fn is_ok_or_err_tautology(condition: &str) -> bool {
    let Some((left, right)) = condition.split_once("||") else {
        return false;
    };
    let l_base = left
        .strip_suffix(".is_ok()")
        .or_else(|| left.strip_suffix(".is_err()"));
    let r_base = right
        .strip_suffix(".is_ok()")
        .or_else(|| right.strip_suffix(".is_err()"));
    matches!((l_base, r_base), (Some(a), Some(b)) if !a.is_empty() && a == b && left != right)
}

fn split_top_level_disjuncts(inner: &str) -> Vec<&str> {
    let bytes = inner.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut idx = 0usize;
    while idx < bytes.len() {
        if let Some(end) = scan_raw_string(bytes, idx) {
            idx = end;
            continue;
        }
        if bytes[idx] == b'"' {
            idx = scan_quoted_string(bytes, idx);
            continue;
        }
        if let Some(end) = scan_char_literal(inner, idx) {
            idx = end;
            continue;
        }
        match bytes[idx] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b'|' if depth == 0 && bytes.get(idx + 1) == Some(&b'|') => {
                parts.push(inner[start..idx].trim());
                idx += 2;
                start = idx;
                continue;
            }
            _ => {}
        }
        idx += 1;
    }
    parts.push(inner[start..].trim());
    parts
}

fn is_boolean_true_disjunction(raw: &str) -> bool {
    let disjuncts = split_top_level_disjuncts(raw);
    if disjuncts.len() < 2 {
        return false;
    }
    let normalized: Vec<String> = disjuncts.iter().map(|part| normalize(part)).collect();
    if normalized
        .iter()
        .any(|norm| norm == "true" || norm == "!false")
    {
        return true;
    }
    normalized.iter().enumerate().any(|(i, a)| {
        normalized[i + 1..].iter().any(|b| {
            (!a.is_empty() && b.strip_prefix('!') == Some(a.as_str()))
                || (!b.is_empty() && a.strip_prefix('!') == Some(b.as_str()))
        })
    })
}

fn is_trivial_assertion(name: &str, inner: &str) -> bool {
    match name {
        "assert" | "debug_assert" | "prop_assert" => {
            let raw_condition = split_top_level_args(inner).first().copied().unwrap_or("");
            let condition = normalize(raw_condition);
            condition == "true"
                || condition == "!false"
                || is_boolean_true_disjunction(raw_condition)
                || is_self_comparison(&condition)
                || is_ok_or_err_tautology(&condition)
        }
        "assert_eq" | "debug_assert_eq" | "prop_assert_eq" => {
            let args = split_top_level_args(inner);
            args.len() >= 2 && normalize(args[0]) == normalize(args[1])
        }
        _ => false,
    }
}

/// Collect assertion macro invocations as (macro name, raw arguments), skipping
/// string, raw-string, and char literals so fixture strings inside calls like
/// `println!(...)` are never misclassified as assertions.
fn assertion_macros(code: &str) -> Vec<(String, String)> {
    let bytes = code.as_bytes();
    let mut macros = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        if let Some(end) = scan_raw_string(bytes, index) {
            index = end;
            continue;
        }
        if bytes[index] == b'b'
            && bytes.get(index + 1) == Some(&b'"')
            && (index == 0 || !is_identifier_byte(bytes[index - 1]))
        {
            index = scan_quoted_string(bytes, index + 1);
            continue;
        }
        if bytes[index] == b'"' {
            index = scan_quoted_string(bytes, index);
            continue;
        }
        if let Some(end) = scan_char_literal(code, index) {
            index = end;
            continue;
        }
        let prefix = if code[index..].starts_with("prop_assert") {
            "prop_assert"
        } else if code[index..].starts_with("debug_assert") {
            "debug_assert"
        } else if code[index..].starts_with("assert") {
            "assert"
        } else {
            let ch = code[index..].chars().next().expect("valid utf-8 boundary");
            index += ch.len_utf8();
            continue;
        };
        let start = index;
        index = start + prefix.len();
        if start > 0 && is_identifier_byte(bytes[start - 1]) {
            continue;
        }
        let mut cursor = start + prefix.len();
        let mut name = String::from(prefix);
        for suffix in ["_eq", "_ne"] {
            if code[cursor..].starts_with(suffix) {
                name.push_str(suffix);
                cursor += suffix.len();
                break;
            }
        }
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if cursor >= bytes.len() || bytes[cursor] != b'!' {
            continue;
        }
        cursor += 1;
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if cursor >= bytes.len() || bytes[cursor] != b'(' {
            continue;
        }
        let Some((inner, consumed)) = paren_inner(&code[cursor..]) else {
            continue;
        };
        macros.push((name, inner.to_string()));
        index = cursor + consumed;
    }
    macros
}

/// Classify whether a test body can actually fail.
fn classify_failure_channel(body: &str) -> FailureChannel {
    let code = strip_rust_lexical(body, false);
    if code.trim().is_empty() {
        return FailureChannel::None;
    }
    let masked = strip_rust_lexical(body, true);
    // Explicit failures and "expect the error" helpers are failure channels even
    // without an assertion macro.
    for marker in ["panic!", "unwrap_err", "expect_err", "catch_unwind"] {
        if masked.contains(marker) {
            return FailureChannel::Behavioral;
        }
    }
    if normalize(&masked).contains(".assert().") {
        return FailureChannel::Behavioral;
    }
    let macros = assertion_macros(&code);
    if macros.is_empty() {
        return FailureChannel::None;
    }
    if macros
        .iter()
        .any(|(name, inner)| !is_trivial_assertion(name, inner))
    {
        return FailureChannel::Behavioral;
    }
    FailureChannel::Trivial
}

fn classify_source(source: &str, test_name: &str) -> FailureChannel {
    let body = fn_body(source, test_name)
        .unwrap_or_else(|| panic!("function {test_name} not found in test source"));
    classify_failure_channel(body)
}

#[test]
fn tautology_scanner_detects_missing_failure_channel() {
    // Negative examples: print-only and empty bodies have no failure channel.
    for source in [
        "#[test]\nfn sample() {\n    println!(\"still green\");\n}\n",
        "#[test]\nfn sample() {\n}\n",
        "#[test]\nfn sample() {\n    // deliberately no assertion\n}\n",
    ] {
        assert_eq!(
            classify_source(source, "sample"),
            FailureChannel::None,
            "print-only/empty test must be detected as lacking a failure channel: {source:?}"
        );
    }

    // Negative examples: assertions that can never fail are still tautologies.
    for source in [
        "#[test]\nfn sample() {\n    assert!(true);\n}\n",
        "#[test]\nfn sample() {\n    assert!(!false);\n}\n",
        "#[test]\nfn sample() {\n    assert!(true || flag);\n}\n",
        "#[test]\nfn sample() {\n    assert!(flag || true);\n}\n",
        "#[test]\nfn sample() {\n    debug_assert!(true);\n}\n",
        "#[test]\nfn sample() {\n    debug_assert_eq!(x, x);\n}\n",
        "#[test]\nfn sample() {\n    assert!(true, \"always holds\");\n}\n",
        "#[test]\nfn sample() {\n    assert_eq!(value, value);\n}\n",
        "#[test]\nfn sample() {\n    assert_eq!(value, value, \"same token on both sides\");\n}\n",
        "#[test]\nfn sample() {\n    assert!(value == value);\n}\n",
    ] {
        assert_eq!(
            classify_source(source, "sample"),
            FailureChannel::Trivial,
            "assert!(true) / assert_eq!(x, x) must be detected as trivial: {source:?}"
        );
    }

    // Negative examples: nested block comments, raw strings, indented functions, and is_ok||is_err.
    for source in [
        "#[test]\nfn sample() {\n    /* /* assert!(false); */ */\n    println!(\"r#\\\"assert!(1 == 2)\\\"#\");\n}\n",
        "    #[test]\n    fn sample() {\n        let x = fallible();\n        assert!(x.is_ok() || x.is_err());\n    }\n",
    ] {
        assert_ne!(
            classify_source(source, "sample"),
            FailureChannel::Behavioral,
            "comment/string/tautology bypass must not classify as Behavioral: {source:?}"
        );
    }

    // Positive examples: behavioural assertions and explicit failure paths pass.
    for source in [
        "#[test]\nfn sample() {\n    assert!(value.is_err());\n}\n",
        "#[test]\nfn sample() {\n    assert_eq!(left, right);\n}\n",
        "#[test]\nfn sample() {\n    panic!(\"boom\");\n}\n",
        "#[test]\nfn sample() {\n    let result = fallible();\n    assert!(result.is_ok(), \"expected success\");\n    result.unwrap_err();\n}\n",
    ] {
        assert_eq!(
            classify_source(source, "sample"),
            FailureChannel::Behavioral,
            "behavioural test must be accepted by the scanner: {source:?}"
        );
    }
}

#[test]
fn audited_tests_have_a_failure_channel() {
    let mut offenders = Vec::new();
    for (relative_path, test_name) in AUDITED_TESTS {
        let source = read_repo_file(relative_path);
        match fn_body(&source, test_name) {
            Some(body) => match classify_failure_channel(body) {
                FailureChannel::Behavioral => {}
                FailureChannel::None => offenders.push(format!(
                    "{relative_path}::{test_name} (no failing assertion)"
                )),
                FailureChannel::Trivial => offenders.push(format!(
                    "{relative_path}::{test_name} (only trivial assertions)"
                )),
            },
            None => offenders.push(format!("{relative_path}::{test_name} (function not found)")),
        }
    }
    assert!(
        offenders.is_empty(),
        "tests without a behavioural failure channel: {offenders:?}"
    );
}

type ExtractedFunctions = (Vec<(String, String)>, Vec<(String, String)>);

fn extract_test_and_helper_bodies(source: &str) -> ExtractedFunctions {
    let stripped = strip_rust_lexical(source, true);
    let mut tests = Vec::new();
    let mut all_fns = Vec::new();
    let mut search = 0usize;
    while let Some(rel) = stripped[search..].find("fn ") {
        let fn_start = search + rel;
        let bytes = stripped.as_bytes();
        let before_ok = fn_start == 0 || !is_identifier_byte(bytes[fn_start - 1]);
        if !before_ok {
            search = fn_start + 3;
            continue;
        }
        let lookback_start = stripped[..fn_start]
            .rfind([';', '}', '{'])
            .map(|i| i + 1)
            .unwrap_or(0);
        let prefix_attrs = &stripped[lookback_start..fn_start];
        let is_test = (prefix_attrs.contains("#[test]")
            || prefix_attrs.contains("::test]")
            || prefix_attrs.contains("::test("))
            && !prefix_attrs.contains("should_panic");
        let rest_name = stripped[fn_start + 3..].trim_start();
        let name_len = rest_name
            .bytes()
            .take_while(|b| is_identifier_byte(*b))
            .count();
        if name_len == 0 {
            search = fn_start + 3;
            continue;
        }
        let name = rest_name[..name_len].to_string();
        if let Some(body) = fn_body(&stripped[fn_start..], &name) {
            let body_owned = body.to_string();
            if is_test {
                tests.push((name.clone(), body_owned.clone()));
            }
            all_fns.push((name, body_owned));
        }
        search = fn_start + 3 + name_len;
    }
    (tests, all_fns)
}

#[test]
fn all_integration_tests_have_a_failure_channel() {
    let root = repo_root();
    let mut rs_files = Vec::new();
    for group in ["crates", "bins"] {
        if let Ok(entries) = std::fs::read_dir(root.join(group)) {
            for entry in entries.flatten() {
                let tests_dir = entry.path().join("tests");
                if tests_dir.is_dir() {
                    let mut stack = vec![tests_dir];
                    while let Some(dir) = stack.pop() {
                        if let Ok(subs) = std::fs::read_dir(dir) {
                            for sub in subs.flatten() {
                                let p = sub.path();
                                if p.is_dir() {
                                    stack.push(p);
                                } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                                    rs_files.push(p);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    rs_files.sort();

    let mut offenders = Vec::new();
    for path in rs_files {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(&path)
            .display()
            .to_string();
        let source = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let (tests, all_fns) = extract_test_and_helper_bodies(&source);
        let mut fn_channels: std::collections::HashMap<String, FailureChannel> = all_fns
            .iter()
            .map(|(name, body)| (name.clone(), classify_failure_channel(body)))
            .collect();
        // Propagate Behavioral failure channels across calls to helpers in the same file.
        let mut changed = true;
        while changed {
            changed = false;
            let behavioral_names: Vec<String> = fn_channels
                .iter()
                .filter(|&(_, ch)| *ch == FailureChannel::Behavioral)
                .map(|(name, _)| name.clone())
                .collect();
            for (name, body) in &all_fns {
                if fn_channels.get(name) == Some(&FailureChannel::Behavioral) {
                    continue;
                }
                let masked = strip_rust_lexical(body, true);
                if behavioral_names.iter().any(|helper| {
                    if helper == name {
                        return false;
                    }
                    let needle = format!("{helper}(");
                    let mut search_from = 0usize;
                    while let Some(rel) = masked[search_from..].find(&needle) {
                        let start = search_from + rel;
                        let prev_is_ident =
                            start > 0 && is_identifier_byte(masked.as_bytes()[start - 1]);
                        if !prev_is_ident {
                            return true;
                        }
                        search_from = start + needle.len();
                    }
                    false
                }) {
                    fn_channels.insert(name.clone(), FailureChannel::Behavioral);
                    changed = true;
                }
            }
        }
        for (test_name, _) in tests {
            match fn_channels.get(&test_name).unwrap_or(&FailureChannel::None) {
                FailureChannel::Behavioral => {}
                FailureChannel::None => {
                    offenders.push(format!("{rel}::{test_name} (no failing assertion)"))
                }
                FailureChannel::Trivial => {
                    offenders.push(format!("{rel}::{test_name} (only trivial assertions)"))
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "integration tests without a behavioural failure channel ({}):\n{}",
        offenders.len(),
        offenders.join("\n")
    );
}

#[test]
fn all_tests_forbid_production_source_probes_and_suppression_allows() {
    let root = repo_root();
    let mut rs_files = Vec::new();
    for group in ["crates", "bins"] {
        if let Ok(entries) = std::fs::read_dir(root.join(group)) {
            for entry in entries.flatten() {
                let tests_dir = entry.path().join("tests");
                if tests_dir.is_dir() {
                    let mut stack = vec![tests_dir];
                    while let Some(dir) = stack.pop() {
                        if let Ok(subs) = std::fs::read_dir(dir) {
                            for sub in subs.flatten() {
                                let p = sub.path();
                                if p.is_dir() {
                                    stack.push(p);
                                } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                                    rs_files.push(p);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    rs_files.sort();

    let mut violations = Vec::new();
    for path in rs_files {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(&path)
            .display()
            .to_string();
        if rel == "crates/era-engine/tests/hygiene_guards_test.rs" {
            continue;
        }
        let source = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        if source.contains("include_str!") {
            violations.push(format!(
                "{rel}: uses include_str! instead of calling runtime APIs"
            ));
        }
        if source.contains("read_source_file")
            || ((source.contains("../src/")
                || source.contains("Cargo.toml")
                || source.contains("src/builder.rs")
                || source.contains("src/reader.rs")
                || source.contains("src/store.rs")
                || source.contains("src/chunk_index.rs"))
                && source.contains("read_to_string"))
        {
            violations.push(format!(
                "{rel}: reads production source/manifest text instead of testing behavior"
            ));
        }
        let stripped = strip_rust_lexical(&source, true);
        if stripped.contains("#![allow(")
            && (stripped.contains("unused_imports")
                || (stripped.contains("dead_code") && !rel.ends_with("/tests/common/mod.rs")))
        {
            violations.push(format!(
                "{rel}: suppresses unused_imports/dead_code via #![allow(...)]"
            ));
        }
    }
    assert!(
        violations.is_empty(),
        "test files must not grep production source or suppress unused_imports/dead_code ({}):\n{}",
        violations.len(),
        violations.join("\n")
    );
}

/// The meta-gate must only read test sources. Production source is out of scope
/// for this file (H-04): behaviour must be asserted by calling it, not by reading
/// its text.
#[test]
fn hygiene_scan_is_limited_to_test_sources() {
    let mut offenders = Vec::new();
    for (relative_path, _) in AUDITED_TESTS {
        if !relative_path.contains("/tests/") || relative_path.contains("/src/") {
            offenders.push(*relative_path);
        }
    }
    for relative_path in MATRIX_AUDIT_TESTS {
        if !relative_path.contains("/tests/") || relative_path.contains("/src/") {
            offenders.push(relative_path);
        }
    }
    assert!(
        offenders.is_empty(),
        "the hygiene meta-gate must only inspect test sources, not production source: {offenders:?}"
    );
}

/// R2-04: an audited matrix test must reach production APIs; asserting a locally
/// re-implemented algorithm is treated the same as a print-only test.
#[test]
fn matrix_audit_tests_call_production_distribution_api() {
    let mut offenders = Vec::new();
    for relative_path in MATRIX_AUDIT_TESTS {
        let source = read_repo_file(relative_path);
        let uses_production_crate =
            source.contains("era_volume::") || source.contains("era_engine::");
        let names_distribution_api = PRODUCTION_DISTRIBUTION_SYMBOLS
            .iter()
            .any(|symbol| source.contains(symbol));
        if !(uses_production_crate && names_distribution_api) {
            offenders.push(format!(
                "{relative_path} (must call era_volume/era_engine production distribution APIs, not re-implement them)"
            ));
        }
    }
    assert!(
        offenders.is_empty(),
        "matrix audit tests are self-proving: {offenders:?}"
    );
}

/// Repository-configuration invariants. META-GATE: these read ci.yml/README.md
/// and are deliberately structural and wording-tolerant so ordinary refactors do
/// not turn them red. They assert repository governance, not product behaviour.
mod meta_gates {
    use super::read_repo_file;

    fn indentation(line: &str) -> usize {
        line.len() - line.trim_start().len()
    }

    /// Job name -> job block, parsed structurally from the workflow.
    fn workflow_jobs(workflow: &str) -> Vec<(String, String)> {
        let mut jobs = Vec::new();
        let mut in_jobs = false;
        let mut current: Option<(String, String)> = None;
        for line in workflow.lines() {
            if line == "jobs:" {
                in_jobs = true;
                continue;
            }
            if !in_jobs {
                continue;
            }
            if let Some(rest) = line.strip_prefix("  ") {
                let is_job = !rest.is_empty()
                    && !rest.starts_with(' ')
                    && !rest.starts_with('#')
                    && rest.ends_with(':');
                if is_job {
                    if let Some(job) = current.take() {
                        jobs.push(job);
                    }
                    current = Some((rest.trim_end_matches(':').trim().to_string(), String::new()));
                    continue;
                }
            }
            if let Some((_, block)) = current.as_mut() {
                block.push_str(line);
                block.push('\n');
            }
        }
        if let Some(job) = current.take() {
            jobs.push(job);
        }
        jobs
    }

    #[test]
    fn ci_workflow_is_reproducible() {
        let ci = read_repo_file(".github/workflows/ci.yml");
        let jobs = workflow_jobs(&ci);
        assert!(
            jobs.len() >= 2,
            "expected at least two CI jobs, found {:?}",
            jobs.iter()
                .map(|(name, _)| name.clone())
                .collect::<Vec<_>>()
        );
        for (job, block) in &jobs {
            let has_job_level_timeout = block.lines().any(|line| {
                indentation(line) == 4 && line.trim_start().starts_with("timeout-minutes:")
            });
            assert!(
                has_job_level_timeout,
                "CI job {job} must pin a job-level timeout-minutes"
            );
        }

        let test_jobs: Vec<&(String, String)> = jobs
            .iter()
            .filter(|(_, block)| block.contains("cargo test"))
            .collect();
        assert!(
            !test_jobs.is_empty(),
            "expected at least one CI job running cargo test"
        );
        for (job, block) in test_jobs {
            assert!(
                block.contains("ulimit -n 1024"),
                "CI job {job} must run cargo test under the pinned FD limit"
            );
            assert!(
                block.contains("--release"),
                "CI job {job} must compile tests in release mode"
            );
            assert!(
                block.contains("--locked"),
                "CI job {job} must resolve dependencies from Cargo.lock"
            );
        }

        assert!(
            ci.lines()
                .any(|line| line.contains("cargo clippy") && line.contains("--locked")),
            "clippy must run with --locked"
        );
        assert!(
            ci.lines().any(|line| {
                line.contains("-D unused-crate-dependencies")
                    && line.contains("cargo check")
                    && line.contains("--locked")
            }),
            "CI lint job must run cargo check --locked with -D unused-crate-dependencies"
        );
    }

    #[test]
    fn fuzz_workflow_has_unique_artifacts_and_timeouts() {
        let fuzz = read_repo_file(".github/workflows/fuzz.yml");
        let jobs = workflow_jobs(&fuzz);
        assert!(!jobs.is_empty(), "fuzz.yml must define jobs");
        for (job, block) in &jobs {
            let has_job_level_timeout = block.lines().any(|line| {
                indentation(line) == 4 && line.trim_start().starts_with("timeout-minutes:")
            });
            assert!(
                has_job_level_timeout,
                "fuzz workflow job {job} must pin job-level timeout-minutes"
            );

            if block.contains("matrix:") && block.contains("actions/upload-artifact@") {
                let mut artifact_names: Vec<&str> = Vec::new();
                let mut in_upload_with = false;
                for line in block.lines() {
                    let trimmed = line.trim();
                    let indent = indentation(line);
                    if trimmed.starts_with("- ") {
                        in_upload_with = false;
                    }
                    if trimmed.contains("actions/upload-artifact@") {
                        in_upload_with = true;
                        continue;
                    }
                    if in_upload_with && indent <= 6 && !trimmed.is_empty() {
                        in_upload_with = false;
                    }
                    if in_upload_with {
                        if let Some(name) = trimmed.strip_prefix("name:").map(str::trim) {
                            artifact_names.push(name);
                        }
                    }
                }
                assert!(
                    !artifact_names.is_empty(),
                    "fuzz workflow job {job} must name uploaded artifact sets"
                );
                for name in artifact_names {
                    assert!(
                        name.contains("${{ matrix."),
                        "fuzz matrix job {job} artifact name `{name}` must include matrix key to avoid HTTP 409 collisions"
                    );
                }
            }
        }
    }

    fn extract_readme_pq_guard_pattern(readme: &str) -> String {
        let marker = "rg -n -- '";
        let start = readme
            .find(marker)
            .expect("README.md must document the CI / pipeline static guard rg command")
            + marker.len();
        let rest = &readme[start..];
        let end = rest
            .find("' ")
            .expect("README.md static guard command must terminate single-quoted pattern");
        rest[..end].to_string()
    }

    #[test]
    fn readme_pq_static_guard_blocks_all_clap_variants() {
        let readme = read_repo_file("README.md");
        let pattern = extract_readme_pq_guard_pattern(&readme);
        assert!(
            std::process::Command::new("rg")
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success()),
            "ripgrep (rg) must be available to verify README PQ static guard regex"
        );

        let should_match = [
            "era keygen -t x25519",
            "era keygen -tx25519",
            "era keygen -vt x25519",
            "era keygen -t=x25519",
            "era keygen -t \"x25519\"",
            "era keygen -t 'x25519'",
            "era keygen \"-t\" \"x25519\"",
            "era keygen --key-type x25519",
            "era keygen --key-type='x25519'",
            "era keygen --key-type \"x25519\"",
            "era keygen --allow-legacy-x25519 -t hybrid",
            "era create -c pub.pem -o out.era dir/",
            "era create -vc pub.pem -o out.era dir/",
            "era create -c=pub.pem -o out.era dir/",
            "era create -cpub.pem -o out.era dir/",
            "era create -c-bad.pem -o out.era dir/",
            "era create \"-c\" pub.pem -o out.era dir/",
            "era create -o out.era dir/ -c",
            "era create --certificate pub.pem -o out.era dir/",
            "era create --certificate=pub.pem -o out.era dir/",
            "era repack -i in.era -o out.era --certificate",
            "bash -c 'era create -c pub.pem -o out.era dir/'",
            "bash -c 'era keygen -t x25519'",
            "$(era create -c pub.pem -o out.era dir/)",
            "(era keygen -t x25519)",
            "\"era\" create -c pub.pem -o out.era dir/",
            "'era' keygen -t x25519",
            "era keygen \"--key-type\" \"x25519\"",
            "era keygen '--key-type' x25519",
            "era create -p \"foo&bar\" -c pub.pem -o out.era dir/",
        ];
        let should_not_match = [
            "era keygen -t hybrid",
            "era keygen --key-type hybrid -f ./key",
            "era create --hybrid-certificate pub.pem -o out.era dir/",
            "era create --hybrid-certificate=pub.pem -o out.era dir/",
            "era repack --hybrid-certificate pub.pem -i in.era -o out.era",
            "era create -C era.toml -o out.era dir/",
            "bash -c 'era create --hybrid-certificate pub.pem -o out.era dir/'",
            "tar -czf backup.tar.gz deploy/",
            "wc -c deploy/archive.era",
            "tar -C /tmp/era -czf backup.tar.gz .",
            "rsync -av build/era -c dst/",
            "era create --hybrid-certificate pub.pem -o out.era -p \"-c\" dir/",
            "era create -o out.era -- -c",
        ];

        let run_rg = |sample: &str| -> bool {
            use std::io::Write;
            let mut child = std::process::Command::new("rg")
                .args(["-q", "--", &pattern, "-"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("failed to execute rg");
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(sample.as_bytes())
                .unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.code() != Some(2),
                "invalid README PQ guard regex `{pattern}`: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            output.status.success()
        };

        for sample in should_match {
            assert!(
                run_rg(sample),
                "README PQ guard `{pattern}` must block legacy invocation: `{sample}`"
            );
        }
        for sample in should_not_match {
            assert!(
                !run_rg(sample),
                "README PQ guard `{pattern}` must NOT false-positive on: `{sample}`"
            );
        }
    }

    /// The single authoritative README statistics line. The release owner
    /// refreshes this one line after the full gate run; this meta-gate never
    /// hardcodes the absolute numbers. Every other statistics mention in the
    /// README must agree with the anchor line.
    const STATISTICS_ANCHOR: &str = "Last Verified";

    fn parse_statistics(line: &str) -> Option<(u32, u32, u32)> {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let mut passed = None;
        let mut failed = None;
        let mut ignored = None;
        for pair in tokens.windows(2) {
            let Ok(count) = pair[0].replace(',', "").parse::<u32>() else {
                continue;
            };
            match pair[1].trim_end_matches([',', '.']) {
                "passed" => passed = Some(count),
                "failed" => failed = Some(count),
                "ignored" => ignored = Some(count),
                _ => {}
            }
        }
        match (passed, failed, ignored) {
            (Some(passed), Some(failed), Some(ignored)) => Some((passed, failed, ignored)),
            _ => None,
        }
    }

    #[test]
    fn readme_test_statistics_are_consistent() {
        let readme = read_repo_file("README.md");
        let anchor_lines: Vec<&str> = readme
            .lines()
            .filter(|line| line.contains(STATISTICS_ANCHOR) && parse_statistics(line).is_some())
            .collect();
        assert_eq!(
            anchor_lines.len(),
            1,
            "README must have exactly one {STATISTICS_ANCHOR} statistics line, found {}",
            anchor_lines.len()
        );
        let anchor = anchor_lines[0];
        let (passed, failed, ignored) = parse_statistics(anchor)
            .expect("anchor line must publish passed/failed/ignored counts");
        assert_eq!(failed, 0, "README must not publish failed tests: {anchor}");
        assert!(
            passed > 0,
            "README must publish a non-zero passed count: {anchor}"
        );
        assert!(
            passed > ignored,
            "README passed count must exceed the ignored count: {anchor}"
        );

        let mut drifted = Vec::new();
        for line in readme.lines() {
            if line == anchor {
                continue;
            }
            if let Some(statistics) = parse_statistics(line) {
                if statistics != (passed, failed, ignored) {
                    drifted.push(line.trim().to_string());
                }
            }
        }
        assert!(
            drifted.is_empty(),
            "README statistics must agree with the single {STATISTICS_ANCHOR} source; drifted lines: {drifted:?}"
        );

        assert!(
            readme.contains("cargo test --release"),
            "README must document the release test command used by CI"
        );
        assert!(
            readme.contains("--locked"),
            "README must document --locked commands"
        );
    }

    /// Lints that must never be suppressed in production sources.
    ///
    /// `unused` is included because it is the lint group that covers
    /// `unused_mut`/`unused_imports`; `warnings` and `clippy::all` would likewise
    /// hide regressions under `-D warnings`. Both `allow(...)` and `expect(...)` are scanned.
    const FORBIDDEN_ALLOW_LINTS: &[&str] = &[
        "dead_code",
        "unused",
        "unused_mut",
        "unused_imports",
        "unused_variables",
        "unreachable_code",
        "warnings",
        "clippy::all",
    ];

    fn is_forbidden_lint_name(full_lint: &str, leaf: &str) -> bool {
        let leaf_lower = leaf.to_ascii_lowercase();
        if leaf_lower == "unused" || leaf_lower.starts_with("unused_") {
            return true;
        }
        FORBIDDEN_ALLOW_LINTS.iter().any(|forbidden| {
            forbidden.eq_ignore_ascii_case(full_lint)
                || (!forbidden.contains("::") && forbidden.eq_ignore_ascii_case(leaf))
        })
    }

    fn is_ident_byte(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || byte == b'_'
    }

    fn split_top_level_commas(inner: &str) -> Vec<&str> {
        let mut items = Vec::new();
        let mut depth = 0i32;
        let mut start = 0usize;
        for (index, character) in inner.char_indices() {
            match character {
                '(' | '[' | '{' | '<' => depth += 1,
                ')' | ']' | '}' | '>' => depth -= 1,
                ',' if depth == 0 => {
                    items.push(&inner[start..index]);
                    start = index + 1;
                }
                _ => {}
            }
        }
        items.push(&inner[start..]);
        items
    }

    /// Return every allow/expect attribute (inner, outer or nested in cfg_attr) whose
    /// lint list contains a forbidden lint, with the 1-based line number.
    ///
    /// Strips Rust comments and string literals before scanning so comments and
    /// fixture strings cannot produce false positives or hide real attributes.
    fn forbidden_allow_lints(content: &str) -> Vec<(usize, String)> {
        let stripped = super::strip_rust_lexical(content, true);
        let bytes = stripped.as_bytes();
        let mut violations = Vec::new();
        for attr_kw in ["allow", "expect"] {
            let mut search = 0usize;
            while let Some(relative) = stripped[search..].find(attr_kw) {
                let start = search + relative;
                let end_word = start + attr_kw.len();
                let preceded_by_ident = start > 0 && is_ident_byte(bytes[start - 1]);
                let mut cursor = end_word;
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                if preceded_by_ident || cursor >= bytes.len() || bytes[cursor] != b'(' {
                    search = end_word;
                    continue;
                }
                let mut depth = 0i32;
                let mut close = cursor;
                while close < bytes.len() {
                    match bytes[close] {
                        b'(' => depth += 1,
                        b')' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    close += 1;
                }
                if close >= bytes.len() {
                    break;
                }
                let line = stripped[..start].matches('\n').count() + 1;
                for item in split_top_level_commas(&stripped[cursor + 1..close]) {
                    let full_lint = item.split('=').next().unwrap_or("").trim();
                    let normalized_full: String = full_lint
                        .chars()
                        .filter(|c| !c.is_ascii_whitespace())
                        .collect();
                    let leaf = normalized_full.rsplit("::").next().unwrap_or("");
                    if is_forbidden_lint_name(&normalized_full, leaf) {
                        violations.push((line, normalized_full));
                    }
                }
                search = close + 1;
            }
        }
        violations
    }

    #[test]
    fn forbidden_allow_scanner_rejects_mixed_multiline_and_cfg_attr_forms() {
        let rejected = [
            ("#[allow(dead_code)]\nfn a() {}", 1),
            ("#[allow(dead_code, unused_variables)]\nfn a() {}", 2),
            ("#[allow( unused_mut , dead_code )]\nfn a() {}", 2),
            (
                "#[allow(\n    dead_code,\n    unused_imports,\n)]\nfn a() {}",
                2,
            ),
            ("#[cfg_attr(test, allow(dead_code))]\nfn a() {}", 1),
            ("#![allow(unused)]\n", 1),
            ("#[allow(warnings)]\nfn a() {}", 1),
            ("#[allow(clippy::all)]\nfn a() {}", 1),
            ("#[expect(dead_code)]\nfn a() {}", 1),
            ("#[allow(unused_assignments)]\nfn a() {}", 1),
            ("#[allow(unused_must_use)]\nfn a() {}", 1),
            ("#[allow(unreachable_code)]\nfn a() {}", 1),
            (
                "#[expect(unused_variables, reason = \"keep\")]\nfn a() {}",
                1,
            ),
        ];
        for (source, expected) in rejected {
            assert_eq!(
                forbidden_allow_lints(source).len(),
                expected,
                "must reject forbidden suppression: {source:?}"
            );
        }

        assert!(forbidden_allow_lints("#[allow(clippy::too_many_arguments)]").is_empty());
        assert!(forbidden_allow_lints("#[allow(deprecated)]").is_empty());
        assert!(forbidden_allow_lints(
            "// #[allow(dead_code)]\nfn a() { let _s = \"#[expect(unused)]\"; }"
        )
        .is_empty());
    }

    #[test]
    fn all_test_files_forbid_constant_true_assertions() {
        let root = super::repo_root();
        let mut test_roots = Vec::new();
        for group in ["crates", "bins"] {
            if let Ok(entries) = std::fs::read_dir(root.join(group)) {
                for entry in entries.flatten() {
                    let tests_dir = entry.path().join("tests");
                    if tests_dir.is_dir() {
                        test_roots.push(tests_dir);
                    }
                }
            }
        }

        let mut rs_files = Vec::new();
        for test_root in test_roots {
            collect_rs_files(&test_root, &mut rs_files);
        }
        rs_files.sort();

        let mut violations = Vec::new();
        for path in rs_files {
            let rel = path
                .strip_prefix(&root)
                .unwrap_or(&path)
                .display()
                .to_string();
            let raw = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
            let stripped = super::strip_rust_lexical(&raw, true);
            if stripped.contains("assertions_on_constants") {
                violations.push(format!("{rel}: suppresses clippy::assertions_on_constants"));
            }
            for (name, inner) in super::assertion_macros(&stripped) {
                if super::is_trivial_assertion(&name, &inner) {
                    violations.push(format!("{rel}: trivial {name}!({inner})"));
                }
            }
        }

        assert!(
            violations.is_empty(),
            "test files must never contain constant-true or tautological assertions:\n{}",
            violations.join("\n")
        );
    }

    fn collect_rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_rs_files(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }

    #[test]
    fn production_sources_have_zero_dead_code_or_unused_allows() {
        let root = super::repo_root();
        let mut src_roots = Vec::new();
        for group in ["crates", "bins"] {
            if let Ok(entries) = std::fs::read_dir(root.join(group)) {
                for entry in entries.flatten() {
                    let src = entry.path().join("src");
                    if src.is_dir() {
                        src_roots.push(src);
                    }
                }
            }
        }

        let mut rs_files = Vec::new();
        for src_root in src_roots {
            collect_rs_files(&src_root, &mut rs_files);
        }
        rs_files.sort();

        let mut violations = Vec::new();
        for path in rs_files {
            let rel = path
                .strip_prefix(&root)
                .unwrap_or(&path)
                .display()
                .to_string();
            let content = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
            for (line, lint) in forbidden_allow_lints(&content) {
                violations.push(format!("{rel}:{line}: suppresses {lint}"));
            }
        }

        assert!(
            violations.is_empty(),
            "production src/ must not suppress warnings with allow(dead_code|unused_mut|unused_imports):\n{}",
            violations.join("\n")
        );
    }

    fn find_thread_rng_lines(content: &str) -> Vec<usize> {
        let stripped = super::strip_rust_lexical(content, true);
        let bytes = stripped.as_bytes();
        let needle = "thread_rng";
        let mut hits = Vec::new();
        let mut search = 0usize;
        while let Some(rel) = stripped[search..].find(needle) {
            let start = search + rel;
            let end = start + needle.len();
            let prev_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
            let next_ok = end >= bytes.len() || !is_ident_byte(bytes[end]);
            if prev_ok && next_ok {
                let line = stripped[..start].matches('\n').count() + 1;
                hits.push(line);
            }
            search = end;
        }
        hits
    }

    #[test]
    fn thread_rng_scanner_catches_code_and_ignores_comments_or_strings() {
        assert_eq!(
            find_thread_rng_lines("fn f() { let _ = rand::thread_rng(); }"),
            vec![1]
        );
        assert_eq!(find_thread_rng_lines("fn f() { thread_rng(); }"), vec![1]);
        assert!(
            find_thread_rng_lines("// rand::thread_rng()\nlet s = \"thread_rng()\";").is_empty()
        );
    }

    #[test]
    fn production_sources_forbid_thread_rng() {
        let root = super::repo_root();
        let mut src_roots = Vec::new();
        for group in ["crates", "bins"] {
            if let Ok(entries) = std::fs::read_dir(root.join(group)) {
                for entry in entries.flatten() {
                    let src = entry.path().join("src");
                    if src.is_dir() {
                        src_roots.push(src);
                    }
                }
            }
        }

        let mut rs_files = Vec::new();
        for src_root in src_roots {
            collect_rs_files(&src_root, &mut rs_files);
        }
        rs_files.sort();

        let mut violations = Vec::new();
        for path in rs_files {
            let rel = path
                .strip_prefix(&root)
                .unwrap_or(&path)
                .display()
                .to_string();
            let content = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
            for line in find_thread_rng_lines(&content) {
                violations.push(format!("{rel}:{line}: calls thread_rng"));
            }
        }

        assert!(
            violations.is_empty(),
            "production src/ must use OsRng only and never call thread_rng:\n{}",
            violations.join("\n")
        );
    }
}
