//! CLI command implementations

use crate::progress;
use anyhow::{bail, Context, Result};
use dialoguer::{theme::ColorfulTheme, Confirm, Input, Password};
use era_common::{
    ArchiveConfig, CompressionAlgorithm, EraError, ErasureCodeConfig, MatrixDistributionConfig,
    MatrixDistributionStrategy,
};
use era_engine::{
    ArchiveHealthStatus, ArchiveReader, ArchiveWriter, AuthMode, ExtractOptions, RecoveryManager,
    RepairOptions,
};
use indicatif::{HumanBytes, HumanDuration, ProgressStyle};
use std::path::{Path, PathBuf};
use std::time::Instant;
use tracing::{error, info, warn};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairOutcome {
    Complete,
    DryRunPending,
}

fn validate_existing_volume_target(path: &Path, label: &str) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            anyhow::bail!(
                "Refusing to write {label} through symbolic link '{}'",
                path.display()
            );
        }
        Ok(meta) if !meta.file_type().is_file() => {
            anyhow::bail!(
                "Refusing to overwrite non-regular {label} path '{}'",
                path.display()
            );
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => {
            Err(err).with_context(|| format!("Failed to inspect {label} path '{}'", path.display()))
        }
    }
}

fn collect_raw_archive_volume_paths(
    output: &Path,
    expected_volumes: Option<usize>,
) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let min_volumes = expected_volumes.unwrap_or(1).max(1);
    let vol0 = era_engine::volume_path(output, 0);
    if output != vol0 {
        paths.push(output.to_path_buf());
    }
    for seq_idx in 0..min_volumes {
        let Ok(seq) = u16::try_from(seq_idx) else {
            break;
        };
        paths.push(era_engine::volume_path(output, seq));
    }
    if let Ok(start_seq) = u16::try_from(min_volumes) {
        for seq in start_seq..=u16::MAX {
            let vol_path = era_engine::volume_path(output, seq);
            if std::fs::symlink_metadata(&vol_path).is_ok() {
                paths.push(vol_path);
            } else {
                break;
            }
        }
    }
    paths
}

fn stage_file_atomic_no_follow(
    target: &Path,
    contents: &[u8],
    unix_mode: Option<u32>,
    label: &str,
) -> Result<PathBuf> {
    use std::ffi::OsString;
    use std::fs::OpenOptions;
    use std::io::Write;

    validate_existing_volume_target(target, label)?;

    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("Invalid {label} path '{}'", target.display()))?;

    let mut open_err = None;
    let mut staged = None;
    for _ in 0..16 {
        let rand_bytes = era_crypto::Salt::generate();
        let rand_hex: String = rand_bytes.as_bytes()[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut tmp_name = OsString::from(".");
        tmp_name.push(file_name);
        tmp_name.push(format!(".era-tmp.{}.{rand_hex}", std::process::id()));
        let tmp_path = parent.join(tmp_name);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            if let Some(mode) = unix_mode {
                opts.mode(mode);
            }
        }

        match opts.open(&tmp_path) {
            Ok(file) => {
                staged = Some((tmp_path, file));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                open_err = Some(err);
                continue;
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("Failed to stage {label} at {}", tmp_path.display()));
            }
        }
    }

    let (tmp_path, mut file) = staged.ok_or_else(|| {
        let detail = open_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "temporary filename collision".to_string());
        anyhow::anyhow!(
            "Failed to stage {label} near {}: {detail}",
            target.display()
        )
    })?;

    let write_res = (|| -> Result<()> {
        #[cfg(unix)]
        if let Some(mode) = unix_mode {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(mode))
                .with_context(|| format!("Failed to set permissions on {}", tmp_path.display()))?;
        }
        file.write_all(contents)
            .with_context(|| format!("Failed to write {label} to {}", tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("Failed to sync {label} at {}", tmp_path.display()))?;
        Ok(())
    })();

    drop(file);
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(tmp_path)
}

fn commit_staged_file(tmp_path: &Path, target: &Path, label: &str) -> Result<()> {
    if let Err(err) = validate_existing_volume_target(target, label) {
        let _ = std::fs::remove_file(tmp_path);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(tmp_path, target) {
        let _ = std::fs::remove_file(tmp_path);
        return Err(err)
            .with_context(|| format!("Failed to commit {label} to {}", target.display()));
    }
    Ok(())
}

/// Restore a pre-existing file from a staged backup without deleting the backup on failure.
fn restore_staged_backup(backup_path: &Path, target: &Path, label: &str) -> Result<()> {
    validate_existing_volume_target(target, label)?;
    std::fs::rename(backup_path, target).with_context(|| {
        format!(
            "Failed to restore {label} from backup {} to {}",
            backup_path.display(),
            target.display()
        )
    })?;
    Ok(())
}

/// Get password from user with a professional prompt
///
/// If password is provided via CLI argument, use it directly (for scripting).
/// Otherwise, prompt the user with a styled password input.
fn prompt_for_passwords() -> Result<Vec<Zeroizing<String>>> {
    let mut passwords = Vec::new();
    loop {
        let prompt = if passwords.is_empty() {
            "Enter decryption password"
        } else {
            "Enter additional decryption password (empty to finish)"
        };
        let pw = Zeroizing::new(
            Password::with_theme(&ColorfulTheme::default())
                .with_prompt(prompt)
                .allow_empty_password(true)
                .interact()
                .context("Failed to read password")?,
        );
        if pw.is_empty() {
            break;
        }
        passwords.push(pw);
    }
    Ok(passwords)
}

/// Collect creation passwords, confirming every password when entered interactively.
fn get_passwords_with_confirmation(
    passwords: &[Zeroizing<String>],
    shares: Option<usize>,
) -> Result<Vec<Zeroizing<String>>> {
    if !passwords.is_empty() {
        return Ok(passwords.to_vec());
    }
    if let Some(n) = shares {
        let mut result = Vec::with_capacity(n);
        for i in 0..n {
            let p = Zeroizing::new(
                Password::with_theme(&ColorfulTheme::default())
                    .with_prompt(format!("Enter encryption password {}/{}", i + 1, n))
                    .with_confirmation("Confirm password", "Passwords do not match")
                    .interact()
                    .context("Failed to read password")?,
            );
            result.push(p);
        }
        Ok(result)
    } else {
        let p = Zeroizing::new(
            Password::with_theme(&ColorfulTheme::default())
                .with_prompt("Enter encryption password")
                .with_confirmation("Confirm password", "Passwords do not match")
                .interact()
                .context("Failed to read password")?,
        );
        Ok(vec![p])
    }
}

/// Prompt for a text input, falling back to plain stdin when not a TTY.
/// This allows scripted/testing environments to pipe answers.
fn prompt_for_input(prompt: &str, default: &str) -> Result<String> {
    use std::io::{stdin, BufRead, IsTerminal};
    if stdin().is_terminal() {
        let value: String = Input::with_theme(&ColorfulTheme::default())
            .with_prompt(prompt)
            .default(default.to_string())
            .interact()
            .context("Failed to read input")?;
        Ok(value)
    } else {
        let mut line = String::new();
        stdin()
            .lock()
            .read_line(&mut line)
            .context("Failed to read input from stdin")?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            Ok(default.to_string())
        } else {
            Ok(trimmed.to_string())
        }
    }
}

/// Prompt for a yes/no confirmation, falling back to plain stdin when not a TTY.
fn prompt_for_confirm(prompt: &str) -> Result<bool> {
    use std::io::{stdin, BufRead, IsTerminal};
    if stdin().is_terminal() {
        let value = Confirm::with_theme(&ColorfulTheme::default())
            .with_prompt(prompt)
            .default(false)
            .interact()
            .context("Failed to read confirmation")?;
        Ok(value)
    } else {
        let mut line = String::new();
        stdin()
            .lock()
            .read_line(&mut line)
            .context("Failed to read confirmation from stdin")?;
        let trimmed = line.trim().to_lowercase();
        Ok(matches!(trimmed.as_str(), "y" | "yes"))
    }
}

/// Environment variable consulted for private-key passphrases (keygen and `--key` loading).
pub const KEY_PASSPHRASE_ENV: &str = "ERA_KEY_PASSPHRASE";

/// How the key decryption passphrase was resolved before opening private-key PEMs.
enum KeyPassphraseChoice {
    /// Explicitly supplied via `--key-passphrase` or `ERA_KEY_PASSPHRASE`.
    Explicit(Zeroizing<String>),
    /// Implicit fallback to the first `--password` (legacy convenience when key and archive share a password).
    FallbackFirstPassword(Zeroizing<String>),
    /// No passphrase supplied upfront.
    None,
}

impl KeyPassphraseChoice {
    fn as_deref(&self) -> Option<&str> {
        match self {
            Self::Explicit(s) | Self::FallbackFirstPassword(s) => Some(s.as_str()),
            Self::None => None,
        }
    }
}

/// Read `ERA_KEY_PASSPHRASE` via `var_os`, failing explicitly if set to non-UTF-8 bytes.
fn read_key_passphrase_env() -> Result<Option<Zeroizing<String>>> {
    match std::env::var_os(KEY_PASSPHRASE_ENV) {
        None => Ok(None),
        Some(val) => {
            let s = val
                .into_string()
                .map_err(|_| anyhow::anyhow!("{KEY_PASSPHRASE_ENV} is not valid UTF-8"))?;
            Ok(Some(Zeroizing::new(s)))
        }
    }
}

/// Resolve the effective key passphrase: explicit `--key-passphrase` first,
/// then non-empty `ERA_KEY_PASSPHRASE`, then the first `--password` (legacy fallback).
fn resolve_key_passphrase(
    explicit: Option<&str>,
    first_password: Option<&str>,
) -> Result<KeyPassphraseChoice> {
    if let Some(s) = explicit {
        return Ok(KeyPassphraseChoice::Explicit(zeroize::Zeroizing::new(
            s.to_string(),
        )));
    }
    if let Some(s) = read_key_passphrase_env()? {
        if !s.is_empty() {
            return Ok(KeyPassphraseChoice::Explicit(s));
        }
    }
    if let Some(s) = first_password {
        return Ok(KeyPassphraseChoice::FallbackFirstPassword(
            zeroize::Zeroizing::new(s.to_string()),
        ));
    }
    Ok(KeyPassphraseChoice::None)
}

/// Load private keys from PEM files, auto-detecting legacy vs hybrid.
///
/// `key_passphrase` is the already-resolved passphrase (see
/// `resolve_key_passphrase`). When a key turns out to be passphrase-protected
/// and no explicit passphrase was supplied (either `None`, or `FallbackFirstPassword`
/// failed decryption because the key uses a distinct passphrase), a TTY gets one
/// interactive (no-echo) prompt and retry; non-TTY fails with an actionable error.
fn load_private_keys(
    key_paths: &[PathBuf],
    key_passphrase: &KeyPassphraseChoice,
) -> Result<Vec<era_crypto::EitherKeyPair>> {
    let mut keys = Vec::new();
    let passphrase_str = key_passphrase.as_deref();
    for path in key_paths {
        match era_crypto::load_any_private_key_from_pem(path, passphrase_str) {
            Ok(kp) => keys.push(kp),
            Err(e) => {
                use std::io::IsTerminal;
                let is_tty = std::io::stdin().is_terminal();
                let fallback_decryption_failed =
                    matches!(
                        key_passphrase,
                        KeyPassphraseChoice::FallbackFirstPassword(_)
                    ) && matches!(e, era_common::EraError::Decryption(_));
                let missing_passphrase = matches!(key_passphrase, KeyPassphraseChoice::None)
                    && matches!(e, era_common::EraError::PassphraseRequired(_));

                if (missing_passphrase || fallback_decryption_failed) && is_tty {
                    let prompted = Password::with_theme(&ColorfulTheme::default())
                        .with_prompt(format!("Enter passphrase for key {}", path.display()))
                        .interact()
                        .context("Failed to read key passphrase")?;
                    let prompted = zeroize::Zeroizing::new(prompted);
                    let kp =
                        era_crypto::load_any_private_key_from_pem(path, Some(prompted.as_str()))
                            .map_err(|e| {
                                anyhow::anyhow!(
                                    "Failed to load private key {}: {}",
                                    path.display(),
                                    e
                                )
                            })?;
                    keys.push(kp);
                } else if fallback_decryption_failed {
                    return Err(anyhow::anyhow!(
                        "Failed to load private key {} using the first --password as fallback passphrase ({}). \
                         If the private key passphrase differs from the archive password, pass --key-passphrase or set {}.",
                        path.display(),
                        e,
                        KEY_PASSPHRASE_ENV
                    ));
                } else {
                    return Err(anyhow::anyhow!(
                        "Failed to load private key {}: {}",
                        path.display(),
                        e
                    ));
                }
            }
        }
    }
    Ok(keys)
}

/// Load hybrid public key certificates from PEM files.
fn load_hybrid_certificates(paths: &[PathBuf]) -> Result<Vec<era_crypto::HybridCertificate>> {
    let mut certs = Vec::new();
    for path in paths {
        let cert = era_crypto::load_hybrid_public_key_from_pem(path).map_err(|e| {
            anyhow::anyhow!(
                "Failed to load hybrid certificate {}: {}",
                path.display(),
                e
            )
        })?;
        certs.push(cert);
    }
    Ok(certs)
}

struct ResolvedAuthCredentials {
    passwords: Vec<Zeroizing<String>>,
    keypairs: Vec<era_crypto::EitherKeyPair>,
}

impl ResolvedAuthCredentials {
    fn resolve(
        passwords: &[Zeroizing<String>],
        key_paths: &[PathBuf],
        key_passphrase: Option<&Zeroizing<String>>,
    ) -> Result<Self> {
        let effective_passwords = if passwords.is_empty() && key_paths.is_empty() {
            prompt_for_passwords()?
        } else {
            passwords.to_vec()
        };

        let keypairs = if !key_paths.is_empty() {
            let resolved_passphrase = resolve_key_passphrase(
                key_passphrase.map(|z| z.as_str()),
                effective_passwords.first().map(|s| s.as_str()),
            )?;
            load_private_keys(key_paths, &resolved_passphrase)?
        } else {
            Vec::new()
        };

        Ok(Self {
            passwords: effective_passwords,
            keypairs,
        })
    }

    fn build_providers(&self) -> Vec<Box<dyn era_engine::auth::AuthProvider>> {
        let mut providers: Vec<Box<dyn era_engine::auth::AuthProvider>> = Vec::new();
        for kp in &self.keypairs {
            match kp {
                era_crypto::EitherKeyPair::Legacy(k) => {
                    providers.push(Box::new(era_engine::auth::CertificateProvider::new(
                        k.clone(),
                    )));
                }
                era_crypto::EitherKeyPair::Hybrid(k) => {
                    providers.push(Box::new(era_engine::auth::HybridCertificateProvider::new(
                        (**k).clone(),
                    )));
                }
            }
        }
        for p in &self.passwords {
            providers.push(Box::new(era_engine::auth::PasswordProvider::new(
                p.as_str().to_string(),
            )));
        }
        providers
    }
}

/// Build auth providers from passwords and/or key paths.
/// Prompts for password interactively if neither is provided.
fn build_auth_providers(
    passwords: &[Zeroizing<String>],
    key_paths: &[PathBuf],
    key_passphrase: Option<&Zeroizing<String>>,
) -> Result<Vec<Box<dyn era_engine::auth::AuthProvider>>> {
    let resolved = ResolvedAuthCredentials::resolve(passwords, key_paths, key_passphrase)?;
    Ok(resolved.build_providers())
}

fn check_threshold_duplicates(
    passwords: &[Zeroizing<String>],
    hybrid_certs: &[era_crypto::HybridCertificate],
) -> Result<()> {
    let mut seen_passwords = std::collections::HashSet::new();
    for pw in passwords {
        if !seen_passwords.insert(pw.as_str()) {
            anyhow::bail!("Duplicate password detected in threshold credentials");
        }
    }
    let mut seen_certs = std::collections::HashSet::new();
    for cert in hybrid_certs {
        let bytes = cert.to_bytes();
        if !seen_certs.insert(bytes) {
            anyhow::bail!("Duplicate hybrid certificate detected in threshold credentials");
        }
    }
    Ok(())
}

/// Validate mutual exclusion of legacy/hybrid cert flags and threshold numeric structure.
fn validate_cert_and_threshold_flags(
    certificate_path: Option<&Path>,
    hybrid_certificate_paths: &[PathBuf],
    threshold: Option<usize>,
    shares: Option<usize>,
) -> Result<()> {
    if certificate_path.is_some() && !hybrid_certificate_paths.is_empty() {
        anyhow::bail!("--certificate and --hybrid-certificate cannot be mixed");
    }
    validate_threshold_structure(threshold, shares, certificate_path.is_some())?;
    Ok(())
}

/// Validate threshold/shares numeric invariants before prompting for credentials.
fn validate_threshold_structure(
    threshold: Option<usize>,
    shares: Option<usize>,
    legacy_cert_present: bool,
) -> Result<Option<(usize, usize)>> {
    let (t, n) = match (threshold, shares) {
        (Some(t), Some(n)) => (t, n),
        (None, None) => return Ok(None),
        _ => anyhow::bail!("--threshold and --shares must be specified together"),
    };

    if t < 2 {
        anyhow::bail!("--threshold must be >= 2");
    }
    if t > usize::from(u8::MAX) {
        anyhow::bail!("--threshold {} exceeds maximum 255", t);
    }
    if n > usize::from(u8::MAX) {
        anyhow::bail!("--shares {} exceeds maximum 255", n);
    }
    if n < t {
        anyhow::bail!("--shares ({}) must be >= --threshold ({})", n, t);
    }

    if legacy_cert_present {
        anyhow::bail!("Threshold with legacy certificate is not supported");
    }

    Ok(Some((t, n)))
}

/// Validate threshold/shares arguments and credential counts.
fn validate_threshold_args(
    threshold: Option<usize>,
    shares: Option<usize>,
    password_count: usize,
    hybrid_cert_count: usize,
    legacy_cert_present: bool,
) -> Result<()> {
    let Some((_t, n)) = validate_threshold_structure(threshold, shares, legacy_cert_present)?
    else {
        return Ok(());
    };

    let provided_count = password_count + hybrid_cert_count;
    if provided_count != n {
        anyhow::bail!(
            "--shares {} requires exactly {} credentials, got {}",
            n,
            n,
            provided_count
        );
    }

    Ok(())
}

fn emit_anyofn_weakest_link_warnings(password: &str, kdf_memory_cost: u32, is_legacy_cert: bool) {
    if is_legacy_cert {
        warn!(
            "AnyOfN (OR) mode with legacy X25519 certificate and password lets the weakest slot \
             (classical X25519 or password) unlock the full Master Key. Prefer --hybrid-certificate \
             with --threshold 2 --shares 2 for post-quantum two-factor protection."
        );
    } else {
        warn!(
            "AnyOfN (OR) mode stores the full Master Key in each slot independently; breaking the \
             password slot alone defeats hybrid certificate protection (weakest-link effect). \
             Prefer mixed threshold (e.g. --hybrid-certificate <pub> --password <pw> --threshold 2 --shares 2)."
        );
    }
    let char_count = password.chars().count();
    if char_count < 12 {
        warn!(
            "Password used in AnyOfN multi-recipient archive has fewer than 12 characters ({} chars); \
             anyone cracking this password recovers the full Master Key.",
            char_count
        );
    }
    if kdf_memory_cost < 65536 {
        warn!(
            "Argon2id kdf_memory_cost ({} KiB) is below the 65536 KiB (64 MiB) standard baseline \
             for an AnyOfN multi-recipient password slot.",
            kdf_memory_cost
        );
    }
}

fn configure_builder_auth(
    mut builder: era_engine::ArchiveWriterBuilder,
    certificate: Option<era_crypto::EraCertificate>,
    hybrid_certificates: &[era_crypto::HybridCertificate],
    passwords: &[Zeroizing<String>],
    threshold: Option<usize>,
    kdf_memory_cost: u32,
    invalid_combo_msg: &str,
) -> Result<era_engine::ArchiveWriterBuilder> {
    if let Some(t) = threshold {
        let t_u32 = u32::try_from(t)
            .map_err(|_| anyhow::anyhow!("--threshold {} exceeds supported u32 range", t))?;
        builder = builder.access_policy(era_engine::AccessPolicy::Threshold(t_u32));
    }

    match (
        certificate,
        hybrid_certificates.len(),
        passwords.len(),
        threshold,
    ) {
        (Some(cert), 0, 1, None) => {
            info!("Multi-recipient mode: certificate + password");
            emit_anyofn_weakest_link_warnings(passwords[0].as_str(), kdf_memory_cost, true);
            builder = builder.auth_mode(AuthMode::Hybrid {
                password: passwords[0].clone(),
                certificate: cert,
            });
        }
        (Some(cert), 0, 0, None) => {
            info!("Certificate-only mode: archive will be decryptable only with the private key");
            builder = builder.certificate(cert);
        }
        (None, 1, 1, None) => {
            emit_anyofn_weakest_link_warnings(passwords[0].as_str(), kdf_memory_cost, false);
            builder = builder.auth_mode(AuthMode::HybridKemWithPassword {
                password: passwords[0].clone(),
                certificate: hybrid_certificates[0].clone(),
            });
        }
        (None, 1, 0, None) => {
            builder = builder.hybrid_certificate(hybrid_certificates[0].clone());
        }
        (None, 0, 1, None) => {
            builder = builder.password(passwords[0].as_str());
        }
        (None, 0, n, Some(_)) if n >= 1 => {
            builder = builder.password(passwords[0].as_str());
            for pw in &passwords[1..] {
                builder = builder.add_password(pw.as_str());
            }
        }
        (None, n, 0, Some(_)) if n >= 1 => {
            builder = builder.hybrid_certificate(hybrid_certificates[0].clone());
            for cert in &hybrid_certificates[1..] {
                builder = builder.add_hybrid_certificate(cert.clone());
            }
        }
        (None, h, p, Some(t)) if h >= 1 && p >= 1 => {
            if p >= t {
                warn!(
                    "Mixed threshold has {} password share(s) for threshold {}; passwords alone can \
                     satisfy the threshold and bypass the hybrid certificate. Keep password count < threshold \
                     (recommended: 1 hybrid certificate + 1 password with --threshold 2 --shares 2) to enforce \
                     post-quantum asymmetric + password two-factor protection.",
                    p, t
                );
            }
            builder = builder.auth_mode(AuthMode::HybridKemWithPassword {
                password: passwords[0].clone(),
                certificate: hybrid_certificates[0].clone(),
            });
            for pw in &passwords[1..] {
                builder = builder.add_password(pw.as_str());
            }
            for cert in &hybrid_certificates[1..] {
                builder = builder.add_hybrid_certificate(cert.clone());
            }
        }
        _ => anyhow::bail!("{invalid_combo_msg}"),
    }

    Ok(builder)
}

/// Parse erasure config from string format "data:parity" (e.g., "4:2")
fn parse_erasure_config(s: &str) -> Result<ErasureCodeConfig> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 2 {
        anyhow::bail!("Invalid erasure format. Expected 'data:parity' (e.g., '4:2')");
    }

    let data_shards: u8 = parts[0]
        .parse()
        .context("Invalid data shards value. Must be a number 1-255")?;
    let parity_shards: u8 = parts[1]
        .parse()
        .context("Invalid parity shards value. Must be a number 1-255")?;

    if data_shards == 0 {
        anyhow::bail!("Data shards must be at least 1");
    }
    if parity_shards == 0 {
        anyhow::bail!("Parity shards must be at least 1");
    }
    if data_shards as usize + parity_shards as usize > 255 {
        anyhow::bail!("Total shards (data + parity) must not exceed 255");
    }

    Ok(ErasureCodeConfig {
        data_shards,
        parity_shards,
    })
}

struct ConfigOverrides<'a> {
    compression_level: Option<i32>,
    no_compression: bool,
    erasure: Option<&'a str>,
    cdc_min: Option<usize>,
    cdc_avg: Option<usize>,
    cdc_max: Option<usize>,
    packing_k: Option<usize>,
    flush_threshold: Option<usize>,
    block_target_size: Option<usize>,
}

fn apply_config_overrides(
    config: &mut ArchiveConfig,
    overrides: ConfigOverrides<'_>,
) -> Result<()> {
    if overrides.no_compression {
        config.compression.algorithm = CompressionAlgorithm::None;
        config.compression.level = 0;
        info!("Compression: disabled (Store mode)");
    } else if let Some(level) = overrides.compression_level {
        if !(0..=22).contains(&level) {
            anyhow::bail!("Compression level must be between 0 and 22");
        }
        if level == 0 {
            config.compression.algorithm = CompressionAlgorithm::None;
            config.compression.level = 0;
            info!("Compression: disabled (Store mode)");
        } else {
            match config.compression.algorithm {
                CompressionAlgorithm::None => {
                    config.compression.algorithm = CompressionAlgorithm::Zstd;
                }
                CompressionAlgorithm::LZ4 => {
                    anyhow::bail!(
                        "--level cannot be used with LZ4 compression (LZ4 does not support compression levels)"
                    );
                }
                CompressionAlgorithm::Zstd => {}
            }
            config.compression.level = level;
        }
    }

    if let Some(erasure_str) = overrides.erasure {
        if erasure_str.eq_ignore_ascii_case("none") {
            config.erasure = None;
            info!("Erasure coding: disabled by CLI");
        } else {
            config.erasure = Some(parse_erasure_config(erasure_str)?);
        }
    }

    if let Some(val) = overrides.cdc_min {
        config.chunking.min_size = val;
    }
    if let Some(val) = overrides.cdc_avg {
        config.chunking.avg_size = val;
    }
    if let Some(val) = overrides.cdc_max {
        config.chunking.max_size = val;
    }
    if let Some(val) = overrides.packing_k {
        config.packing.k_factor = val;
    }
    if let Some(val) = overrides.flush_threshold {
        config.packing.flush_threshold = val;
    }
    if let Some(val) = overrides.block_target_size {
        config.block.target_size = val;
    }

    let min_size = config.chunking.min_size;
    let avg_size = config.chunking.avg_size;
    let max_size = config.chunking.max_size;
    if min_size == 0 || avg_size == 0 || max_size == 0 {
        anyhow::bail!("CDC sizes must be > 0");
    }
    if min_size > avg_size || avg_size > max_size {
        anyhow::bail!(
            "CDC sizes must satisfy min <= avg <= max (got {}, {}, {})",
            min_size,
            avg_size,
            max_size
        );
    }
    if config.block.target_size == 0 {
        anyhow::bail!("Block target size must be > 0");
    }
    if config.packing.k_factor == 0 {
        anyhow::bail!("Packing k-factor must be >= 1");
    }
    if config.packing.k_factor > era_common::MAX_PACKING_K_FACTOR {
        anyhow::bail!(
            "Packing k-factor must be <= {} (got {})",
            era_common::MAX_PACKING_K_FACTOR,
            config.packing.k_factor
        );
    }
    if config.packing.flush_threshold == 0 || config.packing.flush_threshold > 100 {
        anyhow::bail!(
            "Packing flush threshold must be between 1 and 100 (got {})",
            config.packing.flush_threshold
        );
    }

    Ok(())
}

fn apply_writer_overrides(
    mut builder: era_engine::ArchiveWriterBuilder,
    max_volume_size: Option<u64>,
    block_target_size: Option<usize>,
) -> era_engine::ArchiveWriterBuilder {
    if let Some(size) = max_volume_size {
        builder = builder.max_volume_size(size);
    }
    if let Some(size) = block_target_size {
        builder = builder.target_block_size(size);
    }
    builder
}

/// Parameters for creating a new ERA archive
pub struct CreateArgs<'a> {
    pub inputs: &'a [std::path::PathBuf],
    pub output: &'a Path,
    pub config_path: Option<&'a Path>,
    pub certificate_path: Option<&'a Path>,
    pub hybrid_certificate_paths: &'a [PathBuf],
    pub passwords: &'a [Zeroizing<String>],
    pub threshold: Option<usize>,
    pub shares: Option<usize>,
    pub compression_level: Option<i32>,
    pub no_compression: bool,
    pub erasure: Option<&'a str>,
    pub volume_count: Option<usize>,
    pub max_volume_size: Option<u64>,
    pub cdc_min: Option<usize>,
    pub cdc_avg: Option<usize>,
    pub cdc_max: Option<usize>,
    pub packing_k: Option<usize>,
    pub flush_threshold: Option<usize>,
    pub block_target_size: Option<usize>,
    pub compact: bool,
    /// Skip symbolic links found while walking directories instead of failing.
    pub skip_symlinks: bool,
    /// Replace an existing archive at `output` instead of refusing.
    pub force: bool,
}

fn validate_and_register_create_entry(
    disk_path: PathBuf,
    stored_path: PathBuf,
    seen_stored_paths: &mut std::collections::HashMap<PathBuf, PathBuf>,
    files_to_process: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<()> {
    if stored_path.is_absolute()
        || stored_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        anyhow::bail!(
            "Invalid input path '{}': archive entry path '{}' must be relative and must not contain '..'",
            disk_path.display(),
            stored_path.display()
        );
    }

    let normalized_key: PathBuf = stored_path
        .components()
        .filter(|c| !matches!(c, std::path::Component::CurDir))
        .collect();
    if normalized_key.as_os_str().is_empty() {
        anyhow::bail!(
            "Invalid input path '{}': resolved archive entry path is empty",
            disk_path.display()
        );
    }

    if let Some(existing) = seen_stored_paths.get(&normalized_key) {
        anyhow::bail!(
            "Duplicate archive entry path '{}' from '{}' conflicts with '{}'",
            normalized_key.display(),
            disk_path.display(),
            existing.display()
        );
    }

    seen_stored_paths.insert(normalized_key, disk_path.clone());
    files_to_process.push((disk_path, stored_path));
    Ok(())
}

/// Files collected from the CLI inputs, plus entries the archive format cannot
/// currently represent (empty directories).
struct CollectedCreateInputs {
    files: Vec<(PathBuf, PathBuf)>,
    skipped_empty_dirs: Vec<PathBuf>,
    skipped_symlinks: Vec<PathBuf>,
}

fn dir_map_key(path: &Path) -> PathBuf {
    path.components().collect()
}

fn is_excluded_regular_file(
    disk_path: &Path,
    excluded_paths: &std::collections::HashSet<PathBuf>,
    parent_cache: &mut std::collections::HashMap<PathBuf, Option<PathBuf>>,
) -> bool {
    if excluded_paths.is_empty() {
        return false;
    }
    let Some(file_name) = disk_path.file_name() else {
        return false;
    };
    let parent = disk_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canonical_parent = parent_cache
        .entry(parent.to_path_buf())
        .or_insert_with(|| parent.canonicalize().ok());
    canonical_parent
        .as_ref()
        .is_some_and(|dir| excluded_paths.contains(&dir.join(file_name)))
}

/// Collect the files to archive from the CLI inputs.
///
/// Input collection must never silently drop data: traversal errors (unreadable
/// subtrees, path-length errors, ...) and unarchivable entries (symlinks, special
/// files) are hard errors that carry the offending path, while empty directories
/// and (with the explicit opt-in policy) symlinks are tracked so the caller can
/// report them as skipped.
fn collect_create_inputs(
    inputs: &[PathBuf],
    excluded_paths: &std::collections::HashSet<PathBuf>,
    skip_symlinks: bool,
) -> Result<CollectedCreateInputs> {
    let mut files_to_process = Vec::new();
    let mut skipped_empty_dirs = Vec::new();
    let mut skipped_symlinks = Vec::new();
    let mut seen_stored_paths = std::collections::HashMap::new();
    let mut canonical_parent_cache = std::collections::HashMap::new();

    for input in inputs {
        let path = input.as_path();
        // Explicit inputs keep their historical semantics: metadata() follows a
        // symlink named on the command line (that is the user's stated intent).
        // Symlink entries encountered while walking a directory are rejected
        // below, because skipping them would silently omit data.
        let metadata = std::fs::metadata(path).with_context(|| {
            format!(
                "Input path is inaccessible or does not exist: {}",
                path.display()
            )
        })?;
        let input_type = metadata.file_type();

        if input_type.is_dir() {
            let base = path.parent().unwrap_or(path);
            let mut visited_dirs: Vec<(PathBuf, PathBuf)> = Vec::new();
            let mut non_empty_dirs: std::collections::HashSet<PathBuf> =
                std::collections::HashSet::new();

            for entry in walkdir::WalkDir::new(path) {
                // walkdir errors (permission denied, I/O errors, ...) must not be
                // swallowed: dropping them silently loses whole subtrees from the
                // backup while still reporting success.
                let entry = entry.map_err(|err| {
                    let culprit = err
                        .path()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| path.display().to_string());
                    anyhow::anyhow!(
                        "Failed to traverse input directory '{}': {} (at '{}')",
                        path.display(),
                        err,
                        culprit
                    )
                })?;
                if entry.depth() > 0 {
                    if let Some(parent) = entry.path().parent() {
                        non_empty_dirs.insert(dir_map_key(parent));
                    }
                }
                let entry_type = entry.file_type();
                // An explicitly named symlink to a directory is followed by walkdir
                // (root links are followed by default) and its entries are archived
                // under the link name; treat the root entry as the directory it
                // resolves to instead of rejecting it.
                if entry.depth() == 0 && entry_type.is_symlink() {
                    visited_dirs.push((dir_map_key(entry.path()), entry.path().to_path_buf()));
                    continue;
                }
                if entry_type.is_symlink() {
                    // Default policy stays fail-closed (data must not be dropped
                    // silently). --skip-symlinks is the explicit opt-in that turns
                    // this into a counted, reported skip.
                    if skip_symlinks {
                        skipped_symlinks.push(entry.path().to_path_buf());
                        continue;
                    }
                    anyhow::bail!(
                        "Refusing to archive symbolic link '{}': symlinks are not supported; pass --skip-symlinks to skip them (with a warning) or remove the link and re-run",
                        entry.path().display()
                    );
                }
                if entry_type.is_file() {
                    let disk_path = entry.path().to_path_buf();
                    if is_excluded_regular_file(
                        &disk_path,
                        excluded_paths,
                        &mut canonical_parent_cache,
                    ) {
                        info!("Skipping archive output file: {}", disk_path.display());
                        continue;
                    }
                    let stored_path = entry
                        .path()
                        .strip_prefix(base)
                        .unwrap_or(entry.path())
                        .to_path_buf();
                    validate_and_register_create_entry(
                        disk_path,
                        stored_path,
                        &mut seen_stored_paths,
                        &mut files_to_process,
                    )?;
                } else if entry_type.is_dir() {
                    visited_dirs.push((dir_map_key(entry.path()), entry.path().to_path_buf()));
                } else {
                    anyhow::bail!(
                        "Refusing to archive '{}': unsupported file type (not a regular file or directory)",
                        entry.path().display()
                    );
                }
            }

            for (key, dir_path) in visited_dirs {
                if !non_empty_dirs.contains(&key) {
                    skipped_empty_dirs.push(dir_path);
                }
            }
        } else if input_type.is_file() {
            if !excluded_paths.is_empty() {
                if let Ok(canonical) = path.canonicalize() {
                    if excluded_paths.contains(&canonical) {
                        info!("Skipping archive output file: {}", path.display());
                        continue;
                    }
                }
            }
            let stored_path = path.file_name().map(PathBuf::from).ok_or_else(|| {
                anyhow::anyhow!("Input file path has no valid file name: {}", path.display())
            })?;
            // Resolve an explicitly named CLI file symlink once to its target regular file so
            // engine/ingest `O_NOFOLLOW` leaf opens succeed while keeping `stored_path` as the link name.
            let disk_path = if std::fs::symlink_metadata(path)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                path.canonicalize().with_context(|| {
                    format!("Failed to resolve symlink input '{}'", path.display())
                })?
            } else {
                path.to_path_buf()
            };
            validate_and_register_create_entry(
                disk_path,
                stored_path,
                &mut seen_stored_paths,
                &mut files_to_process,
            )?;
        } else {
            anyhow::bail!(
                "Refusing to archive '{}': unsupported input file type (not a regular file or directory)",
                path.display()
            );
        }
    }

    Ok(CollectedCreateInputs {
        files: files_to_process,
        skipped_empty_dirs,
        skipped_symlinks,
    })
}

async fn cleanup_failed_create_outputs(
    staging_base: Option<PathBuf>,
    output: &Path,
    resolved_volume_count: Option<usize>,
    preexisting_volumes: std::collections::HashSet<PathBuf>,
) {
    if let Some(staged) = staging_base {
        let _ =
            tokio::task::spawn_blocking(move || era_engine::cleanup_staged_archive_files(&staged))
                .await;
    } else {
        let output_owned = output.to_path_buf();
        let _ = tokio::task::spawn_blocking(move || {
            cleanup_created_volume_files(
                &output_owned,
                resolved_volume_count,
                &preexisting_volumes,
            );
        })
        .await;
    }
}

fn cleanup_created_volume_files(
    output: &Path,
    expected_volumes: Option<usize>,
    preexisting_volumes: &std::collections::HashSet<PathBuf>,
) {
    for vol_path in era_engine::collect_archive_volume_paths(output, expected_volumes) {
        if !preexisting_volumes.contains(&vol_path) {
            if let Err(err) = std::fs::remove_file(&vol_path) {
                if err.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(
                        "Failed to clean up newly created volume file {}: {}",
                        vol_path.display(),
                        err
                    );
                }
            }
        }
    }
}

/// Create a new ERA archive
pub async fn create(args: CreateArgs<'_>) -> Result<()> {
    let CreateArgs {
        inputs,
        output,
        config_path,
        certificate_path,
        hybrid_certificate_paths,
        passwords,
        threshold,
        shares,
        compression_level,
        no_compression,
        erasure,
        volume_count,
        max_volume_size,
        cdc_min,
        cdc_avg,
        cdc_max,
        packing_k,
        flush_threshold,
        block_target_size,
        compact,
        skip_symlinks,
        force,
    } = args;

    // SECURITY: an empty password would silently create an unprotected archive
    // (e.g. an unset $PASSWORD in a script). The engine tolerates it for tests,
    // the CLI must not.
    if passwords.iter().any(|password| password.is_empty()) {
        anyhow::bail!("Password must not be empty");
    }

    let mut config = if let Some(path) = config_path {
        info!("Loading configuration from: {}", path.display());
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read config file: {}", path.display()))?;
        toml::from_str(&content)
            .with_context(|| format!("Failed to parse config file: {}", path.display()))?
    } else if compact {
        info!("Using compact preset (Zstd-19, 16MB blocks, k=32)");
        ArchiveConfig::compact_preset()
    } else {
        ArchiveConfig {
            erasure: Some(ErasureCodeConfig {
                data_shards: 4,
                parity_shards: 2,
            }),
            distribution: MatrixDistributionConfig {
                strategy: MatrixDistributionStrategy::RotatingOffset,
                ..Default::default()
            },
            ..Default::default()
        }
    };

    apply_config_overrides(
        &mut config,
        ConfigOverrides {
            compression_level,
            no_compression,
            erasure,
            cdc_min,
            cdc_avg,
            cdc_max,
            packing_k,
            flush_threshold,
            block_target_size,
        },
    )?;

    config.distribution.strategy = MatrixDistributionStrategy::RotatingOffset;
    config.validate().context("Invalid archive configuration")?;
    era_engine::validate_max_volume_size(max_volume_size.unwrap_or(config.volume.max_size))?;

    validate_cert_and_threshold_flags(
        certificate_path,
        hybrid_certificate_paths,
        threshold,
        shares,
    )?;

    if threshold.is_none() && passwords.len() > 1 {
        anyhow::bail!("Multiple --password values require --threshold and --shares");
    }
    if threshold.is_none() && hybrid_certificate_paths.len() > 1 {
        anyhow::bail!("Multiple --hybrid-certificate values require --threshold and --shares");
    }
    if threshold.is_some() {
        check_threshold_duplicates(passwords, &[])?;
        if !passwords.is_empty()
            || certificate_path.is_some()
            || !hybrid_certificate_paths.is_empty()
        {
            validate_threshold_args(
                threshold,
                shares,
                passwords.len(),
                hybrid_certificate_paths.len(),
                certificate_path.is_some(),
            )?;
        }
    }

    // Load certificates
    let certificate = if let Some(path) = certificate_path {
        warn!(
            "Legacy X25519 --certificate provides classical security only (vulnerable to Harvest-Now-Decrypt-Later; prefer --hybrid-certificate for post-quantum ML-KEM-768 protection)."
        );
        info!("Loading certificate: {}", path.display());
        let cert = era_crypto::load_public_key_from_pem(path)
            .map_err(|e| anyhow::anyhow!("Failed to load certificate: {}", e))?;
        info!("✓ Certificate loaded successfully");
        Some(cert)
    } else {
        None
    };

    let hybrid_certificates = load_hybrid_certificates(hybrid_certificate_paths)?;

    let passwords: Vec<Zeroizing<String>> =
        if passwords.is_empty() && certificate.is_none() && hybrid_certificates.is_empty() {
            get_passwords_with_confirmation(passwords, shares)?
        } else {
            passwords.to_vec()
        };

    validate_threshold_args(
        threshold,
        shares,
        passwords.len(),
        hybrid_certificates.len(),
        certificate.is_some(),
    )?;
    if threshold.is_some() {
        check_threshold_duplicates(&passwords, &hybrid_certificates)?;
    }

    // Handle Volume Count Override for Matrix
    let resolved_volume_count = if let Some(ec) = &config.erasure {
        info!(
            "Erasure coding:   {}:{} ({}% overhead, can recover {} lost shards/block)",
            ec.data_shards,
            ec.parity_shards,
            (ec.parity_shards as f64 / ec.data_shards as f64 * 100.0) as u32,
            ec.parity_shards
        );

        if config.distribution.strategy == MatrixDistributionStrategy::RotatingOffset {
            Some(volume_count.unwrap_or((ec.data_shards + ec.parity_shards) as usize))
        } else {
            volume_count
        }
    } else {
        volume_count
    };

    let raw_volume_paths = collect_raw_archive_volume_paths(output, resolved_volume_count);
    for vol_path in &raw_volume_paths {
        validate_existing_volume_target(vol_path, "archive output")?;
    }
    let excluded_paths = era_engine::collect_archive_volume_paths(output, resolved_volume_count);
    for vol_path in &excluded_paths {
        validate_existing_volume_target(vol_path, "archive output")?;
    }
    let preexisting_volumes: std::collections::HashSet<PathBuf> = excluded_paths
        .iter()
        .filter(|p| std::fs::symlink_metadata(p).is_ok())
        .cloned()
        .collect();
    let raw_preexisting_count = raw_volume_paths
        .iter()
        .filter(|p| std::fs::symlink_metadata(p).is_ok())
        .count();
    let has_preexisting = !preexisting_volumes.is_empty() || raw_preexisting_count > 0;
    // DATA SAFETY: create refuses to overwrite existing archives by default;
    // --force stages into same-directory temp volumes and commits atomically.
    if has_preexisting && !force {
        let existing_count = preexisting_volumes.len().max(raw_preexisting_count);
        anyhow::bail!(
            "Archive output already exists ({} volume file(s) for {}); refusing to overwrite it. Use --force to replace it or choose a different --output.",
            existing_count,
            output.display()
        );
    }
    let collected_inputs = collect_create_inputs(inputs, &excluded_paths, skip_symlinks)?;
    if !collected_inputs.skipped_symlinks.is_empty() {
        let count = collected_inputs.skipped_symlinks.len();
        warn!(
            "Skipped {} symbolic link{}: the archive format stores regular files only (--skip-symlinks).",
            count,
            if count == 1 { "" } else { "s" }
        );
        for link in &collected_inputs.skipped_symlinks {
            warn!("  - {}", link.display());
        }
    }
    if !collected_inputs.skipped_empty_dirs.is_empty() {
        let count = collected_inputs.skipped_empty_dirs.len();
        warn!(
            "Skipped {} empty director{}: the archive format stores files only, so empty directories cannot be preserved.",
            count,
            if count == 1 { "y" } else { "ies" }
        );
        for dir in &collected_inputs.skipped_empty_dirs {
            warn!("  - {}", dir.display());
        }
    }
    let files_to_process = collected_inputs.files;

    let staging_base = if has_preexisting {
        let output_owned = output.to_path_buf();
        let staged = tokio::task::spawn_blocking(move || {
            era_engine::make_staged_archive_path(&output_owned, "create")
        })
        .await
        .context("Failed to spawn staging path task")?
        .context("Failed to allocate staging archive path")?;
        Some(staged)
    } else {
        None
    };
    let write_target = staging_base.as_deref().unwrap_or(output);

    let builder = ArchiveWriter::builder(write_target).config(config.clone());
    let builder = apply_writer_overrides(builder, max_volume_size, block_target_size);

    let mut builder = match configure_builder_auth(
        builder,
        certificate,
        &hybrid_certificates,
        &passwords,
        threshold,
        config.encryption.kdf_memory_cost,
        "Invalid auth combination. Supported: password-only, cert-only, hybrid-cert-only, cert+password, hybrid-cert+password, threshold passwords, threshold hybrid certs, or mixed threshold (hybrid certs + passwords).",
    ) {
        Ok(b) => b,
        Err(err) => {
            cleanup_failed_create_outputs(
                staging_base,
                output,
                resolved_volume_count,
                preexisting_volumes,
            )
            .await;
            return Err(err);
        }
    };

    if let Some(v) = resolved_volume_count {
        builder = builder.volume_count(v);
    }

    let mut writer = match builder.build().await {
        Ok(w) => w,
        Err(e) => {
            cleanup_failed_create_outputs(
                staging_base,
                output,
                resolved_volume_count,
                preexisting_volumes,
            )
            .await;
            return Err(anyhow::anyhow!("Failed to create archive: {}", e));
        }
    };

    info!("Creating archive: {}", output.display());

    let start_time = Instant::now();

    let pb = progress::progress_bar(files_to_process.len() as u64);
    pb.set_style(
        ProgressStyle::default_bar()
            .template(
                "{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} {msg} (ETA: {eta})"
            )?
            .progress_chars("█▓▒░-"),
    );

    let write_files_result: Result<()> = async {
        for (disk_path, stored_path) in files_to_process {
            pb.set_message(format!("{}", disk_path.display()));
            writer
                .add_file_with_path(&disk_path, &stored_path)
                .await
                .with_context(|| format!("Failed to add file: {}", disk_path.display()))?;
            pb.inc(1);
        }

        pb.finish_with_message(format!(
            "✓ Packing complete in {}",
            HumanDuration(start_time.elapsed())
        ));
        Ok(())
    }
    .await;

    if let Err(err) = write_files_result {
        drop(writer);
        cleanup_failed_create_outputs(
            staging_base,
            output,
            resolved_volume_count,
            preexisting_volumes,
        )
        .await;
        return Err(err);
    }

    let stats = match writer
        .finalize()
        .await
        .context("Failed to finalize archive")
    {
        Ok(stats) => stats,
        Err(err) => {
            cleanup_failed_create_outputs(
                staging_base,
                output,
                resolved_volume_count,
                preexisting_volumes,
            )
            .await;
            return Err(err);
        }
    };

    if let Some(staged) = staging_base {
        let output_owned = output.to_path_buf();
        let preexisting_owned = preexisting_volumes;
        tokio::task::spawn_blocking(move || {
            era_engine::commit_staged_archive_volumes(&staged, &output_owned, &preexisting_owned)
        })
        .await
        .context("Failed to join atomic archive commit task")?
        .context("Failed to atomically replace existing archive volumes")?;
    }

    info!("");
    info!("Archive created successfully!");
    info!("  Archive ID: {}", stats.archive_id);
    info!("  Files:      {}", stats.total_files);
    info!("  Total size: {}", HumanBytes(stats.total_size));
    info!("  Blocks:     {}", stats.blocks_written);

    Ok(())
}

/// Extract files from an ERA archive
pub async fn extract(
    input: &Path,
    output: &Path,
    passwords: &[Zeroizing<String>],
    key_paths: &[PathBuf],
    key_passphrase: Option<&Zeroizing<String>>,
    force: bool,
    max_output_bytes: Option<u64>,
) -> Result<()> {
    info!("Opening archive: {}", input.display());

    let providers = build_auth_providers(passwords, key_paths, key_passphrase)?;
    let mut reader = ArchiveReader::open_with_providers(input, providers)
        .await
        .context("Failed to open archive")?;

    // Default stays None (no global cap; per-block/per-file bomb guards still
    // apply). --max-output-bytes is the explicit opt-in for untrusted archives.
    let options = ExtractOptions::new(output)
        .overwrite(force)
        .max_total_output_bytes(max_output_bytes);

    info!("Extracting to: {}", output.display());

    let start_time = Instant::now();
    let stats = reader
        .extract_all(&options)
        .await
        .context("Failed to extract archive")?;

    info!("");
    info!(
        "✓ Extraction complete in {}!",
        HumanDuration(start_time.elapsed())
    );
    info!("  Extracted: {} files", stats.extracted);
    info!("  Skipped:   {} files", stats.skipped);
    info!("  Written:   {}", HumanBytes(stats.bytes_written));

    Ok(())
}

/// Open an archive with the provided credentials.
async fn open_archive(
    archive: &Path,
    passwords: &[Zeroizing<String>],
    key_paths: &[PathBuf],
    key_passphrase: Option<&Zeroizing<String>>,
) -> Result<ArchiveReader> {
    let providers = build_auth_providers(passwords, key_paths, key_passphrase)?;
    ArchiveReader::open_with_providers(archive, providers)
        .await
        .context("Failed to open archive")
}

/// Open an archive for checkpoint discard, allowing an unfinalized checkpoint-only volume.
async fn open_archive_for_checkpoint_recovery(
    archive: &Path,
    passwords: &[Zeroizing<String>],
    key_paths: &[PathBuf],
    key_passphrase: Option<&Zeroizing<String>>,
) -> Result<ArchiveReader> {
    let providers = build_auth_providers(passwords, key_paths, key_passphrase)?;
    ArchiveReader::open_for_checkpoint_recovery_with_providers(archive, providers)
        .await
        .context("Failed to open archive for checkpoint recovery")
}

/// List contents of an ERA archive
pub async fn list(
    archive: &Path,
    passwords: &[Zeroizing<String>],
    key_paths: &[PathBuf],
    key_passphrase: Option<&Zeroizing<String>>,
    long_format: bool,
) -> Result<()> {
    let mut reader = open_archive(archive, passwords, key_paths, key_passphrase).await?;

    let files = reader
        .list_files()
        .await
        .context("Failed to read catalog")?;

    if long_format {
        info!("{:<12} {:<20} PATH", "SIZE", "CHUNK_ID");
        info!("{}", "-".repeat(60));
        for entry in &files {
            let hash_str = entry
                .chunks
                .first()
                .map(|c| format!("{:.16}", c.hash))
                .unwrap_or_else(|| "-".to_string());
            info!(
                "{:<12} {:<20} {}",
                HumanBytes(entry.size),
                hash_str,
                entry.path.display()
            );
        }
    } else {
        for entry in &files {
            info!("{}", entry.path.display());
        }
    }

    info!("");
    info!(
        "Total: {} files ({} total)",
        files.len(),
        HumanBytes(files.iter().map(|e| e.size).sum())
    );

    Ok(())
}

struct AccessControlSummary {
    policy_summary: String,
    total_recipients: usize,
    recipient_summary: String,
    hybrid_count: usize,
    password_count: usize,
    legacy_x25519_count: usize,
}

fn format_access_control_summary(
    recipients: &[era_engine::RecipientSlot],
    access_policy: era_engine::AccessPolicy,
) -> AccessControlSummary {
    let mut hybrid_count = 0usize;
    let mut password_count = 0usize;
    let mut legacy_x25519_count = 0usize;
    let mut fido2_count = 0usize;
    let mut other_count = 0usize;
    for slot in recipients {
        match slot.r_type() {
            era_engine::RecipientType::HybridKem => hybrid_count += 1,
            era_engine::RecipientType::Argon2idPassword => password_count += 1,
            era_engine::RecipientType::X25519PubKey => legacy_x25519_count += 1,
            era_engine::RecipientType::Fido2Hmac => fido2_count += 1,
            _ => other_count += 1,
        }
    }
    let total_recipients = recipients.len();
    let policy_summary = match access_policy {
        era_engine::AccessPolicy::AnyOfN => {
            "AnyOfN (OR — any single credential unlocks Master Key)".to_string()
        }
        era_engine::AccessPolicy::Threshold(t) => {
            format!("Threshold ({}-of-{})", t, total_recipients)
        }
        _ => "Unknown (unsupported policy)".to_string(),
    };
    let mut recipient_parts = vec![
        format!("HybridKem: {}", hybrid_count),
        format!("Argon2idPassword: {}", password_count),
        format!("X25519PubKey: {}", legacy_x25519_count),
    ];
    if fido2_count > 0 {
        recipient_parts.push(format!("Fido2Hmac: {}", fido2_count));
    }
    if other_count > 0 {
        recipient_parts.push(format!("Other: {}", other_count));
    }
    AccessControlSummary {
        policy_summary,
        total_recipients,
        recipient_summary: recipient_parts.join(", "),
        hybrid_count,
        password_count,
        legacy_x25519_count,
    }
}

/// Show information about an ERA archive
pub async fn info(
    archive: &Path,
    passwords: &[Zeroizing<String>],
    key_paths: &[PathBuf],
    key_passphrase: Option<&Zeroizing<String>>,
) -> Result<()> {
    let mut reader = open_archive(archive, passwords, key_paths, key_passphrase).await?;

    let header = reader.header().clone();
    let catalog = reader
        .load_catalog()
        .await
        .context("Failed to load catalog")?;

    // ERA version is encoded in magic bytes: magic[3] = major, magic[4] = minor
    let era_version_major = header.magic()[3];
    let era_version_minor = header.magic()[4];

    info!("ERA Archive Information");
    info!("=======================");
    info!("");
    info!("Archive ID:      {}", header.archive_id());
    info!("Volume ID:       {}", header.volume_id());
    info!("Volume Sequence: {}", header.volume_sequence());
    info!(
        "ERA Version:     {}.{}",
        era_version_major, era_version_minor
    );
    info!("");
    info!("Configuration:");
    info!(
        "  Max Volume Size:    {}",
        HumanBytes(header.config().volume.max_size)
    );
    info!(
        "  Compression Level:  {}",
        header.config().compression.level
    );
    info!(
        "  KDF Memory Cost:    {} KB",
        header.config().encryption.kdf_memory_cost
    );
    info!(
        "  KDF Time Cost:      {}",
        header.config().encryption.kdf_time_cost
    );
    let summary = format_access_control_summary(header.recipients(), header.access_policy());

    info!("");
    info!("Access Control:");
    info!("  Access Policy: {}", summary.policy_summary);
    info!(
        "  Recipients:    {} total ({})",
        summary.total_recipients, summary.recipient_summary
    );
    info!("");
    info!("Contents:");
    info!("  Total Files:  {}", catalog.file_count);
    info!("  Total Size:   {}", HumanBytes(catalog.total_size));

    if summary.legacy_x25519_count > 0 {
        warn!(
            "Archive contains {} legacy X25519PubKey recipient slot(s) without post-quantum protection; \
             consider migrating via `era repack --hybrid-certificate ...`.",
            summary.legacy_x25519_count
        );
    }
    if matches!(header.access_policy(), era_engine::AccessPolicy::AnyOfN)
        && summary.total_recipients > 1
    {
        warn!(
            "Archive uses AnyOfN with {} recipients (weakest-link: any single slot unlocks Master Key). \
             Consider migrating with `era repack` to Threshold (keeping password slots < threshold).",
            summary.total_recipients
        );
    }
    if let era_engine::AccessPolicy::Threshold(t) = header.access_policy() {
        if summary.hybrid_count > 0 && (summary.password_count as u32) >= t {
            warn!(
                "Mixed threshold archive has {} Argon2idPassword slot(s) >= threshold {}; passwords alone \
                 can unlock the archive and bypass the HybridKem slot.",
                summary.password_count, t
            );
        }
    }

    Ok(())
}

/// Verify integrity of an ERA archive
pub async fn verify(
    archive: &Path,
    passwords: &[Zeroizing<String>],
    key_paths: &[PathBuf],
    key_passphrase: Option<&Zeroizing<String>>,
    verbose: bool,
) -> Result<()> {
    info!("Verifying archive: {}", archive.display());
    info!("");

    let mut reader = open_archive(archive, passwords, key_paths, key_passphrase).await?;

    let start_time = Instant::now();
    let pb = progress::spinner();
    pb.set_style(
        ProgressStyle::default_spinner().template("{spinner:.green} [{elapsed_precise}] {msg}")?,
    );
    pb.set_message("Scanning blocks...");
    pb.enable_steady_tick(std::time::Duration::from_millis(100));

    let stats = reader.verify().await.context("Verification failed")?;

    pb.finish_and_clear();

    info!("Verification Results");
    info!("====================");
    info!("");
    info!("Blocks verified:    {}", stats.blocks_verified);
    info!("Blocks failed:      {}", stats.blocks_failed);
    info!("Files verified:     {}", stats.files_verified);
    info!("Files incomplete:   {}", stats.files_incomplete);
    info!("Bytes verified:     {}", HumanBytes(stats.bytes_verified));
    info!(
        "Time taken:         {}",
        HumanDuration(start_time.elapsed())
    );
    info!("");

    match &stats.archive_health {
        ArchiveHealthStatus::Healthy => {
            info!("✅ Archive integrity verified successfully!");
            Ok(())
        }
        ArchiveHealthStatus::Degraded {
            expected_volumes,
            found_volumes,
            missing_indices,
        } => {
            warn!("⚠️  Archive data is readable, but archive health is degraded.");
            if !missing_indices.is_empty() {
                warn!("Expected volumes:   {}", expected_volumes);
                warn!("Volumes found:      {}", found_volumes);
                warn!("Missing sequences:  {:?}", missing_indices);
            }
            if !stats.warnings.is_empty() {
                warn!("");
                warn!("Warnings:");
                for (i, warning) in stats.warnings.iter().enumerate() {
                    warn!("  {}. {}", i + 1, warning);
                }
            }
            // Degraded is caused either by genuinely missing volumes or by damaged
            // redundancy metadata (e.g. backup header in use, damaged primary
            // Catalog). Report the actual cause instead of always describing it as
            // "missing volumes".
            // The warning details have already been printed in the Warnings list
            // above; repeating them in the bail message duplicated every warning on
            // stderr (R2-VERIFY-01). The error carries only a summary here.
            if missing_indices.is_empty() {
                let detail = if stats.warnings.is_empty() {
                    "redundancy metadata is degraded".to_string()
                } else {
                    "the archive is not fully healthy (see the warnings listed above)".to_string()
                };
                anyhow::bail!(
                    "Archive verification degraded: all {} expected volume(s) are present, but {}",
                    expected_volumes,
                    detail
                )
            } else {
                anyhow::bail!(
                    "Archive verification degraded: missing volume files (expected volumes={}, found={}, missing sequences={:?})",
                    expected_volumes,
                    found_volumes,
                    missing_indices
                )
            }
        }
        ArchiveHealthStatus::Incomplete {
            expected_volumes,
            found_volumes,
            missing_indices,
            reason,
        } => {
            error!("❌ Archive integrity check FAILED!");
            if !missing_indices.is_empty() {
                error!("Expected volumes:   {}", expected_volumes);
                error!("Volumes found:      {}", found_volumes);
                error!("Missing sequences:  {:?}", missing_indices);
            }
            error!("Reason:             {}", reason);
            error!("Errors found:       {}", stats.errors.len());

            if verbose {
                error!("");
                error!("Error details:");
                for (i, error) in stats.errors.iter().enumerate() {
                    error!("  {}. {}", i + 1, error);
                }
            } else if !stats.errors.is_empty() {
                warn!("Use --verbose to see error details");
            }

            anyhow::bail!(
                "Archive verification incomplete: expected volumes={}, found={}, missing sequences={:?}; reason={}",
                expected_volumes,
                found_volumes,
                missing_indices,
                reason
            )
        }
    }
}

/// Repair a damaged or incomplete ERA archive
pub async fn repair(
    archive: &Path,
    passwords: &[Zeroizing<String>],
    key_paths: &[PathBuf],
    key_passphrase: Option<&Zeroizing<String>>,
    force: bool,
    verbose: bool,
) -> Result<RepairOutcome> {
    info!("Analyzing archive: {}", archive.display());
    info!("");

    let status = RecoveryManager::analyze(archive)
        .await
        .context("Failed to analyze archive")?;

    info!("Recovery Analysis");
    info!("=================");
    info!("");
    info!(
        "Checkpoint exists:  {}",
        if status.checkpoint_exists {
            "Yes"
        } else {
            "No"
        }
    );
    info!(
        "Archive exists:     {}",
        if status.archive_exists { "Yes" } else { "No" }
    );
    info!(
        "Recovery needed:    {}",
        if status.recovery_needed { "Yes" } else { "No" }
    );
    info!("Completed files:    {}", status.completed_files.len());
    info!(
        "In-progress file:   {}",
        status
            .in_progress_file
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "None".to_string())
    );
    info!("Chunks written:     {}", status.chunks_written);
    info!("Bytes written:      {}", status.bytes_written);
    info!("");

    if !status.checkpoint_exists && !status.archive_exists {
        // A missing path is an operator error (typo, unmounted backup disk), not a
        // successful "nothing to repair" outcome: surface it via a non-zero exit.
        anyhow::bail!(
            "Archive not found: {} (no archive file or recovery checkpoint exists)",
            archive.display()
        );
    }

    if !status.recovery_needed {
        if let Some(journal_path) =
            era_engine::recover_interrupted_finalize_for_archive(archive, force)
                .await
                .context("Failed to inspect interrupted Phase-2 finalize journal")?
        {
            if !force {
                info!(
                    "⚠️  Interrupted Phase-2 finalize journal detected: {}",
                    journal_path.display()
                );
                info!("Run with --force to roll back to the pre-append archive state.");
                return Ok(RepairOutcome::DryRunPending);
            }
            info!(
                "✅ Rolled back interrupted Phase-2 finalize journal: {}",
                journal_path.display()
            );
        }

        info!("Archive appears complete. Running verification...");
        info!("");

        let resolved_creds =
            ResolvedAuthCredentials::resolve(passwords, key_paths, key_passphrase)?;
        let mut reader =
            ArchiveReader::open_with_providers(archive, resolved_creds.build_providers())
                .await
                .context("Failed to open archive")?;

        let header = reader.header();
        if let Some(erasure_config) = header.config().erasure.as_ref() {
            info!(
                "Erasure coding:     Enabled ({}/{} data/parity shards)",
                erasure_config.data_shards, erasure_config.parity_shards
            );
            info!(
                "                    Can recover from up to {} shard losses per block",
                erasure_config.parity_shards
            );
            info!("");
        } else {
            info!("Erasure coding:     Disabled");
            info!("");
        }

        let verify_stats = reader.verify().await.context("Verification failed")?;

        // VerifyStats::needs_repair() is defined as !is_healthy(), so the old
        // "Healthy && needs_repair()" check was unsatisfiable dead code (R2-REPAIR-01).
        // A single exhaustive match is now the only place that interprets the
        // health status: the Healthy arm is the terminal success path, and the
        // Degraded/Incomplete arms feed the repair decision below.
        let (missing_volume_sequences, expected_vs_found) = match &verify_stats.archive_health {
            ArchiveHealthStatus::Healthy => {
                info!("✅ Archive is intact. No repair needed.");
                return Ok(RepairOutcome::Complete);
            }
            ArchiveHealthStatus::Degraded {
                expected_volumes,
                found_volumes,
                missing_indices,
            } => {
                info!("⚠️  Archive data is readable but archive health is degraded:");
                if !missing_indices.is_empty() {
                    info!("  Expected volumes:  {}", expected_volumes);
                    info!("  Volumes found:     {}", found_volumes);
                    info!("  Missing sequences: {:?}", missing_indices);
                }
                for warn in &verify_stats.warnings {
                    info!("  - {}", warn);
                }
                info!("");
                (
                    missing_indices.clone(),
                    Some((*expected_volumes, *found_volumes)),
                )
            }
            ArchiveHealthStatus::Incomplete {
                expected_volumes,
                found_volumes,
                missing_indices,
                reason,
            } => {
                info!("❌ Archive is incomplete:");
                if !missing_indices.is_empty() {
                    info!("  Expected volumes:  {}", expected_volumes);
                    info!("  Volumes found:     {}", found_volumes);
                    info!("  Missing sequences: {:?}", missing_indices);
                }
                info!("  Reason:            {}", reason);

                if verbose {
                    info!("");
                    info!("Errors found:");
                    for (i, error) in verify_stats.errors.iter().enumerate() {
                        info!("  {}. {}", i + 1, error);
                    }
                }

                info!("");
                (
                    missing_indices.clone(),
                    Some((*expected_volumes, *found_volumes)),
                )
            }
        };

        if !missing_volume_sequences.is_empty() {
            let (expected, found) = expected_vs_found.unwrap_or((0, 0));
            anyhow::bail!(
                "Archive is missing expected volume files: expected={}, found={}, missing sequences={:?}; current repair cannot recreate missing volume files",
                expected,
                found,
                missing_volume_sequences,
            );
        }

        let header = reader.header();
        let uses_erasure = header.config().erasure.is_some();
        if uses_erasure {
            info!("Attempting repair using Reed-Solomon erasure coding...");
        } else {
            info!("Attempting authenticated header/catalog repair...");
        }
        info!("");

        let repair_options = RepairOptions {
            create_backup: true,
            dry_run: !force,
            continue_on_error: true,
        };

        let providers = resolved_creds.build_providers();
        let repair_result =
            era_engine::repair_archive_with_providers(archive, providers, repair_options).await;

        match repair_result {
            Ok(repair_stats) => {
                info!("");
                info!("Repair Results:");
                info!("===============");
                info!("Blocks scanned:       {}", repair_stats.blocks_scanned);
                info!(
                    "Blocks with damage:   {}",
                    repair_stats.blocks_with_corruption
                );
                info!(
                    "Corrupted shards:     {}",
                    repair_stats.corrupted_shards_found
                );
                info!("Shards repaired:      {}", repair_stats.shards_repaired);
                info!(
                    "Unrecoverable blocks: {}",
                    repair_stats.unrecoverable_blocks
                );
                info!("");

                let repair_succeeded = if force {
                    repair_stats.fully_repaired()
                } else {
                    repair_stats.is_repairable()
                };
                if repair_succeeded {
                    if force {
                        info!("✅ Archive successfully repaired!");
                        return Ok(RepairOutcome::Complete);
                    } else {
                        info!("✅ Repair is possible. Run with --force to apply repairs.");
                        return Ok(RepairOutcome::DryRunPending);
                    }
                } else {
                    info!(
                        "⚠️  Partial repair: {} blocks could not be recovered.",
                        repair_stats.unrecoverable_blocks
                    );
                    if !repair_stats.errors.is_empty() && verbose {
                        info!("");
                        info!("Unrecoverable errors:");
                        for (i, err) in repair_stats.errors.iter().enumerate() {
                            info!("  {}. {}", i + 1, err);
                        }
                    }
                }
            }
            Err(e) => {
                if !uses_erasure {
                    if matches!(&e, EraError::ErasureError(_)) {
                        info!("Note: This archive was created without erasure coding.");
                        info!("Consider recreating with erasure coding for better protection:");
                        info!("  era create --erasure 4:2 <inputs> -o <output>.era");
                        info!("");
                        info!(
                            "Damaged blocks in archives without erasure coding cannot be repaired (even with --force); \
                             'era extract --force' only overwrites existing output files and does not bypass corruption."
                        );
                        anyhow::bail!(
                            "Archive has errors and was created without erasure coding; damaged blocks cannot be repaired."
                        );
                    }
                    info!("❌ Repair failed: {}", e);
                    info!("");
                    info!("Note: This archive was created without erasure coding.");
                    info!(
                        "Only authenticated headers and sibling catalogs can be restored without erasure coding; \
                         damaged data blocks cannot be repaired (even with --force)."
                    );
                    anyhow::bail!(
                        "Archive has unrecoverable errors and was created without erasure coding: {}",
                        e
                    );
                }
                info!("❌ Repair failed: {}", e);
                info!("");
                info!(
                    "Corrupted blocks cannot be repaired beyond available erasure parity \
                         (--force only authorizes applying valid EC repairs)."
                );
            }
        }
        anyhow::bail!("Archive has unrecoverable errors that could not be repaired.");
    }

    info!("Recovery checkpoint found from interrupted archive creation.");
    info!("");

    if !force {
        info!("To resume the interrupted creation, re-run the original 'era create' command.");
        info!("The archive writer will automatically detect and resume from the checkpoint.");
        info!("");
        info!("To discard the checkpoint and start fresh, use --force flag.");
        return Ok(RepairOutcome::DryRunPending);
    }

    info!("Discarding checkpoint due to --force flag...");

    let manager = RecoveryManager::new(archive)
        .await
        .context("Failed to load recovery state")?;

    // Open archive to load manifest (if finalized) for integrity validation before truncation.
    let reader =
        open_archive_for_checkpoint_recovery(archive, passwords, key_paths, key_passphrase).await?;

    if let Some(manifest) = reader.manifest() {
        manager
            .truncate_to_checkpoint_with_manifest(Some(manifest))
            .await
            .context("Failed to truncate archive with manifest validation")?;
    } else {
        manager
            .truncate_to_checkpoint()
            .await
            .context("Failed to truncate archive")?;
    }

    // Clear checkpoint footer pointer so subsequent opens default to StartFresh
    tokio::task::spawn_blocking(move || manager.cleanup())
        .await
        .context("Failed to join checkpoint cleanup task")?
        .context("Failed to clean up checkpoint")?;

    info!("✅ Checkpoint discarded. You can now create a new archive.");

    Ok(RepairOutcome::Complete)
}

/// Parameters for repacking an ERA archive with new settings
pub struct RepackArgs<'a> {
    pub input: &'a Path,
    pub output: &'a Path,
    pub passwords: &'a [Zeroizing<String>],
    pub key_paths: &'a [PathBuf],
    pub key_passphrase: Option<&'a Zeroizing<String>>,
    pub dest_password: &'a [Zeroizing<String>],
    pub certificate_path: Option<&'a Path>,
    pub hybrid_certificate_paths: &'a [PathBuf],
    pub threshold: Option<usize>,
    pub shares: Option<usize>,
    pub config_path: Option<&'a Path>,
    pub compact: bool,
    pub compression_level: Option<i32>,
    pub no_compression: bool,
    pub erasure: Option<&'a str>,
    pub max_volume_size: Option<u64>,
    pub cdc_min: Option<usize>,
    pub cdc_avg: Option<usize>,
    pub cdc_max: Option<usize>,
    pub packing_k: Option<usize>,
    pub flush_threshold: Option<usize>,
    pub block_target_size: Option<usize>,
    pub force: bool,
    pub max_output_bytes: Option<u64>,
}

fn configure_inherited_repack_auth(
    mut writer_builder: era_engine::ArchiveWriterBuilder,
    source_access_policy: era_engine::AccessPolicy,
    source_recipients: &[era_engine::RecipientSlot],
    effective_passwords: &[Zeroizing<String>],
    keypairs: &[era_crypto::EitherKeyPair],
) -> Result<era_engine::ArchiveWriterBuilder> {
    let password_slots: Vec<_> = source_recipients
        .iter()
        .filter(|r| matches!(r.r_type(), era_engine::RecipientType::Argon2idPassword))
        .collect();
    let legacy_slots: Vec<_> = source_recipients
        .iter()
        .filter(|r| matches!(r.r_type(), era_engine::RecipientType::X25519PubKey))
        .collect();
    let hybrid_slots: Vec<_> = source_recipients
        .iter()
        .filter(|r| matches!(r.r_type(), era_engine::RecipientType::HybridKem))
        .collect();
    if password_slots.len() + legacy_slots.len() + hybrid_slots.len() != source_recipients.len() {
        anyhow::bail!(
            "Source archive contains unsupported recipient slot type(s) that cannot be automatically preserved during repack. Use explicit destination auth options."
        );
    }

    match source_access_policy {
        era_engine::AccessPolicy::AnyOfN => {
            if password_slots.len() == 1 && legacy_slots.len() == 1 && hybrid_slots.is_empty() {
                anyhow::bail!(
                    "Source archive uses combined legacy certificate + password authentication, which cannot be automatically preserved during repack. Use explicit destination auth options (--certificate, --dest-password)."
                );
            } else if password_slots.len() == 1
                && hybrid_slots.len() == 1
                && legacy_slots.is_empty()
            {
                anyhow::bail!(
                    "Source archive uses combined hybrid certificate + password authentication, which cannot be automatically preserved during repack. Use explicit destination auth options (--hybrid-certificate, --dest-password)."
                );
            } else if password_slots.len() == 1
                && legacy_slots.is_empty()
                && hybrid_slots.is_empty()
            {
                if effective_passwords.len() != 1 {
                    anyhow::bail!(
                        "Source archive requires exactly one password for repack. Use explicit destination auth options."
                    );
                }
                if effective_passwords[0].is_empty() {
                    anyhow::bail!("Destination password must not be empty");
                }
                writer_builder = writer_builder.password(effective_passwords[0].as_str());
            } else if legacy_slots.len() == 1
                && password_slots.is_empty()
                && hybrid_slots.is_empty()
            {
                let key_id = legacy_slots[0].key_id().ok_or_else(|| {
                    anyhow::anyhow!(
                        "Source certificate slot missing key_id; cannot auto-determine destination auth. Use explicit destination auth options."
                    )
                })?;
                let matched = keypairs.iter().find(|kp| {
                    if let era_crypto::EitherKeyPair::Legacy(k) = kp {
                        k.certificate().key_id().get(..8) == Some(key_id.as_slice())
                    } else {
                        false
                    }
                });
                if let Some(era_crypto::EitherKeyPair::Legacy(k)) = matched {
                    warn!(
                        "Repack is preserving legacy X25519 certificate protection (classical security only; prefer --hybrid-certificate to upgrade to post-quantum ML-KEM-768)."
                    );
                    writer_builder = writer_builder.certificate(k.certificate());
                } else {
                    anyhow::bail!(
                        "Source archive requires a matching legacy keypair for repack. Use explicit destination auth options."
                    );
                }
            } else if hybrid_slots.len() == 1
                && password_slots.is_empty()
                && legacy_slots.is_empty()
            {
                let hybrid_keypairs: Vec<_> = keypairs
                    .iter()
                    .filter_map(|kp| match kp {
                        era_crypto::EitherKeyPair::Hybrid(k) => Some(k),
                        _ => None,
                    })
                    .collect();
                if hybrid_keypairs.len() != 1 {
                    anyhow::bail!(
                        "Source archive requires exactly one hybrid keypair for repack. Use explicit destination auth options."
                    );
                }
                writer_builder =
                    writer_builder.hybrid_certificate(hybrid_keypairs[0].certificate());
            } else {
                anyhow::bail!(
                    "Source archive has an auth configuration that cannot be automatically preserved during repack. Use explicit destination auth options (--certificate, --hybrid-certificate, --dest-password, --threshold, --shares)."
                );
            }
        }
        era_engine::AccessPolicy::Threshold(t) => {
            if !legacy_slots.is_empty() {
                anyhow::bail!(
                    "Source archive uses legacy certificate threshold mode which cannot be automatically preserved during repack. Use explicit destination auth options."
                );
            }

            if !password_slots.is_empty() && hybrid_slots.is_empty() {
                if (t as usize) < password_slots.len() {
                    anyhow::bail!(
                        "Source archive uses a threshold password policy where fewer than all passwords are required to unlock. Auto-preservation is disabled for security; use explicit destination auth options."
                    );
                }
                if effective_passwords.len() != password_slots.len() {
                    anyhow::bail!(
                        "Source archive uses threshold password mode with {} passwords, but {} were provided. Use explicit destination auth options.",
                        password_slots.len(),
                        effective_passwords.len()
                    );
                }
                if effective_passwords.iter().any(|p| p.is_empty()) {
                    anyhow::bail!("Destination password must not be empty");
                }
                writer_builder = writer_builder.password(effective_passwords[0].as_str());
                for pw in &effective_passwords[1..] {
                    writer_builder = writer_builder.add_password(pw.as_str());
                }
                writer_builder =
                    writer_builder.access_policy(era_engine::AccessPolicy::Threshold(t));
            } else if !hybrid_slots.is_empty() && password_slots.is_empty() {
                if (t as usize) < hybrid_slots.len() {
                    anyhow::bail!(
                        "Source archive uses a threshold hybrid certificate policy where fewer than all certificates are required to unlock. Auto-preservation is disabled for security; use explicit destination auth options."
                    );
                }
                let hybrid_keypairs: Vec<_> = keypairs
                    .iter()
                    .filter_map(|kp| match kp {
                        era_crypto::EitherKeyPair::Hybrid(k) => Some(k),
                        _ => None,
                    })
                    .collect();
                if hybrid_keypairs.len() != hybrid_slots.len() {
                    anyhow::bail!(
                        "Source archive uses threshold hybrid certificate mode with {} certificates, but {} hybrid keypairs were provided. Use explicit destination auth options.",
                        hybrid_slots.len(),
                        hybrid_keypairs.len()
                    );
                }
                writer_builder =
                    writer_builder.hybrid_certificate(hybrid_keypairs[0].certificate());
                for k in &hybrid_keypairs[1..] {
                    writer_builder = writer_builder.add_hybrid_certificate(k.certificate());
                }
                writer_builder =
                    writer_builder.access_policy(era_engine::AccessPolicy::Threshold(t));
            } else {
                anyhow::bail!(
                    "Source archive has a mixed threshold auth configuration that cannot be automatically preserved during repack. Use explicit destination auth options."
                );
            }
        }
        _ => anyhow::bail!("Unsupported source access policy for repack"),
    }

    Ok(writer_builder)
}

/// Repack an ERA archive with new parameters
pub async fn repack(args: RepackArgs<'_>) -> Result<()> {
    let RepackArgs {
        input,
        output,
        passwords,
        key_paths,
        key_passphrase,
        dest_password,
        certificate_path,
        hybrid_certificate_paths,
        threshold,
        shares,
        config_path,
        compact,
        compression_level,
        no_compression,
        erasure,
        max_volume_size,
        cdc_min,
        cdc_avg,
        cdc_max,
        packing_k,
        flush_threshold,
        block_target_size,
        force,
        max_output_bytes,
    } = args;

    if dest_password.iter().any(|password| password.is_empty()) {
        anyhow::bail!("Destination password must not be empty");
    }

    let mut config = if let Some(path) = config_path {
        info!("Loading configuration from: {}", path.display());
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read config file: {}", path.display()))?;
        toml::from_str(&content)
            .with_context(|| format!("Failed to parse config file: {}", path.display()))?
    } else if compact {
        info!("Using compact preset (Zstd-19, 16MB blocks, k=32)");
        ArchiveConfig::compact_preset()
    } else {
        ArchiveConfig {
            erasure: Some(ErasureCodeConfig {
                data_shards: 4,
                parity_shards: 2,
            }),
            distribution: MatrixDistributionConfig {
                strategy: MatrixDistributionStrategy::RotatingOffset,
                ..Default::default()
            },
            ..Default::default()
        }
    };

    apply_config_overrides(
        &mut config,
        ConfigOverrides {
            compression_level,
            no_compression,
            erasure,
            cdc_min,
            cdc_avg,
            cdc_max,
            packing_k,
            flush_threshold,
            block_target_size,
        },
    )?;

    config.distribution.strategy = MatrixDistributionStrategy::RotatingOffset;
    config.validate().context("Invalid repack configuration")?;
    era_engine::validate_max_volume_size(max_volume_size.unwrap_or(config.volume.max_size))?;

    validate_cert_and_threshold_flags(
        certificate_path,
        hybrid_certificate_paths,
        threshold,
        shares,
    )?;

    if threshold.is_none() && (dest_password.len() > 1 || hybrid_certificate_paths.len() > 1) {
        anyhow::bail!(
            "Multiple --dest-password / --hybrid-certificate values require --threshold and --shares"
        );
    }
    if threshold.is_some() {
        validate_threshold_structure(threshold, shares, certificate_path.is_some())?;
        check_threshold_duplicates(dest_password, &[])?;
        if !dest_password.is_empty()
            || certificate_path.is_some()
            || !hybrid_certificate_paths.is_empty()
        {
            validate_threshold_args(
                threshold,
                shares,
                dest_password.len(),
                hybrid_certificate_paths.len(),
                certificate_path.is_some(),
            )?;
        }
    }

    let dest_certificate = if let Some(path) = certificate_path {
        warn!(
            "Legacy X25519 --certificate provides classical security only (vulnerable to Harvest-Now-Decrypt-Later; prefer --hybrid-certificate for post-quantum ML-KEM-768 protection)."
        );
        let cert = era_crypto::load_public_key_from_pem(path)
            .map_err(|e| anyhow::anyhow!("Failed to load certificate: {}", e))?;
        Some(cert)
    } else {
        None
    };

    let dest_hybrid_certs = load_hybrid_certificates(hybrid_certificate_paths)?;
    if threshold.is_some() {
        check_threshold_duplicates(dest_password, &dest_hybrid_certs)?;
    }

    let has_explicit_dest_auth = dest_certificate.is_some()
        || !dest_hybrid_certs.is_empty()
        || threshold.is_some()
        || !dest_password.is_empty();

    info!(
        "Repacking archive: {} -> {}",
        input.display(),
        output.display()
    );

    let start_time = Instant::now();

    let resolved_creds = ResolvedAuthCredentials::resolve(passwords, key_paths, key_passphrase)?;
    let effective_passwords = &resolved_creds.passwords;
    if threshold.is_some()
        && dest_password.is_empty()
        && dest_certificate.is_none()
        && dest_hybrid_certs.is_empty()
    {
        validate_threshold_args(threshold, shares, effective_passwords.len(), 0, false)?;
        check_threshold_duplicates(effective_passwords, &[])?;
    }

    let reader = ArchiveReader::open_with_providers(input, resolved_creds.build_providers())
        .await
        .context("Failed to open source archive")?;
    let source_access_policy = reader.header().access_policy();
    let source_recipients = reader.header().recipients().to_vec();
    if config_path.is_none() {
        config.encryption = reader.header().config().encryption.clone();
        config
            .validate()
            .context("Invalid inherited encryption configuration")?;
    }

    let writer_builder = ArchiveWriter::builder(output).config(config.clone());
    let mut writer_builder =
        apply_writer_overrides(writer_builder, max_volume_size, block_target_size);

    if !has_explicit_dest_auth {
        writer_builder = configure_inherited_repack_auth(
            writer_builder,
            source_access_policy,
            &source_recipients,
            effective_passwords,
            &resolved_creds.keypairs,
        )?;
    } else {
        let dest_pw_source: Vec<Zeroizing<String>> = if !dest_password.is_empty() {
            dest_password.to_vec()
        } else if dest_certificate.is_some() || !dest_hybrid_certs.is_empty() {
            Vec::new()
        } else if !effective_passwords.is_empty() {
            effective_passwords.clone()
        } else {
            Vec::new()
        };

        if dest_pw_source.iter().any(|p| p.is_empty()) {
            anyhow::bail!("Destination password must not be empty");
        }

        validate_threshold_args(
            threshold,
            shares,
            dest_pw_source.len(),
            dest_hybrid_certs.len(),
            dest_certificate.is_some(),
        )?;
        if threshold.is_some() {
            check_threshold_duplicates(&dest_pw_source, &dest_hybrid_certs)?;
        }

        writer_builder = configure_builder_auth(
            writer_builder,
            dest_certificate,
            &dest_hybrid_certs,
            &dest_pw_source,
            threshold,
            config.encryption.kdf_memory_cost,
            "Invalid destination auth combination. Supported explicit destination modes: cert-only, hybrid-cert-only, password-only, cert+password, hybrid-cert+password, threshold passwords, threshold hybrid certs, or mixed threshold (hybrid certs + passwords). Use --dest-password for the destination password when combining with a destination certificate.",
        )?;
    }

    let repack_options = era_engine::RepackOptions::new()
        .force(force)
        .max_output_bytes(max_output_bytes);
    let stats =
        era_engine::repack_archive_from_reader(reader, output, writer_builder, &repack_options)
            .await
            .context("Failed to repack archive")?;

    info!("");
    info!(
        "✓ Repack complete in {}!",
        HumanDuration(start_time.elapsed())
    );
    info!("  Files repacked: {}", stats.files_repacked);
    info!("  Extracted size:  {}", HumanBytes(stats.extracted_bytes));
    info!(
        "  Repacked size:  {}",
        HumanBytes(stats.repacked_total_size)
    );
    info!("  Blocks written: {}", stats.blocks_written);

    Ok(())
}

/// Generate a certificate keypair and write it to PEM files.
///
/// The private key is passphrase-protected by default: interactively (TTY,
/// no-echo, double confirmation) or via `ERA_KEY_PASSPHRASE` for scripts.
/// `no_passphrase` explicitly opts into a plaintext PEM and prints a warning.
/// A plaintext `--passphrase` flag is deliberately not offered (shell history
/// and process-table leakage).
pub async fn keygen(
    key_type: &str,
    output: Option<&Path>,
    force: bool,
    no_passphrase: bool,
    allow_legacy_x25519: bool,
) -> Result<()> {
    use std::io::IsTerminal;

    if key_type != "x25519" && key_type != "hybrid" {
        bail!("Invalid key type: {}. Supported: x25519, hybrid", key_type);
    }
    if key_type == "hybrid" && allow_legacy_x25519 {
        bail!("--allow-legacy-x25519 cannot be used with -t hybrid");
    }
    if key_type == "x25519" && !allow_legacy_x25519 {
        bail!(
            "Refusing to generate legacy X25519-only keypair without --allow-legacy-x25519. \
             Classical X25519 lacks post-quantum protection and is vulnerable to Harvest-Now-Decrypt-Later; \
             use default `-t hybrid` (X25519+ML-KEM-768) or pass --allow-legacy-x25519 explicitly."
        );
    }

    let default_name = if key_type == "hybrid" {
        "era_hybrid_key"
    } else {
        "era_x25519_key"
    };

    let priv_path = match output {
        Some(path) => path.to_path_buf(),
        None => {
            let default_path = format!("./{}", default_name);
            let path_str = prompt_for_input("Enter file in which to save the key", &default_path)?;
            PathBuf::from(path_str)
        }
    };

    let mut pub_os = priv_path.as_os_str().to_os_string();
    pub_os.push(".pub");
    let pub_path = PathBuf::from(pub_os);

    validate_existing_volume_target(&priv_path, "private key")?;
    validate_existing_volume_target(&pub_path, "public key")?;

    let priv_preexisted = std::fs::symlink_metadata(&priv_path).is_ok();
    if (priv_preexisted || std::fs::symlink_metadata(&pub_path).is_ok()) && !force {
        let overwrite = prompt_for_confirm("File already exists. Overwrite?")?;
        if !overwrite {
            bail!("Key generation aborted");
        }
    }

    let passphrase: Option<zeroize::Zeroizing<String>> = if no_passphrase {
        None
    } else if let Some(p) = read_key_passphrase_env()? {
        Some(p)
    } else if std::io::stdin().is_terminal() {
        let p = Password::with_theme(&ColorfulTheme::default())
            .with_prompt("Enter passphrase for the private key")
            .with_confirmation("Confirm passphrase", "Passphrases do not match")
            .interact()
            .context("Failed to read passphrase")?;
        Some(zeroize::Zeroizing::new(p))
    } else {
        bail!(
            "Refusing to write an unencrypted private key without explicit consent. \
             Use --no-passphrase to allow a plaintext key, or set {} to provide \
             a passphrase non-interactively.",
            KEY_PASSPHRASE_ENV
        );
    };

    if let Some(p) = &passphrase {
        if p.is_empty() {
            bail!("Empty passphrase is not allowed; use --no-passphrase for a plaintext key");
        }
    } else {
        eprintln!(
            "WARNING: writing an UNENCRYPTED private key to {}. \
             Protect it with filesystem permissions (0600) and storage controls.",
            priv_path.display()
        );
    }

    if key_type == "x25519" {
        eprintln!(
            "WARNING: generating a legacy X25519-only keypair without post-quantum ML-KEM-768 protection \
             (vulnerable to Harvest-Now-Decrypt-Later attacks)."
        );
    }

    let (priv_pem, pub_pem): (Zeroizing<String>, String) = if key_type == "hybrid" {
        let keypair = era_crypto::HybridKeyPair::generate();
        let pub_pem = era_crypto::export_hybrid_public_key_as_pem(&keypair.certificate())?;
        let priv_pem = match &passphrase {
            Some(p) => Zeroizing::new(
                era_crypto::pem_support::export_hybrid_private_key_as_encrypted_pem(&keypair, p)?,
            ),
            None => era_crypto::pem_support::export_hybrid_private_key_as_pem(&keypair)?,
        };
        (priv_pem, pub_pem)
    } else {
        let keypair = era_crypto::EraKeyPair::generate()?;
        let pub_pem = era_crypto::export_public_key_as_pem(&keypair.certificate())?;
        let priv_pem = match &passphrase {
            Some(p) => Zeroizing::new(
                era_crypto::pem_support::export_private_key_as_encrypted_pem(&keypair, p)?,
            ),
            None => era_crypto::pem_support::export_private_key_as_pem(&keypair)?,
        };
        (priv_pem, pub_pem)
    };

    // Stage both private and public keys first so invalid destinations cannot orphan a private key.
    let priv_backup_tmp = if priv_preexisted {
        use std::io::Read;
        validate_existing_volume_target(&priv_path, "private key")?;
        let mut existing_file = std::fs::File::open(&priv_path)
            .with_context(|| format!("Failed to open existing {}", priv_path.display()))?;
        let meta = existing_file
            .metadata()
            .with_context(|| format!("Failed to stat existing {}", priv_path.display()))?;
        if !meta.file_type().is_file() {
            bail!(
                "Refusing to back up non-regular private key '{}'",
                priv_path.display()
            );
        }
        const MAX_KEY_BACKUP_BYTES: u64 = 1024 * 1024;
        if meta.len() > MAX_KEY_BACKUP_BYTES {
            bail!(
                "Existing private key '{}' exceeds maximum backup size ({} > {} bytes)",
                priv_path.display(),
                meta.len(),
                MAX_KEY_BACKUP_BYTES
            );
        }
        let mut existing_priv = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
        existing_file
            .read_to_end(&mut existing_priv)
            .with_context(|| format!("Failed to read existing {}", priv_path.display()))?;
        drop(existing_file);
        Some(stage_file_atomic_no_follow(
            &priv_path,
            &existing_priv,
            Some(0o600),
            "private key backup",
        )?)
    } else {
        None
    };
    let priv_tmp = match stage_file_atomic_no_follow(
        &priv_path,
        priv_pem.as_bytes(),
        Some(0o600),
        "private key",
    ) {
        Ok(tmp) => tmp,
        Err(err) => {
            if let Some(backup) = &priv_backup_tmp {
                if let Err(rm_err) = std::fs::remove_file(backup) {
                    warn!(
                        "Failed to clean up temporary private key backup {}: {rm_err}",
                        backup.display()
                    );
                }
            }
            return Err(err);
        }
    };
    let pub_tmp =
        match stage_file_atomic_no_follow(&pub_path, pub_pem.as_bytes(), None, "public key") {
            Ok(tmp) => tmp,
            Err(err) => {
                let _ = std::fs::remove_file(&priv_tmp);
                if let Some(backup) = &priv_backup_tmp {
                    if let Err(rm_err) = std::fs::remove_file(backup) {
                        warn!(
                            "Failed to clean up temporary private key backup {}: {rm_err}",
                            backup.display()
                        );
                    }
                }
                return Err(err);
            }
        };
    if let Err(err) = commit_staged_file(&priv_tmp, &priv_path, "private key") {
        let _ = std::fs::remove_file(&pub_tmp);
        if let Some(backup) = &priv_backup_tmp {
            if let Err(rm_err) = std::fs::remove_file(backup) {
                warn!(
                    "Failed to clean up temporary private key backup {}: {rm_err}",
                    backup.display()
                );
            }
        }
        return Err(err);
    }
    if let Err(err) = commit_staged_file(&pub_tmp, &pub_path, "public key") {
        if let Some(backup) = priv_backup_tmp {
            if let Err(restore_err) = restore_staged_backup(&backup, &priv_path, "private key") {
                return Err(anyhow::anyhow!(
                    "{err}; failed to restore original private key (backup preserved at '{}'): {restore_err}",
                    backup.display()
                ));
            }
        } else if let Err(rm_err) = std::fs::remove_file(&priv_path) {
            warn!(
                "Failed to remove partial private key {}: {rm_err}",
                priv_path.display()
            );
        }
        return Err(err);
    }
    if let Some(backup) = &priv_backup_tmp {
        if let Err(rm_err) = std::fs::remove_file(backup) {
            warn!(
                "Failed to clean up temporary private key backup {}: {rm_err}",
                backup.display()
            );
        }
    }

    println!(
        "Generated {} keypair:",
        if key_type == "hybrid" {
            "hybrid (X25519+ML-KEM-768)"
        } else {
            "X25519"
        }
    );
    println!("  Private key: {}", priv_path.display());
    println!("  Public key:  {}", pub_path.display());
    println!(
        "\nKeep your private key secure. It is the only way to decrypt archives created with this key."
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use era_crypto::pem_support::export_private_key_as_pem;
    use era_crypto::{export_public_key_as_pem, EraKeyPair};
    use std::fs;
    use tempfile::TempDir;

    fn count_volume_files(base_path: &Path, max_scan: usize) -> usize {
        (0..max_scan)
            .filter(|idx| {
                let path = if *idx == 0 {
                    base_path.to_path_buf()
                } else {
                    base_path.with_extension(format!("era.{:03}", idx))
                };
                path.exists()
            })
            .count()
    }

    async fn create_missing_volume_archive(name: &str, missing_seq: usize) -> (TempDir, PathBuf) {
        let temp_dir = TempDir::new().unwrap();
        let archive_path = temp_dir.path().join(format!("{name}.era"));

        let mut writer = ArchiveWriter::builder(&archive_path)
            .password("test_password")
            .config(ArchiveConfig {
                compression: era_common::CompressionConfig {
                    algorithm: CompressionAlgorithm::None,
                    level: 0,
                },
                ..Default::default()
            })
            .enable_erasure(true)
            .erasure_config(ErasureCodeConfig::new(4, 2))
            .volume_count(6)
            .build()
            .await
            .unwrap();

        writer
            .add_bytes("payload.bin", &vec![0xAB; 64 * 1024])
            .await
            .unwrap();
        writer.finalize().await.unwrap();

        let missing_path = if missing_seq == 0 {
            archive_path.clone()
        } else {
            archive_path.with_extension(format!("era.{:03}", missing_seq))
        };
        fs::remove_file(&missing_path).unwrap();

        (temp_dir, archive_path)
    }

    fn overrides<'a>(
        compression_level: Option<i32>,
        no_compression: bool,
        erasure: Option<&'a str>,
        cdc_min: Option<usize>,
        cdc_avg: Option<usize>,
        cdc_max: Option<usize>,
    ) -> ConfigOverrides<'a> {
        ConfigOverrides {
            compression_level,
            no_compression,
            erasure,
            cdc_min,
            cdc_avg,
            cdc_max,
            packing_k: None,
            flush_threshold: None,
            block_target_size: None,
        }
    }

    #[test]
    fn parse_erasure_config_valid_cases() {
        let cases = [("4:2", 4u8, 2u8), ("6:3", 6u8, 3u8), ("1:1", 1u8, 1u8)];

        for (input, expected_data, expected_parity) in cases {
            let parsed = parse_erasure_config(input)
                .unwrap_or_else(|e| panic!("expected valid erasure '{input}': {e}"));
            assert_eq!(parsed.data_shards, expected_data, "data shards mismatch");
            assert_eq!(
                parsed.parity_shards, expected_parity,
                "parity shards mismatch"
            );
        }
    }

    #[test]
    fn parse_erasure_config_invalid_cases() {
        let cases = [
            ("4", "Invalid erasure format"),
            ("4:two", "Invalid parity shards value"),
            ("zero:2", "Invalid data shards value"),
            ("0:2", "Data shards must be at least 1"),
            ("4:0", "Parity shards must be at least 1"),
            ("200:100", "Total shards"),
        ];

        for (input, expected_fragment) in cases {
            let err = parse_erasure_config(input)
                .expect_err("invalid erasure config should return an error");
            assert!(
                err.to_string().contains(expected_fragment),
                "expected '{expected_fragment}' in error for '{input}', got: {err}"
            );
        }
    }

    #[test]
    fn apply_config_overrides_store_mode_and_erasure_none() {
        let mut level_zero = ArchiveConfig::default();
        apply_config_overrides(
            &mut level_zero,
            overrides(Some(0), false, None, None, None, None),
        )
        .expect("level 0 should be accepted");
        assert_eq!(level_zero.compression.algorithm, CompressionAlgorithm::None);
        assert_eq!(level_zero.compression.level, 0);

        let mut no_compression = ArchiveConfig::default();
        apply_config_overrides(
            &mut no_compression,
            overrides(Some(12), true, None, None, None, None),
        )
        .expect("--no-compression should take precedence");
        assert_eq!(
            no_compression.compression.algorithm,
            CompressionAlgorithm::None
        );
        assert_eq!(no_compression.compression.level, 0);

        let mut erasure_none = ArchiveConfig::default();
        assert!(erasure_none.erasure.is_some());
        apply_config_overrides(
            &mut erasure_none,
            overrides(None, false, Some("none"), None, None, None),
        )
        .expect("erasure none should be accepted");
        assert!(erasure_none.erasure.is_none());

        let mut erasure_custom = ArchiveConfig::default();
        apply_config_overrides(
            &mut erasure_custom,
            overrides(None, false, Some("6:3"), None, None, None),
        )
        .expect("custom erasure should be accepted");
        let custom = erasure_custom
            .erasure
            .as_ref()
            .expect("erasure should remain enabled");
        assert_eq!(custom.data_shards, 6);
        assert_eq!(custom.parity_shards, 3);
    }

    #[test]
    fn apply_config_overrides_rejects_out_of_bounds_compression() {
        for level in [-1, 23] {
            let mut config = ArchiveConfig::default();
            let err = apply_config_overrides(
                &mut config,
                overrides(Some(level), false, None, None, None, None),
            )
            .expect_err("invalid compression level should fail");

            assert!(
                err.to_string().contains("between 0 and 22"),
                "unexpected compression error for level {level}: {err}"
            );
        }
    }

    #[test]
    fn apply_config_overrides_validates_cdc_zero_and_ordering() {
        let zero_cases = [
            (Some(0), None, None),
            (None, Some(0), None),
            (None, None, Some(0)),
        ];
        for (cdc_min, cdc_avg, cdc_max) in zero_cases {
            let mut config = ArchiveConfig::default();
            let err = apply_config_overrides(
                &mut config,
                overrides(None, false, None, cdc_min, cdc_avg, cdc_max),
            )
            .expect_err("zero CDC values should fail");
            assert!(
                err.to_string().contains("CDC sizes must be > 0"),
                "unexpected zero CDC error: {err}"
            );
        }

        let ordering_cases = [
            (Some(128 * 1024), Some(64 * 1024), Some(256 * 1024)),
            (Some(16 * 1024), Some(32 * 1024), Some(8 * 1024)),
        ];
        for (cdc_min, cdc_avg, cdc_max) in ordering_cases {
            let mut config = ArchiveConfig::default();
            let err = apply_config_overrides(
                &mut config,
                overrides(None, false, None, cdc_min, cdc_avg, cdc_max),
            )
            .expect_err("invalid CDC ordering should fail");
            assert!(
                err.to_string().contains("min <= avg <= max"),
                "unexpected CDC ordering error: {err}"
            );
        }
    }

    #[test]
    fn apply_config_overrides_rejects_invalid_packing_params() {
        let mut k_zero = ArchiveConfig::default();
        let err_k = apply_config_overrides(
            &mut k_zero,
            ConfigOverrides {
                packing_k: Some(0),
                ..overrides(None, false, None, None, None, None)
            },
        )
        .expect_err("packing_k = 0 should fail");
        assert!(
            err_k.to_string().contains("k-factor"),
            "unexpected packing_k error: {err_k}"
        );

        for bad_flush in [0, 101] {
            let mut flush_cfg = ArchiveConfig::default();
            let err_flush = apply_config_overrides(
                &mut flush_cfg,
                ConfigOverrides {
                    flush_threshold: Some(bad_flush),
                    ..overrides(None, false, None, None, None, None)
                },
            )
            .expect_err("invalid flush_threshold should fail");
            assert!(
                err_flush.to_string().contains("flush threshold"),
                "unexpected flush_threshold error for {bad_flush}: {err_flush}"
            );
        }
    }

    #[tokio::test]
    async fn create_hybrid_mode_supports_password_and_key_open_paths() {
        let temp_dir = TempDir::new().expect("temp dir should be created");
        let input = temp_dir.path().join("payload.txt");
        fs::write(&input, "hybrid auth payload").expect("hybrid input should be written");

        let archive = temp_dir.path().join("hybrid.era");
        let cert_path = temp_dir.path().join("public.pem");
        let key_path = temp_dir.path().join("private.pem");

        let keypair = EraKeyPair::generate().expect("hybrid keypair should be generated");
        let cert_pem =
            export_public_key_as_pem(&keypair.certificate()).expect("public PEM should export");
        let key_pem = export_private_key_as_pem(&keypair).expect("private PEM should export");
        fs::write(&cert_path, cert_pem).expect("public PEM should be written");
        fs::write(&key_path, key_pem.as_bytes()).expect("private PEM should be written");

        let inputs = vec![input.clone()];
        create(CreateArgs {
            inputs: &inputs,
            output: &archive,
            config_path: None,
            certificate_path: Some(cert_path.as_path()),
            hybrid_certificate_paths: &[],
            passwords: &[Zeroizing::new("hybrid_password".to_string())],
            threshold: None,
            shares: None,
            compression_level: None,
            no_compression: false,
            erasure: None,
            volume_count: None,
            max_volume_size: None,
            cdc_min: None,
            cdc_avg: None,
            cdc_max: None,
            packing_k: None,
            flush_threshold: None,
            block_target_size: None,
            compact: false,
            skip_symlinks: false,
            force: false,
        })
        .await
        .expect("hybrid create should succeed");

        ArchiveReader::open(&archive, "hybrid_password")
            .await
            .expect("password open should succeed for hybrid archive");

        let read_keypair = era_crypto::load_private_key_from_pem(&key_path, None)
            .expect("private key should load");
        ArchiveReader::open_with_keypair(&archive, &read_keypair)
            .await
            .expect("key open should succeed for hybrid archive");
    }

    #[tokio::test]
    async fn create_accepts_canonical_low_volume_count() {
        let temp_dir = TempDir::new().unwrap();
        let input = temp_dir.path().join("payload.bin");
        fs::write(&input, vec![0xCD; 32 * 1024]).unwrap();
        let output = temp_dir.path().join("lowvol.era");
        let inputs = vec![input.clone()];

        create(CreateArgs {
            inputs: &inputs,
            output: &output,
            config_path: None,
            certificate_path: None,
            hybrid_certificate_paths: &[],
            passwords: &[Zeroizing::new("test_password".to_string())],
            threshold: None,
            shares: None,
            compression_level: None,
            no_compression: false,
            erasure: Some("4:2"),
            volume_count: Some(3),
            max_volume_size: None,
            cdc_min: None,
            cdc_avg: None,
            cdc_max: None,
            packing_k: None,
            flush_threshold: None,
            block_target_size: None,
            compact: false,
            skip_symlinks: false,
            force: false,
        })
        .await
        .unwrap();

        assert_eq!(count_volume_files(&output, 16), 3);
    }

    #[tokio::test]
    async fn create_rejects_non_divisible_low_volume_count() {
        let temp_dir = TempDir::new().unwrap();
        let input = temp_dir.path().join("payload.bin");
        fs::write(&input, vec![0xCD; 32 * 1024]).unwrap();
        let output = temp_dir.path().join("invalid.era");
        let inputs = vec![input.clone()];

        let err = create(CreateArgs {
            inputs: &inputs,
            output: &output,
            config_path: None,
            certificate_path: None,
            hybrid_certificate_paths: &[],
            passwords: &[Zeroizing::new("test_password".to_string())],
            threshold: None,
            shares: None,
            compression_level: None,
            no_compression: false,
            erasure: Some("4:2"),
            volume_count: Some(4),
            max_volume_size: None,
            cdc_min: None,
            cdc_avg: None,
            cdc_max: None,
            packing_k: None,
            flush_threshold: None,
            block_target_size: None,
            compact: false,
            skip_symlinks: false,
            force: false,
        })
        .await
        .expect_err("4 volumes for 4+2 should fail");

        assert!(
            err.to_string().contains("divide") || err.to_string().contains("total shards"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn create_rejects_max_volume_size_below_one_mib() {
        let temp_dir = TempDir::new().unwrap();
        let input = temp_dir.path().join("payload.bin");
        fs::write(&input, vec![0xCD; 1024]).unwrap();
        let output = temp_dir.path().join("too_small.era");
        let inputs = vec![input];

        let err = create(CreateArgs {
            inputs: &inputs,
            output: &output,
            config_path: None,
            certificate_path: None,
            hybrid_certificate_paths: &[],
            passwords: &[Zeroizing::new("test_password".to_string())],
            threshold: None,
            shares: None,
            compression_level: None,
            no_compression: false,
            erasure: None,
            volume_count: None,
            max_volume_size: Some(era_engine::MIN_ARCHIVE_VOLUME_SIZE - 1),
            cdc_min: None,
            cdc_avg: None,
            cdc_max: None,
            packing_k: None,
            flush_threshold: None,
            block_target_size: None,
            compact: false,
            skip_symlinks: false,
            force: false,
        })
        .await
        .expect_err("max_volume_size below 1 MiB should fail");

        assert!(
            err.to_string().contains("minimum"),
            "unexpected error: {err}"
        );
        assert_eq!(count_volume_files(&output, 16), 0);
    }

    #[tokio::test]
    async fn verify_returns_error_for_missing_expected_volume() {
        let (_temp_dir, archive_path) = create_missing_volume_archive("verify_missing", 2).await;

        let err = verify(
            &archive_path,
            &[Zeroizing::new("test_password".to_string())],
            &[] as &[PathBuf],
            None,
            false,
        )
        .await
        .expect_err("missing volume should degrade verify result");

        assert!(
            err.to_string().contains("Archive verification degraded")
                || err.to_string().contains("missing sequences"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn repair_returns_error_for_missing_expected_volume() {
        let (_temp_dir, archive_path) = create_missing_volume_archive("repair_missing", 1).await;

        let err = repair(
            &archive_path,
            &[Zeroizing::new("test_password".to_string())],
            &[] as &[PathBuf],
            None,
            false,
            false,
        )
        .await
        .expect_err("missing volume should not report healthy repair status");

        assert!(
            err.to_string().contains("missing expected volume files"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn create_wires_block_target_size_into_writer() {
        let temp_dir = TempDir::new().unwrap();
        let input = temp_dir.path().join("payload.bin");
        let mut data = vec![0u8; 512 * 1024];
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        for byte in &mut data {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *byte = (state >> 24) as u8;
        }
        fs::write(&input, &data).unwrap();
        let output = temp_dir.path().join("target_size.era");
        let inputs = vec![input];

        create(CreateArgs {
            inputs: &inputs,
            output: &output,
            config_path: None,
            certificate_path: None,
            hybrid_certificate_paths: &[],
            passwords: &[Zeroizing::new("test_password".to_string())],
            threshold: None,
            shares: None,
            compression_level: None,
            no_compression: true,
            erasure: Some("none"),
            volume_count: None,
            max_volume_size: None,
            cdc_min: Some(8 * 1024),
            cdc_avg: Some(16 * 1024),
            cdc_max: Some(32 * 1024),
            packing_k: None,
            flush_threshold: None,
            block_target_size: Some(64 * 1024),
            compact: false,
            skip_symlinks: false,
            force: false,
        })
        .await
        .unwrap();

        let mut reader = ArchiveReader::open(&output, "test_password").await.unwrap();
        let verify_stats = reader.verify().await.unwrap();
        assert!(
            verify_stats.blocks_verified >= 6,
            "512 KiB with --block-target-size 65536 must split across multiple blocks, got {}",
            verify_stats.blocks_verified
        );
    }

    #[tokio::test]
    async fn repack_applies_max_volume_size_and_rejects_below_one_mib() {
        let temp_dir = TempDir::new().unwrap();
        let input = temp_dir.path().join("payload.bin");
        let mut data = vec![0u8; 1500 * 1024];
        let mut state = 0xFEDC_BA98_7654_3210u64;
        for byte in &mut data {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *byte = (state >> 24) as u8;
        }
        fs::write(&input, &data).unwrap();
        let source = temp_dir.path().join("source.era");
        let inputs = vec![input];

        create(CreateArgs {
            inputs: &inputs,
            output: &source,
            config_path: None,
            certificate_path: None,
            hybrid_certificate_paths: &[],
            passwords: &[Zeroizing::new("test_password".to_string())],
            threshold: None,
            shares: None,
            compression_level: None,
            no_compression: true,
            erasure: Some("none"),
            volume_count: None,
            max_volume_size: None,
            cdc_min: None,
            cdc_avg: None,
            cdc_max: None,
            packing_k: None,
            flush_threshold: None,
            block_target_size: None,
            compact: false,
            skip_symlinks: false,
            force: false,
        })
        .await
        .unwrap();

        let too_small = temp_dir.path().join("repack_too_small.era");
        let source_passwords = [Zeroizing::new("test_password".to_string())];
        let err = repack(RepackArgs {
            input: &source,
            output: &too_small,
            passwords: &source_passwords,
            key_paths: &[],
            key_passphrase: None,
            dest_password: &[],
            certificate_path: None,
            hybrid_certificate_paths: &[],
            threshold: None,
            shares: None,
            config_path: None,
            compact: false,
            compression_level: None,
            no_compression: true,
            erasure: Some("none"),
            max_volume_size: Some(era_engine::MIN_ARCHIVE_VOLUME_SIZE - 1),
            cdc_min: None,
            cdc_avg: None,
            cdc_max: None,
            packing_k: None,
            flush_threshold: None,
            block_target_size: None,
            force: false,
            max_output_bytes: None,
        })
        .await
        .expect_err("repack max_volume_size below 1 MiB should fail");
        assert!(
            err.to_string().contains("minimum"),
            "unexpected error: {err}"
        );
        assert_eq!(count_volume_files(&too_small, 16), 0);

        let repacked = temp_dir.path().join("repacked.era");
        repack(RepackArgs {
            input: &source,
            output: &repacked,
            passwords: &source_passwords,
            key_paths: &[],
            key_passphrase: None,
            dest_password: &[],
            certificate_path: None,
            hybrid_certificate_paths: &[],
            threshold: None,
            shares: None,
            config_path: None,
            compact: false,
            compression_level: None,
            no_compression: true,
            erasure: Some("none"),
            max_volume_size: Some(era_engine::MIN_ARCHIVE_VOLUME_SIZE),
            cdc_min: Some(8 * 1024),
            cdc_avg: Some(16 * 1024),
            cdc_max: Some(32 * 1024),
            packing_k: None,
            flush_threshold: None,
            block_target_size: Some(64 * 1024),
            force: false,
            max_output_bytes: None,
        })
        .await
        .unwrap();

        assert!(
            count_volume_files(&repacked, 16) >= 2,
            "1.5 MiB repacked with 1 MiB cap must rotate into >= 2 volumes"
        );
        let mut reader = ArchiveReader::open(&repacked, "test_password")
            .await
            .unwrap();
        let verify_stats = reader.verify().await.unwrap();
        assert_eq!(
            verify_stats.archive_health,
            era_engine::ArchiveHealthStatus::Healthy
        );
        assert!(verify_stats.blocks_verified >= 10);
        let extract_dir = temp_dir.path().join("extracted");
        reader
            .extract_all(&era_engine::ExtractOptions::new(&extract_dir))
            .await
            .unwrap();
        assert_eq!(fs::read(extract_dir.join("payload.bin")).unwrap(), data);
    }

    #[tokio::test]
    async fn r5_m31_repack_rejects_empty_inherited_password_and_preserves_source_kdf() {
        let temp_dir = TempDir::new().unwrap();

        // 1. Source archive created via library with empty password: repack without --dest-password MUST fail.
        let empty_pw_src = temp_dir.path().join("empty_pw_src.era");
        let mut cfg = ArchiveConfig {
            erasure: None,
            ..Default::default()
        };
        cfg.encryption.kdf_memory_cost = 1024;
        cfg.encryption.kdf_time_cost = 1;
        cfg.compression.algorithm = CompressionAlgorithm::None;

        let mut writer = ArchiveWriter::builder(&empty_pw_src)
            .password("")
            .config(cfg)
            .enable_erasure(false)
            .build()
            .await
            .unwrap();
        writer.add_bytes("a.txt", b"hello").await.unwrap();
        writer.finalize().await.unwrap();

        let empty_pw_dst = temp_dir.path().join("empty_pw_dst.era");
        let empty_passwords = [Zeroizing::new(String::new())];
        let err = repack(RepackArgs {
            input: &empty_pw_src,
            output: &empty_pw_dst,
            passwords: &empty_passwords,
            key_paths: &[],
            key_passphrase: None,
            dest_password: &[],
            certificate_path: None,
            hybrid_certificate_paths: &[],
            threshold: None,
            shares: None,
            config_path: None,
            compact: false,
            compression_level: None,
            no_compression: true,
            erasure: Some("none"),
            max_volume_size: None,
            cdc_min: None,
            cdc_avg: None,
            cdc_max: None,
            packing_k: None,
            flush_threshold: None,
            block_target_size: None,
            force: false,
            max_output_bytes: None,
        })
        .await
        .expect_err("repack must not silently inherit an empty source password");
        assert!(
            err.to_string().contains("empty"),
            "unexpected error for empty inherited password: {err}"
        );
        assert!(!empty_pw_dst.exists());

        // 2. Source archive with 256 MiB KDF (262144 KiB) must retain 262144 KiB after repack when no --config overrides it.
        let high_kdf_src = temp_dir.path().join("high_kdf_src.era");
        let mut high_cfg = ArchiveConfig {
            erasure: None,
            ..Default::default()
        };
        high_cfg.encryption.kdf_memory_cost = 262_144;
        high_cfg.encryption.kdf_time_cost = 1;
        high_cfg.compression.algorithm = CompressionAlgorithm::None;

        let mut writer = ArchiveWriter::builder(&high_kdf_src)
            .password("strong_pw")
            .config(high_cfg)
            .enable_erasure(false)
            .build()
            .await
            .unwrap();
        writer
            .add_bytes("b.txt", b"high kdf payload")
            .await
            .unwrap();
        writer.finalize().await.unwrap();

        let high_kdf_dst = temp_dir.path().join("high_kdf_dst.era");
        let pws = [Zeroizing::new("strong_pw".to_string())];
        repack(RepackArgs {
            input: &high_kdf_src,
            output: &high_kdf_dst,
            passwords: &pws,
            key_paths: &[],
            key_passphrase: None,
            dest_password: &[],
            certificate_path: None,
            hybrid_certificate_paths: &[],
            threshold: None,
            shares: None,
            config_path: None,
            compact: false,
            compression_level: None,
            no_compression: true,
            erasure: Some("none"),
            max_volume_size: None,
            cdc_min: None,
            cdc_avg: None,
            cdc_max: None,
            packing_k: None,
            flush_threshold: None,
            block_target_size: None,
            force: false,
            max_output_bytes: None,
        })
        .await
        .unwrap();

        let repacked_reader = ArchiveReader::open(&high_kdf_dst, "strong_pw")
            .await
            .unwrap();
        assert_eq!(
            repacked_reader.header().config().encryption.kdf_memory_cost,
            262_144,
            "repack must preserve source KDF memory cost instead of silently downgrading to default"
        );

        // 3. Passing -C/--config overrides source KDF settings explicitly.
        let cfg_path = temp_dir.path().join("repack_cfg.toml");
        fs::write(
            &cfg_path,
            "[encryption]\nkdf_memory_cost = 16384\nkdf_time_cost = 1\n",
        )
        .unwrap();
        let config_dst = temp_dir.path().join("config_dst.era");
        repack(RepackArgs {
            input: &high_kdf_src,
            output: &config_dst,
            passwords: &pws,
            key_paths: &[],
            key_passphrase: None,
            dest_password: &[],
            certificate_path: None,
            hybrid_certificate_paths: &[],
            threshold: None,
            shares: None,
            config_path: Some(&cfg_path),
            compact: false,
            compression_level: None,
            no_compression: true,
            erasure: Some("none"),
            max_volume_size: None,
            cdc_min: None,
            cdc_avg: None,
            cdc_max: None,
            packing_k: None,
            flush_threshold: None,
            block_target_size: None,
            force: false,
            max_output_bytes: None,
        })
        .await
        .unwrap();
        let config_reader = ArchiveReader::open(&config_dst, "strong_pw").await.unwrap();
        assert_eq!(
            config_reader.header().config().encryption.kdf_memory_cost,
            16_384,
            "explicit --config on repack must override inherited KDF"
        );
    }

    #[test]
    fn r5_m32_info_summary_and_repack_handle_fido2_and_unknown_recipient_slots() {
        let mut cfg = ArchiveConfig {
            erasure: None,
            ..Default::default()
        };
        cfg.encryption.kdf_memory_cost = 1024;
        cfg.encryption.kdf_time_cost = 1;
        let recipients = vec![
            era_volume::RecipientSlot::new(
                era_engine::RecipientType::Argon2idPassword,
                None,
                vec![1],
                vec![2],
            ),
            era_volume::RecipientSlot::new(
                era_engine::RecipientType::Fido2Hmac,
                None,
                vec![3],
                vec![4],
            ),
        ];
        let summary = format_access_control_summary(&recipients, era_engine::AccessPolicy::AnyOfN);
        assert!(summary.policy_summary.contains("AnyOfN"));
        assert_eq!(summary.total_recipients, 2);
        assert!(
            summary.recipient_summary.contains("Fido2Hmac: 1"),
            "info summary must report Fido2Hmac slot counts: {}",
            summary.recipient_summary
        );

        let dummy_dst = Path::new("/tmp/dummy_fido2_out.era");
        let builder = ArchiveWriter::builder(dummy_dst).config(cfg);
        let pws = [Zeroizing::new("pw".to_string())];
        let err = configure_inherited_repack_auth(
            builder,
            era_engine::AccessPolicy::AnyOfN,
            &recipients,
            &pws,
            &[],
        )
        .err()
        .expect("repack without explicit dest auth must reject Fido2Hmac slots");
        assert!(
            err.to_string().contains("unsupported recipient slot"),
            "unexpected error for Fido2Hmac auto-preservation: {err}"
        );
    }

    #[tokio::test]
    async fn r5_m32_create_duplicate_pw_without_threshold_and_repack_early_dest_validation() {
        let temp_dir = TempDir::new().unwrap();
        let input = temp_dir.path().join("file.txt");
        fs::write(&input, b"data").unwrap();
        let output = temp_dir.path().join("out.era");
        let inputs = vec![input];
        let dup_pws = [
            Zeroizing::new("same-pw".to_string()),
            Zeroizing::new("same-pw".to_string()),
        ];

        let err = create(CreateArgs {
            inputs: &inputs,
            output: &output,
            config_path: None,
            certificate_path: None,
            hybrid_certificate_paths: &[],
            passwords: &dup_pws,
            threshold: None,
            shares: None,
            compression_level: None,
            no_compression: false,
            erasure: None,
            volume_count: None,
            max_volume_size: None,
            cdc_min: None,
            cdc_avg: None,
            cdc_max: None,
            packing_k: None,
            flush_threshold: None,
            block_target_size: None,
            compact: false,
            skip_symlinks: false,
            force: false,
        })
        .await
        .expect_err("multiple --password without threshold must fail");
        assert!(
            err.to_string().contains("require --threshold and --shares"),
            "create -p dup -p dup without threshold should report missing threshold before duplicate check, got: {err}"
        );

        let missing_src = temp_dir.path().join("nonexistent_src.era");
        let dst = temp_dir.path().join("dst.era");
        let err = repack(RepackArgs {
            input: &missing_src,
            output: &dst,
            passwords: &[],
            key_paths: &[],
            key_passphrase: None,
            dest_password: &dup_pws,
            certificate_path: None,
            hybrid_certificate_paths: &[],
            threshold: None,
            shares: None,
            config_path: None,
            compact: false,
            compression_level: None,
            no_compression: false,
            erasure: None,
            max_volume_size: None,
            cdc_min: None,
            cdc_avg: None,
            cdc_max: None,
            packing_k: None,
            flush_threshold: None,
            block_target_size: None,
            force: false,
            max_output_bytes: None,
        })
        .await
        .expect_err("repack with invalid dest flags must fail before opening source");
        assert!(
            err.to_string().contains("require --threshold and --shares"),
            "repack must validate destination flags before opening source, got: {err}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn r5_m35_keygen_preserves_non_utf8_pub_and_rejects_dir_pub_without_orphaning_priv() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let temp_dir = TempDir::new().unwrap();

        // 1. Non-UTF-8 key filename should produce exact <priv>.pub without U+FFFD lossy conversion.
        let mut raw_name = b"key_".to_vec();
        raw_name.push(0xFF);
        let priv_path = temp_dir.path().join(OsString::from_vec(raw_name.clone()));
        let mut expected_pub_bytes = raw_name;
        expected_pub_bytes.extend_from_slice(b".pub");
        let expected_pub_path = temp_dir.path().join(OsString::from_vec(expected_pub_bytes));

        keygen("hybrid", Some(&priv_path), true, true, false)
            .await
            .expect("keygen with non-UTF-8 path should succeed");
        assert!(priv_path.exists());
        assert!(
            expected_pub_path.exists(),
            "keygen must append .pub using OsString so non-UTF-8 paths are preserved"
        );

        // 2. If <priv>.pub is an existing directory, keygen must reject without leaving an orphaned private key.
        let orphan_priv = temp_dir.path().join("orphan_key");
        let dir_pub = temp_dir.path().join("orphan_key.pub");
        fs::create_dir(&dir_pub).unwrap();
        let err = keygen("hybrid", Some(&orphan_priv), true, true, false)
            .await
            .expect_err("keygen must fail when .pub target is a directory");
        assert!(
            err.to_string().contains("non-regular")
                || err.to_string().contains("directory")
                || err.to_string().contains("public key"),
            "unexpected error for dir .pub: {err}"
        );
        assert!(
            !orphan_priv.exists(),
            "keygen must not leave orphaned private key when .pub target fails"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn r5_m36_create_failure_after_build_cleans_created_volumes() {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = TempDir::new().unwrap();
        let unreadable = temp_dir.path().join("unreadable.bin");
        fs::write(&unreadable, b"secret").unwrap();
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::File::open(&unreadable).is_ok() {
            // Skip when running as root (CAP_DAC_OVERRIDE ignores 0o000).
            return;
        }

        let output = temp_dir.path().join("failed_create.era");
        let inputs = vec![unreadable.clone()];
        let err = create(CreateArgs {
            inputs: &inputs,
            output: &output,
            config_path: None,
            certificate_path: None,
            hybrid_certificate_paths: &[],
            passwords: &[Zeroizing::new("test_password".to_string())],
            threshold: None,
            shares: None,
            compression_level: None,
            no_compression: true,
            erasure: Some("4:2"),
            volume_count: None,
            max_volume_size: None,
            cdc_min: None,
            cdc_avg: None,
            cdc_max: None,
            packing_k: None,
            flush_threshold: None,
            block_target_size: None,
            compact: false,
            skip_symlinks: false,
            force: false,
        })
        .await
        .expect_err("create on unreadable file must fail");
        let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644));
        assert!(
            err.to_string().contains("Failed to add file")
                || err.to_string().contains("Permission denied"),
            "unexpected error: {err}"
        );
        assert_eq!(
            count_volume_files(&output, 16),
            0,
            "failed create must clean up all created volumes after dropping writer"
        );
    }

    #[test]
    fn r2_audit_restore_staged_backup_preserves_backup_on_failure() {
        let temp_dir = TempDir::new().unwrap();
        let backup = temp_dir.path().join(".id_era.era-tmp.backup");
        let target_dir = temp_dir.path().join("id_era");
        fs::write(&backup, b"ORIGINAL-PRIVATE-KEY").unwrap();
        // Make target a directory so validate_existing_volume_target refuses to overwrite it.
        fs::create_dir(&target_dir).unwrap();

        let err = restore_staged_backup(&backup, &target_dir, "private key")
            .expect_err("restoring over non-regular target must fail");
        assert!(
            err.to_string().contains("non-regular"),
            "unexpected error: {err}"
        );
        assert!(
            backup.exists(),
            "restore failure must preserve the backup file rather than deleting it"
        );
        assert_eq!(fs::read(&backup).unwrap(), b"ORIGINAL-PRIVATE-KEY");
    }
}
