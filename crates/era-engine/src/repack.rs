use crate::reader::{ArchiveReader, ExtractOptions};
use crate::staged_output::{
    cleanup_staged_archive_files, commit_staged_archive_volumes, make_staged_archive_path,
};
use crate::writer::{collect_archive_volume_paths, ArchiveWriter, ArchiveWriterBuilder};
use era_common::{ArchiveConfig, EraError, Result};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use tempfile::TempDir;
use tracing::info;

#[derive(Debug)]
pub struct RepackStats {
    pub files_repacked: u64,
    pub extracted_bytes: u64,
    pub repacked_total_size: u64,
    pub blocks_written: u64,
}

/// Options controlling archive repack behavior.
#[derive(Debug, Clone, Default)]
pub struct RepackOptions {
    /// Replace pre-existing output archive volumes atomically when set.
    /// When `false` (default), repack refuses to overwrite existing output files.
    pub force: bool,
    /// Optional upper bound on total decoded payload bytes during extraction.
    pub max_output_bytes: Option<u64>,
}

impl RepackOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn force(mut self, force: bool) -> Self {
        self.force = force;
        self
    }

    pub fn max_output_bytes(mut self, max_output_bytes: Option<u64>) -> Self {
        self.max_output_bytes = max_output_bytes;
        self
    }
}

fn output_parent_dir(output: &Path) -> &Path {
    output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn collect_existing_output_paths(output: &Path) -> HashSet<PathBuf> {
    collect_archive_volume_paths(output, Some(16))
        .into_iter()
        .filter(|p| std::fs::symlink_metadata(p).is_ok())
        .collect()
}

async fn cleanup_partial_staged_outputs(staging_base: PathBuf) {
    if let Err(err) =
        tokio::task::spawn_blocking(move || cleanup_staged_archive_files(&staging_base)).await
    {
        tracing::warn!("Partial repack staging cleanup task failed: {}", err);
    }
}

async fn build_and_write_repacked(
    builder: ArchiveWriterBuilder,
    extract_dir: &Path,
    output: &Path,
    preexisting: &HashSet<PathBuf>,
) -> Result<crate::writer::ArchiveStats> {
    let output_owned = output.to_path_buf();
    let staging_base =
        tokio::task::spawn_blocking(move || make_staged_archive_path(&output_owned, "repack"))
            .await
            .map_err(|error| {
                EraError::AsyncError(format!("repack staging path task failed: {error}"))
            })??;

    let staged_builder = builder.with_output_path(&staging_base);
    let write_res: Result<crate::writer::ArchiveStats> = async {
        let mut writer = staged_builder.build().await?;
        writer.add_path(extract_dir, true).await?;
        writer.finalize().await
    }
    .await;

    let stats = match write_res {
        Ok(stats) => stats,
        Err(err) => {
            cleanup_partial_staged_outputs(staging_base).await;
            return Err(err);
        }
    };

    let staging_move = staging_base.clone();
    let output_owned = output.to_path_buf();
    let preexisting_owned = preexisting.clone();
    tokio::task::spawn_blocking(move || {
        commit_staged_archive_volumes(&staging_move, &output_owned, &preexisting_owned)
    })
    .await
    .map_err(|error| EraError::AsyncError(format!("repack commit task failed: {error}")))??;

    Ok(stats)
}

async fn prepare_repack_with_snapshot(
    source: PathBuf,
    output: PathBuf,
    force: bool,
) -> Result<(PathBuf, HashSet<PathBuf>, TempDir)> {
    tokio::task::spawn_blocking(move || {
        let source_canonical = std::fs::canonicalize(&source).map_err(EraError::Io)?;
        let source_volumes = collect_archive_volume_paths(&source_canonical, None);

        if let Ok(meta) = std::fs::symlink_metadata(&output) {
            if meta.file_type().is_symlink() {
                if let Ok(canon) = std::fs::canonicalize(&output) {
                    if canon == source_canonical || source_volumes.contains(&canon) {
                        return Err(EraError::InvalidConfig(
                            "source and output paths must differ".into(),
                        ));
                    }
                }
                return Err(EraError::Security(format!(
                    "Refusing symlink output path for repack: {}",
                    output.display()
                )));
            }
        }

        let output_parent = output_parent_dir(&output);
        if let Ok(meta) = std::fs::symlink_metadata(output_parent) {
            if !meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                return Err(EraError::InvalidConfig(format!(
                    "repack output parent is not a directory: {}",
                    output_parent.display()
                )));
            }
        }
        std::fs::create_dir_all(output_parent).map_err(EraError::Io)?;

        let output_volumes = collect_archive_volume_paths(&output, Some(16));
        for vol in &output_volumes {
            if let Ok(meta) = std::fs::symlink_metadata(vol) {
                if meta.file_type().is_symlink() {
                    if let Ok(canon) = std::fs::canonicalize(vol) {
                        if canon == source_canonical || source_volumes.contains(&canon) {
                            return Err(EraError::InvalidConfig(
                                "source and output paths must differ".into(),
                            ));
                        }
                    }
                    return Err(EraError::Security(format!(
                        "Refusing symlink output volume path for repack: {}",
                        vol.display()
                    )));
                }
            }
        }

        if let Some(file_name) = output.file_name() {
            let canon_parent = std::fs::canonicalize(output_parent).map_err(EraError::Io)?;
            let output_candidate = canon_parent.join(file_name);
            if output_candidate == source_canonical || source_volumes.contains(&output_candidate) {
                return Err(EraError::InvalidConfig(
                    "source and output paths must differ".into(),
                ));
            }
        }

        if std::fs::symlink_metadata(&output).is_ok() {
            let output_canonical = std::fs::canonicalize(&output).map_err(EraError::Io)?;
            if output_canonical == source_canonical || source_volumes.contains(&output_canonical) {
                return Err(EraError::InvalidConfig(
                    "source and output paths must differ".into(),
                ));
            }
        }

        if !source_volumes.is_disjoint(&output_volumes) {
            return Err(EraError::InvalidConfig(
                "source and output paths must differ".into(),
            ));
        }

        let preexisting = collect_existing_output_paths(&output);
        for existing in &preexisting {
            if let Ok(meta) = std::fs::symlink_metadata(existing) {
                if !meta.file_type().is_file() {
                    return Err(EraError::InvalidConfig(format!(
                        "Existing path at output volume is not a regular file: {}",
                        existing.display()
                    )));
                }
            }
        }

        if !preexisting.is_empty() && !force {
            return Err(EraError::InvalidConfig(format!(
                "Output archive already exists ({} volume file(s) for {}); refusing to overwrite without force",
                preexisting.len(),
                output.display()
            )));
        }

        let temp_dir = tempfile::tempdir().map_err(EraError::Io)?;
        Ok((source_canonical, preexisting, temp_dir))
    })
    .await
    .map_err(|error| EraError::AsyncError(format!("repack preparation task failed: {error}")))?
}

#[cfg(test)]
async fn prepare_repack(source: PathBuf, output: PathBuf) -> Result<(PathBuf, TempDir)> {
    let (source_canonical, _preexisting, temp_dir) =
        prepare_repack_with_snapshot(source, output, false).await?;
    Ok((source_canonical, temp_dir))
}

/// Generic repack with externally-provided source auth, writer builder, and repack options.
pub async fn repack_archive_with_builder_options(
    source: &Path,
    output: &Path,
    source_providers: Vec<Box<dyn crate::auth::AuthProvider>>,
    writer_builder: ArchiveWriterBuilder,
    options: &RepackOptions,
) -> Result<RepackStats> {
    let (_, preexisting, temp_dir) =
        prepare_repack_with_snapshot(source.to_path_buf(), output.to_path_buf(), options.force)
            .await?;
    let extract_dir = temp_dir.path();

    info!("extracting source archive to temp dir");
    let mut reader = ArchiveReader::open_with_providers(source, source_providers).await?;
    let extract_opts = ExtractOptions::new(extract_dir)
        .overwrite(true)
        .max_total_output_bytes(options.max_output_bytes);
    let extract_stats = reader.extract_all(&extract_opts).await?;

    info!(
        "extracted {} files ({} bytes), re-archiving with new config",
        extract_stats.extracted, extract_stats.bytes_written
    );

    let archive_stats =
        build_and_write_repacked(writer_builder, extract_dir, output, &preexisting).await?;

    Ok(RepackStats {
        files_repacked: extract_stats.extracted as u64,
        extracted_bytes: extract_stats.bytes_written,
        repacked_total_size: archive_stats.total_size,
        blocks_written: archive_stats.blocks_written,
    })
}

/// Generic repack with externally-provided source auth and writer builder.
///
/// Refuses to overwrite an existing destination archive unless [`repack_archive_with_builder_options`]
/// is called with `RepackOptions { force: true, .. }`.
pub async fn repack_archive_with_builder(
    source: &Path,
    output: &Path,
    source_providers: Vec<Box<dyn crate::auth::AuthProvider>>,
    writer_builder: ArchiveWriterBuilder,
) -> Result<RepackStats> {
    repack_archive_with_builder_options(
        source,
        output,
        source_providers,
        writer_builder,
        &RepackOptions::default(),
    )
    .await
}

/// Repack a password-protected archive with explicit options (`force`, `max_output_bytes`).
pub async fn repack_archive_with_options(
    source: &Path,
    output: &Path,
    password: &str,
    new_config: ArchiveConfig,
    options: &RepackOptions,
) -> Result<RepackStats> {
    let providers: Vec<Box<dyn crate::auth::AuthProvider>> = vec![Box::new(
        crate::auth::PasswordProvider::new(password.to_string()),
    )];
    let builder = ArchiveWriter::builder(output)
        .password(password)
        .config(new_config);
    repack_archive_with_builder_options(source, output, providers, builder, options).await
}

pub async fn repack_archive(
    source: &Path,
    output: &Path,
    password: &str,
    new_config: ArchiveConfig,
) -> Result<RepackStats> {
    repack_archive_with_options(
        source,
        output,
        password,
        new_config,
        &RepackOptions::default(),
    )
    .await
}

pub async fn repack_archive_with_passwords(
    source: &Path,
    output: &Path,
    passwords: &[&str],
    new_config: ArchiveConfig,
) -> Result<RepackStats> {
    let (_, preexisting, temp_dir) =
        prepare_repack_with_snapshot(source.to_path_buf(), output.to_path_buf(), false).await?;
    let extract_dir = temp_dir.path();

    let providers: Vec<Box<dyn crate::auth::AuthProvider>> = passwords
        .iter()
        .map(|p| Box::new(crate::auth::PasswordProvider::new(p.to_string())) as _)
        .collect();
    let mut reader = ArchiveReader::open_with_providers(source, providers).await?;
    let access_policy = reader.header().access_policy();
    let recipients = reader.header().recipients().to_vec();
    let extract_opts = ExtractOptions::new(extract_dir).overwrite(true);
    let extract_stats = reader.extract_all(&extract_opts).await?;

    let mut builder = ArchiveWriter::builder(output).config(new_config);

    match access_policy {
        era_volume::AccessPolicy::AnyOfN => {
            if recipients.len() == 1
                && matches!(
                    recipients[0].r_type(),
                    era_volume::RecipientType::Argon2idPassword
                )
            {
                if passwords.len() != 1 {
                    return Err(EraError::InvalidConfig(
                        "Source archive requires exactly one password for repack_archive_with_passwords. Use explicit auth configuration.".into(),
                    ));
                }
                builder = builder.password(passwords[0]);
            } else {
                return Err(EraError::InvalidConfig(
                    "Source archive auth mode is not supported by repack_archive_with_passwords. Use explicit auth configuration.".into(),
                ));
            }
        }
        era_volume::AccessPolicy::Threshold(t) => {
            let n = recipients.len();
            if (t as usize) < n {
                return Err(EraError::InvalidConfig(
                    "Source archive uses a threshold password policy where fewer than all passwords are required to unlock. Auto-preservation is disabled for security; use explicit auth configuration.".into(),
                ));
            }
            if n != passwords.len()
                || !recipients
                    .iter()
                    .all(|r| matches!(r.r_type(), era_volume::RecipientType::Argon2idPassword))
            {
                return Err(EraError::InvalidConfig(
                    "Source archive threshold password auth does not match provided passwords. Use explicit auth configuration.".into(),
                ));
            }
            builder = builder.password(passwords[0]);
            for pw in &passwords[1..] {
                builder = builder.add_password(*pw);
            }
            builder = builder.access_policy(era_volume::AccessPolicy::Threshold(t));
        }
        _ => {
            return Err(EraError::InvalidConfig(
                "Unsupported source access policy for repack".into(),
            ));
        }
    }

    let archive_stats =
        build_and_write_repacked(builder, extract_dir, output, &preexisting).await?;

    Ok(RepackStats {
        files_repacked: extract_stats.extracted as u64,
        extracted_bytes: extract_stats.bytes_written,
        repacked_total_size: archive_stats.total_size,
        blocks_written: archive_stats.blocks_written,
    })
}

pub async fn repack_archive_with_private_keys(
    source: &Path,
    output: &Path,
    keypairs: &[era_crypto::EitherKeyPair],
    new_config: ArchiveConfig,
) -> Result<RepackStats> {
    let (_, preexisting, temp_dir) =
        prepare_repack_with_snapshot(source.to_path_buf(), output.to_path_buf(), false).await?;
    let extract_dir = temp_dir.path();

    let mut providers: Vec<Box<dyn crate::auth::AuthProvider>> = Vec::new();
    for kp in keypairs {
        match kp {
            era_crypto::EitherKeyPair::Legacy(k) => {
                providers.push(Box::new(crate::auth::CertificateProvider::new(k.clone())) as _);
            }
            era_crypto::EitherKeyPair::Hybrid(k) => {
                providers
                    .push(Box::new(crate::auth::HybridCertificateProvider::new(*k.clone())) as _);
            }
        }
    }

    let mut reader = ArchiveReader::open_with_providers(source, providers).await?;
    let access_policy = reader.header().access_policy();
    let recipients = reader.header().recipients().to_vec();
    let extract_opts = ExtractOptions::new(extract_dir).overwrite(true);
    let extract_stats = reader.extract_all(&extract_opts).await?;

    let mut builder = ArchiveWriter::builder(output).config(new_config);

    match access_policy {
        era_volume::AccessPolicy::AnyOfN => {
            if recipients.len() == 1 {
                let slot = &recipients[0];
                match slot.r_type() {
                    era_volume::RecipientType::X25519PubKey => {
                        let key_id = slot.key_id().ok_or_else(|| {
                            EraError::InvalidConfig("Source certificate slot missing key_id".into())
                        })?;
                        let matched = keypairs.iter().find(|kp| {
                            if let era_crypto::EitherKeyPair::Legacy(k) = kp {
                                k.certificate().key_id().get(..8) == Some(key_id.as_slice())
                            } else {
                                false
                            }
                        });
                        if let Some(era_crypto::EitherKeyPair::Legacy(k)) = matched {
                            builder = builder.certificate(k.certificate());
                        } else {
                            return Err(EraError::InvalidConfig(
                                "No matching legacy keypair found for source certificate slot. Use explicit auth configuration.".into(),
                            ));
                        }
                    }
                    era_volume::RecipientType::HybridKem => {
                        let hybrid_keypairs: Vec<_> = keypairs
                            .iter()
                            .filter_map(|kp| match kp {
                                era_crypto::EitherKeyPair::Hybrid(k) => Some(k),
                                _ => None,
                            })
                            .collect();
                        if hybrid_keypairs.len() != 1 {
                            return Err(EraError::InvalidConfig(
                                "Source archive requires exactly one hybrid keypair for repack_archive_with_private_keys. Use explicit auth configuration.".into(),
                            ));
                        }
                        builder = builder.hybrid_certificate(hybrid_keypairs[0].certificate());
                    }
                    _ => {
                        return Err(EraError::InvalidConfig(
                            "Source archive auth mode is not supported by repack_archive_with_private_keys. Use explicit auth configuration.".into(),
                        ));
                    }
                }
            } else {
                return Err(EraError::InvalidConfig(
                    "Source archive auth mode is not supported by repack_archive_with_private_keys. Use explicit auth configuration.".into(),
                ));
            }
        }
        era_volume::AccessPolicy::Threshold(t) => {
            let n = recipients.len();
            if (t as usize) < n {
                return Err(EraError::InvalidConfig(
                    "Source archive uses a threshold hybrid certificate policy where fewer than all certificates are required to unlock. Auto-preservation is disabled for security; use explicit auth configuration.".into(),
                ));
            }
            if !recipients
                .iter()
                .all(|r| matches!(r.r_type(), era_volume::RecipientType::HybridKem))
            {
                return Err(EraError::InvalidConfig(
                    "Source archive threshold auth is not supported by repack_archive_with_private_keys. Only threshold hybrid certificates are supported. Use explicit auth configuration.".into(),
                ));
            }
            let hybrid_keypairs: Vec<_> = keypairs
                .iter()
                .filter_map(|kp| match kp {
                    era_crypto::EitherKeyPair::Hybrid(k) => Some(k),
                    _ => None,
                })
                .collect();
            if hybrid_keypairs.len() != n {
                return Err(EraError::InvalidConfig(format!(
                    "Source archive has {} hybrid certificate slots but {} hybrid keypairs were provided. Use explicit auth configuration.",
                    n, hybrid_keypairs.len()
                )));
            }
            builder = builder.hybrid_certificate(hybrid_keypairs[0].certificate());
            for k in &hybrid_keypairs[1..] {
                builder = builder.add_hybrid_certificate(k.certificate());
            }
            builder = builder.access_policy(era_volume::AccessPolicy::Threshold(t));
        }
        _ => {
            return Err(EraError::InvalidConfig(
                "Unsupported source access policy for repack".into(),
            ));
        }
    }

    let archive_stats =
        build_and_write_repacked(builder, extract_dir, output, &preexisting).await?;

    Ok(RepackStats {
        files_repacked: extract_stats.extracted as u64,
        extracted_bytes: extract_stats.bytes_written,
        repacked_total_size: archive_stats.total_size,
        blocks_written: archive_stats.blocks_written,
    })
}

pub async fn repack_archive_with_keypair(
    source: &Path,
    output: &Path,
    keypair: &era_crypto::certificate::EraKeyPair,
    new_config: ArchiveConfig,
) -> Result<RepackStats> {
    let (_, preexisting, temp_dir) =
        prepare_repack_with_snapshot(source.to_path_buf(), output.to_path_buf(), false).await?;
    let extract_dir = temp_dir.path();

    let mut reader = ArchiveReader::open_with_keypair(source, keypair).await?;
    let extract_opts = ExtractOptions::new(extract_dir).overwrite(true);
    let extract_stats = reader.extract_all(&extract_opts).await?;

    let builder = ArchiveWriter::builder(output)
        .certificate(keypair.certificate())
        .config(new_config);
    let archive_stats =
        build_and_write_repacked(builder, extract_dir, output, &preexisting).await?;

    Ok(RepackStats {
        files_repacked: extract_stats.extracted as u64,
        extracted_bytes: extract_stats.bytes_written,
        repacked_total_size: archive_stats.total_size,
        blocks_written: archive_stats.blocks_written,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::ErrorKind;
    use tempfile::TempDir;

    #[tokio::test]
    async fn prepare_repack_returns_io_not_found_when_source_does_not_exist() {
        // Given
        let sandbox = TempDir::new().expect("sandbox should be created");
        let source = sandbox.path().join("missing.era");
        let output = sandbox.path().join("output.era");

        // When
        let result = prepare_repack(source, output).await;

        // Then
        match result {
            Err(EraError::Io(error)) => assert_eq!(error.kind(), ErrorKind::NotFound),
            Err(error) => panic!("expected I/O error, got {error:?}"),
            Ok(_) => panic!("missing source should fail"),
        }
    }

    #[tokio::test]
    async fn prepare_repack_rejects_literal_same_source_and_output_path() {
        // Given
        let sandbox = TempDir::new().expect("sandbox should be created");
        let source = sandbox.path().join("archive.era");
        fs::write(&source, b"archive").expect("source should be written");

        // When
        let result = prepare_repack(source.clone(), source).await;

        // Then
        match result {
            Err(EraError::InvalidConfig(message)) => {
                assert_eq!(message, "source and output paths must differ")
            }
            Err(error) => panic!("expected invalid configuration, got {error:?}"),
            Ok(_) => panic!("identical source and output should fail"),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn prepare_repack_rejects_symlink_equivalent_source_and_output_paths() {
        use std::os::unix::fs::symlink;

        // Given
        let sandbox = TempDir::new().expect("sandbox should be created");
        let source = sandbox.path().join("archive.era");
        let output = sandbox.path().join("archive-link.era");
        fs::write(&source, b"archive").expect("source should be written");
        symlink(&source, &output).expect("output symlink should be created");

        // When
        let result = prepare_repack(source, output).await;

        // Then
        match result {
            Err(EraError::InvalidConfig(message)) => {
                assert_eq!(message, "source and output paths must differ")
            }
            Err(error) => panic!("expected invalid configuration, got {error:?}"),
            Ok(_) => panic!("symlink-equivalent source and output should fail"),
        }
    }

    #[tokio::test]
    async fn prepare_repack_creates_missing_output_parent() {
        // Given
        let sandbox = TempDir::new().expect("sandbox should be created");
        let source = sandbox.path().join("archive.era");
        let output_parent = sandbox.path().join("missing").join("parent");
        let output = output_parent.join("output.era");
        fs::write(&source, b"archive").expect("source should be written");
        let expected_source = fs::canonicalize(&source).expect("source should canonicalize");

        // When
        let (canonical_source, temp_dir) = prepare_repack(source, output)
            .await
            .expect("repack preparation should succeed");

        // Then
        assert_eq!(canonical_source, expected_source);
        assert!(output_parent.is_dir());
        assert!(temp_dir.path().is_dir());
    }

    #[test]
    fn output_parent_dir_maps_bare_filename_to_current_dir() {
        assert_eq!(output_parent_dir(Path::new("bare.era")), Path::new("."));
        assert_eq!(
            output_parent_dir(Path::new("sub/out.era")),
            Path::new("sub")
        );
    }
}
