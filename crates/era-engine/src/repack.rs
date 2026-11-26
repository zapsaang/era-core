use crate::reader::{ArchiveReader, ExtractOptions};
use crate::writer::{collect_archive_volume_paths, ArchiveWriter, ArchiveWriterBuilder};
use era_common::{ArchiveConfig, EraError, Result};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use tempfile::TempDir;
use tracing::{info, warn};

#[derive(Debug)]
pub struct RepackStats {
    pub files_repacked: u64,
    pub extracted_bytes: u64,
    pub repacked_total_size: u64,
    pub blocks_written: u64,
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

async fn cleanup_partial_repack_outputs(output: &Path, preexisting: &HashSet<PathBuf>) {
    let output = output.to_path_buf();
    let preexisting = preexisting.clone();
    if let Err(err) = tokio::task::spawn_blocking(move || {
        for candidate in collect_archive_volume_paths(&output, Some(16)) {
            if preexisting.contains(&candidate) {
                continue;
            }
            if let Ok(meta) = std::fs::symlink_metadata(&candidate) {
                if !meta.file_type().is_symlink() && meta.file_type().is_file() {
                    if let Err(remove_err) = std::fs::remove_file(&candidate) {
                        if remove_err.kind() != std::io::ErrorKind::NotFound {
                            warn!(
                                "Failed to clean up partial repack output {}: {}",
                                candidate.display(),
                                remove_err
                            );
                        }
                    }
                }
            }
        }
    })
    .await
    {
        warn!("Partial repack cleanup task failed: {}", err);
    }
}

async fn build_and_write_repacked(
    builder: ArchiveWriterBuilder,
    extract_dir: &Path,
    output: &Path,
    preexisting: &HashSet<PathBuf>,
) -> Result<crate::writer::ArchiveStats> {
    let write_res: Result<crate::writer::ArchiveStats> = async {
        let mut writer = builder.build().await?;
        writer.add_path(extract_dir, true).await?;
        writer.finalize().await
    }
    .await;

    match write_res {
        Ok(stats) => Ok(stats),
        Err(err) => {
            cleanup_partial_repack_outputs(output, preexisting).await;
            Err(err)
        }
    }
}

async fn prepare_repack_with_snapshot(
    source: PathBuf,
    output: PathBuf,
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
        let temp_dir = tempfile::tempdir().map_err(EraError::Io)?;
        Ok((source_canonical, preexisting, temp_dir))
    })
    .await
    .map_err(|error| EraError::AsyncError(format!("repack preparation task failed: {error}")))?
}

#[cfg(test)]
async fn prepare_repack(source: PathBuf, output: PathBuf) -> Result<(PathBuf, TempDir)> {
    let (source_canonical, _preexisting, temp_dir) =
        prepare_repack_with_snapshot(source, output).await?;
    Ok((source_canonical, temp_dir))
}

/// Generic repack with externally-provided source auth and writer builder.
///
/// This allows the caller to specify different authentication for source
/// (via providers) and destination (via the pre-configured writer builder).
pub async fn repack_archive_with_builder(
    source: &Path,
    output: &Path,
    source_providers: Vec<Box<dyn crate::auth::AuthProvider>>,
    writer_builder: ArchiveWriterBuilder,
) -> Result<RepackStats> {
    let (_, preexisting, temp_dir) =
        prepare_repack_with_snapshot(source.to_path_buf(), output.to_path_buf()).await?;
    let extract_dir = temp_dir.path();

    info!("extracting source archive to temp dir");
    let mut reader = ArchiveReader::open_with_providers(source, source_providers).await?;
    let extract_opts = ExtractOptions::new(extract_dir).overwrite(true);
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

pub async fn repack_archive(
    source: &Path,
    output: &Path,
    password: &str,
    new_config: ArchiveConfig,
) -> Result<RepackStats> {
    let (_, preexisting, temp_dir) =
        prepare_repack_with_snapshot(source.to_path_buf(), output.to_path_buf()).await?;
    let extract_dir = temp_dir.path();

    info!("extracting source archive to temp dir");
    let mut reader = ArchiveReader::open(source, password).await?;
    let extract_opts = ExtractOptions::new(extract_dir).overwrite(true);
    let extract_stats = reader.extract_all(&extract_opts).await?;

    info!(
        "extracted {} files ({} bytes), re-archiving with new config",
        extract_stats.extracted, extract_stats.bytes_written
    );

    let builder = ArchiveWriter::builder(output)
        .password(password)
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

pub async fn repack_archive_with_passwords(
    source: &Path,
    output: &Path,
    passwords: &[&str],
    new_config: ArchiveConfig,
) -> Result<RepackStats> {
    let (_, preexisting, temp_dir) =
        prepare_repack_with_snapshot(source.to_path_buf(), output.to_path_buf()).await?;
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
        prepare_repack_with_snapshot(source.to_path_buf(), output.to_path_buf()).await?;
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
        prepare_repack_with_snapshot(source.to_path_buf(), output.to_path_buf()).await?;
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
