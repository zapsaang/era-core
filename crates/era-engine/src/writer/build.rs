use super::{
    build_append_auth_providers, build_unlock_auth_providers, chunker_config_from_archive,
    discover_start_fresh_siblings, ensure_no_stale_cow_tmp_files,
    next_metadata_block_id_from_footers, recover_append_index_entries, remove_stale_sibling_file,
    validate_builder_password, wrap_password_recipient_slot, ArchiveWriter, ArchiveWriterBuilder,
    AuthMode,
};
use crate::checkpoint::CheckpointManager;
use crate::chunk_index::{create_chunk_index_with_context, ChunkIndex};
use crate::encryption_context::{EncryptionContext, METADATA_BLOCK_ID_BASE};
use crate::erasure_stage::ErasureStage;
use crate::index_stage::IndexStage;
use crate::packing_stage::PackingStage;
use crate::reader::ArchiveReader;
use crate::recovery::RecoveryStrategy;
use crate::sequence::INITIAL_FINALIZE_SEQUENCE;
use crate::small_file_packer::SmallFilePacker;
use crate::volume_capacity::VolumeCapacity;
use crate::volume_stage::VolumeStage;
use crate::write_pipeline::WritePipeline;
use crate::writer::checkpoint_append::{
    scan_retained_create_resume_region, scan_retained_data_region, RetainedVolume,
};
use era_common::{
    ArchiveConfig, ArchiveId, ArchiveManifest, BlockLocation, ChunkHash, EraError,
    ErasureCodeConfig, MatrixDistributionStrategy, Result, VolumeId,
};
use era_crypto::certificate::{EraKeyPair, KeyEncapsulation};
use era_crypto::hybrid_certificate::{HybridCertificate, HybridKeyPair};
use era_crypto::{KdfParams, KeySession, Salt, VolumeKey};
use era_ingest::{Catalog, FileReader};
use era_storage::LocalStorageBackend;
use era_volume::{
    validate_erasure_volume_count, EncryptedVolumeKey, ExistingAppendVolume, Footer, RecipientSlot,
    RecipientType, SuperHeader, VolumePool, VolumePoolConfig, VolumeReader,
};
use rand::rngs::OsRng;
use rand::RngCore;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{info, warn};
use zeroize::{Zeroize, Zeroizing};

struct PreparedBuildState {
    archive_id: ArchiveId,
    config: ArchiveConfig,
    enable_erasure: bool,
    master_key: Zeroizing<[u8; 32]>,
    archive_salt: Salt,
    recipients: Vec<RecipientSlot>,
    recovered_session: Option<(KeySession, VolumeKey)>,
    append_header: Option<SuperHeader>,
    append_footer: Option<Footer>,
    append_catalog: Option<Catalog>,
    existing_manifest: Option<ArchiveManifest>,
    append_retained_end: u64,
    append_retained_ends: Vec<u64>,
    append_existing_volumes: Vec<ExistingAppendVolume>,
    append_data_block_count: u32,
    append_metadata_block_id: u64,
    append_checkpoint_exists: bool,
    recovered_index_entries: Vec<(ChunkHash, BlockLocation)>,
    create_resume_manager: Option<CheckpointManager>,
    create_resume_checkpoint_horizon: u64,
    create_resume_block_locations: Vec<BlockLocation>,
    create_resume_checkpoint_exists: bool,
    create_resume_strategy: RecoveryStrategy,
    start_fresh_siblings_to_remove: Vec<PathBuf>,
}

struct InitializedKeys {
    session: KeySession,
    volume_key: VolumeKey,
    encrypted_volume_key: EncryptedVolumeKey,
    key_encapsulation: Option<KeyEncapsulation>,
}

impl ArchiveWriterBuilder {
    pub(super) async fn build_inner(mut self) -> Result<ArchiveWriter> {
        self.output_path = era_volume::volume_path(&self.output_path, 0);
        let output_preexisted = tokio::fs::try_exists(&self.output_path).await?;
        let append_to_existing = self.append_existing && output_preexisted;

        validate_builder_inputs(&self, append_to_existing)?;

        let output_dir = CheckpointManager::parent_dir_or_dot(&self.output_path);
        let backend = LocalStorageBackend::new(output_dir);

        let mut state = if append_to_existing {
            prepare_append_state(&self, output_dir, &backend).await?
        } else {
            prepare_create_state(&self, &backend, output_preexisted).await?
        };

        let keys = initialize_key_material_and_recipients(&self, &mut state).await?;
        state.master_key.zeroize();

        let erasure_config = resolve_erasure_config(&self);
        assemble_archive_writer(
            self,
            backend,
            state,
            keys,
            append_to_existing,
            erasure_config,
        )
        .await
    }
}

fn validate_builder_inputs(builder: &ArchiveWriterBuilder, append_to_existing: bool) -> Result<()> {
    // SECURITY/ROBUSTNESS: bound all archive config parameters (packing,
    // chunking, compression, block, erasure) before allocating pipeline state.
    builder.config.validate()?;

    if !append_to_existing {
        crate::volume_capacity::validate_max_volume_size(
            builder
                .max_volume_size
                .unwrap_or(builder.config.volume.max_size),
        )?;
    } else if let Some(size) = builder.max_volume_size {
        crate::volume_capacity::validate_max_volume_size(size)?;
    }

    if builder.auth_mode_explicit {
        let password_to_validate = match &builder.auth_mode {
            AuthMode::Password(password) => Some(password.as_str()),
            AuthMode::Hybrid { password, .. } => Some(password.as_str()),
            AuthMode::HybridKemWithPassword { password, .. } => Some(password.as_str()),
            AuthMode::Certificate(_) | AuthMode::HybridKemCertificate(_) => None,
        };
        if let Some(password) = password_to_validate {
            validate_builder_password(password, "primary")?;
        }
    }
    for (idx, extra_pw) in builder.additional_passwords.iter().enumerate() {
        validate_builder_password(extra_pw.as_str(), &format!("additional #{idx}"))?;
    }
    Ok(())
}

fn resolve_erasure_config(builder: &ArchiveWriterBuilder) -> ErasureCodeConfig {
    if builder.enable_erasure == Some(true) {
        builder.erasure_config
    } else if let Some(cfg) = builder.config.erasure {
        cfg
    } else {
        builder.erasure_config
    }
}

fn new_prepared_state(builder: &ArchiveWriterBuilder) -> PreparedBuildState {
    let config_erasure = builder.config.erasure;
    let enable_erasure = match builder.enable_erasure {
        Some(explicit) => explicit,
        None => config_erasure.is_some(),
    };
    PreparedBuildState {
        archive_id: ArchiveId::new(),
        config: builder.config.clone(),
        enable_erasure,
        master_key: Zeroizing::new([0u8; 32]),
        archive_salt: Salt::generate(),
        recipients: Vec::new(),
        recovered_session: None,
        append_header: None,
        append_footer: None,
        append_catalog: None,
        existing_manifest: None,
        append_retained_end: era_volume::DATA_REGION_START,
        append_retained_ends: Vec::new(),
        append_existing_volumes: Vec::new(),
        append_data_block_count: 0,
        append_metadata_block_id: METADATA_BLOCK_ID_BASE,
        append_checkpoint_exists: false,
        recovered_index_entries: Vec::new(),
        create_resume_manager: None,
        create_resume_checkpoint_horizon: era_volume::DATA_REGION_START,
        create_resume_block_locations: Vec::new(),
        create_resume_checkpoint_exists: false,
        create_resume_strategy: RecoveryStrategy::StartFresh,
        start_fresh_siblings_to_remove: Vec::new(),
    }
}

async fn prepare_append_state(
    builder: &ArchiveWriterBuilder,
    output_dir: &Path,
    backend: &LocalStorageBackend,
) -> Result<PreparedBuildState> {
    let mut state = new_prepared_state(builder);

    // 1. Validate volume 0 DNA before unlocking credentials
    let base_filename =
        builder
            .output_path
            .file_name()
            .ok_or(EraError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Invalid output path",
            )))?;
    let base_str = base_filename.to_string_lossy();
    let _ = VolumePool::<LocalStorageBackend>::recover_interrupted_finalize(
        backend,
        Path::new(base_str.as_ref()),
    )
    .await?;
    ensure_no_stale_cow_tmp_files(output_dir, base_str.as_ref()).await?;
    let vol0_reader =
        VolumeReader::<era_storage::LocalStorageReader>::open(backend, Path::new(base_filename))
            .await
            .map_err(|e| {
                EraError::InvalidFormat(format!(
                    "Failed to open volume 0 for append (Path: {:?}): {}",
                    base_filename, e
                ))
            })?;

    let loaded_header = vol0_reader.header().clone();
    if matches!(
        loaded_header.access_policy(),
        era_volume::AccessPolicy::Threshold(_)
    ) {
        return Err(EraError::InvalidFormat(
            "Threshold authentication not supported for append mode".into(),
        ));
    }
    if loaded_header.config().erasure.is_some() || builder.enable_erasure == Some(true) {
        return Err(EraError::InvalidFormat(
            "Append mode is not supported for erasure-coded archives".into(),
        ));
    }
    if !builder.additional_passwords.is_empty()
        || !builder.additional_hybrid_certificates.is_empty()
    {
        return Err(EraError::InvalidConfig(
            "Additional passwords or hybrid certificates require AccessPolicy::Threshold(t) and are unsupported in append mode"
                .into(),
        ));
    }
    drop(vol0_reader);

    // 2. Inherit archive DNA and verify its embedded config is well-formed
    state.config = loaded_header.config().clone();
    if let Some(explicit_size) = builder.max_volume_size {
        state.config.volume.max_size = explicit_size;
    }
    state.config.validate()?;
    state.enable_erasure = false;
    state.archive_id = loaded_header.archive_id();
    state.archive_salt = Salt::from_bytes(*loaded_header.salt());
    state.recipients = loaded_header.recipients().to_vec();

    // 3. Unlock and recover authoritative metadata via ArchiveReader
    let providers = build_append_auth_providers(
        &builder.auth_mode,
        builder.auth_mode_explicit,
        builder.append_keypair.as_ref(),
        builder.append_hybrid_keypair.as_ref(),
    )?;
    let mut reader = ArchiveReader::open_with_providers(&builder.output_path, providers).await?;
    reader.preflight_metadata_recovery().await?;

    let expected_volumes = usize::from(loaded_header.total_volumes().max(1));
    if reader.volume_readers().len() != expected_volumes {
        return Err(EraError::CorruptedHeader(format!(
            "Expected {} volumes for non-EC append, found {}",
            expected_volumes,
            reader.volume_readers().len()
        )));
    }

    let mut manifest_opt = reader.manifest().cloned();
    state.append_checkpoint_exists = reader
        .volume_readers()
        .iter()
        .any(|vr| vr.footer().is_some_and(|f| f.last_checkpoint_offset() > 0));
    if builder.enable_checkpoint
        && builder.recovery_options_explicit
        && builder.recovery_options.strategy == RecoveryStrategy::Abort
        && state.append_checkpoint_exists
    {
        return Err(EraError::CheckpointError(
            "Checkpoint exists. Use Resume strategy to continue or StartFresh to discard.".into(),
        ));
    }

    let append_resume_requested = builder.enable_checkpoint
        && state.append_checkpoint_exists
        && (!builder.recovery_options_explicit
            || builder.recovery_options.strategy == RecoveryStrategy::Resume);

    let mut global_block_spans: Vec<(VolumeId, u64, u32)> = Vec::new();
    let mut legacy_ckpt_matches: Vec<(usize, u64, u32)> = Vec::new();
    for (idx, vr) in reader.volume_readers().iter().enumerate() {
        let header = vr.header().clone();
        if usize::from(header.volume_sequence()) != idx {
            return Err(EraError::CorruptedHeader(format!(
                "Non-contiguous volume sequence at index {idx}: found {}",
                header.volume_sequence()
            )));
        }
        let footer = vr.footer().cloned().ok_or_else(|| {
            EraError::CorruptedHeader(format!(
                "Existing archive volume {idx} has no footer - cannot append"
            ))
        })?;
        let manifest_committed_end = manifest_opt
            .as_ref()
            .and_then(|m| m.volume_committed_ends.get(idx).copied());
        if let Some(committed_end) = manifest_committed_end {
            if footer.data_end_offset() < committed_end {
                return Err(EraError::IntegrityError(format!(
                    "Volume {} footer data_end_offset {} is less than manifest committed end {}. \
                     This indicates footer corruption or manifest mismatch.",
                    idx,
                    footer.data_end_offset(),
                    committed_end
                )));
            }
        }
        let retained = scan_retained_data_region(RetainedVolume {
            reader: vr,
            footer: &footer,
            manifest_committed_end,
        })
        .await?;
        state.append_data_block_count = state
            .append_data_block_count
            .checked_add(retained.block_count)
            .ok_or_else(|| EraError::InvalidFormat("data block count overflow".into()))?;
        state.append_retained_ends.push(retained.end);
        let vol_id = header.volume_id();
        for (offset, len) in retained.block_spans {
            global_block_spans.push((vol_id, offset, len));
        }
        if let Some(legacy_ckpt_offset) = retained.legacy_terminal_checkpoint_offset {
            legacy_ckpt_matches.push((idx, legacy_ckpt_offset, retained.block_count));
        }
        state.append_existing_volumes.push(ExistingAppendVolume {
            header,
            footer,
            retained_end: retained.end,
            block_count: retained.block_count,
        });
    }

    let last_vol = state
        .append_existing_volumes
        .last()
        .ok_or_else(|| EraError::CorruptedHeader("Missing existing volumes for append".into()))?;
    let last_header = last_vol.header.clone();
    let last_footer = last_vol.footer.clone();
    state.append_retained_end = last_vol.retained_end;

    let session = reader.session().try_clone()?;
    let volume_key = session.unwrap_volume_key(
        last_header.encrypted_volume_key().nonce(),
        last_header.encrypted_volume_key().ciphertext(),
    )?;
    state.recovered_session = Some((session, volume_key));

    // Authenticate any legacy terminal checkpoint before truncation, without importing
    // old progress into a new append session.
    if !legacy_ckpt_matches.is_empty() {
        if state.append_checkpoint_exists {
            CheckpointManager::load_from_durable_checkpoint(
                &builder.output_path,
                reader.session(),
                reader.volume_key(),
                *reader.header().salt(),
                reader.archive_id_bytes(),
                reader.epoch_id(),
            )
            .await?;
        }
        for (idx, legacy_ckpt_offset, _) in legacy_ckpt_matches {
            if !state.append_checkpoint_exists {
                let vr = &reader.volume_readers()[idx];
                crate::checkpoint::read_checkpoint(
                    vr,
                    reader.session(),
                    reader.volume_key(),
                    *vr.header().salt(),
                    reader.archive_id_bytes(),
                    reader.epoch_id(),
                    legacy_ckpt_offset,
                    None,
                )
                .await?;
            }
            if let Some(manifest) = manifest_opt.as_mut() {
                if let Some(old_end) = manifest.volume_committed_ends.get_mut(idx) {
                    *old_end = state.append_retained_ends[idx];
                }
                manifest.committed_horizon = manifest
                    .volume_committed_ends
                    .iter()
                    .copied()
                    .max()
                    .unwrap_or(era_volume::DATA_REGION_START);
            }
        }
    } else if append_resume_requested {
        CheckpointManager::load_from_durable_checkpoint(
            &builder.output_path,
            reader.session(),
            reader.volume_key(),
            *reader.header().salt(),
            reader.archive_id_bytes(),
            reader.epoch_id(),
        )
        .await?;
    }

    let catalog = reader.catalog().cloned().unwrap_or_default();
    state.recovered_index_entries = recover_append_index_entries(
        &reader,
        &catalog,
        &state.append_retained_ends,
        &global_block_spans,
        &state.config.compression,
    )
    .await?;

    state.existing_manifest = manifest_opt;
    state.append_metadata_block_id = next_metadata_block_id_from_footers(
        reader.volume_readers().iter().filter_map(|vr| vr.footer()),
    );
    state.append_catalog = Some(catalog);
    state.append_footer = Some(last_footer);
    state.append_header = Some(last_header);
    Ok(state)
}

async fn prepare_create_state(
    builder: &ArchiveWriterBuilder,
    backend: &LocalStorageBackend,
    output_preexisted: bool,
) -> Result<PreparedBuildState> {
    let mut state = new_prepared_state(builder);

    if !builder.enable_checkpoint {
        if output_preexisted
            && builder.recovery_options_explicit
            && builder.recovery_options.strategy == RecoveryStrategy::StartFresh
        {
            state.start_fresh_siblings_to_remove =
                discover_start_fresh_siblings(&builder.output_path).await?;
        }
        OsRng.fill_bytes(state.master_key.as_mut());
        return Ok(state);
    }

    let checkpoint_hit = if output_preexisted {
        CheckpointManager::find_checkpoint_volume(&builder.output_path).await?
    } else {
        None
    };
    state.create_resume_checkpoint_exists = checkpoint_hit.is_some();
    state.create_resume_strategy = if builder.recovery_options_explicit {
        builder.recovery_options.strategy
    } else if state.create_resume_checkpoint_exists {
        RecoveryStrategy::Resume
    } else {
        RecoveryStrategy::StartFresh
    };

    match state.create_resume_strategy {
        RecoveryStrategy::Abort => {
            if state.create_resume_checkpoint_exists {
                return Err(EraError::CheckpointError(
                    "Checkpoint exists. Use Resume strategy to continue or StartFresh to discard."
                        .into(),
                ));
            }
            OsRng.fill_bytes(state.master_key.as_mut());
        }
        RecoveryStrategy::StartFresh => {
            if output_preexisted {
                state.start_fresh_siblings_to_remove =
                    discover_start_fresh_siblings(&builder.output_path).await?;
            }
            OsRng.fill_bytes(state.master_key.as_mut());
        }
        RecoveryStrategy::Resume => {
            if let Some((ckpt_vol_path, ckpt_footer)) = checkpoint_hit {
                prepare_create_resume_from_checkpoint(
                    builder,
                    backend,
                    &mut state,
                    ckpt_vol_path,
                    ckpt_footer,
                )
                .await?;
            } else if output_preexisted {
                return Err(EraError::CheckpointError(
                    "Resume requested but no prior checkpoint exists. Use StartFresh to begin a new archive."
                        .into(),
                ));
            } else {
                OsRng.fill_bytes(state.master_key.as_mut());
            }
        }
    }

    Ok(state)
}

async fn prepare_create_resume_from_checkpoint(
    builder: &ArchiveWriterBuilder,
    backend: &LocalStorageBackend,
    state: &mut PreparedBuildState,
    ckpt_vol_path: PathBuf,
    ckpt_footer: Footer,
) -> Result<()> {
    let base_filename = builder.output_path.file_name().ok_or_else(|| {
        EraError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Invalid output path",
        ))
    })?;
    let vol0_reader =
        VolumeReader::<era_storage::LocalStorageReader>::open(backend, Path::new(base_filename))
            .await?;
    let loaded_header = vol0_reader.header().clone();
    let vol0_footer = vol0_reader.footer().cloned();
    if ckpt_footer.has_manifest()
        || ckpt_footer.has_catalog_location()
        || vol0_footer
            .as_ref()
            .is_some_and(|f| f.has_manifest() || f.has_catalog_location())
    {
        return Err(EraError::CheckpointError(
            "Archive is already finalized; pass .append_existing(true) to append or use RecoveryStrategy::StartFresh to overwrite"
                .into(),
        ));
    }
    if loaded_header.config().erasure.is_some()
        || loaded_header.total_volumes() > 1
        || ckpt_vol_path != builder.output_path
    {
        return Err(EraError::InvalidFormat(
            "Create-mode resume is only supported for single-volume non-erasure archives; use StartFresh to restart"
                .into(),
        ));
    }

    state.config = loaded_header.config().clone();
    if let Some(explicit_size) = builder.max_volume_size {
        state.config.volume.max_size = explicit_size;
    }
    state.config.validate()?;
    state.enable_erasure = false;
    state.archive_id = loaded_header.archive_id();
    state.archive_salt = Salt::from_bytes(*loaded_header.salt());
    state.recipients = loaded_header.recipients().to_vec();

    if !builder.additional_hybrid_certificates.is_empty() {
        return Err(EraError::InvalidConfig(
            "Additional hybrid certificates are unsupported when resuming archive creation".into(),
        ));
    }
    if matches!(
        loaded_header.access_policy(),
        era_volume::AccessPolicy::AnyOfN
    ) && !builder.additional_passwords.is_empty()
    {
        return Err(EraError::InvalidConfig(
            "Additional passwords require AccessPolicy::Threshold(t) and are unsupported on AnyOfN resume"
                .into(),
        ));
    }

    let providers = build_unlock_auth_providers(
        &builder.auth_mode,
        builder.auth_mode_explicit,
        &builder.additional_passwords,
        builder.append_keypair.as_ref(),
        builder.append_hybrid_keypair.as_ref(),
    )?;
    let (session, volume_key) =
        crate::auth::unlock_header_session_async(loaded_header.clone(), providers).await?;
    let mgr = CheckpointManager::load_from_durable_checkpoint(
        &builder.output_path,
        &session,
        &volume_key,
        *loaded_header.salt(),
        *loaded_header.archive_id().0.as_bytes(),
        loaded_header.epoch_id(),
    )
    .await?;
    let retained = scan_retained_create_resume_region(
        &vol0_reader,
        &ckpt_footer,
        &session,
        &volume_key,
        &loaded_header,
    )
    .await?;
    state.append_metadata_block_id = next_metadata_block_id_from_footers(
        vol0_footer.iter().chain(std::iter::once(&ckpt_footer)),
    )
    .saturating_add(retained.extra_checkpoint_blocks);
    drop(vol0_reader);

    let vol_id = loaded_header.volume_id();
    state.create_resume_block_locations = retained
        .block_spans
        .iter()
        .enumerate()
        .map(|(idx, &(offset, len))| BlockLocation::single(vol_id, idx as u32, offset, len))
        .collect();
    state.create_resume_checkpoint_horizon = retained.checkpoint_horizon;
    state.append_retained_end = retained.end;
    state.append_data_block_count = retained.block_count;
    state.append_footer = Some(ckpt_footer);
    state.append_header = Some(loaded_header);
    state.recovered_session = Some((session, volume_key));
    state.create_resume_manager = Some(mgr);
    Ok(())
}

async fn initialize_key_material_and_recipients(
    builder: &ArchiveWriterBuilder,
    state: &mut PreparedBuildState,
) -> Result<InitializedKeys> {
    if let Some((session, volume_key)) = state.recovered_session.take() {
        let append = state
            .append_header
            .as_ref()
            .ok_or_else(|| EraError::CorruptedHeader("Missing append header".into()))?;
        return Ok(InitializedKeys {
            session,
            volume_key,
            encrypted_volume_key: append.encrypted_volume_key().clone(),
            key_encapsulation: None,
        });
    }

    let session = KeySession::from_master_key(&state.master_key)?;
    let kdf_params = KdfParams {
        memory_cost: state.config.encryption.kdf_memory_cost,
        time_cost: state.config.encryption.kdf_time_cost,
        parallelism: 4,
    };

    let key_encapsulation = match builder.access_policy {
        era_volume::AccessPolicy::AnyOfN => {
            wrap_any_of_n_recipients(builder, state, &kdf_params).await?
        }
        era_volume::AccessPolicy::Threshold(t) => {
            wrap_threshold_recipients(builder, state, t, &kdf_params).await?;
            None
        }
        _ => {
            return Err(EraError::InvalidConfig("Unsupported access policy".into()));
        }
    };

    // Generate random Volume Key and wrap it with IK derived from MK
    let (volume_key, wrapped_vk) = session.generate_and_wrap_volume_key()?;
    let encrypted_volume_key = EncryptedVolumeKey::new(
        era_volume::KeyWrapAlgorithm::XChaCha20Poly1305,
        wrapped_vk.nonce,
        wrapped_vk.ciphertext,
    );
    Ok(InitializedKeys {
        session,
        volume_key,
        encrypted_volume_key,
        key_encapsulation,
    })
}

async fn wrap_any_of_n_recipients(
    builder: &ArchiveWriterBuilder,
    state: &mut PreparedBuildState,
    kdf_params: &KdfParams,
) -> Result<Option<KeyEncapsulation>> {
    if !builder.additional_passwords.is_empty()
        || !builder.additional_hybrid_certificates.is_empty()
    {
        return Err(EraError::InvalidConfig(
            "Additional passwords or hybrid certificates require AccessPolicy::Threshold(t)".into(),
        ));
    }

    if !builder.auth_mode_explicit {
        if let AuthMode::Password(pwd) = &builder.auth_mode {
            validate_builder_password(pwd.as_str(), "primary")?;
        }
    }

    let maybe_pwd = match &builder.auth_mode {
        AuthMode::Password(p)
        | AuthMode::Hybrid { password: p, .. }
        | AuthMode::HybridKemWithPassword { password: p, .. } => Some(p),
        AuthMode::Certificate(_) | AuthMode::HybridKemCertificate(_) => None,
    };
    if let Some(pwd) = maybe_pwd {
        state.recipients.push(
            wrap_password_recipient_slot(pwd.as_str(), &*state.master_key, kdf_params).await?,
        );
    }

    let mut key_encapsulation = None;
    if let AuthMode::Certificate(ref cert)
    | AuthMode::Hybrid {
        certificate: ref cert,
        ..
    } = builder.auth_mode
    {
        let encapsulation = EraKeyPair::encapsulate_for(cert, &*state.master_key)?;
        key_encapsulation = Some(encapsulation.clone());

        let key_id_bytes: [u8; 8] = cert.key_id()[..8]
            .try_into()
            .map_err(|_| EraError::InvalidKey("Certificate key_id too short".into()))?;

        state.recipients.push(RecipientSlot::new(
            RecipientType::X25519PubKey,
            Some(key_id_bytes),
            encapsulation.ephemeral_public.to_vec(),
            encapsulation.encrypted_master_key,
        ));
    }

    if let AuthMode::HybridKemCertificate(ref cert)
    | AuthMode::HybridKemWithPassword {
        certificate: ref cert,
        ..
    } = builder.auth_mode
    {
        let (params, encrypted_mk) = HybridKeyPair::encapsulate_for(cert, &*state.master_key)?;
        state.recipients.push(RecipientSlot::new(
            RecipientType::HybridKem,
            Some(cert.key_id()),
            params,
            encrypted_mk,
        ));
    }

    Ok(key_encapsulation)
}

async fn wrap_threshold_recipients(
    builder: &ArchiveWriterBuilder,
    state: &mut PreparedBuildState,
    t: u32,
    kdf_params: &KdfParams,
) -> Result<()> {
    if !builder.auth_mode_explicit {
        return Err(EraError::InvalidConfig(
            "Threshold policy requires an explicit primary credential (.password() or .hybrid_certificate())"
                .into(),
        ));
    }

    // Legacy X25519 certificates remain barred from Threshold mode (no PQ protection).
    // PQ preservation rule for mixed Threshold: keep password slot count P < T so any
    // valid T-share quorum includes at least one HybridKem slot.
    // Capacity note: SuperHeader is fixed at 4096 bytes (~1189B per HybridKem slot,
    // ~107B per password slot), typically accommodating at most 3 HybridKem slots.
    let mut all_passwords: Vec<Zeroizing<String>> = Vec::new();
    let mut all_hybrid_certs: Vec<HybridCertificate> = Vec::new();
    match &builder.auth_mode {
        AuthMode::Password(pwd) => {
            all_passwords.push(Zeroizing::new(pwd.as_str().to_string()));
        }
        AuthMode::HybridKemCertificate(cert) => {
            all_hybrid_certs.push(cert.clone());
        }
        AuthMode::HybridKemWithPassword {
            password: pwd,
            certificate: cert,
        } => {
            all_passwords.push(Zeroizing::new(pwd.as_str().to_string()));
            all_hybrid_certs.push(cert.clone());
        }
        AuthMode::Certificate(_) | AuthMode::Hybrid { .. } => {
            return Err(EraError::InvalidConfig(
                "Threshold access policy is not supported with legacy X25519 Certificate authentication"
                    .into(),
            ));
        }
    }
    all_passwords.extend(builder.additional_passwords.iter().cloned());
    all_hybrid_certs.extend(builder.additional_hybrid_certificates.iter().cloned());

    if t < 2 {
        return Err(EraError::InvalidConfig("Threshold must be >= 2".into()));
    }
    let t_u8 = u8::try_from(t)
        .map_err(|_| EraError::InvalidConfig(format!("Threshold {t} exceeds maximum 255")))?;
    let n = all_passwords
        .len()
        .checked_add(all_hybrid_certs.len())
        .ok_or_else(|| EraError::InvalidConfig("Share count overflow".into()))?;
    let n_u8 = u8::try_from(n)
        .map_err(|_| EraError::InvalidConfig(format!("Share count {n} exceeds maximum 255")))?;
    if n_u8 < t_u8 {
        return Err(EraError::InvalidConfig(format!(
            "Threshold({t}) requires at least {t} credentials, got {n}"
        )));
    }

    let mut seen_passwords = HashSet::with_capacity(all_passwords.len());
    for pw in &all_passwords {
        if !seen_passwords.insert(pw.as_str()) {
            return Err(EraError::InvalidConfig(
                "Duplicate password in threshold credentials".into(),
            ));
        }
    }
    let mut seen_certs = HashSet::with_capacity(all_hybrid_certs.len());
    for cert in &all_hybrid_certs {
        if !seen_certs.insert(cert.to_bytes()) {
            return Err(EraError::InvalidConfig(
                "Duplicate hybrid certificate in threshold credentials".into(),
            ));
        }
    }

    let shares = era_crypto::split_master_key(&state.master_key, t_u8, n_u8)?;
    let mut share_iter = shares.into_iter();

    for password in &all_passwords {
        let share = share_iter
            .next()
            .ok_or_else(|| EraError::InvalidConfig("Missing threshold share".into()))?;
        state
            .recipients
            .push(wrap_password_recipient_slot(password.as_str(), &share, kdf_params).await?);
    }
    for cert in &all_hybrid_certs {
        let share = share_iter
            .next()
            .ok_or_else(|| EraError::InvalidConfig("Missing threshold share".into()))?;
        let (params, encrypted_share) = HybridKeyPair::encapsulate_for(cert, &share)?;
        state.recipients.push(RecipientSlot::new(
            RecipientType::HybridKem,
            Some(cert.key_id()),
            params,
            encrypted_share,
        ));
    }

    Ok(())
}

fn resolve_volume_count(
    enable_erasure: bool,
    erasure_config: ErasureCodeConfig,
    volume_count: Option<usize>,
) -> Result<usize> {
    let resolved = if enable_erasure {
        let total_shards = erasure_config.total_shards();
        let requested_volume_count = volume_count.unwrap_or(total_shards);

        validate_erasure_volume_count(erasure_config, requested_volume_count)?;

        if volume_count.is_none() {
            info!(
                "Erasure coding: using default {} volumes \
                 (up to {} independent volume failures when shards remain split one-per-volume)",
                total_shards, erasure_config.parity_shards
            );
        } else if requested_volume_count < total_shards {
            warn!(
                "Using {} volumes for {}/{} erasure. \
                 Layout is canonical-valid, but multiple shards can share volumes; \
                 volume-level fault tolerance is reduced versus {} volumes.",
                requested_volume_count,
                erasure_config.data_shards,
                erasure_config.parity_shards,
                total_shards
            );
        } else {
            info!(
                "Using {} volumes \
                 (up to {} independent volume failures when shards remain split one-per-volume)",
                requested_volume_count, erasure_config.parity_shards
            );
        }

        requested_volume_count
    } else {
        volume_count.unwrap_or(1)
    };

    if !(1..=ArchiveManifest::MAX_VOLUMES).contains(&resolved) {
        return Err(EraError::InvalidConfig(format!(
            "volume count {} is outside the manifest limit (1..={})",
            resolved,
            ArchiveManifest::MAX_VOLUMES
        )));
    }
    Ok(resolved)
}

fn resolve_checkpoint_manager(
    builder: &ArchiveWriterBuilder,
    state: &mut PreparedBuildState,
    append_to_existing: bool,
) -> Result<(Option<CheckpointManager>, bool, bool)> {
    if !builder.enable_checkpoint {
        return Ok((None, false, false));
    }

    if let Some(resumed_mgr) = state.create_resume_manager.take() {
        return Ok((Some(resumed_mgr), true, false));
    }

    if !append_to_existing {
        if matches!(state.create_resume_strategy, RecoveryStrategy::StartFresh)
            && state.create_resume_checkpoint_exists
        {
            warn!("Starting fresh, discarding existing checkpoint via new volume initialization");
        }
        return Ok((
            Some(CheckpointManager::new(&builder.output_path)),
            false,
            false,
        ));
    }

    let checkpoint_exists = state.append_checkpoint_exists;
    let effective_strategy = if builder.recovery_options_explicit {
        builder.recovery_options.strategy
    } else if checkpoint_exists {
        RecoveryStrategy::Resume
    } else {
        RecoveryStrategy::StartFresh
    };
    let restore_checkpoint_state =
        effective_strategy == RecoveryStrategy::Resume && checkpoint_exists;
    let mut clear_checkpoint_after_open = false;

    let manager = match effective_strategy {
        RecoveryStrategy::StartFresh => {
            if checkpoint_exists {
                warn!("Starting fresh, discarding existing checkpoint after volume initialization");
                clear_checkpoint_after_open = true;
            }
            CheckpointManager::new(&builder.output_path)
        }
        RecoveryStrategy::Resume => {
            if checkpoint_exists {
                let mut manager = CheckpointManager::new(&builder.output_path);
                for (hash, location) in &state.recovered_index_entries {
                    manager.record_chunk(*hash, location.clone())?;
                }
                manager
            } else {
                CheckpointManager::new(&builder.output_path)
            }
        }
        RecoveryStrategy::Abort => {
            if checkpoint_exists {
                return Err(EraError::CheckpointError(
                    "Checkpoint exists. Use Resume strategy to continue or StartFresh to discard."
                        .into(),
                ));
            }
            CheckpointManager::new(&builder.output_path)
        }
    };

    Ok((
        Some(manager),
        restore_checkpoint_state,
        clear_checkpoint_after_open,
    ))
}

enum VolumeOpenMode {
    Append {
        clear_checkpoint_after_open: bool,
    },
    CreateResume {
        footer: Option<Footer>,
        clear_checkpoint_after_open: bool,
    },
    CreateFresh {
        resolved_volume_count: usize,
    },
}

async fn open_or_create_volume_pool(
    output_path: &Path,
    backend: LocalStorageBackend,
    pool_config: VolumePoolConfig,
    active_header: &SuperHeader,
    state: &mut PreparedBuildState,
    mode: VolumeOpenMode,
) -> Result<VolumePool<LocalStorageBackend>> {
    match mode {
        VolumeOpenMode::Append {
            clear_checkpoint_after_open,
        } => {
            if state.enable_erasure {
                return Err(EraError::InvalidFormat(
                    "Append mode is not supported for erasure-coded archives".into(),
                ));
            }
            let mut pool = VolumePool::open_append_non_ec_at(
                backend,
                pool_config,
                std::mem::take(&mut state.append_existing_volumes),
                std::mem::take(&mut state.append_retained_ends),
            )
            .await?;
            if clear_checkpoint_after_open {
                pool.clear_backup_footer_gap(0).await?;
            }
            Ok(pool)
        }
        VolumeOpenMode::CreateResume {
            footer,
            clear_checkpoint_after_open,
        } => {
            if state.enable_erasure {
                return Err(EraError::InvalidFormat(
                    "Append mode is not supported for erasure-coded archives".into(),
                ));
            }
            let footer =
                footer.ok_or_else(|| EraError::CorruptedHeader("Missing footer".into()))?;
            let mut pool = VolumePool::open_resume_single_at(
                backend,
                pool_config,
                active_header.clone(),
                &footer,
                state.append_retained_end,
                state.append_data_block_count,
            )
            .await?;
            if clear_checkpoint_after_open {
                pool.clear_backup_footer_gap(0).await?;
            }
            Ok(pool)
        }
        VolumeOpenMode::CreateFresh {
            resolved_volume_count,
        } => {
            let pool = VolumePool::create(backend, pool_config, active_header.clone()).await?;
            // Delete stale siblings only after VolumePool::create succeeds, keeping any initial
            // volumes (1..resolved_volume_count) freshly created/overwritten by this archive.
            if !state.start_fresh_siblings_to_remove.is_empty() {
                let newly_created_siblings: HashSet<PathBuf> = (1..resolved_volume_count)
                    .filter_map(|idx| u16::try_from(idx).ok())
                    .map(|seq| era_volume::volume_path(output_path, seq))
                    .collect();
                for sib_path in &state.start_fresh_siblings_to_remove {
                    if !newly_created_siblings.contains(sib_path) {
                        remove_stale_sibling_file(sib_path).await?;
                    }
                }
            }
            Ok(pool)
        }
    }
}

async fn assemble_archive_writer(
    mut builder: ArchiveWriterBuilder,
    backend: LocalStorageBackend,
    mut state: PreparedBuildState,
    mut keys: InitializedKeys,
    append_to_existing: bool,
    erasure_config: ErasureCodeConfig,
) -> Result<ArchiveWriter> {
    let nonce_context = *state.archive_salt.as_bytes();

    if !append_to_existing {
        state.config.erasure = if state.enable_erasure {
            Some(erasure_config)
        } else {
            None
        };
    }
    state.config.distribution.strategy = MatrixDistributionStrategy::RotatingOffset;

    let base_filename = builder.output_path.file_name().unwrap_or_default();
    let resolved_volume_count =
        resolve_volume_count(state.enable_erasure, erasure_config, builder.volume_count)?;

    if state.enable_erasure {
        state.config.distribution.min_volumes = 1;
        state.config.distribution.target_volumes = resolved_volume_count;
    }
    let max_volume_size = builder
        .max_volume_size
        .unwrap_or(state.config.volume.max_size)
        .max(era_volume::MIN_VOLUME_SIZE);
    state.config.volume.max_size = max_volume_size;

    let capacity = VolumeCapacity::new(
        max_volume_size,
        state.config.compression.algorithm,
        state.enable_erasure.then_some(erasure_config),
        resolved_volume_count,
    )?;

    let (file_reader, chunker_max_size) = if builder.enable_cdc {
        let mut chunker_cfg = match builder.chunker_config.take() {
            Some(cfg) => cfg,
            None => chunker_config_from_archive(&state.config)?,
        };
        chunker_cfg.max_size = chunker_cfg.max_size.min(capacity.max_data_chunk_size());
        chunker_cfg.avg_size = chunker_cfg.avg_size.min(chunker_cfg.max_size);
        chunker_cfg.min_size = chunker_cfg.min_size.min(chunker_cfg.avg_size);
        chunker_cfg.validate()?;
        let max_size = chunker_cfg.max_size;
        (
            FileReader::with_cdc().with_chunker_config(chunker_cfg),
            Some(max_size),
        )
    } else {
        (FileReader::new(), None)
    };

    let default_block_target_size = era_common::BlockConfig::default().target_size;
    let raw_target_block_size = if let Some(target) = builder.target_block_size {
        target
    } else if state.config.block.target_size != default_block_target_size {
        state.config.block.target_size
    } else if builder.enable_cdc && state.enable_erasure {
        chunker_max_size.unwrap_or(state.config.block.target_size)
    } else {
        state.config.block.target_size
    };
    if raw_target_block_size == 0 {
        return Err(EraError::InvalidConfig(
            "target_block_size must be > 0".into(),
        ));
    }
    let target_block_size = raw_target_block_size
        .min(capacity.max_data_chunk_size())
        .max(1);

    let packing = PackingStage::new(
        state.config.packing.k_factor,
        target_block_size,
        state.config.packing.flush_threshold,
    )?;
    let erasure = if state.enable_erasure {
        ErasureStage::new(Some(erasure_config))?
    } else {
        ErasureStage::disabled()
    };

    let data_chunk_limit = u64::try_from(capacity.max_data_chunk_size())
        .map_err(|_| EraError::InvalidConfig("data chunk limit exceeds u64".into()))?;
    let packed_file_overhead =
        u64::try_from(era_packing::PACKED_HEADER_SIZE + era_packing::PACKED_ENTRY_SIZE)
            .map_err(|_| EraError::InvalidConfig("packed file overhead exceeds u64".into()))?;

    let is_create_resume = !append_to_existing && state.create_resume_manager.is_some();
    let active_header = if let Some(existing) = state.append_header.clone() {
        existing
    } else {
        let recipients = std::mem::take(&mut state.recipients);
        let header = SuperHeader::new(
            state.archive_id,
            recipients,
            state.config.clone(),
            *state.archive_salt.as_bytes(),
            keys.encrypted_volume_key.clone(),
            builder.access_policy,
        )?;
        // Preflight serialized header size with worst-case varint volume indices before touching disk,
        // preventing 0-byte orphan volume creation and late multi-volume/finalize header overflow.
        if !append_to_existing && !is_create_resume {
            let mut worst_case_header = header.clone();
            worst_case_header.set_volume_sequence(u16::MAX - 1);
            worst_case_header.set_total_volumes(u16::MAX);
            let _ = worst_case_header.to_bytes()?;
        }
        header
    };

    let base_path = builder
        .output_path
        .parent()
        .map(|p| p.join(base_filename))
        .unwrap_or_else(|| PathBuf::from(base_filename));
    let mut pool_config = VolumePoolConfig::new(&base_path, resolved_volume_count);
    if state.enable_erasure {
        pool_config = pool_config.for_erasure(erasure_config);
    }
    pool_config = pool_config.with_max_size(max_volume_size);

    let mut catalog = state.append_catalog.take().unwrap_or_default();
    if !state.create_resume_block_locations.is_empty() {
        catalog.block_locations = std::mem::take(&mut state.create_resume_block_locations);
    }

    let (checkpoint_manager, restore_checkpoint_state, clear_checkpoint_after_open) =
        resolve_checkpoint_manager(&builder, &mut state, append_to_existing)?;
    let open_mode = if append_to_existing {
        VolumeOpenMode::Append {
            clear_checkpoint_after_open,
        }
    } else if is_create_resume {
        VolumeOpenMode::CreateResume {
            footer: state.append_footer.take(),
            clear_checkpoint_after_open,
        }
    } else {
        VolumeOpenMode::CreateFresh {
            resolved_volume_count,
        }
    };

    let volume_pool = open_or_create_volume_pool(
        &builder.output_path,
        backend,
        pool_config,
        &active_header,
        &mut state,
        open_mode,
    )
    .await?;

    info!(
        "Created VolumePool with {} volumes (Strategy: RotatingOffset)",
        volume_pool.volume_count()
    );

    let chunk_index: Arc<dyn ChunkIndex> = create_chunk_index_with_context(
        *active_header.archive_id().0.as_bytes(),
        active_header.epoch_id(),
    )?;

    if !state.recovered_index_entries.is_empty() {
        chunk_index.start_batch();
        for (hash, location) in std::mem::take(&mut state.recovered_index_entries) {
            chunk_index.put(hash, location)?;
        }
        chunk_index.commit_batch()?;
    }

    // Load existing chunk locations from checkpoint if resuming, strictly keeping
    // entries whose backing blocks lie within the retained data horizon.
    if restore_checkpoint_state && !append_to_existing {
        if let Some(ref mgr) = checkpoint_manager {
            chunk_index.start_batch();
            let mut restored_chunks = 0usize;
            for (hash, location) in mgr.written_chunks() {
                let block_end = location
                    .physical_offset
                    .checked_add(era_common::BlockHeader::SIZE as u64)
                    .and_then(|o| o.checked_add(u64::from(location.encrypted_size)));
                if block_end.is_some_and(|end| end <= state.create_resume_checkpoint_horizon) {
                    chunk_index.put(*hash, location.clone())?;
                    restored_chunks += 1;
                }
            }
            chunk_index.commit_batch()?;
            info!(
                "Restored {} retained chunks from checkpoint ({} total recorded)",
                restored_chunks,
                mgr.written_chunks().len()
            );
        }
    }

    let (next_block_id, next_metadata_block_id) = if append_to_existing || is_create_resume {
        (
            u64::from(state.append_data_block_count),
            state.append_metadata_block_id,
        )
    } else {
        (0, METADATA_BLOCK_ID_BASE)
    };

    let encryption = EncryptionContext::with_starting_block_ids(
        keys.session,
        keys.volume_key,
        nonce_context,
        *active_header.archive_id().0.as_bytes(),
        active_header.epoch_id(),
        active_header.volume_sequence() as u32,
        next_block_id,
        next_metadata_block_id,
    );

    let pipeline = WritePipeline::new(
        encryption,
        erasure,
        VolumeStage::new(volume_pool),
        IndexStage::new(chunk_index, checkpoint_manager),
        state.config.compression.clone(),
    );

    Ok(ArchiveWriter {
        archive_id: state.archive_id,
        output_path: builder.output_path,
        key_encapsulation: keys.key_encapsulation.take(),
        catalog,
        file_reader,
        enable_cdc: builder.enable_cdc,
        packing,
        small_file_packer: if builder.enable_small_file_packing {
            SmallFilePacker::new(
                (16 * 1024).min(data_chunk_limit.saturating_sub(packed_file_overhead)),
                (1024 * 1024).min(data_chunk_limit),
                1000,
            )
        } else {
            SmallFilePacker::disabled()
        },
        pipeline,
        capacity,
        pending_hashes: HashSet::new(),
        finalize_sequence: INITIAL_FINALIZE_SEQUENCE,
        existing_manifest: state.existing_manifest,
    })
}
