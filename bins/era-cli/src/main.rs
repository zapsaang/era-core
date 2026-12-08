//! # ERA CLI
//!
//! Command-line interface for the ERA (Encrypted Redundant Archive) system.
//!
//! ## Usage
//!
//! ```bash
//! # Create an archive
//! era create --output archive.era --password secret input.txt
//!
//! # Extract an archive
//! era extract --input archive.era --output ./restored/
//!
//! # List contents
//! era list archive.era
//! ```

mod commands;
mod progress;
use clap::{Parser, Subcommand};
use era_crypto::disable_core_dumps;
use std::path::PathBuf;
use tracing::Level;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "era")]
#[command(author, version)]
#[command(about = "ERA — Encrypted Redundant Archiver")]
#[command(long_about = "ERA — Encrypted Redundant Archiver\n\n\
    Create, extract, and manage encrypted archives with built-in redundancy.\n\
    Features XChaCha20-Poly1305 encryption, Zstd compression, Reed-Solomon\n\
    erasure coding, and certificate-based access control.")]
#[command(after_help = "\x1b[1mQuick Start:\x1b[0m\n  \
    era create -o backup.era ./my-files          Create an archive (prompts for password)\n  \
    era extract -i backup.era -o ./restored      Extract an archive\n  \
    era list backup.era                           List archive contents\n  \
    era verify backup.era                         Verify archive integrity\n\n  \
    Use 'era <command> --help' for detailed usage of each command.")]
#[command(propagate_version = true)]
struct Cli {
    /// Enable verbose logging
    #[arg(short, long, global = true)]
    verbose: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Create a new ERA archive
    #[command(
        long_about = "Create a new ERA archive from one or more files or directories.\n\n\
        Directories are walked recursively. By default, symbolic links and special\n\
        files found inside walked directories are rejected because the archive\n\
        stores regular files only; pass --skip-symlinks to skip (and count) those\n\
        links instead. Symbolic links named explicitly on the command line are\n\
        followed. Empty directories are reported as skipped, not stored.\n\
        By default, archives use Zstd level 3 compression and 4:2 Reed-Solomon\n\
        erasure coding for redundancy.\n\n\
        Provide --password on the command line or omit it to be prompted interactively.\n\
        Use --hybrid-certificate for post-quantum key-based access (--certificate is legacy X25519).\n\
        Prefer --hybrid-certificate with --password and --threshold 2 --shares 2 for two-factor\n\
        Shamir secret sharing (keep password count < threshold to preserve PQ protection).\n\
        Without --threshold, combining certificate + password uses AnyOfN (OR: weakest slot unlocks)."
    )]
    #[command(after_help = "\x1b[1mExamples:\x1b[0m\n  \
        era create -o backup.era ./my-files\n  \
        era create -o backup.era -p secret ./docs ./photos\n  \
        era create -o backup.era --compact ./data\n  \
        era create -o backup.era --hybrid-certificate pub.pem ./data\n  \
        era create -o backup.era --hybrid-certificate pub.pem -p secret --threshold 2 --shares 2 ./data\n  \
        era create -o backup.era -p pw1 -p pw2 --threshold 2 --shares 2 ./data\n  \
        era create -o backup.era --erasure 6:3 --volumes 9 ./data\n  \
        era create -o backup.era --skip-symlinks ./data\n  \
        era create -o backup.era -C config.toml ./data\n  \
        era create -o backup.era --no-compression ./videos")]
    Create {
        /// Input file(s) to archive
        #[arg(required = true)]
        input: Vec<PathBuf>,

        /// Output archive path
        #[arg(short, long)]
        output: PathBuf,

        /// Configuration file path (TOML)
        /// Overrides defaults, but is overridden by CLI flags
        #[arg(short = 'C', long)]
        config: Option<PathBuf>,

        /// Legacy classical X25519 certificate (PEM format; not post-quantum; prefer --hybrid-certificate)
        #[arg(short, long)]
        certificate: Option<PathBuf>,

        /// Hybrid post-quantum public key certificate (PEM format)
        /// Repeatable for threshold mode
        #[arg(long)]
        hybrid_certificate: Vec<PathBuf>,

        /// Encryption password (will prompt if not provided)
        /// Repeatable for threshold mode
        #[arg(short, long)]
        password: Vec<String>,

        /// Threshold T for T-of-N Shamir secret sharing (requires --shares)
        #[arg(long, requires = "shares")]
        threshold: Option<usize>,

        /// Total shares N for T-of-N Shamir secret sharing (requires --threshold)
        #[arg(long, requires = "threshold")]
        shares: Option<usize>,

        /// Compression level (1-22, default: 3). Set to 0 to disable compression.
        #[arg(short = 'l', long)]
        level: Option<i32>,

        /// Disable compression entirely (Store mode).
        /// Equivalent to --level 0
        #[arg(long, conflicts_with = "level")]
        no_compression: bool,

        /// Enable erasure coding for data redundancy (format: data:parity, e.g., "4:2")
        /// If not specified, defaults to "4:2" for maximum safety.
        /// Use "none" to disable (NOT RECOMMENDED).
        #[arg(short = 'e', long)]
        erasure: Option<String>,

        /// Number of volumes to distribute shards across (default: total shards)
        #[arg(long)]
        volumes: Option<usize>,

        /// Maximum size per volume in bytes (e.g., 4294967296 for 4GB)
        /// When exceeded, new volumes are created automatically
        #[arg(long)]
        max_volume_size: Option<u64>,

        // --- GEEK PARAMETERS ---
        /// [Geek] CDC minimum chunk size (bytes)
        #[arg(long, help_heading = "Geek Parameters")]
        cdc_min: Option<usize>,

        /// [Geek] CDC average chunk size (bytes)
        #[arg(long, help_heading = "Geek Parameters")]
        cdc_avg: Option<usize>,

        /// [Geek] CDC maximum chunk size (bytes)
        #[arg(long, help_heading = "Geek Parameters")]
        cdc_max: Option<usize>,

        /// [Geek] Packing k-factor (buffer slots)
        #[arg(long, help_heading = "Geek Parameters")]
        packing_k: Option<usize>,

        /// [Geek] Packing flush threshold percentage (0-100)
        #[arg(long, help_heading = "Geek Parameters")]
        flush_threshold: Option<usize>,

        /// [Geek] Target block size in bytes
        #[arg(long, help_heading = "Geek Parameters")]
        block_target_size: Option<usize>,

        /// Use compact preset: Zstd-19, 16 MB blocks, k=32 (high compression, slower writes)
        #[arg(long, conflicts_with = "config")]
        compact: bool,

        /// Skip symbolic links found inside walked directories instead of failing.
        /// Skipped links are reported and counted; the exit code stays 0. Symbolic
        /// links named explicitly as inputs are still followed.
        #[arg(long)]
        skip_symlinks: bool,

        /// Replace an existing archive at --output.
        /// Without this flag, create refuses to touch an existing archive.
        #[arg(long)]
        force: bool,
    },

    /// Extract files from an ERA archive
    #[command(
        long_about = "Extract all files from an ERA archive to a directory.\n\n\
        By default, files are extracted to the current directory. Use --output to\n\
        specify a different location. Existing files are skipped unless --force is set.\n\n\
        Extraction enforces per-block/per-file decompression-bomb guards but no\n\
        global output cap by default. Use --max-output-bytes to bound the total\n\
        decoded output of one extraction pass (recommended for untrusted archives)."
    )]
    #[command(after_help = "\x1b[1mExamples:\x1b[0m\n  \
        era extract -i backup.era -o ./restored\n  \
        era extract backup.era -o ./restored\n  \
        era extract -i backup.era -o ./restored -p secret\n  \
        era extract -i backup.era -o ./restored --key private.pem\n  \
        era extract -i backup.era -o ./restored --max-output-bytes 1073741824\n  \
        era extract -i backup.era -o ./restored --force")]
    Extract {
        /// Input archive path
        #[arg(
            short,
            long,
            required_unless_present = "archive",
            conflicts_with = "archive"
        )]
        input: Option<PathBuf>,

        /// Input archive path (positional alternative to --input)
        #[arg(required_unless_present = "input", conflicts_with = "input")]
        archive: Option<PathBuf>,

        /// Output directory (default: current directory)
        #[arg(short, long, default_value = ".")]
        output: PathBuf,

        /// Encryption password (will prompt if not provided)
        /// Repeatable for threshold archives
        #[arg(short, long)]
        password: Vec<String>,

        /// Private key file for certificate mode (PEM format)
        /// Passphrase-protected keys are supported via --key-passphrase or ERA_KEY_PASSPHRASE.
        /// Repeatable for threshold archives; auto-detects legacy vs hybrid
        #[arg(short = 'k', long)]
        key: Vec<PathBuf>,

        /// Passphrase for passphrase-protected private key files.
        /// A single passphrase applies to all --key files; priority:
        /// --key-passphrase > ERA_KEY_PASSPHRASE > first --password > interactive prompt (TTY)
        #[arg(long)]
        key_passphrase: Option<String>,

        /// Overwrite existing files
        #[arg(short = 'f', long)]
        force: bool,

        /// Maximum total decoded output size in bytes for this extraction pass.
        /// Default: unlimited. Exceeding it fails the run and removes files
        /// written by that pass.
        #[arg(long)]
        max_output_bytes: Option<u64>,
    },

    /// List contents of an ERA archive
    #[command(long_about = "List files stored in an ERA archive.\n\n\
        Shows file paths by default. Use --long for sizes and chunk IDs.")]
    #[command(after_help = "\x1b[1mExamples:\x1b[0m\n  \
        era list backup.era\n  \
        era list backup.era -p secret --long\n  \
        era list backup.era --key private.pem")]
    List {
        /// Archive path
        archive: PathBuf,

        /// Encryption password (will prompt if not provided)
        /// Repeatable for threshold archives
        #[arg(short, long)]
        password: Vec<String>,

        /// Private key file for certificate mode (PEM format)
        /// Passphrase-protected keys are supported via --key-passphrase or ERA_KEY_PASSPHRASE.
        /// Repeatable for threshold archives; auto-detects legacy vs hybrid
        #[arg(short = 'k', long)]
        key: Vec<PathBuf>,

        /// Passphrase for passphrase-protected private key files.
        /// A single passphrase applies to all --key files; priority:
        /// --key-passphrase > ERA_KEY_PASSPHRASE > first --password > interactive prompt (TTY)
        #[arg(long)]
        key_passphrase: Option<String>,

        /// Show sizes and chunk IDs for each file
        #[arg(short, long)]
        long: bool,
    },

    /// Show information about an ERA archive
    #[command(
        long_about = "Display archive metadata including archive ID, volume info,\n\
        configuration parameters, and content summary."
    )]
    #[command(after_help = "\x1b[1mExamples:\x1b[0m\n  \
        era info backup.era\n  \
        era info backup.era -p secret\n  \
        era info backup.era --key private.pem")]
    Info {
        /// Archive path
        archive: PathBuf,

        /// Encryption password (will prompt if not provided)
        /// Repeatable for threshold archives
        #[arg(short, long)]
        password: Vec<String>,

        /// Private key file for certificate mode (PEM format)
        /// Passphrase-protected keys are supported via --key-passphrase or ERA_KEY_PASSPHRASE.
        /// Repeatable for threshold archives; auto-detects legacy vs hybrid
        #[arg(short = 'k', long)]
        key: Vec<PathBuf>,

        /// Passphrase for passphrase-protected private key files.
        /// A single passphrase applies to all --key files; priority:
        /// --key-passphrase > ERA_KEY_PASSPHRASE > first --password > interactive prompt (TTY)
        #[arg(long)]
        key_passphrase: Option<String>,
    },

    /// Verify integrity of an ERA archive
    #[command(
        long_about = "Verify archive integrity by checking all blocks and files.\n\n\
        Exits with code 0 if the archive is intact, non-zero otherwise.\n\
        Use --verbose for detailed per-block error information."
    )]
    #[command(after_help = "\x1b[1mExamples:\x1b[0m\n  \
        era verify backup.era\n  \
        era verify backup.era -p secret\n  \
        era verify backup.era --key private.pem\n  \
        era verify backup.era --verbose")]
    Verify {
        /// Archive path
        archive: PathBuf,

        /// Encryption password (will prompt if not provided)
        /// Repeatable for threshold archives
        #[arg(short, long)]
        password: Vec<String>,

        /// Private key file for certificate mode (PEM format)
        /// Passphrase-protected keys are supported via --key-passphrase or ERA_KEY_PASSPHRASE.
        /// Repeatable for threshold archives; auto-detects legacy vs hybrid
        #[arg(short = 'k', long)]
        key: Vec<PathBuf>,

        /// Passphrase for passphrase-protected private key files.
        /// A single passphrase applies to all --key files; priority:
        /// --key-passphrase > ERA_KEY_PASSPHRASE > first --password > interactive prompt (TTY)
        #[arg(long)]
        key_passphrase: Option<String>,

        /// Show detailed error information
        #[arg(long)]
        verbose: bool,
    },

    /// Repair or recover a damaged/incomplete ERA archive
    #[command(
        long_about = "Analyze an archive and attempt recovery where possible.\n\n\
        Without --force, runs in dry-run mode (analysis only).\n\
        With --force, applies Reed-Solomon repairs or discards an interrupted-create checkpoint.\n\n\
        Archives created with erasure coding can recover from corrupted shards.\n\
        Archives without erasure coding have limited repair options.\n\n\
        Exit status:\n  \
        0: Archive is healthy or was repaired/discarded successfully.\n  \
        2: Dry-run detected repairable damage or a pending create checkpoint (re-run with --force to apply).\n  \
        1 (non-zero): Archive path is missing, verification failed, or damage exceeds available redundancy."
    )]
    #[command(after_help = "\x1b[1mExamples:\x1b[0m\n  \
        era repair backup.era                             Analyze only (dry run; exits 2 if pending)\n  \
        era repair backup.era --force                     Apply repairs\n  \
        era repair backup.era --password s3cr3t --force   Apply repairs (password mode)\n  \
        era repair backup.era --key private.pem --force   Apply repairs (certificate mode)")]
    Repair {
        /// Archive path
        archive: PathBuf,

        /// Encryption password (will prompt if not provided)
        /// Repeatable for threshold archives
        #[arg(short, long)]
        password: Vec<String>,

        /// Private key file for certificate mode (PEM format)
        /// Passphrase-protected keys are supported via --key-passphrase or ERA_KEY_PASSPHRASE.
        /// Repeatable for threshold archives; auto-detects legacy vs hybrid
        #[arg(short = 'k', long)]
        key: Vec<PathBuf>,

        /// Passphrase for passphrase-protected private key files.
        /// A single passphrase applies to all --key files; priority:
        /// --key-passphrase > ERA_KEY_PASSPHRASE > first --password > interactive prompt (TTY)
        #[arg(long)]
        key_passphrase: Option<String>,

        /// Apply repairs or discard an interrupted-create checkpoint
        #[arg(short = 'f', long)]
        force: bool,

        /// Show detailed repair/recovery information
        #[arg(long)]
        verbose: bool,
    },

    /// Repack an archive with new parameters
    #[command(
        long_about = "Extract an archive and re-create it with new parameters.\n\n\
        Useful for changing compression level, erasure coding settings, applying\n\
        the --compact preset, or migrating credentials (e.g., upgrading AnyOfN or legacy\n\
        X25519 archives to mixed hybrid-certificate + password Threshold). The original archive is not modified."
    )]
    #[command(after_help = "\x1b[1mExamples:\x1b[0m\n  \
        era repack -i old.era -o new.era -p secret --compact\n  \
        era repack -i old.era -o new.era -p secret --level 19 --erasure 6:3\n  \
        era repack -i old.era -o new.era --key private.pem --no-compression\n  \
        era repack -i old.era -o new.era --key priv.pem --hybrid-certificate pub.pem\n  \
        era repack -i old.era -o new.era -p srcpwd --hybrid-certificate dest.pub --dest-password destpwd --threshold 2 --shares 2\n  \
        era repack -i old.era -o new.era -p srcpwd --dest-password dp1 --dest-password dp2 --threshold 2 --shares 2")]
    Repack {
        /// Input archive path
        #[arg(short, long)]
        input: PathBuf,

        /// Output archive path
        #[arg(short, long)]
        output: PathBuf,

        /// Encryption password for source archive (will prompt if not provided)
        /// Repeatable for threshold archives
        #[arg(short, long)]
        password: Vec<String>,

        /// Private key file for source archive certificate mode (PEM format)
        /// Passphrase-protected keys are supported via --key-passphrase or ERA_KEY_PASSPHRASE.
        /// Repeatable for threshold archives; auto-detects legacy vs hybrid
        #[arg(short = 'k', long)]
        key: Vec<PathBuf>,

        /// Passphrase for passphrase-protected private key files.
        /// A single passphrase applies to all --key files; priority:
        /// --key-passphrase > ERA_KEY_PASSPHRASE > first --password > interactive prompt (TTY)
        #[arg(long)]
        key_passphrase: Option<String>,

        /// Encryption password for destination archive
        /// Repeatable for threshold password destinations
        #[arg(long)]
        dest_password: Vec<String>,

        /// Legacy classical X25519 certificate for destination archive (PEM format; not post-quantum; prefer --hybrid-certificate)
        #[arg(long)]
        certificate: Option<PathBuf>,

        /// Hybrid post-quantum public key certificate for destination archive (PEM format)
        /// Repeatable for threshold mode
        #[arg(long)]
        hybrid_certificate: Vec<PathBuf>,

        /// Threshold T for T-of-N Shamir secret sharing on destination (requires --shares)
        #[arg(long, requires = "shares")]
        threshold: Option<usize>,

        /// Total shares N for T-of-N Shamir secret sharing on destination (requires --threshold)
        #[arg(long, requires = "threshold")]
        shares: Option<usize>,

        /// Configuration file path (TOML)
        /// Overrides defaults (including source KDF inheritance), overridden by CLI flags
        #[arg(short = 'C', long)]
        config: Option<PathBuf>,

        /// Use compact preset: Zstd-19, 16 MB blocks, k=32 (high compression, slower writes)
        #[arg(long, conflicts_with = "config")]
        compact: bool,

        /// Compression level (1-22, default: 3)
        #[arg(short = 'l', long)]
        level: Option<i32>,

        /// Disable compression entirely (Store mode)
        #[arg(long, conflicts_with = "level")]
        no_compression: bool,

        /// Erasure coding (format: data:parity, e.g., "4:2")
        #[arg(short = 'e', long)]
        erasure: Option<String>,

        /// Maximum size per volume in bytes (e.g., 4294967296 for 4GB)
        /// When exceeded, new volumes are created automatically
        #[arg(long)]
        max_volume_size: Option<u64>,

        /// [Geek] CDC minimum chunk size (bytes)
        #[arg(long, help_heading = "Geek Parameters")]
        cdc_min: Option<usize>,

        /// [Geek] CDC average chunk size (bytes)
        #[arg(long, help_heading = "Geek Parameters")]
        cdc_avg: Option<usize>,

        /// [Geek] CDC maximum chunk size (bytes)
        #[arg(long, help_heading = "Geek Parameters")]
        cdc_max: Option<usize>,

        /// [Geek] Packing k-factor (buffer slots)
        #[arg(long, help_heading = "Geek Parameters")]
        packing_k: Option<usize>,

        /// [Geek] Packing flush threshold percentage (0-100)
        #[arg(long, help_heading = "Geek Parameters")]
        flush_threshold: Option<usize>,

        /// [Geek] Target block size in bytes
        #[arg(long, help_heading = "Geek Parameters")]
        block_target_size: Option<usize>,

        /// Replace an existing archive at --output atomically.
        /// Without this flag, repack refuses to overwrite existing output volumes.
        #[arg(long)]
        force: bool,

        /// Maximum total decoded output size in bytes while extracting source content
        /// for repacking. Default: unlimited.
        #[arg(long)]
        max_output_bytes: Option<u64>,
    },

    /// Generate a post-quantum hybrid (X25519+ML-KEM-768) or opt-in legacy X25519 keypair
    #[command(
        long_about = "Generate a post-quantum hybrid X25519+ML-KEM-768 keypair by default, or an opt-in legacy X25519 keypair with -t x25519 --allow-legacy-x25519. The private key is passphrase-protected by default: prompted interactively (TTY) or read from ERA_KEY_PASSPHRASE. Use --no-passphrase to explicitly allow a plaintext key."
    )]
    #[command(
        after_help = "\x1b[1mExamples:\x1b[0m\n  era keygen\n  era keygen -f ./my_key\n  era keygen -t x25519 --allow-legacy-x25519 -f ./legacy_key\n  ERA_KEY_PASSPHRASE=... era keygen -f ./my_key\n  era keygen --no-passphrase -f ./my_key"
    )]
    Keygen {
        /// Key type: hybrid (post-quantum X25519+ML-KEM-768, default) or x25519 (legacy classical)
        #[arg(short = 't', long, default_value = "hybrid")]
        key_type: String,

        /// Output file path for the private key (public key will be <file>.pub)
        #[arg(short = 'f', long)]
        output: Option<PathBuf>,

        /// Overwrite existing files without prompting
        #[arg(long)]
        force: bool,

        /// Write the private key unencrypted (plaintext PEM). Prints a security warning.
        #[arg(long)]
        no_passphrase: bool,

        /// Explicitly opt in to legacy classical X25519 key generation (required with -t x25519; forbidden with -t hybrid)
        #[arg(long)]
        allow_legacy_x25519: bool,
    },
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match run().await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("Error: {err:?}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn zeroize_strings(values: Vec<String>) -> Vec<Zeroizing<String>> {
    values.into_iter().map(Zeroizing::new).collect()
}

async fn run() -> anyhow::Result<std::process::ExitCode> {
    // Initialize tracing subscriber first
    let cli = Cli::parse();

    // Configure structured logging with tracing
    let level = if cli.verbose {
        Level::DEBUG
    } else {
        Level::INFO
    };

    use tracing_subscriber::fmt::format::FmtSpan;
    progress::init();
    tracing_subscriber::fmt()
        .with_max_level(level)
        .with_writer(progress::ProgressMakeWriter)
        .with_target(false)
        .without_time()
        .with_span_events(FmtSpan::NONE)
        .init();

    // Disable core dumps for security
    if let Err(e) = disable_core_dumps() {
        tracing::warn!("Cannot disable core dumps: {}", e);
    } else {
        tracing::debug!("Core dumps disabled");
    }

    match cli.command {
        Commands::Create {
            input,
            output,
            config,
            certificate,
            hybrid_certificate,
            password,
            threshold,
            shares,
            level,
            no_compression,
            erasure,
            volumes,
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
        } => {
            let password = zeroize_strings(password);
            commands::create(commands::CreateArgs {
                inputs: &input,
                output: &output,
                config_path: config.as_deref(),
                certificate_path: certificate.as_deref(),
                hybrid_certificate_paths: &hybrid_certificate,
                passwords: &password,
                threshold,
                shares,
                compression_level: level,
                no_compression,
                erasure: erasure.as_deref(),
                volume_count: volumes,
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
            })
            .await?;
            Ok(std::process::ExitCode::SUCCESS)
        }

        Commands::Extract {
            input,
            archive,
            output,
            password,
            key,
            key_passphrase,
            force,
            max_output_bytes,
        } => {
            let input = input
                .or(archive)
                .ok_or_else(|| anyhow::anyhow!("Input archive path is required"))?;
            let password = zeroize_strings(password);
            let key_passphrase = key_passphrase.map(Zeroizing::new);
            commands::extract(
                &input,
                &output,
                &password,
                &key,
                key_passphrase.as_ref(),
                force,
                max_output_bytes,
            )
            .await?;
            Ok(std::process::ExitCode::SUCCESS)
        }

        Commands::List {
            archive,
            password,
            key,
            key_passphrase,
            long,
        } => {
            let password = zeroize_strings(password);
            let key_passphrase = key_passphrase.map(Zeroizing::new);
            commands::list(&archive, &password, &key, key_passphrase.as_ref(), long).await?;
            Ok(std::process::ExitCode::SUCCESS)
        }

        Commands::Info {
            archive,
            password,
            key,
            key_passphrase,
        } => {
            let password = zeroize_strings(password);
            let key_passphrase = key_passphrase.map(Zeroizing::new);
            commands::info(&archive, &password, &key, key_passphrase.as_ref()).await?;
            Ok(std::process::ExitCode::SUCCESS)
        }

        Commands::Verify {
            archive,
            password,
            key,
            key_passphrase,
            verbose,
        } => {
            let password = zeroize_strings(password);
            let key_passphrase = key_passphrase.map(Zeroizing::new);
            commands::verify(&archive, &password, &key, key_passphrase.as_ref(), verbose).await?;
            Ok(std::process::ExitCode::SUCCESS)
        }

        Commands::Repair {
            archive,
            password,
            key,
            key_passphrase,
            force,
            verbose,
        } => {
            let password = zeroize_strings(password);
            let key_passphrase = key_passphrase.map(Zeroizing::new);
            let outcome = commands::repair(
                &archive,
                &password,
                &key,
                key_passphrase.as_ref(),
                force,
                verbose,
            )
            .await?;
            Ok(match outcome {
                commands::RepairOutcome::Complete => std::process::ExitCode::SUCCESS,
                commands::RepairOutcome::DryRunPending => std::process::ExitCode::from(2),
            })
        }

        Commands::Repack {
            input,
            output,
            password,
            key,
            key_passphrase,
            dest_password,
            certificate,
            hybrid_certificate,
            threshold,
            shares,
            config,
            compact,
            level,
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
        } => {
            let password = zeroize_strings(password);
            let dest_password = zeroize_strings(dest_password);
            let key_passphrase = key_passphrase.map(Zeroizing::new);
            commands::repack(commands::RepackArgs {
                input: &input,
                output: &output,
                passwords: &password,
                key_paths: &key,
                key_passphrase: key_passphrase.as_ref(),
                dest_password: &dest_password,
                certificate_path: certificate.as_deref(),
                hybrid_certificate_paths: &hybrid_certificate,
                threshold,
                shares,
                config_path: config.as_deref(),
                compact,
                compression_level: level,
                no_compression,
                erasure: erasure.as_deref(),
                max_volume_size,
                cdc_min,
                cdc_avg,
                cdc_max,
                packing_k,
                flush_threshold,
                block_target_size,
                force,
                max_output_bytes,
            })
            .await?;
            Ok(std::process::ExitCode::SUCCESS)
        }

        Commands::Keygen {
            key_type,
            output,
            force,
            no_passphrase,
            allow_legacy_x25519,
        } => {
            commands::keygen(
                key_type.as_str(),
                output.as_deref(),
                force,
                no_passphrase,
                allow_legacy_x25519,
            )
            .await?;
            Ok(std::process::ExitCode::SUCCESS)
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn cli_clap_debug_assert_holds_for_all_subcommands() {
        use clap::CommandFactory;
        super::Cli::command().debug_assert();
    }
}
