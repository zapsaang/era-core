# ERA (Encrypted Redundant Archiver) Core

[![CI](https://github.com/zapsaang/era-core/actions/workflows/ci.yml/badge.svg)](https://github.com/zapsaang/era-core/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.92+-orange.svg)](https://www.rust-lang.org)

An encrypted archival storage engine written in Rust, featuring 3-layer envelope encryption, content-defined chunking, Reed-Solomon erasure coding, and multi-party access control via Shamir's Secret Sharing.

**Status**: Pre-alpha — API unstable, breaking changes expected. Not production-ready.

**Last Verified**: 2026-12-04 (frozen code tree `feat_fly @ a246395`) — `cargo test --release --locked --workspace` under `ulimit -n 1024`: 3215 passed, 0 failed, 15 ignored (189 suites/doc-tests; the workspace job already includes the CLI suite).

## Features

- **3-Layer Envelope Encryption**: Master Key (MK) → Intermediate Key (IK) → Volume Key (VK) hierarchy with randomized key wrapping (XChaCha20-Poly1305 AEAD)
- **Hybrid KEM Support**: Hybrid KEM (X25519 + ML-KEM-768) for post-quantum key encapsulation, supporting standalone, password-combined, and threshold modes
- **Multi-Party Access Control**: Any-of-N (OR) recipient slots and Shamir T-of-N threshold policies
- **Instant Key Rotation**: Re-wrap volume keys without rewriting data — millisecond MK rotation for petabyte archives
- **Erasure Coding**: Reed-Solomon (4+2 default) with strict shard validation for data redundancy
- **Content-Defined Chunking**: FastCDC algorithm for efficient deduplication
- **V2.1 Embedded Index**: Right-sized Bloom filter + L1 MetaIndex + L2 IndexPages written as typed blocks within volumes for cold recovery without external state
- **Async Pipeline**: Tokio-based async I/O with blocking offload for CPU-heavy work
- **Multi-Volume Support**: Automatic volume splitting with matrix shard distribution
- **Secure Memory**: mlock'd pages, zeroization on drop, core dump prevention
- **Small File Packing**: Efficient storage of many small files via k-Bounded Best-Fit packing
- **Context-Bound Block AEAD**: Block encryption binds archive ID, epoch ID, block type, volume index, and block ID as AAD to prevent cross-archive and cross-block splicing attacks
- **Bounded Allocation**: All deserialization paths enforce strict size limits to prevent memory exhaustion from malicious inputs
- **Archive Repair**: Reed-Solomon–based recovery of damaged archives

## Quick Start

### Prerequisites

**Required:**
- Rust stable 1.92+ (2021 Edition)
- Linux: `build-essential`, `libacl1-dev`, `protobuf-compiler`
- macOS: `protobuf` (via Homebrew)

**Optional:**
- Rust nightly (for fuzzing): `rustup toolchain install nightly`
- `cargo-fuzz`: `cargo install cargo-fuzz`

```bash
# Ubuntu/Debian
sudo apt-get install -y build-essential libacl1-dev protobuf-compiler

# macOS
brew install protobuf
```

### Installation

```bash
git clone https://github.com/zapsaang/era-core.git
cd era-core
cargo install --path bins/era-cli
```

### Basic Usage

```bash
# Create an encrypted archive
era create --output archive.era --password "your-secret" /path/to/files

# Extract an archive
era extract --input archive.era --output /path/to/output --password "your-secret"

# List archive contents
era list archive.era --password "your-secret"

# Show archive metadata
era info archive.era --password "your-secret"

# Verify archive integrity
era verify archive.era --password "your-secret"

# Repair a damaged archive
era repair archive.era --password "your-secret"

# Repack an archive with new parameters
era repack --input archive.era --output repacked.era --password "your-secret" --compact

# Generate a keypair for certificate-based encryption
# Default output is a hybrid (X25519 + ML-KEM-768) keypair.
# The private key is passphrase-protected by default: prompted interactively
# (TTY, no echo), or read from the ERA_KEY_PASSPHRASE environment variable
# for scripted use.
era keygen

# Generate a post-quantum hybrid keypair (default: X25519 + ML-KEM-768)
era keygen -t hybrid -f ./my_hybrid_key

# Legacy X25519 keypair (requires explicit opt-in; classical security only)
era keygen -t x25519 --allow-legacy-x25519 -f ./my_x25519_key

# Opt out of passphrase protection explicitly (prints a security warning;
# without this flag, non-interactive runs without ERA_KEY_PASSPHRASE fail)
era keygen --no-passphrase -f ./my_plaintext_key
```

### Create, extract and repair policies

**Directory inputs (`era create`)** are walked recursively and only regular
files are stored:

- Symbolic links found inside walked directories are rejected by default: the
  command fails and names the offending path. Pass `--skip-symlinks` to skip
  them instead - each skipped link is reported and counted, and the exit code
  stays 0. Symbolic links named explicitly on the command line are still
  followed.
- Special files (sockets, FIFOs, devices) are rejected.
- Empty directories are reported as skipped (the archive format stores files
  only, so they cannot be preserved).

**Extraction output budget (`era extract`)**: per-block (256 MiB decompressed),
per-shard and per-file limits apply to every extraction, but there is no global
end-to-end cap by default. Use `--max-output-bytes <BYTES>` to bound the total
decoded output of one extraction pass; exceeding it fails the run and removes the
files written by that pass. Recommended when extracting archives from untrusted
sources.

**Repair exit status (`era repair`)**: exit code 0 means the archive is healthy
or was repaired successfully. A non-zero exit code means the archive path is
missing (typo or unmounted disk), verification failed, or the damage cannot be
repaired with the available redundancy. `era repair --help` documents the exit
status.

### Advanced Usage

```bash
# Custom erasure coding (6 data + 3 parity shards)
era create --output archive.era --password "secret" --erasure "6:3" /path/to/files

# Custom compression level (1-22, Zstd)
era create --output archive.era --password "secret" --level 12 /path/to/files

# Disable compression
era create --output archive.era --password "secret" --no-compression /path/to/files

# Legacy classical X25519 certificate encryption (prefers --hybrid-certificate for PQ security)
era create --output archive.era --certificate public.pem /path/to/files

# Extract with the matching private key
era extract --input archive.era --output /restored --key private.pem

# Bound the total decoded output of one extraction pass (untrusted archives)
era extract --input archive.era --output /restored --max-output-bytes 1073741824 -p "secret"

# Passphrase-protected private keys are supported. Unlock with (highest priority first):
#   --key-passphrase <pass> · ERA_KEY_PASSPHRASE env · first --password · interactive prompt (TTY)
era extract --input archive.era --output /restored --key private.pem --key-passphrase "key-pass"
# Known limitation: a single passphrase applies to all --key files;
# multiple keys with different passphrases are not supported.

# Post-quantum hybrid certificate encryption (X25519 + ML-KEM-768)
era create --output archive.era --hybrid-certificate pub.pem /path/to/files
era extract --input archive.era --output /restored --key private.pem

# Any-of-N (OR): any single credential unlocks the archive (weakest-link applies:
# cracking a single password slot or legacy X25519 slot recovers the full Master Key).
# Prefer T-of-N mixed threshold below whenever combining a hybrid certificate and a password.
era create --output archive.era --certificate public.pem --password "secret" /path/to/files
era create --output archive.era --hybrid-certificate pub.pem --password "secret" /path/to/files

# T-of-N threshold (Shamir's Secret Sharing): the Master Key is split into N shares,
# and any T shares can reconstruct it. Supports multiple passwords, multiple hybrid
# certificates, or a mixed combination of hybrid certificates and passwords
# (--password and/or --hybrid-certificate repeated as needed). Both --threshold and --shares
# are required. Keep password count < T so at least one HybridKem share is mandatory
# (preserving post-quantum protection against password-only cracking). Legacy X25519
# certificates remain disallowed in threshold mode, and SuperHeader's 4 KiB limit
# typically accommodates at most 3 HybridKem slots.
# Note: threshold archives cannot be appended to existing archives.
era create --output archive.era \
    --hybrid-certificate holder.pub --password "strong-passphrase" \
    --threshold 2 --shares 2 /path/to/files

era create --output archive.era \
    --password "share-1" --password "share-2" --password "share-3" \
    --threshold 2 --shares 3 /path/to/files

era create --output archive.era \
    --hybrid-certificate holder-a.pub --hybrid-certificate holder-b.pub --hybrid-certificate holder-c.pub \
    --threshold 2 --shares 3 /path/to/files

# Threshold extraction: provide any T of the N credentials/keys
# (use --key-passphrase / ERA_KEY_PASSPHRASE when the private key passphrase differs from --password)
era extract --input archive.era --output /restored \
    --key holder --key-passphrase "key-pass" --password "strong-passphrase"

era extract --input archive.era --output /restored \
    --password "share-1" --password "share-2"

era extract --input archive.era --output /restored \
    --key holder-a --key holder-c

# Multi-volume archive with size limit
era create --output archive.era --password "secret" \
    --max-volume-size 4294967296 /path/to/large/files

# Custom CDC parameters and packing
era create --output archive.era --password "secret" \
    --cdc-min 16384 --cdc-avg 65536 --cdc-max 262144 \
    --packing-k 8 /path/to/files

# Configuration file
era create --output archive.era --password "secret" -C config.toml /path/to/files

# Verbose verification
era verify archive.era --password "your-secret" --verbose

# Long listing format
era list archive.era --password "your-secret" --long

# Compact mode (high compression preset: Zstd-19, 16MB blocks, k=32)
era create --output archive.era --password "secret" --compact /path/to/files

# Repack an existing archive with new parameters
era repack --input old.era --output new.era --password "secret" --compact

# Repack with custom settings
era repack --input old.era --output new.era --password "secret" \
    --level 19 --erasure "6:3" --block-target-size 16777216
```

## Architecture

### Crate Hierarchy

```
era-core/
├── bins/era-cli/          CLI binary (era)
├── crates/
│   ├── era-common/        Shared types, errors, protobuf definitions
│   ├── era-crypto/        XChaCha20-Poly1305, ML-KEM-768, HKDF, secure memory
│   ├── era-codec/         Compression (Zstd/LZ4), Reed-Solomon erasure coding
│   ├── era-storage/       Async storage backend abstraction
│   ├── era-volume/        Volume format v8.2, headers/footers, recovery
│   ├── era-packing/       k-Bounded Best-Fit MacroBlock packing
│   ├── era-ingest/        File ingestion, FastCDC chunking
│   ├── era-index/         V2.1 embedded deduplication index (Bloom + L1/L2)
│   └── era-engine/        Archive orchestration, async pipeline
└── fuzz/                  (planned; fuzz workspace is not present in this repo)
```

### Layered Dependency Ordering

Dependencies flow downward only — no upward or circular references:

```
┌─────────────────────────────────────────────────────────────┐
│  L5: era-cli          Command-line interface (clap)         │
├─────────────────────────────────────────────────────────────┤
│  L4: era-engine       Archive orchestration, async pipeline │
├─────────────────────────────────────────────────────────────┤
│  L3: era-packing      k-Bounded Best-Fit MacroBlock packing │
│      era-ingest       FastCDC chunking, file scanning       │
│      era-index        V2.1 dedup index (Bloom + L1/L2)      │
├─────────────────────────────────────────────────────────────┤
│  L2: era-codec        Compression (Zstd/LZ4), Reed-Solomon  │
│      era-volume       Volume format (v8.2), headers/footers │
├─────────────────────────────────────────────────────────────┤
│  L1: era-storage      Async storage backend abstraction     │
├─────────────────────────────────────────────────────────────┤
│  L0: era-crypto       XChaCha20-Poly1305 + ML-KEM-768       │
│      era-common       Shared types, errors, Protobuf defs   │
└─────────────────────────────────────────────────────────────┘
```

### Key Data Flow

**Write path:** Files → FastCDC chunks → dedup check → k-Bounded Best-Fit packing into MacroBlocks → Zstd compress → XChaCha20-Poly1305 encrypt (per-block HKDF key) → Reed-Solomon encode → distribute shards across volumes

**Read path:** Read shards from volumes → CRC verify → RS decode (exclude CRC-failed shards) → AEAD decrypt → decompress → extract chunks → reassemble files

### Volume Format (v8.2)

```
┌───────────────────────────────────────────────────────────────────────┐
│  SuperHeader (4096 bytes)                                             │
│  - Magic (8 bytes): 45 52 41 08 02 00 00 00                           │
│  - Archive ID, Epoch ID, Encrypted Volume Key                         │
│  - Recipient Slots, Access Policy, Config                             │
├───────────────────────────────────────────────────────────────────────┤
│  Reserved 128-byte gap (receives Footer copy at finalize)             │
├───────────────────────────────────────────────────────────────────────┤
│  Data Region (Encrypted Blocks)                                       │
│  - Packed chunks with erasure shards                                  │
│  - AEAD encrypted with per-block derived keys                         │
│  - AAD = archive_id ‖ epoch_id ‖ block_type ‖ volume_index ‖ block_id │
│  - V2.1 Index Pages (Bloom + L1/L2) as typed blocks                   │
│  - v8.2 ArchiveManifest typed block                                   │
├───────────────────────────────────────────────────────────────────────┤
│  Backup SuperHeader (4096 bytes)                                      │
├───────────────────────────────────────────────────────────────────────┤
│  Primary Footer (128 bytes, fixed-length binary)                      │
│  - Block count, Index location, Manifest block ID/offset              │
│  - Blake3 checksum                                                    │
│  - Sized to fit within a conventional disk sector                     │
└───────────────────────────────────────────────────────────────────────┘
```

## Security Model

### 3-Layer Envelope Encryption

ERA v8.2 uses a randomized key wrapping hierarchy that enables instant key rotation without rewriting data:

```
Layer 1: Master Key (MK)
  ├── Generated via OsRng CSPRNG, stored encrypted in RecipientSlots
  ├── Supports Any-of-N (OR) and T-of-N threshold access policies
  │
Layer 2: Intermediate Key (IK)
  ├── Derived: IK = HKDF-Expand(PRK=MK, Info="ERA_KeyWrap_v1")
  ├── Never stored on disk — memory only, zeroized on drop
  │
Layer 3: Volume Key (VK)
  ├── Randomly generated (OsRng, 32 bytes) per volume
  ├── Wrapped by IK using XChaCha20-Poly1305 AEAD
  └── Stored as EncryptedVolumeKey in SuperHeader
```

**Key Rotation**: Change MK → derive new IK → re-wrap existing VK → update header. Data untouched.

### Certificates and External Trust

Hybrid keys use ERA-specific `ERA HYBRID PUBLIC KEY` / `ERA HYBRID PRIVATE KEY` PEM blocks; passphrase-protected hybrid keys use `ERA ENCRYPTED HYBRID PRIVATE KEY` (Argon2id + XChaCha20-Poly1305, KDF parameters embedded). Legacy X25519 keygen emits a PKCS#8 private PEM (RFC 8018 PBES2-encrypted with scrypt + AES-256-CBC when a passphrase is given, unencrypted otherwise) and an SPKI public PEM; the legacy public loader also accepts X.509 and extracts the X25519 public key. ERA does not validate PKIX chains or CA trust (trust is established out of band), while X.509 certificate validity bounds (`notBefore`/`notAfter`) are checked on load and encapsulation.

Password recipient slots derive their wrapping key with Argon2id and AEAD-wrap the Master Key or a Shamir share using XChaCha20-Poly1305 with a fresh random nonce. Legacy X25519 certificate recipient slots perform ephemeral ECDH, derive a wrapping key with HKDF-SHA256, and AEAD-wrap the full Master Key under XChaCha20-Poly1305 using a fixed zero nonce. Hybrid certificate recipient slots perform X25519 ECDH and ML-KEM-768 encapsulation, combine both shared secrets through HKDF-SHA256, and AEAD-wrap the full Master Key or a Shamir share under XChaCha20-Poly1305 using a fixed zero nonce. IK→VK wrapping inside the archive uses XChaCha20-Poly1305 with a fresh random nonce.

### Cryptographic Primitives

| Purpose | Algorithm | Parameters |
|---------|-----------|------------|
| Data encryption | XChaCha20-Poly1305 | 256-bit key, 192-bit nonce |
| Key wrapping (IK→VK) | XChaCha20-Poly1305 AEAD | Fresh random nonce per wrap |
| Key derivation (MK→IK) | HKDF-SHA256 | Domain-separated context |
| Password KDF | Argon2id | Configurable memory/time cost |
| Hybrid KEM | X25519 + ML-KEM-768 | Hybrid classical/PQ key establishment; ML-KEM-768 supplies the PQ component |
| Content hashing | BLAKE3 | 256-bit output |
| Secret sharing | Shamir's Secret Sharing (constant-time GF(256)) | T-of-N threshold |
| Shard integrity | CRC32 | Per-shard verification |
| RNG | OsRng only | No thread_rng in any code path |

### Security Guarantees

- **Scoped nonce discipline**: Block nonces are deterministically derived from the nonce context, volume index, and block ID; password recipient-slot wraps and IK→VK wraps use fresh random nonces; certificate recipient-slot wraps use fresh one-time keys with a fixed zero nonce.
- **Strict RNG policy**: `rand::rngs::OsRng` exclusively — `thread_rng()` forbidden
- **Memory hygiene**: All key material (MK, IK, VK) zeroized on drop via `zeroize` crate
- **No key logging**: Key material never appears in any log level including TRACE
- **AEAD integrity**: Authentication-tag verification failures are rejected.
- **Context-bound block AEAD**: All block encryption binds `archive_id ‖ epoch_id ‖ block_type ‖ volume_index ‖ block_id` as AAD — blocks cannot be spliced between archives, volumes, or reordered within one
- **Header validation**: Corrupted magic bytes cause hard failure (no silent recovery)
- **Threshold enforcement**: Reader rejects `Threshold(T<2)` to prevent policy downgrade
- **Erasure validation**: Extraction fails explicitly when insufficient shards are available
- **Path traversal prevention**: Filenames are sanitized on extraction — absolute paths and `..` are rejected. Symbolic-link/directory catalog entries are not materialized on extraction (the writer never emits them; create rejects or explicitly skips them)
- **Bounded deserialization**: All `TryFrom` conversions enforce maximum sizes to prevent allocation bombs from malicious headers
- **Resilient shard pipeline**: `VerifiedShard` carries CRC status through the pipeline; `ResilientBlockUnpacker` uses 4-tier corruption detection: CRC flag → CRC re-verify → size check → all-same-byte heuristic

### Multi-Party Access Control

**Any-of-N (OR)**: Each recipient slot holds the full Master Key encrypted by that slot's credential. Any single valid credential unlocks the archive and recovers the complete Master Key (weakest-link: if a weak password or legacy X25519 slot is included, compromising that slot alone recovers the Master Key). Supported OR combinations are a legacy X25519 certificate together with one password, or a hybrid (X25519 + ML-KEM-768) certificate together with one password. Legacy certificates cannot be combined with hybrid certificates, and multiple legacy certificates are not supported in OR mode.

**T-of-N Threshold**: The Master Key is split into N shares via Shamir's Secret Sharing. The scheme supports multiple distinct passwords, multiple distinct hybrid certificates, or a mixed combination of distinct hybrid certificates and distinct passwords (`HybridKem + Password`). Each share is encrypted and stored in a separate recipient slot. Any T valid decrypted shares can reconstruct the Master Key. At the Shamir layer, fewer than T valid decrypted shares are information-theoretically insufficient to determine the Master Key. Threshold mode requires both `--threshold T` and `--shares N` with `2 <= T <= N <= 255` (and `SuperHeader`'s fixed 4 KiB header bounds `HybridKem` slots to at most 3 in typical configurations). For mixed threshold archives, keep the password slot count `P < T` so every valid T-share quorum requires at least one `HybridKem` slot and preserves post-quantum protection. Legacy X25519 certificate threshold remains unsupported. Threshold archives cannot be appended to existing archives.

### Post-Quantum Operational Baseline

- **Default hybrid KEM (`X25519 + ML-KEM-768`)**: `era keygen` defaults to `-t hybrid`, implemented via pure-Rust `fips203` (ML-KEM-768) combined with X25519 through domain-separated HKDF-SHA256 (`ERA-v2.2-Hybrid-KEM`) and XChaCha20-Poly1305. Classical X25519 key generation (`-t x25519`) requires an explicit `--allow-legacy-x25519` opt-in (`--allow-legacy-x25519` is rejected with `-t hybrid`), and using legacy `--certificate` in `create` or `repack` emits a runtime post-quantum warning.
- **Passphrases & KDF strength**: Post-quantum confidentiality relies on `HybridKem` recipients plus strong Argon2id configuration when passwords participate. Keep password passphrases high-entropy (12+ characters minimum; longer passphrases recommended for long-lived archives) and keep `kdf_memory_cost >= 65536` KiB (64 MiB); avoid combining a `HybridKem` recipient with a weak password in `AnyOfN` mode or reaching `P >= T` passwords in mixed `Threshold(T)` mode.
- **Inspecting existing archives**: Run `era info <archive>` (supply any valid credential for `AnyOfN`, or `T` valid credentials for `Threshold (T-of-N)`) to inspect the active `Access Policy` (`AnyOfN` or `Threshold (T-of-N)`), recipient slot breakdown (`HybridKem`, `Argon2idPassword`, `X25519PubKey`, plus `Fido2Hmac` when present), and policy downgrade/weakest-link warnings, then migrate legacy archives with `era repack --hybrid-certificate ...` as needed.
- **CI / pipeline static guard**: Fail production deployment scripts that invoke legacy classical flags (e.g. `rg -n -- '(?:^|[\s;|&("\x27])(?:[^\s;|&("\x27]*/)?era(?:-cli)?["\x27]?\s+(?:-\w+\s+)*(?:create|repack|keygen)\b(?:\s+(?:["\x27]?(?:-p|--password|-o|--output|-i|--input|-k|--key|--key-passphrase|-C|--config|-n|--volumes|-s|--max-volume-size|--erasure|--compression-level|--threshold|--shares)["\x27]?\s+(?:"[^"\n]*"|\x27[^\x27\n]*\x27|[^\s;|&"\x27\n]+)|--[^\s;|&"\x27\n]+|-(?:$|[^-poikCns\s;|&"\x27\n][^\s;|&"\x27\n]*|[poikCns][^\s;|&"\x27\n]+)|[^-\s;|&"\x27\n][^\s;|&"\x27\n]*|"[^"\n]*"|\x27[^\x27\n]*\x27))*\s+["\x27]?-(?:v*t["\x27]?(?:\s*=|\s*)["\x27]?x25519|v*c)(?:[^\s]|$|\s|=|["\x27])|["\x27]?--key-type["\x27]?(?:\s*=|\s+)["\x27]?x25519|--allow-legacy-x25519|(?:^|[\s"\x27])--certificate(?:[\s="\x27]|$)' deploy/ scripts/`).

### Security Audits

ERA Core has undergone multiple rounds of adversarial security auditing (321 test cases across core historical and V5 suites in `era-engine` / `era-index`, 475 across all workspace audit waves, plus Round 1 & Round 2 remediation suites).

**Authoritative Audit Report:** [final-audit-and-remediation-2026-12-04.md](docs/final-audit-and-remediation-2026-12-04.md) (issue list: [issue-list-2026-12-04.md](docs/issue-list-2026-12-04.md))

| Audit | Tests | Focus Areas |
|-------|-------|-------------|
| `competitor_audit` | 44 | Core crypto, key management, nonce safety, AEAD correctness |
| `second_audit` | 44 | Key wrapping, secret sharing, multi-party access control |
| `third_audit` | 43 | Memory zeroization, source-level security patterns, TryFrom bounds |
| `fourth_audit` | 46 | Context-bound AAD, path traversal, allocation limits, VK wrapping resilience |
| `adversarial_audit_v5` | 31 | State machine integrity, resume provenance, path containment checks |
| `adversarial_audit_v3` | 22 | V3 specific adversarial coverage (all fixed) |
| `adversarial_audit_v9` | 9 | End-to-end adversarial scenarios: splicing, corruption |
| `adversarial_audit_v2` | 53 | Skeptical baseline verification (all fixed) |
| `index_persistence_audit` | 29 | V2.1 embedded index: Bloom correctness, L1/L2 pages, cold recovery |

Workspace verification recorded 3215 passed, 0 failed, 15 ignored (2026-12-04, frozen code tree `feat_fly @ a246395` under `ulimit -n 1024`; the workspace job already includes the CLI suite, so CLI numbers must not be added on top). The independent audit verdict, fixed findings, and residual accepted risks are recorded in `docs/final-audit-and-remediation-2026-12-04.md` (issue list: `docs/issue-list-2026-12-04.md`). Note: Both legacy X25519 certificate mode and hybrid KEM (X25519 + ML-KEM-768) certificate mode are supported via CLI.

## Development

### CI Workflow

GitHub Actions runs on every push and PR:

```bash
# 1. Format check
cargo fmt --all -- --check

# 2. Lint (warnings = errors; resolves from the tracked Cargo.lock)
cargo clippy --locked --all-targets --all-features -- -D warnings

# 3. Unused dependency check (no unused workspace crate edges)
RUSTFLAGS="-D unused-crate-dependencies" cargo check --locked --lib --bins --workspace

# 4. Test suite (release; CI pins ulimit -n 1024 and runs the CLI job and the workspace job)
bash -c 'ulimit -n 1024 && cargo test --release --locked -p era-cli && cargo test --release --locked --workspace'
```

CI pins `ulimit -n 1024` on the Linux runners and gives every job a `timeout-minutes` bound, so the `ulimit -n 1024` command above matches CI's resource limits.

Run locally before committing:

```bash
cargo fmt --all -- --check && \
cargo clippy --locked --all-targets --all-features -- -D warnings && \
RUSTFLAGS="-D unused-crate-dependencies" cargo check --locked --lib --bins --workspace && \
bash -c 'ulimit -n 1024 && cargo test --release --locked -p era-cli && cargo test --release --locked --workspace'
```

### Testing

2026-12-04 workspace verification recorded 3215 passed, 0 failed, 15 ignored across 10 crates, covering:

- **321+ adversarial audit tests** across core security audit suites (`475` across all workspace audit waves, plus dedicated Round 1 & Round 2 remediation suites)
- Unit tests for all cryptographic operations (AEAD, KEM, KDF, secret sharing)
- Integration tests for archive create/extract roundtrips
- V2.1 embedded index tests (Bloom filter, L1/L2 page construction, cold recovery)
- Threshold policy enforcement tests (T-of-N, Any-of-N)
- Erasure coding recovery and failure tests
- Memory hygiene, zeroization, and debug redaction tests
- Context-bound AEAD verification (cross-archive splicing prevention)
- Path traversal and bounded allocation tests
- CLI integration & unit tests (513 integration + 17 unit tests passing, 3 large-volume cases ignored across 21 `era-cli` suites covering auth modes, repack, repair, roundtrip, and edge cases)

```bash
cargo test --release --locked --workspace    # Full workspace suite
cargo test --package era-engine               # Engine crate only
cargo test -p era-engine --test fourth_audit  # Specific audit suite
cargo test -p era-engine --test second_audit  # Second audit suite
cargo test -p era-engine --test third_audit   # Third audit suite
cargo test -p era-index --test index_persistence_audit  # V2.1 index audit
cargo test --release --locked -p era-cli    # CLI integration tests
```

### Fuzzing

Fuzzing is planned for the critical parsing code paths (footer, block header, super header parsing) but the `fuzz/` workspace is not yet present in this repository. Fuzz targets, a nightly `cargo-fuzz` workspace, and scheduled CI runs will be added once the workspace lands.

### Benchmarks

Criterion benchmarks are available for performance-critical paths:

```bash
cargo bench                          # All benchmarks
cargo bench --package era-crypto     # Crypto benchmarks (AEAD, KDF, KEM)
cargo bench --package era-engine     # Pipeline benchmarks (roundtrip, extraction)
cargo bench --package era-codec      # Compression and erasure coding
cargo bench --package era-index      # Index operations
cargo bench --package era-packing    # Packing operations
cargo bench --package era-ingest     # Chunking benchmarks
```

### Examples

```bash
# Batch file ingestion demo
cargo run --example batch_files_demo -p era-cli

# Guard pages security demonstration
cargo run --example guard_pages_demo -p era-cli
```

## Performance

- **Chunking**: ~1.5 GB/s (FastCDC)
- **Compression**: ~600 MB/s (Zstd level 3), ~2 GB/s (LZ4)
- **Encryption**: ~3 GB/s (XChaCha20-Poly1305)
- **Hashing**: ~2.5 GB/s (BLAKE3)
- **Combined Pipeline**: ~300–500 MB/s (real-world with dedup)

## Troubleshooting

**"error: the option Z is only accepted on the nightly compiler"**
Fuzzing requires nightly: `rustup toolchain install nightly`

**"protobuf compiler not found"**
Install protobuf compiler — see Prerequisites.

**"Failed to authenticate archive"**
Wrong password or corrupted archive. Run `era verify` to check integrity.

**"Not enough shards for recovery"**
Too many missing or corrupted volumes. With 4+2 erasure coding, you can lose up to 2 volumes. Try `era repair` first.

## Roadmap

### Current (Q1–Q2 2026)

- [x] Core archive creation/extraction pipeline
- [x] 3-layer envelope encryption (MK/IK/VK)
- [x] Multi-party access control (Any-of-N + T-of-N threshold)
- [x] Post-quantum hybrid KEM (X25519 + ML-KEM-768)
- [x] Erasure coding with strict shard validation
- [x] Multi-volume support with matrix distribution
- [x] Archive repair via Reed-Solomon recovery
- [x] Security audit — round 1: core crypto, nonce safety (44/44 passing)
- [x] Security audit — round 2: key wrapping, secret sharing (44/44 passing)
- [x] Security audit — round 3: memory zeroization, TryFrom bounds (43/43 passing)
- [x] Security audit — round 4: context-bound AAD, path traversal, allocation limits (46/46 passing)
- [x] Security audit — adversarial edge cases (22/22 passing)
- [x] V2.1 embedded deduplication index (Bloom + L1/L2 pages in-volume, cold recovery)
- [x] Index persistence audit (29/29 passing)
- [ ] CLI UX improvements

### Near-term (Q3–Q4 2026)

- [ ] S3/MinIO storage backend
- [ ] Incremental backup support
- [ ] Streaming extraction API
- [ ] Python bindings (PyO3)
- [ ] Bit-level volume integrity scan — detect and report every corrupted bit across all volumes

### Long-term (2027+)

- [ ] FUSE filesystem interface
- [ ] HSM integration
- [ ] Distributed storage backend

## Contributing

1. Read [AGENTS.md](AGENTS.md) for architecture mandates and security constraints
2. Fork, branch, and make changes following the coding standards
3. Run all CI checks locally (`fmt`, `clippy -D warnings`, `test --release --workspace`)
4. Submit a PR — all checks must pass, code review required

### Coding Standards

- `cargo fmt --all` before committing
- Zero clippy warnings (`-D warnings`)
- `OsRng` only for all randomness — `thread_rng()` is forbidden
- Never log key material at any level
- No `unwrap()` in runtime paths — use `Result<T, EraError>`
- CPU-heavy work must use `spawn_blocking`
- Block AEAD operations must bind context (archive ID, epoch ID, block type, volume index, block ID) as AAD
- All `TryFrom` deserialization must enforce bounded allocation limits
- Zero-copy via `Bytes` and `rkyv` — avoid cloning large buffers
- Async I/O via Tokio in L0–L2

## Project Statistics

| Metric | Value |
|--------|-------|
| Language | Rust 100% |
| Lines of Code | 163,727 (71,809 `src` + 89,191 `tests` + 2,721 benches/examples + 6 build script) |
| Source Files | 287 `.rs` files |
| Tests | `cargo test --release --locked --workspace` under `ulimit -n 1024` (2026-12-04, `feat_fly @ a246395`): 3215 passed, 0 failed, 15 ignored (189 suites/doc-tests; workspace includes the CLI suite) |
| Security Audit Tests | 475 across workspace audit suites (plus Round 1 & Round 2 remediation suites) |
| Fuzz Targets | Planned (fuzz workspace not yet in repo) |
| Crates | 9 library + 1 binary |
| CLI Commands | 8 (create, extract, list, info, verify, repair, repack, keygen) |
| Edition | 2021, resolver v2 |
| Build Profile | LTO + codegen-units=1 + opt-level=3 (release) |

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).

## Acknowledgments

- [RustCrypto](https://github.com/RustCrypto) — cryptographic primitives
- [Tokio](https://tokio.rs) — async runtime
- [reed-solomon-simd](https://github.com/AndersTrier/reed-solomon-simd) — erasure coding (constant-time GF(256) Shamir secret sharing is implemented in-house in `era-crypto`)
- [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) — fuzzing infrastructure
- [rkyv](https://github.com/rkyv/rkyv) — zero-copy serialization

---

**Issues**: [GitHub Issues](https://github.com/zapsaang/era-core/issues) | **Docs**: [AGENTS.md](AGENTS.md)
