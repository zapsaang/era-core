# 后量子安全加固实施方案（§4.1.1 / §4.1.2 / §4.2.1）

- **制定日期**：2026-12-06
- **目标分支**：`feat_fly`（HEAD `178bf47`，前序全仓代码冻结节点 `a246395`）
- **依据文档**：[docs/post-quantum-security-audit-2026-12-06.md](file:///home/ricardom/code/github.com/zapsaang/era-core/docs/post-quantum-security-audit-2026-12-06.md)
- **当前状态**：`R2 终版 → 已落地实施`（W1 `fips203 0.5.0` / W2 混合门限 / W3 `--allow-legacy-x25519` 均已在 `feat_fly` 实现）
- **覆盖范围**：
  - **W1（对应审计报告 §4.2 建议 1）**：替换 FFI KEM 依赖（`pqcrypto-mlkem 0.1.1` → 纯 Rust 且原生 `ZeroizeOnDrop` 的 FIPS 203 crate）
  - **W2（对应审计报告 §4.1 建议 2）**：打通混合 `Threshold`（`HybridKem + Argon2idPassword`）并加固 `AnyOfN` 木桶效应防护与 `era info` 可观测性
  - **W3（对应审计报告 §4.1 建议 1）**：强制使用混合证书（`era keygen -t x25519` Fail-Closed 护栏、写路径传统证书告警、生产运维与 CI 合规基线）
- **核心约束**：所有事实均已按 `file:line` 及依赖源码核查；严格遵循先红后绿 TDD（`RED → 最小根因修复 → GREEN → 永久回归测试`）；不留技术债；绝不修改已冻结的 AAD/HKDF 域分隔符；保持既有 v8.2 归档与 PEM 密钥读路径向后兼容；不在本次范围内顺手修改无关模块。

---

## 0. 事实核查记录（Evidence Ledger，含对源审计报告的纠偏与补充）

| # | 断言 / 发现 | 源码与依赖证据 | 结论与对方案的影响 |
|---|-------------|----------------|----------------------|
| F1 | **【关键纠偏】源审计报告 §4.1.2 建议“证书+口令优先采用 Threshold”，但当前代码显式拒绝混合门限** | `crates/era-engine/src/writer.rs:1077-1081` 拒绝 `AuthMode::Hybrid \| AuthMode::HybridKemWithPassword` 用于 `AccessPolicy::Threshold(_)`；`writer.rs:1132-1137` 与 `:1298-1303` 分别拒绝密码门限附带 `additional_hybrid_certificates`、混合证书门限附带 `additional_passwords`；`bins/era-cli/src/commands.rs:467-469` `validate_threshold_args` 显式报错 `"Mixed threshold (password + hybrid certificate) is not supported"`；既有测试 `crates/era-engine/tests/second_audit.rs:1326-1348`（`behavioral_mixed_threshold_rejected`）与 `crates/era-engine/tests/r1_write_pipeline_tests.rs:66-80` 锁定了该拒绝；`README.md:169-170,355` 亦明确记录不支持 | **确认**。§4.1.2 无法作为纯运维文档直接执行，必须先在 `era-engine` 与 `era-cli` 打通 `HybridKem + Argon2idPassword` 混合门限（W2） |
| F2 | **v8.2 磁盘格式与读路径已原生支持异构 `Threshold` 槽位，无需修改格式** | `crates/era-volume/src/header.rs:308-389`（`SuperHeader::new`）与 `:864-998`（`TryFrom<proto::SuperHeader>`）仅校验 `2 <= threshold <= recipients.len() <= 255` 及各槽字节界限，不要求 `RecipientType` 同质；`crates/era-engine/src/auth.rs:215-240`（`unlock_header_session`）的 `Threshold(t)` 分支遍历所有槽位并尝试全部 `providers`，每槽最多提取 1 份分片后调用 `era_crypto::reconstruct_master_key(&shares, t_u8)`（`crates/era-crypto/src/key_session.rs:458-508`）；`crates/era-crypto/src/hybrid_certificate.rs:153-165`（`HybridKeyPair::encapsulate_for`）接受任意长度切片（兼容 33B Shamir 分片） | **确认**。混合门限无需升版 volume 格式，读路径零格式迁移负担。注：传统 `EraKeyPair::encapsulate_for`（`certificate.rs:290`）硬性要求 `master_key.len() == 32` 且不抗量子，故继续禁止传统 X25519 参与 `Threshold` |
| F3 | **`SuperHeader` 4096 字节上限对混合门限槽数的物理约束及 0 字节孤儿卷风险** | `crates/era-volume/src/header.rs:27` 固定 `HEADER_SIZE = 4096`、`SuperHeader::new`（`:308-389`）**故意不校验** `to_bytes().len() <= 4096`（由 `crates/era-volume/tests/coverage_gap_audit.rs:271-289` 锁定）；`VolumePool::create`（`crates/era-volume/src/volume_pool.rs:256-266`）→ `VolumeWriter::create`（`crates/era-volume/src/writer.rs:186-187,207`）先在磁盘创建 0 字节卷文件再调用 `header.to_bytes()?`，且 `seq == 0` 失败时不在 `created_files` 清理清单中；此外，创建期 `volume_sequence == 0 && total_volumes == 0` 省去 ~8B proto3 变长编码，后期 `set_total_volumes` / `next_volume` 可能触发延后溢出；`crates/era-common/proto/era_common.proto:115-144` 单 `HybridKem` 槽线长 **1189B**、单 `Argon2idPassword` 槽线长 **107B**、固定头约 252–270B | **确认**。3 个 `HybridKem` + 1 口令约 3926–3944B（实际最多容纳 3 个 `HybridKem` 槽）。W2 `D2.1` 须在 `writer.rs` 调用 `VolumePool::create` 之前对克隆出的最坏变长头（`set_volume_sequence(u16::MAX - 1)` + `set_total_volumes(u16::MAX)`）预检 `to_bytes()?`，防止残留 0 字节孤儿文件及 finalize/轮转溢出 |
| F4 | **CLI 同时传入 `--key` 与 `--password` 时的私钥口令回退陷阱** | `bins/era-cli/src/commands.rs:283-292`（`resolve_key_passphrase`）与 `:374-380`（`ResolvedAuthCredentials::resolve`）在未传 `--key-passphrase` 与 `ERA_KEY_PASSPHRASE` 时，将首个 `--password` 作为私钥解密口令传入 `load_private_keys`；`commands.rs:310-312` 仅在 `PassphraseRequired && key_passphrase.is_none() && is_tty` 时交互询问 | **确认**。混合门限（加密私钥 + 不同归档口令）下若未传 `--key-passphrase`，用归档口令解私钥会触发 `EraError::Decryption`，导致 TTY 也不提示私钥口令、非 TTY 报错信息误导（W2 D2.5 修复） |
| F5 | **`ArchiveWriterBuilder` 密码零化、引擎层重复凭据校验与 `AnyOfN`/恢复路径孤立字段缺口** | `crates/era-engine/src/writer.rs:302` 中 `additional_passwords: Vec<String>` 未使用 `Zeroizing<String>`；重复凭据检查仅在 `bins/era-cli/src/commands.rs:426-444`（`check_threshold_duplicates`），`writer.rs` 未校验重复口令/证书；`AnyOfN` 分支以及 `append_to_existing`（`writer.rs:635-878`）、`RecoveryStrategy::Resume`（`writer.rs:950-1054`）均会跳过或静默忽略 `additional_passwords` / `additional_hybrid_certificates`。另 `Resume` 调用 `build_unlock_auth_providers`（`writer.rs:995-1000,3152-3183`）从不使用 `additional_hybrid_certificates`（仅接受 `append_hybrid_keypair`） | **确认**。W2 `D2.1` 统一在各路径补齐拦截（所有 `Resume` 路径均拒绝 `additional_hybrid_certificates`）与重复凭据校验，并将 `additional_passwords` 改为 `Vec<Zeroizing<String>>` |
| F6 | **`era keygen -t x25519` 与 `--certificate` 现状及测试锚点** | `bins/era-cli/src/main.rs:509-532` 中 `after_help` 仍示范 `era keygen -t x25519`；`commands.rs:2261-2376` 生成 `x25519` 无阻断无告警（对比 `--no-passphrase` `:2303-2333` 的 fail-closed + stderr `WARNING:` 范式）；`main.rs:95-97` Create `--certificate` 未标注 legacy（对比 Repack `:436`）；`commands.rs:997-1005` 与 `:1969-1975` 仅打 `info!`；既有测试直接调用 `keygen -t x25519` 共 **3 处**：`cli_integration_tests_comprehensive.rs:5983,6137` 与 `r1_cli_security_tests.rs:171`；`cli_boundary_tests.rs:597-598` 断言 `create --help` 包含 `--certificate`；CLI 测试中没有任何 `"Kyber-768"` 断言 | **确认**。W3 采用与 `--no-passphrase` 一致的 `--allow-legacy-x25519` fail-closed 机制，精确更新这 3 处测试并保持 `--certificate` 选项与读路径向后兼容 |
| F7 | **`era info` 缺少 `AccessPolicy` 与 `RecipientType` 可观测性** | `bins/era-cli/src/commands.rs:1375-1427` 仅打印 Archive/Volume ID、ERA 版本、配置与文件汇总，未展示 `header.access_policy()` 与 `header.recipients()` 分布；`bins/era-cli/src/progress.rs:21` 将 `tracing::info!`/`warn!` 输出到 `stderr`（`cli_integration_tests.rs:570,596` 已锁定） | **确认**。W2 D2.4 在 `era info` 增加访问策略与接收方类型汇总（仅类型计数，零密钥/盐泄漏），支撑运维/CI 核验 §4.1.1 / §4.1.2 |
| F8 | **【补充审计发现】`pqcrypto-mlkem 0.1.1` 瞬态密钥残留面比源报告 §3.2 描述更广** | `pqcrypto-mlkem-0.1.1/src/mlkem768.rs:33-40,96-102` 定义 `PublicKey`、`SecretKey`、`Ciphertext`、`SharedSecret` 全部为 `#[derive(Clone, Copy)]` 且无 `Drop`/零化。源报告 §3.2 仅指出 `hybrid_kem.rs:77-83,309-315`，漏掉了：① `hybrid_kem.rs:205`（`generate_keypair` 的 `kyber_secret`）；② `hybrid_kem.rs:249,315`（`encapsulate`/`decapsulate` 栈上的 `Copy` `SharedSecret`）；③ `crates/era-crypto/src/hybrid_certificate.rs:92-128`（`from_secret_and_public_bytes` 直接 import `pqcrypto_mlkem::mlkem768` 构造瞬态 `SecretKey` 并运行原生 `encapsulate`/`decapsulate`）。另有 `hybrid_kem.rs:329` 注释误写 `"AES-256-GCM key"` | **确认**。W1 一并消除全部 4 处 `pqcrypto-mlkem` 使用点并修正过时注释 |
| F9 | **`pqcrypto-mlkem 0.1.1` 与 FIPS 203 final 字节格式完全互操作** | `pqcrypto-mlkem-0.1.1/pqclean/crypto_kem/ml-kem-768/META.yml` 与 `clean/indcpa.c:208-210`、`clean/kem.c:25-34` 确认其实现 FIPS 203 final（`G(d \|\| k)` 含 `KYBER_K=3` 域分离，`ek=1184B`，`dk=2400B = dk_PKE(1152) \|\| ek(1184) \|\| H(ek)(32) \|\| z(32)`，`ct=1088B`，`ss=32B`） | **确认**。迁移至同样实现 FIPS 203 final 的纯 Rust crate 与既有混合 PEM（2432B 私钥）及既有 v8.2 归档 `HybridKem` 槽（1120B 密文）字节级完全兼容 |
| F10 | **纯 Rust FIPS 203 候选 crate 源码级对比：`fips203 0.5.0` vs `ml-kem 0.3.4` vs `ml-kem 0.2.3`** | 仓库环境：`rustc 1.100.0`、`Cargo.toml:51` 锁定 `rand = "0.8"`（`Cargo.lock:1920,1961` 为 `rand 0.8.5`/`rand_core 0.6.4`）、`zeroize 1.8.2`、`subtle 2.6.1`。经查 registry 源码：<br>• **`ml-kem 0.2.3`**：依赖预发布版 `hybrid-array 0.2.0-rc.9` 与 `kem =0.3.0-pre.0`，`src/kem.rs:57-58` `from_bytes` 不校验 `H(ek)`，且 `decapsulate` 中间态未零化；<br>• **`ml-kem 0.3.4`**：① `from_expanded`/`ExpandedKeyEncoding`（2400B 展开私钥）在 `src/decapsulation_key.rs:64,270` 已被标记 `#[deprecated(since = "0.3.0")]`，`-D warnings` 下须 `#[allow(deprecated)]` 留债且 `KeyExport::to_bytes` 会对展开键 panic（`:251-253`）；② `decapsulate`（`src/decapsulation_key.rs:192-199`、`src/pke.rs:101-114`）内部 `mp`/`Kp`/`rp`/`Kbar`/`cp`/`sTu`/`w` 与返回的 `SharedKey` 均未零化；③ 引入 `rand_core 0.10` 与现有 `0.6`/`0.9` 三代分裂；<br>• **`fips203 0.5.0`**：2026-10-23 发布，MSRV 1.85，Edition 2021，`#![no_std]` + `#![deny(unsafe_code)]`，无堆分配，OSS-Fuzz + NIST ACVP/Wycheproof/CCTV 向量 + `dudect`/`ct_cm4` 常时间验证；`DecapsKey`、`SharedSecretKey` 原生 `Zeroize + ZeroizeOnDrop`（`src/types.rs:11-13`、`src/lib.rs:109`）；`k_pke_decrypt`/`ml_kem_decaps_internal`/`shake256_wiped`/`sha3_512_wiped` 全程在 `Zeroizing` 原地擦除并调用 `scrub_hash_stack()`（`src/k_pke.rs:274-289`、`src/ml_kem.rs:88-148`（`Zeroizing` 位于 `:119-147`）、`src/helpers.rs:122-149,180-205`）；`ml_kem_768::DecapsKey::try_from_bytes([u8; 2400])` 一等公民支持且完整执行 FIPS 203 §7.3 `ek` 模数/`H(ek)`/常时间 `s_hat < q` 校验（`src/lib.rs:277-302`）；依赖 `rand_core 0.6.4` 与 `era-crypto` 完全同源，支持 `default-features = false, features = ["ml-kem-768"]` | **确认选定 `fips203 0.5.0`**。同时记录实现边界与缓存条件：`EncapsKey`/`DecapsKey` 无 `Debug`、`SharedSecretKey` 派生了 `Debug`（严禁日志打印）、`into_bytes(self)` 须立即包 `Zeroizing`、Rust 值移动栈帧残留属语言级 best-effort 边界；当前本地 Cargo 缓存已有 `fips203-0.5.0.crate` 与 `digest-0.10.7.crate`，尚无 `sha3-0.10.9.crate` 与 `keccak`，首次更新 `Cargo.lock` 需联机解析或预置缓存 |
| F11 | **`HybridPublicKey.kyber` 外部类型泄露边界** | `crates/era-crypto/src/hybrid_kem.rs:70` 声明 `pub kyber: mlkem768::PublicKey`；全仓仅 `crates/era-crypto/tests/round1_crypto_hardening.rs:113-116` 在外部直接字面量引用 `.kyber`；`crates/era-engine/tests/engine_gap_tests.rs:647` 仅访问 `.x25519` | **确认**。迁移时将 `kyber` 收窄为 `pub(crate)`，隔离第三方 crate 类型；同步改写 `round1_crypto_hardening.rs:113-116` 为克隆后改写 `.x25519` |
| F12 | **冻结域分隔符与工作区卫生门禁** | `HYBRID_KEM_HKDF_INFO = b"ERA-v2.2-Hybrid-KEM"`（`hybrid_kem.rs:62`）、`HYBRID_ENCAPS_AAD = b"ERA_HYBRID_CERT_ENCAPS_v8.1"`（`hybrid_certificate.rs:13`）、`MK_WRAP_AAD_DOMAIN = b"ERA_MK_WRAP_v8.1"`（`auth.rs:18`）、`HYBRID_KEY_FILE_AAD = b"ERA_HYBRID_KEY_FILE_v1"`（`pem_support.rs:43`）全部有字节精确冻结单测；`crates/era-engine/tests/hygiene_guards_test.rs` 禁止生产 `thread_rng`、`allow/expect(dead_code\|unused*\|warnings\|clippy::all)`、测试恒真断言，并检查 `README.md` 测试统计数字与 `Last Verified` 行一致；CI 另运行 `RUSTFLAGS="-D unused-crate-dependencies"` | **确认**。三项工作保持全部冻结常量 0 字节变更；`pqcrypto-mlkem`/`pqcrypto-traits` 必须从根 `Cargo.toml` 与 `era-crypto/Cargo.toml` 彻底清理；`README.md` 不新增与 `Last Verified` 冲突的统计数字 |
| F13 | **【勘误记录】源审计报告 §2 表格 3 处细微行号笔误** | `docs/post-quantum-security-audit-2026-12-06.md:22,25` 表格中：① 第 25 行“混合私钥/传统私钥”对应的 `pem_support.rs:209-236`（实为传统加密 PKCS#8 `export_private_key_as_encrypted_pem`）与 `pem_support.rs:355-395`（实为混合加密 `export_hybrid_private_key_as_encrypted_pem`）上下行颠倒；② 第 22 行 `hkdf_utils.rs:7-27` 函数跨度应为 `:21-42`；③ 第 21 行 `aead.rs:1-180` 应包含至 `:211`（`decrypt_with_context_for_type`） | **确认**（不影响源报告风险结论，仅记录以避免后续实施按错行定位） |
| F14 | **【关键发现】`era-engine` 审计测试通过 `include_str!("../src/writer.rs")` 锁定特定源码子串** | ① `crates/era-engine/tests/adversarial_audit_v3.rs:237-249`（`test_v3_sec_05_threshold_passwords_use_zeroizing`）直接断言 `writer.rs` 包含 `"let mut all_passwords: Vec<zeroize::Zeroizing<String>>"`、`"zeroize::Zeroizing::new(pwd.as_str().to_string())"` 与 `".map(\|p\| zeroize::Zeroizing::new(p.clone()))"`；② `crates/era-engine/tests/second_audit.rs:255-266`（`nv1b_non_generic_writer_has_threshold_validation`）断言存在 `"Threshold must be >= 2"` 或 `"t < 2"`；③ `crates/era-engine/tests/adversarial_audit_v1.rs:168-186` 限制 `writer.rs` 生产代码中 `.unwrap()` 出现次数 `<= 5`；④ `crates/era-engine/tests/adversarial_audit_v3.rs:82-96` 锁定 `validate_builder_password` 提示字符串 | **确认**。将 `additional_passwords` 改为 `Vec<Zeroizing<String>>` 后，`adversarial_audit_v3.rs:246` 旧子串将不编译/失败，必须将 `adversarial_audit_v3.rs` 列入 W2 同步更新（该测试不在 `hygiene_guards_test::AUDITED_TESTS` 中），同时保留 `all_passwords`、`Threshold must be >= 2` 与零新增 `.unwrap()` |
| F15 | **`ArchiveWriterBuilder::AuthMode::default()` 空口令隐式注入陷阱** | `crates/era-engine/src/writer.rs:211-215` 定义 `AuthMode::default()` 为 `AuthMode::Password(Zeroizing::new(String::new()))`，仅 `6` 个显式认证 setter（`:349,369,375,391,397,411`）覆盖 `self.auth_mode`；既往测试均先设主凭据再调用 `.add_*`；`validate_builder_password` 对 `""` 仅警告而不阻断（`adversarial_audit_v3.rs:82-96` 锁定显式 `.password("")` 行为） | **确认**。开启混合门限后若只调用 `.add_password("pw1").add_hybrid_certificate(c1).access_policy(Threshold(2))`，会把默认空口令静默写入门限槽。W2 `D2.1` 增设 `auth_mode_explicit: bool`（6 个 setter 均置 `true`），并在 `Threshold(t)` 拒绝 `!self.auth_mode_explicit`（同时兼容显式 `.password("")`） |

---

## 1. 工作项一（W1，对应 §4.2 建议 1）：迁移 ML-KEM-768 至纯 Rust `fips203 0.5.0`

### 1.1 现状问题与目标

当前混合 KEM 通过 `pqcrypto-mlkem 0.1.1`（PQClean C FFI）实现 ML-KEM-768。由于 `pqcrypto-mlkem` 的 `SecretKey` 与 `SharedSecret` 均为 `#[derive(Clone, Copy)]` 且无 `Drop`/`Zeroize`，以下 4 处均存在私钥或共享密钥瞬态副本未清零边界（F8）：

1. `crates/era-crypto/src/hybrid_kem.rs:205`：`generate_keypair` 在栈上构造 `mlkem768::SecretKey` 并拷贝至 `Zeroizing<[u8; 2400]>`；
2. `crates/era-crypto/src/hybrid_kem.rs:249`：`encapsulate` 的返回值 `mlkem768::SharedSecret` 未受 `ZeroizeOnDrop` 保护；
3. `crates/era-crypto/src/hybrid_kem.rs:309-315`：`decapsulate` 每次物化瞬态 `kyber_sk_transient` 调用 C FFI，且 C 侧中间多项式/哈希缓冲及返回 `SharedSecret` 无法保证清零；
4. `crates/era-crypto/src/hybrid_certificate.rs:92-128`：`from_secret_and_public_bytes` 直接绕过 `hybrid_kem` 构造瞬态 `mlkem768::SecretKey` 做自检。

目标：移除所有 `pqcrypto-*` C FFI 依赖，迁移至纯 Rust、原生支持 FIPS 203 §3.3 零化且与既有 2432B 私钥 / 1184B 公钥 / 1088B 密文字节兼容的 `fips203 0.5.0`。

### 1.2 候选纯 Rust crate 源码级评估结论

| 评估维度 | `fips203 0.5.0`（选定） | `ml-kem 0.3.4`（否决） | `ml-kem 0.2.3`（否决） |
|---|---|---|---|
| **FIPS 203 §3.3 全链路零化** | `DecapsKey`、`SharedSecretKey` 原生 `Zeroize + ZeroizeOnDrop`；`k_pke_decrypt`、`ml_kem_decaps_internal`、`sha3_512_wiped` 全程 `Zeroizing` 原地擦除 + `scrub_hash_stack()` | 仅 `DecapsulationKey` 实现 `ZeroizeOnDrop`；`decapsulate` 内 `mp`/`Kp`/`rp`/`Kbar`/`cp`/`sTu`/`w` 与返回的 `SharedKey` 均未零化 | 同左，`decapsulate` 中间态与 `SharedKey` 未零化 |
| **2400B 展开私钥支持** | `ml_kem_768::DecapsKey::try_from_bytes([u8; 2400])` 一等公民 API，内置 `ek` 模数 + `H(ek)` + 常时间 `s_hat < q` 全校验 | `from_expanded` / `ExpandedKeyEncoding` 已 `#[deprecated(since="0.3.0")]`，`0.4` 存移除风险；`KeyExport::to_bytes` 对展开私钥直接 panic | `from_bytes` 不校验 `H(ek)` 与 `s_hat < q` |
| **与既有 `Cargo.lock` 兼容性** | `rand_core 0.6.4`（与 `rand 0.8.5` 完全对齐）、`subtle 2.5`、`zeroize 1.6`、`sha3 0.10.9`，Edition 2021，MSRV 1.85 | 拉入 `rand_core 0.10`（造成 0.6/0.9/0.10 三代分裂）、`hybrid-array 0.4.8`、`kem 0.3`、`sha3 0.12`、Edition 2024 | 依赖预发布版 `hybrid-array 0.2.0-rc.9` 与 `kem =0.3.0-pre.0` |
| **安全性与验证基线** | `#![no_std]`、`#![deny(unsafe_code)]`、无堆分配、OSS-Fuzz、NIST ACVP + Wycheproof + CCTV + `dudect`/`ct_cm4` 常时间测试 | 纯 Rust `unsafe_code = "deny"`、Wycheproof 测试 | 已被 0.3.4 取代 |
| **技术债判定** | **零技术债**（无弃用抑制、无预发布依赖、无类型泄漏） | 引入 `#[allow(deprecated)]` 与中间态未零化债务 | 预发布依赖 + 缺失校验债务 |

### 1.3 设计决策（D1.1–D1.6）

**D1.1 依赖声明精确替换与锁定**
- 根 `Cargo.toml` 移除 `pqcrypto-mlkem = "0.1.1"` 与 `pqcrypto-traits = "0.3"`，新增：
  ```toml
  fips203 = { version = "0.5", default-features = false, features = ["ml-kem-768"] }
  ```
- `crates/era-crypto/Cargo.toml` 将 `pqcrypto-mlkem`、`pqcrypto-traits` 替换为 `fips203 = { workspace = true }`。
- 关闭 `default-features` 的收益：① 不编译无关的 ML-KEM-512/1024；② 禁用 `default-rng` 隐藏依赖，强制所有密钥生成与封装显式传入 `&mut rand::rngs::OsRng`，静态杜绝隐式 RNG。
- 执行锁定更新：**严禁运行无参 `cargo update`**（会意外升级工作区无关依赖），在修改 `Cargo.toml` 后仅执行 `cargo check -p era-crypto`（不带 `--locked`）或 `cargo update -p pqcrypto-mlkem -p pqcrypto-traits` 精准重算相关子图（首次联机解析将拉取 `sha3 0.10.9` 与 `keccak`，见 F10），确认 `Cargo.lock` 中 `pqcrypto-mlkem`、`pqcrypto-traits`、`pqcrypto-internals` 彻底消失，且 `RUSTFLAGS="-D unused-crate-dependencies" cargo check --locked --lib --bins --workspace` 零警告。

**D1.2 将第三方 KEM 类型完全封装在 `hybrid_kem.rs` 内部**
- `crates/era-crypto/src/hybrid_kem.rs`：`use fips203::ml_kem_768;`、`use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};` 与 `use rand::RngCore;`（供 `OsRng.fill_bytes` 使用）。
- 同步更新 `hybrid_kem.rs:363`（单测 `test_keypair_generation`）：`mlkem768::public_key_bytes()` 替换为 `ml_kem_768::EK_LEN`。
- `HybridPublicKey`：保留 `pub x25519: X25519PublicKey`（`engine_gap_tests.rs:647` 依赖，不破测试接口），将 `kyber` 收窄为 `pub(crate) kyber: ml_kem_768::EncapsKey`（F11）。由于 `fips203::types::EncapsKey` 未派生 `Debug`，为 `HybridPublicKey` 手动实现 `fmt::Debug`，仅输出 `x25519` 公钥与 `kyber_len: 1184`（公钥可调试展示，无秘密泄漏）。
- `HybridSecretKey`：删除中转字段 `kyber_bytes: zeroize::Zeroizing<[u8; 2400]>`，直接持有：
  ```rust
  pub struct HybridSecretKey {
      pub(crate) x25519: StaticSecret,
      pub(crate) kyber: ml_kem_768::DecapsKey,
  }
  ```
  保留并更新 `Zeroize`、`Drop` 与 `ZeroizeOnDrop` 实现（`self.x25519.zeroize(); self.kyber.zeroize();`），并添加防误露的 `fmt::Debug` 或保持不实现 `Debug`（维持现状不实现 `Debug`，外部统一通过 `HybridKeyPair` 的脱敏 `Debug` 暴露）。

**D1.3 密钥生成、序列化、封装与解封装路径（零 `unwrap`、全 `OsRng`、全 `Zeroizing`）**
- `generate_keypair()`：保持返回签名 `(HybridPublicKey, HybridSecretKey)` 不变，内部：
  ```rust
  let mut d = zeroize::Zeroizing::new([0u8; 32]);
  let mut z = zeroize::Zeroizing::new([0u8; 32]);
  rand::rngs::OsRng.fill_bytes(&mut *d);
  rand::rngs::OsRng.fill_bytes(&mut *z);
  let (kyber_pk, kyber_sk) = ml_kem_768::KG::keygen_from_seed(*d, *z);
  ```
  注：`keygen_from_seed` 直接由 `OsRng` 生成的 `(d, z)` 构造，零失败路径且 `d`/`z` 在作用域结束时立即通过 `Zeroizing` 清零。
- `HybridPublicKey::from_bytes(bytes: &[u8])`：先校验总长 `32 + ml_kem_768::EK_LEN`（1216B）及 `validate_x25519_public_key`，随后显式映射定长数组 `let ek_arr = <[u8; ml_kem_768::EK_LEN]>::try_from(&bytes[32..]).map_err(|_| EraError::Deserialization("Invalid ML-KEM public key slice".into()))?;` 传入 `ml_kem_768::EncapsKey::try_from_bytes(ek_arr)`，失败映射为 `EraError::InvalidKey("Invalid ML-KEM-768 encapsulation key: ...")`。（注：`crates/era-common/src/error.rs:140-220` 未实现 `From<std::array::TryFromSliceError>`，所有切片转定长数组均不得裸用 `?`。）**删除** `hybrid_kem.rs:135-146` 手写的 12-bit 系数循环（`fips203::ml_kem_768::EncapsKey::try_from_bytes` 已内置 FIPS 203 §7.2 模数 `< 3329` 校验，不保留重复校验逻辑）。
- `HybridPublicKey::to_bytes(&self)`：保持输出 1216B，调用 `self.kyber.clone().into_bytes()`（公钥仅 `[u8; 1184]`）。
- `HybridSecretKey::from_bytes(bytes: &[u8])`：
  - 先校验长度 `32 + ml_kem_768::DK_LEN`（2432B）；
  - 前 32B 包裹于 `Zeroizing<[u8; 32]>` 构造 `StaticSecret`；
  - 后 2400B 传入 `let kyber_arr = zeroize::Zeroizing::new(<[u8; ml_kem_768::DK_LEN]>::try_from(&bytes[32..]).map_err(|_| EraError::Deserialization("Invalid ML-KEM secret key slice".into()))?);` 再调用 `ml_kem_768::DecapsKey::try_from_bytes(*kyber_arr)`，失败返回 `EraError::InvalidKey(...)`。注意：`try_from_bytes` 内置 FIPS 203 §7.3 `ek` 模数、`H(ek)` 一致性及常时间 `s_hat < q` 校验，因此对损坏/篡改私钥能**在解析期即 fail-closed**（比 `pqcrypto-mlkem` 更强）。
- `HybridSecretKey::to_bytes(&self)`：`let kyber_bytes = zeroize::Zeroizing::new(self.kyber.clone().into_bytes());`，拼装返回 `Zeroizing<Vec<u8>>`。**强制约束**：所有调用 `SerDes::into_bytes` 处理私钥或共享密钥的代码必须立即用 `Zeroizing::new(...)` 包裹返回值。
- `encapsulate(recipient_pk: &HybridPublicKey)`：
  - 执行 X25519 临时 ECDH 并校验 `was_contributory()`；
  - 调用 `let (kyber_shared, kyber_ciphertext) = recipient_pk.kyber.try_encaps_with_rng(&mut rand::rngs::OsRng).map_err(|e| EraError::Encryption(...))?;`；
  - `let kyber_ss = zeroize::Zeroizing::new(kyber_shared.into_bytes());`，传 `&*kyber_ss` 给 `combine_shared_secrets`；
  - `ct_bytes = kyber_ciphertext.into_bytes()` 拼在 32B `ephemeral_public` 之后，总长 1120B 不变。
- `decapsulate(recipient_sk: &HybridSecretKey, _recipient_pk: &HybridPublicKey, ciphertext: &[u8])`：
  - 校验总长 `HYBRID_CIPHERTEXT_SIZE`（1120B）与 X25519 `was_contributory()`；
  - 转换 `let ct_arr = <[u8; ml_kem_768::CT_LEN]>::try_from(&ciphertext[32..]).map_err(|_| EraError::Deserialization("Invalid ML-KEM ciphertext slice".into()))?;`，解析 `ml_kem_768::CipherText::try_from_bytes(ct_arr).map_err(|e| EraError::Decryption(...))?`；
  - 直接借用 `&recipient_sk.kyber` 调用 `recipient_sk.kyber.try_decaps(&kyber_ct)`（**彻底消除瞬态私钥复制与 C FFI 调用**）；
  - `let kyber_ss = zeroize::Zeroizing::new(kyber_shared.into_bytes());`，传入 `combine_shared_secrets`。
- **防泄漏硬约束**：禁止对 `fips203::SharedSecretKey` 使用 `{:?}` 格式化输出（其上游派生了 `Debug`，见 F10）。

**D1.4 清理 `hybrid_certificate.rs` 的直接 FFI 调用**
- `crates/era-crypto/src/hybrid_certificate.rs:91-134`（`HybridKeyPair::from_secret_and_public_bytes`）：
  - 删除 `use pqcrypto_mlkem::mlkem768;` 与 `use pqcrypto_traits::kem::...;`；
  - 在 `HybridSecretKey::from_bytes(secret_bytes)?` 与 `HybridPublicKey::from_bytes(public_bytes)?` 通过后（注意：`HybridSecretKey::from_bytes` 已完整验证 `H(ek)` 与 `s_hat < q`），保留 X25519 公私钥匹配检查、保留 `&secret_bytes[1184..2368].ct_eq(&public_bytes[32..])` 检查，然后**直接复用 `hybrid_kem::encapsulate(&public_key)` 与 `hybrid_kem::decapsulate(&secret_key, &public_key, &ct)`**，以 `ct_eq` 验证导出的两个 `AeadKey::as_bytes()` 一致（两者均为 `ZeroizeOnDrop`）。
  - 收益：消除 `hybrid_certificate.rs` 对底层 ML-KEM crate 的重复封装验证逻辑与额外栈上 `SecretKey`/`SharedSecret` 副本。

**D1.5 诚实注释与测试适配**
- 更新 `crates/era-crypto/src/hybrid_kem.rs` 顶部及 `HybridSecretKey` 注释（并同步清理 `crates/era-crypto/src/lib.rs:11`、`crates/era-crypto/benches/crypto_bench.rs:260,271` 与 `crates/era-volume/src/header.rs:37,129` 的陈旧 `"Kyber-768"` 术语）：
  - 将“Kyber-768”术语标注与 FIPS 203 `ML-KEM-768` 对齐（保留协议文档中的说明语境）；
  - 修正第 329 行错误注释 `AES-256-GCM key` → `XChaCha20-Poly1305 AEAD key`；
  - 如实声明安全边界：`fips203 0.5` 对 `DecapsKey`、`SharedSecretKey` 及内部 K-PKE/ML-KEM/SHA3 缓冲实施 FIPS 203 §3.3 零化，消除 C FFI 未清零边界；同时如实注明 Rust 语言层面对按值移动（move）产生的栈帧副本仅具备 best-effort 语义（与 `fips203 0.5.0` 上游披露一致）。
- 同步更新 `crates/era-crypto/tests/round1_crypto_hardening.rs:113-116`：将直接字段构造改为克隆 `valid_hybrid_pk` 后替换 `.x25519`。

**D1.6 性能基线评估（`benchmark-needed`）**
- `pqcrypto-mlkem 0.1.1` 在 x86_64 启用了 AVX2 汇编实现，而 `fips203 0.5.0` 为纯 Rust 实现（无手写 AVX2/NEON）。
- 由于尚未在当前仓库实测，本方案按项目规则标记为 **`benchmark-needed`**，不作无实证性能承诺。
- **验收步骤**：在依赖替换前后分别运行 `cargo bench -p era-crypto -- hybrid_kem` 记录 `keypair_generation`、`encapsulate`、`decapsulate`、`full_roundtrip` 中位数。由于 KEM 在归档生命周期内仅于创建/解锁阶段执行一次（对比 Argon2id ~50-300ms 与体积分块 I/O），只要单次加/解封装维持亚毫秒至数毫秒级且不成为瓶颈即可接受。

### 1.4 W1 TDD 计划（Red → Green）

**前置动作（Step 0：断桥前提取跨实现互操作夹具）**
- 在移除 `pqcrypto-mlkem` 前，用当前 `pqcrypto-mlkem 0.1.1` 运行一次性的本地测试生成代码，输出 1 组**测试专用**随机密钥的固定十六进制常量（1216B `pk_bytes`、2432B `sk_bytes`、1120B `ct_bytes`、32B 预期 `aead_key`、1 份由 `export_hybrid_private_key_as_encrypted_pem` 导出的 ERHK 字符串与对应口令）写入 `crates/era-crypto/tests/round1_crypto_hardening.rs`（绝不接触 `bench_data/` 或真实私钥）。

**Redline 测试（迁移代码前先写，确认在 `pqcrypto-mlkem` 现状下先红）：**
1. `crates/era-crypto/src/hybrid_kem.rs::tests::mlkem_underlying_secret_types_zeroize_on_drop`
   - 在 `#[cfg(test)]` 中静态断言 `assert_zeroize_on_drop::<ml_kem_768::DecapsKey>()` 与 `assert_zeroize_on_drop::<fips203::SharedSecretKey>()`（在当前无 `fips203` 或换为旧类型检查时编译即红）。
2. `crates/era-crypto/src/hybrid_kem.rs::tests::secret_key_from_bytes_rejects_corrupted_h_ek_and_noncanonical_s_hat`
   - 构造有效 2432B 私钥字节：Case A 翻转 `bytes[32 + 2336]`（即 `dk` 内嵌 `H(ek)` 首字节）；Case B 将 `bytes[32..34]`（首个 `s_hat` 系数）篡改为 `[0xFF, 0x0F]`（`4095 >= 3329`）。断言两次 `HybridSecretKey::from_bytes` 均返回 `Err(EraError::InvalidKey(_))`。（当前实现仅检查总长 2432B，两项均返回 `Ok`，必然先红！）
3. `crates/era-crypto/src/hybrid_kem.rs::tests::mlkem_768_fips203_internal_kat_and_acvp_vectors`
   - 在 `hybrid_kem.rs` 的 `#[cfg(test)]` 模块内直接调用 `ml_kem_768::KG::keygen_from_seed`、`EncapsKey::try_from_bytes`、`DecapsKey::try_from_bytes`、`CipherText::try_from_bytes` 与 `try_decaps` 校验 NIST FIPS 203 ACVP ML-KEM-768（含 `KeyGen_internal` / `Decaps_internal`）已知答案向量。（因 `round1_crypto_hardening.rs` 属集成测试，`era-crypto` `[dev-dependencies]` 无 `fips203` 且 `hybrid_kem` 不暴露确定性种子 API，放在模块单测内可在引入 `fips203` 前即编译期先红。）
4. **迁移前后等价与互操作回归护栏（非 Redline，先绿后保持全绿，防旧格式/安全强度回退）**：
   - `crates/era-crypto/tests/round1_crypto_hardening.rs::pqcrypto_pre_migration_hybrid_kem_and_pem_interop`：使用 Step 0 固化的 `pqcrypto-mlkem 0.1.1` 夹具测试 `HybridPublicKey::from_bytes`、`HybridSecretKey::from_bytes`、`HybridKeyPair::from_secret_and_public_bytes`、`decapsulate` 导出与原 `pqcrypto-mlkem` 逐字节一致的 32B `AeadKey`，以及 `load_any_private_key_from_pem_string` 解锁 ERHK PEM；
   - `crates/era-crypto/tests/round1_crypto_hardening.rs::hybrid_keypair_from_secret_and_public_rejects_corrupted_h_ek`：保持对应公钥不变，仅篡改 `secret_bytes[32 + 2336]`（`H(ek)`），验证 `HybridKeyPair::from_secret_and_public_bytes` 在迁移后仍在解析阶段返回 `Err(EraError::InvalidKey(_))`。
5. 依赖清零验证：完成替换后检查 `Cargo.lock` 零 `pqcrypto-*` 且 `RUSTFLAGS="-D unused-crate-dependencies" cargo check --locked --lib --bins --workspace` 退出码 `0`。

**Green 目标与既有锚点**：上述 Redline 全绿；`frozen_info_hybrid_kem`、`frozen_aad_hybrid_encaps`、`v9_c6a_hybrid_kem_roundtrip`、`v9_c6b_hybrid_kem_wrong_key_fails`、`generate_valid_hybrid_keys`、`round1_crypto_hardening` 全绿。

### 1.5 W1 改动文件清单

- `Cargo.toml`
- `Cargo.lock`
- `crates/era-crypto/Cargo.toml`
- `crates/era-crypto/src/hybrid_kem.rs`
- `crates/era-crypto/src/hybrid_certificate.rs`
- `crates/era-crypto/src/lib.rs`（更新注释术语）
- `crates/era-crypto/benches/crypto_bench.rs`（更新基准注释/标签中的 `"Kyber-768"` 术语）
- `crates/era-volume/src/header.rs`（更新注释术语）
- `crates/era-crypto/tests/round1_crypto_hardening.rs`
- `crates/era-crypto/src/AGENTS.md`（同步 `hybrid_kem.rs`/`hybrid_certificate.rs` 描述）
- `crates/AGENTS.md`（同步 `era-crypto` 描述）

---

## 2. 工作项二（W2，对应 §4.1 建议 2）：支持混合 `Threshold`、防护 `AnyOfN` 木桶效应与增强可观测性

### 2.1 现状问题与目标

1. 源报告 §4.1 建议 2 要求“证书+口令优先采用 `Threshold` 门限策略”，但 `era-engine` 与 `era-cli` 当前硬性拒绝混合门限（F1）；
2. `AnyOfN` 混用证书 + 口令无木桶效应告警；
3. `era info` 无法查看 `AccessPolicy` 与 `RecipientSlot` 类型，缺乏合规检查手段（F7）；
4. 引擎层存在 `additional_passwords: Vec<String>` 未零化、未校验门限重复凭据、`AnyOfN` 静默忽略额外凭据等隐患（F5）；
5. CLI 混合门限解码时 `resolve_key_passphrase` 的 `first_password` 回退会在归档口令与私钥口令不同时误判为明确口令（F4）。

目标：让安全推荐策略真正可用、默认提醒风险、引擎层消除重复/未零化缺陷、并提供可观测工具审计既有归档。

### 2.2 设计决策（D2.1–D2.6）

**D2.1 `era-engine` 打通并统一 `AccessPolicy::Threshold(t)` 门限构建**
- `crates/era-engine/src/writer.rs:302`：`additional_passwords` 字段类型由 `Vec<String>` 改为 `Vec<Zeroizing<String>>`；`add_password(mut self, password: impl Into<String>)` 对外签名不变，内部存入 `Zeroizing::new(password.into())`；同步将 `build_unlock_auth_providers`（`:3154`）参数类型改为 `&[Zeroizing<String>]`，并在 `:3168` 以 `PasswordProvider::new(extra.as_str().to_string())` 构造（对应更新 `adversarial_audit_v3.rs:237-249`，见 F14）。
- 在 `ArchiveWriterBuilder::build()`（`:635-1490`）中：
  1. **门限准入策略**（保持传统 X25519 禁止）：
     - `AuthMode::Certificate(_)` 或 `AuthMode::Hybrid { .. }` 与 `AccessPolicy::Threshold(_)` 组合仍返回 `Err(EraError::InvalidConfig(...))`；
     - 允许 `AuthMode::Password(_)`、`AuthMode::HybridKemCertificate(_)`、`AuthMode::HybridKemWithPassword { .. }` 进入 `Threshold(t)`。
  2. **禁止 `AnyOfN` 与历史恢复路径静默丢弃额外凭据**（F5）：
     - ① `append_to_existing`（`writer.rs:686`，append 仅支持 `AnyOfN`）：拒绝 `!self.additional_passwords.is_empty() || !self.additional_hybrid_certificates.is_empty()`；
     - ② `RecoveryStrategy::Resume`（`writer.rs:994-1000`）：**所有 `Resume` 路径**（不论归档策略）均拒绝 `!self.additional_hybrid_certificates.is_empty()`（因 `build_unlock_auth_providers` `writer.rs:3152-3183` 仅消费 `append_hybrid_keypair` 与口令，从不使用额外公开证书）；当 `matches!(loaded_header.access_policy(), AccessPolicy::AnyOfN)` 时同时拒绝 `!self.additional_passwords.is_empty()`；
     - ③ 新建归档的 `AnyOfN` 分支（`writer.rs:1068`）：拒绝 `!self.additional_passwords.is_empty() || !self.additional_hybrid_certificates.is_empty()`。
     - 以上违例统一返回 `Err(EraError::InvalidConfig("Additional passwords or hybrid certificates require AccessPolicy::Threshold(t) / are unsupported on this path"))`。
  3. **统一 `Threshold(t)` 分片逻辑（阻止隐式默认空口令注入、收敛重复代码、零 `.unwrap()`）**：
     - 增设私有字段 `auth_mode_explicit: bool`（F15，`Default` 为 `false`，在 `writer.rs:349,369,375,391,397,411` 全部 6 个显式认证 setter 中置 `true`）；在 `Threshold(t)` 分支首行校验 `if !self.auth_mode_explicit { return Err(EraError::InvalidConfig("Threshold policy requires an explicit primary credential (.password() or .hybrid_certificate())".into())); }`（同时继续兼容显式 `.password("")`）；
     - 统一 `Threshold(t)` 分支：按 `self.auth_mode` 收集 `let mut all_passwords: Vec<zeroize::Zeroizing<String>>`（满足 F14 命名约束，由 `zeroize::Zeroizing::new(pwd.as_str().to_string())` 与 `self.additional_passwords.iter().cloned()` 组成）与 `all_hybrid_certs: Vec<HybridCertificate>`；
     - **引擎层对称重复凭据检查**（F5）：
       - 使用 `HashSet<&str>` 检查 `all_passwords` 无重复（重复则 `Err(EraError::InvalidConfig("Duplicate password in threshold credentials".into()))`）；
       - 使用 `HashSet<Vec<u8>>` 检查 `all_hybrid_certs` 无重复（按 `cert.to_bytes()`，重复则 `Err(EraError::InvalidConfig("Duplicate hybrid certificate in threshold credentials".into()))`）；
     - 校验 `if t < 2 { return Err(EraError::InvalidConfig("Threshold must be >= 2".into())); }`（保留 F14 `second_audit.rs:260` 要求子串）、`t_u8 = u8::try_from(t)?`、`n = all_passwords.len() + all_hybrid_certs.len()`、`n_u8 = u8::try_from(n)?`、`n_u8 >= t_u8`；
     - 调用**一次** `era_crypto::split_master_key(&master_key, t_u8, n_u8)?` 生成 `n` 份互异 x 坐标的 33B Shamir 分片；
     - 以 `let mut share_iter = shares.into_iter();` 依次消费（严禁 `.unwrap()`，使用 `.next().ok_or_else(|| EraError::InvalidConfig("Missing threshold share".into()))?`）：
       - 前 `P` 份由 `tokio::task::spawn_blocking` 执行 Argon2id 派生 + `XChaCha20Poly1305Context` + `MK_WRAP_AAD_DOMAIN` 加密后压入 `RecipientSlot::new(RecipientType::Argon2idPassword, None, ...)`；
       - 后 `H` 份由 `HybridKeyPair::encapsulate_for(cert, &*share)?`（`HYBRID_ENCAPS_AAD`）加密后压入 `RecipientSlot::new(RecipientType::HybridKem, Some(cert.key_id()), ...)`。
     - 若后续任一槽构建失败或提前返回，所有尚未消亡的 `shares` 借助 `Zeroizing<Vec<u8>>` 自动擦除。
  4. **在创建任何卷文件之前预检 `SuperHeader` 4096B 上限**（F3）：
     - 在 `writer.rs:1478-1485` 构造 `header` 后、`VolumePool::create` 之前，当 `!append_to_existing && create_resume_manager.is_none()` 时，执行最坏情况序列化长度校验：
       ```rust
       let mut worst_case_header = header.clone();
       worst_case_header.set_volume_sequence(u16::MAX - 1);
       worst_case_header.set_total_volumes(u16::MAX);
       let _ = worst_case_header.to_bytes()?;
       ```
       这保证：① 超出 4096B 时 `build()` 直接以 `EraError::Serialization("Header too large...")` 失败而不留 0 字节孤儿 `.era` 文件；② 不修改 `SuperHeader::new` 自身行为（保持 `coverage_gap_audit.rs:271` 绿）；③ 提前覆盖多卷轮转与 `finalize()` 调用 `set_total_volumes` 时 `volume_sequence`/`total_volumes` 非零带来的最多 8 字节 varint 增长，消除写入结束才失败的风险。
  5. **密码学规则与容量边界显式注释**：
     - **抗量子保持条件 `P < T`**：当且仅当纯口令槽数 `P < T` 时（典型为 1 混合证书 + 1 口令构成 `2-of-2`，或 2 混合证书 + 1 口令构成 `2-of-3`），任意有效 `T` 份子集必定包含至少 1 份 `HybridKem` 槽位，攻击者即使完全攻破所有口令仍无法恢复足够 Shamir 分片；若 `P >= T`，纯口令子集满足解锁条件（仍受 Argon2id + XChaCha20 对称原语保护，不经过混合非对称封装）；
     - **4 KiB 头部物理上限**：受 `SuperHeader::HEADER_SIZE = 4096` 约束（F3），单归档可稳定容纳的 `HybridKem` 槽通常 `<= 3` 个（3 个 `HybridKem` + 1 口令约 3926–3944B），超限时上述预检即拦截。
     - **文档同步**：同步更新 `crates/era-engine/src/writer.rs:177,389,536,547`（模块/setter/`add_password`/`add_hybrid_certificate` docstrings）与 `crates/era-engine/src/lib.rs:14-17` 模块文档，修正“仅支持同质门限”及 `Kyber-768` 陈旧描述。

**D2.2 `era-cli` 打通混合 `Threshold` 的 `create` 与 `repack`**
- `bins/era-cli/src/commands.rs:447-489`（`validate_threshold_args`）：
  - 删除 `if password_count > 0 && hybrid_cert_count > 0 { anyhow::bail!(...); }`；
  - 将 `:470` 条件简化为 `if legacy_cert_present { anyhow::bail!("Threshold with legacy certificate is not supported"); }`（修复原先单传 `--certificate` + `--threshold 2 --shares 2` 时误落入 `:479` 报 `"got 0"` 的边界缺陷）；
  - 将 `provided_count` 改为 `password_count + hybrid_cert_count`，同时校验 `t <= usize::from(u8::MAX)` 与 `n <= usize::from(u8::MAX)`，以及 `provided_count == n`。
- `commands.rs::create`（`:1129-1181`）与 `commands.rs::repack` 显式目标认证分支（`:2177-2222`）：
  - 若 `threshold.is_some()` 且 `!hybrid_certificates.is_empty() && !passwords.is_empty()`：
    - 设主模式为 `AuthMode::HybridKemWithPassword { password: passwords[0].clone(), certificate: hybrid_certificates[0].clone() }`；
    - 对 `&passwords[1..]` 调用 `builder.add_password(pw.as_str())`；
    - 对 `&hybrid_certificates[1..]` 调用 `builder.add_hybrid_certificate(cert.clone())`；
  - 在配置阶段与运行时对 `P >= T` 的混合门限组合输出安全提示 `warn!`：告知“当前配置包含不少于门限 `T` 个纯口令分片，可仅凭口令组合解锁而绕过混合证书；若需强制抗量子非对称与口令双因子，请确保口令数量 `< threshold`（推荐 1 混合证书 + 1 口令配合 `--threshold 2 --shares 2`）”。
- `commands.rs::repack` 自动继承分支（`:2144-2148`）：**保持显式拒绝**（含混合门限槽位的源归档必须使用显式 `--hybrid-certificate`/`--dest-password`/`--threshold`/`--shares` 重打包，避免误丢口令或错配分片）。注意：`repack` 显式目标模式支持把旧 `AnyOfN`（`--hybrid-certificate ... --password ...`）源归档安全重打包升级为 `Threshold(2)` 混合门限归档。
- 提取 `configure_builder_auth(...) -> Result<ArchiveWriterBuilder>` 统一配置 `create` 与 `repack` 的 `ArchiveWriterBuilder` 认证模式，消除两处近 50 行重复 `match`：helper 返回 `Result` 以便 `create` 在 `Err` 时仍执行 `staging_base` 清理（`commands.rs:1171-1176`），同时按调用场景传入出错提示上下文以保留 `repack` 的 `--dest-password` 指引（`:1178` 与 `:2219` 均更新支持混合门限说明）。

**D2.3 `AnyOfN` 混用凭据木桶效应防护告警（零新增依赖）**
- 当 `threshold.is_none()`（即 `AccessPolicy::AnyOfN`）且认证模式为多槽位 OR 组合（`AuthMode::Hybrid` 或 `AuthMode::HybridKemWithPassword`，或将来扩展的任意多槽 `AnyOfN`）：
  - 在 `create` 与 `repack` 创建写端前输出明确 `warn!`：说明 `AnyOfN` 模式下任一最弱槽位（传统 `X25519PubKey` 或口令槽）被攻破即可直接解出完整 `Master Key`（木桶效应），并给出 `--threshold 2 --shares 2` 混合门限替代命令示例；
  - 若该 `AnyOfN` 组合中的口令字符数 `pw.chars().count() < 12`（按 Unicode 字符数而非字节数判定）或 `config.encryption.kdf_memory_cost < 65536`（低于 `standard` 64 MiB），追加低口令长度 / 低 KDF 内存开销告警（**不**硬阻断既有测试中的短口令 `"secret"`，且**不**引入外部 `zxcvbn` 词典依赖）。

**D2.4 `era info` 输出访问策略与凭据槽位分布（可观测性基线）**
- 在 `bins/era-cli/src/commands.rs:1393-1426`（`info`）新增 `Access Control:` 区块（经 `info!` 打印至 `stderr`，与既有 `era info` 输出通道完全一致）：
  - 统计 `header.recipients()` 中各 `RecipientType` 数量（`HybridKem`、`Argon2idPassword`、`X25519PubKey`、`Fido2Hmac`；注意 `AccessPolicy` 与 `RecipientType` 在 `header.rs:56,120` 均标为 `#[non_exhaustive]`，所有 `match` 必须包含 `_ =>` 分支）；
  - 输出：
    - `Access Policy: AnyOfN (OR — any single credential unlocks Master Key)` 或 `Access Policy: Threshold ({t}-of-{n})`；
    - `Recipients: {n} total (HybridKem: {h}, Argon2idPassword: {p}, X25519PubKey: {x}, ...)`（仅列非零类型或固定列核心类型）；
  - 若 `x > 0`，输出 `warn!` 提示归档包含非抗量子 `X25519PubKey` 槽位，建议使用 `era repack` 迁移至混合证书或混合门限；
  - 若 `matches!(header.access_policy(), AccessPolicy::AnyOfN) && total > 1`，输出 `warn!` 提示 `AnyOfN` 多接收方受最弱槽位制约，建议升级为 `Threshold`（确保 `P < T`）；
  - 若 `matches!(header.access_policy(), AccessPolicy::Threshold(t) if h > 0 && (p as u32) >= t)`，输出 `warn!` 提示该混合门限归档中纯口令槽数 `P >= T`，仅凭口令即可满足门限解锁而绕过混合证书。
  - **脱敏约束**：禁止打印 `key_id` 以外的密钥字段、salt、nonce、params 或密文。

**D2.5 修复混合门限解锁时的私钥口令回退 UX（F4）**
- 将 `resolve_key_passphrase`（`commands.rs:283-292`）返回细化为内部枚举：
  ```rust
  enum KeyPassphraseChoice {
      Explicit(Zeroizing<String>),
      FallbackFirstPassword(Zeroizing<String>),
      None,
  }
  ```
  - `--key-passphrase` 与 `ERA_KEY_PASSPHRASE` 产出 `Explicit`；仅 `--password` 回退产出 `FallbackFirstPassword`（保留单口令同时保护归档与私钥的历史兼容）；均未提供则 `None`。
- 在 `load_private_keys` 中：
  - 若 `KeyPassphraseChoice::FallbackFirstPassword` 在加载加密私钥时返回 `EraError::Decryption(_)`（而非 `PassphraseRequired`）：
    - 若 `std::io::stdin().is_terminal()`：调用 `dialoguer::Password` 交互询问该私钥的独立口令（无回显）并包裹 `Zeroizing` 重试一次；
    - 若非 TTY：返回清晰错误，明确说明“使用首个 `--password` 作为私钥口令解密失败；如归档口令与私钥口令不同，请显式传入 `--key-passphrase` 或设置 `ERA_KEY_PASSPHRASE`”。
  - 若 `KeyPassphraseChoice::Explicit` 返回 `EraError::Decryption(_)`，直接报错（用户已显式提供口令，不静默二次询问）。

**D2.6 既有契约测试与文档同步更新**
- `crates/era-engine/tests/adversarial_audit_v3.rs:237-249`（`test_v3_sec_05_threshold_passwords_use_zeroizing`）：因 `additional_passwords` 改为 `Vec<Zeroizing<String>>` 且 `Threshold(t)` 收集逻辑统一，需同步更新该文本断言以匹配新写法（保持断言主口令、额外口令及集合类型全部受 `Zeroizing` 包裹），并保留 `nv1b` 与 `test_audit_v1_no_unwrap_in_writer` 所需源码不变量（F14）。
- `crates/era-engine/tests/second_audit.rs:1326-1348`（`behavioral_mixed_threshold_rejected`）：原测试仅测试 `password("secret") + add_hybrid_certificate(kp.certificate())`。更新为断言：**① 传统 X25519 证书混合门限（`AuthMode::Hybrid` / `Certificate`）仍被拒绝；② `HybridKem + Password` 混合门限合法并在缺一凭据时返回 `ThresholdNotMet`**（或拆分命名并保持 `second_audit` 语义更强）。
- `crates/era-engine/tests/r1_write_pipeline_tests.rs:66-80`：保持前两项传统 X25519 拒绝断言不变；第 3 项（原测试 `AuthMode::HybridKemWithPassword` 在 `Threshold(2)` 报错）更新为断言**创建成功，仅单证书或单口令解锁均返回 `ThresholdNotMet { required: 2, provided: 1 }`，同时提供两者成功提取**。
- `bins/era-cli/src/main.rs`：`Create` 与 `Repack` 的 `long_about`/`after_help` 增加混合门限示例与 `AnyOfN` 风险提示；同步修订 `main.rs:73,75,403`（含补齐 `:403` 缺失的 `\n  \` 续行格式）中的传统 `--certificate` 示例，并将 `Repack --certificate`（`:436`）文案与 `Create` 对齐。
- `README.md:159-186, 351-356`：更新多方访问控制与 `Any-of-N (OR)` 说明（含 `:353` 最弱凭据风险注释），明确记录支持 `HybridKem + Password` 混合门限、解释 `P < T` 抗量子保持条件与 4 KiB 头部槽数限制、声明传统 X25519 仍禁止参与门限。

### 2.3 W2 TDD 计划（Red → Green）

**Redline 测试（修改生产代码前先写，必然先红）：**
1. `crates/era-engine/tests/certificate_auth_tests.rs::test_mixed_threshold_2of2_hybrid_cert_and_password_roundtrip`
   - 2-of-2（`AuthMode::HybridKemWithPassword` + `Threshold(2)`）创建并写入文件；
   - 仅 `HybridCertificateProvider` 解锁 → `Err(EraError::ThresholdNotMet { required: 2, provided: 1 })`；
   - 仅 `PasswordProvider` 解锁 → `Err(EraError::ThresholdNotMet { required: 2, provided: 1 })`；
   - 传两个相同 `PasswordProvider` → 仍只能解锁 1 个密码槽，返回 `ThresholdNotMet`；
   - `HybridCertificateProvider` + `PasswordProvider` 联合解锁 → 成功提取且文件内容一致。（现实现在 `build()` 即返 `InvalidConfig`，必然先红！）
2. `crates/era-engine/tests/certificate_auth_tests.rs::test_mixed_threshold_2of3_two_hybrid_certs_one_password`
   - 2-of-3（2 混合证书 + 1 口令）创建归档；
   - 验证 `{cert1, cert2}`、`{cert1, pw}`、`{cert2, pw}` 三组任意两凭据均成功提取，任意单个凭据均返回 `ThresholdNotMet`。
3. `crates/era-engine/tests/certificate_auth_tests.rs::test_threshold_rejects_duplicate_credentials_in_engine`
   - 直接调用 `ArchiveWriterBuilder` 构造重复密码（`password("dup").add_password("dup")`）与重复混合证书（`hybrid_certificate(c1).add_hybrid_certificate(c1)`）的 `Threshold(2)`，均返回 `Err(EraError::InvalidConfig(_))`。（当前引擎层未去重，会写入含两个同口令槽位，必然先红！）
4. `crates/era-engine/tests/certificate_auth_tests.rs::test_anyofn_rejects_stray_additional_credentials`
   - 默认 `AnyOfN` 下调用 `.add_password("extra")` 与 `.add_hybrid_certificate(c2)`，断言返回 `Err(EraError::InvalidConfig(_))`。（当前静默忽略，必然先红！）
5. `bins/era-cli/tests/cli_integration_tests_comprehensive.rs::test_cli_mixed_threshold_hybrid_cert_and_password_e2e`
   - `era keygen -f <priv_path>`（`ERA_KEY_PASSPHRASE=key-secret`，必须传 `-f` 避免非 TTY stdin 等待路径提示）→ `era create --hybrid-certificate ... --password archive-secret --threshold 2 --shares 2`；
   - 仅 `--key` 提取失败、仅 `--password` 提取失败；
   - 传入 `--key` + `--password archive-secret`（未传 `--key-passphrase`）提取失败且 stderr 明确提示区分 `--key-passphrase` / `ERA_KEY_PASSPHRASE`；
   - 传入 `--key ... --key-passphrase key-secret --password archive-secret` 提取成功；
   - 先用 `--hybrid-certificate ... --password ...` 建 `AnyOfN` 归档，再通过 `era repack` 传入 `--hybrid-certificate <pub> --dest-password <pw> --threshold 2 --shares 2` 显式升级为混合门限并验证单凭据不再可解。
6. `bins/era-cli/tests/cli_integration_tests_comprehensive.rs::test_cli_anyofn_mixed_emits_weakest_link_warning_and_info_reports_policy`
   - `create --hybrid-certificate ... --password secret`（`AnyOfN`）成功但 stderr 含 `WARN` 及木桶效应 / `Threshold` 建议；
   - `era info` 读取该 `AnyOfN` 归档与 2-of-2 混合门限归档，分别验证 stderr 输出 `Access Policy: AnyOfN` 与 `Access Policy: Threshold (2-of-2)` 及 `HybridKem: 1`、`Argon2idPassword: 1`；另验证 `2-of-3`（1 混合证书 + 2 口令，`P >= T`）触发 `era info` 弱化告警。（现 `info` 无该输出，必然先红！）
7. `crates/era-engine/tests/certificate_auth_tests.rs::test_oversized_threshold_header_fails_without_creating_orphan_volume`
   - 使用 4 个 `HybridCertificate` 构造 `Threshold(2)` 调用 `ArchiveWriterBuilder::build()`，断言返回 `Err(EraError::Serialization(_))` 且输出路径在磁盘上**不存在**任何 0 字节孤儿 `.era` 文件。（当前实现会在创建 0 字节文件后才于 `VolumePool::create` 失败，必然先红！）
8. `crates/era-engine/tests/certificate_auth_tests.rs::test_threshold_rejects_implicit_default_empty_password`
   - 不调用 `.password(...)` 或 `.hybrid_certificate(...)` 主 setter，直接链式调用 `ArchiveWriterBuilder::new(...).add_password("pw1").add_hybrid_certificate(c1).access_policy(AccessPolicy::Threshold(2)).build()`，断言返回 `Err(EraError::InvalidConfig(_))`。（当前实现会静默注入 `AuthMode::default()` 空口令，必然先红！）

**Green 目标**：上述 8 项 Redline 及同步更新后的 `adversarial_audit_v3` / `second_audit` / `r1_write_pipeline_tests` 全绿，既有全部 `era-engine` 与 `era-cli` 测试零回归。

### 2.4 W2 改动文件清单

- `crates/era-engine/src/writer.rs`
- `crates/era-engine/src/lib.rs`（更新认证模式文档）
- `bins/era-cli/src/commands.rs`
- `bins/era-cli/src/main.rs`
- `crates/era-engine/tests/certificate_auth_tests.rs`
- `crates/era-engine/tests/adversarial_audit_v3.rs`（更新 `test_v3_sec_05_threshold_passwords_use_zeroizing`）
- `crates/era-engine/tests/second_audit.rs`
- `crates/era-engine/tests/r1_write_pipeline_tests.rs`
- `bins/era-cli/tests/cli_integration_tests_comprehensive.rs`
- `README.md`

---

## 3. 工作项三（W3，对应 §4.1 建议 1）：强制使用混合证书（`keygen` Fail-Closed + 告警 + 运维/CI 基线）

### 3.1 现状问题与范围边界

1. 现状：`era keygen -t x25519` 无任何安全确认即可直接生成纯经典密钥，且仍作为平级示例出现在 `main.rs:514` 与 `README.md:91`；`create`/`repack --certificate` 无非抗量子警告（F6）。
2. **与 §4.2.2 的清晰界线**：本工作项严格围绕审计报告 **§4.1 建议 1**（使用与运维强制使用混合证书，禁用生产默认生成 `-t x25519`），**不**越界实施 §4.2.2 的全局引擎/CLI 禁用开关（如 `--require-post-quantum` 硬拒 `--certificate`），保留 `--certificate` 与 `X25519PubKey` 读路径对既有归档和既有测试的完整兼容性。

### 3.2 设计决策（D3.1–D3.4）

**D3.1 `era keygen` 对齐 `--no-passphrase` 范式的 Fail-Closed 护栏**
- `bins/era-cli/src/main.rs`（`Commands::Keygen` `:509-532`）：
  - 新增 `#[arg(long)] pub allow_legacy_x25519: bool`（`help = "Allow generating a legacy non-post-quantum X25519 keypair (NOT RECOMMENDED). Prints a security warning."`）；**严禁**附加 `conflicts_with` 或 `requires` clap 属性（因 `--key-type` 带有 `default_value = "hybrid"`，clap 层提前报错会抢占 W3 Redline #2 要求的应用层精确提示）；
  - 更新 `Commands::Keygen` 摘要文档（`:509` 含 `"Kyber-768"`）与 `--key-type` 文档：`Key type: hybrid (post-quantum X25519+ML-KEM-768, default) or x25519 (legacy, non-post-quantum; requires --allow-legacy-x25519)`；
  - 更新 `long_about` 与 `after_help`：删除 `era keygen -t x25519` 普通示例，仅示范默认 `era keygen` 混合模式，并在末尾注释需要迁移兼容时必须显式传 `--allow-legacy-x25519`。
- `bins/era-cli/src/commands.rs::keygen`（`:2261-2376`）：
  - 新增参数 `allow_legacy_x25519: bool`；
  - **精确执行顺序**：将以下 1–3 项校验置于函数**最顶部**（`:2269-2271` 处，**早于**交互式路径/口令提示 `prompt_for_input`、`:2279` `reject_symlink_path` 与文件覆写确认）；将第 4 项生成警告置于所有前置检查与口令确认通过**之后**、密钥实际生成之前（约 `:2334` 处，与 `--no-passphrase` 告警位置对称，避免中止时打印虚假生成告警）：
    1. `key_type != "x25519" && key_type != "hybrid"` → `bail!`（保持原非法类型报错）；
    2. `key_type == "hybrid" && allow_legacy_x25519` → `bail!("--allow-legacy-x25519 cannot be used with -t hybrid")`；
    3. `key_type == "x25519" && !allow_legacy_x25519` → `bail!("Refusing to generate a legacy X25519 keypair without post-quantum protection (vulnerable to Shor's algorithm and Harvest-Now-Decrypt-Later). Use the default `era keygen` (hybrid X25519+ML-KEM-768), or pass --allow-legacy-x25519 only for legacy compatibility.")`；
    4. 当 `key_type == "x25519" && allow_legacy_x25519` 时，在 `:2334`（密钥对生成前）于 `stderr` 打印：`WARNING: generating a LEGACY X25519 keypair WITHOUT post-quantum protection. Do not use for long-term or sensitive archives.`。
- `commands.rs:2364` 输出文本可由 `"hybrid (X25519+Kyber-768)"` 同步更新为 `"hybrid (X25519+ML-KEM-768)"`（已验证 `bins/era-cli/tests` 无任何测试断言 `"Kyber-768"`，F6）。

**D3.2 `create` / `repack --certificate` 明确标示非抗量子并输出 `warn!`**
- `bins/era-cli/src/main.rs:95-97`：将 `Commands::Create` 的 `--certificate` 帮助文言与 `Repack`（`:436`）对齐，标明 `Legacy X25519 public key certificate (PEM format; NOT post-quantum — prefer --hybrid-certificate)`；保留旗标名 `--certificate`，确保 `cli_boundary_tests.rs:597-598` 不受影响。
- `commands.rs::create`（`:997-1005`）与 `commands.rs::repack`（`:1969-1975`）加载 `--certificate` 时输出 `warn!("Using legacy X25519 --certificate without post-quantum protection; prefer --hybrid-certificate for long-term or sensitive archives.")`。

**D3.3 既有 CLI 测试精确同步（仅 3 处，不放宽任何断言）**
- 对明确测试 legacy X25519 互操作性的 3 处 `era keygen -t x25519` 调用（F6），补充 `--allow-legacy-x25519`：
  1. `bins/era-cli/tests/cli_integration_tests_comprehensive.rs:5983`（`test_keygen_x25519_explicit`）
  2. `bins/era-cli/tests/cli_integration_tests_comprehensive.rs:6137`（`test_keygen_generated_x25519_key_is_usable`）
  3. `bins/era-cli/tests/r1_cli_security_tests.rs:171`（`r1_12_keygen_rejects_symlinks_and_enforces_0600_mode` 第 4 段）
- 既有 `--certificate` 归档读写兼容测试保持全通。

**D3.4 生产运维 SOP 与 CI/流水线静态合规门禁（文档化落地）**
- 在 `README.md`（`:91` 与 `:140-144`）更新 `Basic Usage` 与传统证书段落（移除 `era keygen -t x25519` 与无警示 `--certificate` 作为常规用法的示例，移入兼容说明并标注 `--allow-legacy-x25519` / 非抗量子提示），新增 `Post-Quantum Operational Baseline` 小节固化生产策略：
  1. **密钥生成**：生产环境统一使用 `era keygen`（默认混合 KEM + 强口令保护，禁止使用 `--no-passphrase`、`--allow-legacy-x25519`）；
  2. **加密策略**：证书模式统一使用 `--hybrid-certificate`；证书+口令双因子统一采用 `--threshold 2 --shares 2`（保持 `P < T`）；
  3. **存量审计与迁移**：通过 `era info` 检查历史归档 `Access Policy` 与 `RecipientSlot` 分布，发现 `X25519PubKey` 或弱 `AnyOfN` 时用 `era repack` 迁移升级；
  4. **流水线静态拦截**：提供生产脚本/CI 检查范式（拦截 `-t x25519`、`--allow-legacy-x25519` 及生产路径的 `--certificate`）。

### 3.3 W3 TDD 计划（Red → Green）

**Redline 测试（修改生产代码前先写，必然先红）：**
1. `bins/era-cli/tests/cli_integration_tests_comprehensive.rs::test_keygen_x25519_refused_without_legacy_flag`
   - 运行 `era keygen -t x25519 -f <priv> --no-passphrase`；
   - 断言命令失败（非零退出）、stderr 包含 `--allow-legacy-x25519` 与抗量子拒绝提示，且 `<priv>` 与 `<priv>.pub` 均未创建。（现实现直接返回成功并写盘，必然先红！）
2. `bins/era-cli/tests/cli_integration_tests_comprehensive.rs::test_keygen_hybrid_rejects_allow_legacy_x25519_flag`
   - 运行 `era keygen -t hybrid --allow-legacy-x25519 -f <priv> --no-passphrase`；
   - 断言失败、stderr 包含精确冲突提示 `"--allow-legacy-x25519 cannot be used with -t hybrid"`，且未落盘文件。（现实现仅触发 clap `"unexpected argument"` 报错，加入精确消息断言后必先红！）
3. `bins/era-cli/tests/cli_integration_tests_comprehensive.rs::test_keygen_x25519_with_allow_legacy_flag_emits_warning`
   - 运行 `era keygen -t x25519 --allow-legacy-x25519 -f <priv> --no-passphrase`；
   - 断言成功且 stderr 包含 `WARNING:`。（现无告警，必然先红！）
4. `bins/era-cli/tests/cli_integration_tests_comprehensive.rs::test_create_and_repack_legacy_certificate_emit_pq_warning`
   - `create --certificate` 与 `repack --certificate` 均成功，且各自 stderr 包含 `WARN` 及非抗量子提示。（现仅 `INFO`，必然先红！）

**Green 目标**：上述 4 项新增测试 + 3 处同步更新的既有 `x25519` 测试 + `cli_boundary_tests.rs` 全绿。

### 3.4 W3 改动文件清单

- `bins/era-cli/src/main.rs`
- `bins/era-cli/src/commands.rs`
- `bins/era-cli/tests/cli_integration_tests_comprehensive.rs`
- `bins/era-cli/tests/r1_cli_security_tests.rs`
- `bins/era-cli/AGENTS.md`（同步 `:16` 处 `keygen` 说明）
- `README.md`

---

## 4. 执行顺序、原子提交、全量门禁与风险边界

### 4.1 分层执行顺序与原子提交规划（L0 → L4 → L5）

1. **Step 1（W1，L0 `era-crypto`）**：
   - 先用 `pqcrypto-mlkem 0.1.1` 提取互操作夹具并写入 Redline 测试；
   - 切换依赖至 `fips203 0.5.0` 并按 `§1.5` 更新相关实现、注释术语与测试（`Cargo.toml` / `Cargo.lock` / `era-crypto/Cargo.toml` / `hybrid_kem.rs` / `hybrid_certificate.rs` / `lib.rs` / `crypto_bench.rs` / `header.rs` / `round1_crypto_hardening.rs` / `AGENTS.md`）；
   - 运行 `cargo bench -p era-crypto -- hybrid_kem` 对比基准 + `era-crypto` 门禁。
   - **Commit 1**：`crypto: migrate ML-KEM-768 from pqcrypto-mlkem FFI to pure-Rust fips203 0.5`
2. **Step 2（W2，L4 `era-engine` → L5 `era-cli`）**：
   - 先写入引擎与 CLI Redline 测试并确认红；
   - 先落实 `crates/era-engine/src/writer.rs`（混合门限、`additional_passwords` 零化、引擎层重复/孤立追加校验）与引擎测试，跑绿 `era-engine`；
   - **Commit 2**：`engine: support mixed HybridKem+Password Threshold, deduplicate credentials, and zeroize additional_passwords`
   - 再落实 `bins/era-cli`（混合门限路由、`AnyOfN` 木桶告警、`era info` 策略与槽位展示、私钥口令回退提示），跑绿 `era-cli`；
   - **Commit 3**：`cli: support mixed Threshold, warn on AnyOfN weakest-link, fix key-passphrase fallback, and report policy in info`
3. **Step 3（W3，L5 `era-cli` + `README.md`）**：
   - 先写 4 项 Redline 测试确认红；
   - 落实 `--allow-legacy-x25519` 护栏、传统证书告警与 `README.md` 运维基线；
   - **Commit 4**：`cli,docs: require --allow-legacy-x25519 for X25519 keygen, warn on legacy certs, and document PQ ops baseline`

### 4.2 强制全量验证门禁（每阶段 + 终验）

```bash
# 1. 格式与严格 Lint（与 .github/workflows/ci.yml 一致）
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings

# 2. 零未用/冗余依赖门禁
RUSTFLAGS="-D unused-crate-dependencies" cargo check --locked --lib --bins --workspace

# 3. 发布级测试门禁（复现 CI FD 上限 ulimit -n 1024）
bash -c 'ulimit -n 1024 && cargo test --release --locked -p era-cli && cargo test --release --locked --workspace'

# 4. W1 专属性能回归对照（记录纯 Rust vs C FFI 实测耗时）
cargo bench -p era-crypto -- hybrid_kem
```

注：修改 `README.md` 时须遵守 `hygiene_guards_test::meta_gates::readme_test_statistics_are_consistent`——**不得**引入与 `Last Verified` 锚点行冲突的新测试计数。

### 4.3 风险评估与缓解

| 风险 | 严重度 | 缓解措施 |
|---|---|---|
| `fips203 0.5.0` 纯 Rust 无手写 AVX2/NEON，单次 KEM 比 `pqcrypto-mlkem` 慢 | Low-Medium (`benchmark-needed`) | 归档创建/解锁仅执行 1 次 KEM（远低于 Argon2id ~50-300ms 与 I/O）；在 W1 前后跑 `cargo bench -p era-crypto -- hybrid_kem` 获取实测数字后再最终放行 |
| `fips203` 在 Rust 值语义移动（`keygen_from_seed` / `into_bytes`）后仍存在调用栈帧残留 | Low（语言级客观边界） | 全程使用 `Zeroizing` 包裹 `d`/`z`/私钥与共享密钥出口；在 `hybrid_kem.rs` 注释如实披露 best-effort 边界，避免虚假宣称“绝对物理零残留” |
| 迁移后与历史 `pqcrypto-mlkem` 生成的 PEM 或归档不兼容 | High（如发生即破坏数据可读性） | F9 已源码实证两者均为 FIPS 203 final；W1 Step 0 固化 `pqcrypto-mlkem 0.1.1` 生成的真实夹具永久回归测试 |
| 混合 `Threshold` 槽位过多突破 `SuperHeader` 4096B 上限 | Medium | F3 已实证线长（`HybridKem` 槽 1189B，最多 3 个）；`D2.1` 在创建任何卷文件前以最坏变长头（`set_volume_sequence`/`set_total_volumes`）预检 `to_bytes()?`，既防 0 字节孤儿卷又防 finalize 溢出 |
| 混合 `Threshold` 下用户误设 `P >= T` 导致纯口令即可解锁 | Medium | 文档明确定义 `P < T` 抗量子保持准则；CLI 在 `P >= T` 时显式打印 `warn!`；未来 §4.2.2 可增强制选项 |
| 生产脚本仍调用 `era keygen -t x25519` 被阻断 | Low（预期行为） | 这是 §4.1.1 期望的 fail-closed 行为；错误信息直接给出默认 `hybrid` 与 `--allow-legacy-x25519` 迁移路径 |

### 4.4 明确 Out of Scope（不在本次实施范围内）

- **§4.2 建议 2**：“仅允许后量子/混合凭据（全局禁用 `X25519PubKey`）”的 `era-engine` 配置或 CLI `--require-post-quantum` 策略开关（另立专项）；
- **§4.3 协议演进项**：`ML-KEM-1024`（CNSA 2.0 Level 5）、升级混合 KEM 组合器绑定 `(ephemeral_pk, kyber_ct, recipient_pk)`、`ML-DSA` Manifest 签名、以及将私钥存储升级为 64B seed v2 PEM 容器（均属新格式版本）；
- 修改任何已冻结 AAD/HKDF 域分隔符或升级 volume 格式版本（保持 v8.2）；
- 引入外部口令强度词典/评分库（如 `zxcvbn`）；
- 修改 `GenericArchiveWriterBuilder`（`competitor_audit.rs:262` 锁定其无 `add_password` 方法）；
- 破坏既有 `X25519` 证书/私钥或既有明文/加密混合 PEM 与既有 v8.2 归档的解码兼容性。

---

## 5. 修订记录

- **v0（2026-12-06）**：初版制定，覆盖 §4.1.1（W3）、§4.1.2（W2）、§4.2.1（W1）三项核心加固与全量事实核查记录（`F1..F13`），待第一轮独立审计。
- **R1（2026-12-06，第一轮独立审计与修订，对应独立只读审稿报告）**：
  - **【High 阻断缺口】源码文本审计测试影响（新增 `F14`）**：核实 `crates/era-engine/tests/adversarial_audit_v3.rs:237-249`（`test_v3_sec_05_threshold_passwords_use_zeroizing`）使用 `include_str!("../src/writer.rs")` 精确匹配 3 条子串，`additional_passwords` 改为 `Vec<Zeroizing<String>>` 后该测试必败。已将 `adversarial_audit_v3.rs` 列入 W2 `D2.6` 与改动文件清单同步更新，并在 `D2.1` 保留 `all_passwords`、`Threshold must be >= 2`（`second_audit.rs:255-266`）与零新增 `.unwrap()`（`adversarial_audit_v1.rs:168-186`）。
  - **【Medium】0 字节孤儿卷与多卷 finalize 头溢出防护（`F3` / `D2.1`）**：核实 `SuperHeader::new` 不检 4096B 限制且 `VolumePool::create` 先建文件后序列化。`D2.1` 新增在 `VolumePool::create` 之前对最坏变长头克隆（`set_volume_sequence(u16::MAX - 1)` + `set_total_volumes(u16::MAX)`）预检 `to_bytes()?`，并新增 W2 Redline #7 覆盖超限不留 0 字节文件；同步修正 `F3` 线长计算（`HybridKem` 1189B、`Argon2idPassword` 107B）。
  - **【Medium】`writer.rs` 全路径闭合（`F5` / `D2.1`）**：补齐 `append_to_existing`（`:686`）与 `RecoveryStrategy::Resume`（`:994`）对 `AnyOfN` 孤立额外凭据的拦截；修正 `build_unlock_auth_providers`（`:3168`）`Zeroizing<String>` 转换及 `share_iter` 零 `.unwrap()` 消费。
  - **【Medium】CLI 边界与帮助逻辑修正（`D2.2` / `D2.3` / `D2.4`）**：修复 `validate_threshold_args`（`commands.rs:470`）单传 `--certificate` 时的错误分支覆盖；明确 `configure_builder_auth` 返回 `Result` 保留 `create` `staging_base` 清理；`D2.3` 改用 `pw.chars().count() < 12`；`D2.4` 增加 `Threshold` 下 `P >= T` 告警与 `#[non_exhaustive]` `_ =>` 提示。
  - **【Medium】TDD Redline 真实性修正（`W1` / `W3`）**：将 W1 #4 重新定性为“重构后等价不变式回归测试”（现 `pqcrypto` 隐式拒绝已在解析-验证阶段返回 `InvalidKey`）；将 W3 #2 强化为精确断言冲突错误消息 `"--allow-legacy-x25519 cannot be used with -t hybrid"`，确保在现状下真实先红。
  - **【Medium】W1 依赖更新命令与测试编译细节（`F10` / `D1.1`–`D1.3`）**：禁止无参 `cargo update`，改为定向 `cargo check -p era-crypto` / `cargo update -p pqcrypto-mlkem -p pqcrypto-traits`，并如实记录当前本地缓存缺少 `sha3 0.10.9` 与 `keccak`；补齐 `hybrid_kem.rs:363`（`ml_kem_768::EK_LEN`）与 `use rand::RngCore;`；修正 `F10` `fips203 0.5.0` 行号引用（`ml_kem.rs:88-148`，`helpers.rs:122-149,180-205`）及 `D3.3` 测试函数名 `r1_12_keygen_rejects_symlinks_and_enforces_0600_mode`。
  - **【Low-Medium】辅助文档/示例同步补全**：补充 `main.rs:73,75,403,436,509`、`crates/era-crypto/src/lib.rs:11`、`crates/era-volume/src/header.rs:37,129`、`crates/era-engine/src/lib.rs:14-17`、`writer.rs:536,547` 与 `crates/AGENTS.md` / `bins/era-cli/AGENTS.md`；明确 W2 Redline #5 中 `era keygen -f` 与 `era repack --dest-password` 传参。
  - **复审通过项（无需改）**：`F1`、`F2`、`F4`、`F6`（3 处 `keygen -t x25519` 测试定位）、`F7`、`F8`、`F9`、`F11`、`F12`、`F13`、W1 #1–#3 / W2 #1–#6 / W3 #1,#3,#4 的先红属性、以及 `GenericArchiveWriterBuilder` 不受影响范围均经源码复核通过。
- **R2（2026-12-06，第二轮独立复审与修订，对应独立差分复审报告）**：
  - **【High】`AuthMode::default()` 空口令隐式注入与 Redline 覆盖（新增 `F15`、`D2.1`、W2 Redline #8）**：核实 `writer.rs:211-215` 默认模式为空口令，仅 6 个主认证 setter（`:349,369,375,391,397,411`）会覆盖。增设 `auth_mode_explicit: bool` 在 `Threshold(t)` 拒绝对隐式默认空口令写入分片（同时保持兼容显式 `.password("")`），并补充 Redline #8；同步修正 `§2.3` Green 汇总计数（6 → 8）及 `adversarial_audit_v3` 引用。
  - **【Medium】W1 Redline #3 可编译性与定位修正（`§1.4`）**：核实 `era-crypto/Cargo.toml:44-47` 未将 `fips203` 纳入 `[dev-dependencies]` 且 `hybrid_kem` 仅暴露随机化接口，`round1_crypto_hardening.rs` 无法运行需 `fips203` 原生类型与种子构造的 ACVP `KeyGen_internal`/`Decaps_internal` KAT。现将 ACVP KAT Redline 移至 `hybrid_kem.rs::tests`（`#[cfg(test)]` 引入依赖前即编译先红），将 `pqcrypto_pre_migration_hybrid_kem_and_pem_interop` 重新归位为迁移前后互操作与等价回归护栏（非 Redline）。
  - **【Medium】`TryFromSliceError` 编译转换与 `Resume` 路径收紧（`D1.3` / `F5` / `D2.1`）**：核实 `era-common/src/error.rs:140-220` 无 `From<TryFromSliceError>`，`D1.3` 显式标注 `ek_arr`/`kyber_arr`/`ct_arr` 使用 `.map_err(|_| EraError::Deserialization(...))?`；`RecoveryStrategy::Resume` 收紧为**所有 `Resume` 路径**统一拒绝残存 `additional_hybrid_certificates`（因 `build_unlock_auth_providers` 从不使用公开证书列表），`AnyOfN` `Resume` 同时拒绝 `additional_passwords`。
  - **【Low-Medium】W3 顺序与 clap 约束、文档及注释一致性细节**：明确 `Commands::Keygen --allow-legacy-x25519` 不设 clap `conflicts_with`/`requires`（免抢占 W3 Redline #2 精确报错），并将 `commands::keygen` 校验置于函数顶部 `:2269-2271`（早于提示与 `:2279` 符号链接检查）、`WARNING:` 置于 `:2334` 密钥生成前；补齐 `writer.rs:177,389`、`crypto_bench.rs:260,271`、`main.rs:403` 续行格式、`README.md:91,140-144,353` 及 `§4.1` `Commit 1` 完整文件列表。
  - **最终复审结论**：经两轮全事实核查，方案不存在与源码实现、接口契约、冻结域分隔符、CI 卫生门禁或先红后绿 TDD 规范相冲突的阻断项，可进入实施阶段。
