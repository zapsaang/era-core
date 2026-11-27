# ERA-CORE 全仓独立复审与两轮修订最终报告（2026-11-26）

- **仓库**: `/home/ricardom/code/github.com/zapsaang/era-core`，分支 `feat_fly`
- **复审基线**: `888a16c`（前序文档提交；对应代码基线 `f930fbd`）
- **本轮代码冻结提交**: `e42245c`（共 **18 个原子提交**：第一轮 13 个 `2852da3..131a432` + 第二轮 5 个 `bad4479`、`c2e0e4e`、`33a3cbb`、`40b652f`、`e42245c`，详见 §4）
- **审计方式**: 6 个独立只读子审计（Crypto/Common、Volume/Storage、Low-Level、Engine Write/Checkpoint/Recovery、Engine Read/Verify/Repair、CLI/Hygiene） + 独立差分审校（Round 2 `bad4479` 审计范围） + 严格 TDD（`RED → 最小根因修复 → GREEN → 原子提交`，永久保留全部负例回归测试） + 完整隔离门禁复核

---

## 1. 核心裁决

1. **原“工程师已修复全部问题、零技术债、无任何遗留”的自称经核查不成立**：在基线 `888a16c`（代码 `f930fbd`）之后，第一轮独立审计与第二轮独立差分审计共实锤发现并修复了 **Critical/High/Medium 级真实缺陷 30+ 项**，包括：
   - **写入与持久化原子性**：append finalize 过渡截断窗口（原 `R3-001` High）、append 与 create-resume 复用 `block_id`/manifest AEAD nonce 风险（第二轮差分实锤）、多检查点 create-resume 丢失第二批数据块与去重索引、COW sibling staging Phase 2 故障回滚不完整、多卷非 EC 归档 append 硬拒绝（原 `R3-014`）；
   - **密码学与安全边界**：PKCS#8 PBES2 KDF 参数未设限 DoS、X25519 low-order/contributory 检查缺失、hybrid 密钥对未交叉配对校验（原 `R3-010`）、Shamir 恢复与阈值校验加固、页级 `mlock` 引用计数及 `prctl` core-dump 防护（原 `R3-011`）、async 解锁流程在 Tokio worker 阻塞执行 Argon2id、Index Commitment 只写不验（原 `R3-009`）与损坏副本未从 Commitment 验证的兄弟卷修复；
   - **索引、压缩、分块与恢复**：2M 去重排序索引上限导致大容量归档尾段失败（原 `R3-002` High）与 `RedbChunkIndex` 无界内存查找缓存、损坏分片头在修复扫描中被跳过而未参与 RS 重建、流式 CDC 在短读下违反 `min_size`（原 `R3-017`）、`era-engine`/`era-volume` `MAX_SHARD_SIZE` 不一致（原 `R3-008`）；
   - **存储、提取安全与 CLI**：本地后端读取竞态与 `open_append/open_read` 缺少 `O_NOFOLLOW`（原 `R3-021`）、提取预算按完成文件延迟计费（原 `R3-003`）、提取同步 I/O 阻塞异步运行时（原 `R3-004`）、元数据恢复末级以外路径 TOCTOU（原 `R3-005`）、`repair` dry-run 退出码（原 `R3-024`）、`create --force` 残留旧尾卷（原 `R3-025`）及冗余未用依赖；
   - **测试可信度与门禁完整性**：hygiene 门禁未覆盖全仓 `assert!(true)`/`is_ok() || is_err()` 恒真断言、`allow(warnings)`/`allow(clippy::all)`/`#[expect(...)]` 抑制属性，`generate_valid_keys` 写入当前目录等，以及全并发 `--release` CI 门禁暴露的 `secure_memory` 共享堆页竞态和 `v2_sec_12` 陈旧源码字符串断言。
2. **代码与测试冻结基线（`e42245c`）已达到全工作区发布级门禁全绿（§3）**：
   - `cargo fmt --all -- --check`：`0` 差异；
   - `cargo clippy --locked --all-targets --all-features -- -D warnings`：`0` 警告（包含零未用依赖 `unused_dependencies` 警告）；
   - `ulimit -n 1024 && cargo test --release --locked -p era-cli`：`20` 个测试套/文档测试，**`526 passed; 0 failed; 3 ignored`**；
   - `ulimit -n 1024 && cargo test --release --locked --workspace`：`182` 个测试套/文档测试，**`3100 passed; 0 failed; 15 ignored`**。
3. **基于“不隐藏剩余边界、不虚报零技术债”的原则，仍如实记录少量低风险兼容性权衡与已知架构边界（§5）**：包括 `SIGKILL` 极端崩溃遗留 `.era_overwrite_backup_*` 需外部清理（原 `R3-006`）、`-C config.toml` 未知字段容忍（原 `R3-026` 仅余 `deny_unknown_fields` 部分）、空 header digest 表的兼容路径（原 `R3-007`）、EC 归档与多卷 create-resume 不支持的显式拒绝策略、Symlink/Directory 条目只读跳过（`RF-11` / `R3-027`）以及仓库中 `fuzz/` / `era-storage/src/cache/` 占位项。

---

## 2. 审计范围与两轮执行概览

| 阶段 | 覆盖范围与方法 | 核心产出 |
|---|---|---|
| 第一轮 6 组只读审计 | `era-crypto`/`era-common`、`era-storage`/`era-volume`、`era-codec`/`era-packing`/`era-ingest`/`era-index`、`era-engine` 写/检查点/恢复、`era-engine` 读/校验/修复、`era-cli` 与 Hygiene 门禁 | 13 个原子 TDD 修复提交（`2852da3..131a432`），逐个关闭前序 `R3-001..R3-025` 中的全部 High 阻塞项与绝大多数 Medium 缺陷 |
| 第二轮差分审校（Step 1） | 针对第一轮全量变更的独立差分回看（写入 nonce、断点续传、修复路径、`StagingPool` 上限、`RedbChunkIndex` 回查） | 提交 `bad4479`：根除 append/resume `block_id` 与 manifest nonce 复用风险，修复多 chunk 检查点续传丢失与损坏 shard header 修复漏检，对齐 `MAX_PACKING_K_FACTOR = 4096` |
| 第二轮架构债务治理（Step 2） | COW 阶段化回滚闭环、多卷非 EC append 放开、有界 dedup 缓存 + Redb 精确回查、async KDF 阻塞卸载、跨 crate `KDF` 常量集中化、未用依赖裁剪 | 提交 `c2e0e4e`：打通多卷非 EC 连续追加与崩溃回滚原子性，内存查找封顶 `256_000` 条并支持持久层回查，移除 `tracing`/`time` 死依赖及移出 `tempfile` 为 dev-dep |
| 第二轮门禁加固与收口（Step 3 & 验证收敛） | hygiene 词法解析器/花括号配对器加固、全仓恒真/仅打印测试替换为行为断言、`era-ingest` 冗余依赖裁剪，及终验 CI 曝光的并发/陈旧字符串测试修复 | 提交 `33a3cbb`、`40b652f`、`e42245c`：182 suites 全量释放级测试 0 失败通过 |

---

## 3. 代码冻结基线（`e42245c`）完整 CI 门禁实测

以下 4 段命令在同一已提交干净工作树 `e42245c` 上连续顺序执行完毕且均以退出码 `0` 结束（对应 CI 配置 `.github/workflows/ci.yml`）：

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
bash -c 'ulimit -n 1024 && cargo test --release --locked -p era-cli && cargo test --release --locked --workspace'
```

| 门禁阶段 | 实测结果 | 备注 |
|---|---|---|
| `cargo fmt --all -- --check` | `EXIT=0` | 全工作区格式完全一致 |
| `cargo clippy --locked --all-targets --all-features -- -D warnings` | `EXIT=0`（0 warning） | 含全部 targets/features 与依赖检查 |
| `era-cli`（release, `ulimit -n 1024`） | `20` 个测试套/二进制，**526 passed, 0 failed, 3 ignored** | CLI 集成与单元边界测试（独立重跑阶段） |
| `workspace`（release, `ulimit -n 1024`） | `182` 个测试套/doc-tests，**3100 passed, 0 failed, 15 ignored** | 全工作区唯一汇总口径（已包含 `era-cli`，严禁与 CLI 数字相加） |

15 个 `--workspace` `ignored` 明细（实测日志核验）：
- **CLI 大容量磁盘专项测试（3 个）**：`test_volume_rotation_at_4gb_boundary`、`test_volume_rotation_at_exact_4gb`、`test_large_file_5gb_roundtrip`（因需 ~10GB 磁盘空间在常规 CI 标记 `#[ignore]`）。
- **文档示例 `ignored` doc-tests（12 个）**：`era-crypto` 3 个（`certificate.rs:16`、`pem_support.rs:21`、`secure_memory.rs:77`）、`era-engine` 6 个（`async_pipeline.rs:27`、`chunk_index.rs:86`、`reader.rs:512`、`reader.rs:465`、`write_pipeline.rs:38`、`writer.rs:354`）、`era-packing` 3 个（`session_builder.rs:81`、`session_erasure_builder.rs:32`、`staging_pool.rs:26`）。

---

## 4. 两轮修订的 18 个原子提交总览（`888a16c..e42245c`）

### 第一轮（13 个原子提交：`2852da3..131a432`）

| # | Commit | 主题 | 主要修复与关闭项 |
|---|---|---|---|
| 1 | `2852da3` | `fix(crypto): bound PKCS#8 PBES2 KDF params, enforce X25519 contributory check, and validate keypairs` | 关闭 `R3-010`（hybrid 密钥配对校验与 `key_id` 验证）、PKCS#8 PBES2 DoS 参数上界、X25519 contributory check；新增 `round1_crypto_hardening.rs` |
| 2 | `2f6d8de` | `fix(crypto): harden Shamir splitting/recovery, page-refcount mlock, core-dump prevention, and zeroization` | 关闭 `R3-011`（`PAGE_LOCKS` 页级引用计数防提前解锁）、Shamir 阈值与秘密分片/恢复边界加固、core dump 禁用与秘密清零 |
| 3 | `ee1422e` | `fix(common): validate protobuf bounds, reject unknown enum downgrades, and unify ArchiveConfig validation` | Protobuf 边界与反序列化安全限制、拒绝未知枚举静默降级、统一 `ArchiveConfig::validate()`（开启 `R3-026` 参数值校验基础） |
| 4 | `76815aa` | `fix(storage): use pread for race-free reads, libc O_NOFOLLOW/O_NONBLOCK guards, and staged atomic replace` | 关闭 `R3-021`（`open_read`/`open_append` 使用 `O_NOFOLLOW`/`O_NONBLOCK`）、无偏移竞争 `pread`、原子暂存替换原语；新增 `local_backend_hardening.rs` |
| 5 | `294e636` | `fix(volume): replace in-place append truncate with COW sibling staging and harden volume/footer bounds` | 关闭 `R3-001`（High：COW `.era-tmp` 替代原地过渡 truncate 窗口）、关闭 `R3-022`（`BACKUP_HEADER_FOOTER_RESERVED = 4224` 统一预留）、收紧 `footer.rs` `data_end_offset >= 4224`（收敛 `R3-023`） |
| 6 | `df9278a` | `fix(low-level): harden erasure/LZ4 bounds, packing overflow guards, deterministic streaming chunker, and ingest safety` | 关闭 `R3-017`（流式 CDC 不再违背 `min_size`）、`R3-018`（packing checked 整数转换）、`R3-019`（RS 与 staging overflow 防护）及 LZ4 边界 |
| 7 | `719aec7` | `fix(index): lift 2M entry cap with paginated finalization, align MetaIndex/Bloom bounds, and add canonical index commitment` | 关闭 `R3-002`（High：流式分页落盘解除 2M 条硬上限）、`R3-020`（对齐 `MetaIndex`/`Bloom` 边界）、引入规范化 Index Commitment；新增 `r1_index_hardening_tests.rs` |
| 8 | `7b4266c` | `fix(engine): harden checkpoints, rotated discovery, bounded legacy scan, and RecoveryManager` | 关闭 `R3-012`（分段 checkpoint 支持最高 256 块/256 MiB）、`R3-013`（`RecoveryManager` 真实恢复路径）、`R3-016`（legacy 扫描迭代预算）；新增 `r1_checkpoint_recovery_tests.rs` |
| 9 | `e984893` | `fix(engine,index): harden write validation, create-mode resume, panic-safe index, async pipeline, and fanout index commitment` | 关闭 `R3-015`（create-mode resume 恢复既有加密头/VK 并仅限单卷非 EC）、panic-safe `BusyBuilderGuard`、fanout Index Commitment；新增 `r1_write_pipeline_tests.rs` |
| 10 | `0c6230f` | `fix(engine): harden extraction with openat containment, streaming budget, blocking offload, and catalog checks` | 关闭 `R3-003`（流式预算校验）、`R3-004`（阻塞 I/O 移入 `spawn_blocking`）、`R3-005`（`openat` 全路径防穿越）；缓解 `R3-006` 进程内覆盖回滚；新增 `r1_extraction_security_tests.rs` |
| 11 | `9442959` | `fix(engine): enforce index commitments, 16 MiB shard bounds, O_NOFOLLOW repair writes, manifest replica repair, and repack safety` | 关闭 `R3-008`（全仓统一 `16 MiB` `MAX_SHARD_SIZE`）、`R3-009`（open/extract 校验 Index Commitment）、`O_NOFOLLOW` 修复写入、manifest 副本恢复与 repack 加固；新增 `r1_read_verify_repair_tests.rs` |
| 12 | `e9edef4` | `fix(index,engine): repair damaged embedded index replicas from commitment-verified sibling volumes` | 从经 Commitment 验证的完好兄弟卷修复损坏的嵌入式 Index 副本 |
| 13 | `131a432` | `fix(cli,engine): harden exit codes, zeroize secrets, enforce literal symlink checks, and validate configs` | 关闭 `R3-024`（dry-run `repair` 返回退出码 2）、`R3-025`（`--force` 替换后清理残留尾卷）、配置边界校验（`R3-026` 参数范围部分）、秘密清零、literal symlink 检查；新增 `r1_cli_security_tests.rs` |

### 第二轮（5 个原子提交：`bad4479`、`c2e0e4e`、`33a3cbb`、`40b652f`、`e42245c`）

| # | Commit | 主题 | 主要修复与关闭项 |
|---|---|---|---|
| 14 | `bad4479` | `fix(engine,index,packing,common): eliminate append/resume nonce reuse, fix multi-checkpoint resume, repair corrupt shard headers, and align packing k limit` | 修复 append 与 create-resume `block_id`/manifest AEAD nonce 复用缺陷；修复多 chunk checkpoint 续传丢失第 2 批数据；修复损坏 shard header 在 single/matrix EC 修复扫描中的漏检；统一 `MAX_PACKING_K_FACTOR = 4096`；新增 `r2_differential_fixes_tests.rs` |
| 15 | `c2e0e4e` | `fix(volume,engine,index,storage,common): support multi-volume non-EC append, harden COW rollback, bound Redb dedup cache, offload KDF, align KDF validation, and prune unused deps` | 关闭 `R3-014`（打通多卷非 EC append 及跨卷迭代）；加固 COW Phase 2 预跟踪回滚；有界化 `RedbChunkIndex` 内存缓存（`256_000` 上限）+ 持久层精确回查；全异步路径通过 `unlock_header_session_async` 卸载 Argon2id；对齐 `KdfConfig` 验证常量；移除 `era-common` `tracing` / `era-storage` `time` / 调整 `era-volume` `tempfile`；新增 `r2_debt_remediation_tests.rs` |
| 16 | `33a3cbb` | `test(hygiene,crypto,index,engine): harden hygiene AST/brace scanners, isolate keygen test, replace tautological/print-only tests, and prune unused era-ingest dep` | 升级 `hygiene_guards_test.rs` 词法剥离器与全工作区零恒真断言/零抑制属性扫描；隔离 `generate_valid_keys`；消除弱断言与仅打印测试；移除 `era-ingest` 冗余 `tracing` |
| 17 | `40b652f` | `test(crypto): eliminate parallel heap-page race in mlock refcount unit test` | 解决最终释放门禁曝光的 `secure_memory::tests::shared_page_buffers_keep_page_locked_until_last_owner_drops` 并行堆页竞态（连续 20 次并发通过） |
| 18 | `e42245c` | `test(engine): align v2_sec_12 persistence-order assertion with bounded RedbChunkIndex` | 更新 `adversarial_audit_v2::v2_sec_12_redb_put_persistent_before_memory` 为基于 `fn put(` 作用域的持久化先于缓存顺序与错误传播断言，实现 182 suites 全绿 |

---

## 5. 前序 `R3-001..R3-027` 与现有残留/边界核查结论

详细 1-to-1 状态表见配套台账 [docs/issue-list-2026-11-26.md](file:///home/ricardom/code/github.com/zapsaang/era-core/docs/issue-list-2026-11-26.md)。截至 `e42245c`，**原 `R3-001..R3-027` 中仅余下述 4 项已知局部残留/兼容边界**（均非静默数据破坏或认证绕过），其余 **23 项** 已全部由具体回归测试与提交闭环：

| 编号 | 当前状态 | 精确代码锚点 | 核实事实与说明 |
|---|---|---|---|
| **R3-006** | ⛔ 局部残留边界 | `crates/era-engine/src/chunk_processor.rs:194-200,669,1251,1306` | `ExtractSession` 已实现同级 `.era_overwrite_backup_*` 安全分配、错误自动还原与退出清理；但若进程遭 `SIGKILL` 等不可捕获信号硬杀，仍可能遗留隐藏 `.era_overwrite_backup_*` 文件，且无重启自动垃圾回收机制（典型操作系统崩溃语义边界）。 |
| **R3-007** | 📌 保留兼容边界 | `crates/era-engine/src/reader.rs:1650-1666` | 若 `manifest` 带有非空 `volume_header_digests` 或本卷摘要表，恢复出的 backup header 缺失摘要会严格报错 `IntegrityError`；仅当历史/遗留归档两者皆为空时放行（兼容性权衡）。 |
| **R3-026** | ⛔ 局部残留（未知 TOML 字段） | `crates/era-common/src/config.rs:17-18`；`bins/era-cli/src/commands.rs:867,902` | 参数值越界（如 `level = 99`、`packing_k` 等）已通过 `config.validate()` 在 create/repack/engine 层严格拒绝；但 `ArchiveConfig` 及子结构保留 `#[serde(default)]` 且未添加 `#[serde(deny_unknown_fields)]`，`-C config.toml` 中的未知/拼写错误 key 仍会被 serde 静默使用默认值。 |
| **R3-027** (`RF-11`) | 📌 已知规格边界 | `crates/era-ingest/src/reader.rs`；`bins/era-cli/src/commands.rs`；`crates/era-engine/src/reader.rs` | `create` 默认对输入目录树中的显式符号链接严格失败，仅 `--skip-symlinks` 时显式跳过并计数；读/校验路径面向文件块流，不对 `Symlink`/`Directory` 条目进行独立重建。 |

### 其他经核实的已知工程/产品边界（ℹ️ / 📌）
- **不支持的模式显式拒绝**（非静默故障）：
  - **EC 归档 append**：`crates/era-engine/src/writer.rs:658-662` 明确拒绝（`InvalidFormat: "Append mode is not supported for erasure-coded archives"`）；
  - **多卷 / EC create-mode resume**：`crates/era-engine/src/writer.rs:948-956` 明确拒绝并提示使用 `StartFresh`；
  - **Threshold append**：`crates/era-engine/src/writer.rs:650-657` 明确拒绝。
- **备份头与主头对比**：主头通过校验并打开时，普通读取不再强行读取比较卷尾 4096B 备份头（主头受损触发回退恢复时由 `verify_recovered_backup_headers` 校验证明）。
- **仓库工程占位项**：root `Cargo.toml` 中 `exclude = ["fuzz"]`（`fuzz/` 未随仓库签入）；`crates/era-storage/src/cache/` 为空占位目录（git 不追踪空目录，不影响任何编译与功能）。
- **合理保留的 lint 属性**：全仓 `crates/*/src` 与 `bins/*/src` 经 `hygiene_guards_test::meta_gates::production_sources_have_zero_dead_code_or_unused_allows` 扫描实现 **0 处** `dead_code` / `unused*` / `warnings` / `clippy::all` 抑制；仅少数多参数内部构造函数或 trait 签名保留合法 `#[allow(clippy::too_many_arguments)]`、`#[allow(clippy::double_must_use)]`、`#[allow(clippy::large_enum_variant)]`、`#[allow(deprecated)]` 与跨平台 `#[allow(unreachable_patterns)]`。

---

## 6. 结论

经过两轮完整只读复审、差分审校与 18 个原子 TDD 提交（冻结代码 `e42245c`），前序声明“已全部修复无遗留”所掩盖的 High/Medium 级并发、加密 nonce、原子性、容错及门禁脆弱性缺陷均已获得根因级修复并在高并发 `--release --locked` 全量 CI 门禁（`3100 passed / 0 failed / 15 ignored`）下通过验证；剩余 4 处低风险边界与显式不支持矩阵均已在 §5 与配套清单 [docs/issue-list-2026-11-26.md](file:///home/ricardom/code/github.com/zapsaang/era-core/docs/issue-list-2026-11-26.md) 中如实锚定，确保后续演进可追踪、无隐瞒技术债。

---

*本报告与 [docs/issue-list-2026-11-26.md](file:///home/ricardom/code/github.com/zapsaang/era-core/docs/issue-list-2026-11-26.md) 配套；生成日期 2026-11-26，基于分支 `feat_fly` 代码冻结基线 `e42245c` 实测数据。*
