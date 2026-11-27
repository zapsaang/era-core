# ERA-CORE 问题清单与闭环台账（2026-11-26，两轮全仓审计与修订）

- **复审基线**: `888a16c`（代码基线 `f930fbd`）
- **代码冻结提交**: `e42245c`（分支 `feat_fly`，18 个原子提交：Round 1 `2852da3..131a432` + Round 2 `bad4479..e42245c`）
- **状态图例**: ✅ 已闭环修复 / ⚠️ 部分修复（含明确剩余子项） / 📌 保留兼容或规格边界 / ℹ️ 工程观察项
- **主审计报告**: [docs/final-audit-and-remediation-2026-11-26.md](file:///home/ricardom/code/github.com/zapsaang/era-core/docs/final-audit-and-remediation-2026-11-26.md)

---

## 一、前序 `R3-001..R3-027` 遗留清单逐项复核结果

| ID | 原严重度 | 问题摘要 | 当前状态 | 闭环提交 / 精确锚点与核查事实 |
|---|---|---|---|---|
| **R3-001** | **High** | append finalize 过渡截断窗口导致崩溃后原归档 catalog/manifest 丢失 | ✅ 已修复 | `294e636` + `c2e0e4e`：改为 `.era-tmp` COW 阶段化写入、预跟踪 `pending_staged` 与 Phase 2 失败原子回滚；由 `append_finalize_atomicity_tests.rs` 验证 |
| **R3-002** | **High** | dedup 索引 `MAX_SORTED_ENTRIES = 2_000_000` 硬上限导致大归档尾部失败 | ✅ 已修复 | `719aec7` + `e984893` + `c2e0e4e`：生产落盘改走流式 `for_each_sorted_page` 分页持久化，`RedbChunkIndex` 改用 `256_000` 有界内存缓存 + `IndexBuilder::get` 回查 |
| **R3-003** | Medium | 提取输出预算仅在完成单文件后计费 | ✅ 已修复 | `0c6230f`：`chunk_processor.rs` 与 `reader.rs` 写入块时按增量流式校验输出预算 |
| **R3-004** | Medium | 异步提取路径内执行同步文件 I/O | ✅ 已修复 | `0c6230f`：`ExtractSession` 与写盘操作已卸载至 `spawn_blocking` |
| **R3-005** | Medium | 提取元数据恢复仅末级 `O_NOFOLLOW`，父目录存在 TOCTOU | ✅ 已修复 | `0c6230f`：`openat` 逐级目录描述符 + `O_NOFOLLOW` 防路径穿越，见 `r1_extraction_security_tests.rs` |
| **R3-006** | Medium | 覆盖写回滚仅进程内有效，`SIGKILL` 遗留 `.era_overwrite_backup_*` | ⚠️ 局部残留 | 进程内失败自动回滚已加固（`0c6230f`）；`SIGKILL` 硬杀无跨进程启动清理（`crates/era-engine/src/chunk_processor.rs:194-200,669,1251,1306`） |
| **R3-007** | Medium | manifest 头摘要表全空时允许跳过恢复备份头摘要校验 | 📌 保留边界 | `crates/era-engine/src/reader.rs:1650-1666`：摘要表非空时严格拒绝缺失摘要的恢复头，全空路径仅保留用于兼容历史归档 |
| **R3-008** | Medium | `era-engine`（256 MiB）与 `era-volume`（16 MiB）`MAX_SHARD_SIZE` 不一致 | ✅ 已修复 | `9442959`：全仓统一校验并对齐 `era_volume::MAX_SHARD_SIZE`（16 MiB） |
| **R3-009** | Medium | index commitment 只写不验 | ✅ 已修复 | `719aec7` + `e984893` + `9442959` + `e9edef4`：读取/恢复/兄弟卷索引修复全程强制校验规范化 Index Commitment |
| **R3-010** | Medium | hybrid 私/公钥配对与 `key_id` 缺失交叉校验 | ✅ 已修复 | `2852da3` + `2f6d8de`：`hybrid_certificate.rs`/`pem_support.rs`/`certificate.rs` 强制公私钥衍生配对、contributory check 与 `key_id` 一致性验证 |
| **R3-011** | Medium | `mlock` 按缓冲区而非 OS 页记账导致同页提前 `munlock` | ✅ 已修复 | `2f6d8de` + `40b652f`：`PAGE_LOCKS` 页级引用计数锁表（`secure_memory.rs:272-430`）+ 并行测试独占页验证 |
| **R3-012** | Medium | 累计 checkpoint 载荷超 16 MiB 后大归档 finalize 失败 | ✅ 已修复 | `7b4266c` + `bad4479`：分片 checkpoint 支持最高 `MAX_CHECKPOINT_CHUNKS = 256` / `256 MiB` 及多片无缝续传 |
| **R3-013** | Medium | `RecoveryManager::new` 构造空状态，公共恢复 API 空转 | ✅ 已修复 | `7b4266c`：`RecoveryManager` 接入真实持久检查点发现与 `RecoverableWriter` 状态恢复 |
| **R3-014** | Medium | 多卷归档 append 因 `total_volumes() > 1` 被硬拒绝 | ✅ 已修复 | `c2e0e4e`：非 EC 单卷/多卷已支持连续 append 与 `MultiVolumeSessionBlockIterator` 回读（EC 归档仍显式拒绝，`writer.rs:658-662`） |
| **R3-015** | Medium | create-mode Resume 生成全新 MK/VK 导致解密旧检查点必败 | ✅ 已修复 | `e984893` + `bad4479`：单卷非 EC create-mode resume 恢复原有头部/VK 延续写入；多卷或 EC 显式报错指引 `StartFresh` |
| **R3-016** | Medium | legacy checkpoint 扫描循环缺乏迭代预算上限 | ✅ 已修复 | `7b4266c`：`checkpoint.rs` 收紧扫描步进、候选去重降序及迭代预算上界 |
| **R3-017** | Medium | 流式分块器在非末次短读时违背 `min_size` | ✅ 已修复 | `df9278a`：`era-ingest/src/chunker.rs` 与 `chunker_zerocopy.rs` 严格缓冲至满足边界或流末 |
| **R3-018** | Medium | packing 写侧 `as u16/u32` 静默截断计数与偏移 | ✅ 已修复 | `df9278a`：`era-packing` 全面替换为 checked 转换与显式错误返回 |
| **R3-019** | Medium | `ErasureConfig`/`StagingPool` 存在未检查算术与超大分配 | ✅ 已修复 | `df9278a` + `bad4479`：`checked_*` 保护与 `MAX_PACKING_K_FACTOR = 4096` 全层对齐 |
| **R3-020** | Medium | `MetaIndex` 读上限（2 MiB）与写能力（128 MiB）不对称 | ✅ 已修复 | `719aec7` + `bad4479`：对齐读侧恢复限额、支持兄弟副本与大容量分页索引恢复 |
| **R3-021** | Medium | `open_append/open_read` 跟随符号链接 | ✅ 已修复 | `76815aa`：`era-storage/src/local.rs` 统一施加 `libc::O_NOFOLLOW` 与 `O_NONBLOCK` |
| **R3-022** | Medium | 固定上限卷 `VolumeFull` 预检只预留 128B 而非 4224B | ✅ 已修复 | `294e636`：`BACKUP_HEADER_FOOTER_RESERVED = 4224` 统一预检与 finalize 预留 |
| **R3-023** | Low/Med | footer 容忍 `[4096, 4224)` 与 `data_end == 0` | ✅ 已修复 | `294e636`：`footer.rs:429-475` 严格拒绝 `< DATA_REGION_START (4224)` 及区间外偏移（主头正常时不再强读备份头属于性能优化行为 ℹ️） |
| **R3-024** | Medium | `repair` dry-run 检测到可修复损坏仍返回退出码 0 | ✅ 已修复 | `131a432`：`RepairOutcome::DryRunPending` 映射到 `ExitCode::from(2)`（`bins/era-cli/src/main.rs:697-700`） |
| **R3-025** | Medium | `create --force` 覆盖为更少卷时残留旧 `.era.NNN` | ✅ 已修复 | `131a432`：替换成功后删除多余旧序号卷（`bins/era-cli/src/commands.rs:816`） |
| **R3-026** | Medium | 配置文件校验不对称（`level=99` 与未知 TOML key） | ⚠️ 局部残留 | `ee1422e` + `131a432` 已通过 `config.validate()` 拦截 `level=99` 等全部参数越界；但 `crates/era-common/src/config.rs:17-18` 未启用 `deny_unknown_fields`，拼写错误 TOML key 仍被静默忽略 |
| **R3-027** | Low | 提取/verify 忽略 Symlink/Directory 条目 | 📌 已知边界 | `create` 默认拒收显式符号链接（`--skip-symlinks` 显式跳过统计）；只读路径延续 `RF-11` 不重建目录/符号链接元数据 |

---

## 二、两轮审计新发现并已闭环的问题（Round 1 加固增量 + Round 2 全部实锤）

| ID | 严重度 | 发现阶段与问题描述 | 状态 | 提交与回归证据 |
|---|---|---|---|---|
| **R2-01 / F1** | **Critical/High** | Round 2 差分审计：append 与 create-resume 未延续最大元数据 `block_id` / 未按历史最大元数据块推进，存在同一 `(epoch_id, block_id)` 下 manifest AEAD nonce 复用风险 | ✅ 已修复 | `bad4479`：`EncryptionContext::next_metadata_block_id`、`writer/checkpoint_append.rs`、`repair.rs`；`r2_differential_fixes_tests.rs::r2_01_f1_*` |
| **R2-01 / F2** | **High** | Round 2 差分审计：多检查点 create-mode resume 恢复时丢弃前序已提交批次块与去重索引状态 | ✅ 已修复 | `bad4479`：`checkpoint.rs`、`writer.rs`、`write_pipeline.rs`；`r2_differential_fixes_tests.rs::r2_01_f2_*` |
| **R2-01 / F3** | **High** | Round 2 差分审计：single-volume 与 matrix EC 修复扫描中，损坏 `ShardHeader` 被静默跳过而非纳入 RS 重建 | ✅ 已修复 | `bad4479`：`repair.rs` 损坏分片头占位与 RS 恢复；`r2_differential_fixes_tests.rs::r2_01_f3_*` |
| **R2-01 / F5** | **Medium** | `ArchiveConfig::validate()` packing `k_factor` 上限与 `StagingPool` 不一致 | ✅ 已修复 | `bad4479`：`crates/era-common/src/config.rs`、`staging_pool.rs` 统一 4096；`r2_differential_fixes_tests.rs::r2_01_f5_*` |
| **R2-02 / D1** | **Medium** | COW `.era-tmp` 在 Phase 2 跨卷改名部分失败后的回滚与跟踪闭环 | ✅ 已修复 | `c2e0e4e`：`StorageWriter::staged_path`、预跟踪 `pending_staged`、`!any_existing_overwritten` 语义；`append_finalize_atomicity_tests.rs` |
| **R2-02 / D2** | **Medium** | `RedbChunkIndex` 全量内存表无界增长与逐页遍历退化 | ✅ 已修复 | `c2e0e4e` + `e42245c`：封顶 `256_000` 缓存条并补齐 `IndexBuilder::get` 回查，对齐 `v2_sec_12` |
| **R2-02 / D3** | **Medium** | 异步 `open`/`repair`/`recovery`/`append` 路径同步执行 Argon2id 阻塞 Tokio 线程 | ✅ 已修复 | `c2e0e4e`：`unlock_header_session_async` 经 `spawn_blocking` 卸载全部 5 处调用点；`r2_debt_remediation_tests.rs` 验证最大心跳间隔不超 50ms |
| **R2-02 / D4** | **Medium** | `era-storage` 存在重复 `KdfConfig` 验证边界及多 crate 冗余未用依赖 | ✅ 已修复 | `c2e0e4e` + `33a3cbb`：`MAX_KDF_*` 下沉至 `era-common`；剪除 `era-common` `tracing`、`era-ingest` `tracing`、`era-storage` `time`，`era-volume` `tempfile` 移入 `dev-dependencies` |
| **R2-03 / H1** | **Medium** | `hygiene_guards_test` 存在词法误判、缺少 `.is_ok() || .is_err()` 校验、未覆盖全仓测试恒真断言与 `#[expect(...)]`/`allow(clippy::all)`；数个旧审计测试存在仅打印无断言、`v9_e6b` 翻转错区域与 `generate_valid_keys` 污染仓库路径 | ✅ 已修复 | `33a3cbb`：词法剥离器、`is_ok_or_err_tautology`、全工作区 `all_test_files_forbid_constant_true_assertions`、`FORBIDDEN_ALLOW_LINTS` 扩展、替换弱断言并隔离 `TempDir` |
| **R2-04 / H2** | **Low/Med** | 终验全工作区释放级并行门禁检出 `secure_memory::tests::shared_page_buffers_keep_page_locked_until_last_owner_drops` 在并发堆分配下共享 OS 页竞态 | ✅ 已修复 | `40b652f`：以独占 3 页内核中间页验证精确 `1→2→1→0` 引用计数，并发单页滤重验证 `Drop`；连续 20 次并发通过 |
| **R1-X1** | **Medium** | `era-engine` 损坏索引副本从完好兄弟卷冷修复与密钥清零、CLI `--force`/退出码一致性 | ✅ 已修复 | `e9edef4` + `131a432`：`reader/catalog_repair.rs`、`commands.rs`；`r1_read_verify_repair_tests.rs`、`r1_cli_security_tests.rs` |

---

## 三、工程观察项（📌 / ℹ️）

- **显式不支持矩阵**（已在 `crates/era-engine/src/writer.rs` 返回明确 `EraError::InvalidFormat`，无数据损坏或静默失败）：EC 归档 append（`writer.rs:658-662`）、Threshold append（`writer.rs:650-657`）、多卷或 EC create-mode resume（`writer.rs:948-956`）。
- **占位目录与外部工具区**：`crates/era-storage/src/cache/` 为空占位目录；root `Cargo.toml` 排除 `fuzz` 独立工作区（仓库未签入 `fuzz/`）。
- **代码冻结基线门禁（`e42245c`）**：
  - `cargo fmt --all -- --check` → exit 0
  - `cargo clippy --locked --all-targets --all-features -- -D warnings` → exit 0（0 warning）
  - `ulimit -n 1024 && cargo test --release --locked -p era-cli` → 20 suites，**526 passed, 0 failed, 3 ignored**
  - `ulimit -n 1024 && cargo test --release --locked --workspace` → 182 suites/doc-tests，**3100 passed, 0 failed, 15 ignored**（包含 `era-cli`，禁止叠加统计）
