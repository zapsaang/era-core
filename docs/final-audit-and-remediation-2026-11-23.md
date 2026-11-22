# ERA-CORE 全仓独立复审与两轮修订报告（2026-11-23）

- **仓库**: `/home/ricardom/code/github.com/zapsaang/era-core`，分支 `feat_fly`
- **复核基线**: `51c56a9`（上一轮“全部问题已修复”声明所对应的文档冻结提交；代码内容等同 `c12c976`）
- **本轮代码终结点**: `f930fbd`（10 个原子提交：7 个缺陷修复 + 3 个契约/审计测试同步，见 §4；文档更新随后单独提交）
- **审计方式**: 6 个独立子审计（volume/storage、engine write、engine read、crypto/common、lowlevel、CLI/meta）静态核查 + 主代理集中实跑验证；每条 finding 标注 FACT/INFERENCE，修复遵循“先写失败测试（RED）→ 实现 → GREEN → 原子提交”。
- **环境说明（重要）**: 本机 rustup 工具链的 PT_INTERP 指向的 nix glibc loader 已被 GC，`cargo/rustc` 无法直接执行；已通过 `sudo` 重建缺失的 loader 符号链接与 `ld-wrapper.sh` shim 修复**运行环境**（非仓库改动），实测工具链为 `rustc 1.98.1 (48a229cea)`。CI 使用 `stable`，见 `.github/workflows/ci.yml`。

---

## 1. 结论

1. **“工程师已修复仓库全部问题、零技术债、无遗留”的声明仍然不成立。**
   - 本轮确认并修复了 **3 个 High 级真实缺陷**（未认证头触发的 Argon2 内存/CPU DoS、CLI 空密码静默生成无保护归档、`create` 原地覆盖既有归档导致数据丢失）以及 **“--packing-k 极大值 → SIGABRT”崩溃**、**旧版 checkpoint 生产路径不可达**、**轮转卷 checkpoint 发现失效**、**checkpoint 扫描 O(n²)/无界 DoS** 等 Medium/High 问题。
   - 同时确认存在 **1 个 High 级未修复的架构性缺陷**：append finalize 的“数据区-only 过渡 footer + truncate”崩溃窗口会销毁旧 catalog/manifest，原归档在引擎层不可再打开（详见 §5 R3-001）。该修复需要拷贝写/原子 rename 级别的重构，本轮明确保留为未修复阻塞项，不以“已修复”表述。
   - 另有 1 个 High 级**已明确记载的容量硬限制**（dedup 索引 2,000,000 条上限导致约 >128 GiB 唯一数据 create 在写完全部数据后失败），以及一批 Medium 级正确性/健壮性/性能遗留（§5）。
2. **上一轮审计文档本身存在事实性错误**，本轮已核对并纠正：把 CLI 测试数与 workspace 测试数相加得到 3,507 属于**重复计数**（`era-cli` 是 workspace 成员，workspace 作业已包含 CLI 测试）；引用的 5 个“回归测试名”在冻结树中并不存在；多处 AGENTS/README 行数与领域分隔符描述过期（§6）。
3. **本轮修订后，仓库门禁为绿**（fmt / clippy `-D warnings` / release CLI / release workspace，见 §3），但“门禁绿”不等于“无缺陷”：上述未修复项均在现有测试覆盖之外。

---

## 2. 审计范围与方法

| 子审计 | 范围 | 主要产出 |
|---|---|---|
| volume/storage | `era-volume`、`era-storage`（writer/reader/header/footer/volume_pool） | 确认 append 崩溃窗口、set_max_size 预留不一致、drop 清理仅覆盖优雅退出等 |
| engine write | `era-engine` 写路径 + checkpoint/recovery/repair/sequence | 确认旧版 checkpoint 生产入口不可达、扫描 DoS、轮转卷 checkpoint 发现失效、RecoveryManager 空壳等 |
| engine read | `era-engine` 读路径（reader/chunk_processor/block_iter） | 确认输出预算延迟计费、async 中同步 I/O、元数据 TOCTOU 仅覆盖末级路径等 |
| crypto/common | `era-crypto`、`era-common` | 确认未认证 Argon2 参数 DoS、VK 明文未 zeroize、index commitment 未校验、AAD 域未冻结等 |
| lowlevel | `era-ingest`、`era-packing`、`era-index`、`era-codec` | 确认 dedup 索引 2M 硬上限、MetaIndex 读写上限不对称、流式 CDC min_size 违约等 |
| CLI/meta | `era-cli`、CI、README/AGENTS、hygiene gates | 确认空密码、覆盖写、--packing-k 崩溃、hygiene 门禁可绕过、文档统计错误等 |

方法约束：子审计只读、不修改仓库；主代理负责复现、TDD 修复、原子提交与最终门禁。所有“已修复”结论都有对应新增/扩展测试；所有“未修复”结论保留 file:line 级锚点。

---

## 3. 本轮门禁实测（`f930fbd`）

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
bash -c 'ulimit -n 1024 && cargo test --release --locked -p era-cli'
bash -c 'ulimit -n 1024 && cargo test --release --locked --workspace'
```

| 阶段 | 结果 |
|---|---|
| `cargo fmt --all -- --check` | `FMT_EXIT=0` |
| `cargo clippy --locked --all-targets --all-features -- -D warnings` | `CLIPPY_EXIT=0`（0 warning） |
| era-cli（release, `ulimit -n 1024`） | 19 suites，522 passed，0 failed，3 ignored |
| workspace（release, `ulimit -n 1024`） | 173 suites/doc-tests，3005 passed，0 failed，17 ignored |

**统计口径纠正**：workspace 作业包含 `bins/era-cli` 成员，因此 CLI 与 workspace 的测试数不能相加；唯一有效的“全量通过数”是 workspace 作业的数字。上一轮文档的 `518 + 2989 = 3507` 与 `18 + 172 = 190 suites` 均为重复计数，本报告不再沿用。

---

## 4. 两轮修订的原子提交

| # | 提交 | 主题 | 关闭的问题 | 验证 |
|---|---|---|---|---|
| 1 | `8842d6b` | fix(crypto,engine): bound untrusted Argon2 KDF parameters before derivation | 未认证头/PEM 触发的 Argon2 内存/CPU DoS（High） | `era-crypto` 110 passed；engine auth 定向测试；新增 envelope 参数测试 |
| 2 | `5022da7` | fix(engine): make legacy checkpoint recovery reachable and bound its scan | 生产恢复入口永远传 `Some(0)` 导致 EW-08 修复不可达（High）；候选扫描 O(n²)+无上界（Medium） | `era-engine --lib checkpoint::` 8 passed；manager 入口 RED→GREEN；候选上界单测 |
| 3 | `4e43f8a` | fix(cli,common,engine): reject unsafe create inputs and bound packing k-factor | 空密码（High）、静默覆盖既有归档（High）、`--packing-k` SIGABRT（High/Medium）、append 继承超大 k（Medium） | 新增 `round3_cli_safety_tests` 4 passed；conversion/engine 拒绝测试 |
| 4 | `7dd5222` | fix(engine): skip out-of-range mtime instead of panicking in metadata task | `u64::MAX` mtime 在阻塞任务中 panic，静默丢弃后续条目的元数据（Low/Medium） | 新增“溢出条目后仍继续”测试 |
| 5 | `10c0f92` | test(hygiene,crypto): close suppression-gate bypasses and make mlock probe meaningful | 抑制门禁可被 mixed/multiline/cfg_attr 绕过（Medium）；mlock 回归测试空转（Medium，测试可信度） | hygiene 8 passed；新增合成绕过测试；crypto 定向测试 |
| 6 | `83c6ae0` | fix(crypto): zeroize unwrapped VK plaintext and freeze shipped AAD/nonce domains | VK 明文释放前未 zeroize（Medium）；AAD/nonce 域缺少字节级冻结测试，静默改标签会破坏所有旧归档（Medium） | `era-crypto --lib` 110 passed；7 个 frozen_* 测试 |
| 7 | `5cc8340` | fix(engine): discover durable checkpoints in rotated volumes | `exists()`/`load_from_durable_checkpoint`/`RecoveryManager::analyze` 只读卷 0，轮转后的合法 checkpoint 被漏报（Medium） | near-full 集成测试 RED→GREEN；checkpoint/resume 套件 24 passed |
| 8 | `7f856bf` | test(cli): align CLI suite with the hardened create contract | 4e43f8a 改变了空密码/覆盖写契约，4 个既有测试按旧行为断言 | release CLI 19 suites / 522 passed |
| 9 | `fee25ef` | test(engine): retarget source audit at the relocated checkpoint scanner | 源码字符串审计测试仍断言 recovery.rs 旧实现（RF-19 类耦合） | 定向 RED→GREEN |
| 10 | `f930fbd` | test(engine): move audit_v2 panic-propagation guard to the checkpoint scanner | 同上，v2 源码守卫断言旧 `unwrap_or_else` 位置 | 定向 RED→GREEN；全量门禁 |

修复纪律：每个缺陷先得到可复现的 RED 证据（例如 `manager-level legacy checkpoint recovery must use the None scan path: Decryption(...)`、`durable checkpoint in a rotated volume must be discovered by exists()`、`--packing-k` 的 SIGABRT 子进程），再提交最小实现与回归测试。

---

## 5. 仍未修复的问题清单（按严重度）

### High（明确未修复 / 阻塞）

| ID | 问题 | 锚点 | 影响 | 修复方向 |
|---|---|---|---|---|
| R3-001 | append finalize 的过渡 footer 只保留数据区指针，随后 `truncate` 丢弃旧 catalog/index/manifest；崩溃/取消后旧归档在引擎层无法打开（VolumeReader 级“可打开”不等于归档可读） | `era-volume/src/writer.rs` finalize/过渡 footer/truncate；`era-engine/src/reader.rs` load_catalog/manifest 需要 footer 指针 | 原归档 catalog/manifest 不可恢复 → 数据可用性丢失 | 追加 finalize 改为写临时完整镜像 + fsync + 原子 rename（COW），或把旧元数据块持久化到新卷保留区；需引擎级 RED 测试（`ArchiveReader::open`/extract） |
| R3-002 | dedup 索引硬上限 `MAX_SORTED_ENTRIES = 2_000_000`，约 >128 GiB 唯一数据在写完全部数据后才失败；文档又假设 1 TB 归档 | `era-index/src/store.rs:30`、`:547-552`、`builder.rs:219-225`、`era-engine/src/writer.rs:2216-2218` | 大归档 create 在末尾失败（可用性/时间浪费），与规格假设冲突 | 提升/可配置化上限并前置容量校验（在写入前估算并显式拒绝），或分片索引；补 1 TB 级容量测试/文档 |

### Medium（正确性 / 安全纵深 / 资源）

| ID | 问题 | 锚点 | 状态 |
|---|---|---|---|
| R3-003 | 提取输出预算按“完成文件”计费，单个多 chunk 文件可先写满再失败；与“超过即失败”的文档不符 | `reader.rs` 预算检查、`chunk_processor.rs` 计费点 | 未修复 |
| R3-004 | 提取路径在 async 上下文内做同步文件 I/O（open/write/sync），违反仓库“不得阻塞 async runtime”规则 | `reader.rs` 调用 `context.process_chunks`；`chunk_processor.rs:490-607` | 未修复 |
| R3-005 | 元数据 TOCTOU 仅覆盖末级路径（O_NOFOLLOW），父目录符号链接/硬链接替换仍可重定向 chmod/xattr/mtime | `reader.rs` apply_extracted_metadata | 未修复（relocated residual） |
| R3-006 | 覆盖写回滚是进程内 best-effort：SIGKILL/崩溃留下隐藏 `.era_overwrite_backup_*`，无启动清理 | `chunk_processor.rs:682-734`、`reader.rs` fail 路径 | 未修复 |
| R3-007 | manifest 头摘要表为空时跳过主头认证（仅遗留/伪造归档可触发） | `reader.rs:1563-1569`、`manifest.rs:210-217` | 未修复（兼容性权衡） |
| R3-008 | 引擎 `MAX_SHARD_SIZE`（256 MiB）与 `era-volume`（16 MiB）不一致，导致引擎 `ShardTooLarge` 分支不可达/分类不一致 | `reader.rs:50`、`block_iter.rs:71`、`era-volume/src/lib.rs:16` | 未修复 |
| R3-009 | index commitment 只写不验，`IndexCommitmentMismatch` 不可达；模块文档声称“open 时校验” | `era-crypto/src/commitment.rs:74-86`、`writer.rs:1408`、`reader.rs:1165` | 未修复（需 MetaIndex 规范化序列化验证后接入） |
| R3-010 | hybrid 私钥/公钥导入不做配对校验（secret A + public B 会被接受），证书 `key_id` 不重算 | `hybrid_certificate.rs:91-98`、`pem_support.rs`、`certificate.rs:497-519` | 未修复 |
| R3-011 | mlock 记账按 buffer 而非页；两个共享页的 SecureBuffer 任一 Drop 会 unlock 仍存活的另一个；`is_locked()` 可失真 | `secure_memory.rs:95-149` | 未修复（本轮仅修正探针测试可信度） |
| R3-012 | checkpoint 载荷累计式增长，超过 `MAX_SHARD_SIZE`(16 MiB) 后 enable_checkpoint 的大归档在 finalize 阶段失败 | `checkpoint.rs:406-417`、`index_stage.rs:75-83` | 未修复 |
| R3-013 | `RecoveryManager::new` 构造空 CheckpointManager，公开恢复 API 返回空状态（`can_recover()` 为真但无数据） | `recovery.rs:251-323` | 未修复（本轮修复了 `analyze` 的轮转卷检测） |
| R3-014 | 多卷 append 后下一次 append 被 `total_volumes()>1` 硬拒绝，归档变成 append-once | `writer.rs:575` | 已知边界（无数据丢失） |
| R3-015 | create 模式 Resume 使用新生成的 MK/salt/VK 解旧 checkpoint，必然失败；默认策略又是 Resume | `writer.rs:724/735/950/1158-1167` | 未修复 |
| R3-016 | legacy checkpoint 头扫描循环本身无迭代上限（固定 65,536 候选只限制了 AEAD 尝试，每块扫描仍可被 1 GiB 伪造卷放大） | `checkpoint.rs` legacy scan loop | 本轮残留（建议加扫描迭代/时间预算） |
| R3-017 | 流式 chunker 在短非末次读取时违反 `min_size`，chunk 边界依赖读取粒度 | `era-ingest/src/chunker.rs:260-291`、`chunker_zerocopy.rs` | 未修复 |
| R3-018 | packing 写入侧以 `as u16/as u32` 截断 count/offset/size，读侧 conversion 现在拒绝 count 不匹配 → 写成功但不可读（引擎走 checked builder，公共 API 仍暴露） | `era-packing/src/builder.rs:83-127` | 未修复 |
| R3-019 | `ErasureConfig::new` / `StagingPool` 对超大 k/分片参数存在未检查加法/超大 Vec 分配路径 | `era-codec/src/erasure.rs`、`era-packing/src/staging_pool.rs` | 未修复 |
| R3-020 | MetaIndex 读侧 2 MiB 上限与写侧允许 128 MiB Bloom 不对称；`mem_limit` >~112 MiB 时写出的索引读恢复必失败 | `era-index/src/reader.rs:127/395-400`、`builder.rs:34-37` | 未修复（latent） |
| R3-021 | `open_append/open_read` 跟随符号链接（create 已用 O_NOFOLLOW），可被同用户替换目标文件重定向 | `era-storage/src/local.rs:139-182` | 未修复 |
| R3-022 | 固定上限卷的 VolumeFull 预检只预留 FOOTER_SIZE(128)，finalize 实际预留 4224；直接使用 `VolumeWriter::set_max_size` 的调用者可能静默丢最后 ≤4 KiB 数据 | `era-volume/src/writer.rs` 多处 | 未修复（pool 路径已预保留） |
| R3-023 | footer 解析接受 `[4096,4224)` 区间的偏移与 `data_end==0`，open 不比较 4096 备份副本；仅 DoS/误导，不破坏内容认证 | `footer.rs:429-506`、`reader.rs:61-81` | 未修复（低风险） |
| R3-024 | CLI `repair`（dry-run，默认）对“可修复”的降级归档返回 0，与 `verify` 的 1 不一致/帮助文本语义不清 | `main.rs:346-348`、`commands.rs:1439-1445` | 未修复 |
| R3-025 | `create --force` 覆盖为更少卷的归档时，旧的多余 `.era.NNN` 文件保留且 verify 仍为 0 | `commands.rs` 覆盖路径 | 未修复 |
| R3-026 | config 文件校验不对称：`level=99`、拼写错误的 TOML key 被静默接受/忽略 | `commands.rs:369-380` vs `:716-721` | 未修复 |
| R3-027 | 提取/verify 对 catalog 中的 Symlink/Directory 条目静默跳过，而 README 的“路径穿越”段写作“symlinks are rejected” | `reader.rs`、`README.md` | 文档措辞本轮纠正，行为保留 |

### Low / 已知边界

- `RF-11`：读路径不支持 Directory/Symlink 条目（writer 不产出；create 对显式 symlink 硬失败或 `--skip-symlinks`）。
- `fuzz/` 工作区不在仓库中；`flake.nix/flake.lock` 被用户级全局 gitignore 屏蔽（`~/.config/git/ignore`），干净 clone 缺失，与“可复现构建”目标存在差距。
- `crates/era-storage/src/cache/` 是未跟踪的空目录（git 无法保存空目录），干净 clone 不存在。
- tautology 门禁仍只扫描硬编码的 7 个测试 + 4 个矩阵测试（新增测试不自动纳入），且 `panic!/expect_err` 标记是字符串匹配；CLI 测试完全不在扫描范围。
- 多个 AGENTS 行数/领域字符串在本轮改动后需要同步（本轮文档提交已更新被改动文件的相关行）。

---

## 6. 对上一轮文档的事实纠正

1. **统计重复计数**：上一轮“双阶段合计 3,507 passed / 190 suites”把 `era-cli` 作业与包含 `era-cli` 的 workspace 作业相加。正确口径见 §3；README/AGENTS 的 workspace 单口径数字本轮已刷新。
2. **不存在的回归测试引用**：`docs/final-audit-and-remediation-2026-11-22.md` 引用的 `uncommitted_rotated_volume_cleaned_up_on_drop`、`interrupted_finalize_restores_original_archive`、`staged_append_spools_to_disk_without_full_memory_buffer`、`growable_volume_finalize_syncs_data_before_footer`、`set_max_size_rejected_while_staged_append_is_active` 在 `c12c976` 树中均无同名函数；实际测试为 `transient_failure_after_truncate_rolls_back_to_byte_identical_volume`、`growable_volume_finalize_executes_sync_data_before_header_and_backup_footer_writes`、`set_max_size_on_staged_append_writer_is_rejected_without_mutating_volume`、`staged_append_uses_disk_spool_with_zero_heap_buffer_and_sync_data_persists`，Drop 清理无对应测试（EW-05 的“Drop 清理”仅有实现、无回归证据）。
3. **“RF-01 已修复/原归档仍可打开”不成立**：证据只覆盖 `VolumeReader::open`，未覆盖 `ArchiveReader::open`/extract（见 R3-001）。
4. **领域分隔符文档**：`crates/era-crypto/src/AGENTS.md` 将 `BLOCK_KEY_DOMAIN` 写为 `ERA_BlockKey_v1`，实际为 `ERA_BLOCK_KEY_v8.1`；本轮已纠正并新增字节级冻结测试。`aead.rs` 的 “Fresh OsRng nonces” 描述与确定性 nonce 派生不符，本轮已纠正。
5. **行数漂移**：`crates/era-crypto/src/AGENTS.md`、`crates/era-common/src/AGENTS.md`、`crates/era-engine/src/AGENTS.md`、`bins/era-cli/src/AGENTS.md` 的多个 LOC 与实际不符（audit 子报告给出逐项数据），本轮文档提交按实测 `wc -l` 更新被修改文件的相关行。
6. **README**：`Path traversal prevention` 段落将“忽略 symlink 条目”表述为“rejected”；本轮已改为准确描述。`Last Verified` 与统计行同步到本轮终结点。
7. **测试可信度**：`staged_in_memory_bytes()==0` 是常量断言（证据不足以证明 spool 行为）；`check_mlock_available...` 旧测试在 munlock 失败时也能通过（本轮已修正）；hygiene allow 门禁存在 mixed/multiline 绕过（本轮已修正）。

---

## 7. 局限与结论

- 本报告不声称“零缺陷、零技术债”。已修复项均有 RED→GREEN 证据与原子提交；未修复项已按严重度列出并给出修复方向，其中 R3-001（append 崩溃窗口）是**必须重新设计的阻塞项**，R3-002（dedup 容量上限）是需要产品决策的容量限制。
- 子审计为静态分析，部分崩溃/OOM 类结论依赖代码链推理（已标注 FACT/INFERENCE）；主代理只对可安全复现的路径做了运行时验证（KDF 边界、checkpoint 路径、CLI 崩溃/空密码/覆盖、mtime、轮转 checkpoint）。
- 门禁实测数字来自 `f930fbd` 本机实跑；CI 环境使用 `stable` 与 `--locked`/`ulimit -n 1024`，与 README/AGENTS 展示的命令一致。

---

*本报告与 `docs/issue-list-2026-11-23.md` 配套；生成日期 2026-11-23，基于分支 `feat_fly` 的 `f930fbd` 实测。*
