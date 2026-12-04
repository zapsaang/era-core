# ERA-CORE 全仓独立复审与两轮修订最终审计报告（2026-12-04）

- **仓库地址**: `/home/ricardom/code/github.com/zapsaang/era-core`（分支 `feat_fly`）
- **被审基线**: 提交 `e2ef5cd`（其代码冻结节点为 `e42245c`，配套前序报告 [docs/final-audit-and-remediation-2026-11-26.md](file:///home/ricardom/code/github.com/zapsaang/era-core/docs/final-audit-and-remediation-2026-11-26.md) 与清单 [docs/issue-list-2026-11-26.md](file:///home/ricardom/code/github.com/zapsaang/era-core/docs/issue-list-2026-11-26.md)）
- **本轮最终代码冻结提交**: `a246395`（`a2463959edb3b5c47415966d00162a942672f08c`，Round 1 13 个代码/依赖提交 + Round 2 3 个代码/测试修复提交；详见 §4）
- **配套全量台账**: [docs/issue-list-2026-12-04.md](file:///home/ricardom/code/github.com/zapsaang/era-core/docs/issue-list-2026-12-04.md)、[Round 1 原始发现](file:///home/ricardom/code/github.com/zapsaang/era-core/docs/audit/2026-12-04-round1-findings.md)、[Round 2 差分发现](file:///home/ricardom/code/github.com/zapsaang/era-core/docs/audit/2026-12-04-round2-findings.md)
- **审计原则**: 零猜测、全量只读取证、先红后绿 TDD（`RED → 最小根因修复 → GREEN → 保留永久回归测试`）、按逻辑单元原子化提交、不篡改既有 AAD 域分隔符、不留技术债

---

## 1. 对工程师自称与前序报告的事实核查总评

针对“工程师自称已修复全部问题、代码实现正确合理不留技术债、没有任何遗留问题”及 `2026-11-26` 文档（`e2ef5cd`）的结论，**经逐项源码级核查与实测验证，上述自称不成立**：

1. **存在 Critical 级 v8.2 密码学防线整体降级漏洞（`R4-C01`）**：在 `e42245c` 代码中，仅将未认证 `Footer` 的 `manifest_offset` / `manifest_block_id` 置 `0` 并重算无密钥 BLAKE3 footer checksum，`ArchiveReader::load_manifest()` 即可静默回退至“v8.1 无 manifest”兼容分支，完全绕过超头摘要、备份头摘要校验、Catalog 承诺、Index 承诺与 `volume_committed_ends` 五道 v8.2 密码学防线（已于 `798cef5` 根除并在 `r4_manifest_and_index_repair_tests.rs` 留存红绿回归）。
2. **多项前序明确宣称 `✅ 已修复` 的条目实际未闭环或发生严重回归**：
   - **`R3-025`（`create --force` 清理残留尾卷）属误报**：前序台账引用 `bins/era-cli/src/commands.rs:816` 宣称已修复，但实际 `commands.rs` 仅在写入报错路径清理本次**新建**卷并显式跳过 `preexisting_volumes`，写入成功路径根本不清理多余旧 `.era.NNN` 尾卷；且写前原地 `truncate(true)`，一旦中途报错会直接破坏原有归档（已于 `f7c650c` + `bcfe815` 通过同目录原子暂存替换与尾卷安全清理闭环）。
   - **“零未用依赖警告”宣称属事实错误**：`cargo clippy` 默认不启用 `unused_crate_dependencies` lint。使用 `RUSTFLAGS="-D unused-crate-dependencies" cargo check --locked --lib --bins --workspace` 实际检出跨工作区 20+ 处未用、仅测试用留在 `[dependencies]`、冗余或重复依赖项（外加 `era-crypto` 闲置的 `ssh-key` 与 `era-storage` 驱动 337 行死 `config.rs` 的 `serde`/`toml`），已于 `ab7f3ef`/`8a30556`/`1f04c28`/`d111aa2` 彻底清除并通过 `-D unused-crate-dependencies` 编译门禁。
   - **“全仓恒真/仅打印测试替换为行为断言”不成立**：Round 1 与 Round 2 仍检出 9 处仅打印/吞错/零断言或源码关键字探测测试，以及 `era-index/src/reader.rs` 中用于应付源码关键字测试的作弊字面量（`_v18_source_markers`、`_chunking_probe`），现已全部清除或重写为真实行为/安全断言，并将 `hygiene_guards_test` 扩展至扫描 `debug_assert*`、`!false`、`true || ...`、`unused_*`/`unreachable_code` 抑制及生产 `thread_rng` 零容忍。
   - **“所有异步 Argon2id 均已卸载、COW/Resume/EC/去重均已闭环”存在多处漏网与回归**：Round 1 共实锤确认 **1 项 Critical（`R4-C01`）、20 项 High（`R4-H01..H20`）、47 项 Medium（`R4-M01..M47`）与 11 类 Low 级缺陷（`R4-L01..L11`）**；Round 2 独立差分复审与全量测试又补充实锤并关闭 **9 项残余/差分缺陷（`R2-F01..R2-F09`）**。
3. **前序报告及 `README.md` 本身存在多处可验证的常量与数字错误**：
   - `crates/era-common/src/config.rs:396` 实际为 `pub const MAX_PACKING_K_FACTOR: usize = 1024;`，而 `2026-11-26` 报告与台账 4 处误写为 `4096`；
   - `crates/era-engine/tests/r2_debt_remediation_tests.rs:316` 断言阈值为 `observed_gap_ms < 100`，而 `2026-11-26` 台账误写为 `50ms`；
   - `README.md:361` 仍链接 `2026-11-23` 报告，且正文中 `adversarial_audit_v5`（实测 `31` vs `26`）、Roadmap 中 `second_audit`（实测 `44/44` vs `42/42`）与 `index_persistence_audit`（实测 `29/29` vs `30/30`）彼此矛盾（已全部同步修正）。

**最终裁决**：在完成 **Round 1（13 步 L0→L5 全仓原子化 TDD 修复 + 依赖/门禁加固）** 与 **Round 2（独立差分审计 + 3 个原子提交关闭全部 `R2-F01..R2-F09`）** 后，代码冻结节点 `feat_fly @ a246395` 已在最严格的 **5 项隔离门禁** 下全部零失败通过（`3215 passed, 0 failed, 15 ignored` / `189 suites/doc-tests`），全仓生产 `src/` 静态检查实现 `0` 运行时 `unwrap()`/`expect()`/`panic!`/`todo!`/`unimplemented!`、`0` 处 `thread_rng`、`0` 处禁止 lint 抑制、`-D unused-crate-dependencies` 零警告。**在以下第 5 节显式披露的已知工程边界之内，本次审计发现的全部真实代码缺陷与技术债均已闭环。**

---

## 2. 两轮独立审计与 TDD 修订方法论

| 轮次 | 覆盖范围与审计方式 | 提交链（相对 `e2ef5cd`） | 收敛结论 |
|---|---|---|---|
| **Round 1** | 6 组独立只读全仓代码审计（L0 Common/Crypto → L1 Storage → L2 Volume/Codec → L3 Packing/Ingest/Index → L4 Engine 写入/读取/修复/重打包 → L5 CLI/依赖/门禁/文档）→ 严格 TDD（`RED → 修复 → GREEN → 原子提交`） | `7a5c59d`（发现记录） + `66250e1..d111aa2`（13 个原子提交） | 关闭 `R4-C01`、`R4-H01..H20`、`R4-M01..M47`（其中 `R4-M41` 经核实为已有公共测试覆盖的有效 API 而保留）与 `R4-L01..L11`；`era-cli` 全通 `530/530`，`era-engine --no-fail-fast` 仅暴露 2 项旧源码字符串测试（纳入 Round 2）。 |
| **Round 2** | 对 Round 1 全部变更进行独立差分复审（重点复核 TOCTOU、错误传播、大文件内存扫描、COW/Staging 回滚边界、弱测试残余及 `adversarial_audit_v2/v3` 源码断言脆性）+ 严格 TDD 修复 + 全工作区 `--release --locked` 五项门禁复验 | `5031ee2`、`bcfe815`、`a246395`（代码冻结） + 文档刷新提交 | 实锤并闭环 `R2-F01..R2-F09`（含两项 `High` 级：恢复截断 `O_NOFOLLOW` TOCTOU 窗口、断点扫描 `64 KiB` 流式有界化防 OOM），`189` 套发布级测试 `3215 passed, 0 failed, 15 ignored`。 |

---

## 3. 代码冻结基线（`a246395`）完整 5 项 CI 门禁实测证据

以下 5 项检查均在已提交的干净代码冻结节点 `feat_fly @ a246395`（`a2463959edb3b5c47415966d00162a942672f08c`）上逐条运行完毕，全部以退出码 `0` 通过：

| 门禁命令 | 退出码 | 实测结果 | 备注 |
|---|---|---|---|
| `cargo fmt --all -- --check` | `0` | `0` 格式差异 | 文档与 `README.md` 提交后亦已复跑通过 |
| `cargo clippy --locked --all-targets --all-features -- -D warnings` | `0` | `0` 警告 | 覆盖全工作区 lib/bin/tests/benches/examples |
| `RUSTFLAGS="-D unused-crate-dependencies" cargo check --locked --lib --bins --workspace` | `0` | `0` 未用依赖警告 | 验证全部 10 个 crate 生产目标无冗余依赖 |
| `bash -c 'ulimit -n 1024 && cargo test --release --locked -p era-cli'` | `0` | `21` suites，**`530 passed, 0 failed, 3 ignored`** | 严格复现 `.github/workflows/ci.yml` FD 上限与 `--release --locked`（含 17 单元测试 + 513 集成测试；已包含在下方 workspace 统计中，严禁重复相加） |
| `bash -c 'ulimit -n 1024 && cargo test --release --locked --workspace'` | `0` | `189` suites/doc-tests，**`3215 passed, 0 failed, 15 ignored`** | 全工作区唯一权威总计数（较 `e2ef5cd` 基线净增 7 个测试套、净增 115 个通过测试） |

### 3.1 `15` 项 `--workspace` `ignored` 明细（逐条日志核验）
- **CLI 超大容量磁盘专项（3 项）**：`cli_boundary_tests` 中 `test_volume_rotation_at_4gb_boundary`、`test_volume_rotation_at_exact_4gb` 与 `cli_e2e_gap_tests` 中 `test_large_file_5gb_roundtrip`（需约 10GB 磁盘空间，在 CI 默认 `#[ignore]`）。
- **文档编译示例 `ignored` doc-tests（12 项）**：`era-crypto` 3 项（`certificate.rs:16`、`pem_support.rs:21`、`secure_memory.rs:80`）、`era-engine` 6 项（`async_pipeline.rs:27`、`chunk_index.rs:86`、`reader.rs:465`、`reader.rs:512`、`write_pipeline.rs:38`、`writer.rs:360`）、`era-packing` 3 项（`session_builder.rs:81`、`session_erasure_builder.rs:32`、`staging_pool.rs:26`）。

---

## 4. 两轮全部 17 个原子提交总览（`e2ef5cd..HEAD`）

### Round 1（基线发现 + 13 个分层 TDD 修复提交：`7a5c59d..d111aa2`）

| # | Commit | 主题 | 核心闭环项与回归验证 |
|---|---|---|---|
| 1 | `7a5c59d` | `docs(audit): record 2026-12-04 round-1 independent full-repo audit findings` | 固化 Round 1 6 组独立审计实锤证据基线 |
| 2 | `66250e1` | `fix(common): enforce deny_unknown_fields, full ArchiveConfig validation, and prune dead schema/errors` | 补全 `R4-M01`（全部配置段 `#[serde(default, deny_unknown_fields)]`，彻底闭环 `R3-026`）、`R4-M02`（`Encryption`/`Volume`/`MatrixDistribution`/`Block`/`Chunking` 验证边界与 `TryFrom` 校验）、`R4-L05`（裁剪 `14` 个死 `EraError` 变体与 `test_evolution.proto`） |
| 3 | `ab7f3ef` | `fix(crypto): bound scrypt work, enforce X.509/SPKI/low-order checks, zeroize secret APIs, harden secure_memory, and drop ssh-key` | 闭环 `R4-M03..M05`、`R4-L01..L05 (crypto)`：约束 PBES2 scrypt 并行因子/1 GiB 上界、`x509` 有效期传递与 `notBefore`/RFC 8410 参数/非零 `unused_bits` 校验、`encapsulate_for` 过期拒绝、low-order X25519 解析拦截、`split_master_key`/`reconstruct_master_key`/`derive_key_hkdf_32`/`AuthProvider::try_unlock` 返回 `Zeroizing`、`secure_memory` 溢出回滚/`enable_guard_pages` 显式报错/9 处 `// SAFETY:`、4 个域分隔符冻结测试、裁剪 `ssh-key`；新增 `round1_crypto_hardening.rs`（19 通过） |
| 4 | `8a30556` | `fix(storage): fix non-unix pread race, implement sync_data/dir-fsync/symlink-safe exists/rollback snapshot/cancel-safe close, and drop dead config` | 闭环 `R4-M06..M09`：非 Unix 读取互斥游标、`LocalStorageWriter::sync_data`/`create_staged_replace` 双目录 `fsync`/`delete` 父目录 `fsync`、`exists()` 仅认常规非链接文件、`write_all_at` 仅在成功写后推进 `size`、`snapshot_for_rollback` 跨区降级与取消清理、`close()` 防取消泄漏 `.era-tmp`、删除 337 行死 `config.rs` 与冗余 `serde`/`toml` |
| 5 | `122b96f` | `fix(volume): enforce Phase-2 rollback snapshots, strict COW gap clear, dotted volume paths, strict footer/pool/reader validation, and rewrite weak tests` | 闭环 `R4-H01..H03`、`R4-M10..M15`、`R4-L03..L06 (volume)`：Phase-2 基于持久化快照原子回滚且拒绝在部分失败时误删最后有效新卷、`clear_live_checkpoint_pointers` 严禁覆写活跃备份区并清理多卷退休指针、`volume_path` 保全含点档案名、`Footer::from_bytes` 零保留字段/区间校验与 `VolumeReader::footer_copies()`、`read_erasure_shards` 步进修正与 `BlockHeader` 16 MiB 防放大、浮标避开假 `ERAF`、`distribution` checked 算术、`uncommitted_rotated_files` 清理；详见 `append_finalize_atomicity_tests.rs` |
| 6 | `1f04c28` | `fix(codec,packing): bound LZ4 allocation/compress, fix RS shard_size & decode slice bounds, enforce StagingPool/unpacker/LE PackedChunk validation, add bit-rot recovery, and drop bytemuck` | 闭环 `R4-M16..M19`、`R4-L07`：LZ4 16 MiB 预检与对称压缩上限、RS `shard_size` 防向下回绕与 `decode` 精确长度校验、`StagingPool` 总负载校验与 `flush_threshold` 约束、`erasure_unpacker`/`session_erasure_builder` 索引与 `original_len` 强制验证、`ResilientBlockUnpacker` `< 32B` 恢复及 1–2 bit-rot 有界尝试恢复、`PackedChunk` 规范 LE 反序列化（移除 `bytemuck`）与强断言单元测试 |
| 7 | `581e0bc` | `fix(ingest): eliminate symlink/FIFO TOCTOU races, bound ACL decode, isolate globs to relative paths, and make streaming chunker test deterministic` | 闭环 `R4-H04`、`R4-M20`：`open_regular_file_std`（`O_NOFOLLOW \| O_NONBLOCK` + `is_file()`）、`Chunker::chunk_file` 与 `hash_file` 阻塞卸载、`AclData::from_bytes` 64 KiB/1024 项与对齐验证、相对路径 glob 与防绝对路径泄漏、`Catalog::add` 防溢出与确定性分块测试 |
| 8 | `1f75f65` | `fix(index): enforce first-write-wins & flush rollback, validate Redb/IndexPage bounds, offload recovery to spawn_blocking with metadata >2048 support, and remove source-grep probes` | 闭环 `R4-H05..H07`、`R4-M21..M23`：`IndexBuilder::get` first-write-wins 与刷盘回滚/错 Path Drop 清理/`open_readonly` 只读不截断、`BloomFilterData`/`deserialize_meta_index`/`IndexPage`/`IndexStore` 对齐与界限校验、支持 `> 2048` 元数据 ID 分辨的定位提示恢复（从 `O(N²)` 恢复线性复杂并经 `spawn_blocking` 卸载防 DoS）、清理全部 `_v18_source_markers` 伪标及 17 个纯文本 grep 测试；新增 `r4_index_remediation_tests.rs` |
| 9 | `798cef5` | `fix(engine): fail closed on missing v8.2 manifest, enforce [0;32] index commitment, and pin trailer/catalog bounds in plan_index_repairs` | 闭环 `R4-C01`、`R4-H08`、`R4-M24`：Finalized v8.2 归档丢失合法 manifest 一律 `IntegrityError`、`[0;32]` Index Commitment 原样绑定防外部索引注入、`plan_index_repairs` 强制 manifest 存在并钉死物理偏移防 `index_offset` 重映射与备份 catalog 越界覆盖；新增 `r4_manifest_and_index_repair_tests.rs` |
| 10 | `5d1ee85` | `fix(engine): eliminate openat raw-path fallbacks, bound sparse set_len, pin root FD/inode, remove overwrite gap, and offload drop cleanup` | 闭环 `R4-H09`、`R4-M25..M28`：全面清除 `openat` 失败后裸路径回退、`open_parent_dir_no_follow` 严格钉死 `root_dir_fd` 与 `(dev, ino)`、多 chunk `set_len` 流式计费防稀疏炸弹、单块覆盖直用同父目录原子 `renameat` 消弭目标消失空窗、`Drop` 清理与备份还原卸载至工作线程；新增 `r4_extraction_security_tests.rs` |
| 11 | `d755891` | `fix(engine): bound EC shard recovery sizes, fix iterator termination & retired data bounds, harden single-volume EC repair/verify, and track metadata repair stats` | 闭环 `R4-H10..H13`、`R4-M29..M32`、`R4-L08`：`prefix_bytes` 仲裁输出强制 `<= MAX_SHARD_SIZE`、`erasure_data_end` 采用 `data_end_offset` 保护退休卷续写块、4 个 `BlockIterator` 遇短读/错误立刻推进并给 `verify_with_iterator` 加熔断上限、单卷 EC 修复缺失 `prefix_bytes` 时明确计入 `unrecoverable_blocks` 与全零/损坏长度分片降级告警、Vol 0 备份头采纳后刷新本地读取状态、禁止重复块掩盖缺失块与强校验 catalog 路径/全索引失效、`RepairStats` 增加元数据修复字段；新增 `r4_read_verify_repair_tests.rs` |
| 12 | `ddc85f1` | `fix(era-engine,era-volume): harden write resume, checkpoints, recovery, and pipeline concurrency` | 闭环 `R4-H14..H17`、`R4-M33..M40`（并审慎保留 `R4-M41` `VolumeStage::write_catalog_to_all`）：create-resume 扫描并 AEAD 认证检查点后未提交块防 deterministic `(Key, Nonce)` 复用、`open_resume_single_at`/`open_resume_at` 允许续传落盘新检查点、按有效包络载荷阈值对齐内联/分片检查点分支、`spawn_blocking` 卸载全部遗漏 Argon2id/Zstd/删文件热路径、`checkpoint`/`recovery` 全链路 `NOFOLLOW`、`RedbChunkIndex` 删除墓碑防缓存淘汰复活、`ChunkPipeline` 全异步收发与零配置钳位；新增 `r4_write_checkpoint_recovery_tests.rs` |
| 13 | `f7c650c` | `fix(era-engine,era-cli): atomic staged replacement, repack bounds, and CLI hardening` | 闭环 `R4-H18 (R3-025)`、`R4-H19`、`R4-H20`、`R4-M42..M44`、`R4-L09`：`staged_output.rs` 同目录随机令牌暂存与原子换卷 + 尾卷安全清理（同时应用于 `create --force` 与 `repack --force`）、`collect_archive_volume_paths` 仅对父目录 `canonicalize()` 并扫描目录项捕获次级卷符号链接陷阱、`RepackOptions { force, max_output_bytes }`、修正 `-C + --compact`/`--level + LZ4` 冲突、CLI 口令即刻 `Zeroizing` 且一次性解析免重复提示、消除双重 `read_dir` 与完善 `repair --help`；新增 `r4_repack_security_tests.rs` 与 `r4_cli_remediation_tests.rs` |
| 14 | `d111aa2` | `chore,test(workspace,hygiene): prune unused dependencies and harden weak tests and hygiene gates` | 闭环 `R4-M45..M47`、`R4-L10..L11`：裁剪 workspace 未用/测试用错位/重复依赖实现 `-D unused-crate-dependencies` 零警告、`Cargo.lock` 仅净删 8 条过期依赖边无任何非期望升版、重写 8 处弱/打印测试并升级 `hygiene_guards_test.rs` 覆盖 `debug_assert*`、`!false`、`true \|\| ...`、`unused_*`/`unreachable_code` 与全仓 `thread_rng` 零容忍 |

### Round 2（独立差分审计闭环提交：`5031ee2..a246395` + 文档刷新）

| # | Commit | 主题 | 核心闭环项与回归验证 |
|---|---|---|---|
| 15 | `5031ee2` | `fix(engine): harden recovery truncation/IO propagation, checkpoint backup/path guards, and streaming zero-tail scan` | 闭环 `R2-F01`、`R2-F02`、`R2-F04`、`R2-F06`：恢复截断全链路 `symlink_metadata` + `O_NOFOLLOW`、`async_regular_file_exists` 传播非 `NotFound` 错误、`checkpoint_append` `64 KiB` 流式零填扫描防 OOM、`checkpoint` 备份偏移校验/稀疏卷扫描化简/`parent_dir_or_dot`，同步更新 `adversarial_audit_v3.rs` 至 `22/22` 全通 |
| 16 | `bcfe815` | `fix(engine): preserve failed rollback backups, discover >=1000 sibling volumes, and harden cold_recovery_basic` | 闭环 `R2-F03`、`R2-F05`、`R2-F07`：`collect_archive_volume_paths` 支持 3–5 位十进制兄弟卷（`.001`–`.65535`）发现、`staged_output` 回滚失败保留硬链备份/补齐错误分支清理/拒绝非常规尾路径、`test_cold_recovery_basic` 改写为严格断言并纳入 `AUDITED_TESTS` |
| 17 | `a246395` | `test(engine): replace brittle 5000-byte slice in v2_rob_07 with structural helper check` | 闭环 `R2-F09`：消除 `adversarial_audit_v2::v2_rob_07_truncate_to_checkpoint_uses_spawn_blocking` 的固定 5000 字节切片脆性，改用函数边界 + `spawn_blocking` + `open_regular_file_no_follow` 联合断言；实现全工作区 `189` suites **`3215 passed, 0 failed, 15 ignored`**（代码冻结节点） |
| 18 | 本次文档提交 | `docs(audit): publish 2026-12-04 final two-round audit report, issue ledger, and refreshed README` | 闭环 `R2-F08`：落盘本终审报告、[docs/issue-list-2026-12-04.md](file:///home/ricardom/code/github.com/zapsaang/era-core/docs/issue-list-2026-12-04.md)、[Round 2 发现](file:///home/ricardom/code/github.com/zapsaang/era-core/docs/audit/2026-12-04-round2-findings.md) 并全面刷新 `README.md`，经 `hygiene_guards_test::meta_gates::readme_test_statistics_are_consistent` 复核通过 |

---

## 5. 已知工程与架构边界声明（诚实披露，无隐藏债务）

截至冻结代码树 `feat_fly @ a246395`，下列条目属于仓库明确的架构边界、平台约束或预研阶段声明（均不会导致静默认证绕过、密码学脆弱性或静默数据损坏）：

1. **项目阶段定位与外部占位项**：`README.md:9` 明确标注当前处于 **Pre-alpha**（API 与磁盘格式仍在演进）。root `Cargo.toml:3` 配置了 `exclude = ["fuzz"]`（`fuzz/` 工作区尚未签入本仓库）；`crates/era-storage/src/cache/` 仍为空占位目录，S3/分布式后端尚未实现。
2. **显式不支持的功能边界（均已显式报错拦截，非静默降级）**：
   - **EC 归档与 Threshold 归档禁止 append**（`crates/era-engine/src/writer.rs:650-662` 等处明确返回 `InvalidFormat`）；
   - **多卷或 EC 归档禁止 create-mode resume**（`crates/era-engine/src/writer.rs` 明确报错指引 `StartFresh`）；
   - **符号链接与空目录规格边界（原 `R3-027` / `RF-11`）**：`create` 默认对输入树显式符号链接严格报错，`--skip-symlinks` 时显式跳过计数并提示；提取路径严格只物化归档常规文件块。
3. **极端 `SIGKILL` 残留边界（原 `R3-006`）**：`ExtractSession` 在进程内错误、`Drop` 及原子 `renameat` 层面已完全消除竞态与同步阻塞风险，但若进程遭操作系统 `SIGKILL` 硬杀，仍可能遗留隐藏 `.era_overwrite_backup_*` / `.era-*` 临时文件需外部手动清理（操作系统语义边界）。
4. **遗留 v8.1 归档与空摘要表兼容路径（原 `R3-007` 边界收窄版）**：`R4-C01` 已彻底封死通过清除 `Footer` manifest 偏移将 v8.2 归档伪装为 v8.1 的降级通道；对于**缺乏任何 footer** 的纯早期原始格式或 manifest 头摘要表均为空的遗留测试夹具，仅在同时满足相应校验条件时才继续读取（见 `reader.rs`）。
5. **系统 `mlock` 配额约束**：`era-crypto/src/secure_memory.rs` 是全仓唯一包含生产 `unsafe` 块（`mlock`/`munlock`/`prctl`）的模块（已有页级引用计数 `PAGE_LOCKS` 与 `// SAFETY:` 契约说明）；在未提升 `RLIMIT_MEMLOCK` 的受限容器环境下 `mlock` 按设计最佳努力降级并记日志，其余擦零与核心转储禁用仍正常生效。
6. **源码特征门禁说明**：`era-engine/tests/adversarial_audit_v2.rs`、`v3.rs` 等历史审计套及 `hygiene_guards_test.rs` 仍保留针对安全不变量（如禁用 `thread_rng`、禁用 `#[allow(dead_code)]`、`spawn_blocking` 卸载等）的治理门禁；Round 1 与 Round 2 已将此前仅依靠源码关键字充数的业务功能测试替换为真实行为/安全复现测试，并在 `v2_rob_07`/`v3_rob_02`/`v3_perf_04` 中改为结构化检查加真实行为测试，消除了脆性。
