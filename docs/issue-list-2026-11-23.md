# ERA-CORE 问题清单（2026-11-23，独立复审 + 两轮修订）

- **基线**: `51c56a9`（代码等同 `c12c976`）
- **本轮终结点**: `f930fbd`（10 个原子提交：7 修复 + 3 契约/审计测试同步）
- **状态图例**: ✅ 已修复（RED→GREEN + 原子提交） / ⛔ 未修复（已定位，见锚点） / 📌 已知边界或规格限制 / ℹ️ 观察项
- **主报告**: `docs/final-audit-and-remediation-2026-11-23.md`

## 一、已修复（本轮 7 个缺陷修复提交 + 3 个契约/审计测试同步提交）

| ID | 严重度 | 问题 | 修复提交 | 验证 |
|---|---|---|---|---|
| R3-F01 | **High** | 未认证 SuperHeader/PEM 中的 Argon2 参数被直接使用（`memory_cost=u32::MAX` → 数 TiB 分配/无界 CPU），打开密码归档即可被 DoS | `8842d6b` | `KdfParams::validate` + derive_key 单点校验 + engine/PEM 边界；新增 envelope/直调/伪造头测试 |
| R3-F02 | **High** | `CheckpointManager::load_from_durable_checkpoint` 永远传 `Some(footer.block_id)`，旧版 0 变成 `Some(0)` → EW-08 的 canonical-header 扫描在**生产路径**不可达 | `5022da7` | manager 级 RED→GREEN；legacy checkpoint 测试扩展 |
| R3-F03 | **High** | CLI `create -p ""` 静默生成空密码（无保护）归档 | `4e43f8a` | 新增 `round3_cli_safety_tests::create_rejects_empty_password` |
| R3-F04 | **High** | CLI `create -o existing.era` 原地截断既有归档，无备份/提示/原子替换；失败即丢原数据 | `4e43f8a` | 默认拒绝 + `--force`；测试验证拒绝后原归档仍可提取、`--force` 可替换 |
| R3-F05 | **High** | `--packing-k 1000000000000000` → `StagingPool` 32 PB 分配 → **SIGABRT**；append 继承未校验 header k_factor | `4e43f8a` | `MAX_PACKING_K_FACTOR=4096` + 三层校验 + proto TryFrom；CLI 子进程断言“干净退出且 stderr 命中 k-factor”；engine 拒绝测试 |
| R3-F06 | Medium | legacy checkpoint 回退枚举 O(n²) `Vec::contains` + 升序无界候选 → 伪造 footer 可挂起恢复 | `5022da7` | dedup/降序/硬上限 65,536；候选顺序与上界单测 |
| R3-F07 | Medium | `exists()/load_from_durable_checkpoint()/RecoveryManager::analyze()` 只读卷 0；writer 把 checkpoint 提交到轮转后的活动卷 → 合法 checkpoint 被漏报 | `5cc8340` | near-full 集成测试 RED→GREEN；checkpoint/resume 套件 24 passed |
| R3-F08 | Low/Medium | `apply_extracted_metadata` 对 `u64::MAX` mtime 在 spawn_blocking 内 panic，join error 仅 WARN → 后续条目元数据被静默跳过 | `7dd5222` | `checked_add` + 后续条目仍恢复的回归测试 |
| R3-F09 | Medium | 抑制门禁用精确子串匹配，可被 mixed/multiline/`cfg_attr`/`#[allow(unused)]` 绕过 | `10c0f92` | 结构化解析器 + 合成绕过测试；仓库当前 0 违规 |
| R3-F10 | Medium（测试可信度） | mlock 探针忽略 munlock 结果、测试计数器无条件自增 → 回归测试空转 | `10c0f92` | 仅成功解锁才计数；失败会使测试变红 |
| R3-F11 | Medium | `unwrap_volume_key` 解出的 VK 明文在堆上释放前未 zeroize | `83c6ae0` | `Zeroizing<Vec<u8>>`；crypto 110 passed |
| R3-F12 | Medium | AAD 类型标识/布局、`ERA-NONCE-V2`、IK/BLOCK/VERIFICATION/VK_WRAP 域无字节级冻结测试，静默改标签可破坏全部旧归档且门禁全绿 | `83c6ae0` | 7 个 `frozen_*` 测试 |

## 二、未修复（按严重度）

| ID | 严重度 | 问题 | 锚点 | 建议 |
|---|---|---|---|---|
| R3-001 | **High（阻塞）** | append finalize 过渡 footer 只含数据区指针，truncate 后旧 catalog/index/manifest 丢失；崩溃/取消后原归档在引擎层不可打开（“原归档仍可打开”声明不成立） | `era-volume/src/writer.rs` finalize/过渡 footer；`era-engine/src/reader.rs` catalog/manifest 加载 | COW 临时镜像 + fsync + 原子 rename；补 `ArchiveReader::open`/extract 级 RED 测试 |
| R3-002 | **High（容量限制）** | dedup 排序索引 `MAX_SORTED_ENTRIES=2_000_000`；约 >128 GiB 唯一数据在写完后失败；文档假设 1 TB | `era-index/src/store.rs:30/547`、`builder.rs:219`、`writer.rs:2216` | 前置容量估算/可配置上限/分片索引 |
| R3-003 | Medium | 输出预算按“完成文件”计费，多 chunk 单文件可先写超再失败 | `reader.rs` 预算检查、`chunk_processor.rs` | 按实际写入字节增量计费 |
| R3-004 | Medium | async 提取路径内同步文件 I/O | `reader.rs` → `chunk_processor.rs:490-607` | `spawn_blocking`/专门 I/O 线程 |
| R3-005 | Medium | 元数据 TOCTOU 仅末级路径；父目录 symlink/硬链接替换仍可重定向 | `reader.rs` apply_extracted_metadata | 目录 fd 相对操作/O_NOFOLLOW 全路径 |
| R3-006 | Medium | 覆盖写回滚仅进程内；SIGKILL 留下 `.era_overwrite_backup_*` 且无启动清理 | `chunk_processor.rs:682-734` | 启动清理 + 原子替换 |
| R3-007 | Medium | manifest 头摘要表为空时跳过主头认证 | `reader.rs:1563`、`manifest.rs:210` | 版本化 fail-closed 策略 |
| R3-008 | Medium | 引擎/卷层 `MAX_SHARD_SIZE` 256 MiB vs 16 MiB 不一致 | `reader.rs:50`、`block_iter.rs:71`、`era-volume/src/lib.rs:16` | 统一常量/统一错误分类 |
| R3-009 | Medium | index commitment 只写不验 | `commitment.rs:74-86`、`writer.rs:1408`、`reader.rs:1165` | MetaIndex 规范化字节 + 读取时校验 |
| R3-010 | Medium | hybrid 私钥/公钥导入不配对；cert key_id 不重算 | `hybrid_certificate.rs:91-98` 等 | 导入时交叉校验 |
| R3-011 | Medium | mlock 按 buffer 记账、按页生效，共享页可被提前解锁 | `secure_memory.rs:95-149` | 页级引用计数 |
| R3-012 | Medium | checkpoint 累计载荷 >16 MiB 后大归档 finalize 失败 | `checkpoint.rs:406-417` | 增量 checkpoint/分块 |
| R3-013 | Medium | `RecoveryManager` 构造空 checkpoint 管理器，公开恢复 API 返回空状态 | `recovery.rs:251-323` | 加载真实 checkpoint 或显式不支持 |
| R3-014 | Medium | 多卷 append 后再次 append 被硬拒绝（append-once） | `writer.rs:575` | 支持多卷 append 或文档化 |
| R3-015 | Medium | create 模式 Resume 用新 MK/salt/VK 解旧 checkpoint，必然失败且默认策略为 Resume | `writer.rs:724/735/950/1158` | 持久化/复用原密钥或默认 StartFresh |
| R3-016 | Medium | legacy checkpoint 头扫描循环无迭代上限（候选上限只约束 AEAD 次数） | `checkpoint.rs` legacy scan | 加迭代/时间预算 |
| R3-017 | Medium | 流式 chunker 短读时违反 `min_size`，边界依赖读取粒度 | `era-ingest/src/chunker.rs:260-291` | 累积到 min_size 再切分 |
| R3-018 | Medium | packing 写入截断 count/offset/size，读侧拒绝 → 写成功不可读 | `era-packing/src/builder.rs:83-127` | checked 转换/错误返回 |
| R3-019 | Medium | 超大 erasure/staging 参数存在未检查加法/超大分配 | `era-codec/src/erasure.rs`、`staging_pool.rs` | 参数上限 + checked arithmetic |
| R3-020 | Medium | MetaIndex 读 2 MiB vs 写 128 MiB 不对称，`mem_limit` 较大时索引不可恢复 | `era-index/src/reader.rs:127/395` | 统一上限/分页 |
| R3-021 | Medium | `open_append/open_read` 跟随符号链接（create 已防） | `era-storage/src/local.rs:139-182` | O_NOFOLLOW |
| R3-022 | Medium | 固定卷 VolumeFull 预检仅 128B，finalize 预留 4224B；直接 API 使用可静默丢 ≤4 KiB | `era-volume/src/writer.rs` | 统一预留常量 |
| R3-023 | Low/Medium | footer 解析容忍 `[4096,4224)` 偏移与 `data_end==0`；open 不比较 4096 备份副本 | `footer.rs:429-506`、`reader.rs:61-81` | 收紧范围校验 |
| R3-024 | Medium | `repair` 默认 dry-run 对“可修复”降级归档返回 0（verify 为 1） | `main.rs:346`、`commands.rs:1439` | 明确退出码契约 |
| R3-025 | Medium | `create --force` 覆盖为更少卷时旧卷文件残留且 verify=0 | `commands.rs` 覆盖路径 | 覆盖成功后清理旧卷 |
| R3-026 | Medium | config 校验不对称（level=99 / 拼写错误 key 静默） | `commands.rs:369-380` | 拒绝未知 key/统一范围 |
| R3-027 | Low | 提取/verify 静默跳过 Symlink/Directory 条目（README 措辞已纠正） | `reader.rs`、`README.md` | 显式统计/报告 |

## 三、已知边界 / 观察项

- `RF-11` 读路径不产出/不提取 Directory/Symlink 条目：📌 规格边界（writer 不生成；create 显式硬失败或 `--skip-symlinks`）。
- `fuzz/` 未入库；`flake.nix/flake.lock` 被 `~/.config/git/ignore` 全局忽略，干净 clone 缺失：📌 工程完善项。
- `crates/era-storage/src/cache/` 空目录不入库。
- hygiene 的 tautology 扫描仅覆盖硬编码 7 + 4 个测试，CLI 测试不在范围内；`panic!/expect_err` 为字符串匹配：📌 门禁覆盖债务。
- AGENTS/README 行数与统计本轮已同步被修改文件；历史未修改文件仍可能存在轻微漂移：ℹ️。

## 四、门禁实测（`f930fbd`）

- `cargo fmt --all -- --check`：exit 0
- `cargo clippy --locked --all-targets --all-features -- -D warnings`：exit 0
- era-cli（release, `ulimit -n 1024`）：19 suites，522 passed，0 failed，3 ignored
- workspace（release, `ulimit -n 1024`）：173 suites/doc-tests，3005 passed，0 failed，17 ignored（workspace 已含 era-cli，不能与上方 CLI 数字相加）

> 统计口径：workspace 作业包含 `era-cli` 成员，不能与 CLI 作业相加；上一轮 “3,507 = 518 + 2,989” 为重复计数。
