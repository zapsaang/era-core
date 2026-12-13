# ERA-CORE 全仓问题清单与溯源核查台账（2026-12-08）

- **审计目标**：`feat_fly @ 405843a`（`405843ae1bd9a54969e93539ab2cd8c792cf8df1`）
- **历史对比基线**：[2026-12-04 终审报告](file:///home/ricardom/code/github.com/zapsaang/era-core/docs/final-audit-and-remediation-2026-12-04.md) / [2026-12-04 问题台账](file:///home/ricardom/code/github.com/zapsaang/era-core/docs/issue-list-2026-12-04.md)（`a246395` / `178bf47`）以及 [2026-12-06 后量子安全审计](file:///home/ricardom/code/github.com/zapsaang/era-core/docs/post-quantum-security-audit-2026-12-06.md) / [后量子加固方案](file:///home/ricardom/code/github.com/zapsaang/era-core/docs/post-quantum-hardening-plan-2026-12-06.md)（`d83d24d..405843a`）
- **配套主报告**：[2026-12-08 全仓独立复审与 TDD 原子化修复方案](file:///home/ricardom/code/github.com/zapsaang/era-core/docs/final-audit-and-remediation-2026-12-08.md)
- **文档状态**：`R2 终版`（已完成两轮独立事实核查、对抗复审与 TDD/原子提交修订，可交付实施）
- **状态图例**：`✅ PASS` 已核实完全闭环 ｜ `⚠️ PARTIAL` 部分修复或存在边界遗漏 ｜ `❌ FAIL` 闭环失效或存在实锤回归

---

## 一、前序闭环宣称（`2026-12-04`）与近期提交（`d83d24d..405843a`）事实核查台账

### 1.1 `2026-12-04` 台账核查（`a246395` 冻结项在 `405843a` 的真实状态）

| 原 ID | 历史宣称状态 | `405843a` 实测核查结论（`file:line`） | 裁决 | 关联新 ID |
|---|---|---|---|---|
| **R4-C01** | ✅ 已修复（`798cef5`） | `reader.rs:1367-1373, 1607-1613` 仅在 `manifest`/`catalog`/`index` 或 `(block_count > 0 && last_checkpoint_offset == 0)` 为真时拒收无 manifest。若篡改未认证 `Footer` 置零 `manifest`/`catalog`/`index` 且设 `block_count = 0` 或 `last_checkpoint_offset != 0`（或擦除 EC 卷双副本 footer 使 `footer == None`），`load_manifest()` 仍返回 `self.manifest = None`，绕过超头摘要校验并在 `ensure_embedded_index_recovered()`（`677-687`）走无承诺冷扫描。 | ⚠️ **PARTIAL** | `R5-H05` |
| **R4-H01** | ✅ 已修复（`122b96f`） | `crates/era-volume/src/volume_pool.rs:1487-1489, 1533-1629, 1654-1684`：① Phase 2 仍先重命名 `new_entries` 再重命名 `existing_entries`，其间崩溃使 `load_manifest` 报 `IntegrityError` 砖化归档；② Phase 1 `mem::take` 后 `pending_staged` 无 Drop 守卫，异步取消泄漏 `.era-tmp`；③ Phase 2 `published_new.push` 滞后于 `rename_replace` 存在取消竞态；④ 回滚快照名 `.era-rollback.{pid}.{seq}` 无随机熵与重试，PID 复用撞文件。 | ❌ **FAIL** | `R5-H04` |
| **R4-H02** | ✅ 已修复（`122b96f`） | 活卷 4096 偏移备份区保护成立；但退休卷若终态检查点 `last_checkpoint_offset >= retained_end`，`RetiredVolumeState::from_existing_retired`（`era-volume/src/writer.rs:70-78`）先将其在内存归零，导致 `clear_backup_footer_gap`（`volume_pool.rs:863`）不设 `checkpoint_cleared = true` 而保留磁盘旧检查点指针。 | ⚠️ **PARTIAL** | `R5-H03` |
| **R4-H03** | ✅ 已修复（`122b96f`） | **真实 `era-engine` 路径失效**：`RetiredVolumeState::from_existing_retired`（`era-volume/src/writer.rs:70-104`）把 `>= retained_end` 的 `catalog`/`index`/`manifest`/`checkpoint` 偏移全归零。`era-engine/src/writer.rs:795-817` 传入 `retained_end = committed_end <= catalog_offset`，致使 `has_stale_metadata_pointers()` 返回 `false`，`volume_pool.rs:1581-1589` **完全跳过 `Vol 0..N-2` 重写**；原 `r4_h03` 测试传入 `v0_ftr.data_end_offset()` 掩盖了缺陷。 | ❌ **FAIL** | `R5-H03` |
| **R4-H04** | ✅ 已修复（`581e0bc`） | `era-ingest` 大文件句柄已加固（Unix）；但 `era-engine/src/writer.rs:2018, 2063, 2089-2094, 2105-2124` 小文件（`<16 KiB`）路径及 `add_path` / `xattr::list` 直接走 `tokio::fs::metadata` + `File::open` 跟随符号链接且在 FIFO（`st_size == 0`）上永久挂死；非 Unix 缺符号链接/重解析点防护。 | ⚠️ **PARTIAL** | `R5-H10` |
| **R4-H05..H06** | ✅ 已修复（`1f75f65`） | `IndexBuilder::get` first-write-wins 与 `IndexPage`/`IndexStore` 排序/界限/`entry.hash == key` 校验完整有效。 | ✅ **PASS** | — |
| **R4-H07** | ✅ 已修复（`1f75f65`） | **发生 `Θ(N³)` 性能回归**：`era-index/src/reader.rs:1077-1081` 在尝鲜位置提示前对 `worker_map.keys()` 循环执行线性 `Vec::contains`，在 `MAX_META_PAGES = 10_000` 下最佳情况即执行 `~1.67×10¹¹` 次比较并超时。 | ❌ **FAIL (回归)** | `R5-H18` |
| **R4-H08** | ✅ 已修复（`798cef5`） | **存在前向平移绕过**：`crates/era-engine/src/reader/catalog_repair.rs:413-480, 543-691` 仅锚定未认证 `target_reader.size()` / `target_footer` 且左边界用 `>=`。将 Vol 1 catalog/index/manifest/backup/footer 整体前移 `+delta` 后，`with_rebased_offsets` 生成不同明文 `M2 != M1`，`MetaIndex::commitment_bytes` 置零 `physical_offset` 通过承诺校验，并用**同一确定性 XChaCha20-Poly1305 `(Key, Nonce)`** 加密写盘。 | ❌ **FAIL** | `R5-C01` |
| **R4-H09..H11** | ✅ 已修复（`5d1ee85`/`d755891`） | Unix `openat` 无裸路径回退、稀疏 `set_len` 预算、单块原子 `renameat`、RS `<= MAX_SHARD_SIZE`、退休卷 `erasure_data_end` 均已验证到位。 | ✅ **PASS** | — |
| **R4-H12** | ✅ 已修复（`d755891`） | `Standard`/`Session`/`MultiVolumeSession` 迭代器短读终止与 1024 错误上限已就位；但 `ErasureBlockIterator`（`block_iter.rs:443-481`）、`check_commit_or_end!`（`:136-157`）及 `SessionErasureBlockIterator::new(0, 0)` 仍可死循环或越界读。 | ⚠️ **PARTIAL** | `R5-M19` |
| **R4-H13** | ✅ 已修复（`d755891`） | `probe_prefix_step` 与 `unrecoverable_blocks` 已就位；但单卷 EC 修复缺 `erasure_data_end` 边界检查可覆写 Catalog/Index/Manifest/BackupHeader（`repair.rs:1149,1367`），矩阵预扫描接纳 `length==0` 零分片破坏共识（`:2137-2156`），且两者均不修复磁盘受损的 `stripe_lengths` 前缀。 | ⚠️ **PARTIAL** | `R5-H14`, `R5-M17`, `R5-M18` |
| **R4-H14** | ✅ 已修复（`ddc85f1`） | **守卫彻底失效**：`LocalStorageBackend` 暂存文件名为前导点 `.{name}.era-tmp.{pid}.{seq}`（`local.rs:80-82`），而 `writer.rs:666-670` 直接用不带前导点的 `base_str` 前缀匹配 `vol_prefix`，真实遗留 `.era-tmp` 永不命中；测试 `r4_write_checkpoint_recovery_tests.rs:205` 用了错误无点文件名掩盖。 | ❌ **FAIL** | `R5-H02` |
| **R4-H15..H16** | ✅ 已修复（`ddc85f1`） | `staged_base_offset = None` 持久化修复与检查点内联/多块分片阈值对齐均已核实通过。 | ✅ **PASS** | — |
| **R4-H17** | ✅ 已修复（`ddc85f1`） | **`precheck_durable_checkpoint_space` 漏卸载**：`write_pipeline.rs:358-364` → `checkpoint.rs:529-531, 760-776` 仍在 Tokio 工作线程同步跑 `rkyv` + `zstd` 压缩（最大 256 MiB），且随后 `commit_durable_checkpoint` 再压缩一次。 | ❌ **FAIL** | `R5-H21` |
| **R4-H18 / R2-F05** | ✅ 已修复（`f7c650c`/`bcfe815`） | 私有调用安全；但公共 `commit_staged_archive_volumes`（`staged_output.rs:224,321`）未归一化 `preexisting_targets` 父目录，外部传非规范路径时会删掉刚提交的 Vol 0。 | ⚠️ **PARTIAL** | `R5-M25` |
| **R4-H19** | ✅ 已修复（`f7c650c`） | `collect_archive_volume_paths` 仅规范化父目录并保留叶节点符号链接预检，核实通过。 | ✅ **PASS** | — |
| **R4-H20** | ✅ 已修复（`f7c650c`） | `RepackOptions` 已实现；但归档含只写/非属主可读文件（如 `0o200`）时 `repack` 必以 `EACCES` 失败，且便捷封装缺失 `RepackOptions`。 | ⚠️ **PARTIAL** | `R5-M29` |
| **R4-M01..M02** | ✅ 已修复（`66250e1`） | `ErasureCodeConfig` 缺 `#[serde(default)]`；`ChunkingConfig::validate` 与 `FastCDC v2020` 差 64 倍；`BlockLocation` 声称无需校验却无 `.validate()`；`Proto` 先 `.collect()` 后判长；`ArchiveConfig::try_from` 错误变体不统一。 | ⚠️ **PARTIAL** | `R5-M03`, `R5-M04`, `R5-L03` |
| **R4-M03..M04** | ✅ 已修复（`ab7f3ef`） | PBES2 scrypt 1 GiB/并发限制与 X.509 有效期/RFC 8410/过期拒绝均核实通过。 | ✅ **PASS** | — |
| **R4-M05** | ✅ 已修复（`ab7f3ef`） | **`SecureBytes::drop` 零化顺序致命错误**：`secure_memory.rs:264-268` 先调用 `Vec::zeroize()`（`clear()` 将 `len` 归零）再调 `unlock_range(ptr, len)`，导致 `PAGE_LOCKS` 永不释放、`RLIMIT_MEMLOCK` 泄漏及页面重用时 `mlock` 静默失效；`rollback_acquired_pages` 仍先删表再 `munlock`。 | ❌ **FAIL** | `R5-H01`, `R5-L01` |
| **R4-M06..M07, M09** | ✅ 已修复（`8a30556`） | 非 Unix 互斥游标、`sync_data`/双目录 `fsync`、移除死 `config.rs` 核实通过。 | ✅ **PASS** | — |
| **R4-M08** | ✅ 已修复（`8a30556`） | `snapshot_for_rollback` 跨设备回退（`local.rs:368-406`）直接使用 `create_exclusive(dst)` 且无 `StagedCleanupGuard`，异步取消或崩溃直接残留截断快照；`traits.rs:141` 空读静默截断。 | ⚠️ **PARTIAL** | `R5-M05` |
| **R4-M10** | ✅ 已修复（`122b96f`） | `read_erasure_shards`（`era-volume/src/reader.rs:382-434`）对全零损坏 `ShardHeader`（`[0; 8]`）判 `crc(&[])==0` 合法并以 `stride = 0` 步进导致整条带错位。 | ⚠️ **PARTIAL** | `R5-H15` |
| **R4-M11..M13, L03..L06** | ✅ 已修复（`122b96f`） | 含点路径、浮标避让假 `ERAF`、移除死字段、volume 弱测试重写核实通过。 | ✅ **PASS** | — |
| **R4-M14** | ✅ 已修复（`122b96f`） | `rotate_volumes`（`volume_pool.rs:694-705`）先 `mem::replace` 再 `close_for_later_finalize().await?`，出错丢弃未退休 writer；`distribution.rs` 仍可溢出。 | ⚠️ **PARTIAL** | `R5-M07`, `R5-L06` |
| **R4-M15** | ✅ 已修复（`122b96f`） | 消除 8 字节重读，但随后读载荷逻辑存在 1/256 概率 8 MiB 读放大 DoS（64 KiB 随机区放大至 ~2 GiB）及 `[0; 8]` 重置未命中计数绕过。 | ⚠️ **PARTIAL** | `R5-H19` |
| **R4-M16** | ✅ 已修复（`1f04c28`） | **台账虚报 16 MiB 上限**（`compression.rs:8` 实为 256 MiB）；且 `declared_size == 0` 提前返回接收畸形流 `[0,0,0,0,0x0F]`。 | ⚠️ **PARTIAL** | `R5-M06` |
| **R4-M17** | ✅ 已修复（`1f04c28`） | **`StagingPool::push` 静默丢块回归**：`staging_pool.rs:264-266` 对 `[256MiB-67 .. target_size-1]` 区间块直接丢弃并可吐出空块。 | ❌ **FAIL (回归)** | `R5-H13` |
| **R4-M18..M19** | ✅ 已修复（`1f04c28`） | `erasure_unpacker`/`resilient_aead`/`PackedChunk` LE 解析核实通过（`PackedChunk` 尚缺重叠项检查 `R5-M10`）。 | ✅ **PASS** | — |
| **R4-M20** | ✅ 已修复（`581e0bc`） | **`should_include` 拼 `"./"` 回归**：`era-ingest/src/reader.rs:129-145` 导致 `".*"` 过滤 100% 文件，非 UTF-8 绕过 `exclude`；`extract_unix_metadata_pinned` 缺 `is_file()` 与 `(dev, ino)` 跨步钉死；`from_path` 词法 `strip_prefix` 允许 `..`。 | ❌ **FAIL (回归)** | `R5-H20`, `R5-M09`, `R5-M11` |
| **R4-M21..M22** | ✅ 已修复（`1f75f65`） | `IndexBuilder` 回滚/清理/`readonly` 通过；`BloomFilterData::to_bloom` 未校 0-bit（除零 panic）和 `k_num = u32::MAX`（40s+ CPU DoS）。 | ⚠️ **PARTIAL** | `R5-H17` |
| **R4-M23** | ✅ 已修复（`1f75f65`） | **宣称撤除 17 个源码文本探测文件不实**：17 个文件全部仍在 `crates/era-index/tests/`，仍含 ~390 行 `read_to_string`/`include_str!` 与注释串断言（如 `"V25-F1 fix:"`）。 | ❌ **FAIL** | `R5-M37` |
| **R4-M24** | ✅ 已修复（`798cef5`） | 受 `R5-H05` 影响，当未认证 footer 迫使 `manifest == None` 时仍可通过冷扫描注入索引。 | ⚠️ **PARTIAL** | `R5-H05` |
| **R4-M25, M27, M30, M32, M40, M41** | ✅ 已修复 | 稀疏 `set_len` 预算、Unix 单块 `renameat`、重复块计数、corrupt shard len 恢复、小文件延迟记完成、`write_catalog_to_all` 保留均核实通过。 | ✅ **PASS** | — |
| **R4-M26** | ✅ 已修复（`5d1ee85`） | `apply_extracted_metadata` 与 `sync_extracted_directories`（`reader.rs:2574, 2663`）重新按路径 `canonicalize` 打开 `output_dir`，绕过已钉死的 `root_dir_fd`。 | ⚠️ **PARTIAL** | `R5-H09` |
| **R4-M28** | ✅ 已修复（`5d1ee85`） | `Drop for ExtractionContext`（`chunk_processor.rs:1008-1044`）漏清理 `created_output_paths`，异步取消仍泄漏新创部分文件。 | ⚠️ **PARTIAL** | `R5-M21` |
| **R4-M29** | ✅ 已修复（`d755891`） | `refresh_cached_header_fields` 未刷新 `compression_*`/`missing_volume_indices`，`digests.len()` 在采纳前即失败，`seq != 0` 跳过刷新，`repair.rs:976` 在采纳前即路由。 | ❌ **FAIL** | `R5-M16` |
| **R4-M31, L08** | ✅ 已修复（`d755891`） | `verify` 仍放行 `"."` 目录成分及 EC 擦除双 footer；`RepairStats.shards_repaired` 在 `dry_run` 下仍自增。 | ⚠️ **PARTIAL** | `R5-H16`, `R5-L07`, `R5-L08` |
| **R4-M33..M39** | ✅ 已修复（`ddc85f1`） | `RedbChunkIndex` 墓碑回滚/二次写入陈旧 `overrides`/锁竞态；`GenericArchiveWriterBuilder` 保留未零化 `String` 密码；`checkpoint.rs` 缺 `NONBLOCK`。 | ❌ **FAIL / PARTIAL** | `R5-M26`, `R5-M28`, `R5-H11` |
| **R4-M42..M47, L07, L09..L11** | ✅ 已修复（`f7c650c`/`d111aa2`） | `hygiene_guards_test` 仍漏掉 11+ 处跨包静默吞错/零断言测试（`R5-H22`）；`era-packing` 仍有 4 个假单测与 5 个纯打印测试（`R5-L12`）。 | ⚠️ **PARTIAL** | `R5-H22`, `R5-L12` |
| **R2-F01..F04, F06** | ✅ 已修复（`5031ee2`/`bcfe815`） | `recovery.rs` `NOFOLLOW`/I/O 传播、`>=1000` 卷发现、64 KiB 流式零扫描、`checkpoint` 偏移边界均核实通过（`R2-F05` 见 `R5-M25`）。 | ✅ **PASS** | — |

### 1.2 `2026-12-06/07` 近期提交核查（`d83d24d..405843a`）

| 提交链 | 主题 | 核查现实与遗留问题 | 裁决 |
|---|---|---|---|
| **`d83d24d`**（+ `0f0956c`） | ML-KEM-768 迁移至纯 Rust `fips203 0.5` | `pqcrypto-*` 已彻底清除出 `Cargo.toml`/`Cargo.lock`；`EncapsKey`/`DecapsKey` 收窄隔离；`Zeroizing` 与 FIPS 203 §7.2/7.3、NIST ACVP KAT、boundary `q-1/q`、迁移互操作向量完整落地。 | ✅ **PASS** |
| **`6246b7e`** | 引擎混合门限与 `additional_passwords` 零化 | `ArchiveWriterBuilder` 混合门限与去重生效；但 `auth.rs` 读侧未防单凭据复解多槽及重复槽 DoS（`R5-H07`），`GenericArchiveWriterBuilder` 仍存未零化密码（`R5-M28`）。 | ⚠️ **PARTIAL** |
| **`5347e5d`** | CLI 混合门限、木桶告警、`era info` 观测与口令回退 | 主逻辑闭环；但 `repack` 仍继承源空口令且暗降 KDF（`R5-M31`）、解锁源归档两次（`R5-M33`）、`check_threshold_duplicates` 报错顺序错（`R5-M32`）。 | ⚠️ **PARTIAL** |
| **`abe0d66`** | `keygen -t x25519` 强制 `--allow-legacy-x25519` | CLI 顶层校验与旧证告警生效；但 `README.md:372` 静态门禁正则漏掉 `-c`/`-tx25519`/引号（`R5-M30`），根 `AGENTS.md:130` 仍写旧语法（`R5-M38`）。 | ⚠️ **PARTIAL** |
| **`7bf5b72`** | 延后 `StartFresh` 清理并拦截隐式空口令 | `StartFresh` 清理已后置，隐式空口令阻塞准确生效。 | ✅ **PASS** |
| **`0f4a536`** | 修复 `Repack --compact` 冲突、空 env 等 | `cli_clap_debug_assert`、空 `ERA_KEY_PASSPHRASE` 跳过及旧继承告警均已验证到位。 | ✅ **PASS** |
| **`b3ac6c1`** | `VolumePool::create` 后删 `StartFresh` 兄弟卷并复用发现 | 缺 `.era` 后缀时整个 `StartFresh`/`append`/`Resume`/`Abort` 逻辑失效并误截断卷 0（`R5-H12`）；`discover_archive_volumes_sync` 缺少 `O_NONBLOCK` 遇 FIFO 死等（`R5-H11`）；删除兄弟卷吞错（`R5-L10`）。 | ⚠️ **PARTIAL** |
| **`ba0a245`** | 提前校验门限、拒非 UTF-8 env、防未知接收槽 | CLI 早期门限校验落地；但 `Fido2Hmac`/未知槽拦截零测试覆盖，且显式目标重复/缺数参数仍拖到源归档解锁后才报错（`R5-M32`）。 | ⚠️ **PARTIAL** |
| **`405843a` + `post-quantum-*.md`** | 文档澄清与 CI 正则更新 | `README.md:372` 正则仍被 `-c`/`-tx25519`/引号绕过（`R5-M30`）；`post-quantum-security-audit-2026-12-06.md` 仍过时且含 `new_keyed` 假陈述，多份 `AGENTS.md` 存在过期与标签错误（`R5-M38`）。 | ⚠️ **PARTIAL** |

---

## 二、全仓新确认问题与遗留缺陷全量清单（`1 Critical + 22 High + 38 Medium + 14 Low = 75 项`）

### 2.1 Critical（1 项）

#### `R5-C01` [Critical | Security | `R4-H08` FAIL] `plan_index_repairs` 前向偏移平移绕过触发 `IndexManifest` 确定性 XChaCha20-Poly1305 Nonce 复用
- **源码锚点**：`crates/era-engine/src/reader/catalog_repair.rs:413-480, 543-691`；`crates/era-index/src/lib.rs:614-622`；`crates/era-crypto/src/aead_context.rs:49-64, 140-155`
- **事实 vs 推断**：**事实**（全链路源码实证）。
- **威胁模型与攻击路径**：
  - *信任边界*：未认证磁盘卷尾布局（仅无密钥 BLAKE3 保护的 `Footer` 与物理文件大小）vs 修复端持有的 AEAD 密钥流与 Poly1305 一次性 MAC 密钥。
  - *前提条件*：任意含嵌入式 V2.1 索引的已定型多卷归档（`>= 2` 卷），攻击者可修改磁盘上的卷 1 并在受害者运行 `repair_archive` 时观察输出。
  - *代码证据*：`IndexManifest` 固定采用确定性 nonce（`encrypt_with_context_for_type` -> `BLAKE3("ERA-NONCE-V2" || index_nonce_context || index_manifest_id || target_seq)`）。`plan_index_repairs` 右侧仅把 `metadata_end` 锚定在未认证的 `target_reader.size()` 和 `target_footer`（`413-438`），左侧仅检查不等式 `target_index_start >= committed_end`（`564`）与 `>= full_catalog_end`（`636`）。攻击者保留 Vol 1 原 `IndexManifest` 密文 `C1`，在 Catalog 与原 Index 之间插入 `+64` 字节填充、将整个索引/Manifest/BackupHeader/Footer 前移 `+64` 字节并破坏新 `IndexManifest` 1 字节。打开归档时超头与 Manifest AAD 均不包含物理偏移，能顺利打开；`plan_index_repairs` 全部不等式与长度检查全绿，通过 `with_rebased_offsets` 生成含 `+64` 新 `physical_offset` 的新明文 `M2 != M1`，`MetaIndex::commitment_bytes` 因主动置零 `physical_offset` 而通过承诺校验（`era-index/src/lib.rs:617`），随后在 `675-684` 用**完全相同的 `(Key, Nonce)`** 加密 `M2` 输出 `C2`。
  - *影响*：典型 XChaCha20-Poly1305 双明文重放同一 nonce 事故：泄露 `M1 XOR M2` 并可直接代数恢复 Poly1305 一次性密钥 `(r, s)`，继而任意伪造该卷 `IndexManifest` 密文。
- **修复建议与目标提交**：在不破坏 v8.2 线格式的前提下，在 `plan_index_repairs`（`catalog_repair.rs`）中实施自已认证 `committed_end` 起的零未认证间隙链式锚定：① 拒收空 `manifest.volume_committed_ends`（禁止 `:553` 静默跳过校验）；② 计算 `auth_pre_catalog_end`——当且仅当目标卷为**活跃世代 slot-0**（`target_seq == active_start_seq`，涵盖卷轮转后的非 0 序号，见 `write_pipeline.rs:366-396`）且 `target_footer.last_checkpoint_offset() >= committed_end` 时，先对根检查点块执行 AEAD 验真：若为内联检查点要求 `last_checkpoint_offset == committed_end`，若为多块分片检查点则要求解密后信封内 `chunk_locs`（`checkpoint.rs:902-946`）从 `committed_end` 起以 `BlockHeader::SIZE + enc_size` 严格零间隙连续直达 `last_checkpoint_offset`，令 `auth_pre_catalog_end = last_checkpoint_offset + BlockHeader::SIZE + root_enc_len`；其余卷（或周期性检查点 `last_checkpoint_offset < committed_end`）均令 `auth_pre_catalog_end = committed_end`；③ 强制 `target_footer.catalog_offset() == auth_pre_catalog_end` 与 `auth_catalog_span > 0`（无已验真 catalog 副本直接拒修）；④ 将 `:636` 收紧为严格相等 `target_index_start == target_footer.catalog_offset() + auth_catalog_span`（且 `chain_end <= target_index_start`，不再用未认证 `chain_end.max(...)` 放大），配合既有尾部对齐检查消除全部 `+delta` 自由度，确保重加密明文 `M2 == M1` 逐字节一致（零 nonce 复用）；未来 v8.3+ 格式演进再把 `IndexManifest` 升级为随机 nonce 纵深防御。归入 **Commit 11**。
- **TDD Redline**：在 `r4_manifest_and_index_repair_tests.rs` 构造 Vol 1 尾随块全体前移 `+64` 字节并破坏新 `IndexManifest` 的用例，断言 `repair_archive` 返回 `Err(EraError::IntegrityError(_))`（现状通过并返回 `Ok`）。

---

### 2.2 High（22 项）

#### `R5-H01` [High | Security / Memory Safety | `R4-M05` FAIL] `SecureBytes::drop` 先清零 `Vec`（致 `len == 0`）后调用 `unlock_range`，永久泄漏 `mlock` 配额并引发页面复用脱锁失效
- **锚点**：`crates/era-crypto/src/secure_memory.rs:261-271, 356-360, 400-467`（依赖实证 `zeroize-1.8.2/src/lib.rs:551-560`）
- **事实 vs 推断**：**事实**。`SecureBytes::drop` 先调用 `self.data.zeroize()`，而 `zeroize::Zeroize for Vec<u8>` 会执行 `self.clear()` 将 `len` 置 `0`，随后的 `unlock_range(self.data.as_ptr(), 0)` 直接返回空页表并跳过 `PAGE_LOCKS` 递减与 `os_munlock`。后果：① `RLIMIT_MEMLOCK` 配额永久泄漏；② 若堆回收归还 OS 后新 `SecureBuffer` 映射到同一虚拟页，`lock_range` 命中残留 `PAGE_LOCKS` 引用计数而跳过 `os_mlock`，报告 `is_locked == true` 但页未锁在物理内存中可被换出。
- **修复与提交**：在 `self.data.zeroize()` 前缓存 `locked_len` 并对切片清零，或将内部存储替换为保留长度的 `Box<[u8]>`。归入 **Commit 02**。
- **TDD Redline**：在 `secure_memory.rs::tests` 中分配并 `drop` 一个 `SecureBytes`，在 `buf.is_locked()`（或 `check_mlock_available()`）成立时直接通过模块私有 `page_locks().lock()` 断言页对齐地址 `(ptr & !(page_size() - 1))` 的引用计数在 drop 后回落至分配前基线（现状计数永久 +1 不回落）。

#### `R5-H02` [High | Security / Correctness | `R4-H14` FAIL] 写入端滞留 `.era-tmp` 检测未匹配前导点，COW 续写防确定性 Nonce 复用守卫形同虚设
- **锚点**：`crates/era-engine/src/writer.rs:661-677` vs `crates/era-storage/src/local.rs:79-82`、`crates/era-engine/tests/r4_write_checkpoint_recovery_tests.rs:205`
- **事实 vs 推断**：**事实**。`LocalStorageBackend` 产生的真实 COW 暂存文件名为 `.{file_name}.era-tmp.{pid}.{seq}`（含前导 `.`），而 `writer.rs:666-670` 用不带前导点的 `base_str` 直接比对 `vol_prefix`，永远不命中真实暂存文件。中断 COW append 后重试追加将对同一 `(block_id, volume_index)` 复用确定性 `(Key, Nonce)`。
- **修复与提交**：归一化 `vol0_name` 并剥离 `vol_prefix.strip_prefix('.')` 后校验。归入 **Commit 12**。
- **TDD Redline**：创建真实 `.arc.era.era-tmp.99999.0` 与 `.arc.era.001.era-tmp.99999.1`，断言 `append_existing(true)` 返回 `Err(EraError::IntegrityError(_))`（现状返回 `Ok`）。

#### `R5-H03` [High | Correctness / Consistency | `R4-H03` FAIL & `R4-H02` Partial] `RetiredVolumeState::from_existing_retired` 掩盖磁盘脏指针，真实非 EC 多卷无轮转 append 跳过 `Vol 0..N-2` 重写
- **锚点**：`crates/era-volume/src/writer.rs:56-127`、`crates/era-volume/src/volume_pool.rs:555-566, 862-868, 1581-1589`、`crates/era-engine/src/writer.rs:795-817`、`crates/era-volume/tests/append_finalize_atomicity_tests.rs:868`
- **事实 vs 推断**：**事实**。`era-engine` 向非 EC 2 卷归档追加且未轮转新卷时，对退休卷 `Vol 0` 传入 `retained_end = committed_end <= catalog_offset`。`from_existing_retired` 将 `>= retained_end` 的全部指针置 `0`，致 `has_stale_metadata_pointers()` 返回 `false` 且 `clear_backup_footer_gap` 跳过终态检查点，`finalize()` 直接 `continue` 跳过 `Vol 0`，磁盘保留旧 Catalog/Index/Manifest 指针及旧 `data_end_offset`，`verify()` 立刻劣化。
- **修复与提交**：在过滤前根据磁盘原始 `footer` 记录 `on_disk_needs_rewrite: bool`（含 `has_catalog_location`/`has_index`/`has_manifest`/`last_checkpoint_offset != 0`/`data_end_offset != retained_end`/`block_count != block_count`）。归入 **Commit 05**。
- **TDD Redline**：在 `append_finalize_atomicity_tests` 与 `era-engine` 端到端构造 2 卷非 EC 归档无轮转 append 用例，断言 `Vol 0` 重开后旧指针全部清零、`data_end_offset == retained_end` 且 `verify()` 为 `Healthy`。

#### `R5-H04` [High | Concurrency & Consistency | `R4-H01` FAIL] `VolumePool::finalize` Phase 2 先发布新卷再覆盖旧卷致崩溃砖化归档，Phase 1 缺取消守卫与快照 PID 复用撞名
- **锚点**：`crates/era-volume/src/volume_pool.rs:1487-1489, 1533-1629, 1654-1684`、`crates/era-engine/src/reader.rs:250-350, 1500-1509`
- **事实 vs 推断**：**事实**。① Phase 2 先 `rename_replace` 所有 `new_entries`（如 `.001` 新卷）后重命名 `existing_entries`（`Vol 0`），中间崩溃后 `discover_volumes` 发现 `.001` 使 `expected_volume_count = 2` 而 `Vol 0` manifest 仅含 1 项摘要，直接报 `IntegrityError` 砖化；② Phase 1 `std::mem::take` 后局部 `pending_staged` 无 Drop 守卫，未来任务被取消即泄漏 `.era-tmp`；③ Phase 2 `published_new.push` 在 `rename_replace().await?` 之后存在取消竞态；④ `.era-rollback.{pid}.{seq}` 无随机熵与 `AlreadyExists` 重试。
- **修复与提交**：Phase 1 立即启用 Drop 守卫并移交 Phase 2；新卷在重命名前先记入 `published_new`；快照改用 `OsRng` 随机后缀 + 重试；为多卷轮转崩溃窗口提供基于已认证 `Vol 0` manifest/回滚快照的孤儿卷恢复机制或显式崩溃日志，避免归档砖化。归入 **Commit 05**。
- **TDD Redline**：① Phase 1 `Pending` 时 drop `finalize()` 未来，断言零 `.era-tmp` 残留；② 预创建 `.era-rollback.{pid}.0` 后 Phase 2 仍成功；③ 模拟新卷已换名而旧卷未换名状态并验证恢复打开。

#### `R5-H05` [High | Security | `R4-C01` & `R4-M24` Partial] 篡改未认证 Footer（置零元数据指针且设 `block_count=0`/非零检查点，或擦除 EC 双 Footer）迫使 `self.manifest = None`
- **锚点**：`crates/era-engine/src/reader.rs:606-610, 671-705, 1363-1378, 1607-1614, 1928-1941`
- **事实 vs 推断**：**事实**。清零 `manifest/catalog/index` 并置 `block_count = 0` 或 `last_checkpoint_offset != 0`（或损毁 EC 卷双 footer 使 `footer == None`），`load_manifest()` 返回 `Ok(())` 且 `self.manifest = None`，绕过 `verify_active_primary_headers`（允许 `era info` 等读到篡改的 `SuperHeader`），并使 `ensure_embedded_index_recovered()` 以 `expected_commitment = None` 冷扫描接收攻击者注入的索引，绕过 `R4-M24` `[0;32]` 承诺防线。
- **修复与提交**：将 `backup_header_offset >= DATA_REGION_START` 纳入已定型判定；对标准 `open*` 拒绝无已认证 manifest（未定型恢复走显式未定型接口）；`ensure_embedded_index_recovered` 缺乏 manifest 时拒收嵌入式冷扫描索引。归入 **Commit 11**。
- **TDD Redline**：基于 `r4_m24_zero_index_commitment_rejects_injected_index` 归档把 footer 清零并置 `block_count=0`，断言 `ArchiveReader::open` 拒收。

#### `R5-H06` [High | Security / Integrity] `RecoveryManager::truncate_to_checkpoint_with_manifest` 把 `volume_committed_ends` 校验包在 `if footer.has_manifest()` 内导致绕过
- **锚点**：`crates/era-engine/src/recovery.rs:449-484`
- **事实 vs 推断**：**事实**。虽然调用方传入了已认证 `manifest`，但代码在 `if footer.has_manifest()` 内才检查 `data_end < committed_end`；篡改未认证 footer 置零 `manifest_offset` 即可完全绕过截断保护并破坏已提交数据；若 `has_manifest()` 为真而 `BlockHeader` 损坏则静默回退到 `manifest_offset + 16`。
- **修复与提交**：把 `manifest` 校验移出 `if footer.has_manifest()`，当传入 `Some(manifest)` 时强制要求与 `volume_committed_ends` 对齐且损坏 `BlockHeader` 报错返回。归入 **Commit 12**。
- **TDD Redline**：向已定型归档传 `Some(&manifest)`，置零 footer `manifest_offset` 且设 `data_end_offset = 4224` 并重算无密钥 checksum，断言 `truncate_to_checkpoint_with_manifest` 返回 `Err(IntegrityError)`。

#### `R5-H07` [High | Security / Correctness] `Threshold(t)` 解锁未限制单提供方重复解多槽且受未认证重复槽 DoS 影响
- **锚点**：`crates/era-engine/src/auth.rs:215-240`、`crates/era-crypto/src/key_session.rs:484-488`
- **事实 vs 推断**：**事实**。`unlock_header_session` 在 `Threshold(t)` 分支既不检查 `providers.len() >= t`，也不记录 `used_providers: Vec<bool>`。单一口令/密钥对可解锁头部多个同凭据槽位凑齐 `t` 份分片；反之若未认证主超头被复制为 `[slot_0, slot_0, slot_1]`，合法双凭据 `[P0, P1]` 会解出两次 `slot_0` 分片而因重复 `x` 坐标触发 `InvalidKey` 拒服务。
- **修复与提交**：校验 `providers.len() >= t` 并按 `provider_idx` 维护 `used_providers`（每个提供方至多消费一次）且对分片 `x` 坐标去重校验。归入 **Commit 10**。
- **TDD Redline**：构造含两份同口令分片的 `Threshold(2)` 超头，断言单口令解锁失败；构造 `[slot_0, slot_0, slot_1]` 重复槽头，断言 `[P0, P1]` 成功解锁。

#### `R5-H08` [High | Security] `apply_extracted_metadata` 未过滤 `entry.xattrs` 命名空间，可写入 `security.capability` 绕过 setuid 剥离提权
- **锚点**：`crates/era-engine/src/reader.rs:2801-2830`、`crates/era-ingest/src/entry.rs:349`
- **事实 vs 推断**：**事实**。第 `2819` 行显式掩码 `entry.permissions & 0o777` 剥离 setuid/setgid，但第 `2804-2813` 行直接将目录流中未过滤的 `entry.xattrs` 全部传给 `file.set_xattr(key, value)`，含 `security.capability` / `security.selinux` / `trusted.*` / `system.posix_acl_access`。以 `root` 或 `CAP_SETFCAP` 提取不可信归档时可赋予还原文件特权能力。
- **修复与提交**：默认仅还原 `"user."` 命名空间 xattr，跳过并告警 `security.*`/`trusted.*`/`system.*`（如有需求再设显式危险开关）。归入 **Commit 13**。
- **TDD Redline**：还原含 `"user.ok"` 与 `"security.capability"` 的条目，断言只恢复 `"user.ok"` 且不写入或拒绝特权命名空间键。

#### `R5-H09` [High | Security / Concurrency — Race Condition | `R4-M26` Partial] `apply_extracted_metadata` 与 `sync_extracted_directories` 重新按路径打开 `output_dir`，绕过已钉死的 `root_dir_fd`
- **锚点**：`crates/era-engine/src/reader.rs:2553-2584, 2652-2742`
- **事实 vs 推断**：**事实**。块写入期间 `ExtractionContext` 钉死了 `root_dir_fd`，但随后 `apply_extracted_metadata`（`:2663`）与 `sync_extracted_directories`（`:2574`）脱离 `ExtractionContext` 重新对 `output_dir` 执行 `fs::canonicalize` 并重新 `open_root_dir_fd`。提取结束窗口把 `output_dir` 替换为指向受害目录的符号链接即可重定向后续 `chmod` / `set_xattr` / `set_times`。
- **修复与提交**：复用 `ExtractionContext` 已钉死的 `root_dir_fd` 与相对路径清单，严禁提取后再按路径重新解析根目录。归入 **Commit 13**。
- **TDD Redline**：模拟钉死 `root_dir_fd` 后把 `output_dir` 替换为指向含模式 `0o600` 文件的受害目录符号链接，断言受害文件权限不被改为 `0o777`。

#### `R5-H10` [High | Security / DoS | `R4-H04` 旁路] `ArchiveWriter::add_file_with_path` 小文件（`<16 KiB`）路径及 `add_path`/`xattr` 跟随符号链接并在 FIFO 永久阻塞
- **锚点**：`crates/era-engine/src/writer.rs:2018, 2063, 2089-2094, 2105-2124`
- **事实 vs 推断**：**事实**。默认启用的小文件打包对 `<16 KiB` 常规文件（含 `st_size == 0` 的 POSIX FIFO）直接调 `tokio::fs::metadata`、`xattr::list/get(disk_path)` 与无 `O_NOFOLLOW | O_NONBLOCK` 的 `tokio::fs::File::open(disk_path)`，使提取阶段可被本地竞态符号链接泄露 `<16 KiB` 敏感文件或被 FIFO 永久卡死。
- **修复与提交**：在 `spawn_blocking` 中统一以 `O_NOFOLLOW | O_NONBLOCK` 打开一次句柄、校验 `file.metadata()?.is_file()` 并通过句柄 `FileExt` 读取扩展属性与内容。归入 **Commit 12**。
- **TDD Redline**：传入 `<16 KiB` 敏感文件符号链接与 `mkfifo` 管道，断言 `add_file` / `add_path` 在 `<1s` 内明确报错且不泄漏数据。

#### `R5-H11` [High | Security / DoS | `R4-M35`/`b3ac6c1` 缺口] `CheckpointManager::open_regular_file_no_follow` 漏加 `OFlags::NONBLOCK`，遇 FIFO 永久挂死
- **锚点**：`crates/era-engine/src/checkpoint.rs:262-302, 365, 378`、`crates/era-engine/src/writer.rs:932, 1065, 3214`、`crates/era-engine/src/recovery.rs:128, 202, 625`
- **事实 vs 推断**：**事实**。`open_regular_file_no_follow` 使用 `OFlags::NOFOLLOW | OFlags::CLOEXEC` 却缺少 `OFlags::NONBLOCK`，且 `discover_archive_volumes_sync` 对 `archive.era` 及兄弟卷直接打开，遇到攻击者或异常残留的 FIFO 会在 `open(2)` 系统调用永远堵塞在 `is_file()` 检查之前。
- **修复与提交**：加上 `OFlags::NONBLOCK` 对齐 `era-storage` 与 `era-ingest`。归入 **Commit 12**。
- **TDD Redline**：将 `arc.era.001` 设为 FIFO，断言 `CheckpointManager::exists` 与 `StartFresh` 在 `<1s` 内返回。

#### `R5-H12` [High | Correctness / Data Loss | `b3ac6c1` 及多模式缺陷] 传无 `.era` 后缀路径时 `append`/`Abort`/`Resume`/`StartFresh` 全线失效并静默破坏原卷 0
- **锚点**：`crates/era-engine/src/writer.rs:573-574, 654-688, 906-910, 930-933, 964, 1060-1066, 1571-1582`、`crates/era-engine/src/checkpoint.rs:361-389`
- **事实 vs 推断**：**事实**。`VolumePool::create` 会自动将 `"dir/backup"` 规范化为 `"dir/backup.era"`，但 `writer.rs:573` 对原始 `self.output_path` 调 `try_exists`、`:964` 对比 `ckpt_vol_path != self.output_path`、`discover_archive_volumes_sync` 直接打开无 `.era` 路径，导致相同无后缀路径再次以 `.append_existing(true)`、`Abort` 或 `Resume` 打开时被误判为不存在并直接覆盖截断 `backup.era`，`StartFresh` 也遗漏清理旧兄弟卷。
- **修复与提交**：在 `build()` 顶部与 `discover_archive_volumes_sync` 顶部统一通过 `era_volume::volume_path(..., 0)` 解析 `vol0_path`。归入 **Commit 12**。
- **TDD Redline**：用 `dir.join("stem_no_ext")` 创建 2 卷归档，随后断言 `.append_existing(true)`、`RecoveryStrategy::Abort` 与 `StartFresh` 均正确识别 `stem_no_ext.era` 并清理 `.001`。

#### `R5-H13` [High | Correctness / Data Loss | `R4-M17` 回归] `StagingPool::push` 在接近 `MAX_STAGING_TARGET_SIZE` 时静默丢弃数据块并吐出空 `PackedBlock`
- **锚点**：`crates/era-packing/src/staging_pool.rs:55-72, 125, 178-189, 260-266`
- **事实 vs 推断**：**事实**。当 `target_size > MAX_STAGING_TARGET_SIZE - 68` 且块长度落入 `[256 MiB - 67, target_size - 1]` 时，跳过 `pack_single`（`:182`），所有槽均不满足含 68B 索引头的 `bin_fits`，驱逐最满槽位后 `:264-266` 判断 `!bin_fits` 直接 `return Some(flushed_block)`（空池时 `flushed_block` 为空），新块被永久丢弃。
- **修复与提交**：在 `:182` 前判断 `chunk_size + single_chunk_overhead > MAX_STAGING_TARGET_SIZE` 时直接 `pack_single`。归入 **Commit 07**。
- **TDD Redline**：`StagingPool::new(2, MAX_STAGING_TARGET_SIZE)` 推入 `100B` 与 `MAX_STAGING_TARGET_SIZE - 32` 两块并 flush，断言总计完整取回两块且无空块。

#### `R5-H14` [High | Correctness / Security] 单卷 EC 修复缺少 `volume_committed_ends[0]` 钳位与分片循环 `erasure_data_end` 上限校验，可静默覆写 Catalog/Manifest/BackupHeader
- **锚点**：`crates/era-engine/src/repair.rs:1149, 1199-1413, 1500-1509`
- **事实 vs 推断**：**事实**。单卷 EC 修复既未把 `erasure_data_end` 钳位到 `manifest.volume_committed_ends[0]`，又在 `Some(shard_header)` 分支（`:1367`，而任意 8 字节均可解析为 `ShardHeader`）无条件记录 `shard_offsets[shard_idx] = Some(shard_header_offset)` 并越过 `erasure_data_end` 读/修分片，随后 `apply_repairs` 用 RS 奇偶校验证实数据后静默覆写 Catalog/Index/Manifest/BackupHeader 并返回 `Healthy`。
- **修复与提交**：钳位 `erasure_data_end` 至 `volume_committed_ends[0]` 并在 `Some` 分支与 `None` 分支统一要求 `payload_end <= erasure_data_end` 后方可读荷载或登记修复偏移。归入 **Commit 14**。
- **TDD Redline**：构造单卷 2+1 EC 归档使奇偶分片 2 偏移跨越 `erasure_data_end` 进入 Catalog，断言 `repair_archive` 不会安排覆盖 Catalog 的 `ShardRepair`。

#### `R5-H15` [High | Correctness / Fault Tolerance | `R4-M10` Partial] `VolumeReader::read_erasure_shards` 把全零损坏 `ShardHeader` 视为 `0` 字节合法分片导致 `stride = 0` 条带错位
- **锚点**：`crates/era-volume/src/reader.rs:382-434`、`crates/era-common/src/types/block.rs:443-458`
- **事实 vs 推断**：**事实**。8 字节全零头 `[0u8; 8]` 解析为 `length = 0, crc = 0`，因 `crc32(&[]) == 0`，`header.verify(&[])` 恒为 `true`，记录 `Some(empty)` 且 `stride = 0`，下一分片落在原分片内部造成全条带错位与 RS 解码彻底失败。
- **修复与提交**：在 `read_erasure_shards` 拒绝 `header.length == 0`（并校 `erasure_info.validate()?`），视作损坏分片并按 `erasure_info.shard_size` 步进。归入 **Commit 06**。
- **TDD Redline**：清零 4+2 EC 归档分片 0 的 8 字节头，断言 `read_erasure_shards` 返回 `shards[0].1.is_none()` 且其余分片正常对齐读出。

#### `R5-H16` [High | Security / Correctness] `verify()` 对双 Footer 均遭擦除的 EC 卷、部分活卷剥离指针或 2 卷非 EC 卷误判退休仍返回 `Healthy`
- **锚点**：`crates/era-engine/src/reader.rs:1364, 1579-1595, 3117-3144, 3264-3349, 3366-3430`、`crates/era-engine/src/repair.rs:458`
- **事实 vs 推断**：**事实**。在已定型归档中，任一卷 `reader.footer().is_none()` 在 `load_manifest`、`verify_redundant_footers`、`verify_backup_headers`、`verify_embedded_indices` 及 `damaged_primary_catalogs` 中全被 `continue` 跳过，且 `plan_volume_footer_repairs` 也跳过修复；活跃多卷归档中仅剥离部分卷的 `catalog`/`index`/`backup_header` 指针同理被忽略；2 卷非 EC 归档中剥离 `Vol 0` 全部指针并令 `data_end_offset == committed_ends[0]` 亦被误判退休卷而报 `Healthy`。
- **修复与提交**：当 `self.manifest.is_some()` 时，任何卷缺 footer 或活卷世代缺应有元数据指针一律计入 `Degraded` 告警与修复计划，核对非 EC 退休卷不可同时携带非零旧状态。归入 **Commit 11**。
- **TDD Redline**：擦除 2+1 EC 3 卷归档中卷 1 的双份 footer，断言 `verify()` 返回 `Degraded` 且 `needs_repair() == true`。

#### `R5-H17` [High | Security / Availability | `R4-M22` Partial] `BloomFilterData::to_bloom` 缺少 0-bit 位图与 `k_num` 上限校验，45B 引发除零 Panic、46B 引发 40s+ CPU 僵死 DoS
- **锚点**：`crates/era-index/src/bloom_serde.rs:95-99`（依赖源码 `bloomfilter-3.0.1/src/{bitmap.rs:82-103, lib.rs:157, 312}`）
- **事实 vs 推断**：**事实**。`bloomfilter` 仅判 `k_num == 0` 与长度相等，对 45 字节 `[1, len=0, k=1, seed]` 放行并在首次查询 `hash % 0` 直接 panic；对 46 字节 `[1, len=1, k=u32::MAX, seed, 0xFF]` 每次查询执行 42.9 亿次空转。
- **修复与提交**：在 `to_bloom` 中要求 `bloom.len() > 0` 且 `1 <= bloom.number_of_hash_functions() <= MAX_BLOOM_K_NUM`（如 `64`）。归入 **Commit 09**。
- **TDD Redline**：构造上述 45B 与 46B `BloomFilterData`，断言 `to_bloom()` / `deserialize_bloom()` 直接返回 `Err(EraError::IndexError(_))`。

#### `R5-H18` [High | Performance / DoS — Provable Regression | `R4-H07` 回归] `recover_pages_via_scan` 在尝试提示前对全部剩余键构造 `Vec::contains`，形成 `Θ(N³)` 自旋死锁
- **锚点**：`crates/era-index/src/reader.rs:1051-1082`
- **事实 vs 推断**：**事实 — 可证明回归**。第 `1077-1081` 行对每个扫描页面先遍历 `worker_map.keys()`（余下 `M` 个）并调线性 `Vec::contains` 去重，在 `MAX_META_PAGES = 10_000` 正常有序场景也执行 `~1.67×10¹¹` 次比较并冲破 30s 冷恢复超时。
- **修复与提交**：`O(1)` 优先尝试 1–2 个位置提示 ID，仅当均未命中时惰性遍历 `worker_map.keys()` 跳过已试提示 ID；`meta_page_bounds` 用 `Arc` 共享避免每 32 页克隆 720 KiB。归入 **Commit 09**。
- **TDD Redline**：实测恢复 `N = 2000` 个元数据命名空间索引页耗时 `< 500ms`（且涵盖前序过时 epoch `IndexPage` 干扰场景）。

#### `R5-H19` [High | Performance / Security DoS — Provable Regression] `VolumeReader::scan_for_typed_blocks` 每字节错配尝试无魔数 `ShardHeader` 引发 1/256 概率 8 MiB 读放大及全零重置绕过
- **锚点**：`crates/era-volume/src/reader.rs:573-582, 629-654`
- **事实 vs 推断**：**事实 — 可证明回归**。任意 8 字节皆可解析为 `ShardHeader`，随机数据有 `1/256` 概率满足 `len <= 16 MiB`（均值 `8 MiB`），在 64 KiB 1 字节步进窗口内引发 ~256 次 ~8 MiB 磁盘读/分配/CRC32（~2 GiB，1 GiB 损坏卷可达 ~2 TB）；全零 8 字节 `[0; 8]` 通过 `crc32(&[])==0` 并将 `consecutive_misses` 归零绕过步进熔断；`:573-582` 误匹配 2 字节头直接 `+ 16` 跳步可能漏扫邻近有效索引块。
- **修复与提交**：拒收 `shard_len == 0` 分片；`consecutive_misses > 0` 或非 EC 卷禁止盲扫无魔数 `ShardHeader` 并采用大块滑动缓冲减少 `spawn_blocking` 调用次数；`:573-582` 回退常规 miss 步进。归入 **Commit 06**。
- **TDD Redline**：2 MiB 随机字节卷包读字节计数包装器断言总读字节数受线性上限约束（`<< 4×`）；256 KiB 全零卷步进熔断不回零；紧随 2 字节假头的 `IndexManifest` 成功被检出。

#### `R5-H20` [High | Correctness | `R4-M20` 回归] `DirectoryScanner::should_include` 拼接 `"./"` 导致 `".*"` 通配符误吞 100% 正常文件，且非 UTF-8 文件名绕过黑名单
- **锚点**：`crates/era-ingest/src/reader.rs:128-146`（依赖源码 `glob-0.3.3/src/lib.rs:766-775`）
- **事实 vs 推断**：**事实**。`dotted = "./" + rel_path` 使全部路径均以 `.` 开头，导致 `exclude_patterns: [".*"]` 排除 100% 文件、 `include_patterns: [".*"]` 包含 100% 文件；同时 `path.to_str()` 对非 UTF-8 文件名返回 `None`，静默绕过全部 `exclude_globs`。
- **修复与提交**：撤除 `"./"` 前缀，通过前导 `"**/"` 展开变体或 `globset` 兼容根级文件匹配，对非 UTF-8 路径拒绝或走字节安全匹配而不可静默放行。归入 **Commit 08**。
- **TDD Redline**：在含 `README.md` 与 `.hidden` 目录上 `exclude_patterns: [".*"]` 保留 `README.md` 仅排 `.hidden`；非 UTF-8 `secret\x80.log` 不绕过 `["*.log"]`。

#### `R5-H21` [High | Concurrency — Async Blocking | `R4-H17` FAIL] `WritePipeline::precheck_durable_checkpoint_space` 在 Tokio 异步工作线程同步压缩检查点（且双重压缩）
- **锚点**：`crates/era-engine/src/write_pipeline.rs:358-364`、`crates/era-engine/src/checkpoint.rs:529-531, 760-776`、`crates/era-engine/src/writer.rs:2592, 2623`
- **事实 vs 推断**：**事实**。每次 `commit_checkpoint()` 与 `finalize()` 先调用 `precheck_durable_checkpoint_space` -> `mgr.serialized_disk_size()` -> 同步在 Tokio 工作线程执行 `rkyv::to_bytes` + `zstd::stream::encode_all`（最高 256 MiB），随后丢弃结果并在下一行于 `spawn_blocking` 中再压一遍。
- **修复与提交**：改为异步 `encode_checkpoint_envelope_async` 返回预编码结构体 `EncodedCheckpoint`，先供预检获取精确字节数再直接复用写入，消除异步阻塞与重复压缩。归入 **Commit 15**。
- **TDD Redline**：在单线程 Tokio 运行时并发心跳任务下执行 ~50k 分块归档 `commit_checkpoint()`，断言心跳最大延迟 `< 100ms`。

#### `R5-H22` [High | Correctness / Test Quality] `era-cli`/`era-engine`/`era-index` 仍有 11+ 处吞错/零断言测试逃过 `hygiene_guards_test` 白名单门禁
- **锚点**：`bins/era-cli/tests/cli_boundary_tests.rs:33-65, 509-564`；`crates/era-engine/tests/{matrix_distribution_tests.rs:323-419,488-587, competitor_vulnerability_audit.rs:396-413, checkpoint_block_id_test.rs:134-169, hygiene_guards_test.rs:24-121,834-855}`；`crates/era-index/tests/{index_persistence_audit.rs:1061-1074, adversarial_audit_v2.rs:165-195, v6.rs:1013-1047, v7.rs:285-330,705-738,929-960,1084-1166, v8.rs:587-683, v9.rs:381-502,964-987}`
- **事实 vs 推断**：**事实**。`matrix_distribution_tests` 在 2 卷缺失容错与修复测试中用 `Err(e) => println!(...)` 吞掉打开、修复与提取的全部错误；`cli_boundary_tests` 两项测试落入 `else { eprintln!(...); }` 零断言绿灯通过（`test_threshold_mode_via_config_file` 写 `[access]` TOML 每次必触发 `deny_unknown_fields` 失败）；`era-index` 存在 8+ 仅打印无断言性能/并发测试及不真实的 `test_insert_after_finalize_rejected` 注释。根因是 `hygiene_guards_test` 仅对硬编码 24 项的 `AUDITED_TESTS` 校验 `FailureChannel`。
- **修复与提交**：将全部吞错/空测改写为真实严格断言（性能类移入 criterion 基准或加正确性断言），并将 `hygiene_guards_test::audited_tests_have_a_failure_channel` 泛化为全仓 `crates/*/tests/` 与 `bins/*/tests/` 全扫描门禁。归入 **Commit 18**（须先于 `Commit 19` 结构重构，防止 `33` 处 `include_str!("../src/writer.rs")` 测试在拆分前阻断中间提交）。
- **TDD Redline**：泛化 `hygiene_guards_test` 后现状即扫出全部零断言测试而红。

---

### 2.3 Medium（38 项）

| ID | 类别 | 源码锚点 | 实证问题摘要与风险场景 | 根因修复与 TDD 方向 | 目标提交 |
|---|---|---|---|---|---|
| **R5-M01** | Security | `Cargo.toml:47`、`crates/era-crypto/{Cargo.toml:12, src/kdf.rs:116-136}` | `argon2` 未启 `"zeroize"` 特性，`initial_hash` 与 `blockhash_bytes` 未清零；`hash_password_into` 内部 64–256 MiB `blocks` 内存矩阵永不清零。 | 根 `Cargo.toml` 启用 `argon2 = { version = "0.5", features = ["zeroize"] }`，改用 `Zeroizing<Vec<Block>>` + `hash_password_into_with_memory`。TDD：编译期 `assert_zeroize::<argon2::Block>()`。 | **Commit 02** |
| **R5-M02** | Security / Spec | `Cargo.toml:94`、`crates/era-crypto/{Cargo.toml:32, src/key_session.rs:433-508}`、`crates/era-engine/Cargo.toml:53`（`sharks-0.5.0/src/{math.rs:35-46, field.rs:92-121}`） | `sharks 0.5.0` 仅从 `1..=255` 采样系数（`2-of-N` 门限分片任一字节恒不等于 MK 字节，打破信息论无条件保密），使用非常时间查表，且拖入 `hashbrown 0.9.1`/`ahash 0.4.8`；`era-engine/Cargo.toml:53` 还残留未使用的 `[dev-dependencies]` 条目。 | 用 ~80 行同多项式 `0x11d` 常时间俄式农夫乘法 GF(256) Shamir 替换 `sharks`，`OsRng` 全域 `0..=255` 采样并保持 33B 线格式兼容，同步从根 `Cargo.toml`、`era-crypto/Cargo.toml` 与 `era-engine/Cargo.toml` 移除 `sharks` 并更新相关审计测试注释。TDD：统计验证 `2-of-2` 全零密钥出现 `0` 字节分片 + 黄金向量互操作。 | **Commit 03** |
| **R5-M03** | Correctness / Spec | `crates/era-common/src/config.rs:19-24, 159-199` vs `era-ingest/src/chunker/config.rs:123-141` | `ChunkingConfig::validate` 允许 `[1 .. 1 GiB]`，与 `fastcdc v2020` / `ChunkerConfig`（`min:64..1M, avg:256..4M, max:1024..16M`）相差 64 倍，导致头校验通过但创建/追加延后失败。 | 将 `era-common` `ChunkingConfig` 上下界与 `fastcdc::v2020` 严格对齐。TDD：`min_size=1` 与 `max_size=32 MiB` 在 `ArchiveConfig::validate` / `try_from` 即报错。 | **Commit 01** |
| **R5-M04** | Correctness / Security | `crates/era-common/src/types/block.rs:56-111, 181-236` | `BlockLocation` 注释声称“无需运行时 `.validate()`”，却暴露 `pub` `ShardLayout::Erasure` 字段并派生 `serde`/`rkyv` 无校验反序列化。 | 新增 `BlockLocation::validate()` 并在构造与 `TryFrom<proto>` 复用，删除误导注释。TDD：反序列化 `data_shards=0` JSON 测 `validate().is_err()`。 | **Commit 01** |
| **R5-M05** | Concurrency (`R4-M08` Partial) | `crates/era-storage/src/local.rs:368-406`、`traits.rs:125-156` | `snapshot_for_rollback` 跨设备拷贝直用 `create_exclusive(dst)` 无 `StagedCleanupGuard` 亦非先暂存后重命名，取消/崩溃直留残片；`traits.rs:141` 空读即静默截断返回 `Ok`。 | 改为先拷贝至带 `StagedCleanupGuard` 临时文件并 `sync_all` 再 `hard_link`+删临时文件；`traits.rs` 空读且未达 `total` 报 `UnexpectedEof`。TDD：取消模拟零残片、短读报错。 | **Commit 04** |
| **R5-M06** | Correctness / Spec (`R4-M16` Partial) | `crates/era-codec/src/compression.rs:8, 73-75, 254-300`、`docs/issue-list-2026-12-04.md:67` | 前序台账虚报 LZ4 上限 `16 MiB`（实为 `256 MiB`）；且 `validate_lz4_block_len` 未校末序列低 4 位 `== 0` 使 `declared_size == 0` 跳过 `lz4_flex` 接收畸形负载 `[0,0,0,0,0x0F]`（注：`lz4_flex::compress_prepend_size(b"")` 合法输出为 5 字节 `[0,0,0,0,0x00]`）。 | 末步要求 `(token & 0x0F) == 0`，`declared_size == 0` 保留 `[0,0,0,0]` 与 `[0,0,0,0,0x00]` 合法往返，对其余非空载荷转交 `lz4_flex::block::decompress_into` 拒收；纠偏台账实际 256 MiB 上限。TDD：断言 `[0,0,0,0,0x0F]` 与 `[0,0,0,0,0x00,0x00]` 均被拒且 `compress(b"")` 往返绿。 | **Commit 04** |
| **R5-M07** | Concurrency (`R4-M14` Partial) | `crates/era-volume/src/volume_pool.rs:624-628, 694-705` | `rotate_volumes` 先 `mem::replace(&mut self.writers, new_writers)` 后 `await close_for_later_finalize()?`，中途失败/取消会丢弃未退休 writer 并留不连续卷号，违背其 docstring 承诺。 | 先原子收集全部待关闭/新创建句柄并在不可失败提交步骤前保证状态或完整回滚。TDD：第 2 卷 `close` 注入错误验证旧 writer 状态不被破坏或静默丢失。 | **Commit 05** |
| **R5-M08** | Correctness / Symmetry | `crates/era-volume/src/writer.rs:497-505, 676-753` | `commit_checkpoint` 允许 `0 < offset < DATA_REGION_START` 或 `offset == position` 写出读端必拒的 footer；固定大小分支设置 `backup_header_offset` 却未写入备份超头。 | 对齐 `Footer::from_bytes` 检查上下界，固定大小分支先写备份超头再落盘 footer。TDD：`commit_checkpoint(100)` 与 `commit_checkpoint(current_size())` 拒收；损坏主头可由备份恢复。 | **Commit 06** |
| **R5-M09** | Security / TOCTOU | `crates/era-ingest/src/reader.rs:149-236` | `extract_unix_metadata_pinned` 独立再 stat 一次未比对 `from_path` 的 `(dev, ino)`、对常规文件未验 `fmeta.is_file()`、非 Linux Unix 走裸路径 `getfacl`。 | 合并一次 stat/打开流程，校验 `(dev, ino)` 与 `fmeta.is_file()`，非 Linux 改用 fd ACL API。TDD：注入非普通文件或跨 stat 替换 inode 验证跳过/拒绝。 | **Commit 08** |
| **R5-M10** | Correctness / Security | `crates/era-packing/src/packed_chunk.rs:315-334` | `PackedChunk::deserialize` 允许全部 65,536 个条目指向同一 `[0..256MiB]` 区间，构成 65,536× 重叠放大（16 TiB）。 | 校验条目严格连续不重叠（`entry.offset == expected_offset` 且末尾恰等于 `total_data_size`）。TDD：两条目均指 `offset=0, size=5` 时拒收。 | **Commit 07** |
| **R5-M11** | Security / Correctness | `crates/era-ingest/src/entry.rs:173-212` | `FileEntry::from_path` 使用纯词法 `path.strip_prefix(relative_to)`，允许 `/root/../etc/passwd` 产生越界条目 `../etc/passwd`。 | 拒绝含 `ParentDir`/`RootDir`/`Prefix` 组件的相对路径。TDD：`sub/../secret.txt` 相对于 `sub` 返回 `Err(InvalidInput)`。 | **Commit 08** |
| **R5-M12** | Correctness | `crates/era-ingest/src/entry.rs:309-332`、`reader.rs:209` | `to_string_lossy()` 把不同非 UTF-8 文件名（`a\x80` 与 `a\x81`）坍缩为同名路径导致静默覆盖丢数据。 | `TryFrom<&FileEntry>` 显式拒收非 UTF-8（或在 proto 中增设原始字节字段保真）。TDD：双非 UTF-8 字节文件名不再坍缩碰撞。 | **Commit 08** |
| **R5-M13** | Correctness | `crates/era-index/src/reader.rs:1026-1037` | `recover_pages_via_scan` 在 `read_typed_block(loc)?` 遇单个过时/损坏 `IndexPage` 即中止全部恢复（未像 `:640-649` 跳过继续）。 | `match` 记录告警并 `continue`，由末尾完整性汇总决定成功与否。TDD：前置损坏旧 `IndexPage` 块时仍成功恢复有效索引。 | **Commit 09** |
| **R5-M14** | Correctness / DoS | `crates/era-ingest/src/reader.rs:356-365, 391-405` | `read_file_chunked_stream` 依据 open 时 `file_len <= limit` 决定走 `read_to_end` 且无上限，并发追加增长至数百 MiB 会撑爆单块及内存。 | 小文件快路径限定 `take(limit + 1)`；超出即无缝切回 `StreamingChunker`。TDD：流写入超 `max_size` 数据时分片大小严格不超过 `max_size`。 | **Commit 08** |
| **R5-M15** | Concurrency | `era-index/src/{builder.rs:358-562, reader.rs:558-575,866-915}`；`era-engine/src/{write_pipeline.rs:109,128,208,236, writer.rs:1956,1979,2030-2033,2089-2094,2257,2543,2563,2944-2956,5077,5131, checkpoint.rs:908,953,1333,1442,1493}` | 索引全页 Redb/Bloom/HKDF/AEAD 及写管线多 MiB Zstd/RS/BLAKE3、`canonicalize`/`xattr` 与检查点大块加解密直接在 Tokio 异步工作线程同步阻塞。 | 统一将多页索引读写、管线 CPU/RS/AEAD 批处理及检查点/目录树同步调用卸载至 `spawn_blocking`。TDD：单线程运行时心跳测试监控 16 MiB Zstd+EC 归档过程。 | **Commit 15** |
| **R5-M16** | Correctness (`R4-M29` FAIL) | `era-engine/src/{reader.rs:179-183,830-839,1481-1509,3239-3245, repair.rs:976-981}` | 采纳备份超头后不刷新 `compression_*` 与 `missing_volume_indices`；`load_manifest:1502` 在采纳前即校验 `digests.len()` 致提前失败；卷 0 缺失跳过刷新；`repair.rs:976` 在采纳前分流单/多卷。 | `refresh_cached_header_fields` 全字段刷新，先按备份头恢复再查摘要长度，且 `repair.rs` 基于已认证状态分派单/多卷。TDD：损坏卷 0 主头压缩算法/卷数后仍能成功验真/提取/修复。 | **Commit 14** |
| **R5-M17** | Correctness | `crates/era-engine/src/repair.rs:1200, 1367, 1503-1508, 1736-1790, 2223, 2327, 2334, 2459-2467` | 单卷与矩阵 EC 修复均跳过了受损的 `stripe_lengths` 前缀写回磁盘却报 `Healthy`，若 2+1 归档再坏另一分片将因前缀无法共识而永久不可恢复。 | 在 `ShardRepair` 包含标准 `stripe_lengths` 前缀并修复任何与权威前缀不符的磁盘字节。TDD：破坏 2+1 EC 分片 0 前缀并修复后，再破坏分片 1 验证仍可修复。 | **Commit 14** |
| **R5-M18** | Correctness | `crates/era-engine/src/repair.rs:2128-2165` | 矩阵 EC 预扫描未拒绝 `shard_header.length == 0` 全零分片而纳入 `prefix_copies` 投票，在 2+2 EC 丢失 2 卷时与有效前缀打平致无法修复。 | 复用 `erasure_scan::probe_prefix_step` 或显式拒绝 `length == 0` 写入 `prefix_copies`。TDD：2+2 EC 4 卷中前 2 卷条带 0 置零，断言修复全绿恢复。 | **Commit 14** |
| **R5-M19** | Correctness / Availability (`R4-H12` Partial) | `crates/era-engine/src/block_iter.rs:136-157, 443-481, 543-577, 1208-1287, 1565-1572` | `ErasureBlockIterator` 在 `parity >= 1` 时遇卷 0 错误仍循环重读 `data_ends[0]` 或越界读；`check_commit_or_end!` 缺条目无限返回 `Err`；`SessionErasureBlockIterator::new(0,0)` 未拦截。 | 入口调用 `ErasureConfig::new`；错误路径置所有偏移至终止边界或切换健康卷；宏返回错误前推至终态。TDD：2+1 卷 0 注错测 `ErasureBlockIterator` 终止；`check_commit_or_end!` 两次调用终止。 | **Commit 14** |
| **R5-M20** | Correctness / Security | `crates/era-engine/src/chunk_processor.rs:791-991, 1893-1917` | `extract_all` 从不核验分块载荷与 `BlockChunkIndex` 中的 BLAKE3 哈希；`VerificationContext` 判哈希失配后仍落入 `record_verified_chunk` 把坏文件记为已校验。 | 在提取路径强校验 `era_crypto::hash(&data) == hash`；`VerificationContext` 失配后 `continue`。TDD：构造载荷与 chunk hash 不匹配的合法 AEAD 块，断言提取报 `IntegrityError`、校验 `files_verified == 0`。 | **Commit 13** |
| **R5-M21** | Concurrency (`R4-M28` Partial) | `crates/era-engine/src/chunk_processor.rs:243-274, 1008-1044` | `Drop for ExtractionContext` 未清理 `created_output_paths`，异步取消/任务崩溃后残余新建半成品文件。 | 成功提交时清空 `created_output_paths`，`Drop` 合并卸载清理剩余未提交新文件。TDD：创建部分新文件后直接 `drop(ctx)` 断言目标文件被删。 | **Commit 13** |
| **R5-M22** | Security / Correctness | `crates/era-engine/src/reader.rs:1511-1536` | `load_manifest()` 静默忽略同 `finalize_sequence` 的分叉冲突 manifest，且不把旧 `finalize_sequence` 兄弟卷记入 `damaged_manifest_sequences`。 | 遇同 `finalize_sequence` 且内容不等时立即返 `IntegrityError`；旧序副本全部标记损坏待修。TDD：卷 0/卷 1 放同序分叉 manifest 断言拒绝；旧序副本断言 `verify()` 报 `Degraded`。 | **Commit 11** |
| **R5-M23** | Correctness | `crates/era-engine/src/repair.rs:485-507` | 当已定型卷尾追加垃圾字节致主 footer 无效而 4096 处备份 footer 有效时，`plan_volume_footer_repairs` 返回空计划，`verify()` 报 `Degraded` 而 `repair_archive` 永远修不好。 | `(None, Some(backup))` 分支与 `(None, None)` 对齐支持在标准偏移重写主 footer 并截断尾垃圾。TDD：已定型卷尾追加 64B 垃圾后验证修复 `footers_repaired == 1` 且复验 `Healthy`。 | **Commit 14** |
| **R5-M24** | Security / Availability | `crates/era-engine/src/auth.rs:196-240` | `unlock_header_session` 用 `if let Ok(Some)` 吞掉 `CorruptedHeader`/`Deserialization` 掩盖结构错误，且未认证头最多 256 个 1 GiB Argon2id 槽引发 `slots × providers` 阻塞放大（门限也不提前退出）。 | 立即传播结构/反序列化错误；限制单次解锁最大 KDF 总成本预算；门限收齐 `t` 份去重分片后提前退出。TDD：超大 `kdf_memory_cost` 槽位调用 `unlock_header_session` 应返 `CorruptedHeader` 而非 `InvalidKey`。 | **Commit 10** |
| **R5-M25** | Correctness (`R4-H18` / `R2-F05` Gap) | `crates/era-engine/src/staged_output.rs:183-237, 320-329` | 公共 API `commit_staged_archive_volumes` 未规范化传入 `preexisting_targets` 父目录，外部传 `./arc.era` 时会被误当作残余旧卷在提交末尾删除；尾清理报错还跳过 `sync_parent_dir`。 | 对 `preexisting_targets` 全部规范化父目录后入集，且在删尾卷前先 `sync_parent_dir`。TDD：传相对/符号链接父目录路径验证刚提交的卷 0 未被误删。 | **Commit 16** |
| **R5-M26** | Correctness / Concurrency (`R4-M37` FAIL) | `crates/era-engine/src/chunk_index.rs:329-433` | `RedbChunkIndex` 在可失败 `put_with()?` 前移除墓碑导致失败复活；删除后二次 `put` 未更新 `overrides` 致 `get()` 读回第一次旧值；多锁竞态使 `total_entries` 漂移；与 `IndexBuilder` 脱节。 | 序列化状态迁移并仅在 `put_with` 成功后更新墓碑/`overrides`，二次 `put` 同步覆盖/删除 `overrides`。TDD：`put(loc1)->delete->put(loc2)->put(loc3)` 断言 `get == loc3`；失败 `put` 后不复活 `loc1`。 | **Commit 15** |
| **R5-M27** | Correctness | `crates/era-engine/src/writer.rs:583-584, 662` | 仅传裸相对文件名 `"archive.era"` 时 `parent()` 返回 `Some("")`，`tokio::fs::read_dir("")` 在 append 模式必报 `ENOENT`。 | 改用 `CheckpointManager::parent_dir_or_dot(&self.output_path)`。TDD：以裸文件名 `"bare.era"` 调用 `append_existing(true)` 成功。 | **Commit 12** |
| **R5-M28** | Security / Correctness (`R4-M34` Gap) | `crates/era-engine/src/writer.rs:4775-4935` | `GenericArchiveWriterBuilder` 持有未零化 `Option<String>` 密码，跳过 `validate_builder_password` 容忍全空格密码，且未拦截除 `Threshold` 外未知 `AccessPolicy`。 | 改 `Option<Zeroizing<String>>`、强制调 `validate_builder_password` 并白名单放行 `None \| Some(AnyOfN)`。TDD：传全空格密码调 `GenericArchiveWriterBuilder::build()` 报 `InvalidConfig`。 | **Commit 12** |
| **R5-M29** | Correctness (`R4-H20` Edge) | `crates/era-engine/src/repack.rs:239-250, 313-555` | 源归档含无属主读权限文件（如 `0o200`）时 `repack` 提取赋权后重新扫描必遇 `EACCES`；多口令/私钥便捷封装缺失 `RepackOptions` 与 `max_output_bytes` 防护。 | 增加提取时不降属主读权限（仅写端保留原始权限）模式并补齐 `_with_options` 封装。TDD：归档 `0o200` 文件后非 root 调用 `repack` 成功且保留原权限 `0o200`。 | **Commit 16** |
| **R5-M30** | Security / Spec | `README.md:372` vs `bins/era-cli/src/main.rs:94-95, 517-518` | 已文档化的 PQ CI 静态门禁正则可被 `-c`、`-c=`、`-cpub.pem`、`-tx25519`、`-t "x25519"`、`--key-type='x25519'` 全部 6 种合法 clap 语法绕过。 | 更新 `README.md:372` 正则全面覆盖短参数/粘贴参数/引号并考虑撤除 `Create` 的短旗标 `-c`。TDD：在 `hygiene_guards_test` 抽取文档正则自动化核验全部绕过用例必命中且不误伤 `--hybrid-certificate`。 | **Commit 20** |
| **R5-M31** | Security / Correctness | `bins/era-cli/src/commands.rs:2149-2168, 2281, 2352-2355, 2398-2400` | `repack` 仅拦截 `--dest-password ""` 而允许直接把 `-p ""` 源空口令继承写入目标归档；且固定采用默认 64 MiB KDF 并无 `-C/--config`，静默将 256 MiB 生产归档降级 4×。 | 对全部流入目标的口令强制禁空，保留/继承源归档 `encryption` KDF 参数或支持 `-C/--config`。TDD：空口令源不传 `--dest-password` 报错；256 MiB KDF 归档 `repack` 后 `era info` 仍显示 `262144`。 | **Commit 17** |
| **R5-M32** | Correctness / Coverage | `bins/era-cli/src/commands.rs:1199-1243, 1603-1627, 2189-2417, 2252-2257` | `ba0a245` 新增未知槽拦截及 `era info` `Fido2Hmac`/`Other` 零测试；`create` 与 `repack` 仍存在多凭据/重复目标口令/混合模式滞后至打开源归档/打警告/提示之后才报错、`create -p dup -p dup` 报错误导。 | 提前多凭据/无门限校验并将 `check_threshold_duplicates` 移至 `threshold.is_some()` 分支；补全 `Fido2Hmac` 测试。TDD：含 `Fido2Hmac` 槽测试 `info` 与 `repack` 报错；提前拦截重复/多参数无提示挂起。 | **Commit 17** |
| **R5-M33** | Performance / Consistency | `bins/era-cli/src/commands.rs:2207-2214` + `crates/era-engine/src/repack.rs:238` | `commands::repack` 重复两次 `ArchiveReader::open_with_providers` 解锁源归档（传显式目标认证时第一次全量 Argon2id/KEM 完全白做），并构成二次打开 TOCTOU 窗口。 | 新增 `repack_archive_from_reader` 复用已认证 `ArchiveReader`（或仅在 `!has_explicit_dest_auth` 时先读一次、最好全统一为单次打开）。TDD：统计源归档 `try_unlock` 仅触发一轮。 | **Commit 16 + 17** |
| **R5-M34** | CI / Reliability | `.github/workflows/fuzz.yml:21-94,86,95-170`、`ci.yml:1-126`、`docs/post-quantum-hardening-plan-2026-12-06.md:30` | `fuzz.yml` `fuzz-smoke` 双矩阵共享静态 `name: fuzz-smoke-artifacts` 在 `upload-artifact@v4` 必发 HTTP 409 冲突且缺作业级 `timeout-minutes`；`ci.yml` 未跑计划宣称的 `-D unused-crate-dependencies`。 | 产物名加上 `-${{ matrix.target }}`、补齐 `timeout-minutes` 并在 `ci.yml` 增加 `-D unused-crate-dependencies` 门禁步。TDD：扩展 `meta_gates` 检查工作流超时与矩阵产物名唯一性。 | **Commit 20** |
| **R5-M35** | Correctness / Hygiene | `bins/era-cli/src/commands.rs:94-158, 2504-2582` | `keygen` 用 `.display()` 拼 `.pub` 损坏非 UTF-8 路径；先落盘 `priv_path` 再写 `pub_path`（`.pub` 若为目录会留半残私钥）；`write_file_atomic_no_follow` 临时文件名可预测缺 `OsRng`。 | 用 `OsString` 拼接 `.pub`、前置拒绝目录等非常规路径、两文件先共同暂存后再提交、临时名接入 `OsRng` 与重试。TDD：非 UTF-8 密钥名测试 + `.pub` 为目录时拒写且不留私钥。 | **Commit 17** |
| **R5-M36** | Correctness / UX | `bins/era-cli/src/commands.rs:199-218, 1359-1420` | `create` 报错路径未先 `drop(writer)` 即删卷文件（Windows 失败）且在工作线程同步删文件；未暂存模式下 `builder.build()` 失败不清理卷；交互门限口令第 `2..=N` 份无二次确认易敲错失档。 | 显式 `drop(writer)` 再于 `spawn_blocking` 清理，统一错误回滚清理，交互第 `1..=N` 份均加 `.with_confirmation`。TDD：模拟 `add_file_with_path` 报错验证卷文件先解锁后删净。 | **Commit 17** |
| **R5-M37** | TechDebt / Test Quality (`R4-M23` FAIL) | `era-index/tests/adversarial_audit_v{3,4,11,12,15..25}.rs`, `audit_redb_compliance.rs`, `v2_architecture_spec.rs`；`era-engine/tests/*`；`era-cli/tests/*` | `R4-M23` 宣称已清除的 17 个纯源码文本探测文件全部仍在仓库（含 `"V25-F1 fix:"` 注释串）；全仓仍有 266 处 `include_str!`（含 52 处固定字节切片窗口与 33 处 `include_str!("../src/writer.rs")`）及大面积 `#![allow(unused_imports, dead_code)]`。 | 清除/行为化全部 17 份源码串与注释探测测试及 52 处脆性字节切片（并在拆分 `writer.rs` 前完成 `include_str!` 行为化），清理测试冗余导入并移除 `allow` 屏蔽。TDD：`hygiene_guards_test` 禁新增源码注释探测。 | **Commit 18** |
| **R5-M38** | Spec / Governance | `docs/post-quantum-security-audit-2026-12-06.md`、`docs/post-quantum-hardening-plan-2026-12-06.md`、`README.md`、`AGENTS.md` 体系（含 `crates/era-common/src/AGENTS.md:12,18,36`） | PQ 审计文档仍写 `pqcrypto-mlkem 0.1.1` 为现行依赖且**错称 `commitment.rs` `new_keyed` 使用秘密密钥抗 BHT 碰撞**（实为硬编码公开常量）；根 `AGENTS.md:130` 漏 `--allow-legacy-x25519`；`era-crypto/src/AGENTS.md:31` 错写冻结标签 `"ERA_BlockKey_v1"`（实为 `"ERA_BLOCK_KEY_v8.1"`）；`era-common/src/AGENTS.md:12,18,36` 列过期 `~49` 变体、已删 `proto/test_evolution.proto` 且漏 `tests/manifest_header_digests.rs`；`era-storage/src/AGENTS.md` 列已删 `config.rs`；`era-codec/src/AGENTS.md:16` 写错 `256`（实为 `255`）；`README.md` 与 `**/AGENTS.md` 停留在旧提交且 66+ 行数/计数过时。 | 在最后文档提交中逐项勘误刷新（包括标记 PQ 文档状态/更正 `new_keyed` 与行号、同步冻结标签/proto 与测试清单/行数/测试实际计数），并受 `meta_gates` 自动核验保护。 | **Commit 20** |

---

### 2.4 Low 与结构性技术债（14 项）

| ID | 类别 | 源码锚点 | 问题摘要与处理建议 | 目标提交 |
|---|---|---|---|---|
| **R5-L01** | Security / Correctness | `crates/era-crypto/src/secure_memory.rs:383-398` | `rollback_acquired_pages` 在 `os_munlock` 前即 `table.remove`；改为仅当 `os_munlock` 成功时移除。 | **Commit 02** |
| **R5-L02** | Security / Hygiene | `crates/era-crypto/src/pem_support.rs:92-116, 193-202, 325-343` | `read_bounded_pem_file` 与明文混合 PEM 导出存在零容扩容/`pem::encode`/`format!` 未零化堆副本；预分配容量并零化中间体/文档边界。 | **Commit 02** |
| **R5-L03** | Correctness / API | `crates/era-common/src/{types/block.rs:299-306, conversion.rs:23-64,204-218,345-363,446-456,585-599}` | `ErasureCodeConfig` 补 `#[serde(default)]`；`TryFrom<proto::BlockLocation>`/`BlockChunkIndex` 先校验长度再 `.collect()`；统一 `ArchiveConfig::try_from` 错误变体。 | **Commit 01** |
| **R5-L04** | Correctness / Error | `crates/era-crypto/src/pem_support.rs:425-437, 778-780` | `decode_encrypted_pkcs8_private_key` 将 `UnsupportedAlgorithm`（如旧版 PBKDF2-SHA1）误报为密码错误；`load_hybrid_public_key_from_pem_string` 未拒绝混入传统公钥/证书块。 | **Commit 02** |
| **R5-L05** | Security / Correctness | `crates/era-storage/src/local.rs:71-87,208-284,348-367,478-498`、`era-volume/src/writer.rs:841-866` | 暂存临时名加 `OsRng` 并对非普通碰撞重试；Unix 使用 `linkat(..., 0)`；空写 `write_at(1000, &[])` 不虚增 `self.size`；`write_canonical_block` 先查 `block_count` 并在部分写错时同步 `position`。 | **Commit 04 + 06** |
| **R5-L06** | Correctness / Safety | `crates/era-volume/src/{header.rs:308-389,893-910, distribution.rs:85-88,158-174, reader.rs:194-225,605-610, lib.rs:69-113}` | `SuperHeader::new` 补 `config.validate()?`、`TryFrom` 拒 `AnyOfN` 非零 `threshold`，并将最坏变长头 4096B 预检放在 `VolumePool::create`/`VolumeWriter::create` 写盘前（保持 `coverage_gap_audit.rs:271-290` 原契约不被破坏）；修复 `distribution.rs` 加法溢出；`try_floating_footer_recovery` 防 `<128B` 越界 panic；规范 `volume_path` 无文件名边缘与 `scan_for_typed_blocks` 长度记录。 | **Commit 06** |
| **R5-L07** | Correctness | `crates/era-engine/src/repair.rs:1083-1107,1508,1531-1536,1990-2014,2467,2494-2500` | `dry_run == true` 时不应递增 `stats.shards_repaired`；`repair_shards_rs` 返回错误应尊重 `continue_on_error == false`（及取消错传播）。 | **Commit 14** |
| **R5-L08** | Correctness | `crates/era-engine/src/reader.rs:2176-2180,2309-2344,2862-2879` | 提取与校验共享安全相对路径检查（拦截 `"."` 仅当前目录组件与 `""`）；移除 `read_and_extract_chunks` 缺卷回退 `volume_readers[0]` 的错误兜底。 | **Commit 13** |
| **R5-L09** | Operational Safety | `crates/era-engine/src/repair.rs:1040-1126,1943-2033` | 非 EC 归档在已知数据不可恢复时应先报错，而非先建 `.bak` 并覆写元数据后再返回 `Err(IntegrityError)`。 | **Commit 14** |
| **R5-L10** | Correctness (`b3ac6c1`) | `crates/era-engine/src/writer.rs:1577-1581` | `StartFresh` 清理残余兄弟卷时对非 `NotFound` 错误静默 `let _ =`；改为记录告警或传播错误与 `staged_output.rs` 对齐。 | **Commit 12** |
| **R5-L11** | TechDebt (Dead Code) | `era_common.proto:164-229`、`config.rs:311`、`era-volume/src/{multi_volume.rs, volume_pool.rs:1753-1787}`、`erasure.rs:237-242`、`Cargo.lock` | 清理零生产调用的 `Compact*` proto（66 行，同步处理 `compact_proto_schema.rs`）、死配置字段 `naming_template`、未用且有缺陷的 `multi_volume.rs`（同步迁移/清理 4 份引用测试）、冗余 `VolumePool::add_volume`、死分支与冗余多版本依赖。 | **Commit 19** |
| **R5-L12** | TechDebt (L3 Cleanup) | `era-packing/src/{*builder.rs, packed_chunk.rs:32,108, resilient_aead.rs:401-504, integration_performance_tests.rs}`、`era-ingest/src/chunker_zerocopy.rs`、`era-index/src/{reader.rs:338-356,385-473, builder.rs:235-237}` | 清理 4 个打包构造器无效 `with_target_size`、过时 `#[repr(C, packed)]`、假零拷贝 `StreamingChunkerZeroCopy`（同步迁移 `era-ingest` 2 测 + 1 基准至 `StreamingChunker`）、不可读 `IndexReader::open`（同步迁移 `era-index/tests/adversarial_audit_v{3,12,18}.rs` 3 处直接调用至 `open_with_context`）、不同步的 `meta.bloom_filter`、`IndexBuilder::bloom()` 漏缓冲与 `era-packing` 假单测/打印测试。 | **Commit 19** |
| **R5-L13** | TechDebt (L4 Cleanup) | `era-engine/src/{checkpoint.rs:224-250,645-666,749-752, metrics_collector.rs:1-194, async_pipeline.rs:1-505, recovery.rs:201-209, writer.rs:1415-1422}` | 给静默空操作 `CheckpointManager::{commit,sync,save,with_hmac_key,load_or_create}` 加 `#[deprecated]`；接入或裁剪死模块 `metrics_collector.rs`（含 6 个零断言测试）与 `async_pipeline.rs`（同步更新 `adversarial_audit_v2.rs`）；去除双次 `find_checkpoint_volume` 与 append/resume 废弃 `SuperHeader::new`。 | **Commit 19** |
| **R5-L14** | Structural Debt | `crates/era-engine/src/{writer.rs (5288 LOC; build() 1121 LOC), block_iter.rs, repair.rs, erasure_scan.rs}` | 在 `Commit 18` 消除 `33` 处 `include_str!("../src/writer.rs")` 依赖后，将 5288 行上帝文件 `writer.rs`（`build()` 1121 行）拆分为职责清晰的私有子模块（create/append/resume/auth），把三处分叉的 EC 条带扫描/修复逻辑收敛至 `erasure_scan.rs` 并复用单次打开的 `ArchiveReader`。 | **Commit 19** |

---

## 三、待证风险、工程边界与上游依赖固有限制（与实锤缺陷严格隔离）

1. **上游密码学依赖内存清零客观边界**（非本仓代码错误，但决定物理零残留边界）：
   - `hkdf 0.12.4` / `hmac 0.12.1` 未对 `Hkdf`/`HmacCore` 实现 `ZeroizeOnDrop`；`pkcs5 0.7.1` 未清零 `EncryptionKey` 且解密失败若卡在 `SecretDocument::try_from` 前临时 `Vec<u8>` 不清零；`scrypt 0.11.0` 不清零 ROMix 缓冲区；`fips203 0.5.0` 的 `keygen_from_seed` / `into_bytes` 按值传参会按 Rust ABI 发生栈帧搬移（`hybrid_kem.rs:89-91` 已如实说明）。（正面核实：`chacha20poly1305 0.10.1`、`x25519-dalek 2.0.1` 均已验证自动零化。）
2. **明确超出当前范围的后量子演进项（Plan §4.4）**：
   - `--require-post-quantum` 引擎/CLI 硬拒传统 `X25519PubKey` 与弱口令模式开关；
   - 新格式版本下的 `ML-KEM-1024`（CNSA 2.0 Level 5）、将 `(ephemeral_pk, kyber_ct, recipient_pk)` 纳入 HKDF 域绑定、以及 `ML-DSA` Manifest 签名；
   - 保持所有已冻结 AAD/HKDF 域标签 0 字节变更，保持对历史 v8.2 归档与 PEM 密钥完全可读兼容。
3. **跨平台与操作系统边界**：
   - Windows/非 Unix 平台在 `era-storage`、`era-ingest` 与 `chunk_processor.rs`（`#[cfg(not(unix))]`）尚缺内核级 `openat`/`O_NOFOLLOW`/重解析点与原子覆盖关闭手段，`disable_core_dumps()` 在 Windows 为空操作。
   - `repack` 借助系统 `0o700` 临时目录中转提取，若遭 `SIGKILL` 硬杀或掉电可能残留明文临时目录（`CLI` `--password` 参数本身亦存在于进程 `argv` 表）。
   - `LocalStorageBackend::sync_parent_directory` 在父目录本身为符号链接（如 macOS `/tmp -> /private/tmp`）时受 `O_DIRECTORY | O_NOFOLLOW` 限制仅记告警跳过目录 `fsync`。
   - `ZstdCompressor::decompress` 默认允许最高 128 MiB 窗口以匹配压缩级别 22；`LZ4Compressor::level` 保留了对外无实际效用的 `1..=12` 字段（CLI 已阻断该组合）。
   - 归档内显式 `Fido2Hmac` 槽位虽在 `era-volume` 与 `era info` 中支持识别计数，但 `era-engine/src/auth.rs` 尚无对应实现（只能由其余凭据解锁）。
   - `era-volume/src/header.rs:621-689` 对集成测试公开 `#[doc(hidden)]` 字段可变 setter；`ArchiveManifest::to_bytes` 未像 `from_bytes` 对称校验 `volume_committed_ends`。
   - Windows 下 `IndexBuilder::new_with_context` 使用 `NamedTempFile` 保活路径同时调 `redb::Database::create(path)` 存在 `ERROR_SHARING_VIOLATION` 风险（改用 `redb::Database::builder().create_file(file)` 可根除，标为待证因本轮仅在 Linux 验证）。
   - `DirectoryScanner::scan` 传入单文件作 `root` 时返回 0 项、`AclData::from_bytes` 设条数限制前先行 `rkyv` 反序列化最多 ~2.7k 条目（`rkyv 0.8.15` 经查源码已禁止别名越界膨胀）、`Cargo.lock` 中 `proptest 1.11.0` 仅在开发依赖引入 `rand 0.9`、`fuzz/` 源码未签入且 `crates/era-storage/src/cache/` 目录实际并不存在（`AGENTS.md` 陈旧记载）。

---

## 四、修订记录

- **v0（2026-12-08）**：基于 6 组独立只读全仓源码审计、依赖源码核查与发布级全仓基线验证完成初稿（计 `1 Critical + 22 High + 38 Medium + 14 Low = 75 项`），待第一轮独立审计与事实核查修订。
- **R1（2026-12-08，第一轮独立事实核查与 TDD/依赖顺序修订）**：
  - **【Critical 方案修正】`R5-C01`（`Commit 11`）v8.2 原地修复零线格式破坏方案**：核实 `era-index/src/{builder.rs:513, reader.rs:564}` 与 `catalog_repair.rs:685` 要求 v8.2 原地修复 `IndexManifest` 密文长度与 `target_footer.index_size()` 精确相等；将 `v0` 中易破坏旧格式兼容的“改为随机 nonce”修订为“自 `committed_end` 起零未认证间隙链式锚定（含 slot-0 持久检查点验真、`auth_catalog_span > 0`、`target_index_start != full_catalog_end` 严格相等）”，从数学上锁死 `target_page_offsets` 唯一性实现零 nonce 复用，并将随机 nonce 升级归入 v8.3+ 演进项。
  - **【High 提交顺序修正】调换 `Commit 18` 与 `Commit 19` 并补全死代码测试调用清单**：核实全仓存在 `33` 处 `include_str!("../src/writer.rs")` 断言（跨 9 份 `era-engine/tests`）及 8 份引用 `Compact*`/`multi_volume`/`StreamingChunkerZeroCopy`/`ChunkPipeline` 的测试与基准；将测试/门禁改造前置为 **Commit 18**、死代码与 `writer.rs` 拆分后置为 **Commit 19**，确保每一步原子提交均可独立通过 `cargo clippy --all-targets` 与 `cargo test --workspace`。
  - **【High TDD 纠偏】`R5-M06`（`Commit 04`）LZ4 空输入实测线格式**：核实 `lz4_flex-0.13.0/src/block/compress.rs:240-241, 343-345` 对空切片 `b""` 合法输出为 5 字节 `[0,0,0,0,0x00]`，修正 `v0` 中误拒 `[0,0,0,0,0x00]` 的 TDD 红线为拒收 `[0,0,0,0,0x0F]` 与 `[0,0,0,0,0x00,0x00]` 并保持 `compress(b"")` 往返绿。
  - **【Medium 契约与测试精确度】`R5-L06`（`Commit 06`）与 `R5-H01`（`Commit 02`）**：核实 `crates/era-volume/tests/coverage_gap_audit.rs:271-290` 锁定 `SuperHeader::new` 不拒大头，将 4096B 最坏变长预检明确落位在 `VolumePool::create`/`VolumeWriter::create` 写盘前；核实 `secure_memory.rs:296,315` 无现成 `page_lock_refcount` 辅助函数，精确指定单测访问私有 `page_locks().lock()`；同时核实 `sharks-0.5.0/src/field.rs:2` 确为 `0x11d` 多项式、`find03_header_recovery.rs:176-200` 与 `R5-H05` 方向一致、以及两文档 `75/75` ID 与 `86/86` `file:line` 锚点零越界。
- **R2（2026-12-08，第二轮独立对抗复核与终版修订）**：
  - **【High 依赖编译阻塞拦截】`R5-M02`（`Commit 03`）**：全仓检索 `**/Cargo.toml` 发现 `crates/era-engine/Cargo.toml:53` 仍存在未使用的 `[dev-dependencies] sharks = { workspace = true }`（仅测试注释提及，无 `use sharks::*`）；若仅删除根 `Cargo.toml` 与 `era-crypto/Cargo.toml` 将导致工作区清单解析失败。已将其及关联测试注释同步纳入 `Commit 03`。
  - **【High 协议完备性精化】`R5-C01`（`Commit 11`）**：逐行核验 `checkpoint.rs:890-965`、`write_pipeline.rs:355-396`、`writer.rs:2623-2633` 与 `catalog_repair.rs:530-655`，补齐 4 个关键边界：① 禁止 `catalog_repair.rs:553` 对空 `manifest.volume_committed_ends` 静默放行；② 将检查点宿主精确定义为活跃世代 slot-0（`target_seq == active_start_seq`，涵盖轮转归档）；③ 兼容多块分片检查点（校验解密信封内 `chunk_locs` 从 `committed_end` 经 `BlockHeader::SIZE + enc_size` 严格零间隙连续直达 `last_checkpoint_offset`）与早于 `committed_end` 的周期性检查点；④ 明确 `target_index_start == catalog_offset + auth_catalog_span` 且 `chain_end <= target_index_start`（不使用未认证 `chain_end.max(...)`）。
  - **【Medium 重构调用方补全】`R5-L12`（`Commit 19`）**：检索 `IndexReader::open(` 发现 `crates/era-index/tests/adversarial_audit_v{3:212, 12:562, 18:327}.rs` 三处直接调用，补充至 `Commit 19` 同步迁移清单，避免移除坏接口时破坏集成测试编译。
  - **【Low 文档锚点精修】`R5-M38`（`Commit 20`）**：核实全部治理文档锚点精确命中，补充 `crates/era-common/src/AGENTS.md:12,18,36`（`~49` 变体、已删 `proto/test_evolution.proto`、漏列 `tests/manifest_header_digests.rs`），并复验两文档 `75/75` 1:1 提交映射零差异与全量 `file:line` 零越界。
