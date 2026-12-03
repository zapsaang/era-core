# ERA-CORE 2026-12-04 全仓独立复审 Round 1 原始发现清单（基线 `e2ef5cd`）

- **审计基线**：分支 `feat_fly`，提交 `e2ef5cd`（代码冻结提交 `e42245c`；前序报告 `docs/final-audit-and-remediation-2026-11-26.md` 与台账 `docs/issue-list-2026-11-26.md`）
- **审计方式**：6 组独立只读源码审计（Crypto/Common、Storage/Volume、Codec/Packing/Ingest/Index、Engine Write/Checkpoint/Recovery/Auth、Engine Read/Extract/Verify/Repair/Repack、CLI/Tests/Hygiene/Deps/Docs）+ 完整释放级工作区门禁复跑
- **基线门禁实测**：
  - `cargo fmt --all -- --check`：exit 0
  - `cargo clippy --locked --all-targets --all-features -- -D warnings`：exit 0（注意：`unused_crate_dependencies` 为 allow-by-default lint，不会被 clippy `-D warnings` 检查）
  - `ulimit -n 1024 && cargo test --release --locked --workspace`：exit 0（包含全量单元测试、集成测试与文档测试）

---

## 一、对工程师自称与前序报告（`2026-11-26` / `e2ef5cd`）的事实核查总评

工程师声称“全部真实缺陷已修复、零未用依赖、零仅打印测试、仅余 4 项已知边界”**经核查不成立**。除前序已披露的 4 项边界外，本次独立全仓审计共实锤确认 **1 项 Critical、17 项 High、40+ 项 Medium 与多项 Low/技术债及文档事实错误**，且存在 **多项前序明确宣称“✅ 已修复”的条目实际未闭环或引入了新回归**：

1. **`R3-025`（`create --force` 清理残留尾卷）宣称 `✅ 已修复`（引 `commands.rs:816`）属事实错误**：`bins/era-cli/src/commands.rs:809-827` 仅在写入报错路径清理**新建**卷并显式跳过 `preexisting_volumes`；成功路径 `commands.rs:1119-1135` 零尾卷清理，且 `enable_checkpoint` 默认为 `false`（`writer.rs:320`），致使引擎侧仅有的旧兄弟卷清理代码（`writer.rs:876-918`）从未执行。同时 `--force` 写前即原地 `truncate(true)` 旧归档。
2. **“零 `unused_dependencies` 警告”宣称属事实错误**：全仓实际存在 **10 个完全未用 `[dependencies]`**、**5 个仅测试用却留在 `[dependencies]` 的包**、**2 个未用 `[dev-dependencies]`**、**4 处同包 `dep`/`dev-dep` 重复**，外加 `era-crypto/Cargo.toml` 中无实际用途的 `ssh-key = "0.6"` 及 `era-storage/Cargo.toml` 驱动 337 行死代码的 `serde`/`toml`。
3. **“全仓恒真/仅打印测试替换为行为断言”宣称过宽**：全仓仍遗留至少 15+ 处仅打印/吞错/零断言/伪测试（`catalog_debug_test.rs`、`simple_fault_test.rs`、`matrix_validation_test.rs:183`、`adversarial_audit_v9.rs:181`、`cold_recovery_bulletproof.rs:255`、`competitor_audit.rs:1149-1165`、`era-volume/tests/adversarial_audit_v2.rs:187` 等），且 `era-index/src/reader.rs:269, 416-424` 生产代码中残留应付源码关键字测试的作弊字面量（`_v18_source_markers`、`_chunking_probe`）。
4. **`R3-001` / `R3-012` / `R3-014` / `R3-015` / `R2-01/F1..F3` / `R2-02/D1..D3` / `R3-003..R3-009` 均存在真实未闭环路径或回归**：详见下表与清单。
5. **文档与常量数据错误**：`MAX_PACKING_K_FACTOR` 实际为 `1024`（`crates/era-common/src/config.rs:321`），前序报告与台账 4 处误写为 `4096`；`R2-02 / D3` 断言阈值为 `< 100ms`（`r2_debt_remediation_tests.rs:314`），台账误写为 `50ms`；`README.md:361` 仍指向 `2026-11-23` 文档，且多处旧数字与正文表格自相矛盾。

---

## 二、Round 1 独立审计实锤问题清单

### Critical（1 项）

| 编号 | 维度 | 锚点 | 事实摘要 |
|---|---|---|---|
| **R4-C01** | 安全 / 规格 | `crates/era-engine/src/reader.rs:1349-1358, 1547-1554` | 未认证 `Footer` 的 `manifest_offset`/`manifest_block_id` 被置 `0` 并重算无密钥 BLAKE3 后，`load_manifest()` 静默回退至“v8.1 无 manifest”模式并绕过全部 5 项 v8.2 密码学保护（头摘要、备份头校验、Catalog 承诺、Index 承诺、`volume_committed_ends`），使篡改后的 v8.2 归档以 `Healthy` 状态通过 `open`/`verify`/`extract`。 |

### High（17 项）

| 编号 | 维度 | 锚点 | 事实摘要 |
|---|---|---|---|
| **R4-H01** | 崩溃一致性（`R3-001` / `D1`） | `crates/era-volume/src/volume_pool.rs:1403-1587` | COW Phase 2 先改名发布带更高 `finalize_sequence` 新 manifest 的 `new_entries`，再改名覆盖 `existing_entries`；两步间崩溃会导致归档直接 `IntegrityError` 无法打开，部分 `existing_entries` 失败时还会删除 `remaining_staged` 永久毁掉未改名旧卷的唯一新数据副本；`mem::take` 后取消 future 泄漏 `.era-tmp`。 |
| **R4-H02** | 崩溃一致性 / 正确性（`R3-001`） | `crates/era-volume/src/volume_pool.rs:167-218, 769-784` | `clear_live_checkpoint_pointers()` 在 `finalize()` 前原地打开活卷写盘；且主 footer 损坏或 `last_checkpoint_offset == 0` 时跌落分支直接用全零覆盖活卷 offset 4096，毁掉唯一存活备份 footer 或多卷非检查点卷的完好备份 footer。 |
| **R4-H03** | 多卷一致性（`R3-014`） | `crates/era-volume/src/volume_pool.rs:1497-1503` | `.volume_count(N>=2)` 非 EC 归档无轮转 append 时跳过 `staged_path.is_none()` 的退休卷，使 `Vol 0..N-2` 残留旧 Catalog/Index/Manifest 指针，新写入后 `verify()` 立即报错 `Degraded`。 |
| **R4-H04** | 安全 / 并发 TOCTOU | `crates/era-ingest/src/reader.rs:262-279`; `chunker.rs:119-123` | `FileReader::open_regular_file` 先 `stat` 后打开且无 `O_NOFOLLOW | O_NONBLOCK`，跟随符号链接并可因替换为 FIFO 阻塞挂起；`Chunker::chunk_file` 缺常规文件检查且同步阻塞 Tokio 线程。 |
| **R4-H05** | 正确性（`c2e0e4e` 回归） | `crates/era-index/src/builder.rs:212-219` | `IndexBuilder::get` 先查 `pending_hashes` 并用 `.rfind()`（last-write-wins），与 `IndexStore`（first-write-wins）冲突，导致落盘前后返回不同的 `BlockLocation`。 |
| **R4-H06** | 安全 / 完整性 | `crates/era-index/src/reader.rs:828-851, 1033-1051`; `store.rs:39-60, 618, 715` | `IndexReader` 反序列化 `IndexPage` 仅核对 `min_hash`/`max_hash`，未校验非空、有序性、页大小、`length > 0` 与偏移溢出；`IndexStore` 反序列化原始 Redb 未认证字节未校验 `entry.hash == key` 与长度溢出。 |
| **R4-H07** | 性能回归 / DoS（`bad4479` 回归） | `crates/era-index/src/reader.rs:62-98, 556-695, 957-1061` | `recover_pages_via_scan` 硬编码 `positional_hint = scan_idx`，在 `bad4479` 将索引页 `block_id` 迁至 `>= 2^31` 后永不命中，退化为 `O(N^2)` 解密循环；且 `era-engine` 全传入 `timeout = None`，恶意归档可在 Tokio 线程触发百万次同步 AEAD/HKDF 解密 DoS；>2,048 元数据 ID 无法冷恢复。 |
| **R4-H08** | 安全 / 密码学 | `crates/era-engine/src/reader/catalog_repair.rs:332-570` | `plan_index_repairs` 缺 `self.manifest` 强制检查，且允许攻击者改未认证 `target_footer` 置 `manifest_offset = 0` 并平移 `index_offset`，使确定性 AEAD 对新编排的 `physical_offset` 复用同一 `(block_key, nonce)`；且仅检单块 catalog 结束偏移，多块/备份 catalog 可被覆盖。 |
| **R4-H09** | 安全 / `openat` 逃逸（`R3-005` 残缺） | `crates/era-engine/src/chunk_processor.rs:157-190, 310-332, 898-931, 960-981, 1004-1054` | 提取回滚/提交/清理在 `open_parent_dir_no_follow` 拒绝符号链接逃逸后直接跌落调用裸路径 `fs::remove_file`/`fs::rename`；`Drop` 在 `unlinkat` 后仍无条件执行 `fs::remove_file(link)`。 |
| **R4-H10** | 安全 / OOM（`R3-008` 绕过） | `crates/era-engine/src/erasure_scan.rs:178-212`; `block_iter.rs:1382-1499`; `repair.rs:1161, 1259, 2009, 2099` | 缺卷时仲裁 `prefix_bytes` 产生的 `stripe_lengths`/`parity_bound` 未校验 `<= 16 MiB (MAX_SHARD_SIZE)`，可触发数 GiB RS 恢复堆分配 OOM。 |
| **R4-H11** | 正确性 / 数据丢失 | `crates/era-engine/src/erasure_scan.rs:239-242`; `block_iter.rs:949-954` | 检查点后同一卷继续写数据并轮转，`finalize` 后已退休卷 `last_checkpoint_offset < data_end_offset`，`erasure_data_end` 将其截断在检查点偏移，导致检查点后至轮转前的数据块永久丢失。 |
| **R4-H12** | 正确性 / DoS | `crates/era-engine/src/block_iter.rs:236-243, 461-563, 807-814, 1012-1019`; `reader.rs:2953-2970` | 4 个 `BlockIterator` 遇短头读或读错误时不推进偏移且 `verify_with_iterator` 无熔断上限，导致死循环与内存耗尽。 |
| **R4-H13** | 正确性 / 容错（`R2-01/F3` 残缺） | `crates/era-engine/src/repair.rs:1048-1373` | 单卷 EC 修复在分片 0 或分片 1 `ShardHeader.length` 损坏时凑不满 2 份 `prefix_bytes` 副本，随后或报不可修错误，或退出 `'stripe_loop` 却未记 `unrecoverable_blocks` 静默返回 `Healthy`。 |
| **R4-H14** | 安全 / 密码学（`R2-01/F1` 残余） | `crates/era-engine/src/writer/checkpoint_append.rs:131-199`; `writer.rs:983-1003` | 崩溃后 `create-mode resume` 仅扫描到 `last_checkpoint_offset`，未越过检查点后未提交块，续传写入同一 `(VK, salt, block_id, volume_index)` 时复用了确定性 XChaCha20-Poly1305 `(Key, Nonce)`；另 COW 中止后重试 append 亦存在同质风险。 |
| **R4-H15** | 崩溃一致性（`R2-01/F2` 残余） | `crates/era-engine/src/writer.rs:1538-1560`; `crates/era-volume/src/writer.rs:573-580` | `create-mode resume` 复用 `open_append_single_at` 置 `staged_base_offset = Some(...)`，致使续传期间调用 `commit_checkpoint()` 成为磁盘静默空操作，二次崩溃丢失全部续传块与检查点。 |
| **R4-H16** | 正确性 / 格式（`R3-012` 缺陷） | `crates/era-engine/src/checkpoint.rs:833-897, 1307-1326` | 压缩后检查点载荷落在 `[max_chunk_payload - 17 ..= max_chunk_payload]` 区间时走多片分支仅写 1 片却标 `chunk_count = 1`，读侧将其按内联单块校验长度 `20 != payload.len()` 导致永久不可读。 |
| **R4-H17** | 并发阻塞（`R2-02/D3` 遗漏） | `crates/era-engine/src/writer.rs:1119, 1154, 4672`; `checkpoint.rs:728, 1240`; `recovery.rs:610` | `ArchiveWriterBuilder::build`（含 Threshold N 次循环）与 `GenericArchiveWriterBuilder::build` 共 3 处 Argon2id 密钥派生全在 Tokio worker 上同步阻塞执行，未走 `spawn_blocking`；检查点 Zstd 与 `RecoverableWriter` 删文件亦阻塞异步线程。 |
| **R4-H18** | 规格 / 数据安全（`R3-025` 误报） | `bins/era-cli/src/commands.rs:809-827, 1046-1135`; `crates/era-engine/src/writer.rs:320, 876-918` | `era create --force` 覆写为更少卷时不删旧 `.era.NNN` 尾卷，且写前即原地截断既有归档，中途报错即永久破坏原归档。 |
| **R4-H19** | 安全 / 任意文件删除 | `crates/era-engine/src/repack.rs:24-58, 109-126`; `writer.rs:3289-3328` | `repack` 调用 `collect_archive_volume_paths` 对叶卷路径做 `canonicalize()`，使次级卷非悬空符号链接预检失效并在出错清理时删除符号链接指向的任意受害文件。 |
| **R4-H20** | 安全 / 规格 | `bins/era-cli/src/main.rs:403-495`; `crates/era-engine/src/repack.rs:82-201` | `era repack` 无 `--force` 即原地静默覆盖已有不同归档、无尾卷清理、出错破坏原目标，且无 `--max-output-bytes` 上限直接向 `/tmp` 无限解包。 |

*(注：以上 High 级共 20 条，含 `H01..H20` 跨 crate 全部高危实锤。)*

### Medium / Low 归类摘要（将在后续原子修订提交中逐一闭环）

- **`era-common` (`R4-M01`, `R4-M02`, `R4-L05`)**：缺失 `#[serde(deny_unknown_fields)]`（`R3-026`）、`MatrixDistributionConfig` 缺 `#[serde(default)]`；`ArchiveConfig::validate()` 与 `TryFrom` 漏校验 `EncryptionConfig`/`VolumeConfig`/`MatrixDistributionConfig` 及 `BlockConfig`/`ChunkingConfig` 上界、`as u32` 静默截断、`BlockLocation::erasure`/`ChunkIndexEntry` 不对称、14 个死 `EraError` 变体、生产构建编译 `test_evolution.proto`。
- **`era-crypto` (`R4-M03..M05`, `R4-L01..L05`)**：PBES2 scrypt 忽略 `p` 允许 16 GiB CPU DoS；X.509 丢弃有效期且 `encapsulate_for` 不检过期、SPKI 忽略 `unused_bits`/RFC 8410 parameters；`split_master_key`/`reconstruct_master_key`/`derive_key_hkdf_32`/明文 PEM 导出/`auth.rs:181` 秘密未用 `Zeroizing`；`secure_memory.rs` 溢出未回滚、`unlock_range` 先删表、`try_clone` 丢配置、`enable_guard_pages: true` 静默忽略、9 处 `unsafe` 缺 `// SAFETY:` 注释；low-order X25519 解析放行、`.era-cert` 尾随字节、重复 PEM 块、4 个域分隔符缺冻结测试、`ssh-key` 冗余依赖及外部 `openssl`/`ssh-keygen` `/tmp` 测试。
- **`era-storage` (`R4-M06..M09`)**：非 Unix `try_clone()` 共享游标竞态、`LocalStorageWriter` 缺 `sync_data()` 与双 `fsync`、`delete()` 缺父目录 `fsync`、`exists()` 跟随符号链接、部分写失败 `size` 失步、`close()` 取消泄漏 `.era-tmp`、337 行死 `config.rs` 及其 `serde`/`toml` 依赖。
- **`era-volume` (`R4-M10..M15`, `R4-L03..L06`)**：`read_erasure_shards` 错步进、`volume_path` `with_extension` 破坏含点路径、`Footer::from_bytes` 非零保留字节致后续 `verify_checksum()` 失败、写侧对称校验缺失、`sequence += 1` 溢出、浮动 footer 被假 `"ERAF"` 掩盖、缺少 `VolumeReader::footer_copies()`（`R2-07`）、`validate_shard_size`/`needs_expansion` 漏减 `DATA_REGION_START`、`open_append`/`rotate_volumes`/`add_volume` 校验与孤儿卷漏洞、`distribution.rs` 加法溢出、`scan_for_typed_blocks` 双倍读盘、死字段 `uncommitted_rotated_files`、6 处弱测试。
- **`era-codec` & `era-packing` (`R4-M16..M19`, `R4-L07`)**：LZ4 伪造头滞留 256 MiB 堆、压缩/解压 256 MiB 不对称；`StagingPool` 256 MiB 加索引超限与 `flush_threshold=0`；`erasure_unpacker`/`session_erasure_builder`/`resilient_aead` 静默丢分片索引与未检 `original_len`；`ResilientBlockUnpacker` `<32B` 误判与 bit-rot 失败；RS `shard_size(usize::MAX)` 向下回绕与 `decode` 超分配；`PackedChunk` 端序与尾部字节、仅打印/伪 RS 测试。
- **`era-ingest` (`R4-M20`)**：`AclData::from_bytes` 无界未对齐、`DirectoryScanner` ACL 符号链接 TOCTOU/绝对路径 glob/空根条目、`FileEntry::from_path` 泄露绝对路径、`Catalog::add` 溢出、`hash_file` 全量读内存、非确定性 `/dev/urandom` 测试。
- **`era-index` (`R4-M21..M23`)**：`IndexBuilder` 刷盘失败留幽灵项、`with_batch_size` 丢缓冲、错误 Drop 漏临时 `.redb`、先删文件后关 `db`、`open_readonly` 截断；`BloomFilterData`/`deserialize_meta_index` 非对齐与先分配后校验；生产作弊字面量 `_v18_source_markers`/`_chunking_probe` 与 17 个源码 grep 测试文件。
- **`era-engine` (`R4-M24..M41`, `R4-L08`)**：`[0;32]` Index Commitment 被过滤为 `None`；多块 `file.set_len(100 GiB)` 绕过流式输出预算；写后路径重开未 PIN 根 FD/`O_NOFOLLOW` 及 `(dev, ino)` 核验；单次覆盖写 `renameat` 目标消失窗口；`ExtractionContext::drop` 同步删文件；卷 0 备份头采用后未刷新缓存、`repair.rs` 用采用前头；`VerificationContext` 重复块掩盖缺失块；`verify()` 漏路径校验及全索引失败只报警；单卷 EC 缺 AEAD、矩阵缺 `committed_end` 截断、全零分片跳过恢复、`ShardHeader.length` 损坏 `verify` 假绿；`RepairStats` 缺元数据计数（`R2-08`）；`Checkpoint` 缺 `FileEntry`、`.max_volume_size` 追加矛盾、多卷跳过验签退休卷检查点、`RecoveryManager::analyze()` 假阳性、`checkpoint`/`recovery` 缺 `O_NOFOLLOW` 与 `RecoverableWriter` 失效、`RedbChunkIndex` 缓存淘汰/删除复活、`ChunkPipeline` panic/阻塞、`GenericArchiveWriter` 与加载头缺 `validate()`、`small_file_packer` 过早标记完成、死方法 `write_catalog_to_all`。
- **`era-cli`、依赖与门禁 (`R4-M42..M47`, `R4-L09..L11`)**：`-C` + `--level`/`--compact` 静默失效、`main.rs` 口令未立即 `Zeroizing`、`repair` 重复输密码与帮助文案缺 `--force`/退出码 2、`collect_create_inputs` 二次 `read_dir` 与多余 `canonicalize`；10+5+2+4 处未用/错位/重复依赖；`hygiene_guards_test` 盲区与 12+ 处零断言/吞错测试。

---

## 三、下一步计划

按 Round 1 原子化 TDD 修订计划（L0 → L1 → L2 → L3 → L4 → L5 → 依赖/门禁）逐个先红后绿提交修复并跑通全量 CI 门禁，随后进入 **Round 2 独立全仓差分复审与第二轮修订**，最终将全部事实与两轮闭环台账落盘。
