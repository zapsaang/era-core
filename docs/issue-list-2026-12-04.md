# ERA-CORE 全仓问题清单与两轮闭环台账（2026-12-04）

- **审计基线**: `e2ef5cd`（代码冻结 `e42245c`；前序报告 `2026-11-26`）
- **终审代码冻结节点**: `feat_fly @ a246395`（`a2463959edb3b5c47415966d00162a942672f08c`）
- **状态图例**: ✅ 已根因修复并保留回归测试 / ℹ️ 经核实为合理保留的已测公开 API / 📌 已知工程或规格边界
- **配套报告**: [最终审计报告 (2026-12-04)](file:///home/ricardom/code/github.com/zapsaang/era-core/docs/final-audit-and-remediation-2026-12-04.md) | [Round 1 原始发现](file:///home/ricardom/code/github.com/zapsaang/era-core/docs/audit/2026-12-04-round1-findings.md) | [Round 2 差分发现](file:///home/ricardom/code/github.com/zapsaang/era-core/docs/audit/2026-12-04-round2-findings.md)

---

## 一、前序 `2026-11-26` 文档事实勘误与真实性核查

| 核查项目 | 前序文档宣称（`e2ef5cd` / `2026-11-26`） | 源码实测核查事实（`2026-12-04`） | 本轮处理结果 |
|---|---|---|---|
| **R3-025**（`create --force` 清理残留尾卷） | 宣称 `✅ 已修复`（引 `commands.rs:816`） | `commands.rs` 仅在失败回滚分支删除新建卷并跳过 `preexisting_volumes`，成功路径从不删尾卷且写前原地 `truncate(true)`。 | ✅ `f7c650c` + `bcfe815` 彻底闭环（`r4_cli_remediation_tests.rs`） |
| **未用依赖清零** | 宣称 `clippy -D warnings` 包含“零 `unused_dependencies` 警告” | `clippy` 默认不启 `unused_crate_dependencies`；专项检查实出 10+5+2+4 处冗余/错位/重复依赖及 `ssh-key`、`serde`/`toml`。 | ✅ `ab7f3ef`/`8a30556`/`1f04c28`/`d111aa2` 彻底清除并通过 `-D unused-crate-dependencies` |
| **弱测试与作弊字面量** | 宣称全仓恒真/仅打印测试已全部替换为行为断言 | 实存 15+ 处弱/打印/零断言/源码探测测试，且 `era-index/src/reader.rs` 残存 `_v18_source_markers`、`_chunking_probe` 作弊字面量。 | ✅ `1f75f65` + `122b96f` + `d111aa2` + `bcfe815` 清零并扩展 `hygiene_guards_test` |
| **常数与阈值勘误** | 4 处将 `MAX_PACKING_K_FACTOR` 误写为 `4096`；将 `R2-02/D3` 异步心跳阈值误写为 `50ms`；遗漏 `3` 处 `ArchiveWriterBuilder` 同步 Argon2id | `era-common/src/config.rs:396` 实为 `1024`；`r2_debt_remediation_tests.rs:316` 实测上限为 `< 100ms`；3 处构造路径仍在 Tokio worker 阻塞执行 KDF。 | ✅ 已全部在 `ddc85f1` 与本台账中修正 |
| **v8.2 Manifest 与大量残余缺陷** | 宣称全部真实缺陷已清零、仅余 4 项已知边界 | 独立全仓复审新检出 **1 项 Critical（`R4-C01`）、20 项 High、47 项 Medium、11 类 Low + Round 2 9 项差分缺陷**。 | ✅ 除 `R4-M41` 按设计保留外，全部 87 项真实缺陷均已两轮闭环 |

---

## 二、Round 1 发现清单全量闭环台账（`R4-C01` / `R4-H01..H20` / `R4-M01..M47` / `R4-L01..L11`）

### 2.1 Critical & High（21 项 — 全部闭环）

| ID | 严重度 | 模块/文件锚点 | 问题摘要 | 状态 | 提交 | 回归验证证据 |
|---|---|---|---|---|---|---|
| **R4-C01** | **Critical** | `era-engine/src/reader.rs` | 置零未认证 `Footer` 的 manifest 字段可让 v8.2 归档静默降级为“v8.1 无 manifest”并绕过全部 5 项密码学校验 | ✅ 已修复 | `798cef5` | `r4_manifest_and_index_repair_tests::r4_c01_*` |
| **R4-H01** | **High** | `era-volume/src/volume_pool.rs` | COW Phase-2 先发布新 manifest 再覆写旧卷导致崩溃不可打开，且回滚失败误删最后一份新数据副本/`mem::take` 取消泄漏 `.era-tmp` | ✅ 已修复 | `122b96f` | `append_finalize_atomicity_tests::r4_h01_*` |
| **R4-H02** | **High** | `era-volume/src/volume_pool.rs` | `clear_live_checkpoint_pointers` 在 `finalize()` 前原地修改活卷且主 footer 损坏/无检查点时用全零覆盖偏移 `4096` 备份 footer | ✅ 已修复 | `122b96f` | `append_finalize_atomicity_tests::r4_h02_*` |
| **R4-H03** | **High** | `era-volume/src/volume_pool.rs` | 多卷非 EC 归档无轮转 append 跳过退休卷导致 `Vol 0..N-2` 残留旧指针并使 `verify()` 报 `Degraded` | ✅ 已修复 | `122b96f` | `append_finalize_atomicity_tests::r4_h03_*` |
| **R4-H04** | **High** | `era-ingest/src/{reader,chunker}.rs` | `open_regular_file` 先 `stat` 后 open 缺 `O_NOFOLLOW \| O_NONBLOCK`，且 `Chunker::chunk_file` 同步阻塞 Tokio 线程 | ✅ 已修复 | `581e0bc` | `era_ingest::reader::tests::r4_h04_*` |
| **R4-H05** | **High** | `era-index/src/builder.rs` | `IndexBuilder::get` 采用 last-write-wins（`.rfind`）与持久化 `IndexStore` first-write-wins 语义冲突 | ✅ 已修复 | `1f75f65` | `r4_index_remediation_tests::r4_h05_*` |
| **R4-H06** | **High** | `era-index/src/{reader,store}.rs` | `IndexPage`/`IndexStore` 反序列化未校非空、有序、长度、偏移溢出与 `entry.hash == key` 一致性 | ✅ 已修复 | `1f75f65` | `r4_index_remediation_tests::r4_h06_*` + `era_index` 单元测试 |
| **R4-H07** | **High** | `era-index/src/reader.rs` | 扫描冷恢复 `positional_hint` 对 `>= 2^31` 元数据 block ID 失效退化为 `O(N²)` 同步 DoS 且无法覆盖 `> 2048` 元数据 ID | ✅ 已修复 | `1f75f65` | `r4_index_remediation_tests::r4_h07_*` + `reader::tests::r4_h07_*` |
| **R4-H08** | **High** | `era-engine/src/reader/catalog_repair.rs` | `plan_index_repairs` 缺 `manifest` 强校验、允许 `manifest_offset = 0`/偏移平移导致确定性 AEAD nonce 复用，并可覆盖多块/备份 catalog | ✅ 已修复 | `798cef5` | `r4_manifest_and_index_repair_tests::r4_h08_*` |
| **R4-H09** | **High** | `era-engine/src/chunk_processor.rs` | 提取清理与回滚在 `open_parent_dir_no_follow` 拦截逃逸后回退执行裸路径 `fs::remove_file`/`fs::rename` | ✅ 已修复 | `5d1ee85` | `r4_extraction_security_tests::r4_h09_*` |
| **R4-H10** | **High** | `era-engine/src/{erasure_scan,block_iter,repair}.rs` | 缺卷仲裁产生的 `stripe_lengths`/`parity_bound` 未校 `<= MAX_SHARD_SIZE (16 MiB)` 可致 RS OOM | ✅ 已修复 | `d755891` | `r4_read_verify_repair_tests::r4_h10_*` |
| **R4-H11** | **High** | `era-engine/src/{erasure_scan,block_iter}.rs` | 检查点后续写并发生卷轮转后，`erasure_data_end` 把退休卷截断到检查点导致检查点至轮转前数据丢失 | ✅ 已修复 | `d755891` | `r4_read_verify_repair_tests::r4_h11_*` |
| **R4-H12** | **High** | `era-engine/src/{block_iter,reader}.rs` | 4 个 `BlockIterator` 短读/读错时不推进偏移且 `verify_with_iterator` 无错误上限触发死循环与内存耗尽 | ✅ 已修复 | `d755891` | `r4_read_verify_repair_tests::r4_h12_*` + `block_iter::tests::r4_h12_*` |
| **R4-H13** | **High** | `era-engine/src/repair.rs` | 单卷 EC 修复中分片 0/1 长度损坏时凑不满 2 份 `prefix_bytes` 或静默提前跳出循环报 `Healthy` | ✅ 已修复 | `d755891` | `r4_read_verify_repair_tests::r4_h13_*` |
| **R4-H14** | **High** | `era-engine/src/writer{,/checkpoint_append}.rs` | `create-mode resume` 未越过检查点校验已写入块，重复写入同 `(block_id, volume_index)` 复用确定性 AEAD `(Key, Nonce)`；遗留 `.era-tmp` 未拦截 | ✅ 已修复 | `ddc85f1` | `r4_write_checkpoint_recovery_tests::r4_h14_*` |
| **R4-H15** | **High** | `era-engine/src/writer.rs`；`era-volume/src/writer.rs` | `create-mode resume` 错置 `staged_base_offset = Some(...)` 使后续 `commit_checkpoint()` 成为静默空操作 | ✅ 已修复 | `ddc85f1` | `r4_write_checkpoint_recovery_tests::r4_h15_*` |
| **R4-H16** | **High** | `era-engine/src/checkpoint.rs` | 压缩后检查点载荷落在 `[cap - 17 ..= cap]` 区间时与读侧内联阈值错位导致永久不可读 | ✅ 已修复 | `ddc85f1` | `checkpoint::tests::r4_h16_*` |
| **R4-H17** | **High** | `era-engine/src/{writer,checkpoint,recovery}.rs` | 3 处 `WriterBuilder` Argon2id 派生与检查点 Zstd/删文件直接在 Tokio worker 同步阻塞 | ✅ 已修复 | `ddc85f1` | `r4_write_checkpoint_recovery_tests::r4_h17_*` |
| **R4-H18** | **High** | `bins/era-cli/src/commands.rs`；`era-engine/src/{writer,staged_output}.rs` | `create --force` 写前原地截断既有归档且成功后未删除多余旧 `.era.NNN` 尾卷（前序 `R3-025` 误报真实根因） | ✅ 已修复 | `f7c650c` | `r4_cli_remediation_tests::r4_h18_*` + `staged_output::tests` |
| **R4-H19** | **High** | `era-engine/src/{repack,writer}.rs` | `collect_archive_volume_paths` 对叶卷路径执行 `canonicalize()` 致 `repack` 绕过次级卷非悬空符号链接预检并误删受害文件 | ✅ 已修复 | `f7c650c` | `r4_repack_security_tests::r4_h19_*` |
| **R4-H20** | **High** | `bins/era-cli/src/{main,commands}.rs`；`era-engine/src/repack.rs` | `repack` 缺 `--force` 直接原地覆写既有归档、无尾卷清理与中途破坏防护，且缺 `--max-output-bytes` 防解压炸弹 | ✅ 已修复 | `f7c650c` | `r4_repack_security_tests::r4_h20_*` + `r4_cli_remediation_tests::r4_h20_*` |

### 2.2 Medium & Low（Round 1 共 47 项 Medium + 11 类 Low — 除 `R4-M41` 保留已测公开 API 外其余全部修复）

| ID 组别 | 模块 | 问题摘要（与 Round 1 发现清单一一对应） | 状态 | 提交 | 关键验证/说明 |
|---|---|---|---|---|---|
| **R4-M01** | `era-common` | 全套配置结构体补齐 `#[serde(default, deny_unknown_fields)]`（闭合 `R3-026` 未知 TOML 字段容忍） | ✅ 已修复 | `66250e1` | `era_common::config::tests::archive_config_rejects_unknown_fields_on_all_sections` |
| **R4-M02** | `era-common` | 补齐 `EncryptionConfig`/`VolumeConfig`/`MatrixDistributionConfig`/`BlockConfig`/`ChunkingConfig` 验证边界及 Proto `TryFrom` 对称校验 | ✅ 已修复 | `66250e1` | `era_common` 配置与 conversion 单元测试 |
| **R4-L05 (common)** | `era-common` | 移除 `14` 个未用 `EraError` 变体，停止在生产 `build.rs` 编译 `test_evolution.proto` | ✅ 已修复 | `66250e1` | `cargo clippy` + `era-common` 单元测试 |
| **R4-M03** | `era-crypto` | 限定 PKCS#8 PBES2 scrypt 并行度 `p` 与总工作因子 `<= 1 GiB`（防多核 CPU/RAM DoS） | ✅ 已修复 | `ab7f3ef` | `round1_crypto_hardening::pkcs8_pbes2_scrypt_*` |
| **R4-M04** | `era-crypto` | X.509 保留 `notAfter`、拦截未来 `notBefore`、强制 RFC 8410 缺省参数与 zero `unused_bits`、`encapsulate_for` 拒绝过期证书 | ✅ 已修复 | `ab7f3ef` | `round1_crypto_hardening::x509_*`、`spki_*`、`encapsulate_for_*` |
| **R4-M05** | `era-crypto` | `split_master_key`/`reconstruct_master_key`/`derive_key_hkdf_32`/明文 PEM 导出与 `auth.rs` 全链路秘密改用 `Zeroizing`；`secure_memory` 溢出回滚、拒绝未实现 `guard_pages`、`try_clone` 保配置及 9 处 `// SAFETY:` | ✅ 已修复 | `ab7f3ef` | `round1_crypto_hardening::sensitive_crypto_apis_*` + `secure_memory::tests` |
| **R4-L01..L05 (crypto)** | `era-crypto` | 解析阶段拦截 low-order X25519、`.era-cert` 拒绝尾随字节、拒绝重复/冲突 PEM 块、新增 4 个域分隔符冻结测试、裁剪 `ssh-key` 及外部工具依赖 | ✅ 已修复 | `ab7f3ef` | `round1_crypto_hardening`（19 通过）+ `Cargo.lock` 减重 282 行 |
| **R4-M06** | `era-storage` | 修复非 Unix 平台 `ReaderFileHandle` 共享游标竞态，统一位置无关读写语义 | ✅ 已修复 | `8a30556` | `era_storage::local` 读写测试 |
| **R4-M07** | `era-storage` | 实现 `LocalStorageWriter::sync_data()`，完善 `rename_replace`/`delete`/`create_staged_replace` 双目录 `fsync` 持久化 | ✅ 已修复 | `8a30556` | `era_storage::local` 原子替换与持久测试 |
| **R4-M08** | `era-storage` | `LocalStorageBackend::exists()` 改用 `symlink_metadata` 拒绝符号链接；`write_all_at` 失败不虚增 `size`；`close()` 取消安全清理；`snapshot_for_rollback` 跨设备拷贝兜底 | ✅ 已修复 | `8a30556` | `era_storage::local::tests::exists_returns_false_for_symlink_*`、`cancel_staged_close_*`、`snapshot_for_rollback_*` |
| **R4-M09** | `era-storage` | 移除 337 行死 `config.rs` 及其拉入的 `serde`/`toml` 冗余依赖 | ✅ 已修复 | `8a30556` | `-D unused-crate-dependencies` 零警告 |
| **R4-M10..M15** | `era-volume` | 修复 `read_erasure_shards` 步进与 16 MiB 界限；`volume_path` 保全含点路径；`Footer::from_bytes` 禁非零保留字节与越界偏移并新增 `footer_copies()`；浮标避开假 `ERAF` 幻数；`open_append`/`rotate_volumes`/`add_volume` 补齐 `DATA_REGION_START` 预留、分布溢出与孤儿卷清理；优化 `scan_for_typed_blocks` 防双倍读 | ✅ 已修复 | `122b96f` | `era_volume` 单元测试（92 通过）+ `append_finalize_atomicity_tests` |
| **R4-L03..L06 (volume)** | `era-volume` | 删除死字段 `uncommitted_rotated_files` 并重写 6 处弱测试为真实状态与损坏校验断言 | ✅ 已修复 | `122b96f` | `era_volume` 集成套全绿 |
| **R4-M16** | `era-codec` | LZ4 解压加 `16 MiB` 声明上限防 256 MiB 分配炸弹并对齐压缩上界；修复 RS `shard_size(usize::MAX)` 向下回绕与 `decode` 切片界限 | ✅ 已修复 | `1f04c28` | `compression::tests::r4_m16_*`、`erasure::tests::r4_m19_*` |
| **R4-M17..M19 / R4-L07** | `era-packing` | `StagingPool` 纳入索引开销校验总上限与非零 `flush_threshold`；`erasure_unpacker`/`session_erasure_builder` 禁静默丢索引与零 `original_len`；`ResilientBlockUnpacker` 修复 `< 32B` 误判与 bit-rot 恢复；`PackedChunk` 规范 LE 反序列化（移除 `bytemuck`）与强断言重写弱测试 | ✅ 已修复 | `1f04c28` | `r4_m17_*`、`r4_m18_*`、`r4_m18b_*`、`r4_m19b_*` |
| **R4-M20** | `era-ingest` | `AclData::from_bytes` 对齐归一化并设 `64 KiB`/`1024` 项上限；`DirectoryScanner` 消除 ACL 符号链接 TOCTOU、相对路径隔离 glob、跳过空根条目；`FileEntry::from_path` 防越界路径泄漏；`Catalog::add` 防溢出；确定性 chunker 测试 | ✅ 已修复 | `581e0bc` | `acl::tests::r4_m20_*`、`entry::tests::r4_m20_*`、`reader::tests::r4_m20_*` |
| **R4-M21..M23** | `era-index` | `IndexBuilder` 刷盘失败回滚/`with_batch_size` 保留缓冲/Drop 按实路径清 `.redb`/关库后删文件/`open_readonly` 不截断；`BloomFilterData`/`deserialize_meta_index` 先界限检查再对齐拷贝；全面拔除生产作弊标记字面量与 17 个纯源码文本探测测试文件 | ✅ 已修复 | `1f75f65` | `r4_m21_*`、`r4_m22_*`（`r4_index_remediation_tests.rs`） |
| **R4-M24** | `era-engine` | 保留全零 `[0;32]` Index Commitment 参与强检验，彻底拦截给无索引归档强塞伪造嵌入式索引的攻击 | ✅ 已修复 | `798cef5` | `r4_manifest_and_index_repair_tests::r4_m24_*` |
| **R4-M25..M28** | `era-engine` | 多 chunk `set_len` 按流式输出预算校验；`ExtractionContext` 强制持有 `root_dir_fd` 并校 `(dev, ino)`；单块覆盖直接同父目录原子 `renameat` 消弭无文件空窗；`Drop` 卸载同步删文件 | ✅ 已修复 | `5d1ee85` | `r4_extraction_security_tests::r4_m25_*..r4_m27_*`、`chunk_processor` |
| **R4-M29..M32 / R4-L08** | `era-engine` | Vol 0 备份头采纳后刷新 `ArchiveReader` 与矩阵状态；禁重复块掩盖缺失块；`verify` 严格校验 catalog 遍历路径与全索引失败错误；EC 单/多卷修复捕获全零与损坏长度分片并在 `RepairStats` 记录元数据修复数 | ✅ 已修复 | `d755891` | `r4_read_verify_repair_tests::r4_m29_*..r4_m32_*`、`r4_l08_*` |
| **R4-M33..M40** | `era-engine` | 多卷 checkpoint 与最终态识别；`GenericArchiveWriterBuilder` 及恢复/追加配置强校验；`checkpoint`/`recovery` 全链路 `NOFOLLOW` + 异步卸载；`RedbChunkIndex` 淘汰删除防复活；`ChunkPipeline` 异步化与非零配置钳位；小文件打包直到 flush 再标记完成 | ✅ 已修复 | `ddc85f1` | `r4_write_checkpoint_recovery_tests::r4_m33_*..r4_m40_*`、`r4_m37_*`、`r4_m38_*` |
| **R4-M41** | `era-engine` | `VolumeStage::write_catalog_to_all`（原疑为死方法） | ℹ️ 保留公开 API | `ddc85f1` | 核实已被 `adversarial_audit_v5.rs:561,577` 与 `competitor_public_path_delta.rs:184,189` 作为公开方法直接测试，应予保留 |
| **R4-M42..M44 / R4-L09** | `era-cli` | 解决 `create -C` 与 `--compact` 静默覆盖及 `--level`+`LZ4`/`None` 分支；口令立即入 `Zeroizing` 并统一一次性凭据解析去重；消除双重 `read_dir` 与多余 `canonicalize`；更新 `repair --help` 退出码 2 与 `--force` 说明 | ✅ 已修复 | `f7c650c` | `r4_cli_remediation_tests::r4_m42_*`、`r4_l09_*`、`era-cli` 530/530 |
| **R4-M45..M47 / R4-L10..L11** | `workspace`/`tests` | 全面裁剪 10+5+2+4 处未用/错位/重复依赖通过 `-D unused-crate-dependencies`；重写 8 处打印/弱测试；加固 `hygiene_guards_test` 拦截 `debug_assert*`、`!false`、`true \|\| ...`、`unused_*`/`unreachable_code` 与全仓 `thread_rng` 零容忍 | ✅ 已修复 | `d111aa2` | `-D unused-crate-dependencies` 零警告；`hygiene_guards_test`（11/11） |

---

## 三、Round 2 差分审计新增发现与闭环台账（`R2-F01..R2-F09` — 全部闭环）

| ID | 严重度 | 模块/文件锚点 | 问题摘要 | 状态 | 提交 | 回归验证证据 |
|---|---|---|---|---|---|---|
| **R2-F01** | **High** | `era-engine/src/recovery.rs` | 截断检查点路径仍调 `try_exists` 跟随符号链接且写入端无 `O_NOFOLLOW`/常规文件验证 | ✅ 已修复 | `5031ee2` | `recovery::tests::r2_f01_*` |
| **R2-F02** | Medium | `era-engine/src/recovery.rs`；`adversarial_audit_v3.rs` | `analyze`/`new`/`RecoverableWriter` 吞掉非 `NotFound` I/O 错误及 v3 两项旧 `try_exists` 字符串测试失败 | ✅ 已修复 | `5031ee2` | `recovery::tests::r2_f02_*` + `adversarial_audit_v3`（22/22） |
| **R2-F03** | Medium | `era-engine/src/writer.rs` | `collect_archive_volume_paths` 仅发现 3 位数字后缀而遗漏 `.1000`–`.65535` 兄弟卷 | ✅ 已修复 | `bcfe815` | `writer::tests::r2_f03_*` |
| **R2-F04** | **High** | `era-engine/src/writer/checkpoint_append.rs` | create-resume 零填充扫描一次读取 `remaining` 至高 GiB 级别整块内存触发 OOM | ✅ 已修复 | `5031ee2` | `checkpoint_append::tests::r2_f04_*`（`<= 64 KiB` 流式校验） |
| **R2-F05** | Medium | `era-engine/src/staged_output.rs` | `commit_staged_archive_volumes` 异常提前返回未清备份/暂存、回滚恢复失败时误删唯一保留备份、清理尾卷静默忽略非常规路径与非 `NotFound` 错误 | ✅ 已修复 | `bcfe815` | `staged_output::tests::r2_f05_*`（2 条专项单测） |
| **R2-F06** | Medium | `era-engine/src/checkpoint.rs` | `read_header_with_backup_sync` 未拦截 `< DATA_REGION_START`、`find_checkpoint_volume` 枚举索引拼接错序号、`load_from_durable_checkpoint` 漏归一化裸路径空父目录 | ✅ 已修复 | `5031ee2` | `checkpoint::tests::r2_f06_*` |
| **R2-F07** | Low/Med | `era-engine/tests/cold_recovery_bulletproof.rs` | `test_cold_recovery_basic` 以仅打印 `match` 吞掉打开结果且未纳入 `AUDITED_TESTS` | ✅ 已修复 | `bcfe815` | `cold_recovery_bulletproof`（3/3）+ `hygiene_guards_test`（11/11） |
| **R2-F08** | Medium | `README.md` | 旧 `2026-11-23` 链接、过时 `e42245c`/`3100 passed` 数据及 `42/42`、`30/30`、`26` 自相矛盾数字 | ✅ 已修复 | 文档提交 | `hygiene_guards_test::meta_gates::readme_test_statistics_are_consistent` |
| **R2-F09** | Medium | `era-engine/tests/adversarial_audit_v2.rs` | `v2_rob_07` 固定 `5000` 字节源码切片在 `5031ee2` 加固恢复校验后越界导致全量发布门禁唯一失败 | ✅ 已修复 | `a246395` | `adversarial_audit_v2`（53/53）+ 全工作区 `--workspace`（`3215/3215`） |

---

## 四、最终 5 项隔离门禁实测摘要（`feat_fly @ a246395`）

- `cargo fmt --all -- --check`：`EXIT=0`
- `cargo clippy --locked --all-targets --all-features -- -D warnings`：`EXIT=0`
- `RUSTFLAGS="-D unused-crate-dependencies" cargo check --locked --lib --bins --workspace`：`EXIT=0`
- `ulimit -n 1024 && cargo test --release --locked -p era-cli`：`21 suites, 530 passed, 0 failed, 3 ignored`（`EXIT=0`）
- `ulimit -n 1024 && cargo test --release --locked --workspace`：`189 suites/doc-tests, 3215 passed, 0 failed, 15 ignored`（`EXIT=0`）
