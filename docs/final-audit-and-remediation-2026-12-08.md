# ERA-CORE 全仓重新审计报告与 TDD 原子化修复方案（2026-12-08）

- **仓库地址**：`/home/ricardom/code/github.com/zapsaang/era-core`（目标分支 `feat_fly`）
- **审计快照**：`feat_fly @ 405843a`（`405843ae1bd9a54969e93539ab2cd8c792cf8df1`，涵盖 `178bf47..405843a` 共 10 个代码/文档提交及未追踪文档 `docs/post-quantum-*.md`）
- **仓库规模实测**：`290` 个 `.rs` 文件，合计 `172,544` 行（生产 `src/` `68,412` 行 + `tests/` `101,260` 行 + `benches/examples/` `2,866` 行 + `build.rs` `6` 行）
- **配套全量台账**：[2026-12-08 全仓问题清单与溯源台账](file:///home/ricardom/code/github.com/zapsaang/era-core/docs/issue-list-2026-12-08.md)
- **当前状态**：`R2 终版`（只审计与制定计划，未修改任何代码；已完成两轮独立事实核查、对抗复审与 TDD/原子提交修订，可交付实施）

---

## 1. 总体裁决与“已全部修复/零遗留/零技术债”自称事实核查

**结论：工程师关于“仓库全部问题已修复、所有实现正确合理不留技术债、没有任何遗留问题”的自称完全不成立。**

尽管当前 `HEAD`（`405843a`）可通过既有静态检查与发布级 CI 测试套件，且 **W1 纯 Rust `fips203 0.5` ML-KEM-768 迁移**（`d83d24d`）整体质量扎实，但经 6 组独立只读审计（逐文件通读 L0–L5 全部生产源码、测试套件、CI 配置与文档，并对照底层 crate 源码验证），在 `405843a` 共实锤确认 **75 项真实缺陷与遗留债务**：

| 严重度 | 数量 | 核心代表问题 |
|---|---:|---|
| **Critical** | **1** | `R5-C01`：`R4-H08` 索引修复偏移前向平移绕过，触发 `IndexManifest` 确定性 XChaCha20-Poly1305 `(Key, Nonce)` 复用与 Poly1305 MAC 密钥泄露风险 |
| **High** | **22** | `R5-H01` `SecureBytes::drop` 零化清空 `Vec` 长度在前致 `mlock` 永不释放；`R5-H02` `.era-tmp.` 匹配漏前导点致 `R4-H14` 防护完全失效；`R5-H03` `from_existing_retired` 掩盖真实非 EC 多卷 append 脏指针；`R5-H04` Phase 2 先发布新卷致崩溃砖化及 Phase 1 缺取消守卫；`R5-H05`/`H06` 未认证 footer 置零仍绕过 `manifest`/`committed_ends`；`R5-H07` `Threshold` 单凭据解多槽与重复槽 DoS；`R5-H08`/`H09` 提取写入特权 xattr 与元数据重解析根目录 TOCTOU；`R5-H10`..`H12` 小文件与检查点路径跟随符号链接/FIFO 死锁及无 `.era` 后缀误截断；`R5-H13` `StagingPool` 回归静默丢块；`R5-H14`/`H15`/`H16` 单卷 EC 覆写元数据、`[0;8]` `ShardHeader` 错位、擦除 EC 双 footer 仍报 `Healthy`；`R5-H17`/`H18` Bloom 0-bit panic / `k_num` DoS 及 `recover_pages_via_scan` `Θ(N³)` 自旋回归；`R5-H19` 扫描 8 MiB 读放大；`R5-H20` `"./"` 通配符回归误吞 100% 文件；`R5-H21` `precheck_durable_checkpoint_space` 同步压缩阻塞 Tokio；`R5-H22` 11+ 吞错/零断言测试逃逸门禁 |
| **Medium** | **38** | 包含 `argon2` 缺 `"zeroize"`、替换 `sharks 0.5.0` 打破 2-of-N 完备保密性、`ChunkingConfig` 校验 64× 失配、`snapshot_for_rollback` 跨区取消泄漏、LZ4 `declared_size == 0` 旁路、`PackedChunk` 65,536× 重叠条目、`FileEntry::from_path` `..` 穿越、非 UTF-8 路径碰撞、`RedbChunkIndex` 墓碑回滚与陈旧 `overrides`、`repack` 继承空口令/KDF 4× 降级/双次解锁、CI 正则被 `-c`/`-tx25519` 绕过、`fuzz.yml` 上传冲突、`era-index` 17 份源码 grep 文件未撤及多份文档事实错误 |
| **Low / TechDebt** | **14** | `writer.rs`（5,288 行 / `build()` 1,121 行）上帝对象、三套重复 EC 扫描逻辑、多处死模块（`multi_volume.rs`/`metrics_collector.rs`/`async_pipeline.rs`/`StreamingChunkerZeroCopy`/`Compact*` proto）、未标 `#[deprecated]` 空操作方法、66+ 处文档行号漂移等 |
| **合计** | **75** | **1 Critical + 22 High + 38 Medium + 14 Low/TechDebt** |

**前序宣称打假要点（具体核查详见台账 §1）：**
1. **多项前序明确标 `✅ 已修复` 的阻断缺陷未关闭或已发生回归**：`R4-H01`、`R4-H03`、`R4-H07`（回归 `Θ(N³)`）、`R4-H08`、`R4-H14`、`R4-H17`、`R4-M05`、`R4-M17`（回归丢块）、`R4-M20`（回归 `"./"`）、`R4-M23`（17 份测试文件仍在）、`R4-M29`、`R4-M37` 均经实测源码证伪（`FAIL`）。
2. **既有测试套通过不等于代码无缺陷**：多处漏洞源于回归测试自身使用了错误的模拟文件名（如 `r4_h14` 缺前导 `.`）、向底层传入了与 `era-engine` 不同的参数（如 `r4_h03` 传 `data_end_offset()`），或被 `matrix_distribution_tests` / `cli_boundary_tests` / `era-index` 的吞错空断言测试所掩盖。
3. **技术债依然显著**：`writer.rs` 单文件膨胀至 `5,288` 行，多处无调用死代码（如 `multi_volume.rs`、`metrics_collector.rs`、`async_pipeline.rs`、`Compact*` proto、`with_target_size`），`266` 处脆弱 `include_str!` 源码文本断言（含 `52` 处固定字节切片），以及 `docs/post-quantum-security-audit-2026-12-06.md` 错写 `pqcrypto-mlkem` 与 `new_keyed` 等治理债务。

---

## 2. `feat_fly @ 405843a` 基线门禁实测证据

以下基线验证均在干净提交 `405843a` 上于本地直接执行完毕（未修改任何受控文件；注：因本机 Nix/rustup 工具链中内置 `ld.lld` 指向已 GC 的 `/nix/store/pm6k2422m2xk520jf3rza89q4azjj64n-rustup-1.29.3/nix-support/ld-wrapper.sh`，构建与测试阶段通过环境变量 `RUSTFLAGS="-C linker-features=-lld"` 调用系统 `cc`/`ld` 完成链接，未修改任何项目配置）：

| 验证命令 | 退出码 | 实测结果 |
|---|---|---|
| `cargo fmt --all -- --check` | `0` | `0` 格式差异 |
| `RUSTFLAGS="-C linker-features=-lld" cargo clippy --locked --all-targets --all-features -- -D warnings` | `0` | 全工作区零警告通过 |
| `RUSTFLAGS="-C linker-features=-lld -D unused-crate-dependencies" cargo check --locked --lib --bins --workspace` | `0` | 全工作区 10 个 crate 生产目标零未用依赖警告 |
| `ulimit -n 1024 && RUSTFLAGS="-C linker-features=-lld" cargo test --release --locked -p era-cli` | `0` | `21` suites，**`547 passed, 0 failed, 3 ignored`**（18 unit + 529 active integration + 3 ignored） |
| `ulimit -n 1024 && RUSTFLAGS="-C linker-features=-lld" cargo test --release --locked --workspace` | `0` | `189` suites/doc-tests，**`3249 passed, 0 failed, 15 ignored`** |

**静态卫生门禁说明**：L1（`era-storage`）、L2（`era-codec`/`era-volume`）、L5（`era-cli`）及 `era-crypto`/`era-common`/`era-engine` 生产 `src/` 代码保持 `0` 处 `.unwrap()`/`.expect()`/`panic!`/`todo!`/`unimplemented!`；全仓生产 `src/` 唯一 `unsafe` 仍在 `crates/era-crypto/src/secure_memory.rs`；`pqcrypto-*` 已彻底从 `Cargo.toml` 与 `Cargo.lock` 清除。

---

## 3. 分层核查总览（`2026-12-04` 与 `2026-12-06/07` 闭环分布）

| 层级 / 范围 | 核查结论摘要 | 已完全闭环项（`PASS`） | 未闭环 / 回归 / 新发现（见第 4–5 节） |
|---|---|---|---|
| **L0** `era-common`, `era-crypto`, `Cargo.*` | W1 `fips203 0.5` ML-KEM-768 迁移扎实；但 `SecureBytes::drop` 导致 `mlock` 泄漏与脱锁，`argon2` 缺零化，`sharks 0.5.0` 破坏 `2-of-N` 完备保密性，`ChunkingConfig` 与 `FastCDC` 64× 失配 | W1 (`d83d24d`/`0f0956c`), `R4-M03`, `R4-M04`, `R4-L01..L05` | `R5-H01`, `R5-M01..M04`, `R5-L01..L04`, `R5-L11` (部分) |
| **L1–L2** `era-storage`, `era-codec`, `era-volume` | `era-storage` 总体稳健但跨设备快照缺原子与取消保护；`era-codec` LZ4 上限台账错写且 `declared_size=0` 可绕过；`era-volume` `R4-H03` 在真实引擎输入下失效、`R4-H01` Phase 2 崩溃窗口与 Phase 1 取消泄漏未解、扫描有 8 MiB 读放大及 `[0;8]` `ShardHeader` 错位 | `R4-M06`, `R4-M07`, `R4-M09`, `R4-M11..M13`, `R4-L03..L06` | `R5-H03`, `R5-H04`, `R5-H15`, `R5-H19`, `R5-M05..M08`, `R5-L05..L06`, `R5-L11` (部分) |
| **L3** `era-packing`, `era-ingest`, `era-index` | 发现 3 项严重回归：`StagingPool::push` 静默丢块、`DirectoryScanner` `"./"` 误滤 100% 文件、`recover_pages_via_scan` `Θ(N³)` 自旋；另发现 Bloom 45B Panic / 46B CPU DoS、`PackedChunk` 65536× 重叠、`..` 穿越、非 UTF-8 碰撞与 17 份未撤源码测试 | `R4-M18`, `R4-M19`, `R4-H05`, `R4-H06`, `R4-M21` | `R5-H13`, `R5-H17`, `R5-H18`, `R5-H20`, `R5-M09..M15`, `R5-M37`, `R5-L12` |
| **L4** `era-engine` | `R4-H08` 存在前向平移 Nonce 复用（Critical）；`R4-H14` `.era-tmp` 守卫缺前导点失灵；`R4-C01`/`H04`/`M26`/`H17`/`M29`/`M37` 均存残余旁路或未卸载热路径；`Threshold` 解锁缺提供方去重；单卷 EC 修复可覆写尾部元数据；提取还原特权 `xattr` | `7bf5b72`, `R4-H09..H11`, `R4-H15`, `R4-H16`, `R4-H19`, `R4-M25`, `R4-M27`, `R4-M30`, `R4-M32`, `R4-M40..M41`, `R2-F01..F04`, `R2-F06` | `R5-C01`, `R5-H02`, `R5-H05..H12`, `R5-H14`, `R5-H16`, `R5-H21`, `R5-M15..M29`, `R5-M33`, `R5-L07..L10`, `R5-L13..L14` |
| **L5 / CI / Docs** `era-cli`, `tests/`, `.github/`, 文档 | 混合门限与 `--allow-legacy-x25519` 落地；但 `repack` 继承空口令/暗降 KDF/二次开档、`keygen` 非原子写与非 UTF-8 损坏、11+ 吞错空测试逃逸门禁、CI 正则绕过、`fuzz.yml` 冲突与多文档事实偏差 | `0f4a536`, 门限基础 (`5347e5d` 部分), `--allow-legacy-x25519` CLI 校验 | `R5-H22`, `R5-M30..M38` |

---

## 4. 关键高危缺陷机理纵深剖析（Critical 与 High 核心聚类）

### 4.1 密码学与密钥内存安全聚类（`R5-C01`, `R5-H01`, `R5-H02`, `R5-H07`）
- **确定性 Nonce 复用双通道**：
  1. **索引修复前向平移（`R5-C01`，Critical）**：`plan_index_repairs`（`catalog_repair.rs:413-691`）在允许重新派生并加密 `IndexManifest` 时，仅校验尾界对齐于未认证的 `Footer`/`file.size()` 且左界采用 `>=` 不等式。因 `MetaIndex::commitment_bytes` 主动把 `physical_offset` 置 `0`，将 Vol 1 尾部整体前移 `+64` 字节后，原 `(Key, Nonce)` 将直接加密含新偏移的新明文 `M2`，一次捕获 `M1 XOR M2` 与 Poly1305 一次性密钥。
  2. **COW 续写 `.era-tmp.` 哑弹守卫（`R5-H02`）**：`LocalStorageBackend` 始终写前导点文件 `.arc.era.era-tmp.<pid>.<seq>`，而 `writer.rs:666-670` 用无前导点文件名比对，使所有真实崩溃残片均被忽略并在后续追加时同 `(VK, salt, block_id, volume_index)` 重放确定性 nonce。
- **密钥内存锁与门限约束缺陷**：
  - `SecureBytes::drop`（`R5-H01`）在解锁前先调用 `Vec::zeroize()` 把 `len` 变 `0`，令 `PAGE_LOCKS` 永不解锁并导致后续页面重用时误以为已锁定。
  - `auth.rs:215-240`（`R5-H07`）未防止单凭据解锁多个 `Threshold` 槽，亦会被未认证重复槽触发 `InvalidKey` 拒服务；外加 `argon2` 缺 `"zeroize"`（`R5-M01`）及 `sharks 0.5.0` 排除 `0` 系数（`R5-M02`）。

### 4.2 容器完整性、降级旁路与持久原子性聚类（`R5-H03`..`H06`, `R5-H14`..`H16`, `R5-M22`）
- **未认证 `Footer` 仍可篡改降级**：无论 `ArchiveReader::load_manifest()`（`R5-H05`，清零指针+`block_count=0`/擦除 EC 双 footer 迫使 `manifest=None`）还是 `RecoveryManager::truncate_to_checkpoint_with_manifest`（`R5-H06`，将已认证 `manifest` 校验放在 `if footer.has_manifest()` 内）以及 `verify()` 对双 footer 全毁 EC 卷或分叉/旧序兄弟 manifest 的静默放行（`R5-H16`/`R5-M22`），本质均是**过度信任无密钥 BLAKE3 `Footer` 的存在性作为跳过密码学约束的开关**。
- **卷池与 EC 写/修原子性缺口**：`RetiredVolumeState` 把 `>= retained_end` 的脏指针清零导致非 EC 无轮转 append 漏写 `Vol 0`（`R5-H03`）；`VolumePool::finalize` Phase 2 先换新卷后换旧卷存在电源故障砖化窗口，Phase 1 `mem::take` 后无 Drop 守卫泄漏暂存（`R5-H04`）；单卷 EC 修复缺 `erasure_data_end` 上限与 `[0;8]` 零头拦截可直接覆写 Catalog/Manifest（`R5-H14`/`H15`）。

### 4.3 路径安全、符号链接/FIFO TOCTOU 与本地提权聚类（`R5-H08`..`H12`, `R5-M09`, `R5-M11`, `R5-M20`..`M21`）
- **提取阶段**：`apply_extracted_metadata` 未限定 `xattr` 命名空间，导致恢复 `security.capability` 突破 `& 0o777` setuid 防线（`R5-H08`）；同时 `apply_extracted_metadata` 与 `sync_extracted_directories` 重新按路径 `canonicalize`，绕过已钉死的主目录 `root_dir_fd`（`R5-H09`）；提取未校验块内 chunk hash（`R5-M20`）；`Drop for ExtractionContext` 漏清理 `created_output_paths`（`R5-M21`）。
- **归档与恢复发现阶段**：`writer.rs` 小文件打包分支未走 `O_NOFOLLOW | O_NONBLOCK` 暴露竞态读取与 FIFO 死等（`R5-H10`）；`checkpoint.rs` `open_regular_file_no_follow` 漏 `OFlags::NONBLOCK`（`R5-H11`）；无 `.era` 后缀路径跨 `append`/`Resume`/`Abort`/`StartFresh` 全盘误判导致覆写卷 0（`R5-H12`）。

### 4.4 L3 逻辑/性能回归与 DoS/并发阻塞/门禁缺口聚类（`R5-H13`, `R5-H17`..`H22`）
- **3 处 `2026-12-04` 明确回归**：`StagingPool::push` 在 `[256MiB-67, target_size-1]` 静默丢块（`R5-H13`）；`IndexReader::recover_pages_via_scan` 每页用 `Vec::contains` 扫描剩余键导致 `Θ(N³)` 自旋（`R5-H18`）；`DirectoryScanner::should_include` 拼 `"./"` 使 `".*"` 通配符吞掉 100% 文件（`R5-H20`）。
- **DoS 与同步阻塞**：`BloomFilterData::to_bloom` 45B 除零 panic / 46B 40s+ CPU 死转（`R5-H17`）；`scan_for_typed_blocks` 1/256 概率 8 MiB 读放大与全零重置（`R5-H19`）；`precheck_durable_checkpoint_space` 与多处 L3/L4 热路径直接阻塞 Tokio 工作线程（`R5-H21`/`R5-M15`）。
- **测试门禁失守**：`hygiene_guards_test` 仅查 24 项固定白名单，放行 `cli_boundary_tests`、`matrix_distribution_tests` 与 `era-index` 内 11+ 吞错/零断言测试（`R5-H22`）以及全仓 17 份未撤源码 grep 文件（`R5-M37`）。

---

## 5. 分层原子化 TDD 修复实施计划（`Commit 01..20`，严格 L0 → L5 演进）

> **全局铁律（每个提交必须同时满足）：**
> 1. **严格先红后绿 TDD**：先写出必然在当前 `HEAD 405843a` 失败的回归测试（`RED`），只做最小根因修改（零 `#[allow(...)]`、零临时绕过），跑绿后**永久保留**该回归测试。
> 2. **零域标签/格式破坏**：严禁修改任何已冻结的 AAD / HKDF / Commitment / Nonce 域分隔符，保持既有 v8.2 归档与 PEM 密钥完全可读兼容。
> 3. **单提交独立可编译可测**：每个提交在自身完成时必须通过 `cargo fmt --all -- --check`、对应 crate `clippy -D warnings` 及受影响测试集。
> 4. **全量映射**：下文 `20` 个原子提交 100% 闭环全部 `75` 项发现，无遗漏孤儿 ID。

### 5.1 L0 层提交（`Commit 01..03`）

| Commit | 主题与闭环 ID | 改动文件与关键符号 | RED 测试（`405843a` 必红） | 最小根因修复与 GREEN 验证 |
|---|---|---|---|---|
| **Commit 01** | `fix(common): align ChunkingConfig bounds, validate BlockLocation, default ErasureCodeConfig, and bound proto TryFrom` <br>闭环：`R5-M03`, `R5-M04`, `R5-L03` | `crates/era-common/src/{config.rs, conversion.rs, types/block.rs}` (`ChunkingConfig`, `BlockLocation`, `ErasureCodeConfig`, `ArchiveConfig::try_from`) | ① `ChunkingConfig { min_size: 1, avg_size: 1, max_size: 1 }` 与 `max_size = 32 MiB` 传入 `validate()`/`try_from()` 断言 `Err`；② 反序列化 `data_shards=0` JSON 测 `BlockLocation::validate().is_err()`；③ `serde_json::from_str::<ArchiveConfig>(r#"{"erasure":{"data_shards":6}}"#)` 断言 `Ok`；④ 畸形 10,000 项 `proto::BlockLocation`/`BlockChunkIndex` 提前拒收；⑤ 统一 `ArchiveConfig::try_from` 错误变体并同步 `conversion.rs:732,747`。 | 同步 `FastCDC v2020` 上下界（64..1M / 256..4M / 1024..16M）；增 `BlockLocation::validate()`；`ErasureCodeConfig` 加 `#[serde(default, deny_unknown_fields)]`；`TryFrom` 先判 `.len()` 后 `.collect()`。<br>`cargo test --locked -p era-common` |
| **Commit 02** | `fix(crypto): fix SecureBytes mlock drop/rollback, enable argon2 zeroize, and harden PEM edge cases` <br>闭环：`R5-H01`, `R5-M01`, `R5-L01`, `R5-L02`, `R5-L04` | `Cargo.toml`、`crates/era-crypto/src/{secure_memory.rs, kdf.rs, pem_support.rs}` | ① `secure_memory.rs::tests` 中在 `buf.is_locked()`（或 `check_mlock_available()`）下检查私有 `page_locks().lock()` 断言 `SecureBytes::drop` 后页对齐地址 `(ptr & !(page_size() - 1))` 引用计数回落至分配前基线；② `kdf::tests` 编译期 `assert_zeroize::<argon2::Block>()`；③ `rollback_acquired_pages` 解锁失败模拟保持表项同步；④ 注入 PBKDF2-HMAC-SHA1 PEM 断言返回 `InvalidFormat`（非 `Decryption`）；⑤ `load_hybrid_public_key_from_pem_string` 混入 `PUBLIC KEY` 块断言 `Err`。 | `SecureBytes::drop` 缓存 `len` 切片清零后再 `unlock_range`（或改 `Box<[u8]>`）；`rollback_acquired_pages` 先 `os_munlock` 后删表；`argon2` 启 `zeroize` 且 `derive_key` 用 `Zeroizing<Vec<Block>>` + `hash_password_into_with_memory`；预分配 PEM 缓冲并细分 PKCS#8 算法错误与混合块校验。<br>`cargo test --locked -p era-crypto` |
| **Commit 03** | `fix(crypto): replace sharks 0.5.0 with constant-time GF(256) Shamir secret sharing` <br>闭环：`R5-M02` | `Cargo.toml`、`Cargo.lock`、`crates/era-crypto/{Cargo.toml, src/key_session.rs}`、`crates/era-engine/Cargo.toml`（`:53` 未使用 dev-dep）及 `crates/era-engine/tests/{competitor_audit,second_audit,third_audit}.rs` 注释同步 | ① 对 `[0u8; 32]` 执行 10,000 次 `2-of-2` 拆分，统计 `share[1..]` 中出现 `0x00` 字节频率 `> 0`（`sharks 0.5.0` 下恒为 `0`）；② 固化 `sharks 0.5.0` 生成的真实 33B 分片向量验证跨版本重建 `100%` 一致。 | 用同不可约多项式 `0x11d` 的常时间俄式农夫乘法 GF(256) Shamir 替换 `sharks`（`OsRng` 全域 `0..=255` 采样与全 `Zeroizing`），从根 `Cargo.toml`、`era-crypto/Cargo.toml` 与 `era-engine/Cargo.toml` 同步移除 `sharks` 依赖并裁剪 `Cargo.lock` 内 `sharks`/`hashbrown 0.9.1`/`ahash 0.4.8`。<br>`cargo test --locked -p era-crypto -p era-engine --test competitor_audit` |

### 5.2 L1–L2 层提交（`Commit 04..06`）

| Commit | 主题与闭环 ID | 改动文件与关键符号 | RED 测试（`405843a` 必红） | 最小根因修复与 GREEN 验证 |
|---|---|---|---|---|
| **Commit 04** | `fix(storage,codec): stage cross-device rollback snapshots, harden temp/empty-write handling, and close LZ4 zero-len bypass` <br>闭环：`R5-M05`, `R5-M06`, `R5-L05` (storage) | `crates/era-storage/src/{local.rs, traits.rs}`、`crates/era-codec/src/compression.rs` | ① 跨设备快照取消（drop future）与 `traits.rs` 短读断流断言零残留并报 `UnexpectedEof`；② 预置 `.target.era.era-tmp.{pid}.0` 符号链接断言 `create_staged_replace` 仍成功；③ `write_at(1000, &[])` 后校验 `current_size()` 不虚增；④ `LZ4Compressor::default().decompress(&[0,0,0,0,0x0F])` 与 `&[0,0,0,0,0x00,0x00]` 均返回 `Err`（同时断言 `compress(b"")` 输出 `[0,0,0,0,0x00]` 解压往返成功）。 | `snapshot_for_rollback` 回退拷贝先写带 `StagedCleanupGuard` 临时文件再 `hard_link`+删临时文件；`make_staged_path` 引入 `OsRng` 并重试非普通文件碰撞；Unix 用 `linkat(..., 0)`；空写立即返回；`validate_lz4_block_len` 要求末字节 `(token & 0x0F) == 0`，`declared_size == 0` 允许空荷载或单零字节 `[0x00]`（匹配 `lz4_flex 0.13`）并对其他荷载走 `decompress_into` 拒收。<br>`cargo test --locked -p era-storage -p era-codec` |
| **Commit 05** | `fix(volume): fix RetiredVolumeState rewrite detection, Phase-1/2 finalize atomicity, and rotate_volumes error safety` <br>闭环：`R5-H03`, `R5-H04`, `R5-M07` | `crates/era-volume/src/{writer.rs, volume_pool.rs}` | ① 传 `retained_end = DATA_REGION_START`（`< catalog_offset`）模拟非 EC 2 卷无轮转 append，断言重开 `Vol 0` 旧指针全部为 `0`；② Phase 1 `Pending` 取消 `finalize()` 断言无 `.era-tmp` 遗留；③ 预植 `.era-rollback.{pid}.0` 后 Phase 2 成功；④ `rotate_volumes` 第 2 卷 `close` 注错不丢未退休句柄。 | `RetiredVolumeState` 增加基于原始 `footer` 的 `on_disk_needs_rewrite`；`pending_staged` 即时接入 Phase-1 Drop 守卫；新卷重命名前入 `published_new`；回滚快照含 `OsRng`+重试；明确并落地多卷轮转崩溃与卷恢复不变量（不留不可开死归档）；`rotate_volumes` 延迟提交状态字段。<br>`cargo test --locked -p era-volume` |
| **Commit 06** | `fix(volume): harden read_erasure_shards, bound block scan amplification, align checkpoint footer bounds, and fix distribution overflows` <br>闭环：`R5-H15`, `R5-H19`, `R5-M08`, `R5-L05` (volume), `R5-L06` | `crates/era-volume/src/{reader.rs, writer.rs, volume_pool.rs, header.rs, distribution.rs, lib.rs}` | ① 全零 `[0;8]` `ShardHeader` 在 `read_erasure_shards` 判 `None` 且后续分片正常；② 2 MiB 随机卷 `scan_for_typed_blocks` 读字节受线性上限、256 KiB 全零卷不被重置、紧邻 2 字节假头有效块不漏；③ `commit_checkpoint(100)` 拒收，固定容量 `commit_checkpoint` 后毁主头可用备份恢复；④ `distribution` 极大 `usize` 不 panic；⑤ `<128B` 读回与 `"/"`/`"."` 路径边界不 panic；⑥ 4095B 边界超头传入 `VolumeWriter::create`/`VolumePool::create` 在写盘前即失败且不留 0B 孤儿文件。 | 拒收 `length == 0` 的 `ShardHeader`；收紧 `scan_for_typed_blocks` 无魔数 `ShardHeader` 盲扫条件并加窗口缓冲与回退步进；`commit_checkpoint` 对称校验边界并写固定卷备份超头；`write_canonical_block` 先查 `block_count` 并在部分写错同步 `position`；修复 `distribution` 无溢出模加；`SuperHeader::new` 补 `config.validate()?`、`TryFrom` 拒 `AnyOfN` 非零 `threshold`，而在 `VolumeWriter::create`/`VolumePool::create` 写盘前执行最坏变长头 `to_bytes()?` 预检（完整保留 `coverage_gap_audit.rs:271-290` 既有契约）。<br>`cargo test --locked -p era-volume` |

### 5.3 L3 层提交（`Commit 07..09`）

| Commit | 主题与闭环 ID | 改动文件与关键符号 | RED 测试（`405843a` 必红） | 最小根因修复与 GREEN 验证 |
|---|---|---|---|---|
| **Commit 07** | `fix(packing): prevent StagingPool chunk drop near max cap and reject overlapping PackedChunk entries` <br>闭环：`R5-H13`, `R5-M10` | `crates/era-packing/src/{staging_pool.rs, packed_chunk.rs}` | ① `StagingPool::new(2, MAX_STAGING_TARGET_SIZE)` 依次推入 `100B` 与 `MAX_STAGING_TARGET_SIZE - 32` 后 flush，断言两块均返回且无空 `PackedBlock`；② 构造 2 条均指向 `offset=0, size=5` 的 `PackedChunk` 断言 `deserialize` 返 `Err(InvalidData)`。 | `StagingPool::push` 先判单块加索引头是否超 `MAX_STAGING_TARGET_SIZE` 并走 `pack_single`；`PackedChunk::deserialize` 强制校验顺序连续且互不重叠、末偏移恰等于 `total_data_size`。<br>`cargo test --locked -p era-packing` |
| **Commit 08** | `fix(ingest): fix should_include dot-glob regression, pin metadata inode/is_file, block '..' traversal, fix non-UTF8 collision, and bound streaming reads` <br>闭环：`R5-H20`, `R5-M09`, `R5-M11`, `R5-M12`, `R5-M14` | `crates/era-ingest/src/{reader.rs, entry.rs}` | ① `exclude_patterns: [".*"]` 保留 `README.md` 仅排 `.hidden` 且 `["*.log"]` 拦截 `secret\x80.log`；② `FileEntry::from_path` 拦截 `sub/../secret.txt`；③ 双非 UTF-8 字节文件名不坍缩同名；④ 流式增长超 `max_size` 分块不超界；⑤ 非普通文件或 `(dev, ino)` 失配跳过/报错。 | 撤除 `"./"` 前缀（支持前导 `"**/"` 变体匹配根级文件），非 UTF-8 路径按 `exclude` 拒收或字节校验；共享单次 `stat` 校验 `(dev, ino)` 与 `is_file()`；校验 `strip_prefix` 无 `ParentDir`/`RootDir`/`Prefix`；`TryFrom<&FileEntry>` 拒收无损非 UTF-8（或扩展 proto）；小文件快路径限 `take(limit + 1)` 无缝转流式。<br>`cargo test --locked -p era-ingest` |
| **Commit 09** | `fix(index): bound Bloom filter k_num/zero-bits, eliminate O(N^3) cold-recovery spin, and skip corrupt IndexPage blocks` <br>闭环：`R5-H17`, `R5-H18`, `R5-M13` | `crates/era-index/src/{bloom_serde.rs, reader.rs}` | ① 45B `len=0` 与 46B `k_num=u32::MAX` `BloomFilterData` 在 `to_bloom()` 报 `Err(IndexError)`；② `N=2000` 元数据页 `recover_pages_via_scan` 在 `< 500ms` 完成（覆盖前序 epoch 干扰页）；③ 前置损坏 `IndexPage` 时冷恢复仍成功。 | `to_bloom` 强制 `bloom.len() > 0 && 1 <= k_num <= 64`；`recover_pages_via_scan` 以 `O(1)` 先试 1–2 个提示 ID、未中时惰性遍历剩余键并用 `Arc` 共享 bounds；损坏 `IndexPage` 告警跳过由汇总阶段判断完备性。<br>`cargo test --locked -p era-index` |

### 5.4 L4 层提交（`Commit 10..16`）

| Commit | 主题与闭环 ID | 改动文件与关键符号 | RED 测试（`405843a` 必红） | 最小根因修复与 GREEN 验证 |
|---|---|---|---|---|
| **Commit 10** | `fix(engine): enforce distinct threshold providers, resist duplicate slots, propagate header errors, and bound KDF work` <br>闭环：`R5-H07`, `R5-M24` | `crates/era-engine/src/auth.rs` | ① 两槽同口令 `Threshold(2)` 头部用单提供方解锁返 `ThresholdNotMet`；② `[slot_0, slot_0, slot_1]` 重复槽头部用 `[P0, P1]` 成功解锁；③ `kdf_memory_cost = u32::MAX` 槽位 `unlock_header_session` 返 `CorruptedHeader` 而非 `InvalidKey`。 | 维护 `used_providers: Vec<bool>` 并检验 `providers.len() >= t` 与分片 `x` 坐标去重；收齐 `t` 份去重有效分片后提前结束；传播 `CorruptedHeader`/`Deserialization` 结构错误并限制总 Argon2id KDF 预算。<br>`cargo test --locked -p era-engine --test certificate_auth_tests` |
| **Commit 11** | `fix(engine): eliminate index repair nonce reuse, close footer-strip manifest bypasses, and detect wiped EC footers/forked manifests` <br>闭环：`R5-C01`, `R5-H05`, `R5-H16`, `R5-M22` | `crates/era-engine/src/{reader/catalog_repair.rs, reader.rs, repair.rs}` | ① Vol 1 尾块整体前移 `+64` 字节破坏 `IndexManifest` 测 `repair_archive` 返 `IntegrityError`（`R5-C01`），另覆盖轮转卷与多块分片检查点正常修复回归；② footer 全清零且置 `block_count=0` 测 `ArchiveReader::open` 拒收（兼容既有 `find03_header_recovery.rs:176-200` 预期 `IntegrityError`）；③ 擦除 EC 卷 1 双 footer 测 `verify()` 报 `Degraded`；④ 同 `finalize_sequence` 分叉 manifest 报 `IntegrityError`、旧序副本报 `Degraded`。 | 在 `plan_index_repairs` 拒收空 `manifest.volume_committed_ends`，并从已认证 `committed_end` 起实施零未认证间隙链式锚定：仅当目标卷为活跃世代 slot-0（`target_seq == active_start_seq`）且 `last_checkpoint_offset >= committed_end` 时，AEAD 验真根检查点块（内联要求 `last_checkpoint_offset == committed_end`，多块分片要求解密 `chunk_locs` 以 `BlockHeader::SIZE + enc_size` 从 `committed_end` 零间隙连续至 `last_checkpoint_offset`）得出 `auth_pre_catalog_end = last_checkpoint_offset + BlockHeader::SIZE + root_enc_len`，其余情况取 `committed_end`；强制 `catalog_offset == auth_pre_catalog_end`、`auth_catalog_span > 0` 与 `target_index_start == catalog_offset + auth_catalog_span`（且 `chain_end <= target_index_start`），锁死 `target_page_offsets` 唯一性实现零线格式破坏且杜绝 nonce 复用；`load_manifest()` 把 `backup_header_offset >= DATA_REGION_START` 纳入定型标志且拒收标准打开下的无 manifest 降级与同序分叉；`verify()` 与修复计划不再跳过 `footer == None` 或残缺活卷指针。<br>`cargo test --locked -p era-engine --test r4_manifest_and_index_repair_tests --test find03_header_recovery` |
| **Commit 12** | `fix(engine): fix .era-tmp dot matching, normalize volume_path(0), harden small-file/checkpoint O_NONBLOCK, and fix recovery/GenericBuilder` <br>闭环：`R5-H02`, `R5-H06`, `R5-H10`, `R5-H11`, `R5-H12`, `R5-M27`, `R5-M28`, `R5-L10` | `crates/era-engine/src/{writer.rs, checkpoint.rs, recovery.rs}`、`crates/era-engine/tests/r4_write_checkpoint_recovery_tests.rs` | ① 真实带前导点 `.arc.era.era-tmp.99999.0` 阻断 COW append；② `Some(&manifest)` + `manifest_offset=0` 拦截 `truncate_to_checkpoint_with_manifest`；③ `<16 KiB` 符号链接及 `mkfifo` 在 `add_file`/`discover`/`StartFresh` `<1s` 报错不挂死；④ 无 `.era` 后缀 2 卷路径正确触发 `append`/`Abort`/`StartFresh`；⑤ 裸文件名 `"bare.era"` append 成功；⑥ `GenericArchiveWriterBuilder` 拒全空格密码。 | 匹配剥离前导 `.` 且用 `volume_path(..., 0)` 贯穿 `writer.rs` 与 `discover_archive_volumes_sync`；移出 `manifest` 校验至 `if footer.has_manifest()` 外；小文件path与 `open_regular_file_no_follow` 统一 `O_NOFOLLOW \| O_NONBLOCK` + `is_file()` + fd-xattr；修复 `parent_dir_or_dot`、传播/告警 `StartFresh` 删除错及 `GenericArchiveWriterBuilder` `Zeroizing`。<br>`cargo test --locked -p era-engine --test r4_write_checkpoint_recovery_tests` |

| **Commit 13** | `fix(engine): restrict restored xattrs to user.*, reuse pinned root_dir_fd for metadata, verify extracted chunk hashes, and clean created files on drop` <br>闭环：`R5-H08`, `R5-H09`, `R5-M20`, `R5-M21`, `R5-L08` | `crates/era-engine/src/{reader.rs, chunk_processor.rs}` | ① 提取含 `"user.safe"` 与 `"security.capability"` 断言特权键跳过/拒绝；② 钉死 `root_dir_fd` 后替换 `output_dir` 符号链接指向 `0o600` 受害文件断言权限不变；③ 载荷与 chunk hash 不匹配的合法 AEAD 块断言 `extract_all()` 报 `IntegrityError`、`verify()` 报 `files_verified == 0`；④ `Drop` 清理未提交 `created_output_paths`；⑤ `"."` 与 `""` 目录项在 `verify`/`extract` 均被拒绝。 | `apply_extracted_metadata` 限定 `"user."` 命名空间并直接接收 `ExtractionContext` 已钉死 `root_dir_fd`（`sync_extracted_directories` 同理）；`ExtractionContext::process_chunks` 校验 BLAKE3 块哈希；`VerificationContext` 失配后 `continue`；`Drop` 卸载清理剩余 `created_output_paths`；共享 `validate_safe_relative_entry_path` 并移除 `volume_readers[0]` 回退。<br>`cargo test --locked -p era-engine --test r4_extraction_security_tests` |
| **Commit 14** | `fix(engine): bound single-vol EC repair, restore stripe prefixes, reject zeroed matrix shards, fix backup-header adoption, iterator loops, and repair stats` <br>闭环：`R5-H14`, `R5-M16`, `R5-M17`, `R5-M18`, `R5-M19`, `R5-M23`, `R5-L07`, `R5-L09` | `crates/era-engine/src/{repair.rs, reader.rs, block_iter.rs, erasure_scan.rs}` | ① 单卷 EC 修复不越界覆写 Catalog；② 破坏 2+1 EC 分片 0 前缀修完再坏分片 1 仍可修复；③ 2+2 EC 4 卷前 2 卷置零修复 `shards_repaired == 2`；④ 毁卷 0 主头压缩/卷数后 `verify`/`extract`/`repair` 均通；⑤ 2+1 `ErasureBlockIterator` 注错与 `check_commit_or_end!` 终止；⑥ 尾加 64B 垃圾 `footers_repaired == 1`；⑦ `dry_run` `shards_repaired == 0`、`continue_on_error: false` 传错、不可修非 EC 写入前即停。 | 钳位 `erasure_data_end` 并于分片 `Some` 分支强校 `payload_end <= erasure_data_end`；写回权威 `stripe_lengths` 前缀；矩阵预扫描复用 `probe_prefix_step` 拒绝 `length==0`；补齐 `refresh_cached_header_fields` 全字段与 `repair.rs` 采纳后分派；修复迭代器错误终止与 `ErasureConfig::new`；统一 `dry_run` 与非 EC 预先失败校验。<br>`cargo test --locked -p era-engine --test r4_read_verify_repair_tests` |
| **Commit 15** | `fix(index,engine): make checkpoint precheck async/single-pass, offload remaining async-blocking paths, and fix RedbChunkIndex tombstone/override races` <br>闭环：`R5-H21`, `R5-M15`, `R5-M26` | `crates/era-engine/src/{write_pipeline.rs, checkpoint.rs, writer.rs, chunk_index.rs}`、`crates/era-index/src/{builder.rs, reader.rs}` | ① 单线程 Tokio 心跳测试跑大检查点 `commit_checkpoint()` 与 16 MiB Zstd+EC 归档最大延迟 `< 100ms`；② `RedbChunkIndex`: `put(h,l1)->delete(&h)->put(h,l2)->put(h,l3)` 断言 `get == l3`，且 `put` 报错后不复活已删 `l1`。 | `encode_checkpoint_envelope_async` 返 `EncodedCheckpoint` 供预检复用消除双压与 Tokio 阻塞；将 `WritePipeline` 压缩/AEAD/RS、`add_path` `canonicalize`/`xattr`、`IndexBuilder::finalize` 与直读 `IndexPage` 循环卸载至 `spawn_blocking`；串行化 `RedbChunkIndex` 内存映射与墓碑提交时序。<br>`cargo test --locked -p era-index -p era-engine` |
| **Commit 16** | `fix(engine): canonicalize preexisting_targets in staged commit, support non-readable file modes in repack, and add single-open repack_archive_from_reader` <br>闭环：`R5-M25`, `R5-M29`, `R5-M33` (engine) | `crates/era-engine/src/{staged_output.rs, repack.rs, reader.rs}` | ① 向 `commit_staged_archive_volumes` 传相对/符号链接父目录 `preexisting_targets` 验证刚提交 Vol 0 存活；② 归档 `0o200` 仅写文件后非 root `repack` 成功并保模式；③ `repack_archive_from_reader` 不重复触发源 `try_unlock`。 | 规范化 `preexisting_targets` 父目录，交换后先 `sync_parent_dir`；为 `repack` 提取提供保权可读过渡并在重新写回目录时保留真实 mode；补全 `RepackOptions` 便捷封装并新增 `repack_archive_from_reader`。<br>`cargo test --locked -p era-engine --test r4_repack_security_tests` |

### 5.5 L5 CLI、技术债清理、测试门禁与文档治理提交（`Commit 17..20`）

| Commit | 主题与闭环 ID | 改动文件与关键符号 | RED 测试（`405843a` 必红） | 最小根因修复与 GREEN 验证 |
|---|---|---|---|---|
| **Commit 17** | `fix(cli): close repack empty-password/KDF-downgrade/double-unlock gaps, enforce early multi-cred checks, and harden keygen/create atomicity` <br>闭环：`R5-M31`, `R5-M32`, `R5-M33` (CLI), `R5-M35`, `R5-M36` | `bins/era-cli/src/{main.rs, commands.rs}`、`bins/era-cli/tests/cli_integration_tests_comprehensive.rs` | ① 空口令源无 `--dest-password` 跑 `repack` 必拒；② 256 MiB KDF 归档 `repack` 后 `era info` 仍示 `262144`；③ 含 `Fido2Hmac` 槽归档测 `era info` 与 `repack` 拒收；④ `repack --dest-password a --dest-password b` 缺源口令、闭 stdin 提前失败不触发解锁；⑤ 非 UTF-8 `keygen -f` 与 `.pub` 为目录拒写不留私钥；⑥ `create` 中途出错释放 `writer` 后再删净未暂存卷；⑦ 统计源归档 `try_unlock` 仅一轮。 | 禁止继承空口令入新档；继承源 `encryption` KDF（或加 `-C/--config`）；接 `repack_archive_from_reader` 消双解锁；提前 `threshold.is_none()` 多凭据与显式目标检查并排正 `check_threshold_duplicates` 顺序；`OsString` 拼 `.pub`、同台暂存双密钥、CSPRNG 临时名；先 `drop(writer)` 再 `spawn_blocking` 清理；交互门限 `2..=N` 补确认。<br>`cargo test --locked -p era-cli` |
| **Commit 18** | `test(workspace): rewrite silent/zero-assertion tests, generalize hygiene failure-channel gate across all suites, and eliminate source-grep tests` <br>闭环：`R5-H22`, `R5-M37` | `crates/era-engine/tests/hygiene_guards_test.rs`、`bins/era-cli/tests/cli_boundary_tests.rs`、`crates/era-engine/tests/{matrix_distribution_tests.rs, competitor_vulnerability_audit.rs, checkpoint_block_id_test.rs, adversarial_audit_v*.rs, second_audit.rs, third_audit.rs, fourth_audit.rs, ...}`、`crates/era-index/tests/*`、`bins/era-cli/tests/*` | 泛化 `hygiene_guards_test::audited_tests_have_a_failure_channel` 扫全仓 `crates/*/tests/` 与 `bins/*/tests/`，现状立刻检出 11+ 吞错/空测与 17 份 `era-index` 源码文本测试（RED）。 | **须先于 Commit 19 执行**：全量改写 `cli_boundary_tests`、`matrix_distribution_tests` 等 11+ 空测试为硬行为断言；移除或行为化 17 份 `era-index` 源码探测、52 处固定字节 `include_str!` 切片及 33 处 `include_str!("../src/writer.rs")` 源码断言；清理冗余测试导入并移除 `#![allow(unused_imports, dead_code)]`。<br>`cargo test --locked --workspace` |
| **Commit 19** | `refactor(workspace): remove verified dead code/modules, deprecate no-op checkpoint stubs, unify EC scan logic, and modularize writer::build` <br>闭环：`R5-L11`, `R5-L12`, `R5-L13`, `R5-L14` | `era_common.proto`、`config.rs`、`erasure.rs`、`era-volume/src/{multi_volume.rs, volume_pool.rs}`、`era-packing/src/*`、`era-ingest/src/chunker_zerocopy.rs`、`era-index/src/{reader.rs, builder.rs}`、`era-engine/src/{checkpoint.rs, metrics_collector.rs, async_pipeline.rs, recovery.rs, writer.rs, block_iter.rs, repair.rs, erasure_scan.rs}` 及受影响测试/基准：`era-common/tests/compact_proto_schema.rs`、`era-volume/tests/{adversarial_audit_v27,atomicity_failure_full,atomicity_stress,performance}.rs`、`era-ingest/{tests/{chunker_config_validation,zerocopy_integration}.rs, benches/streaming_memory_bench.rs}`、`era-index/tests/adversarial_audit_v{3,12,18}.rs`、`era-engine/tests/adversarial_audit_v2.rs` | 先确认 `Commit 18` 已解除 `include_str!("../src/writer.rs")` 脆性锁，补齐 `writer.rs` / `repair.rs` 行为等价回归基线并清理 `metrics_collector` / `era-packing` 零断言单测，确保重构前后 `cargo clippy --all-targets` 与全量测试零退化。 | 移除死 `Compact*` proto（66 行，同步删 `compact_proto_schema.rs`）、`naming_template`、未用且含错 `multi_volume.rs`（同步将 4 份引用测试迁至 `VolumePool` 或清理）、`VolumePool::add_volume`、死分支、`with_target_size`、过时 `#[repr(C, packed)]`、假零拷贝 `StreamingChunkerZeroCopy`（同步迁移 2 测 + 1 基准至 `StreamingChunker`）、坏 `IndexReader::open`（同步迁移 `era-index/tests/adversarial_audit_v{3,12,18}.rs` 3 处直接调用至 `open_with_context`）、不同步 `meta.bloom_filter`、死 `metrics_collector.rs`/`async_pipeline.rs`（同步更新 `adversarial_audit_v2.rs`）；给 `CheckpointManager` 空方法加 `#[deprecated]`；统一三套 EC 扫描到 `erasure_scan.rs` 并将 `writer.rs::build()` 拆分为专注子模块。<br>`cargo clippy --locked --all-targets --all-features -- -D warnings && cargo test --locked --workspace` |
| **Commit 20** | `ci,docs: fix fuzz workflow artifacts/timeouts, add unused-deps CI check, harden PQ guard regex, and sync README/AGENTS/PQ docs` <br>闭环：`R5-M30`, `R5-M34`, `R5-M38` | `.github/workflows/{fuzz.yml, ci.yml}`、`README.md`、`AGENTS.md`、`crates/**/AGENTS.md`、`bins/era-cli/**/AGENTS.md`、`docs/post-quantum-*-2026-12-06.md` | 在 `hygiene_guards_test::meta_gates` 中添加：`fuzz.yml` 作业级 `timeout-minutes` 与矩阵产物名唯一性检验、`ci.yml` 包含 `-D unused-crate-dependencies` 检验、`README.md:372` 正则对 `-c`/`-c=`/`-tx25519`/引号全命中检验（现状全部 RED）。 | 修复 `fuzz.yml` 产物名与超时；在 `ci.yml` 增加 `-D unused-crate-dependencies`；升级 `README.md:372` PQ 门禁正则（或移除 `-c` 短参数）；修正 `post-quantum-security-audit-2026-12-06.md`（移出过时 `pqcrypto-mlkem`、勘误 `new_keyed` 与行号）、根 `AGENTS.md:130`、冻结标签 `"ERA_BLOCK_KEY_v8.1"`、`era-common/src/AGENTS.md:12,18,36`（变体/proto/测试清单）、各层级 `AGENTS.md` 文件/行数与 `README.md` 最新冻结实测数。 |

### 5.6 最终全量门禁与性能回归验收命令（`Commit 20` 落地后必须全绿）

```bash
cargo fmt --all -- --check
RUSTFLAGS="-C linker-features=-lld" cargo clippy --locked --all-targets --all-features -- -D warnings
RUSTFLAGS="-C linker-features=-lld -D unused-crate-dependencies" cargo check --locked --lib --bins --workspace
bash -c 'ulimit -n 1024 && RUSTFLAGS="-C linker-features=-lld" cargo test --release --locked -p era-cli && RUSTFLAGS="-C linker-features=-lld" cargo test --release --locked --workspace'
cargo bench -p era-crypto -- hybrid_kem
```

---

## 6. 明确工程边界与本次非覆盖范围（Out-of-Scope）

1. **后量子中长期协议演进（原 `Plan §4.4`）**：`--require-post-quantum` 全局策略开关、`ML-KEM-1024`（CNSA 2.0 Level 5）、在 HKDF 中绑定 `(ephemeral_pk, kyber_ct, recipient_pk)`（变更冻结域标签）、`ML-DSA` 非对称清单签名，以及在新格式版本中为 `IndexManifest` 引入随机 nonce 纵深防御（v8.2 原地修复由 `Commit 11` 通过零未认证间隙链式锚定实现零格式破坏闭环），均需新格式版本（v8.3+），保持既有 v8.2 冻结常量与格式零破坏。
2. **上游库客观内存边界**：`hkdf 0.12.4`/`hmac 0.12.1`/`pkcs5 0.7.1`/`scrypt 0.11.0` 上游未实现中间件零化；Rust 值移动存在语言级栈帧搬移边界（已经在 `hybrid_kem.rs` 如实披露）。
3. **跨平台 OS 原语差异**：Windows `LocalStorageBackend` / `DirectoryScanner` / `chunk_processor` 的 `O_NOFOLLOW` / `openat` 对等实现与 `disable_core_dumps()`、以及 `IndexBuilder` 在 Windows 下用 `create_file` 避免共享冲突，若需全平台正式发布可另立 Windows 加固子项。
4. **已知运维属性**：`--password` CLI 参数留在进程 `argv` 表、`repack` 中转临时目录在 `SIGKILL` 后需手动清理、`fuzz/` 源码未签入且 `crates/era-storage/src/cache/` 不存在（S3/分布式缓存待未来实现）。

---

## 7. 两轮独立审计与修订记录

- **v0（2026-12-08）**：完成基于 `feat_fly @ 405843a` 的 6 组独立只读源码审计、依赖源码核查与发布级全仓基线验证（`era-cli 547/547`，`workspace 3249/3249`），固化 `1 Critical + 22 High + 38 Medium + 14 Low` 全量清单及 `20` 步分层 TDD 原子提交计划，待第一轮独立只读复审与修订。
- **R1（2026-12-08，第一轮独立事实核查与 TDD/原子提交修订）**：
  - **【Critical 架构纠偏】`R5-C01`（`Commit 11`）**：核实 `era-index/src/{builder.rs:513, reader.rs:564}` 与 `catalog_repair.rs:685` 的定长密文约束，取消在 v8.2 原地修复切换随机 nonce 的非兼容建议，改为从已认证 `committed_end` 起实施零未认证间隙链式锚定（含 slot-0 持久检查点验真、`auth_catalog_span > 0`、`target_index_start != full_catalog_end`），锁死明文唯一性消除 nonce 复用；将随机 nonce `IndexManifest` 归入 §6 v8.3+ 演进项。
  - **【High 提交依赖修正】交换 `Commit 18` 与 `Commit 19`**：核实存在 `33` 处 `include_str!("../src/writer.rs")` 断言（跨 9 份 `era-engine/tests`）及 `8` 份引用死模块的测试/基准；将测试/卫生门禁改造前置为 **Commit 18**、死代码清理与 `writer.rs` 模块化拆分后置为 **Commit 19** 并列出全部联动测试与基准清单，确保 20 个原子提交逐步可编译可测。
  - **【High TDD 纠偏】`R5-M06`（`Commit 04`）**：查阅 `lz4_flex-0.13.0/src/block/compress.rs:240-241, 343-345` 证实 `compress_prepend_size(b"")` 合法输出 5 字节 `[0,0,0,0,0x00]`，修正红线用例为拒收 `[0,0,0,0,0x0F]` 与 `[0,0,0,0,0x00,0x00]` 并保障空切片往返绿。
  - **【Medium 契约对齐】`R5-L06`（`Commit 06`）、`R5-H01`（`Commit 02`）与 `R5-H05`（`Commit 11`）**：保留 `coverage_gap_audit.rs:271-290` 原契约（4096B 最坏变长预检落位 `VolumeWriter::create`/`VolumePool::create` 写盘前）；精确化 `SecureBytes::drop` 单测使用私有 `page_locks().lock()`；确认 `find03_header_recovery.rs:176-200` 与 `R5-H05` 预期一致；核实 `sharks-0.5.0` 为 `0x11d` 多项式及两文档 `75/75` ID、`86/86` `file:line` 全量无越界。
- **R2（2026-12-08，第二轮独立对抗复核与终版修订）**：
  - **【High 编译阻断拦截】`Commit 03`（`R5-M02`）**：核实 `crates/era-engine/Cargo.toml:53` 残留未用 `[dev-dependencies] sharks = { workspace = true }`，已与 `era-engine/tests/{competitor_audit,second_audit,third_audit}.rs` 注释同步并入 `Commit 03`，消除单提交依赖解析失败风险。
  - **【High 协议完备性精化】`Commit 11`（`R5-C01`）**：对照 `checkpoint.rs:890-965`、`write_pipeline.rs:355-396`、`writer.rs:2623-2633` 与 `catalog_repair.rs:530-655`，明确拒收空 `manifest.volume_committed_ends`，精确限定活跃世代 slot-0（`target_seq == active_start_seq`）及多块分片检查点 `chunk_locs` 零间隙链校验（`BlockHeader::SIZE + enc_size`），并收紧为 `target_index_start == catalog_offset + auth_catalog_span` 且 `chain_end <= target_index_start`。
  - **【Medium 测试调用清单补齐】`Commit 19`（`R5-L12`）**：检索全仓 `IndexReader::open(` 补齐 `crates/era-index/tests/adversarial_audit_v{3,12,18}.rs` 三处直接调用迁移清单，保证移除坏接口时不破坏测试编译。
  - **【Low 锚点与双文档一致性终验】`Commit 20`（`R5-M38`）**：实测确认全部治理文档锚点命中，补入 `crates/era-common/src/AGENTS.md:12,18,36`，并通过自动化脚本复验两文档 `75/75` 1:1 提交映射零差异与全量 `file:line` 零越界。
