# 工具链与依赖升级方案（Rust 1.100.1 / Cargo.lock 刷新 / 主版本迁移）

- **制定日期**：2026-12-13
- **目标分支**：`feat_fly`（HEAD `26d4155`）
- **文档状态**：`R3`（R0 初稿 → R1 事实审计 → R2 TDD/工程性审计 → **R3 版本策略更正**：改用"单数字"策略 A，见 §5.4 与 §6.3）
- **实施状态**：**未实施**。文档中所有"实测"均为一次性验证（已还原 `Cargo.toml`/`Cargo.lock`，`Cargo.lock` sha256 保持 `7d504aa1…5b54` 不变），不构成对仓库的改动。
- **范围**：
  - W1 工具链固定与版本一致性治理（含门禁）
  - W2 `Cargo.lock` semver 兼容刷新（A 档）
  - W3 非加密类主版本迁移（分 3 批）
  - W4 RustCrypto 新一代与 `rand 0.10` 迁移（分 4 步）
  - W5（可选）依赖治理门禁
- **核心约束**：
  1. 不改已冻结的 AAD/HKDF 域分隔符，不改 v8.2 磁盘格式，不降低任何清零/密钥保护保证。
  2. 先红后绿 TDD；门禁自身必须有永久保留的负例（仓库既有范式：`docs/audit/round1-hygiene.md`）。
  3. 不留技术债：不允许 `#[allow(deprecated)]`、不允许为通过编译而删除功能、不允许留"锁定但未验证"的元数据。
  4. 不顺手重构、不升 edition、不换 resolver（理由见 §5.3）。
  5. 每档升级独立提交，可单独 `git revert`。

---

## 0. 事实核查台账（Evidence Ledger）

> 全部条目在 2026-12-13 于本仓库 / crates.io 索引 / 上游 CHANGELOG 实测核对。行号为当前 HEAD `26d4155`。

| # | 断言 | 证据 | 对方案的影响 |
|---|------|------|--------------|
| F1 | 工具链已是当前最新 stable，**不需要"升级"，缺的是"固定"** | `rust-toolchain.toml:2` `channel = "stable"`；`.github/workflows/ci.yml:37,79,118` 均为 `dtolnay/rust-toolchain@stable`；`.github/workflows/fuzz.yml:67,145` 为 `@nightly` 且命令为 `cargo +nightly fuzz`（`fuzz.yml:79`）；本机 `rustc 1.100.1 (20ddd0171 2026-11-25)`；官方 stable channel manifest 日期 2026-11-27、`cargo 1.100.1`。CI 的三处历史行号 `36/74/107` 系 `docs/audit/round1-hygiene.md` 旧提交的引用，已纠偏（R1-F1） | W1 只需 pin + 补 MSRV 门禁 |
| F2 | 仓库**没有** `rust-version`，可移植性下界既未声明也未守护 | `Cargo.toml:17-22` 仅 `version/edition/license/authors/repository`；`README.md:35` 声称 `Rust stable 1.92+ (2021 Edition)`；按 crates.io 索引 `rust_version` 统计 `Cargo.lock`（312 个包中 222 个声明了该字段）**已声明项的最大值为 1.89**（`redb 3.1.1` 显式声明 1.89） | 1.89 是**观察值**（当前 lock 里最高声明），不是承诺值；策略 A 下把 `rust-version` 与 pinned stable 对齐即可，无需为旧编译器加班（§5.4） |
| F3 | A 档（semver 兼容）升级**实测全绿，零代码改造** | `cargo update` 后：`cargo check --locked --all-targets --all-features` exit 0；`cargo clippy --locked --all-targets --all-features -- -D warnings` exit 0；`ulimit -n 1024 && cargo test --release --locked --workspace` exit 0。`cargo update --dry-run` 报 `Locking 159 packages to highest compatible versions`；实际 lock 增删改条目 187 行。升级后 MSRV 仍为 1.89（`redb 3.1.3`、`uuid 1.29.3`） | W2 可直接执行 |
| F4 | 非加密主版本中 **5 个可零代码改动**、**2 个需小改** | 同时升 `zstd 0.14.5`+`lz4_flex 0.14.2`+`parking_lot 0.13.0`+`exacl 0.13.0`+`walkdir 3.1.1` → `cargo check --workspace --all-targets --keep-going` **exit 0**（`era-ingest`/`era-index`/`era-engine`/`era-cli` 全部通过，覆盖 `zstd::zstd_safe::compress_bound`（`crates/era-engine/src/volume_capacity.rs:279`）与 walkdir 调用点）。另升 `fastcdc 5.0.0`+`redb 5.0.1` → 共 7 处编译错误（见 F5/F6） | W3 拆 3 批 |
| F5 | `fastcdc 3.2.1 → 5.0.0`：3 处机械修改 + 1 条新校验 | 错误点 `crates/era-ingest/src/chunker.rs:80-84`（`min/avg/max as u32` → 期望 `usize`）、`crates/era-ingest/src/chunker/config.rs:129`（`u32::try_from` 与 `usize` 范围比较）。`ChunkerConfig::validate()`（`config.rs:123-141`）**只校验上下界与 min≤avg≤max，不校验偶数**；上游 5.0.0：v2020 三尺寸必须偶数（`debug_assert`，release 不触发），并修正"尾部奇数剩余块 hash 陈旧"（本仓库不使用 fastcdc 的 hash，见 `chunker.rs:97` `UniqueChunk::new(..., hash)` 由 `era_crypto::hash` 计算）；偶数参数下切点不变 | 默认档位 4K/64K/256K、`small_files` 2K/16K/64K、`large_files` 16K/256K/1M 均为偶数，但 `new()` 接受任意值 → 必须先加偶数校验（TDD，见 W3.2） |
| F6 | `redb 3.1.1 → 5.0.1`：4 处借用改造；且**5.0.1 带已知未修 bug，应暂缓** | 错误 `crates/era-index/src/store.rs:450`（`E0597: table does not live long enough`）等 4 处（已逐条复核 1 处，其余 3 处在实施时展开），原因是 5.0.0 移除了 `ReadOnlyTable` 的固有 `get()/range()`。5.0.0 的 `Option<&str>/Option<String>/Option<bool>/Option<char>` 编码变更**不影响本仓库**：`crates/era-index/src/schema.rs:13` 表定义为 `TableDefinition<&[u8; 32], &[u8]>`。上游 CHANGELOG：**5.0.2 尚未发布**（标题写作 `2026-XX-XX`），其修复内容为"编码长度短于类型 `fixed_width()` 的写入与任意长度的 `insert_reserve()` 可能**静默覆写相邻条目**"；5.0.1 发布于 2026-12-02，MSRV 1.90 | W3.3 延后至 5.0.2 发布；必须先建立跨版本夹具验证（R2-F8） |
| F7 | 加密栈整体升级**实测 30 个库目标编译错误 / 8 个文件** | 同时升 `chacha20poly1305 0.11`+`argon2 0.6`+`hkdf 0.13`+`sha2 0.11`+`rand 0.10`+`x25519-dalek 3.0`+`der 0.8`+`spki 0.8`+`pkcs8 0.11`+`pkcs5 0.8`+`x509-cert 0.3`+`pem 4.0` → `cargo check --keep-going`：`era-crypto` lib **26 errors**、`era-storage` lib **4 errors**，下游全部阻断（`lib test` 目标另有 32/4 errors，属同源重复计数，不重复计入）。错误定位点 36 处：`pem_support.rs` 15、`hybrid_kem.rs` 7、`certificate.rs` 4、`aead.rs`/`key.rs`/`key_session.rs` 各 2、`era-storage local.rs`/`traits.rs` 各 2。错误码：`E0425×14`、`E0432×9`、`E0599×5`、`E0616×3`、`E0308×2`、其余各 1 | W4 必须改造，且不能与 W2/W3 混在同一提交 |
| F8 | **【关键】C 档不只是 API 改名：4 个 manifest feature 直接失效** | crates.io 索引 feature 表实测：`argon2 0.6.0` 仅剩 `getrandom, rand_core`（现有 `features = ["zeroize"]` 会解析失败，`zeroize` 在 0.6 为 optional dep 且无同名 feature）；`pkcs8 0.11.0` 仅 `alloc, pem, std`（现有 `features = ["encryption"]` 失效，加密私钥路径必须改为直接驱动 `pkcs5`）；`pkcs5 0.8.1` 仅 `alloc`（现有 `features = ["pbes2"]` 失效，`pbkdf2/scrypt/aes/cbc` 需按用途显式开启，本仓库使用 scrypt PBES2）；`rand 0.10.5` 为 `alloc, log, simd_support, unbiased` 且 `getrandom` 是 optional dep（`SysRng` 需显式开启）。`x25519-dalek 3.0.0` 保留 `static_secrets`（现有 feature 可用）；`pem 4.0.0`/`walkdir 3.1.1` 无 feature | 工作量从"改调用点"升级为"重建加密私钥编解码路径 + 重新论证清零语义" |
| F9 | 代际跃迁的具体依赖（决定兼容边界） | `chacha20poly1305 0.11` → `aead 0.6`/`chacha20 0.10`/`poly1305 0.9`；`hkdf 0.13` → `hmac 0.13`+`kdf 0.1`；`sha2 0.11.3` → `digest 0.11`（MSRV 1.88）；`argon2 0.6.0` → `password-hash 0.6`/`blake2 0.11`/`kdf 0.1`（MSRV 1.85）；`x509-cert 0.3.1` → `der 0.8`/`digest 0.11`/`signature 3`/`const-oid 0.10`（MSRV 1.87）；`x25519-dalek 3.0` → `curve25519-dalek 5.0`/`rand_core 0.10`/`getrandom 0.4`；`pkcs8 0.11.0` 声明 `der ^0.8.0-rc.12`（可解析到 0.8.3）；`zstd 0.14.5` → `zstd-safe 8.4`；`pem 4.0.0` → `base64 0.23` | 决定了无法"逐个 crate 独立升"，必须按代际成组推进 |
| F10 | `x25519-dalek 3.0` 移除 `Zeroize` 实现 → **安全语义变更** | 上游 CHANGELOG：移除 `x25519::{EphemeralSecret,ReusableSecret,SharedSecret,StaticSecret}` 的 `Zeroize` 实现（改为仅 drop 时清零）、移除 `{Ephemeral,Reusable,Static}Secret::new()`、`rand_core` 升到 0.10。本仓库现状：`crates/era-crypto/src/certificate.rs:86` 写有 `#[zeroize(skip)] // StaticSecret has its own zeroize` | 该注释与保证届时失效，必须显式接管清零并补测试（不得以"删掉注释"收尾） |
| F11 | `rand` 主版本已在依赖图中三代并存 | 实测 A 档后 `cargo tree -i rand` 报 `ambiguous`：`rand@0.8.8`（workspace 直接依赖）与 `rand@0.10.5`；构建日志另有 `Checking rand v0.9.2`。来源：`proptest 1.11` 依赖 `rand ^0.9`，`proptest 1.12` 改为 `rand ^0.10`（索引实测） | W4 第 1 步同时收敛直接依赖，避免长期三份 RNG 代码 |
| F12 | 仓库门禁对"测试写法"有硬约束，直接决定新门禁的落点 | `crates/era-engine/tests/hygiene_guards_test.rs:1018-1090`（`#[test]` 在 `:1017`）`all_tests_forbid_production_source_probes_and_suppression_allows` 扫描所有 `crates/*/tests`、`bins/*/tests`，禁止 `include_str!`、`read_source_file`、以及"含 `Cargo.toml`/`../src/`/`src/{builder,reader,store,chunk_index}.rs` 且含 `read_to_string`"的写法，并禁止 `#![allow(unused_imports|dead_code)]`；**该文件自身被豁免**（`:1052`）。另有 `meta_gates::ci_workflow_is_reproducible`（断言主体 `:1188-1245`）要求每个 job 有 job 级 `timeout-minutes`，所有含 `cargo test` 的 job 必须同时含 `--release`、`--locked`、`ulimit -n 1024`，并强制存在 `cargo clippy … --locked` 与 `-D unused-crate-dependencies` 的 `cargo check --locked` | 新门禁**只能**加在 `hygiene_guards_test.rs::meta_gates` 内（R2-F1）；MSRV 作业只能用 `cargo check`，否则触发 test-job 约束（R2-F3） |
| F13 | README 统计行是单一事实源，新增测试会使其漂移 | `hygiene_guards_test.rs:1410` `STATISTICS_ANCHOR = "Last Verified"`；`:1439-1473` 要求 README 中**恰好一行**含该标记并可解析，且不得出现不一致的第二处统计；当前 `README.md:11` 为 `2807 passed, 0 failed, 14 ignored (189 suites/doc-tests)` | 任何新增测试的提交必须同步该行（R2-F5） |
| F14 | 现有审计已登记同一问题，本方案是其闭环 | `docs/audit/round1-hygiene.md` H-05：`channel = "stable"` + CI `@stable` 只保证"一致地漂移"，任意 stable 升级都可能让 `-D warnings` 无端变红 | W1 不是新增诉求，而是既有低风险项的关闭 |
| F15 | 本次验证的环境边界（避免过度外推） | 本机 rustup 仅 `stable` 可用；`1.70.0 / 1.85.0 / 1.98.1` 三个 toolchain 二进制损坏（`cannot execute: required file not found`），故**未用旧 toolchain 实测 MSRV**；MSRV 结论来自 crates.io 索引元数据。沙箱下 `~/.cargo` 不可写，实测统一使用工作区内临时 `CARGO_HOME`（已删除） | 策略 A 下不声明独立 MSRV，故无需旧 toolchain 验证；若切策略 B 则**必须**用 CI 作业验证，不能靠文档声明 |
| F16 | `thread_rng` 门禁已存在，但只禁 `thread_rng`，**不存在"只允许 OsRng"的实现** | `crates/era-engine/tests/hygiene_guards_test.rs:1738`（`find_thread_rng_lines`）、`:1759`（`thread_rng_scanner_catches_code_and_ignores_comments_or_strings`，自带注释/字符串忽略负例）、`:1771`（`production_sources_forbid_thread_rng`，断言消息为 "must use OsRng only"）。生产 `crates/**/src`、`bins/**/src` 当前 0 处 `thread_rng`；测试代码允许使用（`crates/era-engine/tests/adversarial_e2e.rs:164,225`、`cold_recovery_bulletproof.rs:48`） | W4.1 必须**扩展**该门禁为"禁止 `thread_rng` 与 `rand::rngs::OsRng`、要求 `SysRng`"，并扩展其自带负例；不是"翻转既有规则" |

---

## 1. 结论与升级分层

| 档位 | 内容 | 代码改造 | 实测状态 | 建议时点 |
|------|------|----------|----------|----------|
| **W1** | 工具链/CI/`rust-version` 三处钉成同一版本（最新 stable）、同步文档 | 配置 + 2 个门禁测试（G1 一致性 + G3 负例）+ **0 个新 CI job** | 现状 `channel = "stable"` 浮动、无 `rust-version` | **立即**（先于一切升级） |
| **W2** | `cargo update`（159 个包） | **0 行** | ✅ check/clippy/全量 release 测试均 exit 0 | 紧随 W1 |
| **W3.1** | `zstd 0.14`、`lz4_flex 0.14`、`exacl 0.13`、`walkdir 3.1` | 0 行（walkdir 3 个调用点实测兼容） | ✅ exit 0 | W2 之后 |
| **W3.2** | `fastcdc 5.0` | 3 处类型 + 1 条偶数校验（TDD） | ❌ 3 errors | W3.1 之后 |
| **W3.3** | `redb 5` | 4 处借用改造 + 跨版本夹具 | ❌ 4 errors；5.0.2 未发布 | **等 5.0.2** |
| **W3.4** | `parking_lot 0.13` | 0 行 | ✅ exit 0（MSRV 1.95 ≤ 声明下限 1.100.1） | **并入 W3.1**（策略 A 下无冲突，R3-F2） |
| **W4** | `rand 0.10` + RustCrypto 新一代 + 证书栈 | 8 文件 / 30 errors + 加密私钥路径重建 | ❌ | 独立排期，分 4 步 |
| **W5** | `cargo-deny` / advisory 门禁 | 新增配置 | 无 `deny.toml`（`AGENTS.md:137`） | 可选，不与本方案耦合 |

**一句话**：Rust 版本不需要升（已最新），需要的是**固定 + 声明 + 守护**；依赖可以升，收益的大部分来自零代码改造的 W2；真正需要改造的只有 W3.2/W3.3/W4。

---

## 2. 工作项

### W1 工具链固定与版本一致性（P0，先做）

#### W1.1 变更清单

| # | 文件 | 变更 | 说明 |
|---|------|------|------|
| 1 | `rust-toolchain.toml:2` | `channel = "stable"` → `channel = "1.100.1"` | 消除浮动；`components` 不变（rustfmt/clippy/rust-analyzer） |
| 2 | `.github/workflows/ci.yml:37,79,118` | `@stable` → `@1.100.1` | 与 1 严格一致 |
| 3 | `Cargo.toml` `[workspace.package]` | 新增 `rust-version = "1.100.1"` | **与工具链 pin 同一数字**（策略 A，§5.4）：`rust-version` 是"最低支持版本"声明，不是编译版本；用它声明"本仓库只支持当前 pinned stable" |
| 4 | 10 个成员 `Cargo.toml` | 各新增一行 `rust-version.workspace = true` | **必须**：`[workspace.package]` 不会自动下发到成员包（R2-F2） |
| 5 | `.github/workflows/ci.yml` | **不新增 job**；仅在升级 stable 时把三处（1/2/3）同一次提交改完 | 策略 A 下没有"旧工具链承诺"，因此不需要 MSRV 作业；原有三个 job 的形状与数量不变（F12 的门禁约束天然满足） |
| 6 | `README.md:35` | `Rust stable 1.92+` → `Rust 1.100.1+（与 `rust-toolchain.toml` 及 CI 一致）` | 与 1/2/3 同源；不得引入第二处统计行（F13） |
| 7 | `AGENTS.md:137` | 更新"`rust-toolchain.toml` tracks `stable`"的描述为"固定 1.100.1，三处同源，升级需显式提交" | 仓库规范要求知识库与配置同步 |

#### W1.2 TDD：门禁先红（三个门禁，全部放在 `hygiene_guards_test.rs::meta_gates`）

> 落点由 F12/R2-F1 决定：该文件是仓库唯一被豁免"禁止读 Cargo.toml"的测试文件，且已有 `read_repo_file` 工具。

- **G1（钉版本一致性）** —— 断言：
  1. `rust-toolchain.toml` 的 channel 匹配 `^\d+\.\d+(\.\d+)?$`（拒绝 `stable`/`nightly`/空）；
  2. `ci.yml` 中所有 `dtolnay/rust-toolchain@X`（排除 `fuzz.yml`，其 nightly 属另一用途）的 X 与 1 完全相同；
  3. `rust-version` 的解析值 **等于** 上述版本（策略 A 的"单数字"不变量，§5.4）。
  **RED 依据**：当前 `channel = "stable"`、且无 `rust-version` → 断言 1、3 必失败。
- **G2（已取消）**：策略 A 下没有"旧工具链承诺"，无需独立 MSRV 作业，也就无需守护它的门禁。若将来切到策略 B（声明真实下界 + 双轨验证），按 R2-F10 的形式重新引入 G2，并且**必须**在 run 行显式写 `RUSTUP_TOOLCHAIN=<下界>`（否则会被 `rust-toolchain.toml` 的 pin 覆盖而假绿）。
- **G3（负例，永久保留）** —— 以字符串夹具驱动同一解析函数，断言：
  - 拒绝 `channel = "stable"`、`"nightly"`、`""`；
  - 接受 `"1.100.1"`、`"1.101.0"`（合法 semver 且三处一致）；
  - 在"toolchain 与 CI 版本不一致"夹具上必须失败；
  - 在"`rust-version` ≠ toolchain pin"夹具上必须失败（**偏高与偏低两个方向都要测**）。
  （与既有 `README PQ 静态守卫` 的"必须拦截 / 不得误报"双断言范式一致。）

顺序：先写 G1/G2/G3 → 跑 `cargo test -p era-engine --test hygiene_guards_test` 记录 **RED** → 再改配置 → 同一命令 **GREEN**。

#### W1.3 验收

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --release --locked -p era-engine --test hygiene_guards_test
```

> **策略 A 下的升级流程**：stable 前进时（例如 1.101.0 发布）在**一次提交**里同时改 `rust-toolchain.toml`、`ci.yml` 三处 `@版本`、`rust-version`，并跑一次全量门禁看新 clippy lint。G1 会保证三处不会走样——把"浮动 stable 静默漂移"变成"显式升级"，这正是 `docs/audit/round1-hygiene.md` H-05 要的效果。

### W2 `Cargo.lock` 刷新（P1）

- 变更：仅 `Cargo.lock`（`cargo update`）。**不得**在同一提交里改任何 manifest。
- 验收：F3 的三道门禁（策略 A 下没有 MSRV 承诺，无需额外作业）。
- TDD 说明（R2-F4）：本档没有"先写测试再改代码"的语义，**不伪造红阶段**；其回归资产就是 W1 建立的三道 CI 门禁与 `--locked` 解析（不存在需要守护的 MSRV 承诺）；未来任何 `cargo update` 破坏编译都会在这里变红。
- 已知的可接受变化：`blake3 1.8.4 → 1.8.9`、`zeroize 1.8.2 → 1.9.2`、`zstd-sys 1.5.7 → 1.6.0`。其中 `zstd-sys` 的变化意味着内置 libzstd 由 1.5.7 升到 1.6.0：帧格式向后兼容（旧归档可解），但**不保证**同一输入压缩出的字节完全一致。本次全量 release 测试通过，说明测试不依赖压缩字节一致；归档可读性由"旧帧可解"这一保证支撑。

### W3 非加密类主版本（P2）

#### W3.1 零代码改动批次
`zstd 0.14`、`lz4_flex 0.14`、`exacl 0.13`、`walkdir 3.1`。
- 实测 exit 0（F4）。`walkdir 3` 是完整重写（`openat`/`fstatat` 消除 TOCTOU），API "基本不变"；`era-cli` 仅 3 个调用点，实测编译通过 → 对本仓库是**安全增益**。
- 验收：F3 三道门禁 + `cargo tree` 确认无重复 `zstd-safe` 主版本共存。

#### W3.2 `fastcdc 5.0`（TDD）
先写测试（RED，因为 `validate()` 当前无偶数校验，见 `config.rs:123-141`）：
1. `chunker_config_rejects_odd_sizes`：`ChunkerConfig::try_new(4097, 65535, 262143)` 必须返回 `EraError::InvalidConfig`；
2. `chunker_config_accepts_even_boundaries`（负例/防误杀）：`4K/64K/256K`、`small_files`、`large_files` 必须 `Ok`；
3. `chunker_cut_points_are_stable_for_even_params`：对固定输入的切点序列做金标断言（保证升级不改内容寻址）。

实现顺序：测试 RED → 在 `validate()` 增加偶数校验（错误信息含"must be even"）→ 升 `fastcdc = "5.0"` → 去掉 `as u32` → GREEN。
**不可接受的做法**：用 `assert!(size % 2 == 0)` 式 `panic` 替代 `Result`（违反仓库"运行期禁止 panic"约定）。

#### W3.3 `redb 5`（延后，且必须先建夹具）
前置条件（R2-F8）：
1. 用当前 `redb 3.1.3` 经 **`IndexStore::create`**（`crates/era-index/src/store.rs:113`）生成一个小索引文件，作为 `crates/era-index/tests/fixtures/` 夹具提交；断言侧只用 **`IndexStore::open_readonly`**（`:182`）+ `get`（`:439`）/`read_sorted`（`:615`）等公共 API，**不得**直接依赖 redb 类型——否则测的是 redb 而非本仓库的布局与校验逻辑（R2-F13）；
2. 新增测试 `redb_v3_index_fixture_opens`（当前版本即绿）；
3. 升级到 `redb 5` 后该测试必须仍绿 —— 若 redb 5 无法打开 v3 文件，则本项**终止**（归档索引不可读是不可接受风险），改为评估"读旧写新"双版本并存方案。
4. 同时修 `store.rs` 4 处借用作用域（`ReadOnlyTable` 固有 `get/range` 已移除）。
启动条件：`redb 5.0.2+` 已发布（F6 的静默覆写 bug 修复可查）。

#### W3.4 `parking_lot 0.13`（已并入 W3.1）
- 技术实测通过（F4）。R3 起采用策略 A（§5.4），声明下限是 1.100.1，故其 MSRV 1.95 不再构成冲突，与 W3.1 同批升级即可。
- 若将来切到策略 B（声明 1.89），本项必须重新决策：要么抬 `rust-version` 到 1.95，要么维持 0.12 —— **不允许**"升级但不改声明的 MSRV"。

### W4 RustCrypto 新一代 + `rand 0.10`（P3，分 4 步，每步独立提交）

> 前置铁律：AAD/HKDF 域分隔符零字节变更；`aead_context.rs` 的 AAD 绑定不变；先落金标夹具再动代码。

- **W4.0 金标夹具（先做，全绿基线）**：将当前版本可生成的以下产物固化为夹具 + 测试：
  1. 传统加密 PKCS#8 PEM、混合加密 PKCS#8 PEM（覆盖 `pem_support.rs` 的 PBES2/scrypt 路径）；
  2. `argon2` PHC 哈希串（用于跨版本 verify）；
  3. 一个含 `HybridKem` 槽的最小 v8.2 归档（用于 W4 全过程的读兼容验证）。
- **W4.1 `rand 0.8 → 0.10`**：`OsRng → SysRng`、`rand::RngCore` 不再从根导出；manifest 需显式开启 `getrandom`（F8）。扩展既有门禁 `production_sources_forbid_thread_rng`（`hygiene_guards_test.rs:1771`）为禁止 `thread_rng` 与 `rand::rngs::OsRng`、要求 `SysRng`，并扩展其自带负例 `thread_rng_scanner_catches_code_and_ignores_comments_or_strings`（`:1759`）。注意该门禁当前**只禁 `thread_rng`**，并不存在"只允许 OsRng"的实现（F16）；测试代码允许使用 `thread_rng` 的现状需保持不变。收敛 F11 的三代并存。
- **W4.2 `chacha20poly1305 0.11` / `hkdf 0.13` / `sha2 0.11`**：aead 0.6 / digest 0.11 迁移；密文与摘要输出不变（金标夹具必须逐字节一致）。**额外核查**：0.11 的 `zeroize` 是可选项且无同名 feature（F8），必须确认 `XChaCha20Poly1305Context` 的密钥仍被清零，否则显式补 `ZeroizeOnDrop`（R2-F6）。
- **W4.3 `argon2 0.6`**：移除失效的 `zeroize` feature；用 W4.0 的 PHC 夹具做跨版本 verify；新哈希产物必须能被旧版本校验（密码学输出稳定性）；显式 `Zeroizing` 包装口令缓冲。
- **W4.4 `x25519-dalek 3.0`**：`Zeroize` 实现移除（F10）→ 删除 `certificate.rs:86` 的过时注释并显式清零；`random_from_rng(SysRng)` 适配 `rand_core 0.10`。**这一步需要安全评审记录**，不能只靠编译通过。
- **W4.5 formats 栈（`der 0.8`/`spki 0.8`/`pkcs8 0.11`/`pkcs5 0.8`/`x509-cert 0.3`/`pem 4`）**：
  - `pkcs8 0.11` 无 `encryption` feature（F8）→ 加密私钥路径改为直接组合 `pkcs5`（显式开启 `scrypt`/`aes`/`cbc`/`pbkdf2` 等所需 cipher）+ `spki`；
  - `der 0.8` 仅 `ber, real` feature；本仓库只用 `der::Decode`/`der::Encode` trait（`pem_support.rs:216,781,847,911,1084,1147`），无 derive，无需额外 feature；
  - 验收：W4.0 的 PEM/DER 夹具**逐字节一致或可双向解码**；若新版本无法产出旧格式，必须实现显式降级/双写，而不是删功能（R2-F7）。

### W5（可选）依赖治理门禁
`deny.toml` + `cargo-deny`（advisories/bans/licenses/sources）与 `cargo-audit` 作业。**不与 W1–W4 绑定**，避免范围蔓延；若做，同样遵守 F12 的 job 形状约束。

---

## 3. 全局 TDD 与门禁契约

1. **先红后绿**：每个门禁测试必须先在本机跑出失败，并把失败输出记入提交说明；每个行为变更必须先有失败测试。
2. **负例永久保留**：门禁自身的误杀防护（"必须通过"的夹具）与漏报防护（"必须失败"的夹具）同时提交，不随后续实现删除。
3. **落点合规**：新门禁只允许加在 `crates/era-engine/tests/hygiene_guards_test.rs`（F12）；不得新建读 `Cargo.toml`/`../src/` 的测试文件，否则直接违反 `all_tests_forbid_production_source_probes_and_suppression_allows`。
4. **CI job 形状**：新 job 必须有 job 级 `timeout-minutes`；若包含 `cargo test`，必须同时含 `--release`、`--locked`、`ulimit -n 1024`。
5. **统计行联动（每个 PR 都要做）**：任何新增或删除测试的 PR 在合并前都要重跑 `ulimit -n 1024 && cargo test --release --locked --workspace`，并把 `README.md:11` 的 `Last Verified` 行改成实际数字——不能留到"整套做完再统一改"，因为每个 PR 独立合并时门禁都会红；README 其他位置不得出现第二处统计（F13/R2-F12）。
6. **知识库联动**：`AGENTS.md` 与 `crates/*/AGENTS.md` 中与本方案相关的描述（工具链、测试统计）同步更新，避免文档漂移。

---

## 4. 验证矩阵

| 阶段 | 命令 | 期望 |
|------|------|------|
| 每档 | `cargo fmt --all -- --check` | exit 0，无 diff |
| 每档 | `cargo clippy --locked --all-targets --all-features -- -D warnings` | exit 0 |
| 每档 | `cargo check --locked --lib --bins --workspace` 且 `RUSTFLAGS="-D unused-crate-dependencies"` | exit 0（与 CI lint job 等价） |
| 每档 | `ulimit -n 1024 && cargo test --release --locked --workspace` | exit 0 |
| W1 | `cargo test -p era-engine --test hygiene_guards_test` | 先 RED 后 GREEN |
| W1 | 三处版本一致：`rust-toolchain.toml` channel ＝ 每个 `dtolnay/rust-toolchain@` ＝ workspace `rust-version` | 完全相同（由 G1 断言，无需人工比对） |
| W3.2 | `cargo test -p era-ingest` | 偶数校验 + 切点金标 |
| W3.3 | `cargo test -p era-index` | v3 夹具可打开 |
| W4.x | `cargo test -p era-crypto` + `cargo test -p era-engine --test second_audit --test envelope_adversarial` + 全量回归 | 金标夹具逐字节一致 / 可双向解码 |

---

## 5. 风险、回滚与明确不做的事

### 5.1 风险与缓解

| 风险 | 等级 | 缓解 |
|------|------|------|
| 加密栈迁移导致旧归档/旧 PEM 不可读 | critical | W4.0 金标夹具 + 每个子步骤全量回归；任何夹具不一致立即回滚该子步骤 |
| `redb 5` 造成既有索引不可读 | high | W3.3 的跨版本夹具先绿；否则终止该项 |
| `argon2`/`chacha20poly1305` 的 `zeroize` 语义弱化 | high | 显式 `Zeroizing`/`ZeroizeOnDrop` + 负例测试；不依赖上游 feature 默认值 |
| `parking_lot 0.13` 让 MSRV 声明失真 | ~~medium~~ → 已消解 | 策略 A 下声明下限为 1.100.1，不再有失真问题；若回退到策略 B 需重新评估 |
| 新增测试让 README 统计行漂移 | low | 末次提交统一重跑并更新（F13） |
| CI 因 toolchain pin 与本地不一致而"绿在本地红在 CI" | low | G1 断言强制一致，CI 用同一版本号 |

### 5.2 回滚

- 每档一个 PR/提交，`git revert` 即可恢复；`Cargo.lock` 独立提交使回滚不必触碰 manifest。
- W4 每一步都有金标夹具作为"是否可回滚"的判据：只要夹具仍绿，回滚安全。

### 5.3 明确不做

- **不升 edition 2024**：依赖内部使用 edition 2024（如 `x25519-dalek 3.0`、`exacl 0.13`）不影响本仓库；主动迁移会把"依赖升级"和"语言语义迁移"两个变量混在一起。
- **不改 `resolver = "2"` → `"3"`**：resolver 3 会让 `cargo update` 按 MSRV 解析，是改进，但会改变解析结果，需独立验证；本期不引入 resolver 3（策略 A 的固定版本已让 MSRV 约束自然满足），不引入第二变量（R2-F9）。
- **不引入"lock 新鲜度"门禁**（如定期 `cargo update --dry-run` 比对）：会造成持续红色噪音与版本抖动。
- **不为了"看起来新"而升 W4**：加密栈升级的收益是依赖维护性，不是功能；没有明确时间压力时应排在 W1–W3 之后。

### 5.4 版本策略：单数字（A，采用）vs 真 MSRV（B，备选）

`rust-version` 与"编译用的工具链"是两件事：它不改编译器，只声明"本包最低支持哪个 rustc"（cargo 在更低 toolchain 上会直接报错，而不是抛出一堆语法/API 错误），并在 resolver 3 下参与依赖解析。

- **策略 A（本方案采用，R3 起）**：`rust-toolchain.toml` = CI = `rust-version` = **当前最新 stable**（1.100.1）。
  - 含义："本仓库只支持当前 pinned 的 stable"，**不承诺**更旧的编译器。
  - 成本 0：不新增 CI job，不需要在旧 toolchain 上验证。
  - 好处：没有"声明了却没人验证"的承诺；`cargo update` 完全不受 MSRV 约束；依赖可放心上新（`parking_lot 0.13` 的 1.95、`redb 5` 的 1.90 都不再是障碍）。
  - 代价：低于 1.100.1 的编译器会被 cargo 拒绝——本项目 pre-alpha、未发布到 crates.io、CI 只用最新 stable，实际无损失。
  - 腐坏防护：G1 断言三处数字**完全相等**，每次 stable 前进都必须显式一次提交。
- **策略 B（备选，仅当出现"必须支持旧编译器"的需求时）**：`rust-version` 声明"当前 lock 的实测下限"（本期为 1.89），并加一个 MSRV job 双轨验证。
  - 适用条件：发布到 crates.io 且下游可能锁旧 toolchain；或必须支持发行版自带 rustc。
  - 成本：多一个 CI job、每次升级多一轮验证，且必须避开 R2-F10（`rust-toolchain.toml` 会覆盖 rustup 默认，必须 `RUSTUP_TOOLCHAIN=` 显式指定，否则门禁假绿）。
  - 切换成本：3 行（`rust-version` 改回下限 + 加 job + 重开 G2），不影响 W2–W4。



---

## 6. 两轮审计记录

> 审计对象为本方案的 R0 初稿。两轮均以"独立复核 + 反驳"方式进行，结论已合入本 R2 终版。

### R1 事实审计（Fact Audit）

| ID | 初稿问题 | 核查结论 | 修订动作 |
|----|----------|----------|----------|
| R1-F1 | 引用 CI 工具链行号为 `ci.yml:36/74/107`（沿用 `docs/audit/round1-hygiene.md` 的旧提交） | 当前 HEAD 实为 `37/79/118` | 全文改用实测行号；台账 F1 标注纠偏来源 |
| R1-F2 | 把测试中的 `read_to_string`/`include_str!` 命中一律称为"源码文本探针"，并据此设计"源码探针门禁" | `era-engine` 的 `batch_api_tests.rs`/`key_session_tests.rs` 命中的是**解压产物**；真正的源码探针被 `hygiene_guards_test.rs:1018-1090` **全面禁止**（仅该文件豁免）。原设计会让新门禁本身违规 | 删除"源码探针门禁"设想；F12 改为"门禁落点约束"；G1/G2/G3 明确放进 `meta_gates` |
| R1-F3 | 认为 W4 主要是 API 改名 | feature 表实测：`argon2` 无 `zeroize`、`pkcs8` 无 `encryption`、`pkcs5` 无 `pbes2`、`rand` 的 `getrandom` 为 optional → 4 个 manifest 直接解析失败，且加密私钥路径需重建 | 新增 F8；W4.5 改写为"重建 PBES2 加密私钥路径"，工作量重估 |
| R1-F4 | 把 `parking_lot 0.13` 列入"零改动批次"同时声明 `rust-version = "1.89"` | `parking_lot 0.13` MSRV = 1.95，与 1.89 冲突 | 拆出 W3.4 决策项；台账 F4 只保留 5 个 crate，W3.1 不含 parking_lot |
| R1-F5 | 写"MSRV 结论覆盖 `Cargo.lock` 全部 312 个包" | 只有 222 个包在索引中声明 `rust_version`，另有 10 个查询失败 | 措辞改为"已声明项的最大值为 1.89"，并以 `redb 3.1.1` 显式声明 1.89 作为锚点；F15 记录边界 |
| R1-F6 | 把 `redb 5.0.2` 的修复简写为"`insert_reserve` bug" | 上游原文为"编码长度短于类型 `fixed_width()` 的写入与任意长度的 `insert_reserve()` 可能静默覆写相邻条目"，且 5.0.2 未发布（标题 `2026-XX-XX`） | 按原文收紧表述；W3.3 增加"必须等 5.0.2+"启动条件 |
| R1-F7 | 台账 F2 写 `Cargo.toml:17-21` 覆盖 `repository` | `repository` 实际在 `:22`，区间应为 `17-22` | 已更正 |
| R1-F8 | W5 行用 `AGENTS.md:139` 说明"无 deny.toml" | 该说明实际在 `AGENTS.md:137`（与工具链描述同一行） | 已更正 |
| R1-F9 | 称"生产代码禁止 `thread_rng`、只允许 `OsRng`"，并据此设计 W4.1 | 门禁 `production_sources_forbid_thread_rng`（`:1771`）只扫描 `thread_rng`；"OsRng only"仅出现在断言消息中，不存在独立实现 | 新增 F16；W4.1 改为"扩展门禁 + 扩展负例" |
| R1-F10 | F7 把 26+4 写成"30 个编译错误"，未区分 `lib` 与 `lib test` 目标 | cargo 按目标计数（`lib` 26+4、`lib test` 32+4），属同源重复 | 已按目标口径改写 |

### R2 TDD / 工程性审计

> 注：R2-F3 / R2-F4 / R2-F10 / R2-F11 中关于 `msrv` job 与 `rust-version = "1.89"` 的结论已被 **R3-F1 取代**（改用策略 A）。原始记录保留，以维持审计可追溯。

| ID | 问题（技术债 / 流程风险） | 判定 | 修订动作 |
|----|---------------------------|------|----------|
| R2-F1 | 初稿计划新建 `crates/era-engine/tests/upgrade_gate_test.rs` 读取 `Cargo.toml` | 直接违反仓库反模式禁令（F12），门禁一落地就红 | 门禁全部并入 `hygiene_guards_test.rs::meta_gates` |
| R2-F2 | 只写"`[workspace.package]` 加 `rust-version`" | 成员包不会自动继承 → `rust-version` 形同虚设（"声明了但没生效"） | W1.1 第 4 条：10 个成员各加 `rust-version.workspace = true`；G1 断言成员解析值 |
| R2-F3 | 只钉 `rust-toolchain.toml`，未加 MSRV 作业 | `rust-version = "1.89"` 无人验证 = 谎言 | 新增 G2 + `msrv` CI job（只用 `cargo check`，避开 test-job 约束） |
| R2-F4 | 初稿要求 W2"先写失败测试" | 依赖刷新没有可写的失败测试单元，硬凑即造假 | 明确 W2 采用"门禁即测试"，回归资产是 MSRV 作业与 `--locked`；不引入伪门禁 |
| R2-F5 | 未处理新增测试对 README 统计行的影响 | `STATISTICS_ANCHOR` 门禁会红（F13） | §3.5 规定每个 PR 重跑并更新 `README.md:11`（表述最终以 R2-F12 为准）；禁止第二处统计 |
| R2-F6 | `argon2` 丢掉 `zeroize` feature / `chacha20poly1305 0.11` 无 `zeroize` feature 名，初稿未视为安全项 | 属"清零保证静默弱化"，是本项目最不可接受的回归类型 | W4.2/W4.3 增加"显式 `Zeroizing`/`ZeroizeOnDrop` + 负例测试"为验收前置 |
| R2-F7 | 初稿把 forms 栈迁移等同 API 适配 | `pkcs8 0.11` 失去 `encryption` 聚合 = 功能面收缩风险；若新栈产不出旧格式而删路径，即为"删功能式过编译" | 新增 W4.0 夹具（加密 PEM 双向解码）+ W4.5"不一致必须显式降级/双写" |
| R2-F8 | `redb 5` 升级缺"旧索引可打开"的验证资产 | 存储引擎升级不可逆，仅靠单测无法证明兼容 | 增加 v3 索引夹具 + `redb_v3_index_fixture_opens`；不绿则终止该项 |
| R2-F9 | "不做 edition 2024 / resolver 3"未给理由，易被读成遗漏 | 无理由的"不做"会在下轮审计被重提 | §5.3 补理由：避免把语言/解析变量混入依赖升级；resolver 3 单独立项验证 |
| R2-F10 | W1 的 `msrv` job 只写"安装 1.89 后跑 `cargo check`" | `rust-toolchain.toml` 的 pin **优先于** rustup 默认工具链：装完 1.89 再直接跑 `cargo` 仍是 1.100.1 → MSRV 作业**假绿** | 作业命令改为 `RUSTUP_TOOLCHAIN=1.89 cargo …`；G2 增"必须显式指定工具链"断言 |
| R2-F11 | W1.3 把 `cargo +1.89` 列为本地验收命令 | 本机三个旧 toolchain 二进制损坏（F15），该命令必然失败，易导致实施者跳过或伪造记录 | W1.3 增环境说明与"首跑变红"处理规则（抬高 `rust-version`，不得删作业） |
| R2-F12 | §3.5 把统计行更新写成"最后一个提交前" | W1 与 W3.2 若分 PR 合并，每个 PR 都会先撞 README 统计门禁 | 改为"每个新增或删除测试的 PR 均须同步" |
| R2-F13 | W3.3 只写"生成索引文件作夹具" | 裸 redb API 读写会绕过 `IndexStore` 的布局与校验，测的是 redb 而不是本仓库 | 明确经 `IndexStore::create`/`open_readonly` 公共 API |
| R2-F14 | §1 结论写"80% 的收益来自 W2" | 无量化依据、维度不可比，属未验证断言 | 改为定性表述"收益的大部分" |
| R2-F15 | W2 用"帧格式未变"概括 zstd 变化 | 实为内置 libzstd 1.5.7→1.6.0；"旧帧可解"≠"压缩字节一致" | 按"旧帧可解、字节不保证一致"改写 |

### R3 决策更正（用户复核触发）

| ID | 原方案问题 | 判定 | 修订动作 |
|----|------------|------|----------|
| R3-F1 | W1 把 `rust-version` 钉成 1.89，同时把编译工具链钉成 1.100.1 | 两个数字含义不同却并列，容易被读成"把项目钉在老版本"；更关键的是 1.89 是**观察值**（当前 lock 的实测下限），一旦声明即成为**承诺**，必须靠 MSRV 作业持续验证，否则是"未被验证的承诺"（另一种技术债） | 改用策略 A：三处同为一个数字 1.100.1；取消 G2 与 msrv job；G1 改为"三处完全相等"；新增 §5.4 记录两策略的适用条件与切换成本 |
| R3-F2 | W3.4 把 `parking_lot 0.13`（MSRV 1.95）列为"与 MSRV 策略冲突、待决策" | 冲突只在策略 B 下成立；策略 A 下声明下限是 1.100.1 ≥ 1.95，该项属**零代码改动可升** | W3.4 并入 W3.1；删除该"待决策"项与对应风险行 |
| R3-F3 | 继续保留 msrv job 会让文档与自身结论矛盾 | R2-F10/F11 是"策略 B 的固有成本"，不采用 B 时不应留相关步骤 | 正文改为条件式；R2-F10/F11 保留为"若切 B 必须照做"的提醒 |



---

## 7. 最终检查清单与提交拆分

### 7.1 提交拆分（建议）

1. `chore(ci): pin rust toolchain to 1.100.1 and align rust-version` —— 含 G1/G3 门禁（G2 取消；先红后绿记录在 PR 描述）、10 个成员 `rust-version.workspace`、README/AGENTS 同步。**不新增 CI job**。
2. `chore(deps): refresh Cargo.lock within semver ranges` —— 仅 lockfile。
3. `chore(deps): bump zstd/lz4_flex/exacl/walkdir` —— W3.1。
4. `feat(chunker): reject odd FastCDC sizes and migrate to fastcdc 5` —— 测试先行的 W3.2。
5. （后置）`chore(deps): bump redb to 5.x with v3 fixture proof` —— W3.3，等 5.0.2。
6. （后置）W4.1…W4.5 五个独立提交，每步附金标夹具结果。

### 7.2 交付前自检

- [ ] 每个门禁都有 RED 记录与永久负例
- [ ] 没有新增 `#[allow(...)]` / `#[expect(...)]` 抑制
- [ ] 没有删除功能来换取编译通过
- [ ] `rust-version` 在 10 个成员上真实生效
- [ ] CI **三个** job（未新增）均有 `timeout-minutes`；test job 仍含 `--release`/`--locked`/`ulimit -n 1024`
- [ ] `README.md:11` 统计行与实际测试结果一致且唯一
- [ ] 冻结的 AAD/HKDF 域分隔符零字节变更（`hygiene_guards_test` 与各 freeze test 仍绿）
- [ ] 本次方案验证未在仓库留下任何改动（`git status` 仅原有未跟踪 docs）
