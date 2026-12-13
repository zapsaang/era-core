# 后量子时代密码学安全性审计报告

- **审计日期**：2026-12-06（2026-12-08 勘误与实施状态同步）
- **目标分支**：`feat_fly`
- **审计范围**：`era-crypto`、`era-engine`、`era-volume`、`era-cli` 及 `Cargo.lock` 锁定依赖
- **实施状态**：§3.2（已迁移至纯 Rust `fips203 0.5.0`）与 §4.1 建议 1/2（`keygen -t x25519 --allow-legacy-x25519`、`--certificate` 告警、混合 `Threshold(T)`、`era info` 策略与槽位展示、PQ CI 正则）均已在 `feat_fly` 分支实现。

---

## 1. 总体结论

**在默认配置（`hybrid` 混合证书模式）下，本仓库已具备应对后量子时代核心威胁（特别是“先窃取、后解密 / Harvest Now, Decrypt Later”）的加密能力；但并非全路径无条件抗量子，仍存在若干策略边界、依赖实现（如 Rust ABI 按值搬移与上游未清零 crate 边界）与协议演进层面的隐患，需结合场景规避或后续加固。**

---

## 2. 现有密码学原语清单

| 用途 | 算法 / 实现 | 锁定版本（`Cargo.lock`） | 量子安全评估 | 源码锚点 |
| :--- | :--- | :--- | :--- | :--- |
| 混合非对称 KEM（默认） | `X25519` + `ML-KEM-768`（FIPS 203） | `x25519-dalek 2.0.1` + `fips203 0.5.0` | **抗量子**：NIST Level 3，两者共享密钥经 HKDF-SHA256 组合，任一安全即安全；`DecapsKey`/`SharedSecretKey` 原生实现 `Zeroize + ZeroizeOnDrop` | `crates/era-crypto/src/hybrid_kem.rs:1-588` |
| 传统非对称 KEM（兼容） | 纯 `X25519` ECDH | `x25519-dalek 2.0.1` | **不抗量子**：可被 Shor 算法在多项式时间内破解 | `crates/era-crypto/src/certificate.rs:281-357` |
| 对称加密（AEAD） | `XChaCha20-Poly1305`（256-bit 密钥 / 192-bit Nonce / 128-bit Tag） | `chacha20poly1305 0.10.1` | **抗量子**：Grover 算法下约 128-bit 量子安全强度 | `crates/era-crypto/src/aead.rs:1-211`<br>`crates/era-crypto/src/aead_context.rs:158-218` |
| 密钥派生（KDF） | `HKDF-SHA256`、`Argon2id`（默认 `standard` 64 MiB t=3 p=4；`production` 256 MiB） | `hkdf 0.12.4`, `sha2 0.10.9`, `argon2 0.5.3` | **抗量子**：256-bit 输出；Argon2id 内存硬度抑制量子/并行暴力搜索 | `crates/era-crypto/src/hkdf_utils.rs:21-42`<br>`crates/era-crypto/src/kdf.rs:37-138` |
| 哈希与承诺 | `BLAKE3`（256-bit 摘要 + 公开常量域分离键 `new_keyed`） | `blake3 1.8.4` | **抗原像与公开域分离**：`commitment.rs` 将硬编码公开常量传入 `Hasher::new_keyed` 防止跨域混淆（非秘密密钥 MAC）；碰撞理论边界见第 3.4 节 | `crates/era-crypto/src/hash.rs:7-27`<br>`crates/era-crypto/src/commitment.rs:16-56` |
| 门限秘密共享 | Shamir's Secret Sharing（自研常量时间 `GF(256)` 实现） | workspace in-house (`0x11d` 多项式) | **无条件抗量子**（信息论安全） | `crates/era-crypto/src/key_session.rs:432-561` |
| 私钥静态加密 | 混合私钥：`Argon2id + XChaCha20-Poly1305`<br>传统私钥：`PKCS#8 PBES2 (scrypt + AES-256-CBC)` | `pkcs8 0.10.2`, `pkcs5 0.7.1` | **抗量子**（256-bit 对称密钥） | `crates/era-crypto/src/pem_support.rs:364-404`<br>`crates/era-crypto/src/pem_support.rs:215-242` |

---

## 3. 发现的问题与风险分析

### 3.1 [High] 保留纯经典 `X25519` 路径与多接收方 `AnyOfN` 木桶效应

- **证据**：
  - `bins/era-cli/src/main.rs:520-540` 虽默认 `-t hybrid`，但仍允许通过 `-t x25519` 生成纯 X25519 密钥对。
  - `crates/era-volume/src/header.rs:122-131` 中的 `RecipientType` 保留 `X25519PubKey` 变体。
  - `crates/era-engine/src/auth.rs:240-365`（`unlock_any_of_n` / `unlock_header_session`）中，`AccessPolicy::AnyOfN` 允许通过任意一个匹配的 `RecipientSlot` 解出同一个 `Master Key`。
- **风险**：
  1. 使用纯 `X25519` 证书创建的归档不具备抗量子能力，在未来量子攻击下可被直接解密。
  2. 在 `AnyOfN` 多接收方模式下，如果同一归档同时配置了 `HybridKem` 槽位与 `X25519PubKey`（或低熵口令的 `Argon2idPassword`）槽位，攻击者只需攻破最薄弱的槽位即可获取完整 `Master Key`，导致抗量子保护失效（木桶效应）。

### 3.2 [已修复 / 原 Medium] `pqcrypto-mlkem 0.1.1` FFI 瞬态私钥无法清零

- **历史证据**：早期版本中 `pqcrypto-mlkem 0.1.1`（底层封装 PQClean C FFI）的 `mlkem768::SecretKey` 与 `SharedSecret` 均为 `#[derive(Clone, Copy)]` 且无 `Drop` / `Zeroize`。
- **修复现状**：仓库已移除 `pqcrypto-mlkem` / `pqcrypto-traits`，迁移至纯 Rust `#![no_std]` `#![deny(unsafe_code)]` 的 `fips203 0.5.0`，其 `DecapsKey` 与 `SharedSecretKey` 原生实现 `Zeroize + ZeroizeOnDrop` 且内部擦除 Hash 栈缓冲区；仅保留 Rust 值语义按值搬移产生的语言级 best-effort 栈帧边界（已在 `hybrid_kem.rs` 注释说明）。

### 3.3 [Medium] 混合 KEM 组合器未将密文/公钥纳入 HKDF 上下文绑定

- **证据**：`crates/era-crypto/src/hybrid_kem.rs:337-355` 中的 `combine_shared_secrets`。
- **风险**：
  - 当前实现仅将 `x25519_shared || kyber_shared` 作为 IKM 传入 `HKDF-SHA256(salt=None, info="ERA-v2.2-Hybrid-KEM")`，未将临时公钥 `ephemeral_pk`、ML-KEM 密文或接收方公钥纳入派生上下文。
  - ML-KEM 本身通过 Fujisaki-Okamoto 变换在内部绑定了 `H(ek)`，但 X25519 侧缺少对密文与公钥的显式绑定（对比现代混合 KEM 规范如 IETF X-Wing 会将 `ct_X25519 || pk_X25519` 纳入派生输入）。
  - 虽然外层立即使用该一次性 `aead_key` 配合 `HYBRID_ENCAPS_AAD` 封装 Master Key（`crates/era-crypto/src/hybrid_certificate.rs:149-161`），缓解了实际可利用性，但在规范性与抗多目标重封装边界上仍有改进空间。注意 `HYBRID_KEM_HKDF_INFO` 为冻结标签，修改需引入新版本标签。

### 3.4 [Low-Medium] 长期合规与安全余量边界（`ML-KEM-768` 与 256-bit 哈希）

- **KEM 参数级别**：`ML-KEM-768` 对应 NIST Level 3（约 192-bit 经典等效）。对于通用商业与个人抗 HNDL 场景足够，但未达到部分高合规标准（如 NSA CNSA 2.0）对长寿期高敏归档要求的 `ML-KEM-1024`（NIST Level 5）。
- **哈希碰撞理论边界**：`BLAKE3` 为 256-bit 摘要，在量子 BHT 碰撞算法（$O(2^{n/3})$ 查询复杂度）下理论碰撞强度约为 $2^{85.3}$（实际受限于大规模量子 RAM 成本）。勘误说明：`crates/era-crypto/src/commitment.rs:18-56` 将硬编码的公开域分离常量（`CATALOG_COMMITMENT_DOMAIN` / `INDEX_COMMITMENT_DOMAIN`）传入 `blake3::Hasher::new_keyed`，其作用是域分离（防止 Catalog 与 Index 承诺跨域混淆），**并不使用秘密密钥**，也不构成秘密密钥 MAC/PRF；运行期防篡改仍依赖外层认证加密（`XChaCha20-Poly1305` 与绑定上下文的 AEAD/Manifest 校验）。

### 3.5 [Low] 缺乏后量子非对称数字签名

- **证据**：仓库未引入 `ML-DSA` 或 `SLH-DSA` 等后量子签名算法；完整性校验完全基于对称 AEAD（Poly1305）与 `BLAKE3` 域分离承诺。
- **风险**：在单用户或门限持有者模型下安全可靠；但在 `AnyOfN` 多接收方共享归档场景下，任何持有合法解密凭据的接收方均能解出 `Master Key` / `Volume Key` 并伪造或重加密数据块，无法提供发送方不可否认性。

---

## 4. 加固建议

### 4.1 立即执行（使用与运维策略）

1. **强制使用混合证书（已实施 CLI Fail-Closed 与静态门禁）**：对所有长期归档和敏感数据，仅使用默认的 `era keygen`（`hybrid` 模式）；`era keygen -t x25519` 已强制要求 `--allow-legacy-x25519`，且生产脚本通过 `README.md` CI 静态正则拦截 `-t x25519`/`-c`/`--certificate`。
2. **避免 `AnyOfN` 混用弱凭据（已打通混合 `Threshold`）**：当同时使用证书与口令保护归档时，优先采用 `Threshold(T)` 门限策略（保持口令槽位 `P < T`），避免在 `AnyOfN` 中混入低强度口令或传统 `X25519` 槽位。

### 4.2 短期工程改进（依赖与内存安全）

1. **替换 FFI KEM 依赖（已完成）**：已迁移至纯 Rust 实现且原生支持 `ZeroizeOnDrop` 的 `fips203 0.5.0`。
2. **增加策略开关**：在 CLI 或 `era-engine` 配置中提供“仅允许后量子/混合凭据（禁用 `X25519PubKey`）”的策略选项（`--require-post-quantum` 属后续演进规划），防止误配置降级。

### 4.3 中长期协议演进（新格式版本）

1. **引入 `ML-KEM-1024` 支持**：在 `RecipientType` 中预留更高安全级别的混合 KEM 变体，满足 CNSA 2.0 等 Level 5 合规需求。
2. **升级混合 KEM 组合器**：在新版本域标签下，将 `(ephemeral_pk, kyber_ct, recipient_pk)` 纳入 HKDF 派生输入，与现代混合 KEM 规范对齐。
3. **可选后量子签名**：如业务需支持多接收方防互相伪造或第三方审计验真，可引入 `ML-DSA` 对 `ArchiveManifest` 进行签名保护。
