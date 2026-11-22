# ADR-0001：TypeScript 单源核心 + Rust 协议核心（parity crate）

- 状态：已接受（2026-11-22 修订）
- 日期：2026-11-22
- 相关：任务书 B §3.1（共享核心 Rust stable）、§9（密码学）、§11（测试纪律）、§17.9（偏离选型必须写 ADR）
- 影响文件：`core/**`、`core-rust/**`、`packages/protocol/**`、`apps/**`、`rust-toolchain.toml`

## 1. 背景与事实更正

任务书 §3.1 规定共享核心使用 **Rust stable**（`rust-toolchain.toml` 锁版本），承担 CAS、manifest、同步状态机、加密、元数据操作与索引协调，并以 WASM 供 Web、JNI 供 Android、WinFsp 用户态适配供 Windows。

**此前版本的本 ADR 写过"本机无 Rust 工具链、`rustup`/`static.rust-lang.org` 不可达"。这个表述必须更正：它不成立。**

2026-11-22 03:30 CST 复核（本仓库工作机）：

```text
$ /root/.cargo/bin/rustup --version   → rustup 1.29.3 (2026-11-02)
$ /root/.cargo/bin/rustc --version    → rustc 1.89.0 (2025-08-04)
$ /root/.cargo/bin/cargo --version    → cargo 1.89.0 (2025-06-23)
$ curl https://static.rust-lang.org/dist/channel-rust-1.83.0.toml → 200
$ curl https://index.crates.io/config.json → 200
$ curl https://static.crates.io/...（crate 下载）→ 200
```

真实情况是：**工具链已安装在 `/root/.cargo/bin`，只是默认 `PATH` 没有包含它**；当时的探测在默认 PATH 下找不到 `rustc`/`cargo`，于是被误判为"不可得"。网络侧也可达。因此"因为没有编译器所以只能写 TypeScript"不是有效理由，本文档不再使用它。

## 2. 决策

### 2.1 交付形态

1. **P0 的可运行闭环使用 TypeScript 单源核心**（Node 24，类型剥离直接执行 `.ts`；浏览器共用同一语义），密码学使用 `@noble/hashes` / `@noble/ciphers` / `@noble/curves`（均为 2.4.0），不自创算法；
2. **同时提供 Rust 协议核心 crate** `core-rust/`（`semanticvault-core`），实现字节级格式：canonical JSON、密钥层级、XChaCha20-Poly1305 对象格式、`StorageObjectId`、FastCDC、manifest 身份；
3. Rust crate 的 `tests/vectors.rs` **直接读取** `fixtures/reference-data/vectors-v1.json`，对 JS 生成的固定向量做逐字节校验；这是"跨语言一致性"从口号变成可执行断言的第一步；
4. `rust-toolchain.toml` 钉 `1.89.0`（原 1.83.0 无法解析新版依赖的 edition 2024；当前工具链为 1.89.0）。

### 2.2 为什么仍然是"TS 先跑通、Rust 逐步接管"

这是**工程权衡**，不是能力缺失：

- **时间与验证闭环**：在 4 vCPU / 3.6 GiB 的机器上，本轮要交付并实测"Vault + 中继 + CLI + Web 只读 + 恢复"的完整闭环；TS 单源让同一套语义在 Node 与浏览器同时可运行、可测试，避免了为每个端各写一套适配后再对齐格式；
- **格式先冻结**：Rust crate 先实现**纯函数、可逐字节验证**的格式层（canonical/AEAD/FastCDC/manifest），用冻结向量对齐；同步引擎、SQLite 元数据、VFS 适配这些"重状态"部分后迁移，风险更可控；
- **原生外壳尚未存在**：Windows/Android 端本身 NOT_RUN；即使现在有完整 Rust 核心，也仍需 WinFsp/JNI 外壳才能交付，无法在本轮变成可用产品；
- **依赖审计**：`@noble/*` 与 RustCrypto 都是成熟库；选择 TS 不意味着降低密码学质量，只是把"格式正确性"和"平台接入"分开推进。

**明确结论**：截至本文档生成时，**不存在"完整的 Rust 核心"**；存在的是一个**协议格式 parity crate**，其跨语言向量测试已通过：

```text
$ cd core-rust && PATH=$HOME/.cargo/bin:$PATH cargo test --locked
running 0 tests
test result: ok. 0 passed; ...
running 6 tests
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
running 0 tests
```

这 6 项覆盖 canonical JSON、BLAKE3、AEAD、密钥层级/StorageObjectId、FastCDC、manifest 身份。任务书要求的"Rust 共享核心"（同步状态机、元数据、VFS）仍是**未完成的迁移目标**；不得把这 6 项测试解读为"Rust 核心已交付"。

## 3. 后果

### 3.1 正面

- **单一时真相**：Node 与浏览器共用同一核心语义；格式层由 Rust crate 交叉校验，减少"两份实现各自漂移"的风险；
- **可测试**：69 个 JS/TS 自动化用例（含 3 设备模型、恶意中继、崩溃注入、恢复）+ 冻结向量 + Rust 向量测试路径；
- **零构建运行**：`node apps/cli/main.ts ...` 即可跑；Web 端用 esbuild 打成单文件 bundle；
- **迁移有锚点**：Rust crate 已固定格式函数签名与向量，后续同步/元数据迁移不需要重新定义协议。

### 3.2 负面与必须承认的代价

1. **性能**：JS 的 BLAKE3/AEAD/Argon2id 慢于原生；本仓库只有 KDF 本机实测（64 MiB/t=3 中位 1505 ms），**没有**系统吞吐基准（NOT_RUN），不能宣称"够快"；
2. **WASM 未落地**：Web 端直接打包 JS，没有 `wasm32` 构建；OPFS 适配已实现（只读），但不是任务书设想的 Rust/WASM 路径；
3. **Windows/Android**：仍需原生外壳；可选"原生重写核心"或"嵌入 JS 运行时"，两条路都未实现；
4. **密钥卫生**：JS 无法可靠 `mlock`/零化；`Vault.lock()` 只做 `fill(0)` 并关闭数据库，不能防御同进程内存转储或 GC 复制；
5. **侧信道**：JS 引擎的 JIT/GC 使"常数时间"无法像原生代码那样强保证；不承诺抵抗本地高精度侧信道；
6. **Rust crate 范围有限**：只覆盖格式层，不含同步状态机、SQLite 元数据、索引、VFS；不能称为"Rust 核心"；
7. **双实现维护成本**：任何格式变更必须同时更新 TS、Rust 与冻结向量，否则 CI 的向量冻结检查会失败——这是刻意的摩擦。

## 4. 未削弱的安全性质

以下性质由代码/测试保证，与实现语言无关：

- **机密性**：chunk 与操作载荷均为 AEAD 密文；AAD 绑定 `vaultId`、对象种类、设备/序号/opId；
- **完整性**：中继返回的每个对象必须 MAC 校验、解密并重算 `ChunkId` 才允许落盘；每个操作必须验签、校验 `payload_blake3`、解密、严格 schema 校验后才 apply；
- **密钥分离**：Content/Dedup/Op/DeviceWrap 由 HKDF 以不同 `info` 派生；`DedupKey` 从不出现在中继；恢复证明使用独立的 `sv1/recovery` 派生；
- **抗伪造/重放**：每设备 `seq` 严格 +1、`prev` 信封哈希链；请求时间窗 + nonce 缓存；操作 `op_id` 幂等；
- **严格解析**：manifest/操作/信封拒绝未知字段与未知版本；
- **无自研密码学**：TS 侧与 Rust 侧都使用审计库。

**明确不承诺**：对已持有 Vault 密钥设备的密码学前向保密（见威胁模型 §4）。

## 5. 迁移与回滚

### 5.1 已完成的迁移步骤

1. 冻结格式：`docs/protocol/format.md` + `fixtures/reference-data/vectors-v1.json`；
2. 建立 `core-rust/` crate，实现 canonical JSON、密钥层级、对象 AEAD、StorageObjectId、FastCDC、manifest；
3. `core-rust/tests/vectors.rs` 读取同一份向量文件，覆盖 canonical/AEAD/密钥层级/StorageObjectId/FastCDC/manifest；
4. `rust-toolchain.toml` 更新为 1.89.0；
5. `cargo test --locked` 通过 6 项跨语言向量测试（命令与输出见 §2.2）。

### 5.2 后续步骤

1. 让 `cargo test` 进入 `scripts/ci.sh`（当前 CI 只跑 TS/Web 检查，Rust 测试未纳入）；
2. 在 Rust 侧实现 SQLite 元数据与 CRDT apply（可先做只读校验器，验证现有 Vault 的 manifest/对象/信封）；
3. 双实现交叉验证：同一 Vault 目录，Rust 校验器与 TS `verify --deep` 结果一致；CI 加"TS 写 → Rust 读"与反向；
4. 按模块切换：CAS/加密 → 元数据/CRDT → sync-engine；每步保留 TS 作为对照与回滚；
5. 原生壳：Windows 服务 + WinFsp、Android JNI + DocumentsProvider；Web 用 `wasm32-unknown-unknown` 编译同一 crate（OPFS 由 JS 侧提供块 IO）。

### 5.3 回滚

- 磁盘格式不变：Rust crate 只读/校验现有格式；删掉 crate 不影响 TS 运行；
- 数据库 schema 由 `schema_migrations` 校验和约束，跨实现共用迁移序列；Rust 侧新增迁移必须同时提供 TS 读取路径；
- 任何格式变更必须新增 `format_version` 并保留旧版本读取。

### 5.4 触发条件

- Windows/Android 垂直切片（M3/M5）——原生壳不可避免；
- 单文件 ≥1 GiB 导入/校验超出目标硬件预算；
- Web 端需要离线加解密且 JS 吞吐不达标；
- 安全评审要求 `mlock`/零化/常数时间强保证。

## 6. 结论

本轮的偏离是**交付顺序**的偏离，不是安全性质的削弱：格式、密钥层级、签名与测试向量均与语言无关，并已用 Rust crate 做逐字节交叉校验。**不得宣称"已有完整 Rust 核心"或"三端共用 Rust 核心"**；正确表述是"TS 单源核心 + Rust 协议 parity crate，原生核心迁移进行中"。若工具链与时间允许，应按 §5 继续把同步/元数据/VFS 迁到 Rust，并以现有向量与模型测试作为验收门禁。

## 附：复核命令

```bash
export PATH="$HOME/.cargo/bin:$PATH"
rustc --version; cargo --version; rustup toolchain list
curl -sS -o /dev/null -w '%{http_code}\n' https://index.crates.io/config.json
cd core-rust && cargo test --locked
```