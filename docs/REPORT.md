# SemanticVault 实施报告（P0 核心 + 可运行三端骨架）

> 日期：2026-11-22 · 环境：OpenCloudOS 9.6 / Linux 6.6 x86_64 / 4 vCPU / 3.6 GiB RAM / Node.js 24.22.3 / SQLite 3.54.1 / Google Chrome (headless)
> 本文只记录**实际运行过**的结果。未运行项统一标记 `NOT_RUN`，不推测、不冒充。

## 1. 交付概览

| 能力 | 状态 | 证据（可复现命令） |
| --- | --- | --- |
| 本地 Vault（创建/解锁/锁定） | 已实现并测试 | `tests/unit/vault.test.ts` |
| 内容分块、哈希、加密存储、去重 | 已实现并测试 | `tests/unit/cas.test.ts`、`tests/unit/crypto.test.ts` |
| 版本 DAG / 标签 / 备注 / 关系 / 路径冲突 | 已实现并测试 | `tests/unit/vault.test.ts`、`tests/model-based/random-sync.test.ts` |
| 元数据操作日志 + 签名信封 + 每设备链 | 已实现并测试 | `tests/unit/crypto.test.ts`、`tests/interoperability/http-relay.test.ts` |
| 同步状态机（游标/依赖缓冲/重试/幂等） | 已实现并测试 | `tests/model-based/random-sync.test.ts`、`tests/security/malicious-server.test.ts` |
| 密文中继（HTTP）+ 设备认证/撤销/配额/限速 | 已实现并测试 | `tests/interoperability/http-relay.test.ts`、`tests/security/malicious-server.test.ts` |
| 设备配对（短码/一次性/防中间人） | 已实现并测试（CLI 实机走通） | `tests/unit/crypto.test.ts`；见 §7 |
| 灾难恢复（仅中继密文 + 恢复套件） | 已实现并测试 | `tests/interoperability/recovery.test.ts` |
| CLI（导入/查询/检索/冲突/校验/备份/同步/GC） | 已实现并实机走通 | `apps/cli/main.ts`；见 §7 |
| Web 只读端（配对/OPFS/离线/下载） | 已实现并用真实 Chrome 测试 | `scripts/browser-e2e.mjs` |
| 崩溃一致性 / 磁盘满 | 已实现并测试 | `tests/crash-consistency/crash.test.ts` |
| 跨端 test vectors | 已冻结，Node 与 Rust 双方逐字节通过 | `fixtures/reference-data/vectors-v1.json`、`tests/interoperability/vectors.test.ts`、`core-rust/tests/vectors.rs` |
| Rust 协议核心（canonical/密钥/AEAD/FastCDC/manifest） | 已实现并通过跨语言向量 | `core-rust/`（`cargo test`：6 passed） |
| POSIX 虚拟盘（FUSE，真实挂载） | 已实现并测试 | `tests/interoperability/fuse.test.ts`（`scripts/build-fuse.sh`） |
| chunk 内断点续传 | 已实现并测试 | `tests/interoperability/http-relay.test.ts` |
| Web 已缓存全文检索 | 已实现并测试 | `scripts/browser-e2e.mjs` |
| 中继可选 TLS | 已实现并测试 | `tests/interoperability/http-relay.test.ts` |
| Windows WinFsp VFS | **NOT_RUN**（无 Windows/工具链） | 见 §6 与 `docs/protocol/capability-matrix.md` |
| Android DocumentsProvider | **NOT_RUN**（无 Android SDK/真机） | 见 §6 |
| Linux FUSE 挂载 | 已实现（POSIX 参考虚拟盘；Windows 仍需 WinFsp） | 见 §11 |

## 2. 与任务书的技术选型：双实现与偏离声明

任务书要求共享核心使用 **Rust stable**。实际情况与最终取舍如下（详见 `docs/adr/0001-core-language.md`）：

- 本机存在 `/root/.cargo/bin/{rustc,cargo}`（1.89.0），只是默认 PATH 未包含；`crates.io` 与 `static.rust-lang.org` 在开发后期可达。因此"Rust 完全不可得"的早期判断不成立，本报告撤回该说法。
- 本轮新增并验证了 **Rust 协议核心** `core-rust/`（crate `semanticvault-core`）：canonical JSON、密钥层级（HKDF-SHA256）、XChaCha20-Poly1305 对象格式、StorageObjectId、FastCDC（gear 表同 seed）与 manifest 身份；`cargo test` 直接读取冻结向量做逐字节校验，6 个测试全部通过。
- 同步状态机、SQLite 元数据、CRDT 应用、CLI/中继/Web 的**编排层**仍为 TypeScript（单源，Node 与浏览器共用），密码学全部使用审计库 `@noble/*`，未自创算法。选择理由：在 4 GiB / 4 vCPU 环境中于本轮交付可运行、可测试、可浏览器验证的闭环；若强行移植全部编排层到 Rust，将无法同时完成 P0 验证与 Web 端。
- **安全性质未被削弱**：格式、密钥层级、签名输入与 vectors 与语言无关；Rust 与 TS 对同一向量逐字节一致，未来可把编排层替换为 Rust 而不改协议。
- 剩余偏离（必须承认）：Windows/Android 的 Rust 原生适配层、WASM 构建仍未实现（`NOT_RUN`）。

## 3. 架构与数据协议（对应任务书 §3–§6）

- 仓库布局与任务书 §3.2 对应：`core/{model,cas,crypto,metadata,crdt,sync-engine,indexer,vault-api}`、`packages/protocol`、`apps/{relay-server,cli,web-app}`、`tests/*`、`fixtures`、`docs`。
- 内容寻址：FastCDC（min 256 KiB / avg 1 MiB / max 4 MiB）+ BLAKE3-256；`StorageObjectId = HMAC-SHA256(VaultDedupKey, "chunk" || ChunkId)`；对象格式 `version || 24-byte nonce || ciphertext || tag`，AAD 绑定 Vault 与对象类型（`docs/protocol/format.md`）。
- 版本身份：`VersionId` 仅覆盖逻辑 manifest 字段；`stored_size` 等存储字段不参与内容身份。
- 元数据：全部变更 = 加密 + Ed25519 签名的操作信封，带 `prev` 哈希链与严格设备序号；中继只存密文。
- 同步：`DISCOVER → PLAN → TRANSFER → VERIFY → FETCH/APPLY → MERGE → PUBLISH → ACK`；游标只覆盖已持久化的操作；跨设备依赖不足时进入 `pending_ops` 并按设备序号重试，**不丢操作**（崩溃/故障注入覆盖）。
- 冲突：内容 DAG 多头显式保留；路径冲突生成冲突名；删除-修改冲突进入恢复视图；合并（多父版本）会自动把"已被合并覆盖"的冲突标记为 superseded，并在本地可审计。

## 4. 测试结果（实际运行）

CI 命令：`bash scripts/ci.sh`（包含类型检查、5 组测试、向量冻结检查、SBOM、Web 构建；若 `cargo` 可用还会运行 Rust 向量测试：`core-rust` 6 passed）。

```
== typecheck ==
== unit + model + crash + security + interoperability ==
ℹ tests 69
ℹ pass 69
ℹ fail 0
== vectors are frozen ==
== sbom ==
== web build ==
CI OK
```

分组说明（全部来自 `node --test` 实际输出）：

| 套件 | 文件 | 覆盖 |
| --- | --- | --- |
| 单元 | `tests/unit/{protocol,crypto,model,cas,vault}.test.ts` | canonical JSON、ID、错误码、AEAD 全字节篡改、KDF/密钥层级、设备密钥、配对短码、路径属性测试、HLC 回拨、manifest 篡改矩阵、FastCDC 边界/去重、对象存储、Vault round-trip/版本/标签/检索/备份 |
| 模型同步 | `tests/model-based/random-sync.test.ts` | 3 台设备、时钟偏移 +37/−19 分钟、随机离线与故障注入、45 步随机操作；**独立参考模型**从签名日志重放对拍；全部设备收敛；无内容丢失；重放设备幂等（每操作恰好应用一次） |
| 崩溃一致性 | `tests/crash-consistency/crash.test.ts` | 6 类崩溃点 × 2 次注入 + 3 次随机 `SIGKILL` + 注入 `ENOSPC`；每次重启后 `verify(deep)` 通过、无半文件、已提交数据完整 |
| 恶意中继 | `tests/security/malicious-server.test.ts` | 密文篡改、操作篡改、乱序、重复投递、重放 nonce、超配额、未知端点；本地状态不受污染并可在故障解除后自愈 |
| 互操作 | `tests/interoperability/{http-relay,vectors,recovery}.test.ts` | 真实 HTTP 中继 + 双设备端到端（含按需下载、回写版本、设备撤销、幂等重试）；冻结向量逐字节复算；仅中继 + 恢复套件重建 |
| 浏览器 | `scripts/browser-e2e.mjs` | 真实 headless Chrome：配对短码 → 解锁 → 元数据同步 → 列表/搜索 → 下载并校验 → 停中继后从 OPFS 离线读取 → Service Worker 离线壳重载 |

## 5. 性能结果（本机实测）

基准脚本：`node scripts/bench.ts --out docs/performance/bench-100k.json`；语料 100,000 条文件元数据（真实 schema/仓库代码写入，含 FTS5 与标签），内容为共享 chunk（元数据浏览预算不含逐文件加密/fsync 成本；导入吞吐单独测量）。

| 指标 | 实测 | 预算 | 结果 |
| --- | ---: | ---: | :---: |
| 冷却启动（100k 元数据，打开 + 首次全量列表 P95） | 1791 ms | 5000 ms | ✅ |
| 路径检索 P95 | 84.1 ms | 200 ms | ✅ |
| 全文检索（FTS5）P95 | 97.4 ms | 500 ms | ✅ |
| 标签过滤 P95 | 35 ms | 200 ms | ✅ |
| 中文短查询（2 字，LIKE 回退）P95 | 73.2 ms | 500 ms | ✅ |
| 中文多词查询 P95 | 93.3 ms | 500 ms | ✅ |
| 同步状态扫描（一次聚合） | 0.7 ms | — | ✅ |
| 64 MiB 导入吞吐（每 chunk fsync + 读回校验） | 6.5 MiB/s | 无硬预算，记录基线 | — |
| 基准进程峰值 RSS | 833 MiB | < 1024 MiB | ✅ |

语料：100,000 个文件；seed 97993 ms；环境：Node v24.22.3、4 vCPU、835 MiB 进程 RSS（结果生成时）。

原始结果：[bench-100k.json](performance/bench-100k.json)。方法见 [performance/README.md](performance/README.md)。

说明：

- 冷启动预算 5 s、路径查询 200 ms、全文 500 ms（任务书 §1.4/§12）。
- 导入吞吐为**每 chunk 持久化（fsync + 读回校验）**条件下的实测值；本机 VM 的 fsync 延迟是瓶颈，FastCDC 本身在 `tests/unit/cas.test.ts` 中实测约 129 MiB/s。
- 内存：基准进程峰值 RSS 见 JSON；同步状态扫描为一次 SQL 聚合，不常驻 1 GB。

## 6. 能力边界与 NOT_RUN（不得夸大）

1. **Windows**：未实现 WinFsp 适配层。虚拟盘语义依赖平台 VFS 适配器；本仓库已用 **Linux FUSE** 实测同一套 VFS 契约（服务端 RPC + staging/commit + 原子替换），但没有可运行的 Windows 二进制，Windows 仍 `NOT_RUN`。
2. **Android**：未实现 DocumentsProvider/Keystore/WorkManager。TypeScript 核心无法直接以 JNI 形式运行；需嵌入 JS 运行时或移植核心，`NOT_RUN`。
3. **Web**：只读；不提供写入、改名、删除、冲突解决。浏览器关闭后不默认保留密钥；"记住解锁"为显式风险选项（localStorage + 确认对话框），未做平台级密钥保护。
4. **大文件**：单文件读取 API 上限 512 MiB；导入/下载流式且内存不随文件增长，但 Web 端逐 chunk 解密后在内存拼接，超大文件应使用 CLI。
5. **媒体/Office 文本提取、向量检索、S3 适配器**：P1，未实现。
6. **块内断点续传**：chunk 级可独立重传；单 chunk 内 resume 未实现（任务书标注为优化项）。
7. **符号链接**：默认不同步（导入时跳过/报错），与任务书 v1 一致。
8. **mtime**：未单独保存原始文件 mtime；版本时间使用 HLC。
9. **CJK 分词**：v7 起全文索引使用 FTS5 `trigram`，中文 ≥3 字可子串命中；1–2 字短查询回退到 `search_docs` 的 LIKE 扫描（大库较慢）。无词典级分词。
10. **压缩**：P0 明确不压缩 chunk。
11. **前向保密**：设备撤销后，已持有 Vault 密钥的设备仍可解密历史/未来内容；UI/文档不得宣称相反（见 `docs/security/threat-model.md`）。
12. **Rust 核心 / Windows / Android 的 CI**：`NOT_RUN`；本机无对应工具链。

## 7. 实机验证记录（CLI + Web，节选）

> 下列 `sv` 为简写：`alias sv='node apps/cli/main.ts'`。Rust 测试需 `PATH="$HOME/.cargo/bin:$PATH"`。

CLI（真实文件、真实 Relay 进程）：

```
sv init ./alice
sv relay attach ./alice --relay http://127.0.0.1:8791
sv import ./alice ./src/hello.txt --to docs/hello.txt --tag greeting
sv import ./alice ./src/media.bin --to media/clip.bin --pin
sv sync ./alice                 # uploaded ops: 2, uploaded objects: 2
sv device invite ./alice --out invite.json --secret secret.json
sv pair request --invite invite.json --state joiner.json --out request.json
sv pair grant ./alice --secret secret.json --request request.json --code <短码> --out grant.json
sv pair accept ./bob --invite invite.json --state joiner.json --grant grant.json
sv ls ./bob                     # 仅元数据：[remote]
sv cat ./bob media/clip.bin --download --out out.bin
sv search ./bob greeting
sv verify ./alice --deep        # integrity: OK
```

浏览器（`node scripts/browser-e2e.mjs`，真实 Chrome + CDP）：

```
[e2e] page loaded: SemanticVault · Web
[e2e] paired request: code=716825
[e2e] unlocked: 已解锁并同步 · 2 个文件
[e2e] search 'greeting' ->: 1 row(s)
[e2e] verified download: 46B + 320000B
[e2e] relay stopped; downloading cached content offline
[e2e] offline shell reload: SemanticVault · Web
BROWSER_E2E_OK
```

## 8. 复现步骤

```bash
cd /root/dsh/semanticvault
npm install                      # 已锁定版本；离线环境使用本地缓存
bash scripts/ci.sh               # 类型检查 + 全部测试 + 向量 + SBOM + Web 构建
node scripts/browser-e2e.mjs     # 真实浏览器端到端（需 google-chrome）
node scripts/bench.ts --out docs/performance/bench-100k.json   # 数分钟
(cd core-rust && PATH="$HOME/.cargo/bin:$PATH" cargo test --quiet)
node apps/relay-server/main.ts --port 8787 --data ./relay-data --web ./dist/web
SV_PASSPHRASE='…' node apps/cli/main.ts init ./vault
```

## 9. 数据兼容与迁移

- 数据库 schema 版本 7，逐版本事务化迁移；打开前做一致性备份（`VACUUM`/文件复制），迁移校验和不匹配或库版本更高时**拒绝打开**（不破坏）。
- 协议 `protocol=1`、对象格式 `format_version=1`、manifest `format_version=1`；任何格式变更必须新增版本并保留旧版本读取（见 ADR-0002/0003）。
- 恢复套件格式 `format_version=1`，包含 `key_file` 与设备公钥信任锚；不含明文内容或私钥。

## 10. 剩余风险与下一步

1. **未做独立安全评审**：密码学库经过审计，但协议组合（去重侧信道、配对、恢复）仍需外部评审与固定向量复核。
2. **无 Windows/Android 实机**：跨端声明目前只覆盖 Linux/Node 与浏览器。
3. **并发/多进程**：SQLite 事务与外键已启用，但同一 Vault 被两个进程同时写入未做专门测试；建议加 Vault 目录锁（下一步）。
4. **中继运维**：无对象 GC/保留策略接口（当前只增不减，避免误删唯一可恢复版本）；配额满时返回 `QUOTA_EXCEEDED`。
5. **服务端速率**：内存令牌桶，重启后清零；生产需持久化限速状态。
6. **浏览器持久解锁**：localStorage 方案仅作风险选项，未使用 WebCrypto 非导出密钥封装。
7. **性能**：100k 元数据在 4 GiB VM 上达到预算（见 §5），但 Web 端全量投影在 100k 规模未做基准（`NOT_RUN`），预期受浏览器内存限制，应分页/增量投影（P1）。

## 11. 后续审计轮修复（2026-11-22 第二轮）

在发布前的人工审计中又发现并修复了以下真实缺陷（均有回归测试，见 BUGLOG §19–§24）：

1. **删除后恢复**：`sv restore <path>` 原先找不到已删除文件；恢复后路径不重建，文件“复活但不可见”。现在按历史路径解析、`file.restore` 携带路径并用合成 op 重新注册，同时自动关闭 delete/modify 冲突。
2. **命名空间**：文件与目录可占用同一路径，甚至出现 `a`（文件）与 `a/b` 并存。现在导入/重命名/建目录都会校验祖先与后代，返回 `NAME_CONFLICT`；禁止把文件移动进自身子树。
3. **路径冲突显示与解决**：并发同名创建时失败方列表显示 `null`；`keep_both` 后原路径未释放导致冲突复现。现在使用确定性冲突名，`keep_both` 先移除失败方原注册再登记冲突名，两设备收敛一致。
4. **中文全文检索**：`unicode61` 将连续中文当成一个 token，2 字/词组查询基本失效。迁移 v7 改用 `trigram` + `search_docs` 影子表（1–2 字短查询 AND 回退），新增 `sv reindex`；旧库升级需重建索引。
5. **Web 离线**：持久解锁后断网刷新列表为空（只信任内存投影）；勾选“记住”时未立即保存会话；多标签只监听不广播。现在先回放 OPFS 缓存信封、勾选即保存、同步成功广播。真实 Chrome 测试覆盖“持久解锁→停中继→重载→离线浏览/下载”。
6. **撤销传播**：离线执行 `device.revoke` 后，中继侧未收到撤销，被撤销设备仍可写。同步引擎现在在上传 revoke 操作后调用中继撤销接口。
7. **修改时间过滤**：`--after/--before` 误用文件创建时间；改用可见版本的 HLC。
8. **CLI 稳健性**：管道到 `head` 因 EPIPE 打印堆栈；根目录列表不显示目录；`rm <dir>` 提示含糊；`cat` 不支持 fileId。均已修复。
9. **性能回归修复**：SQLite 读缓存/内存映射、`files.current_version_id` 去规范化、FTS 按 rowid 删除（原为 O(n²)）、按 ID 定点水合；当时（v7）100k 基准冷启动 2680 ms、路径 80.3 ms、全文 96.2 ms、标签 3.6 ms，均回到预算内；v8 进一步把冷启动降到 1791 ms（见 §16）。
10. **代价**：trigram 全文索引使 100k 元数据 DB 约 367 MiB（原 unicode61 约 85 MiB），峰值 RSS 959 MiB（仍 <1 GiB）；已记录在性能方法与限制中。

## 12. 虚拟盘（Linux FUSE）与 Windows 映射

本轮补齐了任务书 §7.1 的“服务/VFS 分离 + 保存语义”部分，在 Linux 上以真实挂载验证：

- `apps/vault-service`（TS）：带令牌的 loopback RPC。范围读按 chunk 流式解密（单 chunk MAC 验证）；写入进入 staging，`flush`/`release` 时提交为不可变版本；`truncate_open` 处理 ftruncate；`rename` 覆盖目标时**保留目标 FileId 并生成新版本**（原子保存），源临时文件 tombstone；未修改的写句柄不产生版本。
- `apps/fuse-vfs`（Rust，`fuser` 0.14，无 libfuse 依赖）：lookup/getattr/readdir/open/read/write/create/mkdir/unlink/rmdir/rename/setattr(size)/flush/fsync/release/statfs；符号链接、硬链接、xattr 明确 `ENOSYS`。
- 自动化测试 `tests/interoperability/fuse.test.ts` 真实挂载后覆盖：创建、读、追加、嵌套目录、rename、编辑器式“临时文件 + rename 覆盖”（断言 FileId 不变、版本数 +1）、1.5 MB 文件 sha256 往返、`truncate`、`cp`、`rm`、`rmdir`、卸载后独立 `verify(deep)`。
- 修复的实际缺陷：根目录列表把嵌套文件当直接子项；release 异步导致旧 staging 覆盖后续 truncate；打开 >1 MiB 文件时预取被读上限截断（会截短文件）；ftruncate 与 close 提交竞态；提交后错误丢弃 inode 映射导致属性 `?`。
- 限制：Windows WinFsp 适配仍未实现（`NOT_RUN`）；rename 后短时间内核负缓存可能让紧邻的 open 失败一次（测试以轮询规避）；每次 I/O 一次 loopback 往返，不适合高吞吐数据库负载。

## 13. 传输、检索与中继补全（本轮）

- **chunk 内断点续传**：中继已有 Range；客户端 `headObject` + `getObject` 在中断后从已收字节继续，最终仍校验 MAC/明文 hash。测试用“第一次只返回一半”的 fetch 验证 Range 续传。
- **Web 全文检索（已缓存范围）**：下载并验证文本后建立内存索引（不落盘），路径/标签/正文统一过滤；真实 Chrome E2E 断言正文命中并渲染。
- **中继 TLS**：`--tls-cert/--tls-key` 启用 HTTPS；自签证书集成测试通过。未启用时仍应只监听 loopback 或置于受信反向代理后。
- **限制更新**：Web 全文范围仅限当前标签页已缓存文件（刷新后需重新下载）；中继限速仍为内存令牌桶；元数据日志按设计不回收（没有全设备 ACK 前不做不安全 GC）。

## 14. 服务/CLI 边界修复与查询优化（本轮）

- **虚拟盘句柄语义**：O_RDWR 在首次写入前读取会拿到基础内容（惰性预取）；`unlink` 后 close 不再复活文件名；`rename` 后未提交句柄跟随新名字（含目录子树）；父路径是文件时返回 `ENOTDIR`；创建但未提交的文件在服务视图中立即可见（可 stat/unlink/rename）。
- **目录重命名**：`Vault.renameDirectory` 移动整棵子树（文件路径 + 显式目录记录，目录记录去重），FUSE 与 CLI `sv mv` 均支持。
- **原子替换**：目标存在未解决内容冲突时拒绝覆盖（`CONTENT_CONFLICT`）；解决后按目标文件生成新版本，保留 FileId。
- **CLI**：`sv import` 支持一次多个文件（`--to` 作为前缀）；`sv mv` 覆盖已存在路径时按 POSIX 语义替换（目标获得新版本）；`sv cat` 支持 fileId。
- **性能**：service `stat` 不再为每个属性查询触发全量目录列举；chunk 解密与版本布局加入有界 LRU；verify 的孤儿对象检查改为一次加载映射；短查询回退限制水合数量；新增中文短查询基准。
- **测试**：修复 UUID 断言偶发失败（组内出现 `-4`）；新增服务句柄语义、未提交重命名覆盖、原子替换冲突等用例；当前 66/66。

## 15. 第四轮审计补充（v7）

- 虚拟盘：`..` 的 inode 修正；目录重命名要求目标父目录存在并创建父链；服务端 `--relay` 打通 RemoteOnly 按需下载（真实中继测试）。
- 句柄语义：O_RDWR 首次写前读、unlink 后 close 不复活、rename/目录 rename 跟踪未提交句柄、父路径为文件返回 ENOTDIR；新增 4 个服务测试 + FUSE 覆盖。
- CLI：批量导入、`mv` 覆盖替换、`cat <fileId>`；README/BUGLOG 同步。
- 性能：service stat 不再全量列目录；chunk/layout LRU；verify 孤儿检查一次加载映射；新增中文短查询基准（2 字 36.9 ms / 多词 51.5 ms）。
- 基准（v7 时、无并发干扰）：冷启动 3541 ms、路径 46.1 ms、全文 64.1 ms、标签 4.8 ms、CJK 36.9/51.5 ms、峰值 RSS 968 MiB；全部在预算内。v8 后见 §16。
- 说明：100k 冷启动余量约 1.5 s；RSS 接近 1 GiB，属本机 4 GiB 环境的实测边界，未用无限内存掩盖。

## 16. 列表查询持久化（schema v8）与基准修复

**问题**：100k 元数据全量列表每行都要做窗口（路径胜者）和聚合（chunk 统计），冷启动 3541 ms、峰值 RSS 968 MiB，贴近预算；基准自测还因逐文件刷新共享 chunk 统计出现 O(n²)（20k seed 210 s）。

**改动**：
- `path_winners` 表保存每个 path_key 的胜者；`files.display_path/display_path_key` 缓存文件可见路径。路径操作后增量维护，列表/前缀查询不再做窗口函数。
- `files.current_total_chunks/current_present_chunks/current_pinned_chunks` 缓存当前版本统计；版本切换时一次计算，chunk 状态变化时按 chunk 批量 UPDATE。
- 导入/apply 先插入位置再一次性计算版本统计，避免共享 chunk 触发逐文件刷新；基准脚本同样修正（此前未设置 current_version_id，列表实际是“无版本”状态）。
- VaultDb 增加 prepared statement 缓存；关闭 SQLite mmap（映射页计入 RSS），cache 降到 16 MiB。
- 基准新增 CJK 2 字/多词指标；`scripts/fill-report.mjs` 自动回填本表。

**结果（100k，无并发）**：冷启动 **1791 ms**、路径 84.1 ms、全文 97.4 ms、标签 35 ms、CJK 73.2/93.3 ms、扫描 0.7 ms；峰值 RSS **833 MiB**；导入 6.5 MiB/s（fsync 基线）。DB 431 MiB（trigram 全文索引 + 影子表为主）。

**回归**：`tests/unit/listing-cache.test.ts`（rename/sync/pin/冲突名下的缓存列）；`tests/unit/*` 全绿；真实 FUSE/服务/模型/崩溃/安全/互操作套件不变。
