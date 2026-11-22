# SemanticVault

**一句话定位：本地优先、内容寻址、端到端加密的个人语义数据中枢——文件内容不可变、元数据多端并发合并、冲突永不静默消失。**

> 状态口径：本 README、[docs/REPORT.md](docs/REPORT.md) 与 [docs/KNOWN-LIMITATIONS.md](docs/KNOWN-LIMITATIONS.md) 保持同一口径。只写实际运行过的结果；未运行项标 `NOT_RUN`。性能数字以 [REPORT §5](docs/REPORT.md) 的 100k 基准表为准。

## 目录

- [状态表](#状态表)
- [当前实现范围](#当前实现范围)
- [快速开始](#快速开始)
- [目录结构](#目录结构)
- [测试](#测试)
- [安全要点](#安全要点)
- [已知限制](#已知限制)
- [平台计划（Windows/Android）](docs/platform/windows-android.md)
- [文档索引](#文档索引)

## 状态表

| 组件 | 状态 | 证据 |
| --- | --- | --- |
| 核心模型 / CAS / 加密 / CRDT / SQLite 元数据 | **已实现并测试（Linux）** | `tests/unit/*` 全绿（JS/TS 总计 69 项，见 [REPORT](docs/REPORT.md)） |
| 同步引擎（含断点依赖、pending 重放、游标） | **已实现并测试** | `tests/model-based/*`、`tests/security/*`、`tests/interoperability/*` |
| CLI（`sv`） | **已实现并测试（本机实测）** | `apps/cli/main.ts`，本 README 中命令均已在 Linux 上实跑 |
| 自托管中继（HTTP + SQLite + 密文对象） | **已实现并测试** | `apps/relay-server/*`，`tests/interoperability/http-relay.test.ts` |
| 崩溃/磁盘满恢复 | **已实现并测试** | `tests/crash-consistency/crash.test.ts`（6 类崩溃点 ×2 + 3 次 SIGKILL + ENOSPC，2026-11-22 03:45 全绿） |
| 多设备配对（库 + CLI） | **已实现并测试（库级）**；CLI 四条命令已手工走通，无自动化 CLI 测试 | `core/crypto/pairing.ts`；`tests/unit/crypto.test.ts`；`apps/cli/main.ts` |
| 灾难恢复（恢复套件 + 中继密文） | **已实现并测试（端到端）** | `core/crypto/recovery.ts`；`sv recovery-kit` / `sv recover`；`tests/interoperability/recovery.test.ts` |

| Android（DocumentsProvider / SAF / Keystore） | **未实现（NOT_RUN）** | 仓库无 Android 工程 |
| Web（只读浏览 / OPFS 缓存 / 配对 / 下载校验） | **已实现并测试（headless Chrome E2E，只读）** | `apps/web-app/*`、`core/crdt/projection.ts`、`dist/web/`；`scripts/browser-e2e.mjs` 实测输出 `BROWSER_E2E_OK` |
| POSIX 虚拟盘（FUSE） | **已实现并测试（Linux，真实挂载）**：普通 shell/编辑器式打开、写入、追加、原子替换、rename、rmdir、大文件、截断 | `apps/vault-service/` + `apps/fuse-vfs/`；`tests/interoperability/fuse.test.ts`（需要 `scripts/build-fuse.sh`） |
| Windows（WinFsp 虚拟盘 + 服务 + UI） | **未实现（NOT_RUN）** | 无 Windows 工具链/运行环境；FUSE 适配层是同一 VFS 契约的 POSIX 参考实现 |
| Rust 协议核心（parity crate） | **已实现并通过跨语言向量测试（6/6）**；**不是完整 Rust 核心**（同步/CRDT/SQLite/CLI 仍 TS） | `core-rust/`；`cd core-rust && PATH=$HOME/.cargo/bin:$PATH cargo test --locked` → `6 passed`；[ADR-0001](docs/adr/0001-core-language.md) |
| 跨实现 test vectors | **已实现（冻结向量）** | `fixtures/reference-data/vectors-v1.json`（6 577 B）；`tests/interoperability/vectors.test.ts` 校验 canonical JSON/BLAKE3/AEAD/密钥层级/StorageObjectId/FastCDC/manifest |
| SBOM | **已生成（CycloneDX 1.5）** | `sbom.cdx.json`；`scripts/sbom.mjs` 重新生成；无漏洞扫描/签名 |
| 本地 CI 门禁 / GitHub Actions | **已实现** | `scripts/ci.sh`：typecheck → 全部测试 → vectors 冻结校验 → SBOM → Rust 6 项 → Web 构建；[`.github/workflows/ci.yml`](.github/workflows/ci.yml) 在 Ubuntu 24 + Node 24 + Rust 1.89 运行同一脚本 |

## 当前实现范围

已交付的是**单机可信 Vault + 密文中继 + 多设备互通 + 只读 Web** 的最小闭环（对应任务书 P0 的数据层部分）：

- Vault 创建/解锁/锁定，Argon2id 口令 KDF，密钥层级（Master → Content/Dedup/Op/DeviceWrap）；
- 文件导入、按路径写入、重命名、复制、删除（tombstone）、恢复、版本 DAG 与版本选择；
- FastCDC 内容定义分块、BLAKE3-256 内容哈希、XChaCha20-Poly1305 对象加密、Vault 内去重；
- manifest 的规范 JSON 编码与严格校验（未知字段拒绝、`version_id`/`format_digest` 重算）；
- 标签（Add-Wins OR-Set）、备注（保留历史 + 冲突）、关系、目录记录；
- 路径规则（Windows 可移植性约束）、大小写不敏感唯一性、确定性冲突名；
- HLC 混合逻辑时钟（抗时钟回拨，编码后可按字典序比较）；
- 签名操作信封、每设备 `prev` 哈希链、中继请求签名 + 时间窗 + nonce 防重放；
- SQLite（`node:sqlite`）schema v8、事务化迁移（v6 `files.current_version_id`；v7 trigram 全文索引；v8 `path_winners` 与文件缓存统计列，去掉列表查询的窗口/聚合）、迁移校验和、升级前备份、新版库拒绝打开；
- 同步状态机 `DISCOVER → … → ACK_CURSOR`，依赖缺失进 `pending_ops`、游标仅越过已持久化操作；
- 全文检索（FTS5，白名单文本类型，索引可重建）、结构化过滤；
- 完整性检查（`sv verify`）、GC（宽限期 + 引用/固定保护）、备份与从备份恢复；
- 设备配对：库级 X25519 + 6 位确认码 + 一次性邀请；CLI `sv pair request|grant|accept` 可完成"邀请 → 请求 → 授权 → 加入并首次同步"；
- 灾难恢复：`sv recovery-kit` 导出"口令包裹的主密钥 + 设备公钥信任锚"，`sv recover` 在新设备上重建 Vault 并从中继拉回全部操作与内容；中继用 HMAC 恢复证明登记新设备，只保存 proof 的 BLAKE3 哈希；
- Rust 协议 parity crate（`core-rust/`）：canonical JSON、密钥层级、XChaCha20-Poly1305 对象格式、`StorageObjectId`、FastCDC、manifest 身份，读取同一份冻结向量做跨语言校验；`cargo test` 6 项通过；同步/元数据/CLI 仍由 TypeScript 实现；
- 只读 Web 客户端：配对解锁、元数据同步、路径/标签/已缓存文本全文筛选、按需下载并逐 chunk 校验、OPFS 仅缓存密文与签名信封、Service Worker 仅缓存应用壳、Web Locks 串行化 OPFS 写入；
- 自托管中继：设备认证、撤销、配额、限速、Range 下载与 chunk 内断点续传、可选 TLS、健康检查，无任何云依赖；
- 本地虚拟盘：`apps/vault-service` 提供带令牌的 loopback RPC（范围读、暂存写、句柄截断、原子替换），`apps/fuse-vfs` 是 Rust FUSE 适配层；写入只在 close/flush 时提交为不可变版本，崩溃不会产生半文件；与 Windows WinFsp 计划共用同一契约。

**不在当前实现内**：Windows/Android 端、WASM 构建（Web 端直接打包 JS）、Web 写入、向量检索、chunk 压缩、跨 Vault 去重、S3 适配器、恢复套件的轮换/销毁。完整清单见 [docs/KNOWN-LIMITATIONS.md](docs/KNOWN-LIMITATIONS.md)。

## 快速开始

要求：**Node.js ≥ 24**（使用内置 `node:sqlite` 与 TypeScript 类型剥离执行 `.ts`，无需构建步骤）。依赖已锁在 `package-lock.json`。

```bash
cd semanticvault
npm install          # 仅首次
export SV_PASSPHRASE='correct horse battery staple'   # 或 --passphrase-file / TTY 提示

# 1) 创建并导入
node apps/cli/main.ts init /tmp/sv-demo --device-name cli
node apps/cli/main.ts import /tmp/sv-demo ./README.md --to docs/README.md --tag demo
node apps/cli/main.ts status /tmp/sv-demo
node apps/cli/main.ts ls /tmp/sv-demo
node apps/cli/main.ts search /tmp/sv-demo semantic
node apps/cli/main.ts verify /tmp/sv-demo

# 2) 备份 / 从备份恢复
node apps/cli/main.ts backup /tmp/sv-demo /tmp/sv-backup
node apps/cli/main.ts restore-backup /tmp/sv-backup /tmp/sv-restored

# 3) 启动自托管中继（另开终端）
node apps/relay-server/main.ts --port 8787 --host 127.0.0.1 --data ./relay-data
curl -s http://127.0.0.1:8787/health

# 4) 把本机 Vault 接到中继并同步一次
node apps/cli/main.ts relay attach /tmp/sv-demo --relay http://127.0.0.1:8787
node apps/cli/main.ts sync /tmp/sv-demo
node apps/cli/main.ts relay info /tmp/sv-demo

# 5) 构建只读 Web 客户端，由中继托管（打开 http://127.0.0.1:8787/）
npm run build:web
node apps/relay-server/main.ts --port 8787 --data ./relay-data --web ./dist/web

# 6) 设备配对（CLI 四条命令；无需中继也能完成密钥授予，有中继则自动首次同步）
export SV_PASSPHRASE='correct horse battery staple'
node apps/cli/main.ts device invite /tmp/sv-demo --out /tmp/invite.json --secret /tmp/secret.json
SV_PASSPHRASE=unused node apps/cli/main.ts pair request --invite /tmp/invite.json \
  --state /tmp/joiner-state.json --out /tmp/request.json --device-name phone
# 上一步会打印 6 位确认码；在两端核对一致后再授权：
node apps/cli/main.ts pair grant /tmp/sv-demo --secret /tmp/secret.json \
  --request /tmp/request.json --code <确认码> --out /tmp/grant.json
SV_PASSPHRASE='phone passphrase 123' node apps/cli/main.ts pair accept /tmp/sv-phone \
  --invite /tmp/invite.json --state /tmp/joiner-state.json --grant /tmp/grant.json

# 7) 恢复套件：导出离线保管；灾难时在空目录重建并拉回内容
node apps/cli/main.ts recovery-kit /tmp/sv-demo --out /tmp/kit.json
# 新机器（或旧机器全毁后）：
SV_PASSPHRASE='correct horse battery staple' node apps/cli/main.ts recover /tmp/sv-recovered \
  --kit /tmp/kit.json --relay http://127.0.0.1:8787 --download-all

# 或用 npm scripts（与 package.json 一致）
npm test              # 单测（glob）
npm run test:all      # = bash scripts/ci.sh（typecheck + 全部测试 + 向量 + SBOM + Web 构建）
npm run test:browser  # headless Chrome E2E
npm run relay -- --port 8787 --data ./relay-data --web ./dist/web
npm run sv -- status /tmp/sv-demo
```

> 上述命令在本机（Linux，Node v24.22.3）已逐条实跑：`init` 生成 Vault；`import` 写入 `docs/notes.txt`；`search hello` 命中并返回片段；`verify` 输出 `integrity: OK`；`backup` → `restore-backup` 后 `cat` 内容一致、`verify` 仍为 OK；中继 `/health` 返回 `{"ok":true,...}`；`relay attach` + `sync` 返回 `"ok": true` 并上传 1 个对象/3 条操作；`npm run build:web` 产出 `dist/web/app.js`（191 KiB）；`scripts/browser-e2e.mjs` 在 headless Chrome 中输出 `BROWSER_E2E_OK`。
>
> 配对流程实测：`device invite` → `pair request`（打印确认码）→ `pair grant` → `pair accept` 成功加入，输出 `initial sync: fetched 3, applied 3`；新设备看到 `docs/notes.txt` 状态为 `[remote]`，`cat` 在未下载时按预期报 `REMOTE_ONLY`。
>
> 恢复流程实测（2026-11-22 03:46 CST）：`relay attach`（登记 recovery proof）→ `recovery-kit` 导出 → `recover --download-all` 输出 `recovered vault metadata: 3 ops fetched, 3 applied` / `content downloaded: 1 chunk(s)`；随后 `verify --deep` 为 `integrity: OK`，`cat` 内容与原文一致。
>
> 注意：`pair accept` 的 grant 里带有邀请方的 `relay_url`；若该中继不可达，命令会在**已创建本地 Vault 之后**报 `NETWORK_UNAVAILABLE` 并以退出码 1 结束（见已知限制）。

密码与口令相关说明：CLI 通过 `SV_PASSPHRASE`、`--passphrase-file` 或 TTY 提示读取口令；非交互环境不会阻塞等待输入。Vault 的默认 Argon2id 参数为 **64 MiB / t=3 / p=1**（本机中位解锁耗时约 1.5 s，见 [docs/security/kdf-benchmark.md](docs/security/kdf-benchmark.md)）。

## 目录结构

```text
semanticvault/
  core/
    model/           # 路径规则、HLC、manifest（版本身份）
    crypto/          # hash/AEAD/密钥层级/设备身份/配对
    cas/             # FastCDC、流式分块、加密对象存储
    metadata/        # SQLite schema、迁移、事务、typed repo
    crdt/            # 操作定义与信封、确定性 apply、冲突检测
                     #   projection.ts：无 SQLite 的只读操作投影（Web 使用）
    sync-engine/     # 同步状态机、中继客户端、设备入网签名
    indexer/         # 有界文本提取（白名单）
    vault-api/       # 对外稳定 API（Vault），以及 join/fsutil/mime
    testing/         # 故障注入点（默认完全惰性）
    protocol/        # 指向 packages/protocol 的本地再导出
  core-rust/         # Rust 协议 parity crate（canonical/crypto/chunker/manifest + vectors 测试）
  packages/
    protocol/        # canonical JSON、ID、错误码、请求签名
    testkit/         # 内存中继（含故障注入）、确定性 RNG、临时目录
  apps/
    cli/             # `sv` 命令行
    relay-server/    # 自托管中继（无云依赖；可托管 dist/web）
    web-app/         # 只读 Web：app.ts / opfs.ts / sw.js / index.html / styles.css
    vault-service/   # 本地 Vault RPC 服务（范围读/暂存写/提交，供虚拟盘使用）
    fuse-vfs/        # Rust FUSE 适配层（POSIX 虚拟盘参考实现）
  dist/web/          # `npm run build:web` 产物（app.js 单文件 bundle + 静态壳）
  tests/
    unit/            # 分块、对象、加密、路径/HLC/manifest、协议、Vault
    model-based/     # 3 设备随机离线/并发，对照独立参考模型
    security/        # 恶意中继、重放、配额
    interoperability/# 真实 HTTP 中继上的双设备端到端
    crash-consistency# kill -9 / ENOSPC 注入
    proptest/ cross-platform/ performance/   # 目前为空目录
  docs/              # ADR、协议、安全、运维手册、已知限制
  scripts/           # ci.sh、build-web.mjs、browser-e2e.mjs、bench.ts、gen-vectors.ts、sbom.mjs、crash-child.ts
  fixtures/
    corpora/         # 空目录（未附测试语料）
    reference-data/  # vectors-v1.json（冻结的跨实现测试向量）
  sbom.cdx.json      # CycloneDX 1.5 SBOM（生成物）
```

## 测试

测试脚本已与 `package.json` 对齐（Node 24 的 `node --test` 在本机不接受目录参数，脚本统一用 glob）：

```bash
npm test                 # 单测（node --test tests/unit/*.test.ts）
npm run test:model       # 3 设备模型同步
npm run test:crash       # 崩溃一致性 / 磁盘满
npm run test:security    # 恶意中继 / 重放 / 配额
npm run test:interop     # 真实 HTTP 中继/服务/FUSE + 冻结向量 + 灾难恢复
npm run test:all         # = bash scripts/ci.sh（typecheck + 全部测试 + 向量冻结 + SBOM + Rust + Web 构建）
npm run typecheck
npm run build:web
npm run test:browser     # headless Chrome E2E（需要 google-chrome/chromium）
npm run vectors          # 重新生成并对照 fixtures/reference-data/vectors-v1.json
npm run sbom             # 重新生成 sbom.cdx.json
npm run bench            # 100k 性能基准（约 2–3 分钟；结果写入 docs/performance/）

# Rust 协议 parity crate 的跨语言向量测试（需要把 ~/.cargo/bin 加入 PATH）
cd core-rust && PATH=$HOME/.cargo/bin:$PATH cargo test --locked
```

**2026-11-22 15:20 CST 实测**：`bash scripts/ci.sh` 输出 `CI OK`；JS/TS 共 **69 个用例全部通过**（含真实 FUSE 挂载、服务句柄/远程水合、续传、TLS）；typecheck 退出码 0；Web 构建成功（`dist/web/app.js` 约 191 KiB）；`scripts/browser-e2e.mjs` 输出 **`BROWSER_E2E_OK`**（配对、解锁、元数据同步、搜索、逐 chunk 校验下载、缓存全文、离线重载）；`tests/interoperability/recovery.test.ts` 覆盖"仅中继密文 + 恢复套件"重建；`tests/unit/projection.test.ts` 覆盖 Web 投影与 SQLite 视图一致；`tests/unit/listing-cache.test.ts` 覆盖 v8 缓存列。Rust：`cargo test --locked` → `6 passed`（canonical、BLAKE3、AEAD、密钥层级、StorageObjectId、FastCDC、manifest）。

> 性能（100k 元数据，本机 4 vCPU）：冷启动 **1791 ms**、路径 84.1 ms、全文 97.4 ms、标签 35 ms、中文 73.2/93.3 ms、峰值 RSS **833 MiB**，全部在预算内；明细与限制见 [REPORT §5/§16](docs/REPORT.md) 与 `docs/performance/bench-100k.json`。

## 安全要点

- **端到端加密**：chunk 以 XChaCha20-Poly1305 加密，AAD 绑定 `vaultId` 与 `StorageObjectId`；操作载荷另用 `opKey` 加密，AAD 绑定 `vaultId/deviceId/seq/opId`。中继只保存密文与路由元数据。
- **密钥层级**：口令 → Argon2id → KEK → 包裹随机 MasterKey → HKDF 派生四个独立子密钥。`ContentKey` 与 `DedupKey` 分离，中继无法对猜测内容计算 `StorageObjectId`。
- **不可信输入**：所有 manifest、操作信封、中继响应都经过严格 schema 校验（未知字段拒绝），签名、哈希、MAC 全部复验后才写入本地可信存储。
- **无静默覆盖**：内容冲突保留双方版本；路径冲突显式记录并可自动收敛为确定性冲突名；删除与后续修改并发时保留内容并生成 `delete_modify` 冲突。
- **中继可作恶**：重排/重放/篡改会被签名链、`prev` 哈希、payload 哈希、MAC 与 nonce 缓存发现；但中继**可以拒绝服务、隐藏操作、做流量分析**，这些是残余风险。
- **撤销不是前向安全**：已拿到 Vault 密钥的设备即使被撤销，仍可能保留已下载的明文；撤销只阻止其新操作被中继接受。见 [docs/security/threat-model.md](docs/security/threat-model.md)。
- **Web 端只读**：只在内存中持有 MasterKey 与设备私钥；勾选"在本设备记住解锁"会把 `masterKey`/`privateKey` 以 hex 写入 `localStorage`（同源 XSS 可读），这是**高风险选项**，默认关闭。OPFS 只存签名信封与密文对象，但中继不可达时刷新页面只能加载应用壳（信封缓存尚未在启动时重放）。

**中继可见的元数据**（必须如实告知用户）：VaultId、DeviceId、设备显示名、公钥、操作条数与大小、时间戳、对象个数与字节数、访问频率/顺序、客户端 IP（HTTP 层）、配额与撤销状态。中继**看不到**文件路径、文件名、标签、备注、内容与内容类型。

## 已知限制

完整、带状态标记的清单见 [docs/KNOWN-LIMITATIONS.md](docs/KNOWN-LIMITATIONS.md)。最需要先知道的几条：

- **完整 Rust 核心未完成**：可运行闭环是 TypeScript 单源核心；`core-rust/` 只是格式层 parity crate（`cargo test` 6 项通过，但不含同步/CRDT/SQLite/CLI/原生壳）；见 [ADR-0001](docs/adr/0001-core-language.md)；
- Windows / Android 端 **NOT_RUN**；Web 端已实现但**只读**（不能导入/写入/删除），且只在 headless Chromium 跑过；
- 恢复套件可用，但**没有轮换/销毁/多份策略**；kit 含口令包裹的 MasterKey，弱口令 + kit 泄露 = 可离线破解并登记新设备；已撤销设备不会因恢复而自动恢复；
- 不保留 mtime/权限/ACL/稀疏文件；符号链接不同步；硬链接按独立文件处理；
- Web 搜索覆盖路径、标签与**当前标签页已缓存**的正文；刷新后需重新下载才恢复正文索引；
- 无 chunk 压缩（P0 明确禁用）；无向量检索/S3 适配器；Windows/Android 端未实现；
- 中文等 CJK 文本使用 FTS5 `trigram` 分词：3 字及以上可任意子串匹配，1–2 字短查询走 `search_docs` 的受限 LIKE 回退（大库上较慢）；仍没有词典级分词，`sv reindex` 可重建索引；
- 日志脱敏工具（`pathPseudonym`、`blindIndex`）已实现但尚未系统性接入 CLI/中继访问日志；
- Web 端 100k 文件的投影未做基准（NOT_RUN），预期受浏览器内存限制；恢复套件/中继恢复端点没有独立安全评审；
- 中继限速是**进程内存令牌桶**，重启清零；中继支持可选 TLS，但没有对象 GC API 与完整指标端点。

## 文档索引

| 文档 | 内容 |
| --- | --- |
| [docs/adr/0001-core-language.md](docs/adr/0001-core-language.md) | 为什么用 TypeScript 核心、后果、迁移/回滚 |
| [docs/adr/0002-canonical-json.md](docs/adr/0002-canonical-json.md) | 为什么用严格 canonical JSON 而非 CBOR |
| [docs/adr/0003-storage-encryption.md](docs/adr/0003-storage-encryption.md) | 对象格式、AAD、StorageObjectId、去重与泄露面 |
| [docs/adr/0004-sqlite-schema-and-migrations.md](docs/adr/0004-sqlite-schema-and-migrations.md) | 迁移策略、备份、校验和、拒绝新版库 |
| [docs/protocol/format.md](docs/protocol/format.md) | 规范级格式：ID、canonical JSON、manifest、分块、信封、错误码 |
| [docs/protocol/capability-matrix.md](docs/protocol/capability-matrix.md) | 路径规则与平台能力矩阵（含 NOT_RUN 项） |
| [docs/protocol/schema.md](docs/protocol/schema.md) | 逐表写入者/事务边界/恢复方式/不变量 |
| [docs/security/threat-model.md](docs/security/threat-model.md) | 威胁模型与残余风险 |
| [docs/security/kdf-benchmark.md](docs/security/kdf-benchmark.md) | Argon2id 本机实测与默认参数依据 |
| [docs/runbooks/relay.md](docs/runbooks/relay.md) | 自托管中继运维手册 |
| [docs/runbooks/recovery.md](docs/runbooks/recovery.md) | 备份恢复与损坏诊断演练 |
| [docs/REPORT.md](docs/REPORT.md) | 实施报告：交付概览、实际测试输出、实机记录、NOT_RUN 清单 |
| [BUGLOG.md](BUGLOG.md) | 开发期已修复问题的症状/根因/回归 |
| [docs/KNOWN-LIMITATIONS.md](docs/KNOWN-LIMITATIONS.md) | 诚实的能力边界与未实现项 |

## 上传到 GitHub

本仓库默认分支为 `main`，已包含 `.gitignore`、`LICENSE`、GitHub Actions 与 SBOM。直接推送即可：

```bash
git remote add origin git@github.com:<your-account>/semanticvault.git
git push -u origin main
```

如果使用 GitHub 网页上传，请使用打包好的源码树（不含 `node_modules`、`dist`、`apps/fuse-vfs/target`），或直接推送本仓库的 git bundle。

## 开发、CI 与贡献

- 依赖与工具链：Node.js 24+、Rust 1.89+（`rust-toolchain.toml`）；`npm ci` 后可用 `npm run test:all`。
- 托管 CI：[`.github/workflows/ci.yml`](.github/workflows/ci.yml)（Ubuntu 24 + Node 24 + Rust 1.89）。FUSE 挂载用例在没有 `/dev/fuse`/`fusermount` 的机器上自动跳过。
- 贡献指南见 [CONTRIBUTING.md](CONTRIBUTING.md)，安全问题见 [SECURITY.md](SECURITY.md)；未执行的能力边界见 [KNOWN-LIMITATIONS](docs/KNOWN-LIMITATIONS.md)。

## 许可证

MIT，见 [LICENSE](LICENSE)。`core-rust/Cargo.toml` 同步声明 `license = "MIT"`。