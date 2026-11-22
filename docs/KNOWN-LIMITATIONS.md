# 已知限制（Known Limitations）

> 本清单是**能力边界**，不是待办清单的装饰。每条都标注状态：`已实现未实测` / `未实现（NOT_RUN）` / `已知缺陷`。
> 若某能力不在此文也不在 README 状态表中，默认视为**未实现**。
>
> 最后核对：2026-11-22 03:35 CST（代码状态见仓库文件；无 git 历史）。

## 目录

- [A. 平台与端](#a-平台与端)
- [B. 核心与协议](#b-核心与协议)
- [C. 运维与安全](#c-运维与安全)
- [D. 测试与工程](#d-测试与工程)
- [E. 口径与文档](#e-口径与文档)

## A. 平台与端

| # | 限制 | 状态 | 说明 |
| --- | --- | --- | --- |
| A1 | 完整 Rust 核心 | **未完成** | 可运行闭环是 TypeScript 单源核心；`core-rust/` 只是格式层 parity crate（canonical/crypto/chunker/manifest），不含同步、SQLite 元数据、索引、VFS。见 [ADR-0001](adr/0001-core-language.md) |
| A1a | Rust crate 构建与向量测试 | **已通过（6/6）** | `cd core-rust && PATH=$HOME/.cargo/bin:$PATH cargo test --locked` → `6 passed`（canonical/BLAKE3/AEAD/密钥层级+StorageObjectId/FastCDC/manifest）。`scripts/ci.sh` **不包含** cargo 步骤，需手动跑 |
| A1b | 许可证 | **未声明** | 仓库没有 LICENSE 文件；`core-rust/Cargo.toml` 的许可证字段已移除，避免在缺少许可证文本时作出声明。版权方确认前默认保留所有权利 |
| A2 | Windows（WinFsp 虚拟盘 + 服务 + UI） | **未实现（NOT_RUN）** | `apps/` 无 Windows 代码；需要 WinFsp、长路径、大小写、Office 保存模式等，见 [能力矩阵 §5](protocol/capability-matrix.md#5-windowsnot_run需要什么) |
| A3 | Android（DocumentsProvider / SAF / Keystore） | **未实现（NOT_RUN）** | 无 Android 工程；见 [能力矩阵 §6](protocol/capability-matrix.md#6-androidnot_run需要什么) |
| A4 | Web 端 | **已实现（只读，含已缓存文本全文检索），仅 headless Chromium 实测** | `apps/web-app/*` + `core/crdt/projection.ts` + `dist/web/`；`scripts/browser-e2e.mjs` 输出 `BROWSER_E2E_OK`。限制见 [B24–B32](#b-核心与协议) |
| A4a | Web 写入 / 导入 / 删除 / 冲突解决 | **未实现（NOT_RUN）** | P0 Web 只读；UI 没有创建/上传/重命名/删除/解决冲突入口 |
| A4b | Web 浏览器矩阵 | **仅 Chromium headless** | 未在 Firefox/Safari/真实 GUI Chrome 上测试；OPFS 在这些浏览器上的行为未验证 |
| A4c | Web WASM | **未实现（改用 JS bundle）** | `npm run build:web` 用 esbuild 打成单个 ES module（188.0 KiB），没有 `wasm32` 构建 |
| A5 | FUSE / POSIX VFS | **已实现并测试（Linux）** | `apps/vault-service/` + `apps/fuse-vfs/`（Rust，fuser）；`tests/interoperability/fuse.test.ts` 真实挂载覆盖编辑器式保存/原子替换/大文件/截断。Windows WinFsp 仍未实现 |
| A6 | macOS | **未实现（NOT_RUN）** | 无任何 macOS 代码 |
| A7 | Windows/Android 与 Web 的三端互操作 | **未实现（NOT_RUN）** | 目前只有 Node 进程之间、以及 Node↔浏览器（只读）的互操作；没有 Windows/Android 客户端 |
| A7a | Rust↔JS 跨语言互操作 | **部分（仅向量）** | `core-rust/tests/vectors.rs` 读取同一份冻结向量并通过 6 项；但没有"TS 写 → Rust 读 Vault 目录"的端到端测试 |
| A8 | 移动端后台同步 / Doze / WorkManager | **未实现（NOT_RUN）** | 无 Android 端 |
| A9 | 浏览器多标签协调（Web Locks/BroadcastChannel） | **已实现基础协调，未做自动化一致性测试** | `apps/web-app/opfs.ts` 用 Web Locks 串行化 OPFS 写；`app.ts` 用 BroadcastChannel 提示其他标签；没有专门的并发/冲突测试 |

## B. 核心与协议

| # | 限制 | 状态 | 说明 |
| --- | --- | --- | --- |
| B1 | chunk 内断点续传 | **已实现（客户端）** | `HttpRelayClient.getObject` 先 HEAD 取长度，失败后用 `Range: bytes=<received>-` 续传并校验完整对象；测试覆盖人为截断后的续传 |
| B2 | chunk 压缩 | **未实现（P0 明确禁用）** | `stored_size == plain_size + 41` 是硬校验；加压缩需新格式版本与协议评审 |
| B3 | 跨 Vault 去重 | **不支持（设计选择）** | 不同 Vault 的 `DedupKey` 不同，`StorageObjectId` 不同；避免内容存在性 oracle |
| B4 | 隐藏文件大小/访问模式 | **未实现** | 对象大小 = 明文 + 41；中继可见 |
| B5 | 向量检索 / embedding / 语义搜索 | **未实现（NOT_RUN）** | 只有 FTS5 + 结构化过滤 |
| B6 | CJK 分词 | **已改为 trigram，仍有边界** | v7 起 `search_index` 使用 FTS5 `trigram`：3 字及以上 CJK/英文可任意子串匹配；1–2 字短查询回退到 `search_docs` 的 LIKE 扫描（大库较慢）。仍无词典分词；旧库升级后需 `sv reindex` 重建 |
| B7 | 全文索引字段 | **受限** | 只索引 `path`、`name`、`body`（白名单文本，≤256 KiB）；标签/备注/关系不进入 FTS，只能通过结构化过滤或 `stat` 查看 |
| B8 | `modifiedAfter`/`modifiedBefore` 语义 | **已知缺陷** | `search` 用 `files.created_hlc` 的 wall time 过滤（文件创建时间），不是最后修改时间；因为 schema 没有 mtime/最后修改列 |
| B9 | mtime / atime | **不保留** | 导入不读、写入不存；`versions` 只有 HLC 创建时间 |
| B10 | 权限 / ACL / xattr / 文件模式 | **不保留** | 导入只读内容字节 |
| B11 | 稀疏文件 | **不支持** | 内容寻址按块物化，空洞语义丢失 |
| B12 | 符号链接 | **拒绝** | `importFile` 对 symlink 抛 `UNSUPPORTED_OPERATION`；`importDirectory` 跳过并计数 |
| B13 | 硬链接 | **按独立文件处理** | 不检测 inode 共享；同一内容靠 chunk 去重，不是硬链接语义 |
| B14 | 文件锁 / 字节范围锁 / oplock | **未实现** | 核心无锁语义；Windows 适配层若实现需自行映射 |
| B15 | 仅大小写重命名 | **no-op** | `rename` 在 `pathKey(from) == pathKey(to)` 时直接返回，不会改变显示大小写 |
| B16 | 隐藏文件导入 | **跳过** | `importDirectory` 跳过以 `.` 开头的条目（`.gitignore` 例外），且不提供开关 |
| B17 | 删除目录 | **未实现** | `directory.remove` 操作类型存在，但 CLI 没有 `rmdir`，`Vault` 没有公开方法 |
| B18 | 恢复历史版本为当前版本 | **部分实现** | 有 `version.select` 操作与冲突解决路径；CLI 没有 `sv versions --select`/`sv restore-version` 命令 |
| B19 | 版本 GC / 保留策略 | **未实现** | `metadata_ops`、`file_versions`、`tombstones` 永不清理；只有对象级 GC（`sv gc`） |
| B20 | 大文件读取上限 | **512 MiB** | `readFile` 超过 512 MiB 抛 `UNSUPPORTED_OPERATION` 并提示用 `readStream`；CLI `cat` 走 `readPath`→`readFile`，因此 >512 MiB 无法 `cat`（`put`/`import` 是流式，可以写入） |
| B21 | 单 chunk > 8 MiB | **配置冲突** | chunker 允许 `max ≤ 64 MiB`，但对象/中继上限 8 MiB；若把 `max` 配到 >8 MiB，导入会在上传/落盘阶段失败。默认 4 MiB 不受影响 |
| B22 | 内容身份包含 `created_by` | **格式行为** | 同一内容由不同设备写入得到不同 `VersionId`（chunk 去重仍有效）。见 [format.md §4.3](protocol/format.md#43-version_id) |
| B23 | 操作种类固定 17 种 | **扩展需双端升级** | 无能力协商；旧端遇到未知 `kind` 直接拒绝 |
| B24 | Web 离线重载 | **受限** | OPFS 存了签名信封与密文对象，但启动时不重放信封（`loadEnvelopes` 未被调用）；刷新后若中继不可达，只能加载应用壳，已下载对象无法在没有投影的情况下使用 |
| B25 | Web 搜索语义 | **受限/文案不符** | 只做路径与标签的子串匹配；不搜正文、不搜备注。`index.html` 的占位符写着"搜索路径 / 标签 / 备注"，与实现不符 |
| B26 | Web 记住解锁 | **高风险选项** | 勾选后把 `masterKey` 与设备私钥以 hex 写入 `localStorage`（`sv-session`）；同源 XSS/共用设备可直接读取。默认关闭 |
| B27 | Web 设备信任范围 | **受限** | 投影只预置"邀请方 + 自己"的公钥；其他设备的操作依赖 `device.add` 先到达，否则一直 `deferred`（多设备链式入网时可能长期看不到） |
| B28 | Web 投影一致性测试 | **缺失** | `core/crdt/projection.ts` 注释引用 `tests/unit/projection.test.ts`，但该文件不存在；目前只有浏览器 E2E 间接覆盖 |
| B29 | Web 配对方式 | **手工 JSON 传递** | 需要把 invite/request/grant 三个 JSON 在设备间复制；没有二维码/局域网自动发现 |
| B30 | Web 缓存驱逐 | **未处理** | 没有配额管理/清理入口；OPFS 满时写入失败只被 `.catch` 吞掉（缓存写失败不阻断下载） |
| B31 | Web 下载内存 | **整文件入内存** | `downloadFile` 把所有 chunk 拼成一个 `Uint8Array`；大文件会受浏览器内存限制，没有流式保存 |
| B32 | Web 100k 投影 | **未基准（NOT_RUN）** | 投影是全量内存 Map；100k 文件/大量操作的浏览器内存与耗时未测，预期需要分页/增量投影 |

## C. 运维与安全

| # | 限制 | 状态 | 说明 |
| --- | --- | --- | --- |
| C1 | 恢复套件（recovery kit） | **已实现并端到端测试** | `sv recovery-kit` / `sv recover`；`tests/interoperability/recovery.test.ts`。限制：kit 是单点信任锚，没有轮换/销毁/多份策略，`recovery_hash` 为空的老 Vault 无法恢复 |
| C2 | CLI 多设备 join | **已实现，未端到端自动化测试** | `sv device invite` + `sv pair request|grant|accept`；本机手工实测成功（加入后 `initial sync: fetched 3, applied 3`），但无自动化用例 |
| C3 | 中继恢复后的自动重传 | **未实现** | 客户端把操作标记 `uploaded=1` 后不再重传；中继回滚/换新中继会造成静默分歧。没有 `--reupload` 或 head 对比命令 |
| C4 | 中继 TLS | **已实现（可选）** | `--tls-cert/--tls-key` 启用 HTTPS；未配置时应只监听 loopback 或置于受信反向代理后 |
| C5 | 中继配额/限速配置 | **仅代码** | `main.ts` 没有配额参数；改默认值必须改代码或用 `RelayServer({limits})` |
| C6 | 中继指标 / Prometheus | **未实现** | 只有 `/health` 与 `/v1/diagnostics`（Vault 数） |
| C7 | 中继对象删除/GC API | **未实现** | 只能停服手工删；无"删除证明" |
| C8 | 中继 schema 迁移 | **未实现** | `CREATE TABLE IF NOT EXISTS`，加列需手工脚本；无版本表 |
| C9 | 中继 CORS | **默认宽松** | 未配置 `allowedOrigins` 时反射任意 Origin（无 credentials）；生产应按来源收紧 |
| C10 | 设备名明文 | **设计现状** | 中继存 `device.name` 明文；不要在设备名放敏感信息 |
| C11 | 任一设备可撤销其他设备 | **已知风险** | 无管理员层级；被攻陷设备可 DoS 其他设备 |
| C12 | 对已持有密钥设备的撤销 | **无前向保密** | 无法密码学撤销；只能新建 Vault/迁移。见 [威胁模型 §4](security/threat-model.md#4-撤销明确不提供前向保密) |
| C13 | 日志脱敏未接入 | **已知缺口** | `pathPseudonym`/`blindIndex` 已实现但只用于测试；CLI 错误消息可能含明文路径 |
| C14 | 本地数据库明文 | **设计现状** | 路径/标签/备注在 SQLite 明文；依赖磁盘加密与 OS 权限 |
| C15 | 备份未加密 | **设计现状** | `metadata.sqlite` 含明文元数据；备份目录必须受控 |
| C16 | 口令策略 | **未实现** | 只校验长度 8–4096；无强度评估、无失败锁定 |
| C17 | 密钥零化 / 常数时间 | **受限** | JS 无法保证；`lock()` 只做 `fill(0)`。见 ADR-0001 |
| C18 | 崩溃窗口：file 无版本 | **已修复** | `importFile`/`writeFileAtPath` 现把 `file.create` + `version.put`（+标签）放在同一个 `VaultDb.tx()`；`import.after-create` 崩溃点已由 `tests/crash-consistency/crash.test.ts` 覆盖，重启后不会留下空文件行 |
| C19 | `gc` 宽限期 | **需人工** | 默认 24h；不会自动运行；无后台维护任务 |
| C20 | 对象/数据库一致性自检 | **仅手动** | 只有 `sv verify`；没有启动时自检、没有后台巡检 |
| C21 | `pair accept` 的部分成功 | **已知缺陷** | grant 带 `relay_url` 且中继不可达时，会先创建本地 Vault，然后报 `NETWORK_UNAVAILABLE` 并以退出码 1 结束；重试同一目录会 `ALREADY_EXISTS`，需换目录或手工继续 |
| C22 | 配对邀请的一次性 | **仅库级** | `pairing_invites` 表无写入者；CLI 靠文件传递，邀请过期仍可能被重复 `grant`（`completePairing` 只校验 TTL 与确认码） |
| C23 | 恢复套件的生命周期 | **未实现** | 没有轮换、销毁、多份保管、使用告警；kit + 口令泄露 = 可登记新设备（见威胁模型 T14/R13） |
| C24 | 中继恢复端点无请求签名 | **设计现状** | `POST /v1/vaults/:id/recover` 以 proof 为凭据，不要求设备签名；proof 在明文 HTTP 上可被截获重放，生产必须启用 TLS |
| C25 | 中继限速状态 | **内存态** | 令牌桶在进程内存，重启清零；多进程/多实例之间不共享 |
| C26 | 中继 schema 变更 | **仅 `ensureColumn`** | `recovery_hash` 通过 `ALTER TABLE` 自动补列；没有版本表/迁移序列，复杂变更需人工脚本 |

## D. 测试与工程

| # | 限制 | 状态 | 说明 |
| --- | --- | --- | --- |
| D1 | `npm test` / `npm run test:model` | **可用** | `package.json` 已改为 glob；`test:crash`/`test:security`/`test:interop` 同样可用 |
| D2 | `npm run test:all` | **可用** | 现在执行 `bash scripts/ci.sh`（typecheck + 48 用例 + 向量冻结 + SBOM + Web 构建） |
| D3 | `npm run build:web` | **可用** | 已实测产出 `dist/web/app.js` 188.0 KiB；`npm run test:all` 现在执行 `bash scripts/ci.sh` |
| D4 | 属性测试目录 | **空** | `tests/proptest/` 为空；路径属性测试实际在 `tests/unit/model.test.ts` |
| D5 | 跨平台测试目录 | **空** | `tests/cross-platform/` 为空；无 Windows/Android/Web 夹具 |
| D6 | 性能测试目录 | **空；但有 bench 脚本与结果文件** | `tests/performance/` 为空；`scripts/bench.ts` 可跑 100k 元数据，`docs/performance/bench-100k.json` 已生成；**本文未运行**，`docs/REPORT.md §5` 的 `PERF_TABLE` 仍为占位符，不得引用未回填数字 |
| D7 | 100k 文件 / 1TB 目标 | **部分验证/不可引用** | `docs/performance/bench-100k.json` 存在，但 REPORT §5 表格未回填；本文不引用具体数字。1TB 逻辑数据、Web 100k 投影均 NOT_RUN |
| D8 | 迁移校验和/新版库拒绝 | **无专门测试** | 逻辑存在，但没有"改 SQL 校验和 → 拒绝打开"的用例 |
| D9 | fuzz | **未实现** | 无 manifest/网络/解析器 fuzz 语料 |
| D10 | SBOM / 依赖扫描 / 签名发布 | **部分实现** | `sbom.cdx.json`（CycloneDX 1.5）已生成；无漏洞扫描、无发布签名、无真实 CI 流水线 |
| D11 | git 历史 | **不存在** | 仓库无 `.git`；[BUGLOG](../BUGLOG.md) 的根因是按代码与测试还原的 |
| D12 | 许可证 | **缺失** | 没有 LICENSE 文件；默认保留所有权利 |
| D13 | 调试输出残留 | **已知瑕疵** | `tests/model-based/random-sync.test.ts` 在成功路径也向 stderr 打 `DEBUG clusterDevices=...`；不影响断言，但污染输出 |
| D14 | 未使用的 schema 表 | **当前无写入者** | `sync_jobs`、`pairing_invites` 只有建表，没有写入路径 |
| D15 | 未使用的 helper | **已知瑕疵** | `Repo.pinnedFileIds()` 把 `version_id` 当 `file_id` 返回且无人调用；不要使用 |
| D16 | 覆盖率 | **未测量** | 无覆盖率工具/阈值；任务书的 ≥90% 门禁未验证 |
| D17 | 三端协议 vectors 一致性 | **仅单实现自校验** | `fixtures/reference-data/vectors-v1.json` + `tests/interoperability/vectors.test.ts` 冻结了本实现的输出；没有第二语言/Rust/WASM 对照（见 ADR-0001 迁移计划） |
| D18 | CI 未接入托管平台 | **仅本地脚本** | `scripts/ci.sh` 与 `npm run test:all` 可本地跑通；没有 GitHub Actions/其他托管 CI 配置 |
| D19 | Rust crate 未进 CI | **缺口** | `scripts/ci.sh` 不跑 `cargo test`；目前需手动 `cd core-rust && cargo test --locked`（已实测 6/6 通过） |

## E. 口径与文档

| # | 限制 | 说明 |
| --- | --- | --- |
| E1 | `docs/REPORT.md` 性能表未回填 | REPORT 已存在（162 行），但 §5 的 `<!-- PERF_TABLE -->` 仍是占位符；README 与本清单不得引用未回填的性能数字 |
| E2 | "已同步"语义 | 只有 `SyncEngine` 返回 `ok:true` 且游标推进后才算中继确认；UI 尚未实现，不存在"所有选中设备已确认"的聚合视图 |
| E3 | 设备显示名 | 中继可见；不要在名字里放敏感信息 |
| E4 | 性能数字 | 仓库只有 KDF 实测；其它性能一律未测，不得引用他机数字 |
| E5 | 本机环境 | 4 vCPU / 3.6 GiB；大规模行为未验证 |

## 修复优先级建议

1. **B8 / C24 / C25**：搜索时间语义、恢复端点必须 TLS、限速状态不持久；
2. **C1 / C23 / C24 / C3**：恢复可用但生命周期与安全边界（轮换、TLS、重传）仍需补齐；
3. **B6 / B7**：中文检索体验；
4. **A2 / A3 / A4a–A4c**：Windows/Android 端与 Web 写入，工作量最大；
5. **C13 / C16 / D10**：安全工程化；
6. 其余按路线图（压缩、向量、S3、Windows/Android 适配）在 P1/P2 评估。