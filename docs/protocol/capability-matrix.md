# 路径规则与平台能力矩阵

> 本文回答两个问题：**哪些路径/文件语义是所有平台共同支持的**，以及**每个平台当前到底做到哪一步**。
> 状态标记：`已实现并测试` / `已实现未实测` / `未实现（NOT_RUN）`。核心规则以 `core/model/path.ts` 与 `tests/unit/model.test.ts` 为准。

## 目录

- [1. 设计原则](#1-设计原则)
- [2. 核心路径规则（所有平台一致）](#2-核心路径规则所有平台一致)
- [3. 能力矩阵](#3-能力矩阵)
- [4. 错误码对照](#4-错误码对照)
- [5. Windows（NOT_RUN）需要什么](#5-windowsnot_run需要什么)
- [6. Android（NOT_RUN）需要什么](#6-androidnot_run需要什么)
- [7. Web（已实现只读）](#7-web已实现只读chromium-实测)
- [8. Linux CLI（本机实测）](#8-linux-cli本机实测)

## 1. 设计原则

**Vault 必须可移植**：一个在 Linux 上能创建的路径，不能到了 Windows 客户端就变成"无法表示"。因此规则在**写入时**统一收紧——Windows 不能表示的路径在所有平台都被拒绝，而不是"Linux 先收下，Windows 再报错"。代价是 Linux 用户不能用 `aux` 作为文件名；收益是跨端不会出现"看不见但存在"的条目。

推论：

- 路径规则是**格式的一部分**，不是 UI 校验；`validateOpData` 对每个进入操作的路径调用 `normalizeVaultPath`，恶意设备也无法注入非法路径；
- 大小写不敏感唯一性在**核心**实现（`pathKey`），不依赖文件系统；
- Unicode 统一 NFC，显示保留原始拼写（`path`），比较使用 `path_key`。

## 2. 核心路径规则（所有平台一致）

### 2.1 接受

| 情形 | 例 | 说明 |
| --- | --- | --- |
| 相对路径、`/` 分隔 | `docs/report 2026.pdf` | 不允许前导 `/` |
| 空格、路径中的点 | `a.b.c`、`my file.txt` | 末尾点/空格除外 |
| Unicode（NFC 化） | `图片/旅行 🏔️/说明.md` | 组合字符会规范化为 NFC |
| emoji / 非 BMP | `🏔️` | UTF-8 计 4 字节 |
| 大小写混用 | `Docs/Readme.MD` | 存储原拼写，唯一性大小写不敏感 |
| 目录层级 | `a/b/c.txt` | 无深度上限，仅受总字节限制 |

### 2.2 拒绝（`UNSUPPORTED_OPERATION`，`details.reason` 给出机器可读原因）

| reason | 规则 | 例 |
| --- | --- | --- |
| `empty` | 空串；或整体以 `/` 结尾（产生空末段） | `""`、`a/b/` |
| `absolute` | 以 `/` 开头 | `/etc/passwd` |
| `backslash` | 含 `\`（反斜杠不是 Vault 分隔符） | `a\b` |
| `drive-letter` | 以 `X:` 开头 | `C:/x` |
| `control-or-reserved-char` | 含 `< > : " \| ? *` 或 `U+0000–U+001F`、`U+007F` | `a/b:`、`x\u0000y`、`x/y?` |
| `reserved-name` | `CON PRN AUX NUL COM1–COM9 LPT1–LPT9`，可带扩展名，大小写不敏感 | `con`、`CON.txt`、`LPT9.log` |
| `trailing-dot-or-space` | 任一段以 `.` 或空格结尾 | `trail.`、`trai. ` |
| `dot-segment` | 任一段为 `.` 或 `..`，或出现空段（`a//b`） | `../x`、`a/./b` |
| `component-too-long` | 单段 UTF-8 > **255 字节** | 256 个 `a` |
| `path-too-long` | 整条路径 UTF-8 > **4096 字节** | 两个 3000 字节段 |
| `not-unicode` | 含孤立代理项 | `"\ud800"` |
| `symlink` | 预留：符号链接不参与同步（当前导入路径直接拒绝，未在此函数抛出） | — |

### 2.3 大小写与冲突名

```text
pathKey(path) = NFC(path).toLowerCase()        // 不是 locale 相关的大小写折叠
conflictPath(path, deviceId, attempt=0):
    "<stem> (conflict <shortId(deviceId)>[-<attempt+1>])<ext>"
```

- `pathKey` 用 JavaScript 默认 `toLowerCase()`（Unicode 简单大小写映射），**不是**土耳其语等 locale 规则；跨实现必须一致；
- `shortId` = 去掉 `dev_` 前缀后的前 8 个 hex；
- 冲突名是**确定性**的，任何设备对同一 `(path, deviceId, attempt)` 生成相同名字；
- 路径冲突时若 `autoRename=false` 抛 `NAME_CONFLICT`；`true` 则生成冲突名并继续，同时记录 `path` 冲突（可被自动收敛关闭）。

## 3. 能力矩阵

图例：✅ 已实现并测试；⚠️ 已实现未实测；❌ NOT_RUN；— 不适用（该端只读或没有该能力）。
**Web 列是只读浏览器**：不做导入/写入，因此写入类能力标 `—`；读取/显示类能力由 `core/crdt/projection.ts` 复用核心路径规则。

| 能力 | 核心语义 | Linux CLI（本机） | Web（Chromium E2E） | Windows | Android |
| --- | --- | --- | --- | --- | --- |
| 路径长度 | ≤4096 UTF-8 字节 | ✅ | ✅（显示/匹配） | ❌ 需长路径支持 | ❌ |
| 单段长度 | ≤255 UTF-8 字节 | ✅ | ✅（显示/匹配） | ❌ | ❌ |
| Unicode 规范化 | 写入即 NFC | ✅ | ✅（读取核心规则） | ❌ | ❌ |
| 非 BMP（emoji） | 允许（≤255 字节内） | ✅ | ✅ | ❌ | ❌ |
| 大小写不敏感唯一 | `pathKey` | ✅ | ✅（投影层） | ❌ | ❌ |
| 保留显示拼写 | `path_ops.path` | ✅ | ✅ | ❌ | ❌ |
| Windows 保留名 | 全平台拒绝 | ✅ | ✅（不会显示非法名） | ❌ | ❌ |
| ADS（`file:stream`） | 拒绝（`:` 非法） | ✅ | —（没有文件系统接口） | ❌ | ❌ |
| 末尾点/空格 | 全平台拒绝 | ✅ | ✅ | ❌ | ❌ |
| 稀疏文件 | 不支持 | ❌ 语义丢失 | — | ❌ | ❌ |
| mtime / atime | **不保留** | ❌ | ❌（无修改时间列） | ❌ | ❌ |
| 权限 / ACL / xattr | **不保留** | ❌ | — | ❌ | ❌ |
| 符号链接 | 拒绝导入/跳过 | ✅ | — | ❌ | ❌ |
| 硬链接 | 视为独立文件 | ⚠️ 未专门测试 | — | ❌ | ❌ |
| 原子替换（temp+rename） | 适配层保证 | ⚠️ 无 VFS 层 | — | ❌ 必须实现 | ❌ |
| 文件锁 / 字节范围锁 | 未实现 | ❌ | — | ❌ | ❌ |
| 目录枚举 | `listDirectory` / 投影 | ✅ | ✅（列表 + 筛选） | ❌ | ❌ |
| 仅大小写重命名 | 同键 no-op | ⚠️ | — | ❌ | ❌ |
| 大文件流式 | 1 MiB 读块 | ✅（`put`/`import`） | ❌ 整文件入内存（`downloadFile`） | ❌ | ❌ |
| 随机写 / 部分写 | 不支持 | ❌ | — | ❌ | ❌ |
| OPFS 缓存 | 只存密文 + 信封 | — | ✅ | — | — |
| Service Worker 离线壳 | 只缓存壳 | — | ✅ | — | — |
| 多标签 OPFS 写串行化 | Web Locks | — | ✅（代码存在；未专门并发测试） | — | — |

## 4. 错误码对照

| 情形 | 错误码 | 备注 |
| --- | --- | --- |
| 路径违反 §2.2 任一规则 | `UNSUPPORTED_OPERATION` | `details.reason` + `details.component` |
| 目标路径已被其他文件占用（不自动改名） | `NAME_CONFLICT` | 不覆盖 |
| 目录已存在（`mkdir`） | `ALREADY_EXISTS` | — |
| 目标不存在 | `NOT_FOUND` | — |
| 内容仅远端 | `REMOTE_ONLY` | 先 `ensureLocalContent` / `cat --download` |
| 符号链接导入 | `UNSUPPORTED_OPERATION` | hint：先复制目标内容 |
| 非普通文件导入 | `UNSUPPORTED_OPERATION` | 设备/FIFO/socket 等 |
| 目录导入中的符号链接/隐藏文件 | 跳过并计数（`skipped`） | 不报错 |
| 库版本过新 | `CORRUPT_METADATA` | hint：用更新版本打开 |
| 中继拒绝撤销设备 | `DEVICE_REVOKED` | 403 |

## 5. Windows（NOT_RUN）需要什么

当前 `apps/` 下**没有** Windows 服务或 WinFsp 适配代码，`core/vfs/` 为空。要实现任务书 §7.1，至少需要：

1. **WinFsp 用户态文件系统**（已签名内核驱动 + 用户态 DLL），把 `Vault` 暴露为盘符；
2. **长路径**：manifest 声明 `longPathAware`，所有 Win32 调用使用 `\\?\` 前缀；`MAX_PATH` 260 的限制必须在适配层绕开，并补 4096 字节路径的夹具测试；
3. **大小写语义**：WinFsp 体积是大小写不敏感，但 Vault 存储原拼写；必须用 `pathKey` 做查找，且在 `CreateFile` 返回真实拼写（`FileNameInformation`）；
4. **保留名 / ADS / 末尾点空格**：Windows 内核会在到达用户态前拦截部分名字；适配层必须对 `:`、`CON` 等返回 `STATUS_OBJECT_NAME_INVALID`，不能"悄悄改名"；
5. **Office 保存模式**：临时文件 + `MoveFileEx(REPLACE_EXISTING)`、`DeleteFile` on close、共享模式（`FILE_SHARE_READ|WRITE|DELETE`）、oplock/byte-range lock。当前核心没有锁语义，适配层若不能实现，必须返回 `STATUS_NOT_SUPPORTED` 而不是假装成功；
6. **稀疏文件**：返回 `STATUS_NOT_SUPPORTED`（当前格式不支持空洞表示）；
7. **时间戳**：核心不存 mtime；适配层只能合成（如用 HLC 的 wall time）或扩展元数据（需要新表/新操作，属于格式变更）；
8. **服务与 VFS 分离**：服务重启不得丢已提交数据；当前 `Vault.lock()` 会关闭数据库，需要设计长驻进程的锁与重连；
9. **测试矩阵**：Windows 10 22H2 / 11、100–200% DPI、NTFS、非管理员安装、长路径、Unicode、Office 夹具（任务书 §7.1）。

在这些完成前，任何"Windows 可用"的表述都是不真实的。

## 6. Android（NOT_RUN）需要什么

仓库中没有 Android 工程、Gradle 配置或 Kotlin 代码。要实现任务书 §7.2：

1. **DocumentsProvider**：实现 `queryRoots`、`queryDocument`、`queryChildDocuments`、`openDocument`（读/写）、`createDocument`、`renameDocument`、`deleteDocument`、`isChildDocument`，并正确声明 `FLAG_SUPPORTS_*` 与 `EXTRA_LOADING`；
2. **SAF 导入**：用 `ACTION_OPEN_DOCUMENT_TREE` 让用户显式授权目录；持久化 `takePersistableUriPermission`，但不得假设永久有效；
3. **Keystore**：设备签名私钥应放 Android Keystore（当前是口令包裹的密钥文件）；需处理锁屏变更导致密钥失效；
4. **后台同步**：WorkManager（约束：网络/充电）+ 长任务 ForegroundService（可见通知）；Doze/厂商后台限制下必须可恢复；
5. **流式导入**：`ContentResolver.openInputStream` + 1 MiB 缓冲，不得整文件入内存；1 GiB 导入不得 OOM；
6. **URI 授权生命周期**：`FLAG_GRANT_READ_URI_PERMISSION` 只对单次 Intent 有效，不能长期持有；
7. **文件系统差异**：FAT32 SD 卡无符号链接/权限/ADS；大小写不敏感；`DocumentsContract` 的 document ID 与路径不是一一对应，需要映射层；
8. **测试矩阵**：API 29/33/35、至少两种 OEM、Doze、进程回收、SD 卡（任务书 §7.2）。

## 7. Web（已实现只读，Chromium 实测）

当前 `apps/web-app/` 已实现 **P0 只读客户端**，`npm run build:web` 产出 `dist/web/`，中继以 `--web ./dist/web` 托管。`scripts/browser-e2e.mjs` 在 headless Chrome 中验证了：配对、解锁、元数据同步、搜索、逐 chunk 校验下载、断网后读取已缓存内容、离线壳刷新，输出 `BROWSER_E2E_OK`。

已实现：

1. **配对解锁**：读入 inviter 的 invite + grant，生成 X25519/Ed25519 材料，`finishJoin` 解出 MasterKey；MasterKey 默认只在标签页内存；
2. **元数据同步**：`HttpRelayClient.fetchOps` + `Projection`（无 SQLite 的只读投影）重建文件/版本/标签/冲突视图；
3. **搜索**：路径与标签的**子串**匹配（不做正文/备注全文）；
4. **按需下载**：按 manifest 逐 chunk 计算 `StorageObjectId`，从 OPFS 或中继取密文，AEAD 解密 + 重算 BLAKE3，再校验整文件哈希；
5. **OPFS**：只存签名信封与密文对象；写入用 Web Locks 串行化；
6. **Service Worker**：只缓存 `./`、`index.html`、`app.js`、`styles.css`；`/v1/` 请求永不缓存；
7. **CSP**：中继静态响应带 `default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'`；页面不把导入内容当 HTML 渲染。

未实现/受限：

1. **只读**：不能导入、上传、重命名、删除、解决冲突；
2. **离线重载**：OPFS 里的信封没有在启动时重放（`loadEnvelopes` 未接线），刷新后断网只能看到应用壳；
3. **搜索文案不符**：输入框占位符声称可搜备注，实际只搜路径/标签；
4. **大文件**：`downloadFile` 把整文件拼进内存，没有流式保存；
5. **记住解锁**：可选项会把 MasterKey/私钥写入 `localStorage`，同源 XSS 可读；
6. **浏览器矩阵**：只在 headless Chromium 测过；Firefox/Safari 的 OPFS 行为未验证；
7. **WASM**：没有 `wasm32` 构建，核心以 JS bundle 形式运行；
8. **多标签一致性**：有 Web Locks 写串行化，但没有专门的并发/冲突测试；
9. **100k 规模**：全量内存投影未做基准（NOT_RUN），预期需要分页/增量投影。

## 8. Linux CLI（本机实测）

- 环境：Linux，Node v24.22.3，4 vCPU / 3.6 GiB RAM（本机）；
- 已实测：`init` / `import`（文件与目录）/ `put` / `ls` / `stat` / `cat` / `mv` / `cp` / `rm` / `restore` / `versions` / `tag` / `note` / `relation` / `search` / `conflict` / `verify` / `gc` / `backup` / `restore-backup` / `relay attach|info` / `sync` / `device list|revoke|invite` / `pair request|grant|accept` / `recovery-kit` / `recover`；
- 已实测的路径拒绝：`con`、`a/b:`、`../x`、`a//b`、`x\u0000y`、256 字节段、超长路径（`tests/unit/model.test.ts`）；
- Linux 桌面挂载：**已实现**（`apps/vault-service` + `apps/fuse-vfs`，真实 FUSE 挂载测试）；Windows WinFsp 仍未实现，CLI 仍是脚本与运维入口；
- `sv recovery-kit` / `sv recover` 已端到端实测（见 [recovery runbook](../runbooks/recovery.md#3-场景-b用恢复套件recovery-kit重建)）。

## 9. 未来扩展的兼容纪律

- 新增平台不得放宽核心路径规则；只能在**适配层**把平台特有名字映射为合法 Vault 路径（并明确告知用户），不得把非法名字写入操作日志；
- 新增能力（mtime、权限、xattr、符号链接）必须新增操作种类与 manifest/元数据字段，并按 `format_version` 升级；旧端必须拒绝而不是忽略；
- 任何"平台支持矩阵"的更新必须附实测命令与结果；未跑过的格子只能写 NOT_RUN。