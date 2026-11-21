# 威胁模型（P0）

- 版本：2026-11-22，对应代码状态 `core/**` + `apps/relay-server/**`
- 范围：单用户、多设备、自托管密文中继；不含多人共享/权限模型
- 关联：[ADR-0003 对象加密](../adr/0003-storage-encryption.md)、[格式规范](../protocol/format.md)、[KDF 基准](kdf-benchmark.md)、[已知限制](../KNOWN-LIMITATIONS.md)

## 目录

- [1. 资产与信任边界](#1-资产与信任边界)
- [2. 中继可见的元数据（如实清单）](#2-中继可见的元数据如实清单)
- [3. 威胁与缓解](#3-威胁与缓解)
- [4. 撤销：明确不提供前向保密](#4-撤销明确不提供前向保密)
- [5. 日志与诊断脱敏](#5-日志与诊断脱敏)
- [6. 残余风险汇总](#6-残余风险汇总)
- [7. 不在范围内](#7-不在范围内)

## 1. 资产与信任边界

**资产**（按价值排序）：

1. 文件明文与文件名/路径；
2. 标签、备注、关系（语义元数据，泄露即泄露用户意图）；
3. Vault 主密钥、`ContentKey`、`DedupKey`、`OpKey`、设备签名私钥；
4. 口令（决定主密钥可解性）；
5. 版本历史与删除 tombstone（泄露"曾经存在过什么"）；
6. 可用性（数据在，但读不到/同步不了）。

**信任边界**：

```text
[用户口令] --Argon2id--> [KEK] --unwrap--> [MasterKey]
                                            |
                    +-----------------------+-----------------------+
                    |                       |                       |
              [ContentKey]            [DedupKey]                [OpKey]
                    |                       |                       |
              加密 chunk            派生 StorageObjectId      加密操作载荷
                    |                       |                       |
                    +----------> 本地对象目录 / 中继对象目录 <------+
                                        ^
                                        |  只看到密文 + 路由元数据
                                   [不可信中继]
```

- **本地设备**：受信任执行环境（但仍需防恶意文件、误操作、崩溃）；
- **中继**：**不可信**（诚实但好奇，或主动作恶）；它只能看到密文与路由元数据；
- **其他设备**：Vault 成员，持有 Vault 密钥；成员可能被攻陷；
- **网络**：不可信（可重放、篡改、丢包、乱序）。

**安全目标**：

| 目标 | 含义 |
| --- | --- |
| 机密性 | 中继与网络攻击者不能读取文件名、标签、备注、内容 |
| 完整性 | 任何被篡改/重放的密文或操作，必须被检测并拒绝，绝不写入可信存储 |
| 一致性 | 冲突显式保留；不静默丢数据；重放幂等 |
| 可用性 | 中继可拒绝服务，但本地数据仍可用；恢复后能继续 |
| 可审计 | 每个 mutation 有签名操作与本地日志 |

## 2. 中继可见的元数据（如实清单）

自托管中继的 SQLite（`relay.sqlite`）与文件系统里实际存在：

| 数据 | 具体内容 | 泄露什么 |
| --- | --- | --- |
| Vault 标识 | `vault_id`、`created_at`、配额、`head_seq` | Vault 数量、活跃度 |
| 设备 | `device_id`、**Ed25519 公钥（hex）**、**设备显示名（明文）**、加入时间、撤销时间与原因 | 设备数量、平台/命名习惯、成员变更 |
| 操作 | `op_id`、`device_id`、`device_seq`、`envelope_hash`、`received_at`、`envelope_json`（密文载荷） | **谁在何时写了多少条**、操作大小、活跃时段；载荷内容不可读 |
| 对象 | `storage_object_id`、字节数、创建时间、访问记录（HTTP 日志） | **每个 chunk 的精确大小**、上传/下载时间、访问模式 |
| 网络 | 客户端 IP、User-Agent、请求路径、状态码、耗时 | 网络位置、客户端类型 |
| 认证 | 设备 nonce 缓存（10 分钟）；`vaults.recovery_hash` | 请求频率；该 Vault 是否登记过恢复证明（是否可被 kit 恢复） |

**明确看不到**：文件路径、文件名、标签、备注、关系、内容、内容类型、目录结构、搜索词。

**明确能看到但常被误解的**：

- **设备显示名是明文**：`POST /v1/vaults` 与入网请求都携带 `device.name`，中继存明文；不要把敏感信息写进设备名。
- **对象大小 ≈ 明文大小 + 41**：分块参数是公开的，因此中继知道每个 chunk 的明文大小；结合文件版本的操作序列，可推断大文件结构。
- **相等性**：同一 Vault 内相同 `StorageObjectId` 只存一份，中继能看到"多个操作引用同一对象"，从而知道两个版本共享内容（但不知道内容是什么）。

> 这不是"服务器绝对看不到任何元数据"的产品。任何此类宣传都是虚假的。

## 3. 威胁与缓解

### T1 恶意中继：读取内容/文件名

- **攻击**：中继运营者直接读 `objects/` 与 `relay.sqlite`。
- **缓解**：chunk 与操作载荷均为 AEAD 密文；AAD 绑定 Vault 与对象身份；密钥从不出现在中继请求中；中继无 `DedupKey`，无法对猜测内容计算 `StorageObjectId`。
- **残余**：§2 的元数据泄露；流量分析；设备名明文。
- **证据**：本机实测——同步后对中继库与对象文件执行 `grep -a 'notes.txt\|hello semantic'`，无命中；对象文件 62 字节（21 字节明文 + 41 开销）。

### T2 恶意中继：篡改/替换密文

- **攻击**：返回别的对象、翻转字节、截断。
- **缓解**：客户端对每个下载对象执行 `verifyObject`：校验 `StorageObjectId == HMAC(DedupKey, ChunkId)`、AEAD 解密（AAD 含 `vaultId`/`sid`）、重算 `BLAKE3(plaintext) == ChunkId`；不通过则拒绝落盘并报 `MAC_VERIFICATION_FAILED`/`HASH_MISMATCH`，文件状态保持 `remote`。
- **残余**：中继可以持续提供坏数据（DoS），但无法让客户端接受错误内容。
- **证据**：`tests/security/malicious-server.test.ts` 的 `tampered ciphertext is rejected and never adopted`；`tests/unit/cas.test.ts` 的逐字节篡改拒绝。

### T3 恶意中继：重排、重放、丢弃操作

- **攻击**：改变操作顺序、重复投递、隐藏某些操作、伪造游标。
- **缓解**：
  - 每个操作有 Ed25519 签名，签名覆盖 `vault_id/device_id/seq/op_id/prev/nonce/payload_blake3`；
  - 每设备 `seq` 严格 +1，`prev` 为上条信封哈希；中继在 `appendOps` 强制校验，客户端 apply 时独立校验；
  - `op_id` 幂等；重复信封不产生第二条记录；
  - 依赖缺失/seq 跳跃 → `pending_ops`，不强行 apply；
  - 游标只在操作持久化后推进；游标回退只会重复拉取（幂等）。
- **残余**：中继可以**永久隐藏**某条操作（客户端只能看到 `DEPENDENCY_MISSING` 并停在该设备流上，无法证明"被隐藏"）；可以回滚自己的 `head_seq` 让客户端看不到新操作（见 T6）。
- **证据**：`tests/security/malicious-server.test.ts` 的 `reordered and duplicated operations still converge`；`tests/interoperability/http-relay.test.ts` 的幂等 append。

### T4 恶意设备（Vault 成员被攻陷）

- **攻击**：用合法密钥签名任意操作；读取本地明文；向中继灌垃圾；撤销其他设备。
- **缓解**：签名使伪造**其他设备**的操作不可行；中继配额/限速限制资源耗尽；操作有审计日志；`device.revoke` 无法撤销自己（防止单设备抹掉痕迹），但**任何**活跃设备都可以撤销其他设备。
- **残余**：
  - 被攻陷设备**本来就能读它已缓存的全部明文**，且持有 Vault 密钥（见 §4）；
  - 它可以发起 `device.revoke` 把其他设备踢掉（**DoS，无管理员层级**）——中继会照办；
  - 它可以提交大量合法但无意义操作，消耗配额；
  - 没有"操作级权限"或"设备角色"。
- **建议**：多设备场景下把"设备撤销"视为安全事件；发现异常时创建新 Vault 并迁移（唯一能真正摆脱被攻陷设备的方式）。

### T5 丢失/被盗手机

- **攻击**：攻击者拿到已解锁设备或设备密钥文件 + 口令。
- **缓解**：从另一台设备执行 `sv device revoke` + 中继撤销，阻止其新操作；本地口令 + Argon2id 提高离线破解成本；设备私钥以 `DeviceWrapKey` 包裹存储。
- **残余**：**无法远程擦除**；无法阻止攻击者读取已下载的明文与已持有的 Vault 密钥；撤销后其历史操作仍有效。
- **必读**：§4。

### T6 数据库/中继状态回滚

- **攻击 A（本地库回滚）**：用旧备份覆盖 `metadata.sqlite`。
  - 缓解：同步游标也一起回退，因此会重新拉取并幂等 apply；冲突检测基于 DAG，不会因回滚而丢远端新版本。
  - 残余：本地未上传的操作（`uploaded=0`）若在旧备份中不存在，会丢失；旧备份中的 `uploaded=1` 记录不会重传。
- **攻击 B（中继库回滚）**：中继运营者用旧 `relay.sqlite` 覆盖。
  - 缓解：设备本地仍有完整操作日志与对象；`head_seq` 变小不会让客户端删除数据。
  - 残余：**客户端不会自动重传已标记 `uploaded=1` 的操作**，因此中继回滚后可能出现"设备 A 认为已上传、设备 B 永远收不到"的静默分歧；目前**没有** `sv sync --reupload` 或 head 对比校验命令。这是 P0 的真实缺口。
- **攻击 C（中继整体替换）**：换成另一个中继。
  - 缓解：`sv relay attach` 可重新指向；协议无云绑定。
  - 残余：需要人工重新上传（当前无批量重传命令）。

### T7 离线暴力破解口令

- **攻击**：拿到 `vault.key`（含 Argon2id 参数、salt、包裹后的 MasterKey、verifier），离线猜口令。
- **缓解**：Argon2id 64 MiB / t=3 / p=1；口令长度 8–4096；`verifier` 只暴露 16 字节摘要用于快速判定（不降低 KDF 成本）；错误口令不会解密出可用密钥。
- **残余**：弱口令（如 `password1`）仍可被字典攻击；KDF 参数写在 key file 中，攻击者可用 GPU/ASIC 优化；**没有**口令强度强制、失败锁定或 HSM。
- **实测**：本机 64 MiB/t=3/p=1 中位 **1505 ms**，32 MiB 中位 **749 ms**（见 [kdf-benchmark](kdf-benchmark.md)）。

### T8 重放请求

- **攻击**：截获合法 HTTP 请求重发。
- **缓解**：请求签名覆盖 method/path+query/timestamp/nonce/body 哈希；中继校验 ±5 分钟时间窗与每设备 nonce 唯一（`nonces` 表，10 分钟 TTL）；重复 nonce → `PERMISSION_DENIED`。
- **残余**：中继自身时钟被回拨会扩大/缩小窗口；nonce 表清理是概率性的（每次写入 1% 概率清理 15 分钟前记录），极端情况下表会增长；攻击者在 5 分钟窗口内**首次**重放前截获的请求仍会被接受（无法区分"重试"与"重放"，因为客户端重试会换 nonce）。
- **证据**：`tests/security/malicious-server.test.ts` 的 `relay rejects replayed requests...`；`tests/interoperability/http-relay.test.ts` 的无认证/错密钥请求被拒。

### T9 时钟回拨 / 时钟漂移

- **攻击/故障**：设备时间被调回，或设备间时钟差很大。
- **缓解**：HLC = `(wall, counter, deviceId)`，本地回拨时 counter 递增，编码后字典序仍是全序；接收远端 HLC 时合并取最大；中继拒绝偏差 >5 分钟的请求；合并逻辑有单测。
- **残余**：恶意设备可以把 `wall` 报到未来（只影响它自己的流与跨设备排序的"人类可读时间"，不影响因果安全）；中继时钟回拨会影响 nonce 过期与时间窗；**没有任何可信时间源**。

### T10 恶意文件 / 解析器攻击

- **攻击**：超大文件、畸形 UTF-8、压缩炸弹、路径穿越、HTML/SVG 注入。
- **缓解**：
  - 导入前 `lstat`，只接受普通文件；符号链接拒绝；
  - 路径规范化拒绝 `..`、绝对路径、盘符、反斜杠、控制字符（并有属性测试：任意输入规范化后不会逃出根）；
  - 文本索引用白名单 MIME/扩展名，最多读 256 KiB，遇 NUL 判为二进制并跳过；
  - 无解压、无归档递归展开、无 HTML/SVG 渲染；MIME 只作提示；
  - 对象大小上限 8 MiB，manifest 上限 64 MiB，备注上限 1 MiB，chunk 数上限 1,000,000。
- **残余**：`node:sqlite`/`@noble/*`/Node 解析器的 0-day；FTS5 对恶意查询的 CPU 消耗（有 200 条上限与 try/catch，但无超时）；超大 manifest 的 canonical JSON 内存占用。

### T11 Web XSS / 浏览器侧泄露（已实现只读客户端）

- **攻击**：恶意页面/扩展读取 OPFS、`localStorage`、内存中的密钥；通过 XSS 以用户身份调用中继；诱导用户下载并执行恶意文件。
- **缓解**：
  - MasterKey 与设备私钥默认只在标签页内存；`localStorage` 持久化是**显式勾选**的高风险选项（见残余）；
  - OPFS 只存**签名信封与密文对象**，不存明文路径/备注/内容；
  - Service Worker 只缓存应用壳，`/v1/` 请求永不进入 Cache Storage；
  - 中继静态响应带 CSP `default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'`、`nosniff`、`no-referrer`；
  - 下载的每个 chunk 都验 MAC + 重算哈希，整文件再验一次；页面不把内容当 HTML 渲染，下载走 `Blob` + `download`；
  - 多标签 OPFS 写用 Web Locks 串行化。
- **残余**：
  - **勾选"记住解锁"后，`masterKey` 与私钥以 hex 存在 `localStorage`**，同源 XSS、共用设备、浏览器配置泄露都可直接读取；这是产品里最危险的开关；
  - 浏览器扩展、恶意同级页面、共享 Worker、浏览器 0-day 不在控制范围；
  - OPFS 缓存被浏览器驱逐后，离线不可用；
  - 只在 headless Chromium 测过，Firefox/Safari 的 OPFS/Service Worker 行为未验证；
  - Web 只读，因此没有"网页端误删/覆盖"的风险，但也意味着它不能作为恢复工具。

### T12 供应链 / 依赖

- **缓解**：依赖仅 3 个 `@noble/*`（密码学）+ `typescript`/`esbuild`/`@types/node`（开发）；`package-lock.json` 锁定；无运行时网络依赖。
- **残余**：未生成 SBOM；未做依赖漏洞扫描；`@noble/*` 版本升级需人工复核；无签名发布流程。

### T13 磁盘满 / 资源耗尽

- **缓解**：对象写失败映射为 `DISK_FULL`（507），临时文件清理，已提交数据不受影响；中继有配额、对象大小、批量、请求体上限与令牌桶；`tests/crash-consistency/crash.test.ts` 的 disk full 用例验证失败后旧数据仍可读。
- **残余**：本地无"预留空间"策略；GC 需要人工触发；中继配额是每 Vault 静态值，无动态调整 API。

### T14 恢复套件与恢复证明

- **机制**：`recoveryKey = HKDF-SHA256(MasterKey, "sv1/recovery")`；`proof = HMAC-SHA256(recoveryKey, "recover:" + vaultId)`。中继在创建 Vault 时登记 `recovery_hash = BLAKE3(ASCII(proof))`，之后接受 `POST /v1/vaults/:id/recover`：请求只需提交 `proof` + 新设备公钥/名称，中继比对哈希后登记该设备（**这是唯一不要求已有设备签名的入网通道**）。
- **攻击 1：拿到 kit + 口令的人登记自己的设备**。
  - 这是**设计允许**的：kit 就是信任锚。中继只能看到 `recovery_hash`，无法反推 proof 或 MasterKey。
  - 缓解：kit 生成时权限 `0600`，提示离线保管；kit 里的主密钥仍受 Argon2id（64 MiB/t=3）保护；恢复端点走 TLS 时 proof 不会在链路上泄露；错误 proof 被拒（`tests/interoperability/recovery.test.ts` 覆盖）。
  - 残余：**kit 与口令同时泄露 = Vault 被完全接管**；没有第二因素、没有恢复密码、没有使用告警；中继无法区分"合法恢复"与"攻击者恢复"。
- **攻击 2：中继数据库泄露**。中继只存 `BLAKE3(proof)`；没有 MasterKey 无法计算 proof，也无法从哈希反推。但数据库泄露会暴露恢复**是否已登记**（`recovery_hash` 是否为空）。
- **攻击 3：中继恶意替换恢复登记**。中继可以清空/替换 `recovery_hash`，从而拒绝合法恢复或允许自己的 proof（但它仍无法解密内容；这是可用性/信任根攻击）。缓解：kit 是离线副本，可迁移到自建中继；**没有**对中继的透明度证明。
- **攻击 4：重放恢复请求**。恢复端点不要求请求签名（proof 即凭据），因此 proof 在 HTTP 明文链路上可被截获重放；必须 TLS。中继对恢复端点没有单独的速率限制（只有全局设备令牌桶，恢复设备尚未登记时按 device id 计）。
- **攻击 5：已撤销设备借恢复复活**。`recoverDevice` 只 `addDevice`（若 device_id 已存在则直接返回），**不会清除 `revoked_at`**；已撤销设备的 device_id 仍被拒绝。但攻击者可以生成**新的** device_id 并凭 proof 登记，等同于全新设备。
- **残余**：恢复套件没有轮换/销毁命令；kit 泄露后只能换 Vault；`recovery_hash` 为空的老 Vault 无法恢复（报 `this vault has no recovery hash registered`）。

## 4. 撤销：明确不提供前向保密

**必须原样告知用户的事实**：

> 已持有 Vault 密钥的设备，即使被撤销，也无法被"密码学地"剥夺它已经下载或缓存的内容。

原因（设计使然）：

- `VaultContentKey` / `VaultDedupKey` 在 Vault 生命周期内**稳定**，否则同一 `StorageObjectId` 在不同内容密钥下会产生无法互认的密文，去重与恢复都会崩坏；
- 撤销只做三件事：中继拒绝该设备的新请求（`DEVICE_REVOKED`）、Vault 内记录 `device.revoke` 操作、后续操作不再认可其签名；
- **没有**密钥轮换/重加密协议；没有"删除证明"。

真正要摆脱一个已泄露的设备，唯一可靠路径是：**创建新 Vault（新 MasterKey），把数据重新导入/加密迁移，撤销旧 Vault**。UI 与文档都不得宣称"撤销后对方立即失去访问"。

**恢复套件不改变这一点**：`sv recover` 用 MasterKey 派生的 proof 登记**新设备**，不会恢复被撤销设备的权限，也不会让撤销者失去已缓存内容；如果攻击者同时拿到 kit 与口令，它可以登记自己的新设备——这是"信任根泄露"，不是撤销失效。

## 5. 日志与诊断脱敏

**当前实际行为（如实）**：

| 位置 | 记录内容 | 是否含敏感信息 |
| --- | --- | --- |
| 中继访问日志 | `ts`、`route`、`status`、`duration_ms`；仅当响应头 `x-sv-device-pseudo` 存在时记录 `device` | 当前 `resDevice()` 是空实现，**不会**写入 device 伪名；route 含 `vaultId`（路径段），不含文件名 |
| 中继错误日志（5xx） | 同上 + `code` | 否 |
| CLI 错误 | `error [CODE]: message` + `hint`；`SV_DEBUG=1` 时额外打印堆栈 | message 可能含**路径**（如 `no file at "docs/x"`）——这是本地终端，不入库 |
| 同步状态 | `settings.last_sync_error`（`CODE: message`）、`last_sync_at`、`last_sync_cursor` | message 可能含 op_id，不含明文内容 |
| 数据库 | 路径、标签、备注**明文**存储（本地磁盘） | 依赖磁盘加密与 OS 权限；见 §6 |

**已实现但未接入的脱敏工具**：

- `pathPseudonym(path)`：`p_` + `BLAKE3(pathKey)[0..12]`，稳定伪名；
- `blindIndex(value)`：截断 BLAKE3，用于诊断关联；
- 二者目前只在测试中使用，**没有**接入 CLI/中继日志。因此"日志永不出现明文路径"这一目标**尚未完全达成**，只能保证"中继侧不记录路径"。

**纪律（新代码必须遵守）**：

1. 公共日志不写路径、文件名、标签、备注、内容、密钥；
2. 需要关联时用 `pathPseudonym`/`blindIndex`，并注明不可逆；
3. 诊断包默认只含计数、错误码、版本号；
4. 任何新增日志字段必须在本表登记。

## 6. 残余风险汇总

| # | 残余风险 | 严重度 | 说明 |
| --- | --- | --- | --- |
| R1 | 已持有密钥的设备无法被前向安全撤销 | **高** | 设计限制，见 §4 |
| R2 | 中继可隐藏操作/回滚自身状态，导致静默分歧 | **高** | 无新鲜度证明、无重传命令（T3/T6） |
| R3 | 本地数据库明文（路径/标签/备注） | **中** | 依赖全盘加密/OS 权限；无应用层加密 |
| R4 | 设备名、对象大小、时间、访问模式泄露 | **中** | 协议固有，见 §2 |
| R5 | 弱口令可被离线破解 | **中** | Argon2id 只能提高成本 |
| R6 | 任一设备可撤销其他设备（DoS） | **中** | 无管理员层级 |
| R7 | 日志脱敏未接入 | **中** | 工具已实现，未使用 |
| R8 | JS 运行时无法保证密钥零化/常数时间 | **中** | 见 ADR-0001 |
| R9 | 无 SBOM/漏洞扫描/签名发布 | **低-中** | 供应链 |
| R10 | 崩溃窗口可留下"无版本的文件" | **低** | 读取报 `NOT_FOUND`，重导入可修复；见 KNOWN-LIMITATIONS |
| R11 | Web 记住解锁把密钥写入 localStorage | **高（仅勾选时）** | 同源 XSS 可读；默认关闭 |
| R12 | Windows/Android 端缺失，无对应威胁面 | — | NOT_RUN |
| R13 | 恢复套件是单点信任锚 | **高** | kit + 口令泄露即可登记新设备；无第二因素、无使用告警、无轮换 |

## 7. 不在范围内

- 多人共享、团队权限、公开链接；
- 服务端"删除证明"、可验证删除；
- 针对已持有 Vault 密钥设备的前向保密；
- 隐藏文件大小/访问模式的流量分析防护（P2 研究项）；
- 物理侧信道、内存取证、恶意操作系统/键盘记录器；
- 供应链攻击的完整防御（SBOM、可复现构建、签名发布尚未实现）；
- Web/Windows/Android 端的平台特有威胁（尚无代码）。