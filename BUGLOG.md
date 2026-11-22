# BUGLOG

本文件记录开发期**已修复**的问题：症状、根因、修复、回归测试。目的是让后来者知道"哪些坑已经踩过"，以及"改这些代码时哪条断言不能删"。

> **证据说明**：本仓库的 Git 历史由一次初始提交开始（`Initial SemanticVault P0 implementation`），此前没有逐条修复的提交记录，因此本文不附提交号。以下根因是根据**当前代码结构 + 回归断言**还原的；每条都附了可执行的回归测试名。不要把它当作带时间戳的审计日志。
>
> 未关闭的问题不写在这里，统一放在 [docs/KNOWN-LIMITATIONS.md](docs/KNOWN-LIMITATIONS.md)。

## 目录

- [1. manifest 重建时丢失 `created_by`](#1-manifest-重建时丢失-created_by)
- [2. `writeFileAtPath` 未把当前 head 作为父版本](#2-writefileatpath-未把当前-head-作为父版本)
- [3. 设备公钥编码不统一（base64url vs hex）](#3-设备公钥编码不统一base64url-vs-hex)
- [4. 跨设备依赖被误判为 `NOT_FOUND`](#4-跨设备依赖被误判为-not_found)
- [5. 游标推进与 `pending_ops` 重试顺序错误](#5-游标推进与-pending_ops-重试顺序错误)
- [6. 路径冲突只检测不收敛](#6-路径冲突只检测不收敛)
- [7. 搜索无命中时返回全部文件](#7-搜索无命中时返回全部文件)
- [8. 重试复用 nonce 导致 403](#8-重试复用-nonce-导致-403)
- [9. 已存在对象的校验与覆盖竞态](#9-已存在对象的校验与覆盖竞态)
- [10. `file.create` 与 `version.put` 非原子](#10-filecreate-与-versionput-非原子)
- [11. 内存中继的 `Buffer.slice` 别名污染](#11-内存中继的-bufferslice-别名污染)
- [12. CLI 把 vaultDir 解析成子命令](#12-cli-把-vaultdir-解析成子命令)
- [13. `fetch` 解绑导致 Illegal invocation](#13-fetch-解绑导致-illegal-invocation)
- [14. 重复内容 chunk 校验的性能退化](#14-重复内容-chunk-校验的性能退化)
- [15. 时钟偏移下 pending 的严格序号判定](#15-时钟偏移下-pending-的严格序号判定)
- [16. FTS 按 UNINDEXED 列删除导致 O(n²)](#16-fts-按-unindexed-列删除导致-on²)
- [17. listEntries 的逐行 N+1 查询](#17-listentries-的逐行-n1-查询)
- [18. 当前版本未去规范化](#18-当前版本未去规范化)
- [19. 删除后无法按路径恢复、恢复后无路径](#19-删除后无法按路径恢复恢复后无路径)
- [20. 文件与目录可占用同一路径](#20-文件与目录可占用同一路径)
- [21. 路径冲突失败方在列表中显示为 null](#21-路径冲突失败方在列表中显示为-null)
- [22. `keep_both` 未释放原路径](#22-keep_both-未释放原路径)
- [23. 中文全文检索基本失效](#23-中文全文检索基本失效)
- [24. Web 持久解锁离线为空 / 多标签通知未发送 / 修改时间过滤错误](#24-web-持久解锁离线为空--多标签通知未发送--修改时间过滤错误)
- [25. 根目录列表把嵌套文件当直接子项](#25-根目录列表把嵌套文件当直接子项)
- [26. FUSE release 异步提交覆盖后续截断](#26-fuse-release-异步提交覆盖后续截断)
- [27. 打开 >1MiB 文件时预取被读上限截断](#27-打开-1mib-文件时预取被读上限截断)
- [28. ftruncate 与 close 提交竞态 / 提交后 inode 失效 / launcher 路径错误](#28-ftruncate-与-close-提交竞态--提交后-inode-失效--launcher-路径错误)
- [29. 原子替换丢失目标 FileId 与版本历史](#29-原子替换丢失目标-fileid-与版本历史)
- [30. 传输/检索/中继能力补全（续传、Web 全文、TLS）](#30-传输检索中继能力补全续传web-全文tls)
- [31. 虚拟盘句柄语义、目录重命名、CLI/查询优化](#31-虚拟盘句柄语义目录重命名cli查询优化)
- [32. 远程水合、目录重命名父路径与 `..` inode](#32-远程水合目录重命名父路径与--inode)
- [33. 列表查询窗口/聚合与基准 O(n²)](#33-列表查询窗口聚合与基准-on²)
- [34. 回归测试总表](#34-回归测试总表)

## 1. manifest 重建时丢失 `created_by`

**症状**
导入/同步在 apply `version.put` 时抛：

```text
HASH_MISMATCH: version id does not match the manifest built from the operation
details: { declared: <A>, computed: <B> }
```

本地导入完全无法完成，或远端操作全部被判为损坏。

**根因**
`version_id` 的哈希输入（`manifestIdentity`）包含 `created_by`。写入端用 `this.device.deviceId` 构建 manifest；接收端从操作字段重建 manifest 时，若没有把**操作所属设备**作为 `created_by` 传入，identity 就少了一个字段，`version_id` 必然不同。

**修复**
- `core/crdt/apply.ts`：`manifestFor(op, createdBy)` 显式接收 `deviceId` 并传给 `buildManifest({ createdBy })`；
- `core/vault-api/vault.ts`：本地 `importFile` / `writeFileAtPath` / `copy` 均使用 `createdBy: this.device.deviceId`；
- `validateManifest` 强制 `created_by` 必须是合法 `dev_...`，缺失/非法直接 `CORRUPT_METADATA`，不再"默认空串"。

**回归**
- `tests/unit/vault.test.ts` → `vault: create, import, read round-trip with content verification`
- `tests/model-based/random-sync.test.ts` → `model-based: three offline-capable devices converge without losing content`
- `tests/unit/model.test.ts` → `manifest: valid manifest round-trips and rejects every single-field tamper`（改 `created_by` 必须导致重算失败）

## 2. `writeFileAtPath` 未把当前 head 作为父版本

**症状**
同一路径第二次写入后：
- 版本 DAG 出现两个 head（旧版本与新版本都"无子节点"）；
- `detectContentConflict` 把"正常的下一个版本"误报为并发内容冲突；
- 冲突中心出现无法解释的条目，`visibleVersionId` 取到哪个版本取决于 HLC 排序。

**根因**
写新版本时，`buildManifest` 的 `parentVersionIds` 与 `version.put` 的 `parent_ids` 必须是**同一组**当前 head。若先算 manifest 再查 head（或两处各查一次），并发/顺序问题会让两处不一致；若干脆没传父版本，新版本就是孤立根。

**修复**
`core/vault-api/vault.ts` 的 `writeFileAtPath`：

```ts
const parents = this.repository.headIds(fileId);
const manifest = buildManifest({ ..., parentVersionIds: parents });
this.commitOp({ kind: "version.put", ..., parent_ids: parents, ... });
```

同一个 `parents` 数组同时用于哈希与操作，杜绝"两处各算一次"。

**回归**
- `tests/unit/vault.test.ts` → `vault: identical content is stored once and new versions form a DAG`
  - 断言 `vault.repo.parentIds(versions[0].version_id)[0]` 等于另一版本；
  - 断言 `versions.length === 2` 且内容仍可读。
- `tests/model-based/random-sync.test.ts` 的参考模型会比较每台设备的 head 集合。

## 3. 设备公钥编码不统一（base64url vs hex）

**症状**
- `device.add` 之后，其他设备收到该设备的操作时报 `PERMISSION_DENIED: operation signature is invalid` 或 `DEPENDENCY_MISSING: unknown device`；
- 或在 `trustDevice` / 入网时抛 `CORRUPT_METADATA: peer public key must be 32-byte hex`；
- 中继侧 `parsePublicKey` 与客户端 `hexToBytes` 对同一字符串给出不同字节。

**根因**
公钥在三个地方出现，编码不同：
- 配对/入网/中继请求：base64url（`device.public_key`）；
- 本地 `devices.public_key` 列与 `trustDevice`：hex；
- 同步引擎验签：把数据库里的值 `hexToBytes`。

任何一处把 base64url 当 hex 解码（或反之），都会得到 32 字节但**错误**的公钥，签名校验必然失败。

**修复**
确定**存储与内部传递一律 hex，线格式一律 base64url**：

- `applyOperation` 的 `device.add`：`public_key: bytesToHex(base64UrlDecode(op.public_key))`；
- `join.ts` 的 `trustDevice`：强制 `^[0-9a-f]{64}$`；
- `SyncEngine.publicKeyFor`：`hexToBytes(device.public_key)`，失败返回 `null`；
- 中继 `RelayStore`：只存 hex；`parsePublicKey` 负责 base64url → raw → hex；
- `createEnrollment` 输出 base64url，仅在网络层使用。

**回归**
- `tests/interoperability/http-relay.test.ts` → `http relay: two devices exchange encrypted data end to end`（Bob 的操作必须被 Alice 验签通过）
- `tests/model-based/random-sync.test.ts`（3 设备互相验签）
- `tests/unit/crypto.test.ts` → `device keys: sign/verify and sealed-at-rest round-trip`

## 4. 跨设备依赖被误判为 `NOT_FOUND`

**症状**
- 远端操作先于它依赖的 `file.create` 到达时，sync 直接报错退出，且该操作**不会重试**；
- 中继乱序/分批投递时，部分设备永久缺少文件；
- 报 `NOT_FOUND`（不可重试）而不是"等依赖"，导致本应进入 `pending_ops` 的操作被丢弃。

**根因**
`applyOperation` 在找不到文件/父版本时抛了 `NOT_FOUND`；同步引擎只对 `DEPENDENCY_MISSING` 做缓冲。`NOT_FOUND` 的语义是"这东西不存在"，于是引擎认为重试无意义。

**修复**
- `core/crdt/apply.ts` 的 `requireFile`、父版本检查、`version.select` 等依赖检查统一抛 `DEPENDENCY_MISSING`（`retryable=true`），并带 `file_id`/`version_id` 细节；
- `core/sync-engine/engine.ts` 的 `applyEnvelope`：捕获 `DEPENDENCY_MISSING` → 写入 `pending_ops`（同一事务持久化）→ 返回 `deferred`，不抛出；
- 真正"不存在"的语义仍由 `NOT_FOUND` 表达（如 CLI 按路径查找）。

**回归**
- `tests/security/malicious-server.test.ts` → `malicious relay: reordered and duplicated operations still converge`
- `tests/model-based/random-sync.test.ts`（随机离线 + 乱序）
- `tests/interoperability/http-relay.test.ts`（Bob 先收到 version 操作也会最终收敛）

## 5. 游标推进与 `pending_ops` 重试顺序错误

**症状**
两种相反的错误都出现过：
- **游标不前进**：一批里有一条缺依赖，整批被反复拉取，同步"卡住"；
- **游标超前**：操作还没持久化就推进游标，进程崩溃后该操作永久丢失（静默丢数据）。

**根因**
`cursor` 的更新位置放在 apply 成功之后 / 异常处理之外，且缺依赖的操作没有被持久化到 `pending_ops`。游标是"已处理到哪"的唯一记录，位置错了就同时产生丢数据和重复拉取。

**修复**
`SyncEngine.fetchAndApply` / `drainPending`：

1. 每条信封先决定：applied / duplicate / deferred；
2. `deferred` 必须先 `addPendingOp`（写入 SQLite）**成功后**，才 `cursor = entry.serverSeq`；
3. 每批结束 `setCursor`；`ACK_CURSOR` 阶段再写一次最终值；
4. `drainPending` 按 `lastAppliedSeq + 1` 顺序重试，最多 8 轮；`attempts ≥ 5` 时隔离并上报 `MERGE` issue，**不删除**；
5. 游标只增不减。

**回归**
- `tests/security/malicious-server.test.ts` → `malicious relay: reordered and duplicated operations still converge`
- `tests/crash-consistency/crash.test.ts`（重启后 `pending` 状态一致）
- `tests/interoperability/http-relay.test.ts` → `revoked device cannot write, idempotent append, quota limits`（重复 append 幂等）

## 6. 路径冲突只检测不收敛

**症状**
- 两文件并发注册同一路径后，`displayPathFor` 给失败者生成冲突名，但 `conflicts` 表里的 `path` 冲突永远不关闭；
- 用户解决冲突后（删掉一方），冲突条目仍在；
- 或者反过来：路径已无竞争，读取仍不确定。

**根因**
早期只实现了 `detectPathConflict`，没有"竞争消失时关闭冲突"的逻辑；且冲突关闭按 `path` 字符串匹配，而检测按 `pathKey`，大小写不同的同一路径对不上。

**修复**
- `detectPathConflict`：按 `pathKey` 找活跃注册，多于一个才建冲突，冲突 id 由排序后的参与 `file_id` 决定（幂等）；
- `autoClosePathConflicts`：当只剩 ≤1 个活跃注册时，按 `path` 关闭该路径的所有未解决 `path` 冲突（resolution = `path-uncontested`）；在 `file.create` / `path.register` / `path.remove` 后调用；
- `displayPathFor`：赢家返回原路径，失败者返回 `conflictPath(path, deviceId)` 的确定性名字；
- `resolveConflict(kind="path")` 支持 `keep_a`/`keep_b`/`keep_both`，`keep_both` 会为 loser 注册改名（`<opId>#rename`）。

**回归**
- `tests/unit/vault.test.ts` → `vault: name conflicts are explicit and never overwrite`
  - `autoRename:true` 后路径匹配 `same (conflict <hex>).txt`；
  - **断言 `vault.conflicts().filter(kind === "path").length === 0`**（冲突被自动收敛）；
- `tests/model-based/random-sync.test.ts` 比较各设备 `active_paths` 集合（含 pathKey/fileId/hlc）。

## 7. 搜索无命中时返回全部文件

**症状**

```bash
sv search <vault> does-not-exist-anywhere
# 修复前：列出 Vault 内所有文件
# 修复后：no matches
```

**根因**
`search()` 先用 FTS + 路径 LIKE 收集 `hits`，但没有在 `hits.size === 0` 时短路；候选集仍是 `listEntries()` 全量，于是"过滤条件为空"被当成"不过滤"。

**修复**
`core/vault-api/vault.ts`：

```ts
if (text && text.length > 0) {
  if (hits.size === 0) return [];
  candidates = candidates.filter((entry) => hits.has(entry.fileId));
}
```

同时 `indexStale` 只在文本查询时标记（纯标签/类型过滤不应显示"索引过期"）。

**回归**
- `tests/unit/vault.test.ts` → `vault: tags, notes, relations and search`
  - `vault.search({ text: "does-not-exist-anywhere" }).length === 0`
  - `byName` / `byBody` / `byTag` / `byLocal` 各自断言唯一命中。

## 8. 重试复用 nonce 导致 403

**症状**
中继偶发 5xx / 网络抖动后，客户端自动重试却收到：

```text
PERMISSION_DENIED: request nonce has already been used (replay?)
```

**根因**
早期 `HttpRelayClient.request` 在重试循环外生成 timestamp/nonce，重试复用同一组值。中继的 nonce 缓存（10 分钟）正确地把第二次请求判定为重放。

**修复**
把 timestamp 与 nonce 的生成移入**每次尝试**的循环体内：

```ts
for (let attempt = 0; attempt < attempts; attempt++) {
  const timestamp = this.now();
  const nonce = bytesToHex(randomBytes(16));
  ...
}
```

并保留指数退避 + jitter（250ms 起，上限 8s）。

**回归**
- `tests/security/malicious-server.test.ts` → `relay rejects replayed requests, oversized bodies, and unknown endpoints`
  - 手工构造同一签名请求发两次：第一次 200，第二次 403；
- `tests/interoperability/http-relay.test.ts` → `revoked device cannot write, idempotent append, quota limits`（重试/幂等路径）

## 9. 已存在对象的校验与覆盖竞态

**症状**
- 两个进程/两个上传会话同时写同一 `StorageObjectId` 时，后写者覆盖先写者；
- 或上传前发现对象已存在，直接复用而不校验，导致一个已损坏的对象被永久引用；
- 崩溃后 `tmp/` 残留 `.part` 文件，被误当作有效对象。

**根因**
对象写路径没有"先验后发布"与"不覆盖"约束；`rename` 的 `EEXIST` 分支未处理。

**修复**
`core/cas/objects.ts`：

1. `putChunk`：先验 `ChunkId == BLAKE3(plaintext)`；已存在则**读回并 `verifyObject`**，失败抛 `MAC_VERIFICATION_FAILED`，绝不覆盖；
2. `putCiphertext`（下载路径）：先校验 `StorageObjectId == HMAC(DedupKey, ChunkId)`，再 `verifyObject`，通过后才落盘；
3. `writeVerified`：临时文件 → `fsync` → 读回验 MAC/哈希 → `rename`；`EEXIST`/`ENOTEMPTY` 时删除自己的临时文件，保留先到者；
4. `cleanupTemp`：只清理 `tmp/`，不碰已发布对象；
5. `verify` 把未被引用的对象报为 `orphan`，由 GC 在宽限期后回收。

**回归**
- `tests/unit/cas.test.ts` → `object store: encrypted round-trip, dedup, tamper rejection`
- `tests/unit/cas.test.ts` → `object store: crash leftovers are cleaned, published objects survive`
- `tests/security/malicious-server.test.ts` → `tampered ciphertext is rejected and never adopted`

## 10. `file.create` 与 `version.put` 非原子

**症状**
`importFile` / `writeFileAtPath` 在两步之间被 `kill -9` 时，重启后存在一个 `files` 行但**没有任何 `file_versions`**；`listEntries` 能看到它，`readFile` 报 `NOT_FOUND: file ... has no versions`，`sv verify` 无法修复。

**根因**
`file.create` 与 `version.put` 各自调用 `commitOp`，即两个独立的 SQLite 事务。崩溃窗口内第一个已提交、第二个未提交。

**修复**
`core/vault-api/vault.ts`：

```ts
this.database.tx(() => {
  if (!existingFile) this.commitOp({ kind: "file.create", ... });
  this.commitOp(versionOp);
  for (const tag of options.tags ?? []) this.commitOp({ kind: "tag.add", ... });
});
```

`commitOp` 内部本身也调用 `tx`，但 `VaultDb.tx` 可嵌套（内层复用外层），因此整段是一个 `BEGIN IMMEDIATE`。`crashPoint("import.after-create")` 现在位于事务中间，崩溃后由 SQLite 回滚。

**回归**
- `tests/crash-consistency/crash.test.ts` → `crash consistency: every injected crash point recovers to a valid state`（`import.after-create` 注入两次）
- `tests/crash-consistency/crash.test.ts` → `SIGKILL during repeated imports never corrupts committed data`
- `tests/unit/vault.test.ts` → `vault: create, import, read round-trip...`

## 11. 内存中继的 `Buffer.slice` 别名污染

**症状**
恶意中继测试里，`corruptObjectRate = 1` 之后即使把故障率调回 0，读到的对象仍然是坏的；或者一条被篡改的操作"感染"了后续所有读取，测试无法自愈。

**根因**
内存中继把上传的 `Uint8Array` 存进 Map；Node 的 `Buffer.slice()` 返回的是**共享底层内存的视图**，`memory-relay` 在注入 `corruptObjectRate` 时直接改 `bytes[last] ^= 1`，改的是存储值本身，而不是副本。

**修复**
`packages/testkit/memory-relay.ts` 在返回对象前始终复制：

```ts
// Always copy: the stored value may be a Buffer whose slice() aliases the
// relay's backing memory, and corrupting it in place would poison the relay.
const copy = Uint8Array.from(bytes);
if (fault) copy[copy.length - 1] ^= 1;
return copy;
```

**回归**
- `tests/security/malicious-server.test.ts` → `tampered ciphertext is rejected and never adopted`（把故障率调回 0 后必须能下载成功）
- `tests/security/malicious-server.test.ts` → `tampered operations are rejected without corrupting state`

## 12. CLI 把 vaultDir 解析成子命令

**症状**
`sv tag add <dir> <path> <tag>` 之类的三词命令，第二个词（vaultDir）被当成 action；`sv pair request --invite ...` 中 `request` 被当成位置参数；结果报 `unknown command` 或用法错误。

**根因**
早期解析器用"最多两个非 flag token 视为命令"的规则，无法区分 `<group> <action>` 与 `<group> <vaultDir>`。带 action 的组（`tag/note/relation/conflict/device/relay/pair`）与不带 action 的组（`import/ls/cat/...`）需要不同切分。

**修复**
`apps/cli/main.ts`：

```ts
const GROUPS_WITH_ACTION = new Set(["tag","note","relation","conflict","device","relay","pair"]);
// 先收集所有非 flag token，再按组决定 command 长度：
//  有 action 的组 → [group, action]，其余 token 全为 positional
//  其他组        → [group]，其余 token 全为 positional
```

同时把 `--state`、`--kit`、`--from` 等新 flag 加入 `valueFlags`，避免被当作布尔。

**回归**
- 手工冒烟：`sv tag add`、`sv note set`、`sv relation add`、`sv device invite`、`sv pair request/grant/accept`、`sv recovery-kit`、`sv recover`（本 README 的快速开始命令均实跑）
- 无自动化 CLI 测试（见 KNOWN-LIMITATIONS C2/D18）

## 13. `fetch` 解绑导致 Illegal invocation

**症状**
在某些运行时/测试注入 `fetchImpl` 时，请求抛 `TypeError: Illegal invocation`，同步全部失败；换回全局 `fetch` 又正常。

**根因**
把 `fetch` 存进实例字段后以 `this.fetchImpl(...)` 调用，`this` 变成实例；浏览器/undici 的 `fetch` 要求 `this` 为 `globalThis`（或 undefined）。

**修复**
`core/sync-engine/relay-client.ts`：

```ts
this.fetchImpl = (options.fetchImpl ?? fetch).bind(globalThis);
```

**回归**
- `tests/interoperability/http-relay.test.ts` → `http relay: two devices exchange encrypted data end to end`
- `tests/interoperability/http-relay.test.ts` → `revoked device cannot write, idempotent append, quota limits`

## 14. 重复内容 chunk 校验的性能退化

**症状**
导入大量**相同内容**的文件时，每个重复 chunk 都要重新读盘、解密并重算 BLAKE3；100k 级导入的时间随重复次数线性增长，而实际上对象只需验证一次。

**根因**
`ObjectStore.putChunk` 的 existing 分支为了"绝不信任已有对象"，每次都对整对象做 `readFile + verifyObject`。

**修复**
在进程内维护已验证集合：

```ts
if (this.verified.has(storageObjectId)) return { storageObjectId, storedSize: existing.size, created: false };
// 否则验证一次，成功后 this.verified.add(storageObjectId)
```

安全权衡：同一进程内只验证一次；**新进程首次使用仍会完整验证**，因此磁盘损坏/外部篡改会在下次打开时被发现。跨进程的"验证一次就永久信任"没有被引入。

**回归**
- `tests/unit/cas.test.ts` → `object store: encrypted round-trip, dedup, tamper rejection`（重复 put 不新建、篡改仍被拒）
- `tests/unit/vault.test.ts` → `vault: identical content is stored once and new versions form a DAG`
- 性能收益**未单独基准**（`npm run bench` 未在文档中运行，见 KNOWN-LIMITATIONS D6）

## 15. 时钟偏移下 pending 的严格序号判定

**症状**
模型测试给三台设备设置 +37 / −19 / +5 分钟的时钟偏移后，部分操作永久停在 `pending_ops`，或明明依赖已到达却不 apply；设备间无法收敛。

**根因**
把"下一条可应用的操作"与墙钟/HLC 排序混在一起判断。设备流的连续性只由**每设备 `seq`** 决定；HLC 只用于因果排序与显示，不能用来判断"是否缺前一条"。

**修复**
`SyncEngine.applyEnvelope` / `drainPending` 统一使用：

```ts
const expectedSeq = repo.lastAppliedSeq(deviceId) + 1;
if (envelope.seq > expectedSeq) { addPendingOp(...); return "deferred"; }
```

`drainPending` 同样只在 `row.seq === lastAppliedSeq(device_id) + 1` 时尝试；HLC 不参与该判断。测试时钟偏移只影响 `created_hlc` 排序，不影响 `seq` 链。

**回归**
- `tests/model-based/random-sync.test.ts` → `model-based: three offline-capable devices converge without losing content`（固定时钟偏移 + 随机离线/故障）
- `tests/security/malicious-server.test.ts` → `reordered and duplicated operations still converge`

## 16. FTS 按 UNINDEXED 列删除导致 O(n²)

**症状**
文件数达到 10 万级时，导入/重建索引越来越慢；每写入一个文件都要"删掉它的旧 FTS 行再插入"，总耗时呈超线性增长。`sv search` 本身不慢，但索引维护拖垮导入。

**根因**
`search_index` 是 FTS5 表，`file_id` 是 `UNINDEXED` 列。FTS5 的 `UNINDEXED` 列**不进入倒排索引**，因此

```sql
DELETE FROM search_index WHERE file_id = ?
```

只能全表扫描。每个文件一次全表扫描 → 总成本 O(n²)。

**修复**
- v5 迁移新增 `search_index_map(file_id TEXT PRIMARY KEY, rowid_value INTEGER NOT NULL UNIQUE)`；
- `indexDocument`：若 map 已有 rowid 则 `DELETE FROM search_index WHERE rowid = ?` 后按同一 rowid 重插；否则分配新 rowid 并写入 map；
- `removeDocument`：按 map 的 rowid 删除 FTS 行，再删 map 行；
- 迁移不回填 map（老库首次重建索引时逐文件分配新 rowid）；因此**老 FTS 行可能残留到该文件被重新索引为止**，这是已知的升级期残留。

**回归**
- `tests/unit/vault.test.ts` → `vault: tags, notes, relations and search`（搜索命中、无命中、索引过期标记）
- `scripts/bench.ts`（100k 元数据 + FTS；本文未运行，见 KNOWN-LIMITATIONS D6）
- 无专门的"FTS 删除复杂度"单元测试

## 17. listEntries 的逐行 N+1 查询

**症状**
`sv ls` / Web 列表 / `search` 在 10 万文件时冷启动明显变慢；SQLite 的 `prepare/step` 次数随文件数线性放大（每个文件 4 次额外查询），总体接近 O(n) 次往返但在 JS 层放大成数秒。

**根因**
`listEntries` 先查出文件行，再对每一行调用 `toEntry`；`toEntry` 内部又调用 `tagsOfFile`、`statusFor`、`pinnedFor`、`conflictFor`——每个文件 4 条 SQL，典型的 N+1。

**修复**
用一条带 CTE 的查询一次取完：

```sql
WITH ranked AS (...),          -- 每个 path_key 的赢家
     tag_agg AS (... GROUP_CONCAT(tag, char(31)) ...),
     conflict_agg AS (... COUNT(*) ...),
     stats AS (... 每个版本 total/present/pinned ...)
SELECT f.file_id, f.current_version_id, v.size, ...,
       t.tag_list, st.total, st.present, st.pinned, ca.n
FROM files f LEFT JOIN ...;
```

`entryFromRow` 只做纯映射；按 id 取少量条目时走 `entriesForFileIds` 的定向水合。

**回归**
- `tests/unit/vault.test.ts` → `vault: create, import, read round-trip...`、`vault: tags, notes, relations and search`
- `scripts/bench.ts`（本文未运行；不得引用未回填的数字）

## 18. 当前版本未去规范化

**症状**
列表/搜索的 SQL 里出现 `ROW_NUMBER() OVER (PARTITION BY file_id ORDER BY created_hlc DESC, version_id DESC)`；在 10 万文件、每个多版本的库上，每次列表都要对全部版本排序，冷启动超预算。

**根因**
"当前可见版本"没有存储，只能每次从 `file_versions`/`version_parents`/`version_selection` 现算；而它其实是可维护的派生状态。

**修复**
- v6 迁移：`ALTER TABLE files ADD COLUMN current_version_id TEXT`，用窗口函数回填，并建 `files_current_version` 索引；
- 写入路径维护：`version.put` 后 `setCurrentVersionIfNewer`（按 `created_hlc` 比较，只有更新才替换）；`version.select` 后 `setCurrentVersion`（显式选择优先）；
- 读路径：`ENTRY_SELECT` 直接 `LEFT JOIN file_versions v ON v.version_id = f.current_version_id`，不再每行计算窗口。

**不变量**：`current_version_id` = 显式选择（若存在且该版本仍存在）否则最新 head；损坏时可由 `file_versions` 重算。

**回归**
- `tests/unit/vault.test.ts` → `vault: identical content is stored once and new versions form a DAG`（版本链）
- `tests/unit/vault.test.ts` → `vault: rename, copy, delete and restore keep history and content`
- `scripts/bench.ts`（冷启动/列表；本文未运行）

## 19. 删除后无法按路径恢复、恢复后无路径

**症状**
`sv rm notes/a.md` 后 `sv restore notes/a.md` 报 `NOT_FOUND`；用 fileId 恢复成功但文件没有路径，`sv ls` 看不到；删除-修改冲突在恢复后仍留在冲突中心。

**根因**
- `resolveFileId` 只查活动路径，删除后的历史注册不可见；
- `file.restore` 只清 tombstone，不重新注册路径；
- `apply` 不关闭 `delete_modify` 冲突。

**修复**
`resolveFileIdForRestore` 回退到最近历史注册；`file.restore` 增加可选 `path`，apply 以 `${opId}#restore` 合成 op 重新注册并自动关闭 `delete_modify`；`Vault.restore` 默认使用最近历史路径。

**回归**
`tests/unit/vault.test.ts` → `vault: restore by path re-registers the file after deletion`；`tests/unit/conflict.test.ts` → `delete/modify: restore keeps the later edit and closes the conflict on every device`。

## 20. 文件与目录可占用同一路径

**症状**
先 `mkdir projects` 再 `import --to projects` 会创建同路径文件；`importDirectory --to <文件路径>` 也可创建目录，导致列表/同步歧义。

**修复**
`resolveFreePath` 与 `ensureDirectory` 都检查活动目录/文件注册；冲突时返回 `NAME_CONFLICT`（自动重命名也会避开目录）。

**回归**
`tests/unit/vault.test.ts` → `paths: files and directories cannot share a path, and case variants collide`。

## 21. 路径冲突失败方在列表中显示为 null

**症状**
两台设备并发创建同一路径后，冲突中心的双方都在，但列表里失败方 `path` 为 `null`。

**根因**
`listEntries` 的窗口查询只产出胜者；失败方没有行，未走 `displayPathFor` 回退。

**修复**
列表映射后对 `path === null` 的条目调用 `displayPathFor` 生成确定性冲突名（仅少量冲突条目，成本可控）。

**回归**
`tests/unit/conflict.test.ts` → `path conflict: resolving keep_both moves the loser and frees the path`。

## 22. `keep_both` 未释放原路径

**症状**
路径冲突选择"全部保留"后，失败方改名副本出现，但原路径仍被双方注册，冲突会再次出现。

**修复**
`keep_both` 先对失败方在原路径执行 `path.remove`，再以 `conflict.resolve` 的 `rename` 注册冲突名；apply 内自动收敛。

**回归**
同上路径冲突用例（断言两设备路径集合一致、无残留 path 冲突）。

## 23. 中文全文检索基本失效

**症状**
正文"个人语义数据中枢：本地优先……"搜"语义"/"本地优先"/"数据 中枢"均为 0 条。

**根因**
FTS5 `unicode61` 把整段中文当一个 token；用户按词/子串搜索无法命中。

**修复**
迁移 v7 改用 `trigram` 分词（≥3 字的任意子串，含 CJK）；新增 `search_docs` 影子表承载 1–2 字短查询的 AND 子串回退；新增 `sv reindex` 重建派生索引；旧库升级后需重建。

**回归**
`tests/unit/vault.test.ts` → `search: Chinese substring and multi-term queries work, and the index rebuilds`。

## 24. Web 持久解锁离线为空 / 多标签通知未发送 / 修改时间过滤错误

**症状与修复**
- 勾选"记住解锁"后断网刷新，列表为空：`startSession` 现在先回放 OPFS 缓存的签名信封，再尝试联网拉取；
- 勾选时没有立刻保存会话：变更处理器现在调用 `persistSession()`；
- 多标签只监听不广播：`pullOps` 成功后 `BroadcastChannel.postMessage("refreshed")`；
- `--after/--before` 用文件创建时间过滤：改为使用可见版本的 HLC（`modifiedHlc`）。

**回归**
`scripts/browser-e2e.mjs`（持久解锁 + 断网重载 + 离线下载）；`tests/unit/vault.test.ts` 搜索用例。

## 25. 根目录列表把嵌套文件当直接子项

**症状**
`listDirectory("")` 与 CLI `ls` 把 `docs/a.md` 当成根目录文件；FUSE 挂载后根目录出现不存在的 `a.md`/`n.txt`，属性全部是 `?`。

**修复**
根目录只返回 `path` 不含 `/` 的直接子项；新增单测锁定语义；FUSE 只按服务返回的 name 生成子路径。

**回归**
`tests/unit/vault.test.ts` → `directories: root listing contains only direct children`；`tests/interoperability/fuse.test.ts`。

## 26. FUSE release 异步提交覆盖后续截断

**症状**
`cp` 大文件后立即 `truncate -s 100`，最终文件仍是旧大小；内核可在 close 返回后才投递 release。

**修复**
在 `flush`（close 同步路径）提交脏句柄；`release` 仅在句柄仍存在时兜底提交；未 dirty 的句柄在 flush 时保留 staging，避免“create 后立刻 FLUSH”导致后续 write EBADF。

**回归**
FUSE 集成测试（copy → truncate → 重新读取长度）。

## 27. 打开 >1MiB 文件时预取被读上限截断

**症状**
以非 O_TRUNC 方式打开 1.5MB 文件再保存，文件被截成 1MiB（`readRange` 的 MAX_READ 上限被误用到 staging 预取）。

**修复**
`open_write` 改为按 chunk 流式复制完整基础版本（`copyVersionRangeToFile`），不再经过 FUSE 的单次读上限；`truncate` 同样流式复制。

**回归**
FUSE 集成测试的 1.5MB sha256 往返 + `vault.verify(deep)`。

## 28. ftruncate 与 close 提交竞态 / 提交后 inode 失效 / launcher 路径错误

**症状**
- `truncate` 后立即 `stat` 仍显示旧尺寸；关闭时旧 staging 又提交；
- 提交后目录项显示 `-?????????`，打开报 ENOENT；
- 从任意目录启动 mount 脚本时找不到 Rust 二进制（用 CWD 解析）。

**修复**
- `truncate_open`：在内核传入的写句柄上截断 staging，close 时提交；
- `setattr` 直接回复请求的 size（staging 尚未提交时）；
- 提交后不再丢弃 inode 映射；launcher 用 `import.meta.dirname` 解析仓库根。

**回归**
FUSE 集成测试（truncate 后 stat/内容）、`scripts/build-fuse.sh` + launcher 路径。

## 29. 原子替换丢失目标 FileId 与版本历史

**症状**
编辑器“写临时文件 → rename 覆盖”后，目标文件 FileId 变成临时文件的 id，旧历史挂在被 tombstone 的文件上。

**修复**
`replaceFile` 在目标存在时把源内容作为**目标文件的新版本**（复用 chunk、保留 FileId、parent=head），再 tombstone 源临时文件；目标不存在才走普通 rename。

**回归**
FUSE 集成测试断言 FileId 不变、版本数 +1。

## 30. 传输/检索/中继能力补全（续传、Web 全文、TLS）

**症状/缺口**
- 大对象下载中断后只能整块重下（任务书要求任意字节中断可恢复）；
- Web 检索只有路径/标签，正文全文缺失；
- 中继只能 HTTP，生产部署必须外挂代理。

**修复**
- `HttpRelayClient.headObject` + `getObject` 使用 `Range: bytes=<received>-` 续传，最终对象仍走 MAC/hash 校验；用人为截断的 fetch 测试；
- Web 在下载并验证文本文件后建立**本标签页内存全文索引**（不落盘），搜索覆盖已缓存正文；真实 Chrome 测试断言正文命中；
- 中继 `--tls-cert/--tls-key` 启用 HTTPS，返回 `https://` URL；集成测试用自签证书验证 `/health`。

**回归**
`tests/interoperability/http-relay.test.ts` → `object downloads resume...`、`optional TLS serves the same API`；`scripts/browser-e2e.mjs` → `full-text search (cached)`。

## 31. 虚拟盘句柄语义、目录重命名、CLI/查询优化

**症状**
- O_RDWR 打开已有文件后、首次写入前读取，返回空（基础内容只在首次写入时复制）；
- `touch`/创建后未 close 时 `stat`/`unlink`/`rename` 报不存在；
- unlink 后 close 又把文件名创建回来；
- rename 打开的句柄仍指向旧路径；
- `mv dir newdir` 不支持；
- 原子替换在目标存在未解决内容冲突时会静默建立“无父版本”，破坏 DAG；
- service `stat` 每次 getattr 都做全量目录列举；verify 每个对象一次 SQL；
- `ids` 单测偶发失败（UUID 组内出现 `-4`）。

**修复**
- 服务维护待提交创建视图；读句柄先按需预取；unlink 标记 orphan 并在 close 丢弃；rename/目录 rename 同步更新句柄与 pending 名字；父路径为文件返回 `ENOTDIR`。
- 新增 `Vault.renameDirectory`（子树移动 + 目录记录去重），FUSE/CLI 接入。
- 原子替换拒绝未解决冲突目标；解决后以目标为父生成新版本。
- service `stat` 用 SQL 判断目录；chunk/layout 有界 LRU；verify 孤儿检查一次加载映射；短查询水合上限。
- CLI 支持批量导入、`mv` 覆盖替换、`cat` 传 fileId。
- UUID 断言改为显式修改 version nibble。

**回归**
`tests/interoperability/vault-service.test.ts`（4 个用例）、`tests/interoperability/fuse.test.ts`（含目录 rename）、`tests/unit/conflict.test.ts`（替换冲突）、`tests/unit/protocol.test.ts`。

## 32. 远程水合、目录重命名父路径与 `..` inode

**症状**
- 通过虚拟盘读取 `RemoteOnly` 文件时直接 EIO，即使已配置中继；
- 目录重命名到不存在的新父目录下会“成功”但父目录不可见；
- `readdir` 的 `..` 使用当前目录 inode，`find` 等工具可能异常。

**修复**
- `vault-service --relay` 把中继地址写入 Vault 设置；范围读在 chunk 缺失时调用 `ensureLocalContent` 后重试；
- `renameDirectory` 校验目标父目录存在，并显式创建目标父链目录记录；
- FUSE `readdir` 计算真实父路径的 inode。

**回归**
`tests/interoperability/vault-service.test.ts` → `reading a remote-only file hydrates it from the relay`；`tests/unit/vault.test.ts` → `directories: rename moves the subtree and requires an existing parent`；FUSE 集成测试。

## 33. 列表查询窗口/聚合与基准 O(n²)

**症状**
- 100k 全量列表 3.5 s、峰值 RSS 968 MiB，接近预算；
- 基准 seeding 在 v8 维护逻辑下退化到 O(n²)（共享 chunk 每次刷新全量文件统计）。

**修复**
- schema v8：`path_winners` + `files.display_path/display_path_key` + `current_*_chunks` 缓存列；路径/版本/chunk 写入时增量维护，列表改为单表 join。
- 版本导入一次 `computeVersionStats` 写缓存；共享 chunk 的下载/固定才做批量 UPDATE。
- VaultDb prepared statement 缓存；关闭 mmap、cache 16 MiB（映射页计入 RSS）。
- 基准脚本修正：设置 current_version_id/统计，避免 O(n²) 与“无版本”假数据。

**回归**
`tests/unit/listing-cache.test.ts`；`scripts/bench.ts`（100k 冷启动 1791 ms / RSS 833 MiB）。

## 34. 回归测试总表

| # | 问题 | 关键回归测试 |
| --- | --- | --- |
| 1 | `created_by` | `vault: create, import, read round-trip...`；`manifest: valid manifest round-trips...` |
| 2 | 父版本 | `vault: identical content is stored once and new versions form a DAG` |
| 3 | 公钥编码 | `http relay: two devices exchange encrypted data end to end`；`device keys: sign/verify...` |
| 4 | 依赖误判 | `malicious relay: reordered and duplicated operations still converge` |
| 5 | 游标/pending | 同上；`crash consistency: every injected crash point...` |
| 6 | 路径冲突收敛 | `vault: name conflicts are explicit and never overwrite` |
| 7 | 搜索空命中 | `vault: tags, notes, relations and search` |
| 8 | 重试 nonce | `relay rejects replayed requests, oversized bodies, and unknown endpoints` |
| 9 | 对象覆盖/校验 | `object store: encrypted round-trip, dedup, tamper rejection`；`crash leftovers are cleaned` |
| 10 | 半文件（非原子） | `crash consistency: every injected crash point...`；`SIGKILL during repeated imports...` |
| 11 | 内存中继别名 | `tampered ciphertext is rejected and never adopted`；`tampered operations are rejected...` |
| 12 | CLI 解析 | 手工 CLI 冒烟（无自动化） |
| 13 | fetch 解绑 | `http relay: two devices exchange encrypted data end to end` |
| 14 | 重复 chunk 校验 | `object store: encrypted round-trip, dedup, tamper rejection`；DAG 用例 |
| 15 | 时钟偏移/pending | `model-based: three offline-capable devices converge...` |
| 16 | FTS 删除 O(n²) | `vault: tags, notes, relations and search`；`scripts/bench.ts`（未跑） |
| 17 | listEntries N+1 | `vault: create, import, read round-trip...`；`scripts/bench.ts`（未跑） |
| 18 | current_version 反规范化 | `vault: identical content ... DAG`；`scripts/bench.ts` |
| 19 | 删除恢复/路径 | `vault: restore by path re-registers...`；`delete/modify: restore keeps...` |
| 20 | 文件/目录路径冲突 | `paths: files and directories cannot share a path...` |
| 21 | 冲突名显示 | `path conflict: resolving keep_both...` |
| 22 | keep_both 释放原路径 | 同上 |
| 23 | CJK 全文检索 | `search: Chinese substring and multi-term queries...` |
| 24 | Web 离线/多标签/时间过滤 | `scripts/browser-e2e.mjs`；搜索单测 |
| 25 | 根目录列表 | `directories: root listing...`；FUSE 测试 |
| 26 | release 覆盖截断 | `fuse: real mount...` |
| 27 | 1MiB 预取截断 | 同上（1.5MB 往返） |
| 28 | ftruncate/inode/launcher | 同上 |
| 29 | 原子替换身份 | 同上（FileId/版本断言） |
| 30 | 续传/Web 全文/TLS | `object downloads resume...`；`optional TLS...`；浏览器 E2E |
| 31 | 句柄/目录/替换/CLI/查询 | `vault service: O_RDWR...`、`unlink while open...`、`rename while open...`、FUSE 测试、`atomic replace refuses...` |
| 32 | 远程水合/目录父路径/`..` | `reading a remote-only file...`、`directories: rename moves...`、FUSE 测试 |
| 33 | 缓存列/基准 O(n²) | `listing-cache: path and chunk stats...`；`scripts/bench.ts` |

**复跑命令**（Node 24 需要 glob，不能用目录）：

```bash
node --test 'tests/unit/*.test.ts'
node --test 'tests/model-based/*.test.ts'
node --test 'tests/security/*.test.ts'
node --test 'tests/interoperability/*.test.ts'
node --test 'tests/crash-consistency/*.test.ts'
```

2026-11-22 13:55 CST 全量结果：JS/TS **69/69 通过**（含真实 FUSE 挂载、服务句柄语义/远程水合、续传、TLS）；Rust `cargo test --locked` **6/6 通过**（两组命令见 README「测试」）。