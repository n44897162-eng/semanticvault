# SemanticVault 线格式与内容格式规范（protocol = 1）

> 本文是规范级描述，目标是让另一个实现（Rust/Go/Kotlin/C#）能逐字节复现本仓库的行为。所有字段名、哈希输入与拒绝条件以代码为准：`packages/protocol/canonical.ts`、`packages/protocol/ids.ts`、`core/model/manifest.ts`、`core/cas/fastcdc.ts`、`core/crypto/aead.ts`、`core/crdt/ops.ts`、`core/crdt/op-util.ts`、`packages/protocol/errors.ts`。
>
> 未在此文出现的字段一律视为**未知字段**，实现必须拒绝（fail-closed），不得忽略。

## 目录

- [1. 版本常量](#1-版本常量)
- [2. 标识符编码](#2-标识符编码)
- [3. canonical JSON（SV-CJ/1）](#3-canonical-jsonsv-cj1)
- [4. 文件 manifest 与版本哈希](#4-文件-manifest-与版本哈希)
- [5. 分块：FastCDC](#5-分块fastcdc)
- [6. 存储对象（chunk 密文）](#6-存储对象chunk-密文)
- [7. 操作与签名信封](#7-操作与签名信封)
- [8. 中继 HTTP 协议](#8-中继-http-协议)
- [9. 错误码](#9-错误码)
- [10. 协议版本与能力协商](#10-协议版本与能力协商)
- [11. 跨实现验收清单](#11-跨实现验收清单)

## 1. 版本常量

| 常量 | 值 | 位置 | 说明 |
| --- | --- | --- | --- |
| `VAULT_FORMAT_VERSION` | `1` | `core/vault-api/vault.ts` | `vault.json` 的 `format_version` |
| `MANIFEST_FORMAT_VERSION` | `1` | `core/model/manifest.ts` | manifest 的 `format_version` 与 `format_digest` 的 `manifest_format` |
| `OBJECT_FORMAT_VERSION` | `1` | `core/crypto/aead.ts` | 对象首字节 |
| `PROTOCOL_VERSION` | `1` | `core/crdt/ops.ts` | 操作 payload 的 `format_version` 与信封的 `protocol` |
| 密钥文件 `format_version` | `1` | `core/crypto/keys.ts` | `vault.key` |
| 请求签名域 | `sv1/request` | `packages/protocol/request-auth.ts` | 签名 payload 的 `domain` |
| 恢复套件 `format_version` | `1` | `apps/cli/main.ts`（`recovery-kit`） | 离线 kit 文件 |
| SQLite schema | `4` | `core/metadata/schema.ts` | 数据库内部，不是线格式 |

所有版本字段都是**精确匹配**：不等于当前值即拒绝（`UNSUPPORTED_OPERATION`），没有"向上/向下兼容猜测"。

## 2. 标识符编码

全部为小写 ASCII，可直接用作文件名、SQL 键与 URL 段。

| 标识 | 语法 | 字节 | 构造 |
| --- | --- | --- | --- |
| VaultId | `vlt_[0-9a-f]{32}` | 16 | CSPRNG 随机 128-bit |
| DeviceId | `dev_[0-9a-f]{32}` | 16 | `BLAKE3-256(ed25519_public_key)[0..16]` 的 hex |
| FileId | RFC 4122 v4 UUID 小写 | 16 | 随机；重命名/移动不变 |
| VersionId | `[0-9a-f]{64}` | 32 | 见 §4.3 |
| ChunkId | `[0-9a-f]{64}` | 32 | `BLAKE3-256(明文 chunk)` |
| StorageObjectId | `[0-9a-f]{64}` | 32 | `HMAC-SHA256(DedupKey, "chunk" ‖ ChunkId_raw)` |
| OperationId | `op_<DeviceId>:[1-9][0-9]{0,15}` | — | `op_` + 设备 ID + `:` + 十进制 seq |
| 序号 `seq` | 安全整数 ≥ 1 | — | 每设备单调 +1，从 1 开始 |
| HLC 文本 | `[0-9]{15}.[0-9]{9}.dev_[0-9a-f]{32}` | — | 见 §3.3 |

注意：

- `DeviceId` 只取公钥摘要的**前 16 字节**（128-bit），不是完整 32 字节；
- `StorageObjectId` 的 HMAC 输入是 ChunkId 的**原始 32 字节**，不是 64 字符 hex 文本；
- `OperationId` 的 seq 与信封 `seq` 必须一致（客户端与中继都校验）；
- 所有 ID 解析失败都是 `CORRUPT_METADATA`，不是 `NOT_FOUND`。

## 3. canonical JSON（SV-CJ/1）

所有哈希与签名输入均为 SV-CJ/1 的 UTF-8 字节。规则与理由见 [ADR-0002](../adr/0002-canonical-json.md)；此处只列规范要点：

```text
object      := "{" (key ":" value) ("," key ":" value)* "}"     // 无空白
array       := "[" value ("," value)* "]"
key         := JSON string，按 UTF-16 code unit 升序
number      := 十进制安全整数（无小数点/指数/前导零；-0 → "0"）
string      := JSON.stringify 转义（非 ASCII 原样 UTF-8）
literal     := "null" | "true" | "false"
```

拒绝：浮点、`NaN`/`±Infinity`、非安全整数、孤立代理项、`undefined`、类实例、循环引用、`BigInt`/`Symbol`/函数。

### 3.1 HLC 编码

```text
encodeHlc({wall, counter, device}) = wall(15 位左补零) "." counter(9 位左补零) "." device
例：001795289261922.000000000.dev_d91956b8c7364597229a1b8692e14a2b
（wall 为 15 位：001795289261922；counter 为 9 位；device 为 dev_ + 32 hex）
```

- `wall` 是毫秒 Unix 时间；`counter` 上限 999 999，超出则 `wall+1, counter=0`；
- 字典序 == 逻辑序（定长补零），因此可直接用于 SQLite 字符串比较与 `ORDER BY`；
- 接收远端 HLC 时必须先合并并持久化，再 apply 该操作（`hlcReceive` / `observeHlc`）。

## 4. 文件 manifest 与版本哈希

### 4.1 逻辑结构（实际存储为 canonical JSON）

```json
{
  "format_version": 1,
  "file_id": "UUID",
  "version_id": "64hex",
  "parent_version_ids": ["64hex"],
  "size": 12345,
  "content_blake3": "64hex",
  "chunker": {"algorithm": "fastcdc", "min": 262144, "avg": 1048576, "max": 4194304},
  "chunks": [{"ordinal": 0, "chunk_id": "64hex", "plain_size": 1048576, "stored_size": 1048617}],
  "content_type": "text/plain",
  "created_by": "dev_...",
  "format_digest": "64hex"
}
```

> 示例中的 `stored_size` 只是示意：恒等式为 `stored_size = plain_size + 41`。

### 4.2 `format_digest`

```text
format_digest = BLAKE3-256( canonicalBytes({
  manifest_format: 1,
  chunker: { algorithm, min, avg, max },
  chunks: [ { ordinal, chunk_id, plain_size }, ... ]     // 不含 stored_size
}) )
```

### 4.3 `version_id`

```text
identity = {
  format_version, file_id,
  parent_version_ids: 升序排序后的数组,
  size,
  content_blake3,
  chunker: { algorithm, min, avg, max },
  chunks: [ { ordinal, chunk_id, plain_size }, ... ],    // 不含 stored_size
  content_type,
  created_by
}
version_id = BLAKE3-256( canonicalBytes({ ...identity, format_digest }) )
```

关键性质（实现必须一致）：

1. **`stored_size` 不参与身份**：加密封装变化不改变内容身份；
2. **`created_by` 参与身份**：同一内容由不同设备写入会得到不同 `VersionId`。这是当前格式的既定行为（不是 bug），影响是"跨设备同内容不同版本"，但 chunk 级去重仍然有效；
3. **父版本排序后参与**：`parent_version_ids` 必须升序且去重，顺序不影响哈希；
4. `version_id` 与 `format_digest` 都是 64 位小写 hex。

参照实现：

```ts
computeFormatDigest(m) = blake3Hex(canonicalBytes({
  manifest_format: 1, chunker: m.chunker,
  chunks: m.chunks.map(c => ({ordinal: c.ordinal, chunk_id: c.chunk_id, plain_size: c.plain_size})),
}))
computeVersionId(m, formatDigest) = blake3Hex(canonicalBytes({...manifestIdentity(m), format_digest: formatDigest}))
```

### 4.4 校验规则（`validateManifest`）

| 规则 | 违反时 |
| --- | --- |
| 必须是普通对象，字段集合精确等于 11 个已知字段 | `CORRUPT_METADATA: unknown field` |
| `format_version == 1` | `unsupported format_version` |
| `file_id` 是 v4 UUID；`version_id`/`format_digest`/`content_blake3` 是 64 hex | `bad ...` |
| `created_by` 是 `dev_...` | `bad created_by` |
| `parent_version_ids`：数组、≤64、元素合法、**已升序**、无重复 | 对应错误 |
| `size`：安全整数 ≥ 0 | `bad size` |
| `content_type`：`type/subtype` 正则、长度 ≤255 | `bad content_type` |
| chunker：`algorithm == "fastcdc"`、`1024 ≤ min`、`2*min ≤ avg`、`2*avg ≤ max`、`max ≤ 64 MiB` | `invalid chunker parameters` |
| chunks：数组、≤1 000 000、ordinal 从 0 连续、chunk_id 合法、`plain_size ≤ max`、`stored_size == plain_size + 41`、**非末尾 chunk 的 `plain_size ≥ min`** | 对应错误 |
| `Σ plain_size == size`；空文件 chunks 为空；非空文件 chunks 非空 | `chunk sizes sum to ...` / `empty files ...` |
| `format_digest` 与 `version_id` 必须重算一致 | `does not match the manifest content` |
| canonical JSON 长度 ≤ 64 MiB | `manifest too large` |

补充：相邻 chunk 的 `chunk_id` 不得相同（长度 >1 时），用于发现分块实现错误。

### 4.5 manifest 的存储

- 本地：`manifests(version_id, manifest_json, manifest_digest)`，`manifest_json` 即 canonical JSON；
- 远端：manifest **不单独上传**；它由 `version.put` 操作中的字段在每台设备本地重建，并用 `version_id` 校验。这样 manifest 不需要额外的加密对象，也不会出现"manifest 与操作不一致"的第二真相。

## 5. 分块：FastCDC

### 5.1 参数

```ts
{ algorithm: "fastcdc", min: 262144, avg: 1048576, max: 4194304 }   // 默认：256 KiB / 1 MiB / 4 MiB
```

约束：`min ≥ 1024`、`avg ≥ 2*min`、`max ≥ 2*avg`、`max ≤ 64 MiB`；`avgBits = round(log2(avg))` 必须在 `[10, 28]`。

### 5.2 gear 表（必须逐位一致）

```text
seed = 0x53565f6661737463        // ASCII "SV_fastc"
state = seed
for i in 0..255:
    state = (state + 0x9e3779b97f4a7c15) mod 2^64
    z = state
    z = ((z XOR (z >> 30)) * 0xbf58476d1ce4e5b9) mod 2^64
    z = ((z XOR (z >> 27)) * 0x94d049bb133111eb) mod 2^64
    z = z XOR (z >> 31)
    GEAR[i] = low32(z)
```

固定向量（本仓库实测，可直接作为跨语言断言）：

```text
GEAR[0..7] = aa28ec8a 9982d618 2c9c3e40 a5babe9c 88dcc17e cd6f7a99 1ef85208 4534accf
```

### 5.3 掩码

```text
avgBits   = round(log2(avg))
maskSmall = (1 << min(avgBits + 2, 30)) - 1     // 在 avg 之前更难切
maskLarge = (1 << max(avgBits - 2, 8)) - 1      // 在 avg 之后更易切
```

默认参数：`maskSmall = 4194303 (2^22-1)`，`maskLarge = 262143 (2^18-1)`；
测试参数 `avg = 4096`：`maskSmall = 16383`，`maskLarge = 1023`。

### 5.4 切分算法

```text
findBoundary(bytes, start, available, state):
    if available < min: return 0            // 需要更多输入
    limit = min(available, max)
    hash = 0
    for i in [min, limit):
        hash = ((hash >>> 1) + GEAR[bytes[start+i]]) mod 2^32
        mask = (i < avg) ? maskSmall : maskLarge
        if (hash AND mask) == 0:
            candidate = i + 1
            rest = available - candidate
            if rest > 0 and rest < min: return 0   // 避免留下过小尾巴，等更多输入
            return candidate
    if available >= max: return max
    return 0
```

- 增量切分器 `ChunkSplitter` 保证"分块结果与读入块大小无关"（`tests/unit/cas.test.ts` 用 1/7/1023/4096/65536 字节块验证）；
- 末尾不足 `min` 的尾巴作为最后一个 chunk（允许小于 `min`）；
- 空输入产生 0 个 chunk。

## 6. 存储对象（chunk 密文）

```text
[0]       version = 0x01
[1,25)    24-byte nonce (随机)
[25,..)   ciphertext ‖ 16-byte tag
```

- AEAD：XChaCha20-Poly1305；明文为 chunk 原始字节；
- AAD：`ASCII("sv1/chunk/" + vaultId + "/" + storageObjectId)`；
- 总开销 41；长度 < 41 → `MAC_VERIFICATION_FAILED`；版本 ≠ 1 → `UNSUPPORTED_OPERATION`；
- 单对象 ≤ 8 MiB（本地与中继一致的硬上限）。

**固定测试向量**（`tests/unit/crypto.test.ts`，密钥/nonce/AAD/明文均固定）：

```text
key        = 0x01 * 32
nonce      = 0x02 * 24
aad        = "sv1/chunk/vlt_test/abc"
plaintext  = "semantic vault vector 1"
对象字节   = 01 ‖ 02*24 ‖ bf035b8ec403952e801700e41e2459e8a8b685c747c61a7ebb5713172e2b61638867b3827f3fe6
```

任何对 AEAD、nonce 位置或 AAD 的改动都会使该向量失败。

## 7. 操作与签名信封

### 7.1 操作种类（17 种）

```text
file.create     { file_id, path, content_type }
version.put     { file_id, version_id, parent_ids, size, content_blake3,
                  content_type, chunker, chunks[{chunk_id, plain_size}] }
path.register   { file_id, path }
path.remove     { file_id, path }
file.delete     { file_id, reason (≤200) }
file.restore    { file_id }
version.select  { file_id, version_id }
tag.add         { file_id, tag (≤64, NFC, 无控制字符) }
tag.remove      { file_id, tag, observed[op_id] }        // Add-Wins OR-Set
note.set        { file_id, text (≤1 MiB, NFC), prev: op_id|null }
relation.add    { source_id, relation_type (^[a-z][a-z0-9_.-]{0,31}$), target_id }
relation.remove { source_id, relation_type, target_id, observed[op_id] }
conflict.resolve{ conflict_id, resolution: keep_a|keep_b|keep_both, rename?{file_id,to_path} }
device.add      { device_id, public_key (base64url), name (≤128) }
device.revoke   { device_id, reason (≤200) }             // 设备不能撤销自己
directory.create{ path }
directory.remove{ path }
```

所有 `data` 对象都是**封闭字段集**：多一个字段即 `unknown field ... for <kind>`。路径在进入操作前必须通过 `normalizeVaultPath`（见 [capability-matrix](capability-matrix.md)）。

### 7.2 payload 明文

```json
{ "format_version": 1, "kind": "file.create", "hlc": "<15.9.dev>", "device": "dev_...", "data": { ... } }
```

canonical JSON 后作为 AEAD 明文；AAD 为：

```text
"sv1/op/" + vaultId + "/" + deviceId + "/" + seq + "/" + opId
```

### 7.3 信封

```json
{
  "protocol": 1,
  "vault_id": "vlt_...",
  "device_id": "dev_...",
  "seq": 1,
  "op_id": "op_dev_...:1",
  "prev": null,
  "nonce": "48 hex chars (24 bytes)",
  "payload": "base64url(ciphertext ‖ tag)",      // 不含 version 与 nonce
  "payload_blake3": "64hex",                     // BLAKE3(ciphertext ‖ tag)
  "sig": "base64url(Ed25519 signature)"
}
```

签名输入（canonical JSON）：

```json
{ "protocol": 1, "vault_id": "...", "device_id": "...", "seq": 1,
  "op_id": "op_...:1", "prev": null, "nonce": "48hex", "payload_blake3": "64hex" }
```

注意：

- 签名**不直接覆盖** `payload` 字段，而是覆盖 `payload_blake3`；`payload_blake3` 又绑定密文字节，因此等价于绑定载荷；
- `nonce` 在信封里是 hex（48 字符），在字节层是 24 字节；
- `prev` 是**同一设备上一条信封的 `envelope_hash`**，首条为 `null`；
- `envelope_hash = BLAKE3-256(canonicalBytes(整个信封对象，含 payload 与 sig))` 的小写 hex。

### 7.4 中继的强制校验（`RelayStore.appendOps`）

对每条信封：

1. `op_id` 已存在：若 `envelope_hash` 相同 → 计为 duplicate（幂等重试）；不同 → `ALREADY_EXISTS`（同 ID 不同内容，视为攻击/损坏）；
2. 设备必须是本 Vault 成员且未撤销，否则 `PERMISSION_DENIED` / `DEVICE_REVOKED`；
3. `seq == device.last_seq + 1`，否则 `DEPENDENCY_MISSING`；
4. `prev == device.last_envelope_hash`，否则 `PERMISSION_DENIED`（链断裂）；
5. `BLAKE3(base64url_decode(payload)) == payload_blake3`，否则 `HASH_MISMATCH`；
6. 整批操作在一个 `BEGIN IMMEDIATE` 事务内提交，任一条失败整批回滚；
7. 批量上限默认 500 条（`maxOpsPerBatch`）。

客户端不信任中继：收到信封后独立验签、校验 payload 哈希、解密、schema 校验，并检查 `prev` 链与 `seq` 连续性；`seq` 跳跃时进 `pending_ops` 而不是强行 apply。

### 7.5 客户端幂等与依赖

- `metadata_ops` 以 `UNIQUE(device_id, seq)` 与 `PRIMARY KEY(op_id)` 保证重复信封不会产生第二条记录；
- 依赖缺失（文件/父版本/设备公钥未到）→ `DEPENDENCY_MISSING` → 信封写入 `pending_ops`，游标**可以**越过它（因为它已持久化）；
- `pending_ops.attempts` 达到 5 后隔离并上报 `MERGE` 阶段 issue，不丢弃；
- 每设备 `device_streams.last_seq` 记录已 apply 的最大 seq。

### 7.6 只读 Web 投影（第二实现）

浏览器没有 SQLite，`core/crdt/projection.ts` 用同一套 `openEnvelope` + `VaultOp` 语义，把签名操作日志投影成文件/版本/标签/冲突视图。它必须与 SQL `applyOperation` 保持一致：

- 同样验签、校验 `payload_blake3`、解密、校验 `prev` 链与 `seq`；
- 未知设备 → 视为依赖缺失并 `deferred`；`device.add` 到达后学到公钥并 drain；
- **只读**：不产生新操作，不写 OPFS 明文（只缓存签名信封与密文对象）。

当前**没有** `tests/unit/projection.test.ts`（源码注释提到但文件不存在），因此两个实现的等价性只由浏览器 E2E 间接覆盖；新增操作种类时必须同时改两处，否则 Web 会以 `deferred` 卡住或抛 `CORRUPT_METADATA`。

## 8. 中继 HTTP 协议

### 8.1 请求认证

每个请求（除 `/health`、`/v1/health`、静态资源、`OPTIONS`）必须带：

```text
x-sv-device:    dev_...
x-sv-vault:     vlt_...
x-sv-timestamp: 毫秒 Unix 时间（十进制）
x-sv-nonce:     16–64 位小写 hex
x-sv-signature: base64url(Ed25519)
```

签名输入（canonical JSON）：

```json
{ "domain": "sv1/request", "device_id": "...", "vault_id": "...", "method": "POST",
  "path_and_query": "/v1/vaults/vlt_.../ops", "timestamp": 1795289261922,
  "nonce": "16hex...", "body_blake3": "64hex" }
```

- `method` 大写；`path_and_query` 含查询串；
- `body_blake3 = BLAKE3(原始 body 字节)`，无 body 时为 BLAKE3(空串)；
- 时间窗 ±5 分钟（`AUTH_MAX_SKEW_MS`），超出 `PERMISSION_DENIED`；
- nonce 按设备缓存 10 分钟，重复即 `PERMISSION_DENIED`（重放）；
- 客户端每次重试生成**新的时间戳与 nonce**（重试是新请求）。

### 8.2 端点

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/health`、`/v1/health` | `{ok:true, service:"semanticvault-relay", time}`，无需认证 |
| GET | `/v1/diagnostics` | 仅返回 Vault 数量与说明，不含内容元数据 |
| POST | `/v1/vaults` | 创建 Vault；body `{vault_id, device:{device_id, public_key, name}}`；设备自签名 |
| POST | `/v1/vaults/:vaultId/devices` | 设备入网；body `{device, enrollment:{authorizer, expires_at, nonce, signature}}` |
| POST | `/v1/vaults/:vaultId/recover` | 恢复入网；body `{proof, device:{device_id, public_key, name}}`；**不需要设备签名**，proof 即凭据 |
| POST | `/v1/vaults/:vaultId/devices/:deviceId/revoke` | 撤销；不能撤销自己 |
| GET | `/v1/vaults/:vaultId/head` | `{head_seq, devices, objects, bytes}` |
| POST | `/v1/vaults/:vaultId/ops` | `{envelopes:[...]}` → `{accepted, duplicated, head_seq}`，单批 ≤500 |
| GET | `/v1/vaults/:vaultId/ops?since=N&limit=M` | `{envelopes:[{serverSeq, envelope}], headSeq}`，`limit ≤500` |
| POST | `/v1/vaults/:vaultId/objects/missing` | `{ids:[sid,...]}` → `{missing:[...]}`，≤10 000 个 |
| PUT | `/v1/vaults/:vaultId/objects/:sid` | 上传密文；新建 201，已存在 200；body ≤8 MiB |
| GET/HEAD | `/v1/vaults/:vaultId/objects/:sid` | 下载；支持 `Range: bytes=a-b` → 206 + `Content-Range` |
| GET | `/v1/vaults/:vaultId/stats` | 同 head 的统计 |

`sid` 必须是 64 位小写 hex，否则 `PERMISSION_DENIED`（防止路径穿越）。静态资源仅在 `--web <dir>` 时提供，带严格 CSP 与路径逃逸检查。

### 8.3 恢复证明（recovery proof）

```text
recoveryKey = HKDF-SHA256(ikm=MasterKey, salt=ASCII("sv1/recovery"), info=ASCII("sv1/recovery"), 32)
proof       = HMAC-SHA256(recoveryKey, ASCII("recover:" + vaultId))     // 64 hex
recovery_hash（中继）= BLAKE3(ASCII(proof)) 的 hex                     // 中继只存这个
```

- 创建 Vault 时可附带 `recovery_proof`（`POST /v1/vaults`），中继保存其 BLAKE3；**没有登记 `recovery_hash` 的 Vault 不能走恢复端点**；
- `POST /v1/vaults/:id/recover` 比较 `BLAKE3(ASCII(proof))` 与登记的 `recovery_hash`（字符串比较，非密钥比较），通过则把 `device` 加入 `devices`（若 device_id 已存在则幂等返回）；
- `recoveryKey` 与 `ContentKey`/`DedupKey`/`OpKey`/`DeviceWrapKey` 独立；中继拿到 `recovery_hash` 也无法反推 proof 或 MasterKey；
- proof 是**bearer 凭据**：明文 HTTP 上截获即可重放，必须 TLS；中继对恢复端点没有单独速率限制；
- 已撤销设备不会因恢复自动复活（`addDevice` 不修改 `revoked_at`），但持有 proof 的人可以登记**新的** device_id。

### 8.4 默认限额

| 限额 | 默认值 |
| --- | --- |
| 每 Vault 字节配额 | 10 GiB |
| 每 Vault 对象数 | 250 000 |
| 单对象大小 | 8 MiB |
| 单批操作 | 500 |
| 单请求 body | 64 MiB |
| 速率 | 每设备令牌桶：容量 120，回填 40/s，上限 240 |

超限分别返回 `QUOTA_EXCEEDED`（429）或 `UNSUPPORTED_OPERATION`（400）。

## 9. 错误码

19 个统一错误码（`packages/protocol/errors.ts`），每个都带 `code`、`message`、`hint`、`retryable`：

```text
VAULT_LOCKED               401    DEVICE_REVOKED             403
PERMISSION_DENIED          403    NOT_FOUND                  404
REMOTE_ONLY                409    ALREADY_EXISTS             409
NAME_CONFLICT              409    CONTENT_CONFLICT           409
STALE_VERSION              409    HASH_MISMATCH              400
MAC_VERIFICATION_FAILED    400    DISK_FULL                  507
QUOTA_EXCEEDED             429    NETWORK_UNAVAILABLE        503
SYNC_PAUSED                409    DEPENDENCY_MISSING         409
UNSUPPORTED_OPERATION      400    CORRUPT_METADATA           500
OUTCOME_UNKNOWN            500
```

默认 `retryable = true` 的只有：`NETWORK_UNAVAILABLE`、`OUTCOME_UNKNOWN`、`DEPENDENCY_MISSING`、`QUOTA_EXCEEDED`。其余默认不可重试——重试不会让口令变对，也不会让哈希变一致。

中继把错误码映射到上表 HTTP 状态；`status >= 500` 才写 error 级日志。客户端不把"HTTP 200"当作成功：必须校验响应结构、验签/验哈希后才算完成。

## 10. 协议版本与能力协商

**当前 `protocol = 1`，且没有能力协商端点。**

- 版本以字段形式存在：信封 `protocol`、payload `format_version`、对象首字节、manifest `format_version`、请求域 `sv1/*`；
- 任何未知版本 → `UNSUPPORTED_OPERATION`，连接不会被"降级"；
- 中继不提供 `/v1/capabilities`，也不读取客户端能力声明；客户端与中继必须**同版本**才能工作；
- 前向兼容策略是"新增 `format_version` + 保留旧版本读取"，不是字段协商；
- 设备能力（能否读某版本、能否处理某操作）目前**没有**声明机制；新增操作种类必须同时升级两端，否则旧端会以 `unknown operation kind` 拒绝（fail-closed）。

这是 P0 的刻意简化：协商机制会引入"双方都声称支持但实现不一致"的灰区，比直接拒绝更危险。未来若实现协商，必须满足：能力是**可验证的行为**而不是自报字符串；未知必需能力必须导致明确拒绝。

## 11. 跨实现验收清单

1. SV-CJ/1 通过 `tests/unit/protocol.test.ts` 的全部断言（键序、无空白、插入顺序无关、安全整数、拒绝项）；
2. gear 表前 8 项与本文一致；
3. AEAD 固定向量逐字节一致；
4. 对同一组 `(file_id, parent_ids, chunks, created_by, content_type)` 生成相同 `format_digest` 与 `version_id`；
5. 能验证本仓库生成的 manifest（`validateManifest` 全部规则）；
6. 能验签并解密本仓库生成的操作信封，且 `envelope_hash` 与 `prev` 链一致；
7. 能对中继请求生成被本仓库中继接受的签名（时间窗 + nonce）；
8. 错误码与可重试性与 §9 一致；
9. 拒绝一切未知字段与未知版本，绝不"忽略后继续"；
10. 能用同样的 `HKDF`/`HMAC` 复算恢复证明，并与中继的 `recovery_hash` 比对一致（见 §8.3）；
11. 能通过 `core-rust/tests/vectors.rs` 的 6 项跨语言校验（直接读取 `fixtures/reference-data/vectors-v1.json`）：canonical JSON、BLAKE3、AEAD、密钥层级/StorageObjectId、FastCDC、manifest 身份。