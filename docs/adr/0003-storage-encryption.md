# ADR-0003：对象加密格式、AAD 绑定与 Vault 内去重

- 状态：已接受
- 日期：2026-11-22
- 相关：任务书 §4.1、§5.1、§9.1
- 实现：`core/crypto/aead.ts`、`core/cas/ids.ts`、`core/cas/objects.ts`、`core/cas/chunker.ts`

## 1. 背景

文件内容不可变、按内容寻址，同时要满足：

1. 中继只保存密文，无法读取内容；
2. 同一 Vault 内相同内容只存一份（去重），跨设备重复上传量为 0；
3. 中继不能对"任意猜测内容"计算对象标识（否则成为内容存在性 oracle）；
4. 密文不能被跨 Vault 重放，也不能被伪装成别的对象类型；
5. 上传前发现对象已存在时，不能盲目信任或覆盖。

## 2. 决策

### 2.1 标识

```text
ChunkId         = BLAKE3-256(plaintext_chunk)              // 64 位小写 hex，仅 Vault 内使用
StorageObjectId = HMAC-SHA256(VaultDedupKey, "chunk" || raw(ChunkId))   // 64 位小写 hex
```

- `VaultDedupKey = HKDF-SHA256(MasterKey, "semanticvault/key-hierarchy/v1", "sv1/dedup")`，与 `ContentKey` 独立；
- HMAC 输入是 `ASCII("chunk")` 与 **ChunkId 的 32 字节原始值**拼接（不是 hex 文本）；实现见 `kmac(dedupKey, "chunk", hexToBytes(chunkId))`；
- 中继只看到 `StorageObjectId`；没有 `VaultDedupKey` 就无法对猜测内容求值，因此不能做"这个文件在不在"的探测；
- 不同的 Vault 有不同的 `DedupKey`，**同一内容在不同 Vault 的 StorageObjectId 不同**，因此**不存在跨 Vault 去重**。

### 2.2 对象字节格式（format_version = 1）

```text
offset  size   field
0       1      version = 0x01
1       24     nonce（每次加密独立随机）
25      N      ciphertext
25+N    16     Poly1305 tag
```

- 总开销固定 **41 字节**（`OBJECT_OVERHEAD = 1 + 24 + 16`），因此 `stored_size = plain_size + 41`（manifest 校验强制此等式）；
- 使用 XChaCha20-Poly1305（24 字节扩展 nonce，随机生成，碰撞概率可忽略）；
- **对象本身自描述版本**，解密时版本不符报 `UNSUPPORTED_OPERATION`；长度小于 41 报 `MAC_VERIFICATION_FAILED`；
- 单对象硬上限 8 MiB（`MAX_OBJECT_BYTES`），与中继默认 `maxObjectBytes` 一致；chunker 的 `max` 上限为 64 MiB，但分块参数默认 4 MiB，配置到 >8 MiB 会与中继上限冲突（已知限制）。

### 2.3 AAD 绑定

```text
chunk 对象： "sv1/chunk/" + vaultId + "/" + storageObjectId
操作载荷：   "sv1/op/"    + vaultId + "/" + deviceId + "/" + seq + "/" + opId
设备私钥：   "sv1/device-key/" + deviceId
主密钥包裹： "sv1/master/" + vaultId
配对授权：   "sv1/pairing-grant/" + vaultId
```

作用：

- 密文从 Vault A 搬到 Vault B → AAD 不同 → 解密失败；
- 把 chunk 密文当作操作载荷 / 设备密钥 → AAD 不同 → 失败；
- 把设备 X 的第 7 条操作挪到第 8 条 → AAD 含 `seq`/`opId` → 失败；
- 中继即使替换对象路径，也无法让客户端接受错误内容。

### 2.4 随机 nonce + 上传前去重

加密是**随机化**的：同一明文两次加密得到不同密文。去重发生在密文之前：

1. 客户端流式分块，算 `ChunkId` 与 `StorageObjectId`；
2. 本地已有该 `StorageObjectId` → 重新读取本地对象并**验 MAC + 重算 ChunkId**，通过才复用（`putChunk` 的 existing 分支）；
3. 上传前向中继查询 `objects/missing`；已在远端则只标记 `uploaded_at`，不重复上传；
4. 若远端声称不存在而本地也没有 → 用新随机 nonce 加密后上传；
5. 若下载到已存在对象 → 先 `verifyObject`（MAC + 明文哈希），通过才原子落盘；不通过则报 `MAC_VERIFICATION_FAILED`/`HASH_MISMATCH`，**绝不覆盖、绝不引用**；
6. 并发写同一对象：临时文件 + `rename`，若目标已存在（`EEXIST`）则丢弃自己的临时文件，保留先到者（内容相同，密文可不同，但都能通过校验）。

**因此：相同内容只保留第一份验证通过的密文；不同上传会话不需要得到相同密文。**

### 2.5 落盘路径

```text
<vault>/objects/<sid[0:2]>/<sid>
<vault>/tmp/<random>.part        # 仅临时；启动/维护时可清理
```

写路径：临时文件 → `fsync(file)` → 读回并验 MAC/哈希 → `rename` → `fsync(dir)`（尽力而为）→ 元数据事务提交。崩溃只会留下 `.part` 或"对象已存在但元数据未提交"，后者由 GC/verify 发现。

## 3. 后果

### 3.1 正面

- 中继无法读取内容，也无法枚举"已知内容是否存在"；
- Vault 内去重对编辑友好（FastCDC 让局部修改只产生少量新 chunk）；
- 密文可安全地按 `StorageObjectId` 命名，中继无需额外索引；
- AAD 把"对象身份"与"用途/Vault/设备/序号"绑定，跨上下文重放不可行。

### 3.2 必须明示的泄露面

**同一 Vault 内暴露内容相等性**：拥有 Vault 读权限的人（包括中继如果与客户端合谋、或拿到了 `DedupKey` 的攻击者）可以判断"两个版本是否包含相同 chunk"。中继本身没有 `DedupKey`，但它能看到同一 `StorageObjectId` 被哪些操作引用、被访问多少次、对象大小——结合大小与时间可推断部分结构。

**不做跨 Vault 去重**：同一份文件在两个 Vault 中各存一份密文，存储放大是刻意接受的代价；换来的是不存在跨用户内容存在性 oracle。

**对象大小泄露**：密文长度 = 明文长度 + 41；中继可精确知道每个 chunk 的明文大小（分块参数默认 256 KiB–4 MiB）。这是流量分析的基础，无法在"按 chunk 去重"的前提下隐藏。

**P0 不压缩**：`plain_size + 41 == stored_size` 是硬校验。压缩会引入：压缩字节的确定性、解压炸弹、去重语义变化与格式版本升级；P0 明确禁用。未来若加压缩，必须新增格式版本、规定唯一确定性压缩字节，并重新评审去重与加密协议（任务书 §5.1）。

### 3.3 负面

- 每个对象多 41 字节开销（小 chunk 场景占比可观）；
- 随机 nonce 意味着"相同明文 → 不同密文"，因此**不能**用密文哈希做去重，必须额外维护 `ChunkId → StorageObjectId` 映射；
- `DedupKey` 泄漏 = 攻击者可对候选明文计算 StorageObjectId，从而在中继上做存在性测试（仍不能解密）。因此 `DedupKey` 与 `ContentKey` 必须同等保护，且不得下发给中继。

## 4. 备选方案与否决理由

| 方案 | 否决理由 |
| --- | --- |
| 确定性加密（SIV/固定 nonce） | 相同明文 → 相同密文，可跨 Vault 去重，但会把"内容相等"泄露给中继，且 nonce 重用风险高 |
| 直接用 `ChunkId` 作为远端对象名 | 中继可对已知内容做存在性探测；失去 Vault 域隔离 |
| 每个 chunk 独立内容密钥 | 密钥数量爆炸；需要额外的密钥分发与恢复复杂度 |
| 压缩后再加密 | P0 明确禁用；见上 |
| 跨 Vault 全局去重 | 内容存在性 oracle + 跨用户侧信道；任务书明令禁止 |

## 5. 测试与不变量

- `tests/unit/crypto.test.ts`：`XChaCha20-Poly1305 object format is stable (vector)` 固定了版本字节、nonce 位置、AAD 与密文字节；`any single-bit flip ... fails authentication` 对每个字节的两种 bit 翻转都必须失败；
- `tests/unit/cas.test.ts`：`object store: encrypted round-trip, dedup, tamper rejection` 验证 41 字节开销、重复 put 不新建、篡改拒绝、错误 ChunkId 拒绝、错误 StorageObjectId 拒绝；`crash leftovers are cleaned` 验证临时文件清理不影响已发布对象；
- `tests/security/malicious-server.test.ts`：恶意中继返回被篡改的密文时，客户端必须拒绝且文件保持 `remote`，不得标记为本地可用。

不变量：

1. `stored_size == plain_size + 41`（manifest 与操作双重校验）；
2. 任何被引用的对象，落盘前必须通过 MAC 与 ChunkId 校验；
3. 已存在的对象永不覆盖；
4. 同一 Vault 内 `ChunkId ↔ StorageObjectId` 是双射（HMAC 输入唯一）。