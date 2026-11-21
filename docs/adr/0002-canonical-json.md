# ADR-0002：使用严格 canonical JSON 作为哈希与签名输入

- 状态：已接受
- 日期：2026-11-22
- 相关：任务书 §4.1/§4.2、§11.2（跨语言 test vectors）、§17.4
- 实现：`packages/protocol/canonical.ts`；调用点 `core/model/manifest.ts`、`core/crdt/ops.ts`、`core/crypto/keys.ts`、`packages/protocol/request-auth.ts`、`core/sync-engine/enroll.ts`

## 1. 背景

SemanticVault 的 `VersionId`、`format_digest`、操作信封签名、`payload_blake3`、中继请求签名、`envelope_hash`、`prev` 链，全部是"对某个结构化对象做哈希/签名"的结果。只要两个实现对该对象的**字节表示**有任何分歧，就会出现：

- 同一内容在两台设备得到不同 `VersionId`（同步永远无法收敛）；
- 签名校验在另一端失败（合法操作被判为伪造）；
- 中继的 `UNIQUE(vault_id, op_id)` 与客户端 `envelope_hash` 不一致（幂等重试变成冲突）。

任务书要求跨语言 test vectors 与固定格式，因此哈希输入必须是一个**被完全规定、可逐字节复现**的编码，而不是"JSON 大概长这样"。

## 2. 候选方案

| 方案 | 优点 | 致命问题 |
| --- | --- | --- |
| **严格 canonical JSON**（选中） | 无新依赖；人类可读、可直接 `JSON.parse` 调试；浏览器/Node/Rust/Go/Python 都能实现；与任务书示例 manifest 一致 | 需要自己规定并测试排序、数字、Unicode、拒绝规则 |
| CBOR（确定性编码） | 二进制紧凑；有 RFC 8949 确定性编码章节 | 需要新依赖与跨语言一致性审查；调试需额外工具；字段名短但收益在 P0 无意义；任务书示例用 JSON，切换会改变所有 test vectors |
| MessagePack | 生态广 | 整数/浮点/键序存在多义编码，确定性需额外约束 |
| protobuf | schema 演进强 | 需要 `.proto` 与代码生成；未知字段/默认值语义会让"字段存在性"变得暧昧；不适合作为内容身份 |
| 直接 `JSON.stringify` | 零成本 | 键序依赖插入顺序、数字格式依赖引擎、`undefined` 行为隐晦；**不可跨实现复现** |

P0 的对象都很小（manifest 最大 64 MiB 上限，实际通常 <几 MB；操作载荷 <1 MiB 备注上限），紧凑性不是瓶颈；**可复现性与可审计性**才是。故选择严格 canonical JSON。

## 3. 决策

所有哈希/签名输入使用下述 **SV-CJ/1** 编码：

### 3.1 规则（规范性）

1. **字节表示**：编码结果是 UTF-8 字节串；字符串值本身按 JSON 转义规则输出（见 3.2），不额外做 Unicode 归一化。
2. **对象**：键按 **UTF-16 code unit 升序**排序（等价于 JavaScript `Array.prototype.sort()` 默认字典序）；输出 `{"k":v,...}`，键与值之间、元素之间无任何空白。
3. **数组**：保持原顺序；输出 `[v,...]`，无空白。
4. **数字**：只允许 **安全整数**（`Number.isSafeInteger`）。输出十进制、无前导零、无 `+`、无小数点、无指数；`-0` 输出为 `0`。浮点、`NaN`、`±Infinity`、超出 2^53−1 的整数一律拒绝。
5. **字符串**：必须是良构 Unicode（不包含孤立代理项）；输出使用 `JSON.stringify` 的转义：`"`、`\`、`\b\f\n\r\t` 与控制字符转义，其余字符按原样输出（不转义非 ASCII）。
6. **字面量**：`null`、`true`、`false` 小写。
7. **对象类型**：只接受**普通对象**（原型为 `Object.prototype` 或 `null`）与数组；类实例、`Date`、`Map`、`Set`、`Uint8Array`、`BigInt`、函数、`Symbol` 一律拒绝。
8. **缺失值**：值为 `undefined` 的键、数组中 `undefined` 元素一律拒绝（不是跳过）。
9. **循环引用**：拒绝。
10. **重复键**：编码器不可能产生（JS 对象键唯一）；**解码侧必须显式拒绝重复键**（`JSON.parse` 默认后者覆盖前者，见 §5）。

### 3.2 转义细节（跨语言最容易踩的坑）

`JSON.stringify` 对字符串的行为是规范的一部分，但不同语言默认不同：

- 非 ASCII 字符（中文、emoji）在 JS 中**原样输出为 UTF-8**，不是 `\uXXXX`；
- 控制字符 `< 0x20` 使用短转义或 `\u00XX`；
- 孤立代理项在合法输入中已被拒绝，因此不会出现 `\ud800`；
- `/` 不转义。

实现者不得使用"把非 ASCII 转成 `\uXXXX`"的编码器（Python `json.dumps(ensure_ascii=True)` 默认如此），否则哈希必然不同。

### 3.3 拒绝项清单

| 输入 | 结果 |
| --- | --- |
| `NaN` / `Infinity` / `-Infinity` | `CanonicalJsonError: non-finite number` |
| `1.5`、`1e3` 形式的浮点 | `only safe integers are allowed` |
| `2**53` | 同上（非安全整数） |
| 孤立代理项 `"\ud800"` | `lone surrogate in string` |
| `undefined` 值/元素 | `undefined value` / `undefined array element` |
| 类实例、`Date`、`Map` | `only plain objects are allowed` |
| 循环引用 | `cyclic value` |
| 函数、`Symbol`、`BigInt` | `unsupported JSON value type` |

### 3.4 与哈希算法的组合

- 内容身份：`BLAKE3-256(canonicalBytes(...))`，十六进制小写 64 字符；
- 签名：`Ed25519(canonicalBytes(signingInput))`，签名以 base64url 传输；
- 摘要用于键/索引时同样输出小写十六进制。

## 4. 后果

### 4.1 正面

- **可复现**：给定对象，任何语言都能生成唯一字节串；`tests/unit/protocol.test.ts` 覆盖排序、空白、插入顺序无关、数字拒绝与非法输入拒绝。
- **可调试**：manifest 以 JSON 存于 SQLite（`manifests.manifest_json`），出问题可直接读。
- **无新依赖**：不引入 CBOR 库，减少供应链面。
- **字段存在性明确**：配合 manifest/操作 schema 的"未知字段拒绝"，不存在 protobuf 那种"默认值 vs 未设置"的歧义。

### 4.2 负面

- **性能**：字符串拼接 + UTF-8 编码比二进制编码多一次拷贝；对大 manifest（数十 MB）有可测开销（未做专项基准，NOT_RUN）。
- **实现纪律要求高**：UTF-16 排序、`JSON.stringify` 转义、安全整数这三条必须逐条对齐；任何"优化"（如改成按键的 UTF-8 字节排序）都会破坏兼容性。
- **不适合直接做通用序列化**：解码仍需要 schema 校验，canonical JSON 只规定"如何编码"，不规定"字段是否合法"。

## 5. 跨语言实现注意事项

1. **排序必须按 UTF-16 code unit**：对 BMP 字符，UTF-16 与 UTF-8 字节序在部分区间不同；对非 BMP（emoji）差异更明显。Rust 可先 `encode_utf16()` 再比较；Go 需把 `string` 转为 `[]uint16`；Python 需按 `s.encode('utf-16-be')` 比较。**不要**直接用 UTF-8 字节排序。
2. **数字必须是整数**：解析侧先拒绝 `1.0`、`1e0` 这类"数学上是整数"的写法（规范 JSON 允许，但 SV-CJ/1 不接受非整数词法）；建议在 `parse` 时保留词法或用"重编码后相等"校验。
3. **解码侧拒绝重复键**：`JSON.parse` 会静默取最后一个；需要自定义 parser 或 pre-scan。签名验证前的输入应来自**已验签的 canonical 字节**，而不是"重新序列化解析结果"。
4. **禁止 Unicode 归一化**：canonical JSON 层不做 NFC/NFKC；路径/标签的 NFC 是上层规则（`core/model/path.ts`、`tag` 校验），不要混入编码层。
5. **JSON 转义必须与 JS 一致**：尤其是非 ASCII 不转义、`\u2028/\u2029` 原样输出（JS 不转义它们）、`/` 不转义。
6. **错误必须 fail-closed**：任何不可 canonical 化的输入都拒绝，绝不"尽力序列化"。
7. **测试向量**：至少固定以下用例（本仓库已覆盖前四类）：键序无关、空对象/空数组、含中文与 emoji 的字符串、拒绝浮点/孤立代理项/`undefined`/类实例。

## 6. 何时重新考虑 CBOR

仅当满足全部条件时：出现 >100 MB 的频繁签名对象、移动端解析成为可测瓶颈、且已有跨语言 CBOR 确定性编码的独立评审与向量集。届时必须新增 `format_version` 并保留旧版本读取；不得原地替换编码。