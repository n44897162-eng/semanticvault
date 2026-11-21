# Runbook：备份、恢复与损坏诊断

- 适用：`sv backup` / `sv restore-backup` / `sv verify` / `sv gc`，以及"仅中继密文 + 恢复密钥"的目标流程
- 关联：[relay runbook](relay.md)、[schema 说明](../protocol/schema.md)、[已知限制](../KNOWN-LIMITATIONS.md)、[威胁模型 §4](../security/threat-model.md)

> 原则：**先停下写操作，再动数据**；**先备份现场，再尝试修复**；**绝不删库重建**。

三种恢复方式（不要混用）：

| 方式 | 前提 | 能做到 | 状态 |
| --- | --- | --- | --- |
| A. 本地备份 | 有 `sv backup` 目录 | 完整还原（含全部对象） | 已实测 |
| B. 恢复套件 | 有 kit + 口令 + 中继密文 | 重建 Vault、拉回全部操作与内容 | 已实测（端到端测试） |
| C. 仅中继密文 | 有 kit；**没有 kit 则不可能** | 同 B；"仅中继"不是独立方式，B 的前提就是 kit | B 的子集 |

**Windows / Android 端的恢复均 NOT_RUN**；`recover` 目前只有 Node CLI。

## 目录

- [1. 备份里到底有什么](#1-备份里到底有什么)
- [2. 场景 A：从备份目录恢复](#2-场景-a从备份目录恢复)
- [3. 场景 B：用恢复套件重建](#3-场景-b用恢复套件recovery-kit重建)
- [4. 场景 C：中继数据丢失或回滚](#4-场景-c中继数据丢失或回滚)
- [5. 场景 D：损坏诊断（sv verify）](#5-场景-d损坏诊断sv-verify)
- [6. 演练清单](#6-演练清单)

## 1. 备份里到底有什么

`Vault.backup(targetDir)` 生成：

```text
<backup>/
  vault.key                 # 口令包裹的 MasterKey + KDF 参数（仍是密文）
  vault.json                # vault_id / device_id / device_name / created_at
  devices/<deviceId>.key    # 该设备的签名私钥（用 DeviceWrapKey 包裹）
  metadata.sqlite           # VACUUM INTO 的一致快照（元数据唯一真相）
  objects/<xx>/<sid>        # 全部密文对象（优先硬链接，失败则复制）
  backup.json               # {vaultId, files, objects, bytes, databaseBlake3, createdAt}
```

要点：

- **备份未加密**（除对象本身与 key 文件外，`metadata.sqlite` 里有明文路径、标签、备注）。备份目录必须放在受控位置（权限 `0700`），或先放到全盘加密卷；
- `objects/` 用 `fs.link` 硬链接；**跨文件系统会退化为复制**（`fs.copyFile`），这不会破坏备份，但会占双倍空间；
- `databaseBlake3` 是 `metadata.sqlite` 的 BLAKE3，可用于校验备份未被截断；
- 备份**不含**中继侧数据（对象密文在本地也有一份时无需中继）。

## 2. 场景 A：从备份目录恢复

### 2.1 准备

```bash
export SV_PASSPHRASE='...'           # 或 --passphrase-file
# 确认目标目录不存在或为空（restore 拒绝非空目录）
ls -la /tmp/sv-restored 2>/dev/null || true
```

### 2.2 执行（已实测）

```bash
cd /root/dsh/semanticvault
node apps/cli/main.ts backup /tmp/sv-demo /tmp/sv-backup
node apps/cli/main.ts restore-backup /tmp/sv-backup /tmp/sv-restored
```

预期输出：

```text
backup written to /tmp/sv-backup
files: 1, objects: 1, bytes: 62 B
database blake3: a2e152fbcd42397f1387c70168762dc249928d84748035b26a45e781716b5eb9
restored vault vlt_... into /tmp/sv-restored
```

`restore-backup` 会：复制 `vault.key`/`vault.json`/`devices/*`/`metadata.sqlite`/`objects/` → 用口令打开 → 执行 `verify({deep:false})` → 若 `ok=false` 则锁库并报 `CORRUPT_METADATA`（已恢复的数据保留，供人工排查）。

### 2.3 验证

```bash
node apps/cli/main.ts verify /tmp/sv-restored
node apps/cli/main.ts verify /tmp/sv-restored --deep
node apps/cli/main.ts ls /tmp/sv-restored
node apps/cli/main.ts status /tmp/sv-restored
```

预期 `verify` 输出：

```text
versions: 1, chunks: 1, deep: false
integrity: OK
```

`--deep` 会重算整文件哈希（对 1 GiB 文件意味着完整读一遍，比较慢）。

### 2.4 失败处理

| 现象 | 处理 |
| --- | --- |
| `ALREADY_EXISTS: restore target ... is not empty` | 换一个空目录，或先移走现有数据 |
| `VAULT_LOCKED` | 口令错误；不要反复尝试，先确认备份来源 |
| `CORRUPT_METADATA: backup manifest does not match ...` | `backup.json` 与 `vault.json` 不配套（混了两次备份）；找回配套的那份 |
| `CORRUPT_METADATA: restored vault failed integrity checks` | 数据已恢复但校验失败；保留目录，按 §5 诊断，不要删除 |

## 3. 场景 B：用恢复套件（recovery kit）重建

这是"设备全丢、只剩中继密文 + 恢复套件"的恢复路径。**已实现并端到端测试**：`tests/interoperability/recovery.test.ts` 的 `disaster recovery: rebuild a vault from relay ciphertext + recovery key only`。

### 3.1 恢复套件里有什么

`sv recovery-kit <vaultDir> --out kit.json` 生成：

```json
{
  "format_version": 1,
  "vault_id": "vlt_...",
  "created_at": 1795289...,
  "key_file": { "format_version": 1, "vault_id": "...", "kdf": {...}, "wrap": {...}, "verifier": "..." },
  "devices": [
    { "device_id": "dev_...", "public_key": "64hex", "name": "...", "revoked_at": null }
  ]
}
```

- `key_file` 就是 `vault.key`：MasterKey 被 Argon2id 派生的 KEK 包裹，**仍需口令**才能解开；
- `devices` 只含**公钥**与显示名（信任锚），**不含任何私钥**；
- 文件以 `0600` 写入；它**不是**内容备份——没有中继/对象，kit 本身不能还原文件。

### 3.2 导出与保管

```bash
export SV_PASSPHRASE='...'
node apps/cli/main.ts recovery-kit /tmp/sv-demo --out /tmp/kit.json
# 提示：store it offline: it contains the wrapped vault master key and device trust anchors.
```

保管要求：

- 离线介质（U 盘/纸质二维码/密码管理器附件），不要和中继放在同一台机器；
- **kit + 口令 = Vault 的完全接管能力**（可登记新设备），按最高敏感级别保管；
- 没有轮换/销毁命令；套件泄露且口令弱时，唯一处置是新建 Vault 并迁移（见威胁模型 T14）。

### 3.3 重建步骤（已实测）

```bash
# 新机器 / 旧机器全毁后；目标目录必须为空
SV_PASSPHRASE='...' node apps/cli/main.ts recover /tmp/sv-recovered \
  --kit /tmp/kit.json --relay http://127.0.0.1:8787 --download-all
```

内部步骤：

1. 校验 `kit.format_version == 1`、`key_file.vault_id == kit.vault_id`；
2. 用口令 `unlockKeyFile` 解出 MasterKey，派生 Content/Dedup/Op/DeviceWrap；
3. `Vault.createJoined` 建新 Vault（新设备签名密钥，`trustedPeer` = kit 里第一台设备）；
4. 把 kit 中其余设备公钥写入 `devices`（信任锚，用于验证历史操作）；
5. `POST /v1/vaults/:id/recover`：提交 `proof = HMAC(HKDF(master,"sv1/recovery"), "recover:"+vaultId)` 与新设备公钥；中继比对 `BLAKE3(ASCII(proof))` 与登记的 `recovery_hash`，通过则登记设备；
6. `SyncEngine.runOnce()` 拉取 `ops?since=0` 并重建元数据；
7. `--download-all` 时对每个文件 `ensureLocalContent` 下载并逐 chunk 校验。

预期输出（测试与本机实跑一致）：

```text
recovered vault metadata: N ops fetched, N applied
device: dev_...
content downloaded: M chunk(s)
```

### 3.4 前提与失败模式

| 前提 | 不满足时 |
| --- | --- |
| 手上有 kit | 无法恢复；中继没有 MasterKey，`StorageObjectId` 不可逆 |
| 记得口令 | `VAULT_LOCKED`；口令无法绕过 |
| 中继仍保存该 Vault 的密文 | kit 只能恢复密钥与信任锚，内容在中继；中继数据丢了就只剩本地备份 |
| 创建 Vault 时登记过 `recovery_hash` | 老 Vault 报 `PERMISSION_DENIED: this vault has no recovery hash registered`；只能用本地备份或配对 |
| 中继可达 | `NETWORK_UNAVAILABLE`；本地 Vault 已创建，恢复中继后手工 `sync` 即可（不会重复登记） |
| proof 正确 | 错误 proof 被 `PERMISSION_DENIED: invalid recovery proof` 拒绝（测试覆盖） |

### 3.5 恢复后验证

```bash
SV_PASSPHRASE='...' node apps/cli/main.ts ls /tmp/sv-recovered
SV_PASSPHRASE='...' node apps/cli/main.ts verify /tmp/sv-recovered --deep
SV_PASSPHRASE='...' node apps/cli/main.ts cat /tmp/sv-recovered <path> --out /tmp/check.bin
cmp /tmp/check.bin <原始文件>     # 逐字节一致
```

### 3.6 明确不做 / NOT_RUN

- **Windows / Android 端的恢复**：没有这两个端的应用，`NOT_RUN`；`recover` 只能在 Node CLI（以及库 API）上跑。
- **恢复套件轮换/销毁/多份策略**：NOT_RUN。
- **无 kit 时凭"记忆中的口令"恢复**：不可能；口令只解 key file，不重建 key file。
- **中继侧"恢复审计/告警"**：NOT_RUN；中继只记录设备加入时间。
- **恢复套件的二维码/纸质编码**：NOT_RUN。

## 4. 场景 C：中继数据丢失或回滚

### 4.1 症状

- 设备 `sync` 成功但其他设备看不到新文件；
- `relay info` 的 `head` 比预期小；
- 中继 `/v1/diagnostics` 的 Vault 数/对象数异常。

### 4.2 为什么会发生

客户端把操作标记为 `uploaded=1` 后不再重传；若中继恢复到旧快照（或换了空中继），这些操作在服务端不存在，而客户端认为已上传 → **静默分歧**。当前**没有** `sv sync --reupload`，也没有"对比本地 `metadata_ops` 与中继 head"的校验命令。

### 4.3 临时处置（需人工，谨慎）

1. 停止所有设备同步；
2. 在中继上确认数据确实缺失（`/v1/vaults/<id>/head`、`stats`）；
3. 选一台**持有完整操作日志**的设备作为源；
4. 目前唯一不改代码的路径是：从该设备 `sv backup`，把备份作为"权威副本"，其他设备用 `restore-backup` 覆盖（会丢失各设备本地未上传的改动，必须先导出/确认）；
5. 或者等待实现"重置 uploaded 标志并重传"的维护命令（**NOT_RUN**）。

> `metadata_ops` 中 `uploaded=0` 的记录可用 `SELECT ... WHERE uploaded=0` 查看；手工 `UPDATE metadata_ops SET uploaded=0` 属于未支持的维护操作，必须先备份，且可能导致中继端 `ALREADY_EXISTS`（同 op_id 不同内容才会报错；相同信封会被计为 duplicate，通常是安全的）。在没有测试覆盖前，不建议把它写进标准流程。

## 5. 场景 D：损坏诊断（`sv verify`）

### 5.1 命令

```bash
node apps/cli/main.ts verify <vaultDir>            # 默认：校验 manifest + 已存在对象的 MAC
node apps/cli/main.ts verify <vaultDir> --deep     # 额外重算整文件哈希
node apps/cli/main.ts verify <vaultDir> --json     # 机器可读
echo $?                                            # 0=OK；2=发现问题
```

`verify` 检查：

| `kind` | 严重度 | 含义 | 处理 |
| --- | --- | --- | --- |
| `manifest_missing` | error | 版本存在但 manifest 行缺失 | 从备份恢复，或从对端重放该版本操作 |
| `manifest_invalid` | error | manifest 未通过 `validateManifest` | 同上；说明数据被改过或版本不兼容 |
| `missing_object` | error | 标记 `present` 但对象文件不存在 | 从对端/中继重新下载（`cat --download` 或 `ensureLocalContent`） |
| `chunk_mac_failed` | error | 对象存在但 MAC/哈希校验失败 | 删除该对象后重新下载；若对端也坏，从备份恢复 |
| `content_hash_mismatch` | error | 重组后整文件哈希不符（仅 `--deep`） | 同上；通常是对象被替换 |
| `orphan_object` | 报告项 | 对象未被任何版本引用 | 可安全 GC（`sv gc --force`，默认 24h 宽限） |
| `index_missing` | warning | 文件尚无索引文档 | `sv search` 会触发/等待索引；可重建 |
| `index_stale` | warning | 索引指向旧版本 | 重新索引（当前通过再次 import/写入或重建索引） |

### 5.2 对象级恢复

```bash
# 1) 先备份现场（即使已损坏）
node apps/cli/main.ts backup /tmp/sv-demo /tmp/sv-backup-before-repair

# 2) 重新下载缺失/损坏对象（需要有中继且对端仍有该对象）
node apps/cli/main.ts cat /tmp/sv-demo docs/notes.txt --download --out /tmp/check.bin

# 3) 再校验
node apps/cli/main.ts verify /tmp/sv-demo --deep
```

注意：`cat --download` 只处理**当前可见版本**；历史版本的对象需要库级 `ensureLocalContent(fileId)`（按可见版本）或从对端重放。当前没有 `sv verify --repair` 自动修复命令（NOT_RUN）。

### 5.3 索引重建

索引是派生数据。当前没有 `sv reindex` 命令；可行路径：

- 重新写入一次文件（会产生新版本，**不推荐**，会改变历史）；
- 或在库级删除 `search_index` 中该文件的行并重新入队 `index_jobs`（需要维护脚本，NOT_RUN）；
- `verify` 的 `index_missing`/`index_stale` 是 warning，不影响文件正确性。

### 5.4 不要做的事

- 不要 `rm metadata.sqlite` 后重开（会丢全部元数据，对象变孤儿）；
- 不要手工改 `manifests.manifest_json`（`version_id` 重算会失败，且破坏审计）；
- 不要对损坏对象"修复"后继续使用（MAC 失败就是不可信，只能重新获取）；
- 不要在未备份时跑 `gc --force`（会删未引用对象；虽然理论上可重建，但需要源数据仍在）。

## 6. 演练清单

建议每季度做一次（在临时目录，不碰真实 Vault）：

- [ ] `sv init` → 导入 ≥3 个文件（含一个 >1 MiB、一个中文路径、一个空文件）
- [ ] `sv backup` → 记录 `databaseBlake3`
- [ ] `sv restore-backup` 到新目录 → `verify --deep` 通过 → 逐文件比对内容
- [ ] 删除一个对象文件 → `verify` 报 `missing_object` → 从备份或中继恢复 → 再 `verify` 通过
- [ ] 翻转一个对象字节 → `verify` 报 `chunk_mac_failed` → 重新下载 → 通过
- [ ] 停中继 → 设备写入 → `sync` 失败但本地 `readFile` 正常 → 启中继 → `sync` 成功
- [ ] 中继恢复到旧快照 → 记录现象（预期：静默分歧，且当前无自动修复）
- [ ] 记录每一步的实际输出与耗时；**未执行的项写 NOT_RUN，不要打勾**

> 当前仓库没有自动化恢复演练脚本；上述清单是人工流程。`tests/crash-consistency/crash.test.ts` 覆盖的是崩溃/磁盘满，**不是**备份恢复演练。