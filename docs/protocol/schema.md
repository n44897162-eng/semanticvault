# SQLite 元数据 schema 说明（schema v8）

> 本文逐表说明**写入者、事务边界、恢复方式与不变量**。表结构以 `core/metadata/schema.ts` 为准；迁移策略与备份见 [ADR-0004](../adr/0004-sqlite-schema-and-migrations.md)；查询层在 `core/metadata/repo.ts`。
>
> 任务书 §4.5 建议的表名与实现有少量差异：`path_state` 在本实现中是 `path_ops`（追加式操作日志）+ `active_paths` 视图（物化当前占用）；`devices` 表存在；`metadata_ops` 为操作日志。差异是有意的：追加式日志可重放、可审计，视图保证"当前路径"只有一个来源。

## 目录

- [0. 通用约定](#0-通用约定)
- [1. 迁移与元信息](#1-迁移与元信息)
- [2. 设备](#2-设备)
- [3. 文件与版本](#3-文件与版本)
- [4. 内容块与缓存](#4-内容块与缓存)
- [5. 路径、目录、选择](#5-路径目录选择)
- [6. 标签、备注、关系、删除](#6-标签备注关系删除)
- [7. 操作日志与同步状态](#7-操作日志与同步状态)
- [8. 冲突](#8-冲突)
- [9. 索引与检索](#9-索引与检索)
- [10. 其他表](#10-其他表)
- [11. 视图](#11-视图)
- [12. 崩溃恢复与事务纪律](#12-崩溃恢复与事务纪律)

## 0. 通用约定

- 所有表都是 `STRICT`（SQLite 严格类型）；时间戳为毫秒整数；HLC 为定长文本（见 [format.md](format.md#3-canonical-jsonsv-cj1)）。
- 外键全部开启（`PRAGMA foreign_keys=ON`），跨表删除用 `ON DELETE CASCADE`。
- **每个写操作都在 `VaultDb.tx()` 的 `BEGIN IMMEDIATE` 事务内**；`Repo` 方法不自开事务，复合操作（操作日志 + 物化视图 + 索引任务）因此原子。
- 恢复的一般原则：**数据库是元数据唯一真相，对象目录是不可变内容**。数据库损坏从 `sv backup` 快照恢复；对象缺失用 `sv verify --deep` 定位，再从持有内容的设备/中继重新获取。任何情况下不得"删库重建"。

## 1. 迁移与元信息

迁移序列（v1–v8）：`initial`、`directories-and-selection`、`object-upload-tracking`、`pending-op-diagnostics`、`fts-rowid-map`（+ `conflicts_by_file`/`files_by_deleted` 索引）、`current-version-column`（`files.current_version_id` + 回填 + `files_current_version` 索引）、`trigram-fulltext`（重建 `search_index` 为 trigram、新增 `search_docs`、重建 `search_index_map`）、`path-winners-and-file-stats`（`files.display_path/display_path_key/current_*_chunks` 与 `path_winners`，列表查询去掉窗口与聚合）。

### `schema_migrations`

| 列 | 类型 | 说明 |
| --- | --- | --- |
| `version` | INTEGER PK | 迁移序号 |
| `checksum` | TEXT | `BLAKE3-256(sql)` 小写 hex |
| `applied_at` | INTEGER | 应用时间 |

- **写入者**：`VaultDb.migrate()`，在每段迁移的同一事务内插入。
- **事务边界**：与迁移 SQL 同事务（`BEGIN IMMEDIATE` → SQL → 插入 → `COMMIT`）。
- **恢复**：校验和不符或版本高于程序 → 拒绝打开（`CORRUPT_METADATA`），从备份恢复。
- **不变量**：版本号连续且只增；已发布迁移的 SQL 文本不可变。

### `vault_meta`

| 列 | 说明 |
| --- | --- |
| `key` TEXT PK | `vault_id`、`format_version`、`created_at`、`chunker`、`hlc` |
| `value` TEXT | 值（`chunker` 为 canonical JSON；`hlc` 为编码文本） |

- **写入者**：`Vault.create/createJoined`（初始化）、`Vault.nextHlc/observeHlc`（每次推进/合并时钟）、`loadStoredChunker` 只读。
- **事务边界**：`nextHlc` 在 `commitOp` 的事务内；初始化在一个事务内。
- **恢复**：`hlc` 丢失可从各表 HLC 重新取最大值；`vault_id` 与 `vault.json` 不一致会拒绝打开；`chunker` 损坏 → `CORRUPT_METADATA`。
- **不变量**：`vault_id` 必须等于 `vault.json`；`hlc` 单调不减（本地时间回拨时靠 counter 推进）。

## 2. 设备

### `devices`

| 列 | 说明 |
| --- | --- |
| `device_id` TEXT PK | `dev_...` |
| `public_key` TEXT NOT NULL | **32 字节公钥的 hex**（不是 base64） |
| `name` TEXT | 显示名（≤128） |
| `added_at` INTEGER | 加入时间 |
| `added_by` TEXT | 引入该设备的设备 ID（本机初始化时为 null） |
| `revoked_at` INTEGER / `revoked_reason` TEXT | 撤销状态 |
| `last_hlc` TEXT | 该设备最近观察到的 HLC |

- **写入者**：`Vault.create/createJoined`；`applyOperation` 的 `device.add`（把 base64url 公钥解码后统一存 hex）；`device.revoke`（`revokeDevice`）；`touchDeviceHlc`；配对后 `trustDevice`。
- **事务边界**：`device.add`/`device.revoke` 与操作日志同事务。
- **恢复**：公钥缺失/格式错 → 该设备所有操作无法验签，会进 `pending_ops` 并以 `DEPENDENCY_MISSING` 上报；从备份恢复或重新配对。
- **不变量**：`public_key` 必须是 64 hex；`device_id` 必须等于 `dev_ + BLAKE3(公钥)[0..16]`（`openDeviceKey`/入网时校验）；已撤销设备仍保留公钥（用于验证历史操作），但中继拒绝其新操作。

## 3. 文件与版本

### `files`

| 列 | 说明 |
| --- | --- |
| `file_id` TEXT PK | v4 UUID，重命名/移动不变 |
| `content_type` TEXT | MIME 提示（不可信输入，解析前仍需校验） |
| `created_hlc` / `created_device` | 创建因果信息 |
| `deleted_hlc` / `deleted_device` / `deleted_reason` | 删除 tombstone（软删除） |
| `current_version_id` TEXT | **v6 新增**：去规范化的"当前可见版本"，用于列表/检索避免每行窗口函数 |
| `display_path` / `display_path_key` | **v8 新增**：当前可见路径与大小写无关键；列表/前缀查询直接使用 |
| `current_total_chunks` / `current_present_chunks` / `current_pinned_chunks` | **v8 新增**：当前版本在本设备的分块统计，列表避免每行聚合 |

- **写入者**：`applyOperation` 的 `file.create`（仅当不存在）、`file.delete`（`markDeleted` + `tombstones`）、`file.restore`（`clearDeleted`）；`current_version_id` 由 `setCurrentVersionIfNewer`（新版本按 `created_hlc` 比较）与 `setCurrentVersion`（`version.select`）维护。
- **事务边界**：与对应操作日志、路径/标签变更同一事务。
- **恢复**：行丢失 = 文件不存在（`NOT_FOUND`）；内容仍可能在 `file_versions` 中成为孤儿，由 `verify` 报告。删除是软删除，`sv restore` 可恢复。
- **不变量**：`file_id` 永不复用；`deleted_hlc` 非空表示 tombstone；并发"删除 + 新版本"必须产生 `delete_modify` 冲突，不得静默丢弃版本；`current_version_id` 必须等于"`version_selection` 选择（若存在且有效）否则最新 head"；v6 迁移会为既有行回填，损坏时可由 `file_versions`/`version_parents` 重算。

### `file_versions`

| 列 | 说明 |
| --- | --- |
| `version_id` TEXT PK | 64 hex |
| `file_id` TEXT FK → files | `ON DELETE CASCADE` |
| `size` INTEGER | 明文总字节 |
| `content_blake3` TEXT | 整文件 BLAKE3 |
| `format_digest` TEXT | 分块格式摘要 |
| `content_type` TEXT | 版本级 MIME |
| `created_hlc` / `created_device` | 版本因果信息 |
| UNIQUE(`file_id`,`version_id`) | 幂等 |

- **写入者**：`applyOperation` 的 `version.put`（`insertVersion`）。
- **事务边界**：与 `version_parents`、`chunks`、`version_chunks`、`manifests`、`chunk_locations`、`index_jobs` 同事务。
- **恢复**：版本行在但 manifest/chunks 缺失 → `verify` 报 `manifest_missing`；可从持有该版本的设备重放操作恢复。
- **不变量**：`version_id` 由 manifest 重算校验；同一版本重复 apply 幂等（`versionExists` 分支）；版本只增不删（GC 不删元数据，只删未引用对象）。

### `version_parents`

| 列 | 说明 |
| --- | --- |
| `version_id` TEXT FK → file_versions | 子版本 |
| `parent_id` TEXT | 父版本（不设 FK，允许父版本尚未到达？实际 apply 要求父已存在） |
| PK(`version_id`,`parent_id`) | 去重 |

- **写入者**：`insertVersion`（逐父插入 `INSERT OR IGNORE`）。
- **事务边界**：同 `version.put`。
- **恢复**：缺失会导致 DAG/head 计算错误；`verify` 通过 manifest 重算可发现不一致。
- **不变量**：无环（由 apply 时"父必须已存在"与 HLC 单调保证）；head = 无子节点的版本。

### `manifests`

| 列 | 说明 |
| --- | --- |
| `version_id` TEXT PK FK → file_versions | `ON DELETE CASCADE` |
| `manifest_json` TEXT | canonical JSON |
| `manifest_digest` TEXT | `BLAKE3(canonical)` |

- **写入者**：`applyOperation` 的 `version.put`，由操作字段**本地重建** manifest 后写入（`insertManifest`）。
- **事务边界**：同 `version.put`。
- **恢复**：可从 `metadata_ops` 中的 `version.put` 重放重建；`verify` 校验 `validateManifest`。
- **不变量**：`manifest.version_id == row.version_id`；`stored_size = plain_size + 41`；分块 ordinal 连续。

## 4. 内容块与缓存

### `chunks`

| 列 | 说明 |
| --- | --- |
| `chunk_id` TEXT PK | 64 hex |
| `plain_size` INTEGER | 明文大小 |
| `stored_size` INTEGER | 密文大小（= plain + 41） |

- **写入者**：`insertChunks`（`version.put`），`ON CONFLICT DO UPDATE`。
- **事务边界**：同 `version.put`。
- **恢复**：内容对象仍在磁盘/中继时可直接重建；缺失则需重新导入或从对端下载。
- **不变量**：`stored_size == plain_size + 41`；同一 `chunk_id` 全库唯一。

### `version_chunks`

| 列 | 说明 |
| --- | --- |
| `version_id` FK | 版本 |
| `ordinal` INTEGER | 从 0 连续 |
| `chunk_id` | 内容块 |
| `plain_size` / `stored_size` | 冗余但用于校验 |
| PK(`version_id`,`ordinal`) | 顺序唯一 |

- **写入者**：`insertChunks`。
- **事务边界**：同 `version.put`。
- **恢复**：可从 manifest 重建；`verify` 用它遍历 chunk。
- **不变量**：ordinal 连续；`Σ plain_size == file_versions.size`；被版本引用的 chunk 不得被 GC 删除（`referencedChunkIds`）。

### `chunk_locations`

| 列 | 说明 |
| --- | --- |
| `chunk_id` FK | 内容块 |
| `device_id` | 每设备独立缓存状态 |
| `storage_object_id` | 该 Vault 下的远端对象名 |
| `state` | `present` / `remote` / `quarantine` |
| `pinned` | 0/1，pin 不自动驱逐 |
| `verified_at` | 最近验证时间 |
| `uploaded_at` | 最近上传时间（v3 新增） |
| PK(`chunk_id`,`device_id`) | 每设备一份 |

- **写入者**：`version.put` 时按本地是否存在设为 `present`/`remote`；`markChunkUploaded`、`markChunkPresent`、`markChunkRemote`、`setPinned`；`engine.uploadObjects` 在本对象缺失时把状态改回 `remote`。
- **事务边界**：状态更新可为单条自动提交（SQLite 隐式事务），但都通过 `Repo` 在调用方事务内执行；同步引擎的批量更新在各自调用内。
- **恢复**：状态可能与磁盘不一致（例如手动删了对象）→ `verify` 报 `missing_object`；`ensureLocalContent` 会重新下载。
- **不变量**："`present` ⇒ 对象文件存在且通过过 MAC 校验"是目标，但非强制约束（外部删除会破坏），因此 `verify` 必须能发现；`pinned=1` 的对象不得被 GC 删除。

## 5. 路径、目录、选择

### `path_ops`

| 列 | 说明 |
| --- | --- |
| `op_id` TEXT PK | 操作 ID（冲突改名时为 `<opId>#rename`） |
| `kind` | `register` / `remove` |
| `file_id` FK → files | 占用者 |
| `path` / `path_key` | 原文 / 大小写不敏感键 |
| `hlc` / `device_id` / `seq` / `recorded_at` | 因果与排序 |

- **写入者**：`applyOperation` 的 `file.create`、`path.register`、`path.remove`、`conflict.resolve(keep_both + rename)`。
- **事务边界**：与操作日志同事务；`rename` 在 `Vault.rename` 的同一事务内先 remove 后 register。
- **恢复**：追加式日志，可从 `metadata_ops` 重放；`active_paths` 视图实时计算，不存冗余状态。
- **不变量**：同一 `path_key` 可有多个"活跃注册"（冲突），但 UI/读取只取 HLC 最大的赢家；`remove` 只在 `hlc >= register.hlc` 时生效（视图条件）。

### `directories`

| 列 | 说明 |
| --- | --- |
| `path_key` TEXT PK | 目录键 |
| `path` | 显示路径 |
| `created_hlc` / `created_device` | 创建信息 |
| `deleted_hlc` / `deleted_device` | 软删除 |

- **写入者**：`applyOperation` 的 `directory.create/remove`；`Vault.ensureDirectory` 逐级创建。
- **事务边界**：每个 `directory.create` 是一条操作（独立事务），`ensureDirectory` 可能产生多条操作。
- **恢复**：目录可由文件路径反推；丢失只影响空目录显示。
- **不变量**：`path_key` 唯一；删除是软删除，可被再次 create 恢复。

### `version_selection`

| 列 | 说明 |
| --- | --- |
| `file_id` TEXT PK FK → files | 每个文件至多一个选择 |
| `version_id` | 用户显式选择的可见版本 |
| `hlc` / `device_id` | 选择操作信息 |

- **写入者**：`applyOperation` 的 `version.select`；`Vault.resolveConflict(keep_a/keep_b)` 会产生 `version.select`；同一事务内同步 `files.current_version_id`。
- **事务边界**：同操作。
- **恢复**：丢失则回退到"最新 head"（`visibleVersionId` 的默认路径）。
- **不变量**：`version_id` 必须属于同一 `file_id`（apply 时校验）；删除选择行后 `current_version_id` 需要回退到最新 head（当前无显式删除路径，重建时以 head 为准）。

## 6. 标签、备注、关系、删除

### `tag_ops`

| 列 | 说明 |
| --- | --- |
| `op_id` TEXT PK | 添加/删除操作 |
| `file_id` FK | 目标文件 |
| `tag` | NFC，≤64，无控制字符 |
| `kind` | `add` / `remove` |
| `observed` | remove 时观察到的 add op_id 数组（canonical JSON） |
| `hlc` / `device_id` / `seq` | 因果 |

- **写入者**：`applyOperation` 的 `tag.add` / `tag.remove`。
- **事务边界**：同操作；随后 `refreshTags` 重算物化表。
- **恢复**：完全可从日志重放；`tags` 是派生表。
- **不变量**：Add-Wins Observed-Remove：一个 tag 存在当且仅当存在某个 add 的 op_id **未被**任何 remove 的 `observed` 覆盖。

### `tags`

| 列 | 说明 |
| --- | --- |
| `file_id` FK | 文件 |
| `tag` | 标签 |
| PK(`file_id`,`tag`) | 去重 |

- **写入者**：`refreshTags`（先 `DELETE` 再按重算结果插入）。
- **事务边界**：在 `insertTagOp` 的调用事务内。
- **恢复**：删表可重建（从 `tag_ops`）。
- **不变量**：是 `tag_ops` 的纯函数，不得手工写入。

### `notes`

| 列 | 说明 |
| --- | --- |
| `file_id` PK FK | 文件 |
| `text` | 当前可见备注（NFC，≤1 MiB） |
| `hlc` / `device_id` / `op_id` | 最后写入者 |

### `note_history`

| 列 | 说明 |
| --- | --- |
| `id` INTEGER PK AUTOINCREMENT | — |
| `file_id` FK | 文件 |
| `text` / `hlc` / `device_id` / `op_id` | 每次备注版本 |
| UNIQUE(`op_id`) | 幂等 |

- **写入者**：`setNote`（两个表同时写；`note.set` 操作）。
- **事务边界**：同操作。
- **恢复**：`notes` 可从 `note_history` 最新一条重建；历史丢失不可恢复（但仍在 `metadata_ops` 中）。
- **不变量**：并发编辑（`prev` 不匹配当前 `op_id`）时**两个版本都保留**，当前显示 HLC 较大者，并生成 `note` 冲突；不是字符级协同。

### `relations`

| 列 | 说明 |
| --- | --- |
| `source_id` FK | 源文件 |
| `relation_type` | `^[a-z][a-z0-9_.-]{0,31}$` |
| `target_id` | 目标文件（不设 FK，允许跨 Vault 引用？当前 apply 要求目标存在） |
| `op_id` / `hlc` | 最后操作 |
| `deleted` | 0/1 |
| PK(`source_id`,`relation_type`,`target_id`) | 唯一三元组 |

- **写入者**：`applyOperation` 的 `relation.add/remove`（`applyRelation`）。
- **事务边界**：同操作。
- **恢复**：可从日志重放；`deleted=1` 的记录保留由 add 覆盖。
- **不变量**：`relation.remove` 只有在 `observed` 包含当前 `op_id` 时才生效（Add-Wins），否则记录 `relation.remove-ignored-add-wins`。

### `tombstones`

| 列 | 说明 |
| --- | --- |
| `file_id` PK FK | 文件 |
| `hlc` / `device_id` / `reason` | 删除信息 |

- **写入者**：`markDeleted`；`clearDeleted` 在 restore 时删除。
- **事务边界**：同 `file.delete` / `file.restore`。
- **恢复**：与 `files.deleted_*` 冗余；以 `files` 为准。
- **不变量**：有 tombstone ⇔ `files.deleted_hlc` 非空。

## 7. 操作日志与同步状态

### `metadata_ops`

| 列 | 说明 |
| --- | --- |
| `op_id` TEXT PK | `op_dev_...:seq` |
| `device_id` / `seq` | UNIQUE(`device_id`,`seq`) |
| `hlc` / `kind` | 因果与类型 |
| `payload_json` | 解密后的 canonical payload |
| `envelope_json` | 签名信封（本地操作在签名后回填） |
| `envelope_hash` / `prev_hash` | 链 |
| `origin` | `local` / `remote` |
| `uploaded` | 0/1（远端来的记为 1） |
| `applied` | 1（当前所有记录都已应用） |
| `recorded_at` | 本地记录时间 |

- **写入者**：`applyOperation`（本地与远端**共用同一函数**），`markUploaded` 在上传成功后置位。
- **事务边界**：与所有物化写入同事务；这是"操作日志 + 视图"原子性的核心。
- **恢复**：这是**最重要**的可重放日志；`verify`/同步可从它重建视图。若日志损坏，数据库视为不可信，从备份恢复。
- **不变量**：`(device_id, seq)` 唯一且连续；`prev_hash` 等于同设备上一条 `envelope_hash`；重复 apply 不改变结果；`uploaded=0` 的记录是待上传队列（`unuploadedOps`）。

### `pending_ops`

| 列 | 说明 |
| --- | --- |
| `op_id` TEXT PK | 待处理操作 |
| `device_id` / `seq` | 依赖顺序 |
| `envelope_json` | 已验签但暂不能 apply 的信封 |
| `received_at` | — |
| `attempts` / `last_error` | v4 新增的诊断信息 |

- **写入者**：`SyncEngine.applyEnvelope`（seq 跳跃或 `DEPENDENCY_MISSING`）、`drainPending`（重试）、`markPendingError`。
- **事务边界**：与游标更新分离；游标可以越过已持久化到 pending 的操作。
- **恢复**：重启后 `drainPending` 继续；`attempts ≥ 5` 时隔离并上报，不丢弃。
- **不变量**：pending 中的操作**不得**被视为已应用；`pending_ops` 为空是"完全收敛"的必要条件之一。

### `sync_cursors`

| 列 | 说明 |
| --- | --- |
| `remote` TEXT PK | 当前只有 `relay` |
| `cursor` TEXT | 已处理的最大 `server_seq` |
| `updated_at` | — |

- **写入者**：`SyncEngine`（`setCursor`），`ACK_CURSOR` 阶段与 `fetchAndApply` 每批之后。
- **事务边界**：单条更新；游标推进发生在对应操作/信封**持久化之后**。
- **恢复**：游标回退只会导致重复拉取（幂等）；游标超前会导致漏操作（因此绝不在未持久化时推进）。
- **不变量**：`cursor` 单调不减；不强制等于 head（允许落后）。

### `device_streams`

| 列 | 说明 |
| --- | --- |
| `device_id` TEXT PK | 设备 |
| `last_seq` INTEGER | 已 apply 的最大 seq |
| `last_hlc` TEXT | 该流最近 HLC |
| `updated_at` | — |

- **写入者**：`setLastAppliedSeq`（每次 apply 后若 seq 更大）。
- **事务边界**：同 apply 事务。
- **恢复**：丢失会导致重复 apply（幂等）或依赖判断错误；可从 `metadata_ops` 重算 `MAX(seq)`。
- **不变量**：`last_seq + 1` 是下一个可 apply 的 seq；seq 跳跃必须进 pending。

### `sync_jobs`

| 列 | 说明 |
| --- | --- |
| `id` PK / `kind` / `state` / `attempts` / `next_at` / `payload` / `last_error` / `updated_at` | 通用任务队列 |

- **写入者**：**当前没有写入者**（保留给未来的可持久化重试队列）。
- **恢复**：无数据即无任务。
- **不变量**：当前同步是"调用即运行"（`SyncEngine.runOnce`），不依赖该表。文档如实标注为**未使用**。

### `index_jobs`

| 列 | 说明 |
| --- | --- |
| `id` INTEGER PK | — |
| `file_id` / `version_id` | UNIQUE，幂等入队 |
| `state` | `pending` / `done` / `failed` |
| `attempts` / `queued_at` / `error` | 诊断（`error` 为 v2 新增） |

- **写入者**：`applyOperation` 的 `version.put`/`version.select`/`file.restore`（`queueIndexJob`）；`processIndexJobs`（`markIndexJob`）。
- **事务边界**：入队与操作同事务；索引写入 `search_index` 与状态更新同事务。
- **恢复**：`pending` 任务重启后继续；索引是派生数据，可全量重建。
- **不变量**：`(file_id, version_id)` 唯一；索引失败不得影响文件与同步。

## 8. 冲突

### `conflicts`

| 列 | 说明 |
| --- | --- |
| `id` TEXT PK | `cf_` + 32 hex（由 kind + 排序后的参与方哈希） |
| `kind` | `content` / `path` / `note` / `delete_modify` |
| `file_id` | 关联文件（可为 null） |
| `summary` | 面向用户的说明 |
| `version_a` / `version_b` | 参与方（内容为 version_id；路径冲突为 file_id；备注为 op_id） |
| `path` | 路径冲突的路径 |
| `detected_hlc` | 检测时间 |
| `resolved_hlc` / `resolution` | 关闭信息 |

- **写入者**：`detectContentConflict`、`detectPathConflict`、`detectNoteConflict`、`detectDeleteModify`；`resolveConflict` 关闭（显式操作或自动收敛，如 `superseded:...`、`path-uncontested`）。
- **事务边界**：与触发它的操作同事务。
- **恢复**：冲突行丢失等于"冲突静默消失"，这是数据可信性问题；可从 `metadata_ops`/版本 DAG 重算，但必须视为完整性告警。
- **不变量**：未解决冲突不会因再次同步而消失；`upsertConflict` 只更新未解决行；解决动作本身是一条 `conflict.resolve` 操作（可审计）。

## 9. 索引与检索

### `path_winners`（v8）

每个 `path_key` 当前胜出的注册（路径冲突时只有一个胜者）。`insertPathOp` 后由 `Repo.refreshPathWinner` 维护；文件侧 `display_path` 取该文件所有胜出路径中 HLC 最大者。冲突失败方无 `display_path`，由上层生成确定性冲突名。

### `search_index_map`（v5）

| 列 | 说明 |
| --- | --- |
| `file_id` TEXT PK | 文件 |
| `rowid_value` INTEGER NOT NULL UNIQUE | 该文件在 `search_index` 中的 FTS5 rowid |

- **写入者**：`indexDocument`（首次分配下一个 rowid，或复用已有 rowid）、`removeDocument`（删 FTS 行 + map 行）。
- **事务边界**：与 `search_index` 写入、`index_jobs` 状态更新同事务。
- **恢复**：纯派生数据；可整表清空后重建。
- **不变量**：`file_id ↔ rowid_value` 一对一；FTS 行必须通过该 rowid 删除（按 `file_id` 的 UNINDEXED 列删除在 FTS5 上不可靠）。

### `search_docs`（v7，普通表）

全文检索的影子表，保存截断后的 `path/name/body` 与 `version_id`，用于 trigram 无法覆盖的 1–2 字符查询回退，以及索引过期判断。

| 列 | 说明 |
| --- | --- |
| `file_id` TEXT PK | 逻辑文件 |
| `version_id` TEXT NOT NULL | 被索引的版本（用于 stale 检测） |
| `path`/`name`/`body` TEXT NOT NULL | 截断文本（body ≤ 256 KiB） |
| `content_type` TEXT NOT NULL | 内容类型提示 |

- **写入者**：`indexDocument`（与 FTS 行、`search_index_map` 同事务）；`removeDocument` 同步删除。
- **恢复方式**：派生数据，可 `sv reindex` 重建。

### `search_index`（FTS5 虚表）

| 列 | 说明 |
| --- | --- |
| `path` / `name` / `body` | 可检索文本 |
| `content_type` / `file_id` / `version_id` | UNINDEXED 负载 |
| tokenizer | `trigram`（v7 起；支持 CJK 与任意 ≥3 字符子串） |

- **写入者**：`indexDocument`（通过 `search_index_map` 决定 rowid：已有则 `DELETE WHERE rowid` 后重插，否则分配新 rowid）；`removeDocument`（按 map 的 rowid 删除）。
- **事务边界**：与 `index_jobs` 状态更新同事务。
- **恢复**：纯派生数据，可 `DELETE` 全部后重建；索引损坏不得影响原始文件。
- **不变量**：每个 `file_id` 至多一行；`version_id` 应等于当前可见版本，否则 `verify` 报 `index_stale`；`body` 最多 256 KiB。

## 10. 其他表

### `settings`

| 列 | 说明 |
| --- | --- |
| `key` TEXT PK | `relay_url`、`last_sync_at`、`last_sync_error`、`last_sync_cursor` |
| `value` TEXT | — |

- **写入者**：`Vault`/CLI（`relay attach` 写 `relay_url`）、`SyncEngine`（同步状态）。
- **恢复**：丢失只影响 UI 显示，不影响数据。
- **不变量**：不存放密钥或明文路径。

### `pairing_invites`

| 列 | 说明 |
| --- | --- |
| `invite_id` PK / `created_at` / `expires_at` / `used_at` | 配对邀请 |

- **写入者**：**当前没有写入者**。CLI 的 `sv device invite` 只把邀请写到文件/标准输出，不落库；配对在库级通过 `PairingInvite` 对象完成。
- **不变量**：未使用；如未来落库，必须保证一次性与 TTL（当前 TTL 10 分钟）。

## 11. 视图

| 视图 | 语义 |
| --- | --- |
| `active_paths` | 对每个 `(path_key,file_id)`，取所有 `register` 且不存在同文件同键且 `hlc >=` 的 `remove`。用于路径占用与冲突显示。 |
| `version_heads` | 没有任何子版本引用其 `version_id` 的版本 = DAG 头。 |
| `current_files` | 每个文件按 `created_hlc DESC, version_id DESC` 取第一条版本，用于列表默认显示。 |

视图不存储数据，因此不存在"视图与表不一致"的恢复问题；但它们的 SQL 变更会影响读取语义，必须视为 schema 变更（新增迁移）。

## 12. 崩溃恢复与事务纪律

**写路径顺序（必须保持）**：

1. 内容对象：临时文件 → `fsync` → 读回验 MAC/哈希 → `rename` → `fsync(dir)`；
2. 元数据：`BEGIN IMMEDIATE` → 操作日志 + 所有物化表 + 索引任务 → `COMMIT`；
3. 同步：先持久化（apply 或进 `pending_ops`）→ 再推进游标 → 最后才向 UI 报告"已同步"。

**崩溃点与结果**：

| 崩溃位置 | 结果 |
| --- | --- |
| 对象临时文件写入中 | 留下 `.part`，`cleanupTemp` 清理；元数据未提交，文件不存在 |
| 对象已 rename、事务未提交 | 孤立对象；`verify` 报 orphan，GC 在宽限期后回收 |
| 事务提交前 | 回滚；旧状态完整 |
| 事务提交后 | 新状态完整；对象已先落盘，因此引用有效 |
| 索引写入中 | 索引事务回滚；`index_jobs` 仍为 pending，下次重建 |

**已被测试覆盖的崩溃点**（`core/testing/faults.ts`）：测试实际注入的是 `object.temp-written`、`object.verified`、`object.published`、`db.before-commit`、`db.after-commit`、`import.after-create` 六个点，各 2 次（见 `tests/crash-consistency/crash.test.ts` 的 `CRASH_POINTS`）。代码中还存在 `import.before-chunks`、`import.after-chunks`、`import.after-version` 三个注入点，当前未被该测试枚举。

**不变量（任何恢复路径都必须成立）**：

- 已提交版本引用的每个 chunk，要么对象存在且通过校验，要么被明确标记为缺失（`remote`/`verify` 报告），绝不返回损坏内容；
- 任意冲突不静默消失；
- 操作重放不改变结果；
- 磁盘满不破坏已有数据（`tests/crash-consistency/crash.test.ts` 的 disk full 用例）。

**崩溃窗口（已修复）**：`importFile` / `writeFileAtPath` 现在把 `file.create`、`version.put` 与标签写入放在**同一个** `VaultDb.tx()` 内。`crashPoint("import.after-create")` 位于事务中间，进程被杀后 SQLite 回滚，不会留下"有 `files` 行、没有任何 `file_versions`"的半文件。`tests/crash-consistency/crash.test.ts` 对 `import.after-create` 注入两次，重启后 `verify(deep)` 通过且条目内容完整或为空。