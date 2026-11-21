# ADR-0004：SQLite schema 与迁移策略

- 状态：已接受
- 日期：2026-11-22
- 相关：任务书 §3.1、§4.5、§11.2（升级回滚）、§14（数据可迁移）
- 实现：`core/metadata/schema.ts`、`core/metadata/db.ts`；逐表说明见 [../protocol/schema.md](../protocol/schema.md)

## 1. 背景

Vault 的元数据是**唯一事实来源**（内容对象本身不可变，但"哪个版本可见、路径归谁、标签是什么"全在 SQLite 里）。因此：

- 迁移失败不能留下半套 schema；
- 旧版本程序打开新版本数据库时，必须**拒绝写入**而不是"尽力而为"；
- 被篡改的迁移 SQL 必须在打开时被发现；
- 用户必须能在升级前拿到一致快照，升级失败可回滚。

## 2. 决策

### 2.1 迁移表示

迁移是**代码内嵌的不可变 SQL 数组**，每项 `{ version, name, sql }`：

```ts
MIGRATIONS = [
  { version: 1, name: "initial",                    sql: M1 },
  { version: 2, name: "directories-and-selection",  sql: M2 },
  { version: 3, name: "object-upload-tracking",     sql: M3 },
  { version: 4, name: "pending-op-diagnostics",     sql: M4 },
  { version: 5, name: "fts-rowid-map",              sql: M5 },
  { version: 6, name: "current-version-column",     sql: M6 },
];
LATEST_SCHEMA_VERSION = 6;
```

- 迁移只增不改：已发布的 `version` 对应 SQL 文本一旦发布即冻结；
- 每项的校验和是 `BLAKE3-256(sql)` 的小写 hex，写入 `schema_migrations(version, checksum, applied_at)`；
- 打开数据库时：
  1. 若已应用的最大版本 **>** `LATEST_SCHEMA_VERSION` → 抛 `CORRUPT_METADATA`，提示"用更新版本打开；旧版本拒绝写入"；
  2. 若某已应用版本的校验和与当前代码不符 → 抛 `CORRUPT_METADATA`，提示从备份恢复；
  3. 否则对每个未应用迁移：先备份（若配置了 `backupDir`），再 `BEGIN IMMEDIATE` → 执行 SQL → 记录版本与校验和 → `COMMIT`；异常则 `ROLLBACK` 并报 `CORRUPT_METADATA`。

### 2.2 连接级保证

每次打开都设置：

```sql
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
PRAGMA synchronous = FULL;
PRAGMA journal_mode = WAL;
PRAGMA wal_autocheckpoint = 1000;
PRAGMA temp_store = MEMORY;
```

- `synchronous=FULL` 是"崩溃后不丢已提交事务"的前提；性能代价被接受（本地优先、单用户）；
- WAL 允许读写并发，避免长读阻塞同步写入；
- 外键开启确保 `ON DELETE CASCADE`（如删除 `files` 时清理 `file_versions`）真实生效。

### 2.3 事务边界

- `VaultDb.tx(fn)` 使用 `BEGIN IMMEDIATE`，**可嵌套**（内层复用外层，最外层提交/回滚）；
- 所有复合写（对象记录 + 版本 + 路径 + 操作日志 + 索引任务）必须在一个事务内完成；
- `Repo` 的每个方法**不自己开事务**，由调用方（`Vault.commitOp` / `applyOperation` 外层）保证原子性；
- 事务内不做网络 IO、不做大文件读写（对象先落盘并校验，再进事务登记）。

### 2.4 升级前备份

- `VaultDb.open({ backupDir })` 在应用任何迁移前：
  - 若数据库文件不存在或大小为 0，跳过；
  - `PRAGMA wal_checkpoint(TRUNCATE)` 把 WAL 合并回主文件；
  - 复制到 `<backupDir>/pre-migration-v<N>.sqlite`。
- `backupDir` 由 `Vault.create/open` 设为 `<vault>/backups`；测试可用 `:memory:`（跳过）。
- 该备份只保证"迁移前的主库文件"，不包含 `objects/`；完整备份必须用 `sv backup`（见 runbook）。

### 2.5 拒绝新版本库

旧程序打开新库时必须**只读拒绝**，不能执行任何写：

- 检查发生在任何业务写入之前；
- 抛出的 `SvError` 带 `hint`，CLI 打印 `error [CORRUPT_METADATA]` 与提示；
- 没有"自动降级"或"忽略未知表"的分支。

## 3. 后果

### 3.1 正面

- 迁移要么全成要么全败，不会出现"表建了一半"；
- 校验和让"手工改过 schema 的数据库"立即暴露；
- 新版本库被旧程序拒绝，避免旧代码按旧假设写入导致数据损坏；
- 升级前自动留一份可回滚的主库快照。

### 3.2 负面与注意

- **迁移 SQL 一旦发布不可修改**：修正只能新增 `version = N+1` 的补偿迁移；这要求发布前仔细审查（当前 6 个迁移都很小）；
- 备份是**文件复制**，在极端崩溃时序下仍需配合 `wal_checkpoint`；跨文件系统复制不保证原子；
- 校验和只覆盖 SQL 文本，不覆盖"迁移之间的顺序语义"；顺序由数组固定；
- `schema_migrations` 自身是 `CREATE TABLE IF NOT EXISTS`，不在迁移序列内；
- 迁移期间若磁盘满，`BEGIN IMMEDIATE` 会失败并回滚，但预迁移备份可能已写入不完整文件（备份失败会抛错，迁移不会继续）。

## 4. 回滚策略

1. **迁移失败**：事务已回滚，数据库仍是迁移前状态；程序报错退出；修复后重试。
2. **迁移成功但业务异常**：用 `pre-migration-v<N>.sqlite` 覆盖主库（停止所有进程后），删除 `-wal`/`-shm`，再用旧版本程序打开；对象目录不需要回滚（内容不可变，多余对象由 GC 处理）。
3. **升级到新程序后发现不兼容**：新程序可能已写入新表/新列；回滚前必须用 `sv backup` 留全量快照，且不得让旧程序写入（旧程序会拒绝新 schema 版本，这本身是保护）。
4. **绝不**通过"删库重建"解决迁移问题（会丢元数据，且任务书 §11.4 明令禁止）。

## 5. 测试与证据

- `tests/unit/vault.test.ts`：每个用例都会创建/打开数据库，覆盖 v1→v4 全量迁移路径；
- `tests/crash-consistency/crash.test.ts` 在事务提交前后注入崩溃，重启后 `verify(deep)` 必须通过；
- 迁移校验和/新版本拒绝逻辑目前由代码路径覆盖，**没有专门的单元测试**（见 [KNOWN-LIMITATIONS](../KNOWN-LIMITATIONS.md)）——这是已知缺口，不应宣称"已测试"。