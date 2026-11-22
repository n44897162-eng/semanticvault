# ADR-0005：虚拟盘采用“Vault 服务 + 薄 VFS 适配层”

- 状态：已接受
- 日期：2026-11-22
- 相关：任务书 §3.1（Windows Rust + C#/WinFsp 用户态适配，服务与 VFS 分离）、§5.2（保存语义）、§7.1
- 影响文件：`apps/vault-service/`、`apps/fuse-vfs/`、`core/vault-api/vault.ts`

## 背景

任务书要求 Windows 通过 WinFsp 暴露虚拟盘，且“同步服务与 VFS 进程分离，服务重启不得丢已提交数据”。虚拟盘适配器必须支持普通软件的常见保存方式：直接覆盖、临时文件 + 原子替换、追加、截断、重命名、删除，并且任何时刻读取只能看到完整旧版或完整新版。

## 决策

1. 所有文件语义放在 **Vault 服务**（`apps/vault-service`）：带随机令牌的 loopback HTTP RPC，提供范围读、`open_write`/`write`/`commit`/`abort`、句柄截断、`rename`（含原子替换）、`mkdir`/`unlink`/`rmdir`、`statfs`。
2. VFS 适配器是薄层：Linux 用 Rust `fuser`（`apps/fuse-vfs`），Windows 计划用 WinFsp 适配同一 RPC；适配器不直接操作 SQLite 或对象存储。
3. 写入使用 **staging 文件**：打开时只记录目标与基础版本（惰性预取），写入落在 staging；`flush`（close 的同步路径）或 `release`（兜底）提交为新的不可变版本；未修改的写句柄不产生新版本。
4. `ftruncate` 在打开的句柄上直接截断 staging（`truncate_open`），避免“截断已提交、旧 staging 随后又提交”的竞态。
5. 原子替换（临时文件 rename 覆盖目标）实现为：**目标文件获得新版本**（保留 FileId 与历史），源临时文件被 tombstone；目标不存在时才退化为普通 rename（保留 FileId）。
6. 目录与文件命名空间在服务层统一校验：文件不能与目录同路径，不能位于文件路径之下；`rmdir` 仅空目录可删。

## 后果

正面：

- 服务与 VFS 分离，适配器崩溃/重启不产生半文件；已在崩溃一致性测试中验证 staging/提交语义。
- 同一 RPC 契约可被 WinFsp、未来的 macOS/Linux 原生壳复用。
- FUSE 适配层是 Rust（`fuser`，无 libfuse 依赖），与本仓库 Rust 协议 crate 一致。

代价与限制：

- 每次 I/O 一次 loopback HTTP 往返；小文件元数据操作有额外开销（实测挂载场景可接受，非高吞吐数据库场景）。
- FUSE 语义受内核影响：rename 后极短时间内可能出现负目录项缓存（测试用轮询规避）；符号链接/硬链接/xattr 明确返回 `ENOSYS`。
- **Windows WinFsp 仍未实现**（本环境无 Windows 工具链），只能标记 `NOT_RUN`；FUSE 只是同一契约的 POSIX 参考实现。
- 目录 mtime 不是核心元数据（列表显示当前时间），仅文件版本 HLC 参与同步语义。

## 迁移与回滚

服务协议版本随 `x-sv-service-token` 与路径；无跨版本持久格式。回滚只需停止挂载；Vault 数据保持为普通 Vault，CLI 可直接继续使用。
