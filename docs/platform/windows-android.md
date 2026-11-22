# Windows 与 Android：现状、契约与实施计划

> 状态：**均未实现（NOT_RUN）**。本文件只描述已经存在、可复用的契约与下一步，不声称可用。

## 1. 已可复用的部分

- **VFS 契约**（`apps/vault-service`）：带令牌 loopback RPC
  `stat/list/read(offset,size)/open_write/write/commit/abort/truncate_open/truncate/rename/mkdir/unlink/rmdir/statfs`。
  写入 staging → close/flush 提交为不可变版本；未修改不产生版本；覆盖式 rename 生成目标文件的新版本。
- **POSIX 参考适配层**（`apps/fuse-vfs`，Rust + fuser）：真实挂载已通过
  `tests/interoperability/fuse.test.ts`（编辑器式保存、原子替换、大文件、截断、rmdir）。
- **Rust 协议核心**（`core-rust`）：canonical JSON/密钥层级/AEAD/StorageObjectId/FastCDC/manifest，与 TS 共用冻结向量。

## 2. Windows（WinFsp）

实施方式（与 FUSE 同构）：

1. 长驻 Windows 服务承载 Vault（Rust 核心或嵌入现有 TS 服务——需 ADR 决策），暴露同样的本地 RPC；
2. `apps/windows-vfs` 用 C# + WinFsp（已签名内核组件）实现 `FileSystemBase`：
   `GetFileInfo/Open/Read/Write/Create/Cleanup/Close/Rename/SetFileSize/GetVolumeInfo`；
3. 服务与 VFS 分进程，VFS 崩溃不影响已提交版本；保存语义映射为 `open_write → write → flush(commit)`；
4. 管理 UI（Tauri/TypeScript）读取同一 RPC 的只读视图。

`NOT_RUN` 原因：本环境无 Windows、无 WinFsp 运行时/签名组件、无 .NET SDK；写出未编译的 C# 不能作为交付证据。验收前必须补：Windows 10 22H2/11、DPI 100–200%、NTFS、Office 保存夹具、长路径/Unicode/保留名/ADS/稀疏文件/文件锁矩阵。

## 3. Android（DocumentsProvider）

实施方式：

1. Kotlin `DocumentsProvider` + SAF 授权目录；`WorkManager`/前台服务运行同步；
2. 核心需要 **可嵌入的运行时**：要么把同步/CRDT/索引移植到 Rust 并经 JNI，要么嵌入 JS 引擎运行现有 TS 核心（体积/内存/耗电需评估）；不建议用部分重写的 Kotlin 协议实现，避免格式分叉；
3. 密钥放 Android Keystore（设备锁变化失效处理）；URI 授权生命周期按 `FLAG_GRANT_*` 管理；
4. 流式导入（`ContentResolver.openInputStream` → 分块 → 加密写入），禁止整文件入内存。

`NOT_RUN` 原因：本机有 `/opt/android-sdk` 与 JDK 17，但没有模拟器/真机与构建网络保证，也没有 Android 端核心运行时；仅编译出空壳 APK 不满足验收（Doze/进程回收/OEM/Keystore/SAF 都必须实机验证）。

## 4. 不应做的捷径

- 不要为 Android 另写一套“简化协议”，否则违反“三端共用同一格式与同步语义”；
- 不要把 Web 的只读投影当作可写核心；
- 不要在 Windows 直接把 SQLite 暴露给多个进程绕过服务事务边界。
