# Runbook：自托管中继（relay）

- 适用：`apps/relay-server/`（单进程 Node HTTP 服务 + SQLite + 本地密文目录）
- 目标读者：在自己机器/内网运行中继的运维者
- 关联：[格式规范 §8](../protocol/format.md)、[威胁模型 §2](../security/threat-model.md)、[恢复手册](recovery.md)

> **没有云依赖**：中继不访问任何外部服务、不上报遥测、不引用云 SDK。它只需要 Node.js ≥ 24、一个可写目录、一个监听端口。

## 目录

- [1. 启动与停止](#1-启动与停止)
- [2. 目录布局](#2-目录布局)
- [3. 备份](#3-备份)
- [4. 恢复](#4-恢复)
- [5. 升级与回滚](#5-升级与回滚)
- [6. 配额与限速](#6-配额与限速)
- [7. 日志](#7-日志)
- [8. 健康检查](#8-健康检查)
- [9. 部署与网络](#9-部署与网络)
- [10. 故障处理](#10-故障处理)

## 1. 启动与停止

```bash
cd /root/dsh/semanticvault

# 前台启动（默认 127.0.0.1:8787，数据目录 ./relay-data）
node apps/relay-server/main.ts --port 8787 --host 127.0.0.1 --data ./relay-data
# 或：npm run relay -- --port 8787 --host 127.0.0.1 --data ./relay-data

# 静默模式（不写访问日志）
node apps/relay-server/main.ts --port 8787 --data ./relay-data --quiet

# 构建并托管只读 Web 客户端（没有 dist/web 时 / 与 /app 返回 404）
npm run build:web
node apps/relay-server/main.ts --port 8787 --data ./relay-data --web ./dist/web
```

参数：

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `--port` | `8787` | 1–65535 |
| `--host` | `127.0.0.1` | 默认只监听回环；对外服务需显式改 |
| `--data` | `./relay-data` | 数据目录，启动时自动创建 |
| `--web` | 无 | 静态资源根（通常 `./dist/web`）；未提供则 `/`、`/app` 返回 404 |
| `--quiet` | 关 | 关闭 JSON 行访问日志 |
| `--help` | — | 打印用法并退出 |

停止：前台 `Ctrl-C`，或向进程发 `SIGTERM`（`main.ts` 会 `server.close()` 后退出）。**没有**热重载/守护进程管理；需要常驻请用 systemd/supervisord（见 §9）。

## 2. 目录布局

```text
relay-data/
  relay.sqlite          # vaults（含 recovery_hash）/ devices / ops / objects / nonces
  relay.sqlite-wal      # WAL（运行中必有）
  relay.sqlite-shm      # 共享内存索引
  objects/
    vlt_<32hex>/        # 每个 Vault 一个目录
      <sid[0:2]>/
        <sid>           # 64 hex；内容是 AEAD 密文（version‖nonce‖ct‖tag）
```

- 对象按 `StorageObjectId` 前两位分桶，避免单目录过多文件；
- 对象文件权限 `0600`，目录 `0700`；
- 中继**不知道**对象属于哪个文件、文件名或内容类型；
- `relay.sqlite` 里的 `device.name` 是**明文设备名**（见威胁模型 §2）；
- `vaults.recovery_hash` 是恢复证明的 `BLAKE3(ASCII(proof))`：**不是**密钥，也不能反推 proof；为空表示该 Vault 不能走 `/recover`（老库升级时该列为 NULL，需要重新 attach 或在创建时登记）。

## 3. 备份

中继没有内置 `sv backup` 命令。正确做法是**停写 + 一致性快照**，或使用 SQLite 在线快照。

### 3.1 推荐：停服后整目录快照（最简单、最可靠）

```bash
# 1) 停止中继
kill "$(cat /run/semanticvault-relay.pid)" 2>/dev/null || pkill -f 'apps/relay-server/main.ts'
# 2) 确认没有进程持有数据库
pgrep -af 'relay-server/main.ts' || true
# 3) 打包（-a 保留权限；先做 WAL checkpoint 更稳）
node --input-type=module -e '
import { DatabaseSync } from "node:sqlite";
const db = new DatabaseSync("./relay-data/relay.sqlite");
db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
db.close();
'
tar -C . -czf "relay-backup-$(date +%Y%m%d-%H%M%S).tar.gz" relay-data
```

### 3.2 在线快照（不中断服务，但对象目录需另行同步）

```bash
node --input-type=module -e '
import { DatabaseSync } from "node:sqlite";
const db = new DatabaseSync("./relay-data/relay.sqlite", { readOnly: true });
db.exec("VACUUM INTO \x27/tmp/relay-snapshot.sqlite\x27");
db.close();
'
# 再复制对象目录；对象是不可变文件，复制期间新增的对象只会多不会少，
# 因此“先快照数据库、再复制 objects”可以保证数据库里记录的对象都已存在。
rsync -a --ignore-existing relay-data/objects/ /backup/relay-objects/
```

> 已实测：对运行中的 `relay.sqlite`（只读连接）执行 `VACUUM INTO` 成功，生成 53 248 字节快照。
> **顺序很重要**：先数据库快照、后对象复制。反过来可能备份到"对象已记录但文件没复制"的坏状态。

### 3.3 备份内容清单

| 必须 | 说明 |
| --- | --- |
| `relay.sqlite`（快照） | Vault/设备/操作日志/对象索引/nonce |
| `objects/` | 全部密文对象 |
| 版本信息 | 记录当时的 SemanticVault 提交/版本；恢复时同版本最稳 |

`relay.sqlite-wal`/`-shm` 不需要单独备份（checkpoint 后内容已在主库）；若直接复制运行中的三件套，必须同时复制且顺序一致，风险更高，不推荐。

## 4. 恢复

```bash
# 1) 停服
pkill -f 'apps/relay-server/main.ts'
# 2) 移走现有数据（不要直接覆盖）
mv relay-data relay-data.broken-$(date +%s)
# 3) 解包备份（或复制回快照 + objects）
tar -C . -xzf relay-backup-YYYYmmdd-HHMMSS.tar.gz
# 4) 启服并检查
node apps/relay-server/main.ts --port 8787 --data ./relay-data
curl -s http://127.0.0.1:8787/health
curl -s http://127.0.0.1:8787/v1/diagnostics
```

恢复后设备端检查：

```bash
SV_PASSPHRASE='...' node apps/cli/main.ts relay info /tmp/sv-demo   # head 是否符合预期
SV_PASSPHRASE='...' node apps/cli/main.ts sync /tmp/sv-demo         # 应 ok:true 或明确错误
```

**注意**：如果恢复的是较旧的中继快照，见 [recovery.md §4](recovery.md#4-场景-c中继数据丢失或回滚) 的"静默分歧"风险——客户端不会自动重传已标记 `uploaded=1` 的操作。

## 5. 升级与回滚

中继的 schema 是**启动时 `CREATE TABLE IF NOT EXISTS`**（没有版本表、没有迁移步骤），因此：

- **同 schema 的二进制升级**：停服 → 替换代码 → 启服，数据目录不动；
- **新增列/表**：中继没有版本化迁移，只有 `CREATE TABLE IF NOT EXISTS` 与少量 `ensureColumn`（例如 `vaults.recovery_hash` 会在启动时自动 `ALTER TABLE ADD COLUMN`）。其他加列仍需手工脚本，且先备份；
- **回滚**：恢复旧二进制 + 恢复升级前备份；若新版本已写入新表/新列，旧代码通常仍能运行（它只读自己认识的列），但**不要**假设一定兼容；
- **不要**在运行中替换 `relay.sqlite`；必须先停服。

升级检查清单：

1. 停服并备份（§3.1）；
2. 记录当前 `head_seq`（`/v1/diagnostics` 或设备 `relay info`）；
3. 替换代码，启服；
4. `curl /health`、`/v1/diagnostics`；
5. 用一台设备 `sync`，确认 `ok:true` 且 head 不倒退；
6. 若异常：停服 → 回滚二进制 + 恢复备份。

## 6. 配额与限速

默认值（`apps/relay-server/store.ts` 的 `DEFAULT_RELAY_LIMITS`）：

| 限额 | 默认 | 触发错误 |
| --- | --- | --- |
| 每 Vault 字节配额 | 10 GiB | `QUOTA_EXCEEDED`（429） |
| 每 Vault 对象数 | 250 000 | `QUOTA_EXCEEDED` |
| 单对象大小 | 8 MiB | `QUOTA_EXCEEDED` |
| 单批操作 | 500 | `UNSUPPORTED_OPERATION`（400） |
| 单请求 body | 64 MiB | `UNSUPPORTED_OPERATION` |
| 请求速率 | 令牌桶 120 容量、40/s 回填、上限 240；**仅进程内存，重启清零** | `QUOTA_EXCEEDED`（429，可重试） |

**当前 `main.ts` 没有配额/限速的命令行参数**。要改默认值，只能：

1. 修改 `DEFAULT_RELAY_LIMITS` 后重启（代码变更，需评审）；或
2. 在自有入口脚本里构造 `RelayServer({ limits: {...} })`（例如内嵌到自己的进程管理器中）。

不要通过反向代理"限速"来替代应用层配额：代理层看不到每设备身份，无法公平分摊。

## 7. 日志

- 默认输出 **JSON 行**到 stdout：

```json
{"ts":1795289261927,"route":"health","status":200,"duration_ms":5}
{"ts":1795289262000,"level":"error","route":"POST /v1/vaults/vlt_.../ops","code":"QUOTA_EXCEEDED","status":429,"duration_ms":3}
```

- `route` 对 API 请求是 `METHOD /path`，**包含 vault_id**，不包含文件名；
- 只有 `status >= 500` 才写 `level:"error"`；
- **不记录**请求体、响应体、对象内容、设备公钥；
- 设备伪名字段（`x-sv-device-pseudo`）**当前不会写入**（`resDevice()` 为空实现），因此日志中没有设备 ID；
- `--quiet` 关闭全部访问日志（错误日志也一并关闭，排障时不要用）。

日志轮转：服务本身不轮转，交给 systemd/journald 或 `logrotate`。建议保留 ≥14 天并限制总大小（日志里没有明文内容，但含访问模式）。

## 8. 健康检查

```bash
curl -sS http://127.0.0.1:8787/health
# {"ok":true,"service":"semanticvault-relay","time":1795289261922}

curl -sS http://127.0.0.1:8787/v1/diagnostics
# {"vaults":N,"uptimeNote":"per-vault counters only; no content metadata is exposed"}
```

- `/health` **不需要认证**，适合探针；
- `/v1/diagnostics` 也不需要认证，会暴露 **Vault 总数**；对外网暴露时建议在反向代理层限制来源；
- 没有 `/metrics`（Prometheus）端点；进程存活 + 磁盘空间 + 备份时间是目前唯一的运维信号。

systemd 单元示例（路径按实际修改）：

```ini
[Unit]
Description=SemanticVault relay
After=network.target

[Service]
WorkingDirectory=/root/dsh/semanticvault
ExecStart=/usr/bin/node apps/relay-server/main.ts --port 8787 --data /var/lib/semanticvault-relay
Restart=on-failure
RestartSec=2
User=semanticvault
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/var/lib/semanticvault-relay

[Install]
WantedBy=multi-user.target
```

## 9. 部署与网络

- **中继只有 HTTP，没有内置 TLS**。对公网/跨主机部署必须放在 TLS 反向代理（Caddy/Nginx）之后，或走 WireGuard/Tailscale 等加密隧道；
- 请求身份靠 Ed25519 签名（`x-sv-*` 头），签名本身不加密：在没有 TLS 的链路上，攻击者可看到 vault_id、device_id、时间、对象大小与全部密文；
- 若托管 Web 客户端，静态响应会带严格 CSP、`nosniff`、`no-referrer`、`X-Frame-Options: DENY`；**不要**在反向代理层覆盖这些头；Web 端只读，所有数据请求仍走签名 API；
- 默认 `--host 127.0.0.1`：只允许本机。改 `0.0.0.0` 前先确认 TLS 与防火墙；
- 反向代理必须**原样转发** `x-sv-*` 头与请求体（不得改写 body，签名覆盖 body 哈希），并保留 `Range` 头（对象断点下载）；
- 不要开启会缓冲并改写请求体的 WAF 规则；不要给 `/v1/vaults/*/objects/*` 加缓存（响应已 `cache-control: no-store`）。

## 9.1 恢复端点与恢复套件

- 恢复套件由**客户端** `sv recovery-kit` 生成；中继不参与、也看不到 kit 内容。
- 创建 Vault 时若客户端在 `POST /v1/vaults` 里带 `recovery_proof`，中继保存 `recovery_hash`；之后 `POST /v1/vaults/:id/recover` 用它比对。
- 恢复端点**不要求设备签名**（proof 就是凭据），因此必须 TLS；中继只按设备令牌桶限速。
- 中继**不提供**"查看/重置 recovery_hash"的 API。若 recovery_hash 丢失（老库）或写错，只能重建 Vault 或走本地备份；手工 `UPDATE vaults SET recovery_hash=...` 属于未支持操作，先备份。
- 恢复后的设备与普通设备一样受配额、撤销、审计约束；已撤销设备不会因恢复复活（`addDevice` 不清 `revoked_at`）。

## 9.2 托管 Web 客户端

```bash
npm run build:web                      # 产出 dist/web/{app.js,index.html,styles.css,sw.js}
node apps/relay-server/main.ts --port 8787 --data ./relay-data --web ./dist/web
# 浏览器打开 http://127.0.0.1:8787/ （或 /app/）
```

- 构建产物是**单个 ES module**（`app.js`，约 188 KiB）+ 静态壳，没有 WASM；
- Service Worker 只缓存壳；`/v1/` 请求永不缓存；HTTPS 或 localhost 之外 Service Worker 不会注册；
- Web 端需要用户手工粘贴 invite/grant JSON 完成配对；它是只读客户端，不能替代 CLI 做导入/恢复；
- `dist/` 在 `.gitignore` 中；升级后必须重新 `npm run build:web`，否则会继续托管旧 bundle。

## 10. 故障处理

| 现象 | 可能原因 | 处理 |
| --- | --- | --- |
| 启动报 `EADDRINUSE` | 端口被占 | `ss -ltnp \| grep 8787`，换端口或停旧进程 |
| 启动报权限错误 | 数据目录不可写 | 修目录属主/权限（`0700`） |
| 设备 `sync` 报 403 | 设备被撤销、时钟偏差 >5 分钟、签名/公钥不匹配 | 检查设备时间；`sv device list` 看撤销状态；必要时重新入网 |
| `sync` 报 429 | 配额或速率 | 看 `/v1/diagnostics` 与日志；清理无引用对象（需设备端 GC 后通知中继？当前无中继 GC API） |
| `sync` 报 404 | Vault 不存在于该中继 | `sv relay attach` 重新创建/指向正确中继 |
| 中继磁盘满 | 配额/磁盘 | 扩容或迁移数据目录；对象不可压缩 |
| 恢复后 head 倒退 | 恢复了旧快照 | 按 [recovery.md §4](recovery.md#4-场景-c中继数据丢失或回滚) 处理 |

> 中继**没有**删除对象/回收空间的 API；删除只能停服后手工处理，且必须确认没有设备仍引用该 `StorageObjectId`。不要在运行中删 `objects/` 文件。