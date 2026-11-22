# 性能基准说明

## 语料如何构造

`scripts/bench.ts` 通过真实 schema 与仓库代码写入元数据：

- `files` / `file_versions` / `manifests` / `version_chunks` / `chunks` / `chunk_locations`；
- 每个文件一条 `path_ops` 注册、一个共享 chunk 的位置记录、一条 FTS5 文档、约 1/3 文件带标签；
- 文件路径分布：`data/bucket-000..099/folder-0..36/file-N.md`（用于路径 LIKE 与前缀查询）；
- 内容为共享 chunk：元数据浏览预算不含逐文件加密与 `fsync` 成本；导入吞吐单独测量。

这不是"用 SQL 直接灌一条记录"的作弊基准：所有写入都走 `core/metadata/repo.ts` 的正式查询，
唯一省略的是每个文件独立的内容加密与 `fsync`（若包含，预算由存储设备决定，与元数据浏览无关）。

## 指标定义

| 指标 | 定义 |
| --- | --- |
| `cold_start_p95_ms` | 打开 Vault（迁移检查 + SQLite 打开）后首次全量 `listEntries(100k)` 与打开耗时之和；取 10 次列表的 P95 |
| `path_search_p95_ms` | `search({text: "folder-N/file-M.md"})` 60 次 P95（路径 LIKE + 结果水合） |
| `fulltext_p95_ms` | FTS5 关键词查询 60 次 P95 |
| `tag_query_p95_ms` | 单标签过滤 60 次 P95（先 SQL 取候选，再定点水合） |
| `cjk_short_p95_ms` | 2 字中文查询（trigram 无法覆盖，走 `search_docs` LIKE）40 次 P95 |
| `cjk_multi_p95_ms` | 多词中文 AND 查询 40 次 P95 |
| `metadata_scan_ms` | 对 `chunk_locations` 的全量状态聚合（同步状态扫描） |
| `import.throughput_mib_s` | 64 MiB 文件导入：FastCDC + BLAKE3 + XChaCha20-Poly1305 + 每 chunk `fsync` + 读回校验 |

## 复现

```bash
node scripts/bench.ts --out docs/performance/bench-100k.json
SV_BENCH_FILES=20000 node scripts/bench.ts          # 小规模校准
```

机器不同、文件系统不同（尤其是 `fsync` 延迟）会显著影响导入吞吐；元数据查询主要受 CPU 与 SQLite 缓存影响。
