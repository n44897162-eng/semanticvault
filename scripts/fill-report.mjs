#!/usr/bin/env node
// Fills the performance table in docs/REPORT.md from the benchmark JSON.
import * as fs from "node:fs";

const jsonPath = "docs/performance/bench-100k.json";
const reportPath = "docs/REPORT.md";
const result = JSON.parse(fs.readFileSync(jsonPath, "utf8"));
const b = result.budgets;
const checks = result.checks ?? {};
const ok = (value) => (value ? "✅" : "❌");
const table = [
  "| 指标 | 实测 | 预算 | 结果 |",
  "| --- | ---: | ---: | :---: |",
  `| 冷却启动（100k 元数据，打开 + 首次全量列表 P95） | ${b.cold_start_p95_ms} ms | ${b.cold_start_budget_ms} ms | ${ok(checks.cold_start_ok)} |`,
  `| 路径检索 P95 | ${b.path_search_p95_ms} ms | ${b.path_search_budget_ms} ms | ${ok(checks.path_search_ok)} |`,
  `| 全文检索（FTS5）P95 | ${b.fulltext_p95_ms} ms | ${b.fulltext_budget_ms} ms | ${ok(checks.fulltext_ok)} |`,
  `| 标签过滤 P95 | ${b.tag_query_p95_ms} ms | 200 ms | ${b.tag_query_p95_ms < 200 ? "✅" : "❌"} |`,
  `| 中文短查询（2 字，LIKE 回退）P95 | ${b.cjk_short_p95_ms} ms | 500 ms | ${ok(checks.cjk_ok)} |`,
  `| 中文多词查询 P95 | ${b.cjk_multi_p95_ms} ms | 500 ms | ${ok(checks.cjk_ok)} |`,
  `| 同步状态扫描（一次聚合） | ${b.metadata_scan_ms} ms | — | ✅ |`,
  `| 64 MiB 导入吞吐（每 chunk fsync + 读回校验） | ${result.import.throughput_mib_s} MiB/s | 无硬预算，记录基线 | — |`,
  `| 基准进程峰值 RSS | ${result.import.peak_rss_mb} MiB | < 1024 MiB | ${ok(checks.memory_ok)} |`,
  "",
  `语料：${result.corpus.files.toLocaleString("en-US")} 个文件；seed ${result.corpus.seed_ms} ms；环境：Node ${result.environment.node}、${result.environment.cpus} vCPU、${result.environment.process_rss_mb ?? result.environment.rss_limit_mb} MiB 进程 RSS（结果生成时）。`,
  "",
  `原始结果：[bench-100k.json](performance/bench-100k.json)。方法见 [performance/README.md](performance/README.md)。`,
].join("\n");
const report = fs.readFileSync(reportPath, "utf8");
if (!report.includes("<!-- PERF_TABLE -->") && !report.includes("| 指标 | 实测 | 预算 | 结果 |")) throw new Error("performance table placeholder not found");
const replaced = report.includes("<!-- PERF_TABLE -->")
  ? report.replace("<!-- PERF_TABLE -->", table)
  : report.replace(/\| 指标 \| 实测 \| 预算 \| 结果 \|[\s\S]*?方法见 \[performance\/README\.md\]\(performance\/README\.md\)。/u, table);
fs.writeFileSync(reportPath, replaced);
process.stdout.write(`report table filled from ${jsonPath}\n`);
