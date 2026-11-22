#!/usr/bin/env node
// Performance harness for the P0 budgets in task book §12.
//
// The large metadata corpus is seeded through the same SQLite schema and repo
// code paths the product uses, but without per-file encryption/fsync of content
// (that cost is measured separately by the import throughput benchmark and is
// not part of the metadata-browsing budget).  Numbers are written to
// docs/performance/report.json by the caller.

import * as fs from "node:fs";
import * as path from "node:path";
import { Vault } from "../core/vault-api/vault.ts";
import { makeTmpDir } from "../packages/testkit/tmp.ts";
import { Rng } from "../packages/testkit/rng.ts";
import { newFileId } from "../packages/protocol/ids.ts";
import { buildManifest } from "../core/model/manifest.ts";
import { bytesToHex } from "../packages/protocol/ids.ts";
import { blake3Bytes, blake3Hex } from "../core/crypto/hash.ts";
import { encodeHlc, hlcNow } from "../core/model/hlc.ts";

const PASSPHRASE = "bench-passphrase";
const TEST_KDF = { m_cost_kib: 8 * 1024, t_cost: 1, p_cost: 1 };
const TEST_CHUNKER = { algorithm: "fastcdc" as const, min: 1024, avg: 4096, max: 16384 };
const FILE_COUNT = Number(process.env.SV_BENCH_FILES ?? "100000");

function percentile(samples: number[], p: number): number {
  const sorted = [...samples].sort((a, b) => a - b);
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[index]!;
}

const rng = new Rng("bench-seed");
const dir = makeTmpDir("sv-bench-");
const vault = await Vault.create({ dir, passphrase: PASSPHRASE, deviceName: "bench", kdf: TEST_KDF });
try {
  const deviceId = vault.deviceId;
  const chunkPlain = new TextEncoder().encode("shared benchmark chunk body for every file");
  const chunkId = blake3Hex(chunkPlain);
  const stored = await vault.objects.putChunk(chunkId, chunkPlain);
  const hlcBase = hlcNow(null, deviceId, Date.UTC(2026, 0, 1));
  const words = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "semantic", "vault", "数据", "中枢", "report", "notes"];
  const tagsPool = ["work", "inbox", "archive", "重要", "draft", "family"];

  const seedStart = performance.now();
  const batch = 1000;
  for (let start = 0; start < FILE_COUNT; start += batch) {
    vault.db.tx(() => {
      for (let i = start; i < Math.min(FILE_COUNT, start + batch); i++) {
        const fileId = newFileId();
        const hlc = encodeHlc({ ...hlcBase, counter: i % 999_999, wall: hlcBase.wall + Math.floor(i / 1000) });
        const bucket = i % 100;
        const p = `data/bucket-${String(bucket).padStart(3, "0")}/folder-${i % 37}/file-${i}.md`;
        const body = `${words[i % words.length]} ${words[(i * 7) % words.length]} document ${i}`;
        const manifest = buildManifest({
          fileId,
          contentBlake3: chunkId,
          size: chunkPlain.length,
          chunker: TEST_CHUNKER,
          chunks: [{ ordinal: 0, chunkId, plainSize: chunkPlain.length, storedSize: chunkPlain.length + 41 }],
          contentType: "text/markdown",
          createdBy: deviceId,
          parentVersionIds: [],
        });
        vault.repo.insertFile({ file_id: fileId, content_type: "text/markdown", created_hlc: hlc, created_device: deviceId });
        vault.repo.insertPathOp({
          opId: `op_${deviceId}:${i + 1}`, kind: "register", fileId, path: p, hlc, deviceId, seq: i + 1, recordedAt: Date.now(),
        });
        vault.repo.insertVersion({
          version_id: manifest.version_id, file_id: fileId, size: manifest.size,
          content_blake3: manifest.content_blake3, format_digest: manifest.format_digest,
          content_type: "text/markdown", created_hlc: hlc, created_device: deviceId, parentIds: [],
        });
        vault.repo.insertManifest(manifest.version_id, manifest);
        vault.repo.insertChunks([{ ordinal: 0, chunk_id: chunkId, plain_size: chunkPlain.length, stored_size: chunkPlain.length + 41 }], manifest.version_id);
        vault.repo.setCurrentVersionIfNewer(fileId, manifest.version_id, { refreshStats: false });
        vault.repo.setChunkLocation(chunkId, deviceId, stored.storageObjectId, "present", 0, Date.now(), { refreshStats: false });
        vault.repo.setFileStats(fileId, 1, 1, 0);
        vault.repo.indexDocument({ fileId, versionId: manifest.version_id, path: p, name: `file-${i}.md`, body, contentType: "text/markdown" });
        if (i % 3 === 0) vault.repo.db.run("INSERT OR IGNORE INTO tags (file_id, tag) VALUES (?, ?)", fileId, tagsPool[i % tagsPool.length]!);
        void blake3Bytes;
      }
    });
  }
  const seedMs = performance.now() - seedStart;

  // Cold start: reopen the vault in a fresh process-like sequence and time the
  // first full listing (P95 budget < 5 s for 100k files).
  await vault.lock();
  const reopenStart = performance.now();
  const cold = await Vault.open({ dir, passphrase: PASSPHRASE });
  const openMs = performance.now() - reopenStart;
  const dbBytes = fs.statSync(path.join(dir, "metadata.sqlite")).size;
  const walPath = path.join(dir, "metadata.sqlite-wal");
  const walBytes = fs.existsSync(walPath) ? fs.statSync(walPath).size : 0;
  const listSamples: number[] = [];
  for (let i = 0; i < 10; i++) {
    const t = performance.now();
    const entries = cold.listEntries({ limit: 200_000 });
    if (entries.length !== FILE_COUNT) throw new Error(`expected ${FILE_COUNT} entries, got ${entries.length}`);
    listSamples.push(performance.now() - t);
  }
  const listP95 = percentile(listSamples, 95);

  const pathSamples: number[] = [];
  for (let i = 0; i < 60; i++) {
    const fileIndex = (i * 997) % FILE_COUNT;
    const needle = `folder-${fileIndex % 37}/file-${fileIndex}.md`;
    const t = performance.now();
    const hits = cold.search({ text: needle, limit: 20 });
    if (hits.length === 0) throw new Error(`path search missed ${needle}`);
    pathSamples.push(performance.now() - t);
  }
  const pathP95 = percentile(pathSamples, 95);

  const ftsSamples: number[] = [];
  for (let i = 0; i < 60; i++) {
    const t = performance.now();
    cold.search({ text: words[i % words.length]!, limit: 20 });
    ftsSamples.push(performance.now() - t);
  }
  const ftsP95 = percentile(ftsSamples, 95);

  const tagSamples: number[] = [];
  for (let i = 0; i < 60; i++) {
    const t = performance.now();
    cold.search({ tags: [tagsPool[i % tagsPool.length]!], limit: 20 });
    tagSamples.push(performance.now() - t);
  }
  const tagP95 = percentile(tagSamples, 95);

  const cjkSamples: number[] = [];
  for (let i = 0; i < 40; i++) {
    const t = performance.now();
    cold.search({ text: "数据", limit: 20 });
    cjkSamples.push(performance.now() - t);
  }
  const cjkP95 = percentile(cjkSamples, 95);
  const cjkMultiSamples: number[] = [];
  for (let i = 0; i < 40; i++) {
    const t = performance.now();
    cold.search({ text: "数据 中枢", limit: 20 });
    cjkMultiSamples.push(performance.now() - t);
  }
  const cjkMultiP95 = percentile(cjkMultiSamples, 95);

  const scanStart = performance.now();
  const chunks = cold.db.all<{ n: number }>("SELECT COUNT(*) AS n FROM chunk_locations WHERE state = 'present'");
  const scanMs = performance.now() - scanStart;

  const rssMb = Math.round(process.memoryUsage().rss / 1024 / 1024);

  // Import throughput on a large file (streaming; memory must not scale with size).
  const bigPath = path.join(makeTmpDir("sv-bench-big-"), "big.bin");
  const bigSize = 64 * 1024 * 1024;
  const handle = fs.openSync(bigPath, "w");
  const block = rng.bytes(1024 * 1024);
  for (let written = 0; written < bigSize; written += block.length) fs.writeSync(handle, block);
  fs.closeSync(handle);
  const beforeImportRss = process.memoryUsage().rss;
  const importStart = performance.now();
  const imported = await cold.importFile(bigPath, { path: "bench/big.bin" });
  const importMs = performance.now() - importStart;
  const importRssDeltaMb = Math.round((process.memoryUsage().rss - beforeImportRss) / 1024 / 1024);
  const peakRssMb = Math.round(process.memoryUsage().rss / 1024 / 1024);

  const result = {
    generated_at: new Date().toISOString(),
    environment: { node: process.version, platform: process.platform, arch: process.arch, cpus: (await import("node:os")).cpus().length, process_rss_mb: rssMb },
    corpus: { files: FILE_COUNT, seed_ms: Math.round(seedMs) },
    budgets: {
      cold_start_p95_ms: Math.round(openMs + listP95),
      open_ms: Math.round(openMs),
      list_p95_ms: Math.round(listP95),
      db_bytes: dbBytes,
      wal_bytes: walBytes,
      cold_start_budget_ms: 5000,
      path_search_p95_ms: Number(pathP95.toFixed(1)),
      path_search_budget_ms: 200,
      fulltext_p95_ms: Number(ftsP95.toFixed(1)),
      fulltext_budget_ms: 500,
      tag_query_p95_ms: Number(tagP95.toFixed(1)),
      cjk_short_p95_ms: Number(cjkP95.toFixed(1)),
      cjk_multi_p95_ms: Number(cjkMultiP95.toFixed(1)),
      metadata_scan_ms: Number(scanMs.toFixed(1)),
    },
    import: {
      file_bytes: bigSize,
      chunk_count: imported.versionId ? imported.size : 0,
      elapsed_ms: Math.round(importMs),
      throughput_mib_s: Number((bigSize / 1024 / 1024 / (importMs / 1000)).toFixed(1)),
      rss_delta_mb: importRssDeltaMb,
      peak_rss_mb: peakRssMb,
    },
    objects: chunks[0]?.n ?? 0,
    checks: {
      cold_start_ok: openMs + listP95 < 5000,
      path_search_ok: pathP95 < 200,
      fulltext_ok: ftsP95 < 500,
      cjk_ok: cjkP95 < 500 && cjkMultiP95 < 500,
      memory_ok: peakRssMb < 1024,
    },
  };
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  const outIndex = process.argv.indexOf("--out");
  if (outIndex !== -1) {
    const outPath = process.argv[outIndex + 1];
    if (!outPath) throw new Error("missing --out value");
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, `${JSON.stringify(result, null, 2)}\n`);
  }
  await cold.lock();
} finally {
  try {
    await vault.lock();
  } catch {
    // already locked
  }
}
