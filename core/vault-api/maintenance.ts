// Vault maintenance workflows: integrity verification, object garbage
// collection, consistent snapshot backup, and verified restore-from-backup.

import * as fs from "node:fs/promises";
import { existsSync } from "node:fs";
import * as path from "node:path";
import { blake3 } from "@noble/hashes/blake3.js";
import { blake3Hex } from "../crypto/hash.ts";
import type { VaultKeyFile, VaultKeys } from "../crypto/keys.ts";
import { sealDeviceKey, type DeviceKeypair } from "../crypto/device.ts";
import { canonicalJson } from "../../packages/protocol/canonical.ts";
import { SvError, bytesToHex } from "../protocol/ids-shim.ts";
import { validateManifest, type FileManifest } from "../model/manifest.ts";
import type { VaultDb } from "../metadata/db.ts";
import type { Repo } from "../metadata/repo.ts";
import type { ObjectStore } from "../cas/objects.ts";
import { atomicWriteFile, readJsonFile } from "./fsutil.ts";
import {
  CONFIG_FILE,
  DEVICE_DIR,
  KEY_FILE,
  type BackupReport,
  type OpenVaultOptions,
  type VaultConfig,
  type VerifyIssue,
  type VerifyReport,
} from "./types.ts";

export interface VerifyContext {
  readonly dir: string;
  readonly deviceId: string;
  readonly repo: Repo;
  readonly objectStore: ObjectStore;
  readonly visibleVersionId: (fileId: string) => string | null;
}

export interface GcContext {
  readonly dir: string;
  readonly repo: Repo;
  readonly objectStore: ObjectStore;
  readonly clock: () => number;
}

export interface BackupContext {
  readonly dir: string;
  readonly vaultId: string;
  readonly config: VaultConfig;
  readonly keyFile: VaultKeyFile;
  readonly keys: VaultKeys;
  readonly device: DeviceKeypair;
  readonly database: VaultDb;
  readonly repo: Repo;
  readonly clock: () => number;
}

export async function verifyVault(
  ctx: VerifyContext,
  options: { deep?: boolean; withMac?: boolean } = {},
): Promise<VerifyReport> {
  const deep = options.deep ?? false;
  const withMac = options.withMac ?? true;
  const issues: VerifyIssue[] = [];
  const versions = ctx.repo.db.all<{ version_id: string; file_id: string; size: number; content_blake3: string }>(
    "SELECT version_id, file_id, size, content_blake3 FROM file_versions",
  );
  let checkedChunks = 0;
  const referenced = new Set<string>();
  for (const version of versions) {
    let manifest: FileManifest | undefined;
    try {
      manifest = ctx.repo.getManifest(version.version_id);
    } catch (error) {
      issues.push({ severity: "error", kind: "manifest_invalid", detail: error instanceof Error ? error.message : String(error), fileId: version.file_id, versionId: version.version_id });
      continue;
    }
    if (!manifest) {
      issues.push({ severity: "error", kind: "manifest_missing", detail: "version has no stored manifest", fileId: version.file_id, versionId: version.version_id });
      continue;
    }
    try {
      validateManifest(manifest);
    } catch (error) {
      issues.push({ severity: "error", kind: "manifest_invalid", detail: error instanceof Error ? error.message : String(error), fileId: version.file_id, versionId: version.version_id });
      continue;
    }
    const currentManifest = manifest;
    const chunks: (string | null)[] = new Array(currentManifest.chunks.length).fill(null);
    let nextIndex = 0;
    const worker = async (): Promise<void> => {
      for (;;) {
        const index = nextIndex++;
        if (index >= currentManifest.chunks.length) return;
        const chunk = currentManifest.chunks[index]!;
        referenced.add(chunk.chunk_id);
        checkedChunks++;
        const stored = ctx.repo.chunkState(chunk.chunk_id, ctx.deviceId);
        if (!stored || stored.state !== "present") continue;
        if (!ctx.objectStore.chunkPresentSync(chunk.chunk_id)) {
          issues.push({ severity: "error", kind: "missing_object", detail: "chunk is marked present but the object file is missing", fileId: version.file_id, versionId: version.version_id, chunkId: chunk.chunk_id });
          continue;
        }
        if (withMac) {
          try {
            const sealed = await ctx.objectStore.readSealed(stored.storage_object_id);
            ctx.objectStore.verifyObject(stored.storage_object_id, chunk.chunk_id, sealed);
          } catch (error) {
            issues.push({ severity: "error", kind: "chunk_mac_failed", detail: error instanceof Error ? error.message : String(error), fileId: version.file_id, versionId: version.version_id, chunkId: chunk.chunk_id });
            continue;
          }
        }
        chunks[index] = chunk.chunk_id;
      }
    };
    const concurrency = Math.min(8, currentManifest.chunks.length || 1);
    await Promise.all(Array.from({ length: concurrency }, () => worker()));
    if (deep && chunks.every((c) => c !== null)) {
      const hasher = blake3.create({ dkLen: 32 });
      try {
        for (const chunkId of chunks) hasher.update(await ctx.objectStore.readChunkPlaintext(chunkId!));
        const digest = bytesToHex(hasher.digest());
        if (digest !== version.content_blake3) {
          issues.push({ severity: "error", kind: "content_hash_mismatch", detail: "reassembled content hash differs from the manifest", fileId: version.file_id, versionId: version.version_id });
        }
      } catch (error) {
        issues.push({ severity: "error", kind: "chunk_mac_failed", detail: error instanceof Error ? error.message : String(error), fileId: version.file_id, versionId: version.version_id });
      }
    }
  }
  const orphanObjects: string[] = [];
  const locationByObject = new Map<string, string>();
  for (const row of ctx.repo.db.all<{ storage_object_id: string; chunk_id: string }>("SELECT storage_object_id, chunk_id FROM chunk_locations")) {
    locationByObject.set(row.storage_object_id, row.chunk_id);
  }
  const objectDir = path.join(ctx.dir, "objects");
  const walk = async (dir: string): Promise<void> => {
    let entries: import("node:fs").Dirent[];
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) await walk(full);
      else if (entry.isFile()) {
        const id = entry.name;
        const chunkId = locationByObject.get(id);
        if (!chunkId || !referenced.has(chunkId)) orphanObjects.push(id);
      }
    }
  };
  await walk(objectDir);
  const indexRows = ctx.repo.db.all<{ file_id: string; version_id: string }>("SELECT file_id, version_id FROM search_index");
  const indexed = new Map(indexRows.map((r) => [r.file_id, r.version_id]));
  for (const file of ctx.repo.db.all<{ file_id: string }>("SELECT file_id FROM files WHERE deleted_hlc IS NULL")) {
    const visible = ctx.visibleVersionId(file.file_id);
    if (!visible) continue;
    const row = indexed.get(file.file_id);
    if (!row) issues.push({ severity: "warning", kind: "index_missing", detail: "file has no index document yet", fileId: file.file_id });
    else if (row !== visible) issues.push({ severity: "warning", kind: "index_stale", detail: "index document points at an older version", fileId: file.file_id, versionId: row });
  }
  return {
    checkedVersions: versions.length,
    checkedChunks,
    deep,
    issues,
    orphanObjects,
    ok: issues.every((issue) => issue.severity === "warning"),
  };
}

export async function gcVault(
  ctx: GcContext,
  options: { graceMs?: number; dryRun?: boolean } = {},
): Promise<{ removed: number; bytes: number; candidates: number }> {
  const graceMs = options.graceMs ?? 24 * 60 * 60 * 1000;
  const dryRun = options.dryRun ?? true;
  const referenced = ctx.repo.referencedChunkIds();
  const pinnedObjects = new Set(
    ctx.repo.db.all<{ storage_object_id: string }>("SELECT DISTINCT storage_object_id FROM chunk_locations WHERE pinned = 1").map((r) => r.storage_object_id),
  );
  const keep = new Set<string>();
  for (const chunkId of referenced) keep.add(ctx.objectStore.storageObjectIdForChunk(chunkId));
  let removed = 0;
  let bytes = 0;
  let candidates = 0;
  const now = ctx.clock();
  const walk = async (dir: string): Promise<void> => {
    let entries: import("node:fs").Dirent[];
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        await walk(full);
        continue;
      }
      if (!entry.isFile()) continue;
      const id = entry.name;
      if (keep.has(id)) continue;
      if (pinnedObjects.has(id)) continue;
      const stat = await fs.stat(full);
      if (now - stat.mtimeMs < graceMs) continue;
      candidates++;
      if (!dryRun) {
        await fs.rm(full, { force: true });
        removed++;
        bytes += stat.size;
      }
    }
  };
  await walk(path.join(ctx.dir, "objects"));
  return { removed, bytes, candidates };
}

export async function backupVault(ctx: BackupContext, targetDir: string): Promise<BackupReport> {
  const dest = path.resolve(targetDir);
  if (existsSync(dest)) {
    const entries = await fs.readdir(dest);
    if (entries.length > 0) throw new SvError("ALREADY_EXISTS", `backup directory ${dest} is not empty`);
  }
  await fs.mkdir(dest, { recursive: true, mode: 0o700 });
  await atomicWriteFile(path.join(dest, KEY_FILE), `${JSON.stringify(ctx.keyFile, null, 2)}\n`);
  await atomicWriteFile(path.join(dest, CONFIG_FILE), `${canonicalJson(ctx.config as unknown as Record<string, unknown>)}\n`);
  await atomicWriteFile(path.join(dest, DEVICE_DIR, `${ctx.device.deviceId}.key`), `${JSON.stringify(sealDeviceKey(ctx.device, ctx.keys.deviceWrapKey), null, 2)}\n`);
  const dbPath = path.join(dest, "metadata.sqlite");
  ctx.database.vacuumInto(dbPath);
  const dbBytes = await fs.readFile(dbPath);
  let objects = 0;
  let bytes = 0;
  const walk = async (dir: string, rel: string): Promise<void> => {
    let entries: import("node:fs").Dirent[];
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      const targetRel = rel === "" ? entry.name : `${rel}/${entry.name}`;
      const targetFull = path.join(dest, "objects", targetRel);
      if (entry.isDirectory()) {
        await fs.mkdir(targetFull, { recursive: true, mode: 0o700 });
        await walk(full, targetRel);
      } else if (entry.isFile()) {
        await fs.mkdir(path.dirname(targetFull), { recursive: true, mode: 0o700 });
        try {
          await fs.link(full, targetFull);
        } catch {
          await fs.copyFile(full, targetFull);
        }
        const stat = await fs.stat(full);
        objects++;
        bytes += stat.size;
      }
    }
  };
  await fs.mkdir(path.join(dest, "objects"), { recursive: true, mode: 0o700 });
  await walk(path.join(ctx.dir, "objects"), "");
  const report: BackupReport = {
    dir: dest,
    vaultId: ctx.vaultId,
    files: ctx.repo.count("files"),
    objects,
    bytes,
    databaseBlake3: blake3Hex(dbBytes),
    createdAt: ctx.clock(),
  };
  await atomicWriteFile(path.join(dest, "backup.json"), `${JSON.stringify(report, null, 2)}\n`);
  return report;
}

export async function restoreVaultFromBackup<
  TVault extends { verify(options?: { deep?: boolean; withMac?: boolean }): Promise<VerifyReport>; lock(): Promise<void> },
>(
  options: { backupDir: string; dir: string; passphrase: string },
  openVault: (options: OpenVaultOptions) => Promise<TVault>,
): Promise<TVault> {
  const backupDir = path.resolve(options.backupDir);
  const target = path.resolve(options.dir);
  if (existsSync(target)) {
    const entries = await fs.readdir(target);
    if (entries.length > 0) throw new SvError("ALREADY_EXISTS", `restore target ${target} is not empty`);
  }
  const report = await readJsonFile<BackupReport>(path.join(backupDir, "backup.json"), "backup manifest");
  const config = await readJsonFile<VaultConfig>(path.join(backupDir, CONFIG_FILE), "backup vault configuration");
  if (config.vault_id !== report.vaultId) throw new SvError("CORRUPT_METADATA", "backup manifest does not match the vault configuration");
  await fs.mkdir(path.join(target, DEVICE_DIR), { recursive: true, mode: 0o700 });
  await fs.copyFile(path.join(backupDir, KEY_FILE), path.join(target, KEY_FILE));
  await fs.copyFile(path.join(backupDir, CONFIG_FILE), path.join(target, CONFIG_FILE));
  for (const entry of await fs.readdir(path.join(backupDir, DEVICE_DIR))) {
    await fs.copyFile(path.join(backupDir, DEVICE_DIR, entry), path.join(target, DEVICE_DIR, entry));
  }
  await fs.copyFile(path.join(backupDir, "metadata.sqlite"), path.join(target, "metadata.sqlite"));
  await fs.mkdir(path.join(target, "objects"), { recursive: true, mode: 0o700 });
  const copyTree = async (from: string, to: string): Promise<void> => {
    for (const entry of await fs.readdir(from, { withFileTypes: true })) {
      const src = path.join(from, entry.name);
      const dst = path.join(to, entry.name);
      if (entry.isDirectory()) {
        await fs.mkdir(dst, { recursive: true, mode: 0o700 });
        await copyTree(src, dst);
      } else if (entry.isFile()) {
        await fs.mkdir(path.dirname(dst), { recursive: true, mode: 0o700 });
        await fs.copyFile(src, dst);
      }
    }
  };
  await copyTree(path.join(backupDir, "objects"), path.join(target, "objects"));
  const vault = await openVault({ dir: target, passphrase: options.passphrase });
  const report2 = await vault.verify({ deep: false });
  if (!report2.ok) {
    await vault.lock();
    throw new SvError("CORRUPT_METADATA", "restored vault failed integrity checks", {
      hint: "检查备份完整性；已恢复的数据已保留，可人工排查。",
    });
  }
  return vault;
}
