#!/usr/bin/env node
// `sv` — the SemanticVault command line.  Every command opens the vault, does
// one thing, and locks it again; nothing keeps the vault key in memory across
// processes.  Machine-readable output is available with --json.

import * as fs from "node:fs";
import * as fsp from "node:fs/promises";
import * as path from "node:path";
import * as readline from "node:readline";
import { fileURLToPath } from "node:url";
import { Vault } from "../../core/vault-api/vault.ts";
import { trustDevice } from "../../core/vault-api/join.ts";
import { pathKey } from "../../core/model/path.ts";
import { HttpRelayClient } from "../../core/sync-engine/relay-client.ts";
import { SyncEngine } from "../../core/sync-engine/engine.ts";
import { SvError, isSvError } from "../../packages/protocol/errors.ts";
import { base64UrlDecode, base64UrlEncode, bytesToHex, hexToBytes } from "../../packages/protocol/ids.ts";
import { generateDeviceKeypair } from "../../core/crypto/device.ts";
import { createEnrollment, verifyEnrollment } from "../../core/sync-engine/enroll.ts";
import { recoveryProof } from "../../core/crypto/recovery.ts";
import { unlockKeyFile, validateKeyFile } from "../../core/crypto/keys.ts";
import {
  beginJoin, completePairing, createPairingInvite, finishJoin, type PairingGrant, type PairingInvite, type PairingInviteSecret, type PairingInviterIdentity,
} from "../../core/crypto/pairing.ts";

interface ParsedArgs {
  readonly command: string[];
  readonly flags: Map<string, string | boolean>;
  readonly positional: string[];
}

const GROUPS_WITH_ACTION = new Set(["tag", "note", "relation", "conflict", "device", "relay", "pair"]);

function parseArgs(argv: readonly string[]): ParsedArgs {
  const flags = new Map<string, string | boolean>();
  const tokens: string[] = [];
  const valueFlags = new Set([
    "--passphrase-file", "--to", "--tag", "--limit", "--keep", "--relay", "--out", "--grace-hours",
    "--device-name", "--invite", "--request", "--secret", "--grant", "--code", "--type", "--after", "--state", "--kit",
    "--before", "--min-size", "--max-size", "--from",
  ]);
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg.startsWith("--")) {
      const [name, inline] = arg.split("=", 2) as [string, string | undefined];
      if (inline !== undefined) {
        flags.set(name, inline);
      } else if (valueFlags.has(name)) {
        const value = argv[++i];
        if (value === undefined) throw new SvError("UNSUPPORTED_OPERATION", `missing value for ${name}`);
        flags.set(name, value);
      } else {
        flags.set(name, true);
      }
    } else {
      tokens.push(arg);
    }
  }
  const group = tokens[0];
  if (group === undefined) return { command: [], flags, positional: [] };
  if (GROUPS_WITH_ACTION.has(group)) {
    const action = tokens[1];
    if (action === undefined) return { command: [group], flags, positional: [] };
    return { command: [group, action], flags, positional: tokens.slice(2) };
  }
  return { command: [group], flags, positional: tokens.slice(1) };
}

function flag(args: ParsedArgs, name: string): string | undefined {
  const value = args.flags.get(name);
  return typeof value === "string" ? value : undefined;
}

function has(args: ParsedArgs, name: string): boolean {
  return args.flags.get(name) === true || typeof args.flags.get(name) === "string";
}

function output(args: ParsedArgs, payload: unknown, human: () => void): void {
  if (has(args, "--json")) process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
  else human();
}

async function readPassphrase(args: ParsedArgs): Promise<string> {
  const fromEnv = process.env.SV_PASSPHRASE;
  if (fromEnv && fromEnv.length > 0) return fromEnv;
  const file = flag(args, "--passphrase-file");
  if (file) return (await fsp.readFile(file, "utf8")).replace(/\r?\n$/u, "");
  if (!process.stdin.isTTY) {
    throw new SvError("PERMISSION_DENIED", "no passphrase available", {
      hint: "设置 SV_PASSPHRASE 或使用 --passphrase-file（非交互环境不会提示输入）。",
    });
  }
  const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
  try {
    const answer = await new Promise<string>((resolve) => rl.question("vault passphrase: ", resolve));
    return answer;
  } finally {
    rl.close();
  }
}

function relayFor(vault: Vault, url: string): HttpRelayClient {
  return new HttpRelayClient({
    baseUrl: url,
    vaultId: vault.vaultId,
    deviceId: vault.deviceId,
    privateKey: vault.device.privateKey,
  });
}

async function withVault<T>(args: ParsedArgs, fn: (vault: Vault) => Promise<T>): Promise<T> {
  const dir = args.positional[0];
  if (!dir) throw new SvError("UNSUPPORTED_OPERATION", "missing vault directory");
  const passphrase = await readPassphrase(args);
  const vault = await Vault.open({ dir, passphrase });
  try {
    return await fn(vault);
  } finally {
    await vault.lock();
  }
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return `${value.toFixed(1)} ${units[unit]}`;
}

function statusLabel(status: string): string {
  switch (status) {
    case "local": return "本地可用";
    case "partial": return "部分缓存";
    case "remote": return "仅远端";
    default: return status;
  }
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const [group, action] = args.command;
  if (!group) {
    printHelp();
    return;
  }
  switch (group) {
    case "init": {
      const dir = args.positional[0];
      if (!dir) throw new SvError("UNSUPPORTED_OPERATION", "usage: sv init <dir>");
      const passphrase = await readPassphrase(args);
      const vault = await Vault.create({
        dir,
        passphrase,
        deviceName: flag(args, "--device-name") ?? "cli",
      });
      output(args, { vault_id: vault.vaultId, device_id: vault.deviceId, dir: path.resolve(dir) }, () => {
        process.stdout.write(`created vault ${vault.vaultId} at ${path.resolve(dir)}\ndevice: ${vault.deviceId}\n`);
      });
      await vault.lock();
      return;
    }
    case "status": {
      await withVault(args, async (vault) => {
        const stats = vault.stats();
        const conflicts = vault.conflicts();
        const role = await fsp.readFile(path.join(vault.dir, "vault.json"), "utf8").catch(() => "{}");
        const relay = JSON.parse(role) as { relay_url?: string };
        const lastSync = vault.repo.getSetting("last_sync_at");
        const lastError = vault.repo.getSetting("last_sync_error");
        output(args, {
          ...stats,
          open_conflicts: conflicts.length,
          relay_url: vault.repo.getSetting("relay_url") ?? relay.relay_url ?? null,
          last_sync_at: lastSync ?? null,
          last_sync_error: lastError && lastError.length > 0 ? lastError : null,
          devices: vault.listDevices(),
        }, () => {
          process.stdout.write(`vault:      ${stats.vaultId}\n`);
          process.stdout.write(`device:     ${stats.deviceId}\n`);
          process.stdout.write(`files:      ${stats.files}\n`);
          process.stdout.write(`versions:   ${stats.versions}\n`);
          process.stdout.write(`chunks:     ${stats.chunks} (${formatBytes(stats.bytes)} stored)\n`);
          process.stdout.write(`operations: ${stats.ops}\n`);
          process.stdout.write(`devices:    ${stats.devices}\n`);
          process.stdout.write(`conflicts:  ${conflicts.length} open\n`);
          const relayUrl = vault.repo.getSetting("relay_url");
          process.stdout.write(`relay:      ${relayUrl ?? "未配置（仅本机）"}\n`);
          process.stdout.write(`last sync:  ${lastSync ?? "never"}\n`);
          if (lastError) process.stdout.write(`last error: ${lastError}\n`);
        });
      });
      return;
    }
    case "import": {
      await withVault(args, async (vault) => {
        const sources = args.positional.slice(1);
        const local = sources[0];
        if (!local) throw new SvError("UNSUPPORTED_OPERATION", "usage: sv import <vaultDir> <file...> [--to path] [--tag tag]");
        if (sources.length > 1) {
          const base = flag(args, "--to");
          const results: { path: string; size: number }[] = [];
          for (const source of sources) {
            const stat = await fsp.stat(source);
            if (stat.isDirectory()) throw new SvError("UNSUPPORTED_OPERATION", "multiple directory imports are not supported; run one at a time");
            const name = path.basename(source);
            results.push(await vault.importFile(source, {
              path: base ? `${base.replace(/\/+$/u, "")}/${name}` : name,
              ...(flag(args, "--tag") ? { tags: [flag(args, "--tag")!] } : {}),
              pin: has(args, "--pin"),
              autoRename: has(args, "--auto-rename"),
            }));
          }
          output(args, results, () => {
            for (const item of results) process.stdout.write(`imported ${item.path} (${formatBytes(item.size)})\n`);
          });
          return;
        }
        const stat = await fsp.stat(local);
        if (stat.isDirectory()) {
          const result = await vault.importDirectory(local, {
            ...(flag(args, "--to") ? { destPath: flag(args, "--to")! } : {}),
            autoRename: has(args, "--auto-rename"),
            onFile: (entryPath) => {
              if (!has(args, "--json")) process.stdout.write(`imported ${entryPath}\n`);
            },
          });
          const tag = flag(args, "--tag");
          if (tag) {
            for (const file of result.files) await vault.addTag(file.fileId, tag);
          }
          output(args, result, () => process.stdout.write(`imported ${result.imported} file(s), skipped ${result.skipped}\n`));
          return;
        }
        const imported = await vault.importFile(local, {
          ...(flag(args, "--to") ? { path: flag(args, "--to")! } : {}),
          ...(flag(args, "--tag") ? { tags: [flag(args, "--tag")!] } : {}),
          autoRename: has(args, "--auto-rename"),
          pin: has(args, "--pin"),
        });
        output(args, imported, () => {
          process.stdout.write(`imported ${imported.path} (${formatBytes(imported.size)}) version ${imported.versionId.slice(0, 12)}…\n`);
        });
      });
      return;
    }
    case "ls": {
      await withVault(args, async (vault) => {
        const target = args.positional[1] ?? "";
        const listing = vault.listDirectory(target);
        output(args, listing, () => {
          for (const dir of listing.directories) process.stdout.write(`d  ${dir}/\n`);
          for (const entry of listing.files) {
            const flags = [entry.status, entry.pinned ? "pinned" : null, entry.hasConflict ? "conflict" : null].filter(Boolean).join(",");
            process.stdout.write(`f  ${entry.path ?? entry.fileId}  ${formatBytes(entry.size)}  [${flags}] ${entry.tags.length > 0 ? `#${entry.tags.join(" #")}` : ""}\n`);
          }
          if (listing.files.length === 0 && listing.directories.length === 0) process.stdout.write("(empty)\n");
        });
      });
      return;
    }
    case "stat": {
      await withVault(args, async (vault) => {
        const target = args.positional[1];
        if (!target) throw new SvError("UNSUPPORTED_OPERATION", "usage: sv stat <vaultDir> <path|fileId>");
        const fileId = vault.resolveFileId(target);
        const entry = vault.listEntries({ includeDeleted: true }).find((candidate) => candidate.fileId === fileId);
        if (!entry) throw new SvError("NOT_FOUND", "file not found");
        const note = vault.getNote(fileId);
        const relations = vault.repo.listRelations(fileId);
        const versions = vault.versions(fileId);
        output(args, { ...entry, note, relations, versionCount: versions.length }, () => {
          process.stdout.write(`file:        ${entry.fileId}\n`);
          process.stdout.write(`path:        ${entry.path ?? "(no active path)"}\n`);
          process.stdout.write(`version:     ${entry.versionId}\n`);
          process.stdout.write(`size:        ${formatBytes(entry.size)}\n`);
          process.stdout.write(`type:        ${entry.contentType}\n`);
          process.stdout.write(`status:      ${statusLabel(entry.status)}${entry.pinned ? " (pinned)" : ""}\n`);
          process.stdout.write(`tags:        ${entry.tags.join(", ") || "-"}\n`);
          process.stdout.write(`versions:    ${versions.length}\n`);
          process.stdout.write(`deleted:     ${entry.deleted ? "yes" : "no"}\n`);
          process.stdout.write(`conflict:    ${entry.hasConflict ? "yes" : "no"}\n`);
          if (note) process.stdout.write(`note:        ${note.text}\n`);
          for (const relation of relations) process.stdout.write(`relation:    ${relation.relation_type} -> ${relation.target_id}\n`);
        });
      });
      return;
    }
    case "cat": {
      await withVault(args, async (vault) => {
        const target = args.positional[1];
        if (!target) throw new SvError("UNSUPPORTED_OPERATION", "usage: sv cat <vaultDir> <path> [--download] [--out file]");
        const fileId = vault.resolveFileId(target);
        if (has(args, "--download")) {
          const relayUrl = requireRelay(vault);
          const engine = new SyncEngine(vault, relayFor(vault, relayUrl));
          await engine.ensureLocalContent(fileId);
        }
        const out = flag(args, "--out");
        let written = 0;
        if (out) {
          // Stream to a temp file and rename on success: no partial output file.
          const temp = `${out}.${process.pid}.tmp`;
          const handle = await fsp.open(temp, "w", 0o600);
          try {
            try {
              for await (const chunk of vault.readStream(fileId)) {
                await handle.write(chunk);
                written += chunk.length;
              }
              await handle.sync();
            } finally {
              await handle.close();
            }
            await fsp.rename(temp, out);
          } catch (error) {
            await fsp.rm(temp, { force: true }).catch(() => undefined);
            throw error;
          }
          process.stderr.write(`wrote ${written} bytes to ${out}\n`);
        } else {
          for await (const chunk of vault.readStream(fileId)) {
            process.stdout.write(chunk);
            written += chunk.length;
          }
        }
      });
      return;
    }
    case "put": {
      await withVault(args, async (vault) => {
        const target = args.positional[1];
        if (!target) throw new SvError("UNSUPPORTED_OPERATION", "usage: sv put <vaultDir> <path> [--from file] (reads stdin otherwise)");
        const from = flag(args, "--from");
        const data = from ? await fsp.readFile(from) : await readStdin();
        const result = await vault.writeFileAtPath(target, data, { autoRename: has(args, "--auto-rename") });
        output(args, result, () => process.stdout.write(`wrote ${result.path} (${formatBytes(result.size)})\n`));
      });
      return;
    }
    case "mkdir": {
      await withVault(args, async (vault) => {
        const target = args.positional[1];
        if (!target) throw new SvError("UNSUPPORTED_OPERATION", "usage: sv mkdir <vaultDir> <path>");
        await vault.mkdir(target);
        process.stdout.write(`created ${target}\n`);
      });
      return;
    }
    case "mv":
    case "cp": {
      await withVault(args, async (vault) => {
        const [from, to] = [args.positional[1], args.positional[2]];
        if (!from || !to) throw new SvError("UNSUPPORTED_OPERATION", `usage: sv ${group} <vaultDir> <from> <to>`);
        if (group === "mv") {
          const sourceEntry = vault.entryByPath(from);
          if (sourceEntry) {
            if (vault.entryByPath(to)) await vault.replaceFile(from, to);
            else await vault.rename(from, to);
          } else {
            await vault.renameDirectory(from, to);
          }
          process.stdout.write(`moved ${from} -> ${to}\n`);
        } else {
          const result = await vault.copy(from, to);
          process.stdout.write(`copied ${from} -> ${result.path} (${result.fileId})\n`);
        }
      });
      return;
    }
    case "rm": {
      await withVault(args, async (vault) => {
        const target = args.positional[1];
        if (!target) throw new SvError("UNSUPPORTED_OPERATION", "usage: sv rm <vaultDir> <path>");
        const normalized = target.replace(/^\/+|\/+$/gu, "");
        if (normalized === "") throw new SvError("UNSUPPORTED_OPERATION", "cannot remove the vault root");
        const entry = vault.entryByPath(normalized);
        if (!entry) {
          const key = pathKey(normalized);
          const isDirectory =
            vault.repo.db.get("SELECT 1 AS x FROM directories WHERE path_key = ? AND deleted_hlc IS NULL", key) !== undefined ||
            vault.listDirectory(normalized).directories.length > 0 ||
            vault.listDirectory(normalized).files.length > 0;
          if (isDirectory) {
            throw new SvError("UNSUPPORTED_OPERATION", "directory removal is not implemented in v1", {
              hint: "删除目录中的文件（sv rm <file>）即可；空目录记录可保留。v1 不提供递归删除，避免误删。",
            });
          }
        }
        const result = await vault.remove(target);
        process.stdout.write(`deleted ${target} (tombstone for ${result.fileId}; content retained)\n`);
      });
      return;
    }
    case "restore": {
      await withVault(args, async (vault) => {
        const target = args.positional[1];
        if (!target) throw new SvError("UNSUPPORTED_OPERATION", "usage: sv restore <vaultDir> <fileId|path> [--to path]");
        const fileId = vault.resolveFileIdForRestore(target);
        vault.restore(fileId, flag(args, "--to"));
        const entry = vault.listEntries({ includeDeleted: true }).find((candidate) => candidate.fileId === fileId);
        process.stdout.write(`restored ${target} (${fileId})${entry?.path ? ` at ${entry.path}` : " without a path"}\n`);
      });
      return;
    }
    case "versions": {
      await withVault(args, async (vault) => {
        const target = args.positional[1];
        if (!target) throw new SvError("UNSUPPORTED_OPERATION", "usage: sv versions <vaultDir> <path>");
        const fileId = vault.resolveFileId(target);
        const versions = vault.versions(fileId);
        const heads = new Set(vault.repo.headIds(fileId));
        const selected = vault.visibleVersionId(fileId);
        output(args, { fileId, visible: selected, versions }, () => {
          for (const version of versions) {
            const marks = [heads.has(version.version_id) ? "head" : null, version.version_id === selected ? "visible" : null].filter(Boolean).join(",");
            process.stdout.write(`${version.version_id.slice(0, 16)}…  ${formatBytes(Number(version.size))}  ${version.created_hlc}  ${version.created_device.slice(0, 12)}  ${marks}\n`);
          }
        });
      });
      return;
    }
    case "tag": {
      await withVault(args, async (vault) => {
        const target = args.positional[1];
        const tagValue = args.positional[2];
        if (!target || !tagValue) throw new SvError("UNSUPPORTED_OPERATION", `usage: sv tag ${action ?? "add"} <vaultDir> <path> <tag>`);
        if (action === "remove") await vault.removeTag(target, tagValue);
        else await vault.addTag(target, tagValue);
        process.stdout.write(`${action === "remove" ? "removed" : "added"} tag ${tagValue}\n`);
      });
      return;
    }
    case "note": {
      await withVault(args, async (vault) => {
        const target = args.positional[1];
        if (!target) throw new SvError("UNSUPPORTED_OPERATION", "usage: sv note set|show <vaultDir> <path> [text]");
        if (action === "show") {
          const note = vault.getNote(target);
          if (!note) process.stdout.write("(no note)\n");
          else process.stdout.write(`${note.text}\n`);
          return;
        }
        const text = args.positional[2];
        if (text === undefined) throw new SvError("UNSUPPORTED_OPERATION", "missing note text");
        await vault.setNote(target, text);
        process.stdout.write("note saved\n");
      });
      return;
    }
    case "relation": {
      await withVault(args, async (vault) => {
        const [source, relationType, target] = [args.positional[1], args.positional[2], args.positional[3]];
        if (!source || !relationType || !target) throw new SvError("UNSUPPORTED_OPERATION", "usage: sv relation add|remove <vaultDir> <source> <type> <target>");
        if (action === "remove") await vault.removeRelation(source, relationType, target);
        else await vault.addRelation(source, relationType, target);
        process.stdout.write(`relation ${action ?? "add"}: ${source} ${relationType} ${target}\n`);
      });
      return;
    }
    case "search": {
      await withVault(args, async (vault) => {
        const text = args.positional[1];
        const tags = flag(args, "--tag");
        const results = vault.search({
          ...(text ? { text } : {}),
          ...(tags ? { tags: [tags] } : {}),
          ...(flag(args, "--type") ? { contentType: flag(args, "--type")! } : {}),
          ...(flag(args, "--limit") ? { limit: Number(flag(args, "--limit")) } : {}),
          ...(flag(args, "--after") ? { modifiedAfter: Date.parse(flag(args, "--after")!) } : {}),
          ...(flag(args, "--before") ? { modifiedBefore: Date.parse(flag(args, "--before")!) } : {}),
          ...(flag(args, "--min-size") ? { minSize: Number(flag(args, "--min-size")) } : {}),
          ...(flag(args, "--max-size") ? { maxSize: Number(flag(args, "--max-size")) } : {}),
          ...(has(args, "--local-only") ? { localOnly: true } : {}),
          ...(has(args, "--conflicts") ? { hasConflict: true } : {}),
        });
        output(args, results, () => {
          for (const hit of results) {
            process.stdout.write(`${hit.path ?? hit.fileId}  ${formatBytes(hit.size)}  [${statusLabel(hit.status)}]${hit.indexStale ? " (索引过期)" : ""}\n`);
            if (hit.snippet) process.stdout.write(`    ${hit.snippet.replaceAll("\n", " ")}\n`);
          }
          if (results.length === 0) process.stdout.write("no matches\n");
        });
      });
      return;
    }
    case "conflict": {
      await withVault(args, async (vault) => {
        if (action === "resolve") {
          const id = args.positional[1];
          const keep = flag(args, "--keep") ?? "both";
          if (!id) throw new SvError("UNSUPPORTED_OPERATION", "usage: sv conflict resolve <vaultDir> <id> --keep a|b|both");
          if (keep !== "a" && keep !== "b" && keep !== "both") throw new SvError("UNSUPPORTED_OPERATION", "invalid --keep value");
          vault.resolveConflict(id, `keep_${keep}` as "keep_a" | "keep_b" | "keep_both");
          process.stdout.write(`resolved ${id} (keep ${keep})\n`);
          return;
        }
        const conflicts = vault.conflicts();
        output(args, conflicts, () => {
          if (conflicts.length === 0) process.stdout.write("no open conflicts\n");
          for (const conflict of conflicts) {
            process.stdout.write(`${conflict.id}  ${conflict.kind}  ${conflict.path ?? conflict.fileId ?? ""}\n    ${conflict.summary}\n`);
            if (conflict.versionA) process.stdout.write(`    a: ${conflict.versionA}\n`);
            if (conflict.versionB) process.stdout.write(`    b: ${conflict.versionB}\n`);
          }
        });
      });
      return;
    }
    case "reindex": {
      await withVault(args, async (vault) => {
        const result = await vault.rebuildSearchIndex();
        output(args, result, () => process.stdout.write(`reindexed ${result.processed}/${result.queued} file(s)\n`));
      });
      return;
    }
    case "verify": {
      await withVault(args, async (vault) => {
        const report = await vault.verify({ deep: has(args, "--deep") });
        output(args, report, () => {
          process.stdout.write(`versions: ${report.checkedVersions}, chunks: ${report.checkedChunks}, deep: ${report.deep}\n`);
          for (const issue of report.issues) process.stdout.write(`${issue.severity.toUpperCase()} ${issue.kind}: ${issue.detail}\n`);
          if (report.orphanObjects.length > 0) process.stdout.write(`orphan objects: ${report.orphanObjects.length} (safe to collect)\n`);
          process.stdout.write(report.ok ? "integrity: OK\n" : "integrity: PROBLEMS FOUND\n");
        });
        if (!report.ok) process.exitCode = 2;
      });
      return;
    }
    case "gc": {
      await withVault(args, async (vault) => {
        const graceHours = Number(flag(args, "--grace-hours") ?? "24");
        const result = await vault.gc({ graceMs: graceHours * 3600 * 1000, dryRun: !has(args, "--force") });
        output(args, result, () => {
          process.stdout.write(`${has(args, "--force") ? "removed" : "would remove"}: ${result.candidates} object(s)${has(args, "--force") ? `, ${formatBytes(result.bytes)}` : ""}\n`);
          if (!has(args, "--force")) process.stdout.write("(dry run; re-run with --force to delete unreferenced objects)\n");
        });
      });
      return;
    }
    case "backup": {
      await withVault(args, async (vault) => {
        const target = args.positional[1];
        if (!target) throw new SvError("UNSUPPORTED_OPERATION", "usage: sv backup <vaultDir> <targetDir>");
        const report = await vault.backup(target);
        output(args, report, () => {
          process.stdout.write(`backup written to ${report.dir}\n`);
          process.stdout.write(`files: ${report.files}, objects: ${report.objects}, bytes: ${formatBytes(report.bytes)}\n`);
          process.stdout.write(`database blake3: ${report.databaseBlake3}\n`);
        });
      });
      return;
    }
    case "restore-backup": {
      const backupDir = args.positional[0];
      const dir = args.positional[1];
      if (!backupDir || !dir) throw new SvError("UNSUPPORTED_OPERATION", "usage: sv restore-backup <backupDir> <vaultDir>");
      const passphrase = await readPassphrase(args);
      const vault = await Vault.restoreFromBackup({ backupDir, dir, passphrase });
      process.stdout.write(`restored vault ${vault.vaultId} into ${path.resolve(dir)}\n`);
      await vault.lock();
      return;
    }
    case "recovery-kit": {
      await withVault(args, async (vault) => {
        const out = flag(args, "--out");
        if (!out) throw new SvError("UNSUPPORTED_OPERATION", "usage: sv recovery-kit <vaultDir> --out kit.json");
        const kit = {
          format_version: 1,
          vault_id: vault.vaultId,
          created_at: Date.now(),
          key_file: vault.keysFile,
          devices: vault.listDevices().map((device) => ({
            device_id: device.deviceId,
            public_key: device.publicKey,
            name: device.name,
            revoked_at: device.revokedAt,
          })),
        };
        await fsp.writeFile(out, `${JSON.stringify(kit, null, 2)}\n`, { mode: 0o600 });
        process.stdout.write(`recovery kit written to ${out}\n`);
        process.stdout.write("store it offline: it contains the wrapped vault master key and device trust anchors.\n");
      });
      return;
    }
    case "recover": {
      const dir = args.positional[0];
      const kitPath = flag(args, "--kit");
      const relayUrl = flag(args, "--relay");
      if (!dir || !kitPath || !relayUrl) {
        throw new SvError("UNSUPPORTED_OPERATION", "usage: sv recover <newVaultDir> --kit kit.json --relay <url> [--device-name name] [--download-all]");
      }
      const passphrase = await readPassphrase(args);
      const kit = JSON.parse(await fsp.readFile(kitPath, "utf8")) as {
        format_version: number;
        vault_id: string;
        key_file: unknown;
        devices: { device_id: string; public_key: string; name: string }[];
      };
      if (kit.format_version !== 1) throw new SvError("UNSUPPORTED_OPERATION", "unsupported recovery kit version");
      const keyFile = validateKeyFile(kit.key_file);
      if (keyFile.vault_id !== kit.vault_id) throw new SvError("CORRUPT_METADATA", "recovery kit is inconsistent");
      const keys = unlockKeyFile(passphrase, keyFile);
      const vault = await Vault.createJoined({
        dir,
        passphrase,
        vaultId: kit.vault_id,
        masterKey: keys.masterKey,
        deviceName: flag(args, "--device-name") ?? "recovered",
        trustedPeer: kit.devices[0]
          ? { deviceId: kit.devices[0].device_id, publicKeyHex: kit.devices[0].public_key, name: kit.devices[0].name }
          : undefined,
      });
      try {
        for (const device of kit.devices.slice(1)) {
          trustDevice(vault.repo, device.device_id, device.public_key, device.name, Date.now());
        }
        vault.repo.setSetting("relay_url", relayUrl);
        const client = relayFor(vault, relayUrl);
        await client.recoverDevice(recoveryProof(keys.masterKey, kit.vault_id), Buffer.from(vault.device.publicKey).toString("base64url"), flag(args, "--device-name") ?? "recovered");
        const engine = new SyncEngine(vault, client);
        const report = await engine.runOnce();
        let downloaded = 0;
        if (has(args, "--download-all")) {
          for (const entry of vault.listEntries()) downloaded += (await engine.ensureLocalContent(entry.fileId)).downloaded;
        }
        output(args, { vault_id: kit.vault_id, device_id: vault.deviceId, fetched: report.fetchedOps, applied: report.appliedOps, downloaded }, () => {
          process.stdout.write(`recovered vault metadata: ${report.fetchedOps} ops fetched, ${report.appliedOps} applied\n`);
          process.stdout.write(`device: ${vault.deviceId}\n`);
          if (has(args, "--download-all")) process.stdout.write(`content downloaded: ${downloaded} chunk(s)\n`);
        });
      } finally {
        await vault.lock();
      }
      return;
    }
    case "relay": {
      await withVault(args, async (vault) => {
        if (action === "attach") {
          const url = flag(args, "--relay");
          if (!url) throw new SvError("UNSUPPORTED_OPERATION", "usage: sv relay attach <vaultDir> --relay http://127.0.0.1:8787");
          const client = relayFor(vault, url);
          try {
            await client.createVault(Buffer.from(vault.device.publicKey).toString("base64url"), "cli", recoveryProof(vault.keys.masterKey, vault.vaultId));
          } catch (error) {
            if (!isSvError(error) || error.code !== "ALREADY_EXISTS") throw error;
          }
          vault.repo.setSetting("relay_url", url);
          process.stdout.write(`relay configured: ${url}\n`);
          return;
        }
        const url = vault.repo.getSetting("relay_url");
        if (!url) throw new SvError("UNSUPPORTED_OPERATION", "no relay configured; run sv relay attach");
        const stats = await relayFor(vault, url).head();
        output(args, stats, () => process.stdout.write(`relay head: ${stats.head_seq}, devices: ${stats.devices}, objects: ${stats.objects}\n`));
      });
      return;
    }
    case "sync": {
      await withVault(args, async (vault) => {
        const url = flag(args, "--relay") ?? vault.repo.getSetting("relay_url");
        if (!url) throw new SvError("UNSUPPORTED_OPERATION", "no relay configured; run sv relay attach <dir> --relay <url>");
        vault.repo.setSetting("relay_url", url);
        const engine = new SyncEngine(vault, relayFor(vault, url));
        const report = await engine.runOnce();
        output(args, report, () => {
          process.stdout.write(`sync ${report.ok ? "completed" : "finished with issues"} in ${report.finishedAt - report.startedAt} ms\n`);
          process.stdout.write(`  uploaded ops:      ${report.uploadedOps}\n`);
          process.stdout.write(`  uploaded objects:  ${report.uploadedObjects}\n`);
          process.stdout.write(`  fetched ops:       ${report.fetchedOps} (applied ${report.appliedOps}, deferred ${report.deferredOps})\n`);
          process.stdout.write(`  downloaded objects:${report.downloadedObjects}\n`);
          process.stdout.write(`  open conflicts:    ${report.openConflicts}\n`);
          process.stdout.write(`  cursor:            ${report.cursor}\n`);
          for (const issue of report.issues) process.stdout.write(`  ${issue.phase} ${issue.code}: ${issue.message}\n`);
        });
        if (!report.ok) process.exitCode = 3;
      });
      return;
    }
    case "pair": {
      if (action === "request") {
        const invitePath = flag(args, "--invite");
        const statePath = flag(args, "--state");
        const outPath = flag(args, "--out");
        if (!invitePath || !statePath || !outPath) {
          throw new SvError("UNSUPPORTED_OPERATION", "usage: sv pair request --invite invite.json --state joiner-state.json --out request.json [--device-name phone]");
        }
        const invite = JSON.parse(await fsp.readFile(invitePath, "utf8")) as PairingInvite;
        const device = generateDeviceKeypair();
        const state = beginJoin(invite, device, flag(args, "--device-name") ?? "new device");
        const statePayload = {
          format_version: 1,
          invite,
          device_id: device.deviceId,
          public_key: bytesToHex(device.publicKey),
          private_key: bytesToHex(device.privateKey),
          ephemeral_secret: bytesToHex(state.ephemeral_secret),
          request: state.request,
        };
        await fsp.writeFile(statePath, `${JSON.stringify(statePayload, null, 2)}\n`, { mode: 0o600 });
        await fsp.writeFile(outPath, `${JSON.stringify(state.request, null, 2)}\n`, { mode: 0o644 });
        process.stdout.write(`pairing request written to ${outPath}\n`);
        process.stdout.write(`confirmation code: ${state.request.code}\n`);
        process.stdout.write(`private state kept in ${statePath} (mode 600; never share it)\n`);
        return;
      }
      if (action === "grant") {
        await withVault(args, async (vault) => {
          const secretPath = flag(args, "--secret");
          const requestPath = flag(args, "--request");
          const code = flag(args, "--code");
          const outPath = flag(args, "--out");
          if (!secretPath || !requestPath || !code || !outPath) {
            throw new SvError("UNSUPPORTED_OPERATION", "usage: sv pair grant <vaultDir> --secret secret.json --request request.json --code 123456 --out grant.json");
          }
          const secret = JSON.parse(await fsp.readFile(secretPath, "utf8")) as {
            invite: PairingInvite;
            ephemeral_secret: string;
            inviter?: PairingInviterIdentity;
          };
          const request = JSON.parse(await fsp.readFile(requestPath, "utf8")) as Parameters<typeof completePairing>[1];
          const state: PairingInviteSecret = {
            invite: secret.invite,
            ephemeral_secret: hexToBytes(secret.ephemeral_secret),
            master_key: vault.keys.masterKey,
            inviter: secret.inviter ?? {
              device_id: vault.deviceId,
              public_key: base64UrlEncode(vault.device.publicKey),
            },
          };
          const grant = completePairing(state, request, code);
          const joinerPublicKey = base64UrlDecode(request.joiner_public_key);
          await vault.enrollDevice(request.joiner_device_id, bytesToHex(joinerPublicKey), request.joiner_device_name);
          const enrollment = createEnrollment({
            vaultId: vault.vaultId,
            authorizerDeviceId: vault.deviceId,
            authorizerPrivateKey: vault.device.privateKey,
            deviceId: request.joiner_device_id,
            publicKey: joinerPublicKey,
            name: request.joiner_device_name,
          });
          const relayUrl = vault.repo.getSetting("relay_url") ?? null;
          const payload = {
            format_version: 1,
            grant,
            enrollment,
            relay_url: relayUrl,
            inviter: {
              device_id: vault.deviceId,
              public_key: base64UrlEncode(vault.device.publicKey),
              name: "inviter",
            },
          };
          await fsp.writeFile(outPath, `${JSON.stringify(payload, null, 2)}\n`, { mode: 0o600 });
          process.stdout.write(`pairing grant written to ${outPath}\n`);
          if (relayUrl) process.stdout.write(`relay: ${relayUrl}\n`);
          process.stdout.write("copy the grant file to the new device and run: sv pair accept ...\n");
        });
        return;
      }
      if (action === "accept") {
        const dir = args.positional[0];
        const invitePath = flag(args, "--invite");
        const statePath = flag(args, "--state");
        const grantPath = flag(args, "--grant");
        if (!dir || !invitePath || !statePath || !grantPath) {
          throw new SvError("UNSUPPORTED_OPERATION", "usage: sv pair accept <newVaultDir> --invite invite.json --state joiner-state.json --grant grant.json");
        }
        const passphrase = await readPassphrase(args);
        const invite = JSON.parse(await fsp.readFile(invitePath, "utf8")) as PairingInvite;
        const stateFile = JSON.parse(await fsp.readFile(statePath, "utf8")) as {
          private_key: string; public_key: string; ephemeral_secret: string; request: Parameters<typeof beginJoin>[2] extends never ? never : ReturnType<typeof beginJoin>["request"];
        };
        const grantFile = JSON.parse(await fsp.readFile(grantPath, "utf8")) as {
          grant: PairingGrant;
          enrollment: Parameters<typeof HttpRelayClient.prototype.enrollDevice>[0];
          relay_url: string | null;
          inviter?: { device_id: string; public_key: string; name: string };
        };
        const joinerState = {
          ephemeral_secret: hexToBytes(stateFile.ephemeral_secret),
          ephemeral_pub: stateFile.request.joiner_ephemeral_pub,
          request: stateFile.request,
        };
        const masterKey = finishJoin(joinerState, grantFile.grant, invite);
        const inviterDeviceId = grantFile.grant.inviter_device_id;
        const inviterPublicKey = base64UrlDecode(grantFile.grant.inviter_public_key);
        if (
          grantFile.enrollment.enrollment.authorizer !== inviterDeviceId ||
          !verifyEnrollment({ vaultId: invite.vault_id, enrollment: grantFile.enrollment, authorizerPublicKey: inviterPublicKey })
        ) {
          throw new SvError("PERMISSION_DENIED", "enrollment authorization does not match the pairing grant inviter");
        }
        const privateKey = hexToBytes(stateFile.private_key);
        const publicKey = hexToBytes(stateFile.public_key);
        const deviceId = stateFile.request.joiner_device_id;
        // Enroll on the relay *before* creating local state: a failed enrollment
        // must not leave a half-created vault behind.
        let relayClient: HttpRelayClient | null = null;
        if (grantFile.relay_url) {
          relayClient = new HttpRelayClient({
            baseUrl: grantFile.relay_url,
            vaultId: invite.vault_id,
            deviceId,
            privateKey,
          });
          await relayClient.enrollDevice(grantFile.enrollment);
        }
        const vault = await Vault.createJoined({
          dir,
          passphrase,
          vaultId: invite.vault_id,
          masterKey,
          deviceName: stateFile.request.joiner_device_name,
          deviceKeypair: { privateKey, publicKey },
          trustedPeer: {
            deviceId: inviterDeviceId,
            publicKeyHex: bytesToHex(inviterPublicKey),
            name: grantFile.inviter?.name ?? "inviter",
          },
        });
        try {
          if (relayClient && grantFile.relay_url) {
            vault.repo.setSetting("relay_url", grantFile.relay_url);
            const engine = new SyncEngine(vault, relayClient);
            const report = await engine.runOnce();
            process.stdout.write(`joined vault ${vault.vaultId} as ${vault.deviceId}\n`);
            process.stdout.write(`initial sync: fetched ${report.fetchedOps}, applied ${report.appliedOps}, uploaded ${report.uploadedOps}\n`);
          } else {
            process.stdout.write(`joined vault ${vault.vaultId} as ${vault.deviceId} (no relay configured yet)\n`);
          }
        } finally {
          await vault.lock();
        }
        return;
      }
      throw new SvError("UNSUPPORTED_OPERATION", "usage: sv pair request|grant|accept ...");
    }
    case "device": {
      await withVault(args, async (vault) => {
        if (action === "list") {
          const devices = vault.listDevices();
          output(args, devices, () => {
            for (const device of devices) {
              process.stdout.write(`${device.deviceId}  ${device.name}${device.isSelf ? " (self)" : ""}${device.revokedAt ? " [revoked]" : ""}\n`);
            }
          });
          return;
        }
        if (action === "revoke") {
          const target = args.positional[1];
          if (!target) throw new SvError("UNSUPPORTED_OPERATION", "usage: sv device revoke <vaultDir> <deviceId>");
          await vault.revokeDevice(target);
          const url = vault.repo.getSetting("relay_url");
          if (url) await relayFor(vault, url).revokeDevice(target);
          process.stdout.write(`revoked ${target}\n`);
          return;
        }
        if (action === "invite") {
          const inviter: PairingInviterIdentity = {
            device_id: vault.deviceId,
            public_key: base64UrlEncode(vault.device.publicKey),
          };
          const invite = createPairingInvite(vault.keys.masterKey, vault.vaultId, inviter);
          const secretFile = flag(args, "--secret");
          const outFile = flag(args, "--out");
          const secretPayload: PairingInviteSecret = invite;
          if (outFile) await fsp.writeFile(outFile, `${JSON.stringify(invite.invite, null, 2)}\n`, { mode: 0o600 });
          if (secretFile) {
            await fsp.writeFile(secretFile, `${JSON.stringify({ invite: invite.invite, ephemeral_secret: bytesToHex(invite.ephemeral_secret), inviter: invite.inviter }, null, 2)}\n`, { mode: 0o600 });
          }
          output(args, { invite: invite.invite, secret_file: secretFile ?? null }, () => {
            process.stdout.write(`${JSON.stringify(invite.invite, null, 2)}\n`);
            if (secretFile) process.stdout.write(`\nsecret saved to ${secretFile} (keep it private; single use)\n`);
            void secretPayload;
          });
          return;
        }
        throw new SvError("UNSUPPORTED_OPERATION", "usage: sv device list|revoke|invite");
      });
      return;
    }
    case "debug-ids": {
      await withVault(args, async (vault) => {
        const device = generateDeviceKeypair();
        process.stdout.write(`${device.deviceId}\n`);
        void vault;
      });
      return;
    }
    case "help":
    case "--help":
      printHelp();
      return;
    default:
      throw new SvError("UNSUPPORTED_OPERATION", `unknown command ${JSON.stringify(group)}`);
  }
}

function dirnameOf(target: string): string {
  const slash = target.lastIndexOf("/");
  return slash === -1 ? "" : target.slice(0, slash);
}

function requireRelay(vault: Vault): string {
  const url = vault.repo.getSetting("relay_url");
  if (!url) throw new SvError("UNSUPPORTED_OPERATION", "no relay configured; run sv relay attach");
  return url;
}

async function readStdin(): Promise<Uint8Array> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks);
}

function printHelp(): void {
  process.stdout.write(`SemanticVault CLI (sv)

  sv init <dir> [--device-name name]
  sv status <dir> [--json]
  sv import <dir> <file|directory> [--to path] [--tag tag] [--pin] [--auto-rename]
  sv ls <dir> [path] [--json]
  sv stat <dir> <path|fileId> [--json]
  sv cat <dir> <path> [--download] [--out file]
  sv put <dir> <path> [--from file]
  sv mkdir <dir> <path>
  sv mv|cp <dir> <from> <to>
  sv rm <dir> <path>
  sv restore <dir> <fileId|path>
  sv versions <dir> <path>
  sv tag add|remove <dir> <path> <tag>
  sv note set|show <dir> <path> [text]
  sv relation add|remove <dir> <source> <type> <target>
  sv search <dir> [text] [--tag tag] [--type mime] [--local-only] [--conflicts]
  sv conflict list <dir> | sv conflict resolve <dir> <id> --keep a|b|both
  sv reindex <dir>                    # rebuild the derived full-text index
  sv verify <dir> [--deep] [--json]
  sv gc <dir> [--force] [--grace-hours 24]
  sv backup <dir> <targetDir>
  sv restore-backup <backupDir> <dir>
  sv relay attach <dir> --relay <url>
  sv relay info <dir>
  sv sync <dir> [--relay <url>] [--json]
  sv device list|revoke|invite <dir> ...

Passphrase: SV_PASSPHRASE or --passphrase-file. Data never leaves this machine
unless a relay is configured explicitly.
`);
}

const entryPath = path.resolve(fileURLToPath(import.meta.url));
const invokedPath = process.argv[1] ? path.resolve(process.argv[1]) : "";
const isEntryPoint = process.platform === "win32" ? invokedPath.toLowerCase() === entryPath.toLowerCase() : invokedPath === entryPath;
if (isEntryPoint) {
  // Piping CLI output into `head`/`less` must not print a stack trace.
  const ignoreEpipe = (error: NodeJS.ErrnoException): void => {
    if (error.code === "EPIPE") process.exit(0);
    throw error;
  };
  process.stdout.on("error", ignoreEpipe);
  process.stderr.on("error", ignoreEpipe);
  main().catch((error: unknown) => {
    const sv = isSvError(error) ? error : new SvError("OUTCOME_UNKNOWN", error instanceof Error ? error.message : String(error));
    process.stderr.write(`error [${sv.code}]: ${sv.message}\n`);
    if (sv.hint) process.stderr.write(`hint: ${sv.hint}\n`);
    if (process.env.SV_DEBUG && error instanceof Error && error.stack) process.stderr.write(`${error.stack}\n`);
    process.exitCode = 1;
  });
}

export { main };
