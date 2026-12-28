// Local Vault service for platform VFS adapters.
//
// The FUSE mount (and, conceptually, the Windows service) is a thin adapter:
// all file semantics live here, next to the Vault, so a crash of the adapter
// never leaves a half-committed version.  Writes go to a staging file and only
// become a new immutable version on commit (close/rename), exactly like the
// Windows "temporary file + atomic replace" pattern in the task book.
//
// Transport: loopback HTTP + a random bearer token.  The token is printed once
// on stdout for the launching adapter; it is not persisted.

import * as http from "node:http";
import * as fsp from "node:fs/promises";
import * as path from "node:path";
import { randomBytes } from "node:crypto";
import { Vault, type FileEntry } from "../../core/vault-api/vault.ts";
import { SvError, isSvError } from "../../packages/protocol/errors.ts";
import { normalizeVaultPath, pathKey, dirname, basename, likePrefix } from "../../core/model/path.ts";
import type { FileManifest } from "../../core/model/manifest.ts";
import { bytesToHex } from "../../packages/protocol/ids.ts";
import { SyncEngine } from "../../core/sync-engine/engine.ts";
import { HttpRelayClient } from "../../core/sync-engine/relay-client.ts";

export interface ServiceOptions {
  readonly vaultDir: string;
  readonly passphrase: string;
  readonly port?: number;
  readonly host?: string;
  readonly now?: () => number;
  /** Enables on-demand download of remote-only content while mounted. */
  readonly relayUrl?: string;
}

interface WriteHandle {
  readonly id: string;
  targetPath: string;
  readonly stagingPath: string;
  file: fsp.FileHandle | null;
  size: number;
  contentType?: string;
  createdAt: number;
  /** Existing version to copy lazily before the first modification. */
  baseVersionId: string | null;
  baseSize: number;
  prefetched: boolean;
  /** A write or truncate happened, so the staging content must be committed. */
  modified: boolean;
  /** O_TRUNC/create: even an untouched handle must produce an empty version. */
  mustCommit: boolean;
  /** unlink() while open: POSIX keeps the fd readable but never recreates the name. */
  orphaned: boolean;
}

const MAX_READ = 1024 * 1024;
const MAX_TRUNCATE_BYTES = 64 * 1024 * 1024 * 1024;
const STAGING_MAX_AGE_MS = 24 * 60 * 60 * 1000;

export class VaultService {
  readonly vault: Vault;
  readonly token: string;
  private readonly server: http.Server;
  private readonly options: ServiceOptions;
  private readonly handles = new Map<string, WriteHandle>();
  /** Names created by an open handle but not committed yet (POSIX visibility). */
  private readonly pendingCreates = new Map<string, string>();
  // Immutable chunks make a small LRU safe; FUSE reads arrive in 128 KiB slices
  // and would otherwise re-decrypt the same 1 MiB chunk many times.
  private readonly chunkCache = new Map<string, Uint8Array>();
  private readonly layoutCache = new Map<string, { offsets: number[]; total: number }>();
  private readonly stagingDir: string;
  private port = 0;
  private closed = false;

  private constructor(vault: Vault, options: ServiceOptions) {
    this.vault = vault;
    this.options = options;
    this.token = bytesToHex(randomBytes(24));
    this.stagingDir = path.join(vault.dir, "tmp", "staging");
    this.server = http.createServer((req, res) => {
      void this.handle(req, res);
    });
  }

  static async open(options: ServiceOptions): Promise<VaultService> {
    const vault = await Vault.open({ dir: options.vaultDir, passphrase: options.passphrase });
    if (options.relayUrl) vault.repo.setSetting("relay_url", options.relayUrl);
    const service = new VaultService(vault, options);
    await fsp.mkdir(service.stagingDir, { recursive: true, mode: 0o700 });
    await service.cleanupStaging();
    return service;
  }

  get url(): string {
    return `http://${this.options.host ?? "127.0.0.1"}:${this.port}`;
  }

  async listen(): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      this.server.once("error", reject);
      this.server.listen(this.options.port ?? 0, this.options.host ?? "127.0.0.1", () => {
        const address = this.server.address();
        this.port = typeof address === "object" && address !== null ? address.port : 0;
        resolve();
      });
    });
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    for (const handle of this.handles.values()) {
      await handle.file?.close().catch(() => undefined);
      await fsp.rm(handle.stagingPath, { force: true }).catch(() => undefined);
    }
    this.handles.clear();
    this.pendingCreates.clear();
    await new Promise<void>((resolve) => this.server.close(() => resolve()));
    await this.vault.lock();
  }

  private async cleanupStaging(): Promise<void> {
    const entries = await fsp.readdir(this.stagingDir).catch(() => [] as string[]);
    const now = Date.now();
    for (const name of entries) {
      const full = path.join(this.stagingDir, name);
      const stat = await fsp.stat(full).catch(() => null);
      if (stat && now - stat.mtimeMs > STAGING_MAX_AGE_MS) await fsp.rm(full, { force: true }).catch(() => undefined);
    }
  }

  // --------------------------------------------------------------- transport
  private authorized(req: http.IncomingMessage): boolean {
    return req.headers["x-sv-service-token"] === this.token;
  }

  private async readBody(req: http.IncomingMessage, limit = 16 * 1024 * 1024): Promise<Buffer> {
    const chunks: Buffer[] = [];
    let total = 0;
    for await (const chunk of req) {
      const buffer = chunk as Buffer;
      total += buffer.length;
      if (total > limit) throw new SvError("UNSUPPORTED_OPERATION", "request body too large");
      chunks.push(buffer);
    }
    return Buffer.concat(chunks);
  }

  private sendJson(res: http.ServerResponse, status: number, payload: unknown): void {
    const text = JSON.stringify(payload);
    res.writeHead(status, { "content-type": "application/json; charset=utf-8", "content-length": String(Buffer.byteLength(text)) });
    res.end(text);
  }

  private async handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    try {
      const url = new URL(req.url ?? "/", "http://localhost");
      if (url.pathname === "/health") {
        this.sendJson(res, 200, { ok: true });
        return;
      }
      if (!this.authorized(req)) {
        this.sendJson(res, 401, { error: { code: "PERMISSION_DENIED", message: "bad service token" } });
        return;
      }
      if (url.pathname === "/read" && req.method === "POST") {
        const args = JSON.parse((await this.readBody(req)).toString("utf8")) as { path?: string; handle?: string; offset?: number; size?: number };
        const bytes = await this.readRange(args);
        res.writeHead(200, { "content-type": "application/octet-stream", "content-length": String(bytes.length) });
        res.end(bytes);
        return;
      }
      if (url.pathname === "/write" && req.method === "POST") {
        const handleId = url.searchParams.get("handle");
        const offset = Number(url.searchParams.get("offset") ?? "0");
        if (!handleId || !Number.isSafeInteger(offset) || offset < 0) throw new SvError("UNSUPPORTED_OPERATION", "bad write parameters");
        const body = await this.readBody(req);
        await this.writeAt(handleId, offset, body);
        this.sendJson(res, 200, { written: body.length });
        return;
      }
      if (url.pathname === "/rpc" && req.method === "POST") {
        const payload = JSON.parse((await this.readBody(req)).toString("utf8")) as { op?: string; args?: Record<string, unknown> };
        const result = await this.rpc(String(payload.op), payload.args ?? {});
        this.sendJson(res, 200, result);
        return;
      }
      this.sendJson(res, 404, { error: { code: "NOT_FOUND", message: "unknown service endpoint" } });
    } catch (error) {
      const sv = isSvError(error) ? error : new SvError("OUTCOME_UNKNOWN", error instanceof Error ? error.message : String(error));
      const errno = typeof sv.details.fs_errno === "string" ? String(sv.details.fs_errno) : undefined;
      this.sendJson(res, statusFor(sv.code), { error: { code: sv.code, message: sv.message, hint: sv.hint, ...(errno ? { errno } : {}) } });
    }
  }

  // -------------------------------------------------------------------- rpc
  private async rpc(op: string, args: Record<string, unknown>): Promise<unknown> {
    switch (op) {
      case "stat": return this.stat(String(args.path ?? "/"));
      case "list": return this.list(String(args.path ?? "/"));
      case "list_names": return this.listNames(vaultPath(args.path));
      case "mkdir": await this.vault.ensureDirectory(vaultPath(args.path)); return { ok: true };
      case "unlink": await this.unlink(vaultPath(args.path)); return { ok: true };
      case "rmdir": await this.vault.rmdir(vaultPath(args.path)); return { ok: true };
      case "rename": await this.renamePath(vaultPath(args.from), vaultPath(args.to)); return { ok: true };
      case "truncate": await this.truncate(vaultPath(args.path), Number(args.size ?? 0)); return { ok: true };
      case "open_write": return this.openWrite(vaultPath(args.path), Boolean(args.truncate));
      case "commit": return this.commit(String(args.handle));
      case "abort": await this.abort(String(args.handle)); return { ok: true };
      case "fsync": return this.fsync(String(args.handle));
      case "truncate_open": return this.truncateOpen(String(args.handle), Number(args.size ?? 0));
      case "statfs": return this.statfs();
      default: throw new SvError("UNSUPPORTED_OPERATION", `unknown service op ${op}`);
    }
  }

  private async stat(rawPath: string, inoHint?: number): Promise<{ type: string; size: number; mtime_ms: number; ino?: number; fileId?: string }> {
    const target = vaultPath(rawPath);
    if (target === "") return { type: "dir", size: 0, mtime_ms: this.options.now?.() ?? Date.now() };
    const pending = this.pendingCreates.get(target);
    if (pending) {
      const handle = this.handles.get(pending);
      if (handle) return { type: "file", size: handle.size, mtime_ms: Date.now(), ...(inoHint !== undefined ? { ino: inoHint } : {}) };
    }
    const entry = this.vault.entryByPath(target);
    if (entry) return { type: "file", size: entry.size, mtime_ms: this.mtimeOf(entry), ...(inoHint !== undefined ? { ino: inoHint } : {}), fileId: entry.fileId };
    if (this.pathIsDirectory(target)) return { type: "dir", size: 0, mtime_ms: Date.now() };
    throw new SvError("NOT_FOUND", "no such file or directory", { details: { fs_errno: "ENOENT" } });
  }

  private mtimeOf(entry: FileEntry): number {
    // HLC wall time, milliseconds.
    const encoded = entry.modifiedHlc;
    const wall = Number(encoded.slice(0, 15));
    return Number.isFinite(wall) ? wall : Date.now();
  }

  private async list(rawPath: string): Promise<{ entries: { name: string; type: string; size: number; mtime_ms: number }[] }> {
    const target = vaultPath(rawPath);
    const listing = this.vault.listDirectory(target);
    const entries = [
      ...listing.directories.map((dir) => ({ name: basename(dir), type: "dir", size: 0, mtime_ms: Date.now() })),
      ...listing.files.map((file) => ({ name: file.path === null ? file.fileId : basename(file.path), type: "file", size: file.size, mtime_ms: this.mtimeOf(file) })),
    ];
    const existing = new Set(entries.map((entry) => entry.name));
    for (const [pendingPath, handleId] of this.pendingCreates) {
      const parent = dirname(pendingPath);
      if (parent !== target) continue;
      const name = basename(pendingPath);
      if (existing.has(name)) continue;
      const handle = this.handles.get(handleId);
      entries.push({ name, type: "file", size: handle?.size ?? 0, mtime_ms: Date.now() });
    }
    return { entries };
  }

  private async unlink(target: string): Promise<void> {
    const pending = this.pendingCreates.get(target);
    if (pending !== undefined) {
      const handle = this.handles.get(pending);
      if (handle) handle.orphaned = true;
      this.pendingCreates.delete(target);
      return;
    }
    for (const handle of this.handles.values()) {
      if (handle.targetPath === target) handle.orphaned = true;
    }
    await this.vault.remove(target);
  }

  /** Name-only listing for the VFS adapter, including uncommitted creates. */
  private listNames(target: string): { entries: { name: string; type: string; size: number }[] } {
    const entries = this.vault.listNames(target).map((entry) => ({ name: entry.name, type: entry.type, size: entry.size }));
    const existing = new Set(entries.map((entry) => entry.name));
    for (const [pendingPath, handleId] of this.pendingCreates) {
      if (dirname(pendingPath) !== target) continue;
      const name = basename(pendingPath);
      if (existing.has(name)) continue;
      const handle = this.handles.get(handleId);
      entries.push({ name, type: "file", size: handle?.size ?? 0 });
    }
    return { entries: entries.sort((left, right) => left.name.localeCompare(right.name)) };
  }

  private async renamePath(from: string, to: string): Promise<void> {
    if (from === to) return;
    const pendingSource = this.pendingCreates.get(from);
    const pendingTarget = this.pendingCreates.get(to);
    if (pendingTarget !== undefined) {
      const handle = this.handles.get(pendingTarget);
      if (handle) handle.orphaned = true;
      this.pendingCreates.delete(to);
    }
    const isSubtree = (candidate: string): boolean => candidate === from || candidate.startsWith(`${from}/`);
    for (const handle of this.handles.values()) {
      if (handle.targetPath === to) handle.orphaned = true;
      if (isSubtree(handle.targetPath)) handle.targetPath = `${to}${handle.targetPath.slice(from.length)}`;
    }
    for (const [pendingPath, handleId] of [...this.pendingCreates]) {
      if (!isSubtree(pendingPath)) continue;
      this.pendingCreates.delete(pendingPath);
      this.pendingCreates.set(`${to}${pendingPath.slice(from.length)}`, handleId);
    }
    if (pendingSource !== undefined) {
      this.pendingCreates.delete(from);
      this.pendingCreates.set(to, pendingSource);
      const target = this.vault.entryByPath(to);
      if (!target) return; // still pending at the new name
      // Destination exists: commit the staged source as a new version of it.
      const handle = this.handles.get(pendingSource);
      if (handle) {
        const staged = await fsp.readFile(handle.stagingPath).catch(() => new Uint8Array(0));
        await this.vault.writeFileAtPath(to, staged);
        handle.orphaned = true;
        this.pendingCreates.delete(to);
      }
      return;
    }
    const target = this.vault.entryByPath(to);
    if (!target && this.pathIsDirectory(from)) {
      await this.vault.renameDirectory(from, to);
      return;
    }
    if (target) return this.vault.replaceFile(from, to);
    return this.vault.rename(from, to);
  }

  /** True when a file occupies this path or any ancestor (POSIX ENOTDIR). */
  private fileOccupiesAncestor(target: string): boolean {
    const key = pathKey(target);
    const parts = key.split("/");
    for (let index = 1; index < parts.length; index++) {
      const prefix = parts.slice(0, index).join("/");
      if (this.vault.repo.activeRegistrations(prefix).length > 0) return true;
    }
    return false;
  }

  private pathIsDirectory(target: string): boolean {
    if (target === "") return true;
    const key = pathKey(target);
    if (this.vault.repo.db.get("SELECT 1 AS x FROM directories WHERE path_key = ? AND deleted_hlc IS NULL", key) !== undefined) return true;
    return this.vault.repo.db.get("SELECT 1 AS x FROM active_paths WHERE path_key LIKE ? ESCAPE '\\' LIMIT 1", likePrefix(key)) !== undefined;
  }

  private async openWrite(target: string, truncate: boolean): Promise<{ handle: string; size: number; created: boolean }> {
    if (target === "") throw new SvError("UNSUPPORTED_OPERATION", "cannot write the root");
    const existing = this.vault.entryByPath(target);
    if (!existing && this.vault.entryByDisplayPath(target)) {
      throw new SvError("UNSUPPORTED_OPERATION", "conflict view is read-only; resolve it first", { details: { fs_errno: "EACCES" } });
    }
    if (this.pathIsDirectory(target)) {
      throw new SvError("UNSUPPORTED_OPERATION", "path is a directory", { details: { fs_errno: "EISDIR" } });
    }
    if (!existing) {
      // Parent must exist (POSIX ENOENT semantics).
      if (this.fileOccupiesAncestor(target)) {
        throw new SvError("UNSUPPORTED_OPERATION", "a parent path is a file", { details: { fs_errno: "ENOTDIR" } });
      }
      const parent = dirname(target);
      if (!this.pathIsDirectory(parent)) {
        throw new SvError("NOT_FOUND", "parent directory does not exist", { details: { fs_errno: "ENOENT" } });
      }
    }
    const id = bytesToHex(randomBytes(12));
    const stagingPath = path.join(this.stagingDir, id);
    const file = await fsp.open(stagingPath, "wx+", 0o600);
    const handle: WriteHandle = {
      id,
      targetPath: target,
      stagingPath,
      file,
      size: existing ? existing.size : 0,
      createdAt: Date.now(),
      baseVersionId: existing && !truncate ? existing.versionId : null,
      baseSize: existing ? existing.size : 0,
      prefetched: false,
      modified: false,
      mustCommit: truncate || !existing,
      orphaned: false,
    };
    this.handles.set(id, handle);
    if (!existing) this.pendingCreates.set(target, id);
    return { handle: id, size: handle.size, created: !existing };
  }

  /** Copies the existing base content once, before the first modification. */
  private async ensurePrefetched(handle: WriteHandle, wantedLength?: number): Promise<void> {
    if (handle.prefetched || !handle.baseVersionId || !handle.file) return;
    const length = wantedLength === undefined ? handle.baseSize : Math.min(wantedLength, handle.baseSize);
    if (length > 0) await this.copyVersionRangeToFile(handle.baseVersionId, 0, length, handle.file);
    handle.prefetched = true;
  }

  private handleFor(id: string): WriteHandle {
    const handle = this.handles.get(id);
    if (!handle) throw new SvError("NOT_FOUND", "unknown write handle", { details: { fs_errno: "EBADF" } });
    return handle;
  }

  private async writeAt(id: string, offset: number, bytes: Uint8Array): Promise<void> {
    const handle = this.handleFor(id);
    if (!handle.file) throw new SvError("UNSUPPORTED_OPERATION", "write handle is closed", { details: { fs_errno: "EBADF" } });
    // Staging must contain the full logical file: a later append at baseSize
    // still needs the base bytes for the commit to be correct.
    await this.ensurePrefetched(handle);
    await handle.file.write(bytes, 0, bytes.length, offset);
    handle.size = Math.max(handle.size, offset + bytes.length);
    handle.modified = true;
  }

  private async readRange(args: { path?: string; handle?: string; offset?: number; size?: number }): Promise<Uint8Array> {
    const offset = Math.max(0, Number(args.offset ?? 0));
    const size = Math.min(MAX_READ, Math.max(0, Number(args.size ?? MAX_READ)));
    if (size === 0) return new Uint8Array(0);
    if (args.handle) {
      const handle = this.handleFor(args.handle);
      if (handle.file) {
        // O_RDWR reads before the first write must see the base content, which is
        // prefetched lazily.
        await this.ensurePrefetched(handle);
        const buffer = new Uint8Array(Math.min(size, Math.max(0, handle.size - offset)));
        if (buffer.length === 0) return buffer;
        const { bytesRead } = await handle.file.read(buffer, 0, buffer.length, offset);
        return buffer.subarray(0, bytesRead);
      }
    }
    const target = vaultPath(args.path);
    const pending = this.pendingCreates.get(target);
    if (pending !== undefined) {
      const handle = this.handles.get(pending);
      if (handle?.file) {
        const buffer = new Uint8Array(Math.min(size, Math.max(0, handle.size - offset)));
        if (buffer.length === 0) return buffer;
        const { bytesRead } = await handle.file.read(buffer, 0, buffer.length, offset);
        return buffer.subarray(0, bytesRead);
      }
    }
    const entry = this.vault.entryByPath(target) ?? this.vault.entryByDisplayPath(target);
    if (!entry) throw new SvError("NOT_FOUND", "no such file", { details: { fs_errno: "ENOENT" } });
    return this.readVersionRange(entry.versionId, offset, size);
  }

  private async ensureRemoteContent(fileId: string): Promise<void> {
    const relayUrl = this.vault.repo.getSetting("relay_url");
    if (!relayUrl) return;
    const client = new HttpRelayClient({ baseUrl: relayUrl, vaultId: this.vault.vaultId, deviceId: this.vault.deviceId, privateKey: this.vault.device.privateKey });
    const engine = new SyncEngine(this.vault, client);
    await engine.ensureLocalContent(fileId);
  }

  /**
   * Streams a byte range of a version into an open staging file.  Unlike a FUSE
   * read (capped at MAX_READ), this must cover the whole range or a normal save
   * would silently truncate large files.
   */
  private chunkLayout(versionId: string): { manifest: FileManifest; offsets: number[]; total: number } {
    const cached = this.layoutCache.get(versionId);
    const manifest = this.vault.repo.getManifest(versionId);
    if (!manifest) throw new SvError("CORRUPT_METADATA", "manifest is missing");
    if (cached) {
      this.layoutCache.delete(versionId);
      this.layoutCache.set(versionId, cached);
      return { manifest, offsets: cached.offsets, total: cached.total };
    }
    const offsets: number[] = [];
    let cursor = 0;
    for (const chunk of manifest.chunks) {
      offsets.push(cursor);
      cursor += chunk.plain_size;
    }
    const entry = { offsets, total: cursor };
    this.layoutCache.set(versionId, entry);
    if (this.layoutCache.size > 8) this.layoutCache.delete(this.layoutCache.keys().next().value as string);
    return { manifest, offsets, total: cursor };
  }

  private async readChunkCached(chunkId: string, fileId: string): Promise<Uint8Array> {
    const cached = this.chunkCache.get(chunkId);
    if (cached) {
      this.chunkCache.delete(chunkId);
      this.chunkCache.set(chunkId, cached);
      return cached;
    }
    let plain: Uint8Array;
    try {
      plain = await this.vault.objects.readChunkPlaintext(chunkId);
    } catch {
      await this.ensureRemoteContent(fileId);
      plain = await this.vault.objects.readChunkPlaintext(chunkId);
    }
    this.chunkCache.set(chunkId, plain);
    if (this.chunkCache.size > 16) this.chunkCache.delete(this.chunkCache.keys().next().value as string);
    return plain;
  }

  private async copyVersionRangeToFile(versionId: string, offset: number, length: number, dest: fsp.FileHandle): Promise<void> {
    const version = this.vault.repo.getVersion(versionId);
    if (!version) throw new SvError("NOT_FOUND", "version disappeared");
    const { manifest, offsets, total } = this.chunkLayout(versionId);
    const end = Math.min(total, offset + length);
    for (let index = 0; index < manifest.chunks.length; index++) {
      const chunk = manifest.chunks[index]!;
      const chunkStart = offsets[index]!;
      if (chunkStart + chunk.plain_size <= offset || chunkStart >= end) continue;
      const plain = await this.readChunkCached(chunk.chunk_id, version.file_id);
      const from = Math.max(0, offset - chunkStart);
      const to = Math.min(plain.length, end - chunkStart);
      const slice = plain.subarray(from, to);
      await dest.write(slice, 0, slice.length, chunkStart + from - offset);
    }
  }

  private async readVersionRange(versionId: string, offset: number, size: number): Promise<Uint8Array> {
    const version = this.vault.repo.getVersion(versionId);
    if (!version) throw new SvError("NOT_FOUND", "version disappeared");
    const { manifest, offsets, total } = this.chunkLayout(versionId);
    const end = Math.min(total, offset + size);
    if (end <= offset) return new Uint8Array(0);
    const wanted = new Uint8Array(end - offset);
    for (let index = 0; index < manifest.chunks.length; index++) {
      const chunk = manifest.chunks[index]!;
      const chunkStart = offsets[index]!;
      if (chunkStart + chunk.plain_size <= offset || chunkStart >= end) continue;
      const plain = await this.readChunkCached(chunk.chunk_id, version.file_id);
      const from = Math.max(0, offset - chunkStart);
      const to = Math.min(plain.length, end - chunkStart);
      wanted.set(plain.subarray(from, to), chunkStart + from - offset);
    }
    return wanted;
  }

  private async truncate(target: string, size: number): Promise<void> {
    if (!Number.isSafeInteger(size) || size < 0) throw new SvError("UNSUPPORTED_OPERATION", "invalid truncate size");
    if (size > MAX_TRUNCATE_BYTES) throw new SvError("UNSUPPORTED_OPERATION", "truncate size exceeds the supported maximum");
    const existing = this.vault.entryByPath(target);
    if (!existing && size === 0) {
      await this.vault.writeFileAtPath(target, new Uint8Array(0));
      return;
    }
    const stagingPath = path.join(this.stagingDir, `truncate-${bytesToHex(randomBytes(8))}`);
    const file = await fsp.open(stagingPath, "wx+", 0o600);
    try {
      const currentSize = existing?.size ?? 0;
      const copyLength = Math.min(size, currentSize);
      if (existing && copyLength > 0) await this.copyVersionRangeToFile(existing.versionId, 0, copyLength, file);
      // Sparse extension: never allocate the whole delta in memory.
      await file.truncate(size);
      await file.sync();
    } finally {
      await file.close();
    }
    await this.vault.commitStagingFile(stagingPath, target);
  }

  private async fsync(id: string): Promise<{ ok: true }> {
    const handle = this.handleFor(id);
    await handle.file?.sync();
    return { ok: true };
  }

  private async commit(id: string): Promise<{ fileId: string; versionId: string; size: number }> {
    const handle = this.handleFor(id);
    try {
      if (handle.orphaned) {
        // The name was unlinked while open; POSIX discards the data on close.
        await handle.file?.close();
        handle.file = null;
        await fsp.rm(handle.stagingPath, { force: true }).catch(() => undefined);
        this.handles.delete(id);
        return { fileId: "", versionId: "", size: 0 };
      }
      if (!handle.mustCommit && !handle.modified) {
        // Open-for-write without any change must not create a new version.
        await handle.file?.close();
        handle.file = null;
        await fsp.rm(handle.stagingPath, { force: true }).catch(() => undefined);
        this.handles.delete(id);
        const entry = this.vault.entryByPath(handle.targetPath);
        if (!entry) throw new SvError("NOT_FOUND", "open handle had no content and no base version");
        return { fileId: entry.fileId, versionId: entry.versionId, size: entry.size };
      }
      await handle.file?.sync();
      await handle.file?.close();
      handle.file = null;
      const result = await this.vault.commitStagingFile(handle.stagingPath, handle.targetPath, {
        ...(handle.contentType ? { contentType: handle.contentType } : {}),
      });
      for (const [pathKeyValue, handleId] of this.pendingCreates) if (handleId === id) this.pendingCreates.delete(pathKeyValue);
      this.handles.delete(id);
      return { fileId: result.fileId, versionId: result.versionId, size: result.size };
    } catch (error) {
      this.handles.delete(id);
      throw error;
    }
  }

  /** ftruncate on an open write handle (must not race the close-time commit). */
  private async truncateOpen(id: string, size: number): Promise<{ size: number }> {
    if (!Number.isSafeInteger(size) || size < 0) throw new SvError("UNSUPPORTED_OPERATION", "invalid truncate size");
    if (size > MAX_TRUNCATE_BYTES) throw new SvError("UNSUPPORTED_OPERATION", "truncate size exceeds the supported maximum");
    const handle = this.handleFor(id);
    if (!handle.file) throw new SvError("UNSUPPORTED_OPERATION", "write handle is closed", { details: { fs_errno: "EBADF" } });
    await this.ensurePrefetched(handle, size);
    await handle.file.truncate(size);
    handle.size = size;
    handle.modified = true;
    return { size };
  }

  private async abort(id: string): Promise<void> {
    const handle = this.handles.get(id);
    if (!handle) return;
    this.handles.delete(id);
    for (const [pathKeyValue, handleId] of this.pendingCreates) if (handleId === id) this.pendingCreates.delete(pathKeyValue);
    await handle.file?.close().catch(() => undefined);
    await fsp.rm(handle.stagingPath, { force: true }).catch(() => undefined);
  }

  private async statfs(): Promise<{ total: number; free: number; bsize: number }> {
    const stats = await fsp.statfs(this.vault.dir);
    return { total: Number(stats.blocks) * Number(stats.bsize), free: Number(stats.bavail) * Number(stats.bsize), bsize: Number(stats.bsize) };
  }
}

function vaultPath(raw: unknown): string {
  if (typeof raw !== "string") throw new SvError("UNSUPPORTED_OPERATION", "path must be a string");
  if (raw === "/" || raw === "") return "";
  const trimmed = raw.replace(/^\/+|\/+$/gu, "");
  return trimmed === "" ? "" : normalizeVaultPath(trimmed);
}

function statusFor(code: string): number {
  switch (code) {
    case "NOT_FOUND": return 404;
    case "PERMISSION_DENIED": return 403;
    case "ALREADY_EXISTS":
    case "NAME_CONFLICT": return 409;
    case "UNSUPPORTED_OPERATION": return 400;
    default: return 500;
  }
}
