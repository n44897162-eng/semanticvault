// Typed query layer over the SQLite schema.  All writes happen inside the
// caller's transaction; no method here starts one so composite operations
// (chunk record + version + path + op log) stay atomic.

import { svError } from "./repo-util.ts";
import { canonicalJson } from "../../packages/protocol/canonical.ts";
import { blake3Hex } from "../crypto/hash.ts";
import { conflictPath, pathKey } from "../model/path.ts";
import type { FileManifest, ChunkRef } from "../model/manifest.ts";
import type { VaultDb } from "./db.ts";

export type DeviceRow = {
  device_id: string;
  public_key: string;
  name: string;
  added_at: number;
  added_by: string | null;
  revoked_at: number | null;
  revoked_reason: string | null;
  last_hlc: string | null;
};

export type FileRow = {
  file_id: string;
  content_type: string;
  created_hlc: string;
  created_device: string;
  deleted_hlc: string | null;
  deleted_device: string | null;
  deleted_reason: string | null;
};

export type VersionRow = {
  version_id: string;
  file_id: string;
  size: number;
  content_blake3: string;
  format_digest: string;
  content_type: string;
  created_hlc: string;
  created_device: string;
};

export type OpRow = {
  op_id: string;
  device_id: string;
  seq: number;
  hlc: string;
  kind: string;
  payload_json: string;
  envelope_json: string | null;
  envelope_hash: string | null;
  prev_hash: string | null;
  origin: "local" | "remote";
  uploaded: number;
  applied: number;
  recorded_at: number;
};

export interface PathEntry {
  readonly pathKey: string;
  readonly path: string;
  readonly fileId: string;
  readonly opId: string;
  readonly hlc: string;
  readonly deviceId: string;
}

const BODY_EXCERPT_BYTES = 256 * 1024; // indexed text cap per version

export class Repo {
  readonly db: VaultDb;
  private localDeviceId: string | null = null;
  private readonly manifestCache = new Map<string, FileManifest>();
  private static readonly MANIFEST_CACHE_LIMIT = 256;

  constructor(db: VaultDb) {
    this.db = db;
  }

  /** Set by the Vault so cache columns can be maintained for this device only. */
  setLocalDevice(deviceId: string): void {
    this.localDeviceId = deviceId;
  }

  localDevice(): string | null {
    return this.localDeviceId;
  }

  /** Recomputes the persisted display path/first-path winner for one path key. */
  refreshPathWinner(pathKeyValue: string): string | null {
    const before = this.db.get<{ file_id: string }>("SELECT file_id FROM path_winners WHERE path_key = ?", pathKeyValue)?.file_id ?? null;
    const winner = this.activeRegistrations(pathKeyValue)[0];
    if (winner) {
      this.db.run(
        "INSERT INTO path_winners (path_key, path, file_id, hlc) VALUES (?, ?, ?, ?) ON CONFLICT(path_key) DO UPDATE SET path = excluded.path, file_id = excluded.file_id, hlc = excluded.hlc",
        pathKeyValue,
        winner.path,
        winner.fileId,
        winner.hlc,
      );
    } else {
      this.db.run("DELETE FROM path_winners WHERE path_key = ?", pathKeyValue);
    }
    const affected = new Set<string>();
    if (before) affected.add(before);
    if (winner) affected.add(winner.fileId);
    for (const fileId of affected) this.refreshFileDisplayPath(fileId);
    return winner?.fileId ?? null;
  }

  /** A file's visible path is its winning registration, or a conflict name. */
  refreshFileDisplayPath(fileId: string): void {
    const row = this.db.get<{ path: string; path_key: string }>(
      "SELECT path, path_key FROM path_winners WHERE file_id = ? ORDER BY hlc DESC, path_key DESC LIMIT 1",
      fileId,
    );
    if (row) {
      this.db.run("UPDATE files SET display_path = ?, display_path_key = ? WHERE file_id = ?", row.path, row.path_key, fileId);
      return;
    }
    // Path-conflict loser: keep it visible under the same deterministic conflict
    // name used by the CLI/conflict centre, so VFS/Web listings do not hide data.
    const mine = this.pathsOfFile(fileId);
    let conflict: string | null = null;
    for (const entry of mine) {
      const winner = this.activeRegistrations(entry.pathKey)[0];
      if (winner && winner.fileId !== fileId) {
        conflict = conflictPath(entry.path, entry.deviceId);
        break;
      }
    }
    this.db.run(
      "UPDATE files SET display_path = ?, display_path_key = ? WHERE file_id = ?",
      conflict,
      conflict === null ? null : pathKey(conflict),
      fileId,
    );
  }

  /** Sets cached chunk counts directly when the caller already knows them. */
  setFileStats(fileId: string, total: number, present: number, pinned: number): void {
    this.db.run("UPDATE files SET current_total_chunks = ?, current_present_chunks = ?, current_pinned_chunks = ? WHERE file_id = ?", total, present, pinned, fileId);
  }

  /** One query for total/present/pinned of a version on this device. */
  computeVersionStats(versionId: string): { total: number; present: number; pinned: number } {
    const device = this.localDeviceId;
    const row = this.db.get<{ total: number; present: number; pinned: number }>(
      `SELECT COUNT(*) AS total,
              SUM(CASE WHEN l.state = 'present' THEN 1 ELSE 0 END) AS present,
              SUM(CASE WHEN l.pinned = 1 THEN 1 ELSE 0 END) AS pinned
       FROM version_chunks vc
       LEFT JOIN chunk_locations l ON l.chunk_id = vc.chunk_id AND l.device_id = ?
       WHERE vc.version_id = ?`,
      device,
      versionId,
    );
    return { total: Number(row?.total ?? 0), present: Number(row?.present ?? 0), pinned: Number(row?.pinned ?? 0) };
  }

  /** Recomputes cached chunk counts for the file's current version. */
  refreshFileStats(fileId: string): void {
    const device = this.localDeviceId;
    if (!device) return;
    this.db.run(
      `UPDATE files SET
         current_total_chunks = (SELECT COUNT(*) FROM version_chunks vc WHERE vc.version_id = files.current_version_id),
         current_present_chunks = (SELECT COUNT(*) FROM version_chunks vc
           JOIN chunk_locations l ON l.chunk_id = vc.chunk_id AND l.device_id = ?
           WHERE vc.version_id = files.current_version_id AND l.state = 'present'),
         current_pinned_chunks = (SELECT COUNT(*) FROM version_chunks vc
           JOIN chunk_locations l ON l.chunk_id = vc.chunk_id AND l.device_id = ?
           WHERE vc.version_id = files.current_version_id AND l.pinned = 1)
       WHERE file_id = ?`,
      device,
      device,
      fileId,
    );
  }

  refreshStatsForChunk(chunkId: string): void {
    const device = this.localDeviceId;
    if (!device) return;
    this.db.run(
      `UPDATE files SET
         current_total_chunks = (SELECT COUNT(*) FROM version_chunks vc WHERE vc.version_id = files.current_version_id),
         current_present_chunks = (SELECT COUNT(*) FROM version_chunks vc
           JOIN chunk_locations l ON l.chunk_id = vc.chunk_id AND l.device_id = ?
           WHERE vc.version_id = files.current_version_id AND l.state = 'present'),
         current_pinned_chunks = (SELECT COUNT(*) FROM version_chunks vc
           JOIN chunk_locations l ON l.chunk_id = vc.chunk_id AND l.device_id = ?
           WHERE vc.version_id = files.current_version_id AND l.pinned = 1)
       WHERE current_version_id IN (SELECT version_id FROM version_chunks WHERE chunk_id = ?)`,
      device,
      device,
      chunkId,
    );
  }

  /** One-time repair for databases upgraded to v8 (device id was not stored). */
  recomputeAllFileStats(deviceId: string): void {
    this.localDeviceId = deviceId;
    this.db.run(
      `UPDATE files SET
         current_total_chunks = (SELECT COUNT(*) FROM version_chunks vc WHERE vc.version_id = files.current_version_id),
         current_present_chunks = (SELECT COUNT(*) FROM version_chunks vc
           JOIN chunk_locations l ON l.chunk_id = vc.chunk_id AND l.device_id = ?
           WHERE vc.version_id = files.current_version_id AND l.state = 'present'),
         current_pinned_chunks = (SELECT COUNT(*) FROM version_chunks vc
           JOIN chunk_locations l ON l.chunk_id = vc.chunk_id AND l.device_id = ?
           WHERE vc.version_id = files.current_version_id AND l.pinned = 1)`,
      deviceId,
      deviceId,
    );
    this.db.run(
      `UPDATE files SET display_path_key = (
         SELECT pw.path_key FROM path_winners pw WHERE pw.file_id = files.file_id ORDER BY pw.hlc DESC, pw.path_key LIMIT 1
       ), display_path = (
         SELECT pw.path FROM path_winners pw WHERE pw.file_id = files.file_id ORDER BY pw.hlc DESC, pw.path_key LIMIT 1
       )`,
    );
  }

  // ---------------------------------------------------------------- meta
  getMeta(key: string): string | undefined {
    return this.db.get<{ value: string }>("SELECT value FROM vault_meta WHERE key = ?", key)?.value;
  }

  setMeta(key: string, value: string): void {
    this.db.run("INSERT INTO vault_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", key, value);
  }

  // ------------------------------------------------------------- devices
  upsertDevice(row: Omit<DeviceRow, "revoked_at" | "revoked_reason" | "last_hlc"> & { last_hlc?: string | null }): void {
    this.db.run(
      `INSERT INTO devices (device_id, public_key, name, added_at, added_by, last_hlc)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(device_id) DO UPDATE SET name = excluded.name`,
      row.device_id,
      row.public_key,
      row.name,
      row.added_at,
      row.added_by,
      row.last_hlc ?? null,
    );
  }

  getDevice(deviceId: string): DeviceRow | undefined {
    return this.db.get<DeviceRow>("SELECT * FROM devices WHERE device_id = ?", deviceId);
  }

  listDevices(): DeviceRow[] {
    return this.db.all<DeviceRow>("SELECT * FROM devices ORDER BY added_at");
  }

  revokeDevice(deviceId: string, at: number, reason: string): void {
    this.db.run("UPDATE devices SET revoked_at = ?, revoked_reason = ? WHERE device_id = ?", at, reason, deviceId);
  }

  isDeviceActive(deviceId: string): boolean {
    const row = this.getDevice(deviceId);
    return row !== undefined && row.revoked_at === null;
  }

  touchDeviceHlc(deviceId: string, hlc: string): void {
    this.db.run("UPDATE devices SET last_hlc = ? WHERE device_id = ? AND (last_hlc IS NULL OR last_hlc < ?)", hlc, deviceId, hlc);
  }

  // --------------------------------------------------------------- files
  insertFile(row: FileRow): void {
    this.db.run(
      "INSERT INTO files (file_id, content_type, created_hlc, created_device) VALUES (?, ?, ?, ?)",
      row.file_id,
      row.content_type,
      row.created_hlc,
      row.created_device,
    );
  }

  getFile(fileId: string): FileRow | undefined {
    return this.db.get<FileRow>("SELECT * FROM files WHERE file_id = ?", fileId);
  }

  fileExists(fileId: string): boolean {
    return this.getFile(fileId) !== undefined;
  }

  markDeleted(fileId: string, hlc: string, deviceId: string, reason: string): void {
    this.db.run("UPDATE files SET deleted_hlc = ?, deleted_device = ?, deleted_reason = ? WHERE file_id = ?", hlc, deviceId, reason, fileId);
    this.db.run("INSERT INTO tombstones (file_id, hlc, device_id, reason) VALUES (?, ?, ?, ?) ON CONFLICT(file_id) DO UPDATE SET hlc = excluded.hlc, device_id = excluded.device_id, reason = excluded.reason", fileId, hlc, deviceId, reason);
  }

  clearDeleted(fileId: string): void {
    this.db.run("UPDATE files SET deleted_hlc = NULL, deleted_device = NULL, deleted_reason = NULL WHERE file_id = ?", fileId);
    this.db.run("DELETE FROM tombstones WHERE file_id = ?", fileId);
  }

  // ------------------------------------------------------------ versions
  insertVersion(version: VersionRow & { parentIds: readonly string[] }): void {
    this.db.run(
      "INSERT INTO file_versions (version_id, file_id, size, content_blake3, format_digest, content_type, created_hlc, created_device) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
      version.version_id,
      version.file_id,
      version.size,
      version.content_blake3,
      version.format_digest,
      version.content_type,
      version.created_hlc,
      version.created_device,
    );
    for (const parent of version.parentIds) {
      this.db.run("INSERT OR IGNORE INTO version_parents (version_id, parent_id) VALUES (?, ?)", version.version_id, parent);
    }
  }

  versionExists(versionId: string): boolean {
    return this.db.get("SELECT 1 AS x FROM file_versions WHERE version_id = ?", versionId) !== undefined;
  }

  getVersion(versionId: string): VersionRow | undefined {
    return this.db.get<VersionRow>("SELECT * FROM file_versions WHERE version_id = ?", versionId);
  }

  listVersions(fileId: string): VersionRow[] {
    return this.db.all<VersionRow>("SELECT * FROM file_versions WHERE file_id = ? ORDER BY created_hlc DESC, version_id DESC", fileId);
  }

  parentIds(versionId: string): string[] {
    return this.db.all<{ parent_id: string }>("SELECT parent_id FROM version_parents WHERE version_id = ? ORDER BY parent_id", versionId).map((r) => r.parent_id);
  }

  currentVersionId(fileId: string): string | null {
    const row = this.db.get<{ current_version_id: string | null }>("SELECT current_version_id FROM files WHERE file_id = ?", fileId);
    return row?.current_version_id ?? null;
  }

  /** Keeps the denormalized current version in sync (newest head or explicit selection). */
  setCurrentVersionIfNewer(fileId: string, versionId: string, options: { refreshStats?: boolean } = {}): void {
    const currentId = this.currentVersionId(fileId);
    if (!currentId) {
      this.db.run("UPDATE files SET current_version_id = ? WHERE file_id = ?", versionId, fileId);
      if (options.refreshStats ?? true) this.refreshFileStats(fileId);
      return;
    }
    const current = this.db.get<{ created_hlc: string }>("SELECT created_hlc FROM file_versions WHERE version_id = ?", currentId);
    const next = this.db.get<{ created_hlc: string }>("SELECT created_hlc FROM file_versions WHERE version_id = ?", versionId);
    if (!current || (next && next.created_hlc > current.created_hlc)) {
      this.db.run("UPDATE files SET current_version_id = ? WHERE file_id = ?", versionId, fileId);
      if (options.refreshStats ?? true) this.refreshFileStats(fileId);
    }
  }

  setCurrentVersion(fileId: string, versionId: string): void {
    this.db.run("UPDATE files SET current_version_id = ? WHERE file_id = ?", versionId, fileId);
    this.refreshFileStats(fileId);
  }

  headIds(fileId: string): string[] {
    return this.db
      .all<{ version_id: string }>(
        `SELECT v.version_id FROM file_versions v
         WHERE v.file_id = ?
           AND NOT EXISTS (
             SELECT 1 FROM version_parents p
             JOIN file_versions pv ON pv.version_id = p.version_id
             WHERE p.parent_id = v.version_id AND pv.file_id = v.file_id
           )
         ORDER BY v.created_hlc DESC, v.version_id DESC`,
        fileId,
      )
      .map((r) => r.version_id);
  }

  /** True when `ancestor` is reachable from `descendant` through parent links. */
  isAncestor(ancestor: string, descendant: string): boolean {
    if (ancestor === descendant) return true;
    const row = this.db.get<{ found: number }>(
      `WITH RECURSIVE chain(id) AS (
         SELECT ? UNION
         SELECT p.parent_id FROM version_parents p JOIN chain c ON p.version_id = c.id
       )
       SELECT 1 AS found FROM chain WHERE id = ? LIMIT 1`,
      descendant,
      ancestor,
    );
    return row !== undefined;
  }

  insertManifest(versionId: string, manifest: FileManifest): void {
    const json = canonicalJson(manifest as unknown as Record<string, unknown>);
    this.db.run(
      "INSERT INTO manifests (version_id, manifest_json, manifest_digest) VALUES (?, ?, ?)",
      versionId,
      json,
      blake3Hex(json),
    );
    this.cacheManifest(versionId, manifest);
  }

  private cacheManifest(versionId: string, manifest: FileManifest): void {
    if (this.manifestCache.has(versionId)) this.manifestCache.delete(versionId);
    if (this.manifestCache.size >= Repo.MANIFEST_CACHE_LIMIT) {
      const oldest = this.manifestCache.keys().next().value;
      if (oldest !== undefined) this.manifestCache.delete(oldest);
    }
    this.manifestCache.set(versionId, manifest);
  }

  getManifest(versionId: string): FileManifest | undefined {
    const cached = this.manifestCache.get(versionId);
    if (cached) {
      this.manifestCache.delete(versionId);
      this.manifestCache.set(versionId, cached);
      return cached;
    }
    const row = this.db.get<{ manifest_json: string; manifest_digest: string }>(
      "SELECT manifest_json, manifest_digest FROM manifests WHERE version_id = ?",
      versionId,
    );
    if (!row) return undefined;
    const manifest = JSON.parse(row.manifest_json) as FileManifest;
    if (blake3Hex(canonicalJson(manifest as unknown as Record<string, unknown>)) !== row.manifest_digest) {
      throw svError("CORRUPT_METADATA", `manifest digest mismatch for version ${versionId}`);
    }
    this.cacheManifest(versionId, manifest);
    return manifest;
  }

  insertChunks(chunks: readonly ChunkRef[], versionId: string): void {
    for (const chunk of chunks) {
      this.db.run(
        "INSERT INTO chunks (chunk_id, plain_size, stored_size) VALUES (?, ?, ?) ON CONFLICT(chunk_id) DO UPDATE SET plain_size = excluded.plain_size, stored_size = excluded.stored_size",
        chunk.chunk_id,
        chunk.plain_size,
        chunk.stored_size,
      );
      this.db.run(
        "INSERT INTO version_chunks (version_id, ordinal, chunk_id, plain_size, stored_size) VALUES (?, ?, ?, ?, ?)",
        versionId,
        chunk.ordinal,
        chunk.chunk_id,
        chunk.plain_size,
        chunk.stored_size,
      );
    }
  }

  versionChunks(versionId: string): ChunkRef[] {
    return this.db
      .all<{ ordinal: number; chunk_id: string; plain_size: number; stored_size: number }>(
        "SELECT ordinal, chunk_id, plain_size, stored_size FROM version_chunks WHERE version_id = ? ORDER BY ordinal",
        versionId,
      )
      .map((r) => ({ ordinal: Number(r.ordinal), chunk_id: r.chunk_id, plain_size: Number(r.plain_size), stored_size: Number(r.stored_size) }));
  }

  setChunkLocation(
    chunkId: string,
    deviceId: string,
    storageObjectId: string,
    state: "present" | "remote" | "quarantine",
    pinned = 0,
    verifiedAt: number | null = null,
    options: { refreshStats?: boolean } = {},
  ): void {
    this.db.run(
      `INSERT INTO chunk_locations (chunk_id, device_id, storage_object_id, state, pinned, verified_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(chunk_id, device_id) DO UPDATE SET storage_object_id = excluded.storage_object_id, state = excluded.state, verified_at = excluded.verified_at`,
      chunkId,
      deviceId,
      storageObjectId,
      state,
      pinned,
      verifiedAt,
    );
    if ((options.refreshStats ?? true) && deviceId === this.localDeviceId) this.refreshStatsForChunk(chunkId);
  }

  chunkState(chunkId: string, deviceId: string): { state: string; storage_object_id: string } | undefined {
    return this.db.get<{ state: string; storage_object_id: string }>(
      "SELECT state, storage_object_id FROM chunk_locations WHERE chunk_id = ? AND device_id = ?",
      chunkId,
      deviceId,
    );
  }

  chunksPendingUpload(deviceId: string, limit = 200): { chunk_id: string; storage_object_id: string }[] {
    return this.db
      .all<{ chunk_id: string; storage_object_id: string }>(
        `SELECT c.chunk_id, l.storage_object_id
         FROM chunk_locations l JOIN chunks c ON c.chunk_id = l.chunk_id
         WHERE l.device_id = ? AND l.state = 'present' AND l.uploaded_at IS NULL
         ORDER BY c.chunk_id LIMIT ?`,
        deviceId,
        limit,
      )
      .map((row) => ({ chunk_id: row.chunk_id, storage_object_id: row.storage_object_id }));
  }

  markChunkUploaded(chunkId: string, deviceId: string, at: number): void {
    this.db.run("UPDATE chunk_locations SET uploaded_at = ? WHERE chunk_id = ? AND device_id = ?", at, chunkId, deviceId);
  }

  chunksToDownload(deviceId: string, limit = 200, pinnedOnly = false): { chunk_id: string; storage_object_id: string }[] {
    const filter = pinnedOnly ? "AND l.pinned = 1" : "";
    return this.db
      .all<{ chunk_id: string; storage_object_id: string }>(
        `SELECT c.chunk_id, l.storage_object_id
         FROM chunk_locations l JOIN chunks c ON c.chunk_id = l.chunk_id
         WHERE l.device_id = ? AND l.state = 'remote' ${filter}
         ORDER BY c.chunk_id LIMIT ?`,
        deviceId,
        limit,
      )
      .map((row) => ({ chunk_id: row.chunk_id, storage_object_id: row.storage_object_id }));
  }

  markChunkPresent(chunkId: string, deviceId: string, at: number): void {
    this.db.run("UPDATE chunk_locations SET state = 'present', verified_at = ? WHERE chunk_id = ? AND device_id = ?", at, chunkId, deviceId);
    if (deviceId === this.localDeviceId) this.refreshStatsForChunk(chunkId);
  }



  setPinned(chunkId: string, deviceId: string, pinned: boolean): void {
    this.db.run("UPDATE chunk_locations SET pinned = ? WHERE chunk_id = ? AND device_id = ?", pinned ? 1 : 0, chunkId, deviceId);
    if (deviceId === this.localDeviceId) this.refreshStatsForChunk(chunkId);
  }

  isPinned(chunkId: string, deviceId: string): boolean {
    const row = this.db.get<{ pinned: number }>("SELECT pinned FROM chunk_locations WHERE chunk_id = ? AND device_id = ?", chunkId, deviceId);
    return Number(row?.pinned ?? 0) === 1;
  }

  // --------------------------------------------------------------- paths
  insertPathOp(entry: { opId: string; kind: "register" | "remove"; fileId: string; path: string; hlc: string; deviceId: string; seq: number; recordedAt: number }): void {
    this.db.run(
      "INSERT OR IGNORE INTO path_ops (op_id, kind, file_id, path, path_key, hlc, device_id, seq, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
      entry.opId,
      entry.kind,
      entry.fileId,
      entry.path,
      pathKey(entry.path),
      entry.hlc,
      entry.deviceId,
      entry.seq,
      entry.recordedAt,
    );
    this.refreshPathWinner(pathKey(entry.path));
  }

  activeRegistrations(pathKeyValue: string): PathEntry[] {
    return this.db
      .all<{ path_key: string; path: string; file_id: string; op_id: string; hlc: string; device_id: string }>(
        "SELECT path_key, path, file_id, op_id, hlc, device_id FROM active_paths WHERE path_key = ? ORDER BY hlc DESC, op_id",
        pathKeyValue,
      )
      .map((r) => ({ pathKey: r.path_key, path: r.path, fileId: r.file_id, opId: r.op_id, hlc: r.hlc, deviceId: r.device_id }));
  }

  pathsOfFile(fileId: string): PathEntry[] {
    return this.db
      .all<{ path_key: string; path: string; file_id: string; op_id: string; hlc: string; device_id: string }>(
        "SELECT path_key, path, file_id, op_id, hlc, device_id FROM active_paths WHERE file_id = ? ORDER BY path",
        fileId,
      )
      .map((r) => ({ pathKey: r.path_key, path: r.path, fileId: r.file_id, opId: r.op_id, hlc: r.hlc, deviceId: r.device_id }));
  }

  /** Active path registrations with all competing files, for conflict display. */
  listAllActivePaths(): PathEntry[] {
    return this.db
      .all<{ path_key: string; path: string; file_id: string; op_id: string; hlc: string; device_id: string }>(
        "SELECT path_key, path, file_id, op_id, hlc, device_id FROM active_paths ORDER BY path",
      )
      .map((r) => ({ pathKey: r.path_key, path: r.path, fileId: r.file_id, opId: r.op_id, hlc: r.hlc, deviceId: r.device_id }));
  }

  /** Display path for a file: the winning registration, conflict names for losers. */
  displayPathFor(fileId: string): string | null {
    const mine = this.pathsOfFile(fileId);
    if (mine.length === 0) return null;
    let best: { entry: PathEntry; winner: boolean } | null = null;
    for (const entry of mine) {
      const competitors = this.activeRegistrations(entry.pathKey);
      const winner = competitors[0]!;
      const isWinner = winner.fileId === fileId;
      if (!best || (isWinner && !best.winner)) best = { entry, winner: isWinner };
    }
    if (!best) return null;
    if (best.winner) return best.entry.path;
    return conflictPath(best.entry.path, best.entry.deviceId);
  }

  // ---------------------------------------------------------------- tags
  insertTagOp(op: { opId: string; fileId: string; tag: string; kind: "add" | "remove"; observed: readonly string[]; hlc: string; deviceId: string; seq: number }): void {
    this.db.run(
      "INSERT OR IGNORE INTO tag_ops (op_id, file_id, tag, kind, observed, hlc, device_id, seq) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
      op.opId,
      op.fileId,
      op.tag,
      op.kind,
      canonicalJson([...op.observed]),
      op.hlc,
      op.deviceId,
      op.seq,
    );
    this.refreshTags(op.fileId);
  }

  /** Recomputes the Add-Wins Observed-Remove set for one file. */
  refreshTags(fileId: string): void {
    const rows = this.db.all<{ op_id: string; tag: string; kind: "add" | "remove"; observed: string }>(
      "SELECT op_id, tag, kind, observed FROM tag_ops WHERE file_id = ? ORDER BY hlc, op_id",
      fileId,
    );
    const adds = new Map<string, Set<string>>();
    const removed = new Map<string, Set<string>>();
    for (const row of rows) {
      if (row.kind === "add") {
        if (!adds.has(row.tag)) adds.set(row.tag, new Set());
        adds.get(row.tag)!.add(row.op_id);
      } else {
        const observed = JSON.parse(row.observed) as string[];
        if (!removed.has(row.tag)) removed.set(row.tag, new Set());
        for (const id of observed) removed.get(row.tag)!.add(id);
      }
    }
    this.db.run("DELETE FROM tags WHERE file_id = ?", fileId);
    for (const [tag, ids] of adds) {
      const gone = removed.get(tag) ?? new Set<string>();
      const alive = [...ids].some((id) => !gone.has(id));
      if (alive) this.db.run("INSERT OR IGNORE INTO tags (file_id, tag) VALUES (?, ?)", fileId, tag);
    }
  }

  tagsOfFile(fileId: string): string[] {
    return this.db.all<{ tag: string }>("SELECT tag FROM tags WHERE file_id = ? ORDER BY tag", fileId).map((r) => r.tag);
  }

  addOpIdsForTag(fileId: string, tag: string): string[] {
    return this.db
      .all<{ op_id: string }>("SELECT op_id FROM tag_ops WHERE file_id = ? AND tag = ? AND kind = 'add'", fileId, tag)
      .map((r) => r.op_id);
  }

  // --------------------------------------------------------------- notes
  /** Inserts note history and applies last-writer-wins by HLC to the current note. */
  setNote(op: { opId: string; fileId: string; text: string; hlc: string; deviceId: string }): boolean {
    this.db.run("INSERT INTO note_history (file_id, text, hlc, device_id, op_id) VALUES (?, ?, ?, ?, ?)", op.fileId, op.text, op.hlc, op.deviceId, op.opId);
    const result = this.db.run(
      `INSERT INTO notes (file_id, text, hlc, device_id, op_id) VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(file_id) DO UPDATE SET text = excluded.text, hlc = excluded.hlc, device_id = excluded.device_id, op_id = excluded.op_id
       WHERE excluded.hlc > notes.hlc`,
      op.fileId,
      op.text,
      op.hlc,
      op.deviceId,
      op.opId,
    );
    return result.changes > 0;
  }

  getNote(fileId: string): { text: string; hlc: string; device_id: string; op_id: string } | undefined {
    return this.db.get("SELECT text, hlc, device_id, op_id FROM notes WHERE file_id = ?", fileId);
  }

  noteHistory(fileId: string): { text: string; hlc: string; device_id: string; op_id: string }[] {
    return this.db.all("SELECT text, hlc, device_id, op_id FROM note_history WHERE file_id = ? ORDER BY hlc DESC, op_id DESC", fileId);
  }

  // ------------------------------------------------------------ relations
  applyRelation(op: { sourceId: string; relationType: string; targetId: string; opId: string; hlc: string; removed: boolean }): void {
    if (op.removed) {
      this.db.run("UPDATE relations SET deleted = 1, op_id = ?, hlc = ? WHERE source_id = ? AND relation_type = ? AND target_id = ?", op.opId, op.hlc, op.sourceId, op.relationType, op.targetId);
    } else {
      this.db.run(
        `INSERT INTO relations (source_id, relation_type, target_id, op_id, hlc, deleted) VALUES (?, ?, ?, ?, ?, 0)
         ON CONFLICT(source_id, relation_type, target_id) DO UPDATE SET op_id = excluded.op_id, hlc = excluded.hlc, deleted = 0`,
        op.sourceId,
        op.relationType,
        op.targetId,
        op.opId,
        op.hlc,
      );
    }
  }

  listRelations(fileId: string): { relation_type: string; target_id: string }[] {
    return this.db
      .all<{ relation_type: string; target_id: string }>("SELECT relation_type, target_id FROM relations WHERE source_id = ? AND deleted = 0 ORDER BY relation_type, target_id", fileId)
      .map((row) => ({ relation_type: row.relation_type, target_id: row.target_id }));
  }

  // --------------------------------------------------------------- ops
  nextSeq(deviceId: string): number {
    const row = this.db.get<{ seq: number | null }>("SELECT MAX(seq) AS seq FROM metadata_ops WHERE device_id = ?", deviceId);
    return Number(row?.seq ?? 0) + 1;
  }

  insertOp(op: Omit<OpRow, "recorded_at"> & { recorded_at?: number }): void {
    this.db.run(
      `INSERT OR IGNORE INTO metadata_ops (op_id, device_id, seq, hlc, kind, payload_json, envelope_json, envelope_hash, prev_hash, origin, uploaded, applied, recorded_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      op.op_id,
      op.device_id,
      op.seq,
      op.hlc,
      op.kind,
      op.payload_json,
      op.envelope_json,
      op.envelope_hash,
      op.prev_hash,
      op.origin,
      op.uploaded,
      op.applied,
      op.recorded_at ?? Date.now(),
    );
  }

  getOp(opId: string): OpRow | undefined {
    return this.db.get<OpRow>("SELECT * FROM metadata_ops WHERE op_id = ?", opId);
  }

  hasOp(opId: string): boolean {
    return this.db.get("SELECT 1 AS x FROM metadata_ops WHERE op_id = ?", opId) !== undefined;
  }

  maxSeq(deviceId: string): number {
    return Number(this.db.get<{ seq: number | null }>("SELECT MAX(seq) AS seq FROM metadata_ops WHERE device_id = ?", deviceId)?.seq ?? 0);
  }

  lastEnvelopeHash(deviceId: string): string | null {
    const row = this.db.get<{ envelope_hash: string | null }>(
      "SELECT envelope_hash FROM metadata_ops WHERE device_id = ? ORDER BY seq DESC LIMIT 1",
      deviceId,
    );
    return row?.envelope_hash ?? null;
  }

  envelopeHashAtSeq(deviceId: string, seq: number): string | null {
    const row = this.db.get<{ envelope_hash: string | null }>(
      "SELECT envelope_hash FROM metadata_ops WHERE device_id = ? AND seq = ?",
      deviceId,
      seq,
    );
    return row?.envelope_hash ?? null;
  }

  unuploadedOps(limit = 500): OpRow[] {
    return this.db.all<OpRow>("SELECT * FROM metadata_ops WHERE uploaded = 0 ORDER BY recorded_at, device_id, seq LIMIT ?", limit);
  }

  markUploaded(opIds: readonly string[], envelopeJson?: (opId: string) => string | null): void {
    for (const id of opIds) {
      const envelope = envelopeJson?.(id) ?? null;
      if (envelope) this.db.run("UPDATE metadata_ops SET uploaded = 1, envelope_json = COALESCE(?, envelope_json) WHERE op_id = ?", envelope, id);
      else this.db.run("UPDATE metadata_ops SET uploaded = 1 WHERE op_id = ?", id);
    }
  }

  pendingOps(deviceId?: string): { op_id: string; device_id: string; seq: number; envelope_json: string; attempts: number; last_error: string | null }[] {
    if (deviceId === undefined) {
      return this.db
        .all<{ op_id: string; device_id: string; seq: number; envelope_json: string; attempts: number; last_error: string | null }>(
          "SELECT op_id, device_id, seq, envelope_json, attempts, last_error FROM pending_ops ORDER BY device_id, seq",
        )
        .map((row) => ({ ...row, seq: Number(row.seq), attempts: Number(row.attempts) }));
    }
    return this.db
      .all<{ op_id: string; device_id: string; seq: number; envelope_json: string; attempts: number; last_error: string | null }>(
        "SELECT op_id, device_id, seq, envelope_json, attempts, last_error FROM pending_ops WHERE device_id = ? ORDER BY seq",
        deviceId,
      )
      .map((row) => ({ ...row, seq: Number(row.seq), attempts: Number(row.attempts) }));
  }

  markPendingError(opId: string, message: string): void {
    this.db.run("UPDATE pending_ops SET attempts = attempts + 1, last_error = ? WHERE op_id = ?", message.slice(0, 500), opId);
  }

  countPending(): number {
    return Number(this.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM pending_ops")?.n ?? 0);
  }

  addPendingOp(opId: string, deviceId: string, seq: number, envelopeJson: string): void {
    this.db.run("INSERT OR IGNORE INTO pending_ops (op_id, device_id, seq, envelope_json, received_at) VALUES (?, ?, ?, ?, ?)", opId, deviceId, seq, envelopeJson, Date.now());
  }

  removePendingOp(opId: string): void {
    this.db.run("DELETE FROM pending_ops WHERE op_id = ?", opId);
  }

  addPoisonOp(row: {
    op_id: string;
    server_seq: number;
    device_id: string;
    device_seq: number;
    error_code: string;
    error_message: string;
    envelope_json: string;
    quarantined_at: number;
  }): void {
    this.db.run(
      `INSERT INTO poison_ops (op_id, server_seq, device_id, device_seq, error_code, error_message, envelope_json, attempts, quarantined_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
       ON CONFLICT(op_id) DO UPDATE SET
         server_seq = excluded.server_seq,
         device_id = excluded.device_id,
         device_seq = excluded.device_seq,
         error_code = excluded.error_code,
         error_message = excluded.error_message,
         envelope_json = excluded.envelope_json,
         attempts = poison_ops.attempts + 1,
         quarantined_at = excluded.quarantined_at`,
      row.op_id,
      row.server_seq,
      row.device_id,
      row.device_seq,
      row.error_code,
      row.error_message.slice(0, 500),
      row.envelope_json,
      row.quarantined_at,
    );
  }

  poisonOps(): {
    op_id: string;
    server_seq: number;
    device_id: string;
    device_seq: number;
    error_code: string;
    error_message: string;
    envelope_json: string;
    attempts: number;
  }[] {
    return this.db
      .all<{
        op_id: string;
        server_seq: number;
        device_id: string;
        device_seq: number;
        error_code: string;
        error_message: string;
        envelope_json: string;
        attempts: number;
      }>("SELECT op_id, server_seq, device_id, device_seq, error_code, error_message, envelope_json, attempts FROM poison_ops ORDER BY server_seq, op_id")
      .map((row) => ({
        ...row,
        server_seq: Number(row.server_seq),
        device_seq: Number(row.device_seq),
        attempts: Number(row.attempts),
      }));
  }

  removePoisonOp(opId: string): void {
    this.db.run("DELETE FROM poison_ops WHERE op_id = ?", opId);
  }

  poisonedSeqs(deviceId: string): Set<number> {
    const rows = this.db.all<{ device_seq: number }>(
      "SELECT device_seq FROM poison_ops WHERE device_id = ? AND device_seq > 0",
      deviceId,
    );
    return new Set(rows.map((row) => Number(row.device_seq)));
  }

  isPoisonedSeq(deviceId: string, seq: number): boolean {
    return this.db.get("SELECT 1 AS x FROM poison_ops WHERE device_id = ? AND device_seq = ? LIMIT 1", deviceId, seq) !== undefined;
  }

  lastAppliedSeq(deviceId: string): number {
    return Number(this.db.get<{ last_seq: number | null }>("SELECT last_seq FROM device_streams WHERE device_id = ?", deviceId)?.last_seq ?? 0);
  }

  setLastAppliedSeq(deviceId: string, seq: number, hlc?: string): void {
    this.db.run(
      "INSERT INTO device_streams (device_id, last_seq, last_hlc, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(device_id) DO UPDATE SET last_seq = excluded.last_seq, last_hlc = COALESCE(excluded.last_hlc, device_streams.last_hlc), updated_at = excluded.updated_at",
      deviceId,
      seq,
      hlc ?? null,
      Date.now(),
    );
  }

  // ----------------------------------------------------------- conflicts
  upsertConflict(conflict: {
    id: string;
    kind: "content" | "path" | "note" | "delete_modify";
    fileId: string | null;
    summary: string;
    versionA?: string | null;
    versionB?: string | null;
    path?: string | null;
    detectedHlc: string;
  }): void {
    this.db.run(
      `INSERT INTO conflicts (id, kind, file_id, summary, version_a, version_b, path, detected_hlc)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET summary = excluded.summary, detected_hlc = excluded.detected_hlc
       WHERE conflicts.resolved_hlc IS NULL`,
      conflict.id,
      conflict.kind,
      conflict.fileId,
      conflict.summary,
      conflict.versionA ?? null,
      conflict.versionB ?? null,
      conflict.path ?? null,
      conflict.detectedHlc,
    );
  }

  openConflicts(kind?: string): (Record<string, unknown> & { id: string })[] {
    const rows = kind
      ? this.db.all<Record<string, unknown>>("SELECT * FROM conflicts WHERE resolved_hlc IS NULL AND kind = ? ORDER BY detected_hlc, id", kind)
      : this.db.all<Record<string, unknown>>("SELECT * FROM conflicts WHERE resolved_hlc IS NULL ORDER BY detected_hlc, id");
    return rows.map((r) => r as Record<string, unknown> & { id: string });
  }

  allConflicts(): (Record<string, unknown> & { id: string })[] {
    return this.db.all<Record<string, unknown>>("SELECT * FROM conflicts ORDER BY detected_hlc, id") as (Record<string, unknown> & { id: string })[];
  }

  resolveConflict(id: string, resolution: string, hlc: string): void {
    this.db.run("UPDATE conflicts SET resolved_hlc = ?, resolution = ? WHERE id = ? AND resolved_hlc IS NULL", hlc, resolution, id);
  }

  // --------------------------------------------------------------- index
  queueIndexJob(fileId: string, versionId: string, now = Date.now()): void {
    this.db.run(
      "INSERT INTO index_jobs (file_id, version_id, state, queued_at) VALUES (?, ?, 'pending', ?) ON CONFLICT(file_id, version_id) DO UPDATE SET state = 'pending', queued_at = excluded.queued_at",
      fileId,
      versionId,
      now,
    );
  }

  pendingIndexJobs(limit = 100): { id: number; file_id: string; version_id: string }[] {
    return this.db.all<{ id: number; file_id: string; version_id: string }>(
      "SELECT id, file_id, version_id FROM index_jobs WHERE state = 'pending' ORDER BY id LIMIT ?",
      limit,
    );
  }

  markIndexJob(id: number, state: "done" | "failed", error?: string): void {
    if (error === undefined) {
      this.db.run("UPDATE index_jobs SET state = ?, attempts = attempts + 1 WHERE id = ?", state, id);
    } else {
      this.db.run("UPDATE index_jobs SET state = ?, attempts = attempts + 1, error = ? WHERE id = ?", state, error, id);
    }
  }

  indexDocument(row: { fileId: string; versionId: string; path: string; name: string; body: string; contentType: string }): void {
    // FTS5 deletes by rowid only; deleting by an UNINDEXED column would scan the
    // whole index (O(rows)) and turn bulk indexing into O(n^2).  A tiny map
    // table keeps updates O(1).
    const existing = this.db.get<{ rowid_value: number }>("SELECT rowid_value FROM search_index_map WHERE file_id = ?", row.fileId);
    let rowid: number;
    if (existing) {
      rowid = Number(existing.rowid_value);
      this.db.run("DELETE FROM search_index WHERE rowid = ?", rowid);
    } else {
      const max = this.db.get<{ m: number | null }>("SELECT MAX(rowid_value) AS m FROM search_index_map")?.m;
      rowid = Number(max ?? 0) + 1;
    }
    const body = row.body.slice(0, BODY_EXCERPT_BYTES);
    this.db.run(
      "INSERT INTO search_docs (file_id, version_id, path, name, body, content_type) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(file_id) DO UPDATE SET version_id = excluded.version_id, path = excluded.path, name = excluded.name, body = excluded.body, content_type = excluded.content_type",
      row.fileId,
      row.versionId,
      row.path,
      row.name,
      body,
      row.contentType,
    );
    this.db.run(
      "INSERT INTO search_index (rowid, path, name, body, content_type, file_id, version_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
      rowid,
      row.path,
      row.name,
      body,
      row.contentType,
      row.fileId,
      row.versionId,
    );
    this.db.run(
      "INSERT INTO search_index_map (file_id, rowid_value) VALUES (?, ?) ON CONFLICT(file_id) DO UPDATE SET rowid_value = excluded.rowid_value",
      row.fileId,
      rowid,
    );
  }

  removeDocument(fileId: string): void {
    const existing = this.db.get<{ rowid_value: number }>("SELECT rowid_value FROM search_index_map WHERE file_id = ?", fileId);
    if (existing) {
      this.db.run("DELETE FROM search_index WHERE rowid = ?", Number(existing.rowid_value));
      this.db.run("DELETE FROM search_index_map WHERE file_id = ?", fileId);
      this.db.run("DELETE FROM search_docs WHERE file_id = ?", fileId);
    }
  }

  /** O(1) lookup of the indexed version for a file, via the rowid map. */
  indexedVersionId(fileId: string): string | null {
    const row = this.db.get<{ version_id: string }>(
      "SELECT s.version_id AS version_id FROM search_index_map m JOIN search_index s ON s.rowid = m.rowid_value WHERE m.file_id = ?",
      fileId,
    );
    return row?.version_id ?? null;
  }

  searchFts(query: string, limit = 50): { file_id: string; version_id: string; path: string; snippet: string; rank: number }[] {
    return this.db.all<{ file_id: string; version_id: string; path: string; snippet: string; rank: number }>(
      `SELECT file_id, version_id, path,
              snippet(search_index, 2, '«', '»', '…', 16) AS snippet,
              bm25(search_index) AS rank
       FROM search_index
       WHERE search_index MATCH ?
       ORDER BY rank
       LIMIT ?`,
      query,
      limit,
    );
  }

  /** Substring fallback requiring every whitespace-separated term (AND). */
  searchDocsLikeAll(terms: readonly string[], limit = 50): { file_id: string; snippet: string | null }[] {
    if (terms.length === 0) return [];
    const clauses: string[] = [];
    const params: (string | number)[] = [];
    for (const term of terms) {
      const escaped = term.replaceAll("\\", "\\\\").replaceAll("%", "\\%").replaceAll("_", "\\_");
      clauses.push("(path LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\' OR body LIKE ? ESCAPE '\\')");
      params.push(`%${escaped}%`, `%${escaped}%`, `%${escaped}%`);
    }
    params.push(limit);
    return this.db
      .all<{ file_id: string; body: string }>(
        `SELECT file_id, body FROM search_docs WHERE ${clauses.join(" AND ")} LIMIT ?`,
        ...params,
      )
      .map((row) => {
        const needle = terms[0]!;
        const index = row.body.toLowerCase().indexOf(needle.toLowerCase());
        const snippet = index === -1 ? null : `…${row.body.slice(Math.max(0, index - 30), index + needle.length + 60)}…`;
        return { file_id: row.file_id, snippet };
      });
  }

  searchPathLike(needle: string, limit = 50): { file_id: string; path: string }[] {
    return this.db.all<{ file_id: string; path: string }>(
      "SELECT file_id, path FROM active_paths WHERE path LIKE ? ESCAPE '\\' ORDER BY path LIMIT ?",
      `%${needle.replaceAll("\\", "\\\\").replaceAll("%", "\\%").replaceAll("_", "\\_")}%`,
      limit,
    );
  }

  // ------------------------------------------------------------- misc
  getCursor(remote: string): string | null {
    return this.db.get<{ cursor: string }>("SELECT cursor FROM sync_cursors WHERE remote = ?", remote)?.cursor ?? null;
  }

  setCursor(remote: string, cursor: string): void {
    this.db.run("INSERT INTO sync_cursors (remote, cursor, updated_at) VALUES (?, ?, ?) ON CONFLICT(remote) DO UPDATE SET cursor = excluded.cursor, updated_at = excluded.updated_at", remote, cursor, Date.now());
  }

  getSetting(key: string): string | undefined {
    return this.db.get<{ value: string }>("SELECT value FROM settings WHERE key = ?", key)?.value;
  }

  setSetting(key: string, value: string): void {
    this.db.run("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", key, value);
  }

  count(table: "files" | "file_versions" | "chunks" | "metadata_ops" | "conflicts" | "devices"): number {
    return Number(this.db.get<{ n: number }>(`SELECT COUNT(*) AS n FROM ${table}`)?.n ?? 0);
  }

  /** Chunk ids still referenced by at least one version (GC mark set). */
  referencedChunkIds(): Set<string> {
    const rows = this.db.all<{ chunk_id: string }>("SELECT DISTINCT chunk_id FROM version_chunks");
    return new Set(rows.map((r) => r.chunk_id));
  }

  allChunkLocations(): { chunk_id: string; device_id: string; storage_object_id: string; state: string; pinned: number }[] {
    return this.db.all("SELECT chunk_id, device_id, storage_object_id, state, pinned FROM chunk_locations");
  }

  markChunkRemote(storageObjectId: string): void {
    const rows = this.db.all<{ chunk_id: string }>("SELECT chunk_id FROM chunk_locations WHERE storage_object_id = ? AND state = 'present'", storageObjectId);
    this.db.run("UPDATE chunk_locations SET state = 'remote' WHERE storage_object_id = ? AND state = 'present'", storageObjectId);
    for (const row of rows) this.refreshStatsForChunk(row.chunk_id);
  }

  stats(): { files: number; versions: number; chunks: number; ops: number; conflicts: number; devices: number; bytes: number } {
    const bytes = Number(
      this.db.get<{ total: number | null }>("SELECT SUM(stored_size) AS total FROM chunks")?.total ?? 0,
    );
    return {
      files: this.count("files"),
      versions: this.count("file_versions"),
      chunks: this.count("chunks"),
      ops: this.count("metadata_ops"),
      conflicts: this.count("conflicts"),
      devices: this.count("devices"),
      bytes,
    };
  }

  assertFile(fileId: string): FileRow {
    const row = this.getFile(fileId);
    if (!row) throw svError("NOT_FOUND", `file ${fileId} does not exist`);
    return row;
  }
}
