// Conflict listing and explicit resolution workflows (path, content, delete_modify).

import { SvError } from "../protocol/ids-shim.ts";
import { conflictPath, pathKey } from "../model/path.ts";
import type { VaultDb } from "../metadata/db.ts";
import type { Repo } from "../metadata/repo.ts";
import type { VaultOp } from "../crdt/ops.ts";
import type { ConflictRecord } from "./types.ts";

export interface ConflictOpContext {
  readonly database: VaultDb;
  readonly repo: Repo;
  readonly deviceId: string;
  readonly commitOp: (op: VaultOp) => unknown;
  readonly restore: (fileId: string, restorePath?: string) => void;
}

export function listVaultConflicts(repo: Repo): ConflictRecord[] {
  return repo.openConflicts().map((row) => ({
    id: String(row.id),
    kind: String(row.kind),
    fileId: row.file_id === null ? null : String(row.file_id),
    summary: String(row.summary),
    versionA: row.version_a === null ? null : String(row.version_a),
    versionB: row.version_b === null ? null : String(row.version_b),
    path: row.path === null ? null : String(row.path),
    detectedHlc: String(row.detected_hlc),
  }));
}

export function resolveVaultConflict(
  ctx: ConflictOpContext,
  conflictIdValue: string,
  resolution: "keep_a" | "keep_b" | "keep_both",
): void {
  const row = ctx.repo.db.get<Record<string, unknown>>("SELECT * FROM conflicts WHERE id = ? AND resolved_hlc IS NULL", conflictIdValue);
  if (!row) throw new SvError("NOT_FOUND", `conflict ${conflictIdValue} is not open`);
  const kind = String(row.kind);
  const fileId = row.file_id === null ? null : String(row.file_id);
  if (kind === "path") {
    const winner = row.version_a === null ? null : String(row.version_a);
    const loser = row.version_b === null ? null : String(row.version_b);
    const conflictPathValue = row.path === null ? null : String(row.path);
    if (!winner || !loser || !conflictPathValue) throw new SvError("CORRUPT_METADATA", "path conflict record is incomplete");
    const keepFile = resolution === "keep_b" ? loser : winner;
    const dropFile = resolution === "keep_b" ? winner : loser;
    ctx.database.tx(() => {
      const dropRegistrations = ctx.repo.pathsOfFile(dropFile).filter((r) => pathKey(r.path) === pathKey(conflictPathValue));
      for (const registration of dropRegistrations) ctx.commitOp({ kind: "path.remove", file_id: dropFile, path: registration.path });
      if (resolution === "keep_b") ctx.commitOp({ kind: "path.register", file_id: keepFile, path: conflictPathValue });
      if (resolution === "keep_both") {
        // The loser moves to a deterministic conflict name, which must free the
        // original path for the winner (otherwise the conflict re-appears).
        const loserRegistrations = ctx.repo.pathsOfFile(loser).filter((r) => pathKey(r.path) === pathKey(conflictPathValue));
        for (const registration of loserRegistrations) ctx.commitOp({ kind: "path.remove", file_id: loser, path: registration.path });
        let candidate = conflictPath(conflictPathValue, ctx.deviceId);
        for (let attempt = 1; ctx.repo.activeRegistrations(pathKey(candidate)).length > 0 && attempt < 100; attempt++) {
          candidate = conflictPath(conflictPathValue, ctx.deviceId, attempt);
        }
        ctx.commitOp({ kind: "conflict.resolve", conflict_id: conflictIdValue, resolution, rename: { file_id: loser, to_path: candidate } });
        return;
      }
      ctx.commitOp({ kind: "conflict.resolve", conflict_id: conflictIdValue, resolution });
    });
    return;
  }
  if (kind === "content" && fileId) {
    const a = row.version_a === null ? null : String(row.version_a);
    const b = row.version_b === null ? null : String(row.version_b);
    const selected = resolution === "keep_b" ? b : a;
    ctx.database.tx(() => {
      // keep_both keeps both branches in history but still selects a baseline
      // so the file remains writable instead of being stuck in CONTENT_CONFLICT.
      if (selected) ctx.commitOp({ kind: "version.select", file_id: fileId, version_id: selected });
      ctx.commitOp({ kind: "conflict.resolve", conflict_id: conflictIdValue, resolution });
    });
    return;
  }
  if (kind === "delete_modify" && fileId && resolution === "keep_a") ctx.restore(fileId);
  ctx.commitOp({ kind: "conflict.resolve", conflict_id: conflictIdValue, resolution });
}
