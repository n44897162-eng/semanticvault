// Deterministic conflict detection.  Conflicts are first-class records that
// never disappear on their own: only an explicit resolution operation closes
// them (task book §6.3).

import { blake3Hex } from "../crypto/hash.ts";
import { compareHlc, decodeHlc } from "../model/hlc.ts";
import type { Repo } from "../metadata/repo.ts";

export type ConflictKind = "content" | "path" | "note" | "delete_modify";

export function conflictId(kind: ConflictKind, parts: readonly string[]): string {
  return `cf_${blake3Hex(`${kind}:${[...parts].sort().join(":")}`).slice(0, 32)}`;
}

/** Multiple non-ancestor heads for one file: both contents are kept. */
export function detectContentConflict(repo: Repo, fileId: string, detectedHlc: string): void {
  const heads = repo.headIds(fileId);
  if (heads.length < 2) return;
  const selected = repo.db.get<{ version_id: string }>("SELECT version_id FROM version_selection WHERE file_id = ?", fileId)?.version_id;
  const competing = heads.filter((id) => id !== selected);
  if (competing.length < 2) return;
  // Report each pair once; a 3-way merge is represented by pairwise rows.
  for (let i = 0; i < competing.length; i++) {
    for (let j = i + 1; j < competing.length; j++) {
      const a = competing[i]!;
      const b = competing[j]!;
      if (repo.isAncestor(a, b) || repo.isAncestor(b, a)) continue;
      const va = repo.getVersion(a);
      const vb = repo.getVersion(b);
      repo.upsertConflict({
        id: conflictId("content", [fileId, a, b]),
        kind: "content",
        fileId,
        summary: `同一文件存在两个并发内容版本（${va?.size ?? "?"} B / ${vb?.size ?? "?"} B）`,
        versionA: a,
        versionB: b,
        detectedHlc,
      });
    }
  }
}

/** Two files registered under one path concurrently: keep both, show a conflict name. */
export function detectPathConflict(repo: Repo, pathKey: string, detectedHlc: string): void {
  const regs = repo.activeRegistrations(pathKey);
  if (regs.length < 2) return;
  const winner = regs[0]!;
  for (const loser of regs.slice(1)) {
    if (loser.fileId === winner.fileId) continue;
    repo.upsertConflict({
      id: conflictId("path", [pathKey, ...[...new Set(regs.map((r) => r.fileId))].sort()]),
      kind: "path",
      fileId: loser.fileId,
      summary: `路径 ${JSON.stringify(winner.path)} 被多个文件并发占用`,
      versionA: winner.fileId,
      versionB: loser.fileId,
      path: winner.path,
      detectedHlc,
    });
  }
}

/** Concurrent note edits: latest is shown, both are kept in history. */
export function detectNoteConflict(
  repo: Repo,
  fileId: string,
  detectedHlc: string,
  incomingOpId: string,
  currentOpId: string | null = null,
): void {
  const history = repo.noteHistory(fileId);
  const distinct = history.filter((row) => row.op_id !== incomingOpId);
  if (distinct.length < 1) return;
  const latest = distinct[0]!;
  const other = currentOpId !== null && currentOpId !== incomingOpId ? currentOpId : latest.op_id;
  const pair = [other, incomingOpId].sort();
  const versionA = pair[0]!;
  const versionB = pair[1]!;
  repo.upsertConflict({
    id: conflictId("note", [fileId, versionA, versionB]),
    kind: "note",
    fileId,
    summary: "备注被多台设备并发编辑，两个版本都保留",
    versionA,
    versionB,
    detectedHlc,
  });
}

/**
 * A merge version that has both conflicting heads as ancestors resolves the
 * content conflict deterministically on every device (the merge op is itself
 * the audit record).  Conflicts whose pair is no longer divergent are closed as
 * "superseded", never silently dropped.
 */
export function autoCloseSupersededConflicts(repo: Repo, fileId: string, hlc: string): void {
  const rows = repo.db.all<{ id: string; version_a: string | null; version_b: string | null }>(
    "SELECT id, version_a, version_b FROM conflicts WHERE file_id = ? AND kind = 'content' AND resolved_hlc IS NULL",
    fileId,
  );
  for (const row of rows) {
    if (!row.version_a || !row.version_b) continue;
    if (repo.isAncestor(row.version_a, row.version_b) || repo.isAncestor(row.version_b, row.version_a)) {
      repo.resolveConflict(row.id, `superseded:${row.version_a}:${row.version_b}`, hlc);
    }
  }
}

/** Path conflicts only exist while two files compete for the same path. */
export function autoClosePathConflicts(repo: Repo, pathKeyValue: string, hlc: string): void {
  const active = repo.activeRegistrations(pathKeyValue);
  if (active.length > 1) return;
  const path = active[0]?.path;
  if (!path) return;
  const rows = repo.db.all<{ id: string }>(
    "SELECT id FROM conflicts WHERE kind = 'path' AND resolved_hlc IS NULL AND path = ?",
    path,
  );
  for (const row of rows) repo.resolveConflict(row.id, "path-uncontested", hlc);
}

/** A delete concurrent with (or older than) a later edit must not hide the edit. */
export function detectDeleteModify(repo: Repo, fileId: string, tombstoneHlc: string): void {
  const heads = repo.headIds(fileId);
  const deleted = repo.getFile(fileId)?.deleted_hlc ? decodeHlc(repo.getFile(fileId)!.deleted_hlc!) : null;
  if (!deleted) return;
  const newer = heads.filter((id) => {
    const version = repo.getVersion(id);
    if (!version) return false;
    const hlc = decodeHlc(version.created_hlc);
    return deleted && compareHlc(hlc, deleted) > 0;
  });
  if (newer.length === 0) return;
  repo.upsertConflict({
    id: conflictId("delete_modify", [fileId, tombstoneHlc, ...newer]),
    kind: "delete_modify",
    fileId,
    summary: "文件在删除的同时存在更新的内容版本；内容未被丢弃，可从恢复视图取回",
    versionA: newer[0]!,
    versionB: null,
    detectedHlc: tombstoneHlc,
  });
}
