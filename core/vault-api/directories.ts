// Namespace collision guards and directory tree operations for a Vault.

import { SvError } from "../protocol/ids-shim.ts";
import { conflictPath, dirname as pathDirname, isInside, likePrefix, normalizeVaultPath, pathKey } from "../model/path.ts";
import type { VaultDb } from "../metadata/db.ts";
import type { Repo } from "../metadata/repo.ts";
import type { VaultOp } from "../crdt/ops.ts";

export interface DirectoryOpContext {
  readonly database: VaultDb;
  readonly repo: Repo;
  readonly clock: () => number;
  readonly commitOp: (op: VaultOp) => unknown;
  readonly processIndexJobs: (limit?: number) => Promise<number>;
}

export function isActiveDirectory(repo: Repo, key: string): boolean {
  return repo.db.get("SELECT 1 AS x FROM directories WHERE path_key = ? AND deleted_hlc IS NULL", key) !== undefined;
}

/** True when a file occupies this exact path or any ancestor of it. */
export function fileOccupiesKeyOrAncestor(repo: Repo, key: string): boolean {
  const parts = key.split("/");
  for (let index = 1; index <= parts.length; index++) {
    const prefix = parts.slice(0, index).join("/");
    if (repo.activeRegistrations(prefix).length > 0) return true;
  }
  return false;
}

/** True when an active path exists underneath this key (so the key is a directory). */
export function hasDescendantPaths(repo: Repo, key: string): boolean {
  return repo.db.get<{ x: number }>("SELECT 1 AS x FROM active_paths WHERE path_key LIKE ? ESCAPE '\\' LIMIT 1", likePrefix(key)) !== undefined;
}

export function assertNamespaceAvailable(repo: Repo, target: string, fileId: string): void {
  const key = pathKey(target);
  const ancestors = key.split("/");
  for (let index = 1; index < ancestors.length; index++) {
    const ancestorKey = ancestors.slice(0, index).join("/");
    const occupant = repo.activeRegistrations(ancestorKey).filter((registration) => registration.fileId !== fileId);
    if (occupant.length > 0) {
      throw new SvError("NAME_CONFLICT", `a file already occupies an ancestor of ${JSON.stringify(target)}`, {
        hint: "文件与目录不能嵌套冲突；重命名/删除占用该路径的文件。",
      });
    }
  }
}

export function resolveFreePath(repo: Repo, deviceId: string, target: string, fileId: string, autoRename: boolean): string {
  assertNamespaceAvailable(repo, target, fileId);
  const key = pathKey(target);
  const existing = repo.activeRegistrations(key).filter((r) => r.fileId !== fileId);
  const isDirectory = isActiveDirectory(repo, key) || hasDescendantPaths(repo, key);
  if (existing.length === 0 && !isDirectory) return target;
  if (!autoRename) {
    throw new SvError(
      "NAME_CONFLICT",
      isDirectory
        ? `path ${JSON.stringify(target)} is an existing directory`
        : `path ${JSON.stringify(target)} is already used by another file`,
      { hint: isDirectory ? "换一个文件路径，或先删除/移动同名目录。" : undefined, details: { path: target } },
    );
  }
  for (let attempt = 0; attempt < 1000; attempt++) {
    const candidate = conflictPath(target, deviceId, attempt);
    const candidateKey = pathKey(candidate);
    if (repo.activeRegistrations(candidateKey).length === 0 && !isActiveDirectory(repo, candidateKey) && !hasDescendantPaths(repo, candidateKey)) return candidate;
  }
  throw new SvError("NAME_CONFLICT", "could not find a free conflict path");
}

export async function ensureVaultDirectory(ctx: DirectoryOpContext, target: string): Promise<void> {
  const normalized = normalizeVaultPath(target);
  if (fileOccupiesKeyOrAncestor(ctx.repo, pathKey(normalized))) {
    throw new SvError("NAME_CONFLICT", `path ${JSON.stringify(normalized)} is inside an existing file`, {
      hint: "目录不能位于文件路径之下；先移动占用该路径的文件。",
    });
  }
  const occupied = ctx.repo.activeRegistrations(pathKey(normalized));
  if (occupied.length > 0) {
    throw new SvError("NAME_CONFLICT", `path ${JSON.stringify(normalized)} is already used by a file`, {
      hint: "目录与文件不能共用同一个路径；先移动该文件。",
    });
  }
  const parts = normalized.split("/");
  for (let i = 1; i <= parts.length; i++) {
    const prefix = parts.slice(0, i).join("/");
    const key = pathKey(prefix);
    const exists = ctx.repo.db.get("SELECT 1 AS x FROM directories WHERE path_key = ? AND deleted_hlc IS NULL", key);
    if (!exists) ctx.commitOp({ kind: "directory.create", path: prefix });
  }
}

export async function mkdirVault(ctx: DirectoryOpContext, target: string): Promise<void> {
  const normalized = normalizeVaultPath(target);
  const key = pathKey(normalized);
  if (ctx.repo.db.get("SELECT 1 AS x FROM directories WHERE path_key = ? AND deleted_hlc IS NULL", key)) {
    throw new SvError("ALREADY_EXISTS", `directory ${JSON.stringify(normalized)} already exists`);
  }
  if (ctx.repo.activeRegistrations(key).length > 0) throw new SvError("NAME_CONFLICT", "a file already uses this path");
  await ensureVaultDirectory(ctx, normalized);
}

/** Renames a directory subtree (POSIX `mv dir newdir`). */
export async function renameVaultDirectory(ctx: DirectoryOpContext, fromPath: string, toPath: string): Promise<{ moved: number }> {
  const from = normalizeVaultPath(fromPath);
  const to = normalizeVaultPath(toPath);
  if (pathKey(from) === pathKey(to)) return { moved: 0 };
  if (isInside(from, to)) throw new SvError("UNSUPPORTED_OPERATION", "cannot move a directory into itself");
  const fromKey = pathKey(from);
  const toKey = pathKey(to);
  const descendants = ctx.repo.db.all<{ path: string; path_key: string; file_id: string }>(
    "SELECT path, path_key, file_id FROM active_paths WHERE path_key LIKE ? ESCAPE '\\'",
    likePrefix(fromKey),
  );
  const explicitDirs = ctx.repo.db.all<{ path_key: string; path: string }>(
    "SELECT path_key, path FROM directories WHERE deleted_hlc IS NULL AND (path_key = ? OR path_key LIKE ? ESCAPE '\\')",
    fromKey,
    likePrefix(fromKey),
  );
  if (descendants.length === 0 && explicitDirs.length === 0) throw new SvError("NOT_FOUND", "directory does not exist", { details: { fs_errno: "ENOENT" } });
  if (ctx.repo.activeRegistrations(toKey).length > 0) throw new SvError("NAME_CONFLICT", "destination is a file");
  if (hasDescendantPaths(ctx.repo, toKey) || isActiveDirectory(ctx.repo, toKey)) throw new SvError("NAME_CONFLICT", "destination directory already exists");
  const destinationParent = pathDirname(to);
  if (destinationParent !== "" && !isActiveDirectory(ctx.repo, pathKey(destinationParent)) && !hasDescendantPaths(ctx.repo, pathKey(destinationParent))) {
    throw new SvError("NOT_FOUND", "destination parent directory does not exist", { details: { fs_errno: "ENOENT" } });
  }
  const targetDirectories = new Set<string>([to]);
  if (destinationParent !== "") {
    const parts = destinationParent.split("/");
    for (let index = 1; index <= parts.length; index++) targetDirectories.add(parts.slice(0, index).join("/"));
  }
  for (const entry of descendants) {
    let parent = pathDirname(entry.path);
    while (parent !== "" && parent !== from && isInside(from, parent)) {
      targetDirectories.add(`${to}${parent.slice(from.length)}`);
      parent = pathDirname(parent);
    }
  }
  ctx.database.tx(() => {
    const created = new Set<string>();
    for (const entry of descendants) {
      const remainder = entry.path.slice(from.length);
      const target = `${to}${remainder}`;
      ctx.commitOp({ kind: "path.remove", file_id: entry.file_id, path: entry.path });
      ctx.commitOp({ kind: "path.register", file_id: entry.file_id, path: target });
    }
    for (const directory of explicitDirs) {
      ctx.commitOp({ kind: "directory.remove", path: directory.path });
    }
    for (const directory of targetDirectories) {
      if (created.has(pathKey(directory))) continue;
      created.add(pathKey(directory));
      ctx.commitOp({ kind: "directory.create", path: directory });
    }
  });
  for (const entry of descendants) {
    const head = ctx.repo.headIds(entry.file_id)[0];
    if (head) ctx.repo.queueIndexJob(entry.file_id, head, ctx.clock());
  }
  await ctx.processIndexJobs();
  return { moved: descendants.length };
}

/** Deletes an empty directory record; non-empty directories are refused. */
export async function rmdirVault(ctx: DirectoryOpContext, targetPath: string): Promise<void> {
  const normalized = normalizeVaultPath(targetPath);
  const key = pathKey(normalized);
  const descendant = ctx.repo.db.get<{ x: number }>("SELECT 1 AS x FROM active_paths WHERE path_key LIKE ? ESCAPE '\\' LIMIT 1", likePrefix(key));
  if (descendant) {
    throw new SvError("UNSUPPORTED_OPERATION", "directory is not empty", { details: { fs_errno: "ENOTEMPTY" } });
  }
  if (ctx.repo.activeRegistrations(key)[0]) {
    throw new SvError("UNSUPPORTED_OPERATION", "path is a file", { details: { fs_errno: "ENOTDIR" } });
  }
  const directory = ctx.repo.db.get("SELECT 1 AS x FROM directories WHERE path_key = ? AND deleted_hlc IS NULL", key);
  // A directory that only exists implicitly (derived from child files) has no
  // row; after its last child moved away it is already gone, so rmdir is a
  // no-op rather than ENOENT for the VFS layer.
  if (!directory) return;
  ctx.commitOp({ kind: "directory.remove", path: normalized });
}
