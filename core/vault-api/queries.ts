// Read-only listing, path resolution, directory views, and structured/full-text
// search over the Vault SQLite metadata repository.

import { SvError } from "../protocol/ids-shim.ts";
import { decodeHlc } from "../model/hlc.ts";
import { escapeLike, likePrefix, normalizeVaultPath, pathKey } from "../model/path.ts";
import type { Repo } from "../metadata/repo.ts";
import type { FileEntry, LocalAvailability, SearchHit, SearchQuery } from "./types.ts";

interface EntryRow {
  file_id: string;
  version_id: string | null;
  size: number | null;
  content_type: string;
  content_blake3: string | null;
  created_hlc: string;
  deleted_hlc: string | null;
  path: string | null;
  tag_list: string | null;
  total_chunks: number;
  present_chunks: number;
  pinned_chunks: number;
  open_conflicts: number;
  version_hlc: string | null;
}

const ENTRY_SELECT = `
  WITH tag_agg AS (
    SELECT file_id, GROUP_CONCAT(tag, char(31)) AS tag_list FROM tags GROUP BY file_id
  ),
  conflict_agg AS (
    SELECT file_id, COUNT(*) AS n FROM conflicts WHERE resolved_hlc IS NULL GROUP BY file_id
  )
  SELECT f.file_id, f.current_version_id AS version_id, v.size, v.content_blake3, v.created_hlc AS version_hlc,
         f.content_type, f.created_hlc, f.deleted_hlc, f.display_path AS path,
         t.tag_list, f.current_total_chunks AS total_chunks,
         f.current_present_chunks AS present_chunks, f.current_pinned_chunks AS pinned_chunks,
         COALESCE(ca.n, 0) AS open_conflicts
  FROM files f
  LEFT JOIN file_versions v ON v.version_id = f.current_version_id
  LEFT JOIN tag_agg t ON t.file_id = f.file_id
  LEFT JOIN conflict_agg ca ON ca.file_id = f.file_id`;

function entryFromRow(row: EntryRow): FileEntry {
  const total = Number(row.total_chunks);
  const present = Number(row.present_chunks);
  const status: LocalAvailability = total === 0 ? "local" : present === 0 ? "remote" : present < total ? "partial" : "local";
  return {
    fileId: row.file_id,
    versionId: row.version_id ?? "",
    path: row.path,
    size: Number(row.size ?? 0),
    contentType: row.content_type,
    contentBlake3: row.content_blake3 ?? "",
    tags: row.tag_list === null || row.tag_list === "" ? [] : row.tag_list.split(String.fromCharCode(31)),
    status,
    pinned: Number(row.pinned_chunks) === 1,
    deleted: row.deleted_hlc !== null,
    hasConflict: Number(row.open_conflicts) > 0,
    createdHlc: row.created_hlc,
    modifiedHlc: row.version_hlc ?? row.created_hlc,
  };
}

/** Targeted hydration: correlated lookups only for the requested ids. */
export function entriesForFileIds(repo: Repo, fileIds: readonly string[], includeDeleted = true): FileEntry[] {
  if (fileIds.length === 0) return [];
  const entries = new Map<string, FileEntry>();
  for (let start = 0; start < fileIds.length; start += 400) {
    const chunk = fileIds.slice(start, start + 400);
    const placeholders = chunk.map(() => "?").join(",");
    const rows = repo.db.all<EntryRow>(
      `${ENTRY_SELECT} WHERE f.file_id IN (${placeholders}) ${includeDeleted ? "" : "AND f.deleted_hlc IS NULL"}`,
      ...chunk,
    );
    for (const row of rows) entries.set(row.file_id, entryFromRow(row));
  }
  const out: FileEntry[] = [];
  for (const id of fileIds) {
    const entry = entries.get(id);
    if (!entry) continue;
    if (entry.path === null) {
      const resolved = repo.displayPathFor(id);
      out.push(resolved === null ? entry : { ...entry, path: resolved });
    } else {
      out.push(entry);
    }
  }
  return out;
}

export function listVaultEntries(
  repo: Repo,
  options: { prefix?: string; includeDeleted?: boolean; limit?: number; offset?: number } = {},
): FileEntry[] {
  const prefix = options.prefix === undefined || options.prefix === "" ? "" : normalizeVaultPath(options.prefix);
  const prefixKey = prefix === "" ? "" : pathKey(prefix);
  const limit = options.limit ?? 10_000;
  const offset = options.offset ?? 0;
  const rows = repo.db.all<EntryRow>(
    `${ENTRY_SELECT}
     WHERE (? = 1 OR f.deleted_hlc IS NULL)
       AND (? = '' OR f.display_path_key LIKE ? ESCAPE '\\')
     ORDER BY COALESCE(f.display_path, f.file_id)
     LIMIT ? OFFSET ?`,
    options.includeDeleted ? 1 : 0,
    prefixKey,
    prefixKey === "" ? "" : likePrefix(prefixKey),
    limit,
    offset,
  );
  const entries = rows.map((row) => entryFromRow(row));
  // The window function only yields the winner of a contested path; losers
  // get their deterministic conflict name here (rare, so the fallback is cheap).
  return entries.map((entry) => {
    if (entry.path !== null) return entry;
    const resolved = repo.displayPathFor(entry.fileId);
    return resolved === null ? entry : { ...entry, path: resolved };
  });
}

export function findEntryByPath(repo: Repo, targetPath: string): FileEntry | null {
  const normalized = normalizeVaultPath(targetPath);
  const registration = repo.activeRegistrations(pathKey(normalized))[0];
  if (!registration) return null;
  return entriesForFileIds(repo, [registration.fileId])[0] ?? null;
}

/** Looks up a visible path, including read-only conflict names. */
export function findEntryByDisplayPath(repo: Repo, targetPath: string): FileEntry | null {
  const normalized = normalizeVaultPath(targetPath);
  const row = repo.db.get<{ file_id: string }>(
    "SELECT file_id FROM files WHERE display_path = ? AND deleted_hlc IS NULL LIMIT 1",
    normalized,
  );
  if (!row) return null;
  return entriesForFileIds(repo, [row.file_id], false)[0] ?? null;
}

/** Lightweight listing for VFS adapters: names and kinds only. */
export function listVaultNames(repo: Repo, targetPath: string): { name: string; type: "file" | "dir"; size: number }[] {
  const normalized = targetPath === "" ? "" : normalizeVaultPath(targetPath);
  const prefix = normalized === "" ? "" : `${normalized}/`;
  const prefixKey = normalized === "" ? "" : likePrefix(pathKey(normalized));
  const out = new Map<string, { name: string; type: "file" | "dir"; size: number }>();
  const rows = repo.db.all<{ display_path: string; size: number | null }>(
    `SELECT f.display_path AS display_path, v.size AS size
     FROM files f LEFT JOIN file_versions v ON v.version_id = f.current_version_id
     WHERE f.deleted_hlc IS NULL AND f.display_path IS NOT NULL
       AND (? = '' OR f.display_path_key LIKE ? ESCAPE '\\')`,
    normalized === "" ? "" : pathKey(normalized),
    prefixKey,
  );
  for (const row of rows) {
    if (!row.display_path) continue;
    const relative = normalized === "" ? row.display_path : row.display_path.slice(prefix.length);
    if (relative === "" || relative.includes("/")) continue;
    out.set(relative, { name: relative, type: "file", size: Number(row.size ?? 0) });
  }
  const dirs = repo.db.all<{ path: string }>(
    "SELECT path FROM directories WHERE deleted_hlc IS NULL AND (? = '' OR path_key LIKE ? ESCAPE '\\')",
    normalized === "" ? "" : pathKey(normalized),
    prefixKey,
  );
  for (const row of dirs) {
    const relative = normalized === "" ? row.path : row.path.slice(prefix.length);
    if (relative === "" || relative.includes("/")) continue;
    out.set(relative, { name: relative, type: "dir", size: 0 });
  }
  // Derived directories: from the direct children of every listed path.
  for (const row of rows) {
    if (!row.display_path) continue;
    const relative = normalized === "" ? row.display_path : row.display_path.slice(prefix.length);
    const slash = relative.indexOf("/");
    if (slash <= 0) continue;
    const name = relative.slice(0, slash);
    if (!out.has(name)) out.set(name, { name, type: "dir", size: 0 });
  }
  return [...out.values()].sort((left, right) => left.name.localeCompare(right.name));
}

export function listVaultDirectory(repo: Repo, targetPath: string): { directories: string[]; files: FileEntry[] } {
  const normalized = targetPath === "" ? "" : normalizeVaultPath(targetPath);
  if (normalized !== "" && findEntryByPath(repo, normalized) !== null) {
    throw new SvError("UNSUPPORTED_OPERATION", `${JSON.stringify(normalized)} is a file, not a directory`);
  }
  const prefix = normalized === "" ? "" : `${normalized}/`;
  const directories = new Set<string>();
  const dirRows = repo.db.all<{ path: string }>(
    "SELECT path FROM directories WHERE deleted_hlc IS NULL AND (? = '' OR path_key LIKE ? ESCAPE '\\')",
    normalized === "" ? "" : pathKey(normalized),
    normalized === "" ? "" : likePrefix(pathKey(normalized)),
  );
  for (const row of dirRows) directories.add(row.path);
  const allEntries = listVaultEntries(repo, { prefix: normalized, limit: 100_000 });
  const files = allEntries.filter((entry) => {
    if (!entry.path) return false;
    if (normalized === "") return !entry.path.includes("/");
    return entry.path.startsWith(prefix) && !entry.path.slice(prefix.length).includes("/");
  });
  for (const entry of allEntries) {
    if (!entry.path) continue;
    const relative = normalized === "" ? entry.path : entry.path.slice(prefix.length);
    const slash = relative.indexOf("/");
    if (slash > 0) directories.add(`${normalized === "" ? "" : `${normalized}/`}${relative.slice(0, slash)}`);
  }
  const directDirs = [...directories]
    .filter((dir) => {
      if (normalized === "") return !dir.includes("/");
      return dir.startsWith(prefix) && !dir.slice(prefix.length).includes("/");
    })
    .sort();
  return { directories: directDirs, files };
}

export function searchVault(repo: Repo, query: SearchQuery): SearchHit[] {
  const limit = query.limit ?? 100;
  const hits = new Map<string, { snippet: string | null; rank: number }>();
  const text = query.text?.trim();
  if (text && text.length > 0) {
    const terms = text.split(/\s+/u).filter((term) => term.length > 0);
    const longTerms = terms.filter((term) => [...term].length >= 3);
    if (longTerms.length > 0) {
      const ftsQuery = longTerms.map((term) => `"${term.replaceAll('"', '""')}"`).join(" ");
      try {
        for (const row of repo.searchFts(ftsQuery, 200)) {
          hits.set(row.file_id, { snippet: row.snippet ?? null, rank: Number(row.rank) });
        }
      } catch {
        /* e.g. a phrase shorter than a trigram: the LIKE fallback covers it */
      }
    }
    for (const row of repo.searchPathLike(text, 200)) {
      if (!hits.has(row.file_id)) hits.set(row.file_id, { snippet: null, rank: 1e9 });
    }
    const tagLike = text.normalize("NFC").toLowerCase();
    for (const row of repo.db.all<{ file_id: string }>(
      "SELECT DISTINCT file_id FROM tags WHERE lower(tag) = ? OR lower(tag) LIKE ? ESCAPE '\\'",
      tagLike,
      `%${escapeLike(tagLike)}%`,
    )) {
      if (!hits.has(row.file_id)) hits.set(row.file_id, { snippet: null, rank: 1e9 });
    }
    // Trigram cannot match one- or two-character terms; fall back to a bounded
    // substring scan over the shadow table when any term is short or no FTS
    // hit was found at all.
    if (hits.size === 0 || terms.some((term) => [...term].length < 3)) {
      for (const row of repo.searchDocsLikeAll(terms, Math.min(limit * 2, 200))) {
        if (!hits.has(row.file_id)) hits.set(row.file_id, { snippet: row.snippet, rank: 1e8 });
      }
    }
  }
  const includeDeleted = query.includeDeleted === true;
  let candidates: FileEntry[];
  if (text && text.length > 0) {
    if (hits.size === 0) return [];
    candidates = entriesForFileIds(repo, [...hits.keys()], includeDeleted);
  } else if (query.tags && query.tags.length > 0) {
    const lowered = [...new Set(query.tags.map((tag) => tag.toLowerCase()))];
    const placeholders = lowered.map(() => "?").join(",");
    const ids = repo.db
      .all<{ file_id: string }>(
        `SELECT file_id FROM tags WHERE lower(tag) IN (${placeholders})
         GROUP BY file_id HAVING COUNT(DISTINCT lower(tag)) = ?
         LIMIT ?`,
        ...lowered,
        lowered.length,
        Math.min(limit * 2, 1000),
      )
      .map((row) => row.file_id);
    candidates = entriesForFileIds(repo, ids, includeDeleted);
  } else {
    candidates = listVaultEntries(repo, { limit: 200_000, includeDeleted });
  }
  const results: SearchHit[] = [];
  for (const entry of candidates) {
    if (!includeDeleted && entry.deleted) continue;
    if (query.contentType && entry.contentType !== query.contentType) continue;
    if (query.minSize !== undefined && entry.size < query.minSize) continue;
    if (query.maxSize !== undefined && entry.size > query.maxSize) continue;
    const wall = decodeHlc(entry.modifiedHlc).wall;
    if (query.modifiedAfter !== undefined && wall < query.modifiedAfter) continue;
    if (query.modifiedBefore !== undefined && wall > query.modifiedBefore) continue;
    if (query.hasConflict === true && !entry.hasConflict) continue;
    if (query.localOnly === true && entry.status !== "local") continue;
    if (query.tags && query.tags.length > 0) {
      const lowered = new Set(entry.tags.map((t) => t.toLowerCase()));
      if (!query.tags.every((tag) => lowered.has(tag.toLowerCase()))) continue;
    }
    const indexedVersion = repo.indexedVersionId(entry.fileId);
    results.push({
      fileId: entry.fileId,
      versionId: entry.versionId,
      path: entry.path,
      size: entry.size,
      contentType: entry.contentType,
      tags: entry.tags,
      status: entry.status,
      snippet: hits.get(entry.fileId)?.snippet ?? null,
      indexStale: text !== undefined && indexedVersion !== null && indexedVersion !== entry.versionId,
    });
    if (results.length >= limit) break;
  }
  if (text && results.length > 1) {
    results.sort((a, b) => (hits.get(a.fileId)?.rank ?? 1e9) - (hits.get(b.fileId)?.rank ?? 1e9) || (a.path ?? "").localeCompare(b.path ?? ""));
  }
  return results;
}
