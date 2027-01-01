// Derived full-text index rebuild and bounded job processing.

import { SvError } from "../protocol/ids-shim.ts";
import type { VaultDb } from "../metadata/db.ts";
import type { Repo } from "../metadata/repo.ts";
import type { ObjectStore } from "../cas/objects.ts";
import { extractText, isIndexableText } from "../indexer/text.ts";
import { baseName } from "./mime.ts";

export interface IndexOpContext {
  readonly database: VaultDb;
  readonly repo: Repo;
  readonly objectStore: ObjectStore;
  readonly clock: () => number;
  readonly visibleVersionId: (fileId: string) => string | null;
}

/** Rebuilds the whole derived full-text index; safe to run at any time. */
export async function rebuildVaultSearchIndex(ctx: IndexOpContext): Promise<{ queued: number; processed: number }> {
  let queued = 0;
  ctx.database.tx(() => {
    ctx.repo.db.run("DELETE FROM search_index");
    ctx.repo.db.run("DELETE FROM search_index_map");
    ctx.repo.db.run("DELETE FROM search_docs");
    ctx.repo.db.run("DELETE FROM index_jobs");
    const files = ctx.repo.db.all<{ file_id: string }>("SELECT file_id FROM files WHERE deleted_hlc IS NULL");
    for (const file of files) {
      const versionId = ctx.visibleVersionId(file.file_id);
      if (!versionId) continue;
      ctx.repo.queueIndexJob(file.file_id, versionId, ctx.clock());
      queued++;
    }
  });
  let processed = 0;
  for (;;) {
    const jobs = ctx.repo.pendingIndexJobs(200);
    if (jobs.length === 0) break;
    const batch = await processVaultIndexJobs(ctx, 200);
    processed += batch;
    if (batch === 0) break;
  }
  return { queued, processed };
}

export async function processVaultIndexJobs(ctx: IndexOpContext, limit = 200): Promise<number> {
  let processed = 0;
  while (processed < limit) {
    const jobs = ctx.repo.pendingIndexJobs(Math.min(50, limit - processed));
    if (jobs.length === 0) break;
    for (const job of jobs) {
      try {
        const version = ctx.repo.getVersion(job.version_id);
        if (!version) throw new SvError("NOT_FOUND", "version disappeared before indexing");
        const manifest = ctx.repo.getManifest(job.version_id);
        if (!manifest) throw new SvError("CORRUPT_METADATA", "manifest missing before indexing");
        const displayPath = ctx.repo.displayPathFor(job.file_id) ?? "";
        const name = displayPath === "" ? "" : baseName(displayPath);
        let body = "";
        if (isIndexableText(manifest.content_type, displayPath)) {
          const parts: Uint8Array[] = [];
          let total = 0;
          for (const chunk of manifest.chunks) {
            if (total >= 256 * 1024) break;
            try {
              const plain = await ctx.objectStore.readChunkPlaintext(chunk.chunk_id);
              parts.push(plain);
              total += plain.length;
            } catch {
              break;
            }
          }
          if (parts.length > 0) {
            const merged = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
            let offset = 0;
            for (const part of parts) {
              merged.set(part, offset);
              offset += part.length;
            }
            body = extractText(merged).text;
          }
        }
        ctx.database.tx(() => {
          ctx.repo.indexDocument({
            fileId: job.file_id,
            versionId: job.version_id,
            path: displayPath,
            name,
            body,
            contentType: manifest.content_type,
          });
          ctx.repo.markIndexJob(job.id, "done");
        });
        processed++;
      } catch (error) {
        ctx.repo.markIndexJob(job.id, "failed", error instanceof Error ? error.message : String(error));
      }
    }
  }
  return processed;
}
