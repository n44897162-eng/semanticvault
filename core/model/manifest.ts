// FileManifest: the immutable content identity of one file version.
//
// A VersionId is a hash over the *logical* manifest fields only (chunk ids,
// plaintext sizes, ordinals and metadata).  Storage-only fields such as
// stored_size are excluded so that changing the encryption envelope format does
// not change content identity.  The rule is frozen in
// docs/protocol/format.md and covered by fixed test vectors.

import { canonicalBytes, canonicalJson } from "../../packages/protocol/canonical.ts";
import { SvError } from "../protocol/ids-shim.ts";
import { isDeviceId, isFileId, isVersionId, isChunkId } from "../../packages/protocol/ids.ts";
import { blake3Bytes, blake3Hex } from "../crypto/hash.ts";

export const MANIFEST_FORMAT_VERSION = 1;
export const MAX_CHUNKS_PER_MANIFEST = 1_000_000;
export const MAX_MANIFEST_BYTES = 64 * 1024 * 1024;

export interface ChunkerParams {
  readonly algorithm: "fastcdc";
  readonly min: number;
  readonly avg: number;
  readonly max: number;
}

export const DEFAULT_CHUNKER: ChunkerParams = Object.freeze({
  algorithm: "fastcdc",
  min: 256 * 1024,
  avg: 1024 * 1024,
  max: 4 * 1024 * 1024,
});

export interface ChunkRef {
  readonly ordinal: number;
  readonly chunk_id: string;
  readonly plain_size: number;
  readonly stored_size: number;
}

export interface FileManifest {
  readonly format_version: 1;
  readonly file_id: string;
  readonly version_id: string;
  readonly parent_version_ids: readonly string[];
  readonly size: number;
  readonly content_blake3: string;
  readonly chunker: ChunkerParams;
  readonly chunks: readonly ChunkRef[];
  readonly content_type: string;
  readonly created_by: string;
  readonly format_digest: string;
}

export const MIME_RE = /^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$/iu;

export function isValidContentType(value: unknown): value is string {
  return typeof value === "string" && value.length <= 255 && MIME_RE.test(value);
}

export function validateChunkerParams(value: unknown): ChunkerParams {
  const bad = (why: string): never => {
    throw new SvError("CORRUPT_METADATA", `invalid chunker parameters: ${why}`);
  };
  if (typeof value !== "object" || value === null) bad("not an object");
  const v = value as Record<string, unknown>;
  if (v.algorithm !== "fastcdc") bad("unsupported algorithm");
  const { min, avg, max } = v;
  if (!Number.isSafeInteger(min) || !Number.isSafeInteger(avg) || !Number.isSafeInteger(max)) bad("sizes must be integers");
  const m = min as number, a = avg as number, x = max as number;
  if (m < 1024 || a < 2 * m || x < 2 * a) bad("expected 1024 <= min, 2*min <= avg, 2*avg <= max");
  if (x > 64 * 1024 * 1024) bad("max chunk size exceeds 64 MiB");
  return { algorithm: "fastcdc", min: m, avg: a, max: x };
}

/** Logical identity view: everything that defines *what the content is*. */
export function manifestIdentity(manifest: Omit<FileManifest, "version_id" | "format_digest">): Record<string, unknown> {
  return {
    format_version: manifest.format_version,
    file_id: manifest.file_id,
    parent_version_ids: [...manifest.parent_version_ids].sort(),
    size: manifest.size,
    content_blake3: manifest.content_blake3,
    chunker: {
      algorithm: manifest.chunker.algorithm,
      min: manifest.chunker.min,
      avg: manifest.chunker.avg,
      max: manifest.chunker.max,
    },
    chunks: manifest.chunks.map((c) => ({ ordinal: c.ordinal, chunk_id: c.chunk_id, plain_size: c.plain_size })),
    content_type: manifest.content_type,
    created_by: manifest.created_by,
  };
}

export function computeFormatDigest(manifest: Omit<FileManifest, "version_id" | "format_digest">): string {
  return blake3Hex(canonicalBytes({
    manifest_format: MANIFEST_FORMAT_VERSION,
    chunker: { algorithm: manifest.chunker.algorithm, min: manifest.chunker.min, avg: manifest.chunker.avg, max: manifest.chunker.max },
    chunks: manifest.chunks.map((c) => ({ ordinal: c.ordinal, chunk_id: c.chunk_id, plain_size: c.plain_size })),
  }));
}

export function computeVersionId(manifest: Omit<FileManifest, "version_id" | "format_digest">, formatDigest: string): string {
  return blake3Hex(canonicalBytes({ ...manifestIdentity(manifest), format_digest: formatDigest }));
}

export interface BuildManifestInput {
  readonly fileId: string;
  readonly contentBlake3: string;
  readonly size: number;
  readonly chunker?: ChunkerParams;
  readonly chunks: readonly { ordinal: number; chunkId: string; plainSize: number; storedSize: number }[];
  readonly contentType: string;
  readonly createdBy: string;
  readonly parentVersionIds?: readonly string[];
}

export function buildManifest(input: BuildManifestInput): FileManifest {
  const core = {
    format_version: MANIFEST_FORMAT_VERSION,
    file_id: input.fileId,
    parent_version_ids: [...(input.parentVersionIds ?? [])].sort(),
    size: input.size,
    content_blake3: input.contentBlake3,
    chunker: input.chunker ?? DEFAULT_CHUNKER,
    chunks: input.chunks.map((c) => ({
      ordinal: c.ordinal,
      chunk_id: c.chunkId,
      plain_size: c.plainSize,
      stored_size: c.storedSize,
    })),
    content_type: input.contentType,
    created_by: input.createdBy,
  } as const;
  const formatDigest = computeFormatDigest(core);
  const versionId = computeVersionId(core, formatDigest);
  const manifest: FileManifest = { ...core, version_id: versionId, format_digest: formatDigest };
  validateManifest(manifest);
  return manifest;
}

const KNOWN_KEYS = new Set([
  "format_version", "file_id", "version_id", "parent_version_ids", "size",
  "content_blake3", "chunker", "chunks", "content_type", "created_by", "format_digest",
]);

/**
 * Strict validation of an untrusted manifest.  Unknown fields are rejected
 * (not ignored) because they would otherwise change the canonical hash input
 * across implementations.
 */
export function validateManifest(value: unknown): FileManifest {
  const bad = (why: string): never => {
    throw new SvError("CORRUPT_METADATA", `invalid manifest: ${why}`);
  };
  if (typeof value !== "object" || value === null || Array.isArray(value)) bad("not an object");
  const v = value as Record<string, unknown>;
  for (const key of Object.keys(v)) if (!KNOWN_KEYS.has(key)) bad(`unknown field ${JSON.stringify(key)}`);
  if (v.format_version !== MANIFEST_FORMAT_VERSION) bad("unsupported format_version");
  if (typeof v.file_id !== "string" || !isFileId(v.file_id)) bad("bad file_id");
  if (typeof v.version_id !== "string" || !isVersionId(v.version_id)) bad("bad version_id");
  if (typeof v.created_by !== "string" || !isDeviceId(v.created_by)) bad("bad created_by");
  if (!Array.isArray(v.parent_version_ids)) bad("parent_version_ids must be an array");
  const parents = v.parent_version_ids as unknown[];
  if (parents.length > 64) bad("too many parent versions");
  for (const p of parents) if (typeof p !== "string" || !isVersionId(p)) bad("bad parent version id");
  const sortedParents = [...(parents as string[])].sort();
  if (sortedParents.some((p, i) => p !== parents[i])) bad("parent_version_ids must be sorted");
  if (new Set(sortedParents).size !== sortedParents.length) bad("duplicate parent version ids");
  if (typeof v.size !== "number" || !Number.isSafeInteger(v.size) || v.size < 0) bad("bad size");
  if (typeof v.content_blake3 !== "string" || !/^[0-9a-f]{64}$/.test(v.content_blake3)) bad("bad content_blake3");
  if (!isValidContentType(v.content_type)) bad("bad content_type");
  const chunker = validateChunkerParams(v.chunker);
  if (!Array.isArray(v.chunks)) bad("chunks must be an array");
  const chunks = v.chunks as unknown[];
  if (chunks.length > MAX_CHUNKS_PER_MANIFEST) bad("too many chunks");
  let total = 0;
  let previousOrdinal = -1;
  for (const raw of chunks) {
    if (typeof raw !== "object" || raw === null) bad("chunk entry is not an object");
    const c = raw as Record<string, unknown>;
    for (const key of Object.keys(c)) if (!["ordinal", "chunk_id", "plain_size", "stored_size"].includes(key)) bad(`unknown chunk field ${JSON.stringify(key)}`);
    if (typeof c.ordinal !== "number" || !Number.isSafeInteger(c.ordinal) || c.ordinal !== previousOrdinal + 1) bad("chunk ordinals must be contiguous from 0");
    if (typeof c.chunk_id !== "string" || !isChunkId(c.chunk_id)) bad("bad chunk_id");
    if (typeof c.plain_size !== "number" || !Number.isSafeInteger(c.plain_size) || c.plain_size < 0 || c.plain_size > chunker.max) bad("bad plain_size");
    if (typeof c.stored_size !== "number" || !Number.isSafeInteger(c.stored_size) || c.stored_size !== (c.plain_size as number) + 41) bad("bad stored_size");
    const plainSize = c.plain_size as number;
    total += plainSize;
    if (!Number.isSafeInteger(total)) bad("size overflow");
    previousOrdinal = c.ordinal as number;
  }
  const declaredSize = v.size as number;
  if (total !== declaredSize) bad(`chunk sizes sum to ${total} but size is ${declaredSize}`);
  if (declaredSize === 0 && chunks.length !== 0) bad("empty files must have no chunks");
  if (declaredSize > 0 && chunks.length === 0) bad("non-empty files must have chunks");
  if (chunks.length > 0) {
    for (let i = 0; i < chunks.length - 1; i++) {
      const c = chunks[i] as Record<string, unknown>;
      if ((c.plain_size as number) < chunker.min) bad("non-final chunk is smaller than the chunker minimum");
    }
  }
  if (typeof v.format_digest !== "string" || !/^[0-9a-f]{64}$/.test(v.format_digest)) bad("bad format_digest");
  const manifest = value as unknown as FileManifest;
  const recomputedFormat = computeFormatDigest(manifest);
  if (recomputedFormat !== manifest.format_digest) bad("format_digest does not match the manifest content");
  const recomputedVersion = computeVersionId(manifest, manifest.format_digest);
  if (recomputedVersion !== manifest.version_id) bad("version_id does not match the manifest content");
  if (canonicalJson(manifest as unknown as Record<string, unknown>).length > MAX_MANIFEST_BYTES) bad("manifest too large");
  return manifest;
}

export function manifestDigest(manifest: FileManifest): string {
  return blake3Hex(canonicalBytes(manifest as unknown as Record<string, unknown>));
}

/** Chunk ids referenced by a manifest, used by GC mark and verify. */
export function manifestChunkIds(manifest: FileManifest): string[] {
  return manifest.chunks.map((c) => c.chunk_id);
}
