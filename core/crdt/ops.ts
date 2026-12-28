// Operation model and signed envelope.  Operations are the only way metadata
// changes; every operation is idempotent, signed by its device and chained to
// the previous operation from the same device, so the relay cannot reorder or
// alter them undetected (task book §4.4, §6.4, §9.2).

import { canonicalBytes, canonicalJson } from "../../packages/protocol/canonical.ts";
import {
  SvError, base64UrlDecode, base64UrlEncode, bytesToHex, deviceIdFromPublicKey, formatOpId, hexToBytes,
  isChunkId, isDeviceId, isFileId, isVersionId, isVaultId, parseOpId,
} from "../protocol/ids-shim.ts";
import { blake3Bytes } from "../crypto/hash.ts";
import { opAad } from "../crypto/aead.ts";
import { MIME_RE, type ChunkerParams } from "../model/manifest.ts";
import { decodeHlc, encodeHlc, type Hlc } from "../model/hlc.ts";
import { formatPathForOp } from "./op-util.ts";

export const PROTOCOL_VERSION = 1;
export const MAX_NOTE_BYTES = 1024 * 1024;
export const MAX_TAG_LENGTH = 64;
export const MAX_CHUNKS_PER_OP = 1_000_000;

export interface ChunkDescriptor {
  readonly chunk_id: string;
  readonly plain_size: number;
}

export type VaultOp =
  | { kind: "file.create"; file_id: string; path: string; content_type: string }
  | {
      kind: "version.put";
      file_id: string;
      version_id: string;
      parent_ids: readonly string[];
      size: number;
      content_blake3: string;
      content_type: string;
      chunker: ChunkerParams;
      chunks: readonly ChunkDescriptor[];
    }
  | { kind: "path.register"; file_id: string; path: string }
  | { kind: "path.remove"; file_id: string; path: string }
  | { kind: "file.delete"; file_id: string; reason: string }
  | { kind: "file.restore"; file_id: string; path?: string }
  | { kind: "version.select"; file_id: string; version_id: string }
  | { kind: "tag.add"; file_id: string; tag: string }
  | { kind: "tag.remove"; file_id: string; tag: string; observed: readonly string[] }
  | { kind: "note.set"; file_id: string; text: string; prev: string | null }
  | { kind: "relation.add"; source_id: string; relation_type: string; target_id: string }
  | { kind: "relation.remove"; source_id: string; relation_type: string; target_id: string; observed: readonly string[] }
  | { kind: "conflict.resolve"; conflict_id: string; resolution: "keep_a" | "keep_b" | "keep_both"; rename?: { file_id: string; to_path: string } }
  | { kind: "device.add"; device_id: string; public_key: string; name: string }
  | { kind: "device.revoke"; device_id: string; reason: string }
  | { kind: "directory.create"; path: string }
  | { kind: "directory.remove"; path: string };

export type VaultOpKind = VaultOp["kind"];

export interface OpPayload {
  readonly kind: VaultOpKind;
  readonly hlc: string;
  readonly device: string;
  readonly data: Record<string, unknown>;
}

const OP_KINDS: ReadonlySet<string> = new Set<VaultOpKind>([
  "file.create", "version.put", "path.register", "path.remove", "file.delete", "file.restore", "version.select",
  "tag.add", "tag.remove", "note.set", "relation.add", "relation.remove", "conflict.resolve",
  "device.add", "device.revoke", "directory.create", "directory.remove",
]);

const RELATION_TYPE_RE = /^[a-z][a-z0-9_.-]{0,31}$/u;

function bad(why: string): never {
  throw new SvError("CORRUPT_METADATA", `invalid operation: ${why}`);
}

function requireString(value: unknown, name: string, maxLength = 4096): string {
  if (typeof value !== "string" || value.length === 0 || value.length > maxLength) bad(`${name} must be a non-empty string`);
  return value;
}

function requireFileId(value: unknown, name = "file_id"): string {
  if (typeof value !== "string" || !isFileId(value)) bad(`${name} is not a file id`);
  return value;
}

function requireContentType(value: unknown): string {
  const contentType = requireString(value, "content_type", 255);
  if (!MIME_RE.test(contentType)) bad("bad content type");
  return contentType;
}

function requireTag(value: unknown): string {
  const tag = requireString(value, "tag", MAX_TAG_LENGTH);
  if (/[\u0000-\u001f\u007f]/u.test(tag)) bad("tag contains control characters");
  return tag.normalize("NFC");
}

function requireChunks(value: unknown, size: number, chunker: ChunkerParams): ChunkDescriptor[] {
  if (!Array.isArray(value)) bad("chunks must be an array");
  if (value.length > MAX_CHUNKS_PER_OP) bad("too many chunks");
  const chunks: ChunkDescriptor[] = [];
  let total = 0;
  for (const raw of value as unknown[]) {
    if (typeof raw !== "object" || raw === null) bad("chunk descriptor is not an object");
    const c = raw as Record<string, unknown>;
    for (const key of Object.keys(c)) if (key !== "chunk_id" && key !== "plain_size") bad(`unknown chunk field ${key}`);
    if (typeof c.chunk_id !== "string" || !isChunkId(c.chunk_id)) bad("bad chunk id");
    if (typeof c.plain_size !== "number" || !Number.isSafeInteger(c.plain_size) || c.plain_size < 0 || c.plain_size > chunker.max) bad("bad chunk size");
    total += c.plain_size;
    if (!Number.isSafeInteger(total)) bad("chunk size overflow");
    chunks.push({ chunk_id: c.chunk_id, plain_size: c.plain_size });
  }
  if (total !== size) bad(`chunk sizes sum to ${total}, expected ${size}`);
  if (size === 0 && chunks.length > 0) bad("empty file must not reference chunks");
  if (size > 0 && chunks.length === 0) bad("non-empty file must reference chunks");
  for (let i = 0; i < chunks.length - 1; i++) if (chunks[i]!.plain_size < chunker.min) bad("non-final chunk below minimum");
  return chunks;
}

function requireChunker(value: unknown): ChunkerParams {
  if (typeof value !== "object" || value === null) bad("chunker must be an object");
  const v = value as Record<string, unknown>;
  for (const key of Object.keys(v)) if (!["algorithm", "min", "avg", "max"].includes(key)) bad(`unknown chunker field ${key}`);
  if (v.algorithm !== "fastcdc") bad("unsupported chunker");
  const { min, avg, max } = v;
  if (!Number.isSafeInteger(min) || !Number.isSafeInteger(avg) || !Number.isSafeInteger(max)) bad("chunker sizes must be integers");
  const m = min as number, a = avg as number, x = max as number;
  if (m < 1024 || a < 2 * m || x < 2 * a || x > 64 * 1024 * 1024) bad("chunker parameters out of bounds");
  return { algorithm: "fastcdc", min: m, avg: a, max: x };
}

/** Validates untrusted operation data and returns a typed operation. */
export function validateOpData(kind: string, data: unknown): VaultOp {
  if (typeof kind !== "string" || !OP_KINDS.has(kind)) bad(`unknown operation kind ${JSON.stringify(kind)}`);
  const opKind = kind as VaultOpKind;
  if (typeof data !== "object" || data === null || Array.isArray(data)) bad("data must be an object");
  const d = data as Record<string, unknown>;
  const closed = (allowed: readonly string[]): void => {
    for (const key of Object.keys(d)) if (!allowed.includes(key)) bad(`unknown field ${JSON.stringify(key)} for ${kind}`);
  };
  switch (kind as VaultOpKind) {
    case "file.create": {
      closed(["file_id", "path", "content_type"]);
      const contentType = requireContentType(d.content_type);
      return { kind: opKind as "file.create", file_id: requireFileId(d.file_id), path: formatPathForOp(d.path), content_type: contentType };
    }
    case "version.put": {
      closed(["file_id", "version_id", "parent_ids", "size", "content_blake3", "content_type", "chunker", "chunks"]);
      if (typeof d.version_id !== "string" || !isVersionId(d.version_id)) bad("bad version id");
      if (!Array.isArray(d.parent_ids)) bad("parent_ids must be an array");
      const parents = (d.parent_ids as unknown[]).map((p) => (typeof p === "string" && isVersionId(p) ? p : bad("bad parent id")));
      if (parents.length > 64) bad("too many parents");
      if (new Set(parents).size !== parents.length) bad("duplicate parent ids");
      if (typeof d.size !== "number" || !Number.isSafeInteger(d.size) || d.size < 0) bad("bad size");
      if (typeof d.content_blake3 !== "string" || !/^[0-9a-f]{64}$/u.test(d.content_blake3)) bad("bad content hash");
      const chunker = requireChunker(d.chunker);
      const contentType = requireContentType(d.content_type);
      const chunks = requireChunks(d.chunks, d.size, chunker);
      return {
        kind: "version.put",
        file_id: requireFileId(d.file_id),
        version_id: d.version_id,
        parent_ids: [...parents].sort(),
        size: d.size,
        content_blake3: d.content_blake3,
        content_type: contentType,
        chunker,
        chunks,
      };
    }
    case "path.register":
    case "path.remove": {
      closed(["file_id", "path"]);
      return { kind: opKind as "path.register" | "path.remove", file_id: requireFileId(d.file_id), path: formatPathForOp(d.path) };
    }
    case "file.delete": {
      closed(["file_id", "reason"]);
      return { kind: "file.delete", file_id: requireFileId(d.file_id), reason: requireString(d.reason, "reason", 200) };
    }
    case "file.restore": {
      closed(["file_id", "path"]);
      return {
        kind: "file.restore",
        file_id: requireFileId(d.file_id),
        ...(d.path === undefined ? {} : { path: formatPathForOp(d.path) }),
      };
    }
    case "version.select": {
      closed(["file_id", "version_id"]);
      if (typeof d.version_id !== "string" || !isVersionId(d.version_id)) bad("bad version id");
      return { kind: "version.select", file_id: requireFileId(d.file_id), version_id: d.version_id };
    }
    case "tag.add": {
      closed(["file_id", "tag"]);
      return { kind: "tag.add", file_id: requireFileId(d.file_id), tag: requireTag(d.tag) };
    }
    case "tag.remove": {
      closed(["file_id", "tag", "observed"]);
      if (!Array.isArray(d.observed) || d.observed.length > 10_000) bad("observed must be an array");
      const observed = (d.observed as unknown[]).map((o) => (typeof o === "string" && /^op_dev_[0-9a-f]{32}:[1-9][0-9]{0,15}$/u.test(o) ? o : bad("bad observed op id")));
      return { kind: "tag.remove", file_id: requireFileId(d.file_id), tag: requireTag(d.tag), observed };
    }
    case "note.set": {
      closed(["file_id", "text", "prev"]);
      if (typeof d.text !== "string") bad("note text must be a string");
      if (new TextEncoder().encode(d.text).length > MAX_NOTE_BYTES) bad("note is too large");
      if (d.prev !== null && typeof d.prev !== "string") bad("prev must be an op id or null");
      return { kind: "note.set", file_id: requireFileId(d.file_id), text: d.text.normalize("NFC"), prev: d.prev === null ? null : String(d.prev) };
    }
    case "relation.add":
    case "relation.remove": {
      const remove = kind === "relation.remove";
      closed(remove ? ["source_id", "relation_type", "target_id", "observed"] : ["source_id", "relation_type", "target_id"]);
      const relationType = requireString(d.relation_type, "relation_type", 32);
      if (!RELATION_TYPE_RE.test(relationType)) bad("bad relation type");
      if (!remove) {
        return {
          kind: "relation.add",
          source_id: requireFileId(d.source_id, "source_id"),
          relation_type: relationType,
          target_id: requireFileId(d.target_id, "target_id"),
        };
      }
      if (!Array.isArray(d.observed) || d.observed.length > 10_000) bad("observed must be an array");
      const observed = (d.observed as unknown[]).map((o) => (typeof o === "string" && /^op_dev_[0-9a-f]{32}:[1-9][0-9]{0,15}$/u.test(o) ? o : bad("bad observed op id")));
      return {
        kind: "relation.remove",
        source_id: requireFileId(d.source_id, "source_id"),
        relation_type: relationType,
        target_id: requireFileId(d.target_id, "target_id"),
        observed,
      };
    }
    case "conflict.resolve": {
      closed(["conflict_id", "resolution", "rename"]);
      const resolution = d.resolution;
      if (resolution !== "keep_a" && resolution !== "keep_b" && resolution !== "keep_both") bad("bad resolution");
      let rename: { file_id: string; to_path: string } | undefined;
      if (d.rename !== undefined) {
        if (typeof d.rename !== "object" || d.rename === null) bad("bad rename");
        const r = d.rename as Record<string, unknown>;
        for (const key of Object.keys(r)) if (key !== "file_id" && key !== "to_path") bad(`unknown rename field ${key}`);
        rename = { file_id: requireFileId(r.file_id, "rename.file_id"), to_path: formatPathForOp(r.to_path) };
      }
      return { kind: "conflict.resolve", conflict_id: requireString(d.conflict_id, "conflict_id", 128), resolution, ...(rename ? { rename } : {}) };
    }
    case "device.add": {
      closed(["device_id", "public_key", "name"]);
      if (typeof d.device_id !== "string" || !isDeviceId(d.device_id)) bad("bad device id");
      if (typeof d.public_key !== "string" || d.public_key.length === 0) bad("bad public key");
      let publicKey: Uint8Array;
      try {
        publicKey = base64UrlDecode(d.public_key);
      } catch {
        bad("bad public key encoding");
      }
      if (publicKey.length !== 32) bad("public key must be 32 bytes");
      if (deviceIdFromPublicKey(publicKey, blake3Bytes) !== d.device_id) bad("device id does not match public key");
      return { kind: "device.add", device_id: d.device_id, public_key: d.public_key, name: requireString(d.name, "name", 128) };
    }
    case "device.revoke": {
      closed(["device_id", "reason"]);
      if (typeof d.device_id !== "string" || !isDeviceId(d.device_id)) bad("bad device id");
      return { kind: "device.revoke", device_id: d.device_id, reason: requireString(d.reason, "reason", 200) };
    }
    case "directory.create":
    case "directory.remove": {
      closed(["path"]);
      return { kind: opKind as "directory.create" | "directory.remove", path: formatPathForOp(d.path) };
    }
    default:
      bad("unreachable");
  }
}

export function validateOpPayload(value: unknown): { op: VaultOp; hlc: Hlc; device: string } {
  if (typeof value !== "object" || value === null || Array.isArray(value)) bad("payload must be an object");
  const v = value as Record<string, unknown>;
  for (const key of Object.keys(v)) if (!["format_version", "kind", "hlc", "device", "data"].includes(key)) bad(`unknown payload field ${key}`);
  if (v.format_version !== PROTOCOL_VERSION) throw new SvError("UNSUPPORTED_OPERATION", "unsupported operation payload version");
  if (typeof v.device !== "string" || !isDeviceId(v.device)) bad("bad device");
  if (typeof v.hlc !== "string") bad("bad hlc");
  const hlc = decodeHlc(v.hlc);
  if (hlc.device !== v.device) bad("hlc device does not match payload device");
  const op = validateOpData(String(v.kind), v.data);
  return { op, hlc, device: v.device };
}

export function opPayload(op: VaultOp, hlc: Hlc, device: string): OpPayload {
  const { kind, ...data } = op;
  return { kind, hlc: encodeHlc(hlc), device, data: data as Record<string, unknown> };
}

export interface OpEnvelope {
  readonly protocol: 1;
  readonly vault_id: string;
  readonly device_id: string;
  readonly seq: number;
  readonly op_id: string;
  readonly prev: string | null;
  readonly nonce: string;
  readonly payload: string;
  readonly payload_blake3: string;
  readonly sig: string;
}

export interface OpSigningInput {
  readonly protocol: 1;
  readonly vault_id: string;
  readonly device_id: string;
  readonly seq: number;
  readonly op_id: string;
  readonly prev: string | null;
  readonly nonce: string;
  readonly payload_blake3: string;
}

export function signingInput(envelope: OpSigningInput): Uint8Array {
  return canonicalBytes({ ...envelope });
}

export interface CreateEnvelopeOptions {
  readonly vaultId: string;
  readonly deviceId: string;
  readonly seq: number;
  readonly prev: string | null;
  readonly opKey: Uint8Array;
  readonly privateKey: Uint8Array;
  readonly sign: (message: Uint8Array, privateKey: Uint8Array) => Uint8Array;
  readonly encrypt: (key: Uint8Array, plaintext: Uint8Array, aad: Uint8Array) => Uint8Array;
}

export function createEnvelope(payload: OpPayload, options: CreateEnvelopeOptions): { envelope: OpEnvelope; envelopeHash: string } {
  const opId = formatOpId(options.deviceId, options.seq);
  if (options.prev !== null && !/^[0-9a-f]{64}$/u.test(options.prev)) throw new Error("invalid previous envelope hash");
  const plaintext = canonicalBytes({ format_version: PROTOCOL_VERSION, ...payload });
  const aad = opAad(options.vaultId, options.deviceId, options.seq, opId);
  const sealed = options.encrypt(options.opKey, plaintext, aad);
  const nonce = sealed.subarray(1, 25);
  const ciphertext = sealed.subarray(25);
  const payloadBlake3 = bytesToHex(blake3Bytes(ciphertext));
  const input: OpSigningInput = {
    protocol: PROTOCOL_VERSION,
    vault_id: options.vaultId,
    device_id: options.deviceId,
    seq: options.seq,
    op_id: opId,
    prev: options.prev,
    nonce: bytesToHex(nonce),
    payload_blake3: payloadBlake3,
  };
  const signature = options.sign(signingInput(input), options.privateKey);
  const envelope: OpEnvelope = {
    ...input,
    payload: base64UrlEncode(ciphertext),
    sig: base64UrlEncode(signature),
  };
  return { envelope, envelopeHash: envelopeDigest(envelope) };
}

export function envelopeDigest(envelope: OpEnvelope): string {
  return bytesToHex(blake3Bytes(canonicalBytes(envelope as unknown as Record<string, unknown>)));
}

export function validateEnvelope(value: unknown): OpEnvelope {
  if (typeof value !== "object" || value === null || Array.isArray(value)) bad("envelope must be an object");
  const v = value as Record<string, unknown>;
  const allowed = ["protocol", "vault_id", "device_id", "seq", "op_id", "prev", "nonce", "payload", "payload_blake3", "sig"];
  for (const key of Object.keys(v)) if (!allowed.includes(key)) bad(`unknown envelope field ${key}`);
  if (v.protocol !== PROTOCOL_VERSION) throw new SvError("UNSUPPORTED_OPERATION", "unsupported operation protocol version");
  if (typeof v.vault_id !== "string" || !isVaultId(v.vault_id)) bad("bad vault id");
  if (typeof v.device_id !== "string" || !isDeviceId(v.device_id)) bad("bad device id");
  if (typeof v.seq !== "number" || !Number.isSafeInteger(v.seq) || v.seq < 1) bad("bad sequence");
  if (typeof v.op_id !== "string") bad("bad op id");
  let parsed: { deviceId: string; seq: number };
  try {
    parsed = parseOpId(v.op_id);
  } catch {
    bad("bad op id");
  }
  if (parsed.deviceId !== v.device_id || parsed.seq !== v.seq) bad("op id does not match device/sequence");
  if (v.prev !== null && (typeof v.prev !== "string" || !/^[0-9a-f]{64}$/u.test(v.prev))) bad("bad prev hash");
  if (typeof v.nonce !== "string" || !/^[0-9a-f]{48}$/u.test(v.nonce)) bad("bad nonce");
  if (typeof v.payload !== "string") bad("bad payload");
  try {
    base64UrlDecode(v.payload);
  } catch {
    bad("bad payload encoding");
  }
  if (typeof v.payload_blake3 !== "string" || !/^[0-9a-f]{64}$/u.test(v.payload_blake3)) bad("bad payload hash");
  if (typeof v.sig !== "string") bad("bad signature");
  try {
    base64UrlDecode(v.sig);
  } catch {
    bad("bad signature encoding");
  }
  return value as unknown as OpEnvelope;
}

export interface OpenEnvelopeOptions {
  readonly vaultId: string;
  readonly opKey: Uint8Array;
  readonly publicKeyFor: (deviceId: string) => Uint8Array | null;
  readonly verify: (signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array) => boolean;
  readonly decrypt: (key: Uint8Array, bytes: Uint8Array, aad: Uint8Array) => Uint8Array;
}

/** Verifies signature and payload hash, then decrypts and validates the op. */
export function openEnvelope(envelope: OpEnvelope, options: OpenEnvelopeOptions): { op: VaultOp; payload: OpPayload; hlc: Hlc } {
  validateEnvelope(envelope);
  if (envelope.vault_id !== options.vaultId) {
    throw new SvError("PERMISSION_DENIED", "operation belongs to a different vault");
  }
  const ciphertext = base64UrlDecode(envelope.payload);
  if (bytesToHex(blake3Bytes(ciphertext)) !== envelope.payload_blake3) {
    throw new SvError("HASH_MISMATCH", "operation payload hash does not match the envelope", { details: { op_id: envelope.op_id } });
  }
  const publicKey = options.publicKeyFor(envelope.device_id);
  if (!publicKey) throw new SvError("DEPENDENCY_MISSING", `unknown device ${envelope.device_id} for operation ${envelope.op_id}`);
  const signature = base64UrlDecode(envelope.sig);
  const input: OpSigningInput = {
    protocol: envelope.protocol,
    vault_id: envelope.vault_id,
    device_id: envelope.device_id,
    seq: envelope.seq,
    op_id: envelope.op_id,
    prev: envelope.prev,
    nonce: envelope.nonce,
    payload_blake3: envelope.payload_blake3,
  };
  if (!options.verify(signature, signingInput(input), publicKey)) {
    throw new SvError("PERMISSION_DENIED", "operation signature is invalid", { details: { op_id: envelope.op_id } });
  }
  const nonce = hexToBytes(envelope.nonce);
  const sealed = new Uint8Array(1 + nonce.length + ciphertext.length);
  sealed[0] = 1;
  sealed.set(nonce, 1);
  sealed.set(ciphertext, 1 + nonce.length);
  const aad = opAad(options.vaultId, envelope.device_id, envelope.seq, envelope.op_id);
  const plaintext = options.decrypt(options.opKey, sealed, aad);
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext));
  } catch (cause) {
    throw new SvError("CORRUPT_METADATA", "operation payload is not valid UTF-8 JSON", { cause });
  }
  if (typeof parsed !== "object" || parsed === null) bad("payload is not an object");
  const payload = parsed as Record<string, unknown>;
  if (payload.format_version !== PROTOCOL_VERSION) throw new SvError("UNSUPPORTED_OPERATION", "unsupported operation payload version");
  const validated = validateOpPayload(payload);
  return { op: validated.op, payload: payload as unknown as OpPayload, hlc: validated.hlc };
}

export function canonicalOpPayload(payload: OpPayload): string {
  return canonicalJson({ format_version: PROTOCOL_VERSION, ...payload });
}

export { formatPathForOp };
