// Read-only projection of the signed operation log.  The browser has no SQLite,
// so the Web client rebuilds a materialized view from operations with the same
// semantics the SQL apply engine uses.  It never writes: Web P0 is read-only.
//
// Consistency with the SQL engine is enforced by tests/unit/projection.test.ts,
// which compares this projection against a real vault after random operations.

import { deviceIdFromPublicKey, isDeviceId } from "../../packages/protocol/ids.ts";
import { isSvError, SvError } from "../../packages/protocol/errors.ts";
import { decryptObject } from "../crypto/aead.ts";
import { verify } from "../crypto/device.ts";
import { blake3Bytes } from "../crypto/hash.ts";
import { conflictPath, pathKey } from "../model/path.ts";
import { openEnvelope, type OpEnvelope, type VaultOp } from "./ops.ts";
import { conflictId } from "./conflicts.ts";

export interface ProjectedVersion {
  readonly versionId: string;
  readonly fileId: string;
  readonly parents: readonly string[];
  readonly size: number;
  readonly contentBlake3: string;
  readonly contentType: string;
  readonly chunks: readonly { chunkId: string; plainSize: number; storedSize: number }[];
  readonly hlc: string;
  readonly device: string;
  readonly opId: string;
}

interface PathRegistration {
  readonly path: string;
  readonly hlc: string;
  readonly opId: string;
  readonly device: string;
}

interface ProjectedFile {
  readonly fileId: string;
  readonly versions: Map<string, ProjectedVersion>;
  readonly regs: Map<string, Map<string, PathRegistration>>;
  readonly removes: Map<string, Map<string, string>>;
  readonly tagAdds: Map<string, Map<string, string>>;
  readonly tagRemoves: Map<string, Set<string>>;
  note: { text: string; opId: string; hlc: string } | null;
  deleted: boolean;
  selection: string | null;
}

export interface ProjectedEntry {
  readonly fileId: string;
  readonly versionId: string | null;
  readonly path: string | null;
  readonly size: number;
  readonly contentType: string;
  readonly contentBlake3: string;
  readonly tags: readonly string[];
  readonly deleted: boolean;
  readonly hasConflict: boolean;
  readonly versionCount: number;
}

export interface ProjectionStats {
  readonly ops: number;
  readonly deferred: number;
  readonly files: number;
  readonly devices: number;
}

export class Projection {
  private readonly vaultId: string;
  private readonly keys = new Map<string, Uint8Array>();
  private readonly revoked = new Set<string>();
  private readonly files = new Map<string, ProjectedFile>();
  private readonly versionFiles = new Map<string, string>();
  private readonly appliedOps = new Set<string>();
  private readonly lastSeq = new Map<string, number>();
  private readonly rejectedSeqs = new Map<string, Set<number>>();
  private readonly pending: OpEnvelope[] = [];
  private readonly conflicts = new Map<string, { kind: string; fileId: string; a: string; b: string }>();
  private readonly noteConflicts = new Map<string, { id: string; kind: string; fileId: string; a: string; b: string }>();
  private readonly rejected = new Map<string, { opId: string; code: string; message: string }>();
  private readonly opKey: Uint8Array;
  readonly ready: boolean;

  constructor(init: { vaultId: string; opKey: Uint8Array; trustedDevices?: readonly { deviceId: string; publicKey: Uint8Array }[] }) {
    if (init.opKey.length !== 32) throw new Error("op key must be 32 bytes");
    this.vaultId = init.vaultId;
    this.opKey = init.opKey;
    for (const device of init.trustedDevices ?? []) this.keys.set(device.deviceId, device.publicKey);
    this.ready = true;
  }

  get deferredCount(): number {
    return this.pending.length;
  }

  get rejectedCount(): number {
    return this.rejected.size;
  }

  rejectedList(): { opId: string; code: string; message: string }[] {
    return [...this.rejected.values()];
  }

  stats(): ProjectionStats {
    return { ops: this.appliedOps.size, deferred: this.pending.length, files: this.files.size, devices: this.keys.size };
  }

  /** Applies every operation currently pending that has become applicable. */
  private drain(): void {
    let progressed = true;
    while (progressed) {
      progressed = false;
      for (let i = 0; i < this.pending.length; i++) {
        const envelope = this.pending[i]!;
        let applied = false;
        try {
          applied = this.tryApply(envelope);
        } catch (error) {
          this.reject(envelope, error);
          this.pending.splice(i, 1);
          progressed = true;
          break;
        }
        if (applied) {
          this.pending.splice(i, 1);
          progressed = true;
          break;
        }
      }
    }
  }

  applyEnvelope(envelope: OpEnvelope): "applied" | "deferred" | "duplicate" | "rejected" {
    try {
      if (this.appliedOps.has(envelope.op_id)) return "duplicate";
      if (this.tryApply(envelope)) {
        this.drain();
        return "applied";
      }
      this.pending.push(envelope);
      return "deferred";
    } catch (error) {
      this.reject(envelope, error);
      this.drain();
      return "rejected";
    }
  }

  private reject(envelope: OpEnvelope, error: unknown): void {
    const sv = isSvError(error) ? error : new SvError("CORRUPT_METADATA", error instanceof Error ? error.message : String(error));
    const opId = typeof envelope?.op_id === "string" && envelope.op_id.length > 0 ? envelope.op_id : `unknown:${this.rejected.size}`;
    this.rejected.set(opId, { opId, code: sv.code, message: sv.message });
    if (typeof envelope?.device_id === "string" && typeof envelope?.seq === "number" && Number.isSafeInteger(envelope.seq) && envelope.seq > 0) {
      let set = this.rejectedSeqs.get(envelope.device_id);
      if (!set) {
        set = new Set();
        this.rejectedSeqs.set(envelope.device_id, set);
      }
      set.add(envelope.seq);
    }
  }

  private file(fileId: string): ProjectedFile {
    let entry = this.files.get(fileId);
    if (!entry) {
      entry = {
        fileId,
        versions: new Map(),
        regs: new Map(),
        removes: new Map(),
        tagAdds: new Map(),
        tagRemoves: new Map(),
        note: null,
        deleted: false,
        selection: null,
      };
      this.files.set(fileId, entry);
    }
    return entry;
  }

  private tryApply(envelope: OpEnvelope): boolean {
    if (this.appliedOps.has(envelope.op_id)) return true;
    if (this.revoked.has(envelope.device_id)) {
      throw new SvError("DEVICE_REVOKED", `device ${envelope.device_id} has been revoked`);
    }
    const lastSeq = this.lastSeq.get(envelope.device_id) ?? 0;
    if (envelope.seq > lastSeq + 1) {
      const rejected = this.rejectedSeqs.get(envelope.device_id);
      let missing = false;
      for (let seq = lastSeq + 1; seq < envelope.seq; seq++) {
        if (!rejected?.has(seq)) {
          missing = true;
          break;
        }
      }
      if (missing) return false;
    }
    let opened: { op: VaultOp; payload: unknown; hlc: import("../model/hlc.ts").Hlc };
    try {
      opened = openEnvelope(envelope, {
        vaultId: this.vaultId,
        opKey: this.opKey,
        publicKeyFor: (deviceId) => this.keys.get(deviceId) ?? null,
        verify,
        decrypt: (key, bytes, aad) => decryptObject(key, bytes, aad),
      });
    } catch (error) {
      if (isSvError(error) && error.code === "DEPENDENCY_MISSING") return false;
      throw error;
    }
    try {
      this.applyOp(opened.op, envelope, encodeHlcFromPayload(opened.hlc));
    } catch (error) {
      if (isSvError(error) && error.code === "DEPENDENCY_MISSING") return false;
      throw error;
    }
    this.appliedOps.add(envelope.op_id);
    this.lastSeq.set(envelope.device_id, Math.max(lastSeq, envelope.seq));
    return true;
  }

  private requireFile(fileId: string): ProjectedFile {
    const file = this.files.get(fileId);
    if (!file) throw new SvError("DEPENDENCY_MISSING", `operation depends on a file record that has not arrived yet`);
    return file;
  }

  private applyOp(op: VaultOp, envelope: OpEnvelope, hlc: string): void {
    switch (op.kind) {
      case "file.create": {
        this.file(op.file_id);
        this.register(op.file_id, op.path, hlc, envelope.op_id, envelope.device_id);
        return;
      }
      case "version.put": {
        const file = this.requireFile(op.file_id);
        for (const parent of op.parent_ids) {
          if (parent === op.version_id) throw new SvError("CORRUPT_METADATA", "a version cannot be its own parent");
          const owner = this.versionFiles.get(parent);
          if (owner === undefined) throw new SvError("DEPENDENCY_MISSING", `version parent ${parent} is missing`);
          if (owner !== op.file_id) throw new SvError("CORRUPT_METADATA", "parent version belongs to another file");
        }
        file.versions.set(op.version_id, {
          versionId: op.version_id,
          fileId: op.file_id,
          parents: op.parent_ids,
          size: op.size,
          contentBlake3: op.content_blake3,
          contentType: op.content_type,
          chunks: op.chunks.map((chunk) => ({ chunkId: chunk.chunk_id, plainSize: chunk.plain_size, storedSize: chunk.plain_size + 41 })),
          hlc,
          device: envelope.device_id,
          opId: envelope.op_id,
        });
        this.versionFiles.set(op.version_id, op.file_id);
        return;
      }
      case "path.register": {
        this.requireFile(op.file_id);
        this.register(op.file_id, op.path, hlc, envelope.op_id, envelope.device_id);
        return;
      }
      case "path.remove": {
        const file = this.requireFile(op.file_id);
        const key = pathKey(op.path);
        const bucket = file.removes.get(key) ?? new Map<string, string>();
        bucket.set(op.file_id, hlc);
        file.removes.set(key, bucket);
        return;
      }
      case "file.delete": {
        this.requireFile(op.file_id).deleted = true;
        return;
      }
      case "file.restore": {
        this.requireFile(op.file_id).deleted = false;
        if (op.path !== undefined) this.register(op.file_id, op.path, hlc, `${envelope.op_id}#restore`, envelope.device_id);
        return;
      }
      case "version.select": {
        const file = this.requireFile(op.file_id);
        if (!file.versions.has(op.version_id)) {
          const owner = this.versionFiles.get(op.version_id);
          if (owner !== undefined && owner !== op.file_id) {
            throw new SvError("CORRUPT_METADATA", "cannot select a version that belongs to another file");
          }
          throw new SvError("DEPENDENCY_MISSING", "selection refers to a version that has not arrived yet");
        }
        file.selection = op.version_id;
        return;
      }
      case "tag.add": {
        const file = this.requireFile(op.file_id);
        const bucket = file.tagAdds.get(op.tag) ?? new Map<string, string>();
        bucket.set(envelope.op_id, hlc);
        file.tagAdds.set(op.tag, bucket);
        return;
      }
      case "tag.remove": {
        const file = this.requireFile(op.file_id);
        const bucket = file.tagRemoves.get(op.tag) ?? new Set<string>();
        for (const observed of op.observed) bucket.add(observed);
        file.tagRemoves.set(op.tag, bucket);
        return;
      }
      case "note.set": {
        const file = this.requireFile(op.file_id);
        const current = file.note;
        if (current && op.prev !== current.opId) {
          const pair = [current.opId, envelope.op_id].sort();
          const a = pair[0]!;
          const b = pair[1]!;
          const id = conflictId("note", [op.file_id, a, b]);
          this.noteConflicts.set(id, { id, kind: "note", fileId: op.file_id, a, b });
        }
        if (!current || hlc > current.hlc) {
          file.note = { text: op.text, opId: envelope.op_id, hlc };
        }
        return;
      }
      case "relation.add":
      case "relation.remove": {
        this.requireFile(op.source_id);
        this.requireFile(op.target_id);
        return;
      }
      case "conflict.resolve": {
        this.conflicts.set(op.conflict_id, { kind: "resolved", fileId: op.rename?.file_id ?? "", a: "", b: "" });
        this.noteConflicts.delete(op.conflict_id);
        if (op.rename) {
          this.requireFile(op.rename.file_id);
          this.register(op.rename.file_id, op.rename.to_path, hlc, `${envelope.op_id}#rename`, envelope.device_id);
        }
        return;
      }
      case "device.add": {
        if (this.revoked.has(op.device_id)) return;
        if (this.keys.has(op.device_id)) return;
        if (!isDeviceId(op.device_id)) return;
        const publicKey = base64urlToBytes(op.public_key);
        if (publicKey.length === 32 && deviceIdFromPublicKey(publicKey, blake3Bytes) === op.device_id) {
          this.keys.set(op.device_id, publicKey);
        }
        return;
      }
      case "device.revoke": {
        if (op.device_id === envelope.device_id) {
          throw new SvError("PERMISSION_DENIED", "a device cannot revoke itself through an operation");
        }
        this.keys.delete(op.device_id);
        this.revoked.add(op.device_id);
        return;
      }
      case "directory.create":
      case "directory.remove":
        return;
    }
  }

  private register(fileId: string, path: string, hlc: string, opId: string, device: string): void {
    const key = pathKey(path);
    const file = this.file(fileId);
    const bucket = file.regs.get(key) ?? new Map<string, PathRegistration>();
    const existing = bucket.get(fileId);
    if (!existing || compareHlcStrings(hlc, existing.hlc) > 0) bucket.set(fileId, { path, hlc, opId, device });
    file.regs.set(key, bucket);
  }

  activeRegistrations(key: string): { fileId: string; path: string; hlc: string; opId: string }[] {
    const out: { fileId: string; path: string; hlc: string; opId: string }[] = [];
    for (const [fileId, file] of this.files) {
      const registration = file.regs.get(key)?.get(fileId);
      if (!registration) continue;
      const removed = file.removes.get(key)?.get(fileId);
      if (removed !== undefined && compareHlcStrings(removed, registration.hlc) >= 0) continue;
      out.push({ fileId, ...registration });
    }
    return out.sort((a, b) => compareHlcStrings(b.hlc, a.hlc) || (a.opId < b.opId ? -1 : a.opId > b.opId ? 1 : 0));
  }

  heads(fileId: string): string[] {
    const file = this.files.get(fileId);
    if (!file) return [];
    const parents = new Set<string>();
    for (const version of file.versions.values()) for (const parent of version.parents) parents.add(parent);
    return [...file.versions.keys()].filter((id) => !parents.has(id));
  }

  isAncestor(fileId: string, ancestor: string, descendant: string): boolean {
    if (ancestor === descendant) return true;
    const file = this.files.get(fileId);
    if (!file) return false;
    const stack = [descendant];
    const seen = new Set<string>();
    while (stack.length > 0) {
      const current = stack.pop()!;
      if (seen.has(current)) continue;
      seen.add(current);
      const version = file.versions.get(current);
      if (!version) continue;
      for (const parent of version.parents) {
        if (parent === ancestor) return true;
        stack.push(parent);
      }
    }
    return false;
  }

  visibleVersionId(fileId: string): string | null {
    const file = this.files.get(fileId);
    if (!file) return null;
    if (file.selection && file.versions.has(file.selection)) return file.selection;
    const heads = this.heads(fileId);
    if (heads.length === 0) return null;
    heads.sort((a, b) => compareHlcStrings(file.versions.get(b)!.hlc, file.versions.get(a)!.hlc) || (a < b ? 1 : a > b ? -1 : 0));
    return heads[0]!;
  }

  tagsOf(fileId: string): string[] {
    const file = this.files.get(fileId);
    if (!file) return [];
    const out: string[] = [];
    for (const [tag, adds] of file.tagAdds) {
      const removed = file.tagRemoves.get(tag) ?? new Set<string>();
      if ([...adds.keys()].some((opId) => !removed.has(opId))) out.push(tag);
    }
    return out.sort();
  }

  displayPath(fileId: string): string | null {
    const file = this.files.get(fileId);
    if (!file) return null;
    let chosen: { path: string; isWinner: boolean; device: string } | null = null;
    for (const key of file.regs.keys()) {
      const registration = file.regs.get(key)?.get(fileId);
      if (!registration) continue;
      const removed = file.removes.get(key)?.get(fileId);
      if (removed !== undefined && compareHlcStrings(removed, registration.hlc) >= 0) continue;
      const winner = this.activeRegistrations(key)[0];
      const isWinner = winner?.fileId === fileId;
      if (!chosen || (isWinner && !chosen.isWinner)) chosen = { path: registration.path, isWinner, device: registration.device };
    }
    if (!chosen) return null;
    return chosen.isWinner ? chosen.path : conflictPath(chosen.path, chosen.device);
  }

  conflictsList(): { id: string; kind: string; fileId: string; a: string; b: string }[] {
    const out: { id: string; kind: string; fileId: string; a: string; b: string }[] = [];
    for (const conflict of this.noteConflicts.values()) {
      const file = this.files.get(conflict.fileId);
      if (file?.deleted) continue;
      out.push({ ...conflict });
    }
    for (const [fileId, file] of this.files) {
      if (file.deleted) continue;
      const heads = this.heads(fileId).filter((id) => id !== file.selection);
      for (let i = 0; i < heads.length; i++) {
        for (let j = i + 1; j < heads.length; j++) {
          const a = heads[i]!;
          const b = heads[j]!;
          if (this.isAncestor(fileId, a, b) || this.isAncestor(fileId, b, a)) continue;
          const id = conflictId("content", [fileId, a, b]);
          if (this.conflicts.has(id)) continue;
          out.push({ id, kind: "content", fileId, a, b });
        }
      }
    }
    return out;
  }

  entry(fileId: string): ProjectedEntry | null {
    const file = this.files.get(fileId);
    if (!file) return null;
    const versionId = this.visibleVersionId(fileId);
    const version = versionId ? file.versions.get(versionId) : undefined;
    return {
      fileId,
      versionId,
      path: this.displayPath(fileId),
      size: version?.size ?? 0,
      contentType: version?.contentType ?? "application/octet-stream",
      contentBlake3: version?.contentBlake3 ?? "",
      tags: this.tagsOf(fileId),
      deleted: file.deleted,
      hasConflict: this.hasConflict(fileId),
      versionCount: file.versions.size,
    };
  }

  hasConflict(fileId: string): boolean {
    const file = this.files.get(fileId);
    if (!file) return false;
    for (const conflict of this.noteConflicts.values()) if (conflict.fileId === fileId) return true;
    const heads = this.heads(fileId).filter((id) => id !== file.selection);
    if (heads.length < 2) return false;
    for (let i = 0; i < heads.length; i++) {
      for (let j = i + 1; j < heads.length; j++) {
        if (!this.isAncestor(fileId, heads[i]!, heads[j]!) && !this.isAncestor(fileId, heads[j]!, heads[i]!)) return true;
      }
    }
    return false;
  }

  listEntries(options: { includeDeleted?: boolean } = {}): ProjectedEntry[] {
    const entries: ProjectedEntry[] = [];
    for (const fileId of this.files.keys()) {
      const entry = this.entry(fileId);
      if (!entry) continue;
      if (!options.includeDeleted && entry.deleted) continue;
      if (entry.path === null && entry.versionId === null) continue;
      entries.push(entry);
    }
    return entries.sort((a, b) => (a.path ?? a.fileId).localeCompare(b.path ?? b.fileId));
  }

  version(fileId: string, versionId: string): ProjectedVersion | null {
    return this.files.get(fileId)?.versions.get(versionId) ?? null;
  }

  versions(fileId: string): ProjectedVersion[] {
    const file = this.files.get(fileId);
    if (!file) return [];
    return [...file.versions.values()].sort((a, b) => compareHlcStrings(b.hlc, a.hlc));
  }

  search(text: string): ProjectedEntry[] {
    const needle = text.trim().toLowerCase();
    if (needle.length === 0) return this.listEntries();
    return this.listEntries().filter((entry) => {
      if ((entry.path ?? "").toLowerCase().includes(needle)) return true;
      if (entry.tags.some((tag) => tag.toLowerCase().includes(needle))) return true;
      const file = this.files.get(entry.fileId);
      if (file?.note && file.note.text.toLowerCase().includes(needle)) return true;
      return false;
    });
  }
}

function compareHlcStrings(a: string, b: string): number {
  return a === b ? 0 : a < b ? -1 : 1;
}

function encodeHlcFromPayload(hlc: import("../model/hlc.ts").Hlc): string {
  const wall = hlc.wall.toString().padStart(15, "0");
  const counter = hlc.counter.toString().padStart(9, "0");
  return `${wall}.${counter}.${hlc.device}`;
}

function base64urlToBytes(text: string): Uint8Array {
  const pad = text.length % 4 === 0 ? "" : "=".repeat(4 - (text.length % 4));
  const binary = atob(text.replaceAll("-", "+").replaceAll("_", "/") + pad);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}
