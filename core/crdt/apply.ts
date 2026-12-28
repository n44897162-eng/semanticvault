// Deterministic application of one validated operation.  The same function is
// used for locally produced and remotely received operations, which is what
// makes model testing meaningful: there is no second "local fast path".

import { SvError } from "../protocol/ids-shim.ts";
import { buildManifest, type ChunkRef } from "../model/manifest.ts";
import { encodeHlc, type Hlc } from "../model/hlc.ts";
import { base64UrlDecode, bytesToHex, deviceIdFromPublicKey } from "../protocol/ids-shim.ts";
import { blake3Bytes } from "../crypto/hash.ts";
import type { Repo, OpRow } from "../metadata/repo.ts";
import { autoClosePathConflicts, autoCloseSupersededConflicts, detectContentConflict, detectDeleteModify, detectNoteConflict, detectPathConflict } from "./conflicts.ts";
import type { VaultOp } from "./ops.ts";
import { normalizeVaultPath, pathKey } from "../model/path.ts";
import type { FileRow } from "../metadata/repo.ts";

function requireFile(repo: Repo, fileId: string): FileRow {
  const file = repo.getFile(fileId);
  if (!file) {
    throw new SvError("DEPENDENCY_MISSING", `operation depends on a file record that has not arrived yet`, {
      details: { file_id: fileId },
    });
  }
  return file;
}

export interface ApplyContext {
  readonly repo: Repo;
  readonly localDeviceId: string;
  readonly now: number;
  readonly chunkPresent: (chunkId: string) => boolean;
  readonly storageObjectIdFor: (chunkId: string) => string;
  /** Persists the highest observed HLC so local timestamps stay causally after remote ones. */
  readonly observeHlc: (hlc: Hlc) => void;
}

export interface ApplyInput {
  readonly op: VaultOp;
  readonly hlc: Hlc;
  readonly opId: string;
  readonly deviceId: string;
  readonly seq: number;
  readonly payloadJson: string;
  readonly envelopeJson: string | null;
  readonly envelopeHash: string | null;
  readonly prevHash: string | null;
  readonly origin: "local" | "remote";
}

export interface ApplyResult {
  readonly applied: boolean;
  readonly duplicate: boolean;
  readonly opId: string;
  readonly effects: readonly string[];
}

function manifestFor(op: Extract<VaultOp, { kind: "version.put" }>, createdBy: string): ReturnType<typeof buildManifest> {
  return buildManifest({
    fileId: op.file_id,
    contentBlake3: op.content_blake3,
    size: op.size,
    chunker: op.chunker,
    chunks: op.chunks.map((c, ordinal) => ({ ordinal, chunkId: c.chunk_id, plainSize: c.plain_size, storedSize: c.plain_size + 41 })),
    contentType: op.content_type,
    createdBy,
    parentVersionIds: op.parent_ids,
  });
}

export function applyOperation(ctx: ApplyContext, input: ApplyInput): ApplyResult {
  const { repo } = ctx;
  const { op, hlc, opId, deviceId, seq } = input;
  const hlcText = encodeHlc(hlc);
  if (repo.hasOp(opId)) return { applied: false, duplicate: true, opId, effects: [] };
  ctx.observeHlc(hlc);
  const effects: string[] = [];

  const opRow: OpRow = {
    op_id: opId,
    device_id: deviceId,
    seq,
    hlc: hlcText,
    kind: op.kind,
    payload_json: input.payloadJson,
    envelope_json: input.envelopeJson,
    envelope_hash: input.envelopeHash,
    prev_hash: input.prevHash,
    origin: input.origin,
    uploaded: input.origin === "remote" ? 1 : 0,
    applied: 1,
    recorded_at: ctx.now,
  };
  repo.insertOp(opRow);

  switch (op.kind) {
    case "file.create": {
      if (!repo.fileExists(op.file_id)) {
        repo.insertFile({
          file_id: op.file_id,
          content_type: op.content_type,
          created_hlc: hlcText,
          created_device: deviceId,
          deleted_hlc: null,
          deleted_device: null,
          deleted_reason: null,
        });
        effects.push("file.created");
      }
      repo.insertPathOp({
        opId, kind: "register", fileId: op.file_id, path: op.path, hlc: hlcText, deviceId, seq, recordedAt: ctx.now,
      });
      detectPathConflict(repo, pathKey(op.path), hlcText);
      autoClosePathConflicts(repo, pathKey(op.path), hlcText);
      effects.push("path.registered");
      break;
    }
    case "version.put": {
      if (!repo.fileExists(op.file_id)) {
        throw new SvError("DEPENDENCY_MISSING", `version ${op.version_id} arrived before its file record`, {
          details: { file_id: op.file_id, version_id: op.version_id },
        });
      }
      for (const parent of op.parent_ids) {
        if (parent === op.version_id) {
          throw new SvError("CORRUPT_METADATA", "a version cannot be its own parent", { details: { version_id: op.version_id } });
        }
        const parentVersion = repo.getVersion(parent);
        if (!parentVersion) {
          throw new SvError("DEPENDENCY_MISSING", `version parent ${parent} is missing`, { details: { version_id: op.version_id } });
        }
        if (parentVersion.file_id !== op.file_id) {
          throw new SvError("CORRUPT_METADATA", "parent version belongs to another file", {
            details: { version_id: op.version_id, parent_id: parent },
          });
        }
      }
      const manifest = manifestFor(op, deviceId);
      if (manifest.version_id !== op.version_id) {
        throw new SvError("HASH_MISMATCH", "version id does not match the manifest built from the operation", {
          details: { declared: op.version_id, computed: manifest.version_id },
        });
      }
      if (!repo.versionExists(op.version_id)) {
        repo.insertVersion({
          version_id: op.version_id,
          file_id: op.file_id,
          size: op.size,
          content_blake3: op.content_blake3,
          format_digest: manifest.format_digest,
          content_type: op.content_type,
          created_hlc: hlcText,
          created_device: deviceId,
          parentIds: op.parent_ids,
        });
        const chunks: ChunkRef[] = op.chunks.map((c, ordinal) => ({
          ordinal,
          chunk_id: c.chunk_id,
          plain_size: c.plain_size,
          stored_size: c.plain_size + 41,
        }));
        repo.insertChunks(chunks, op.version_id);
        repo.insertManifest(op.version_id, manifest);
        repo.setCurrentVersionIfNewer(op.file_id, op.version_id, { refreshStats: false });
        // If the user resolved a conflict by choosing a branch, a new version on
        // that branch keeps the selection, so the dismissed branch does not
        // resurface as a fresh conflict.
        const selection = repo.db.get<{ version_id: string }>("SELECT version_id FROM version_selection WHERE file_id = ?", op.file_id);
        if (selection && !repo.isAncestor(op.version_id, selection.version_id)) {
          const continues = op.parent_ids.includes(selection.version_id) || repo.isAncestor(selection.version_id, op.version_id);
          if (continues) {
            repo.db.run(
              "UPDATE version_selection SET version_id = ?, hlc = ?, device_id = ? WHERE file_id = ?",
              op.version_id, hlcText, deviceId, op.file_id,
            );
            repo.setCurrentVersion(op.file_id, op.version_id);
          }
        }
        for (const chunk of op.chunks) {
          const storageObjectId = ctx.storageObjectIdFor(chunk.chunk_id);
          const present = ctx.chunkPresent(chunk.chunk_id);
          repo.setChunkLocation(chunk.chunk_id, ctx.localDeviceId, storageObjectId, present ? "present" : "remote", 0, present ? ctx.now : null, {
            refreshStats: false,
          });
        }
        // Only the current version's counts belong on the file.  An older
        // historical version may arrive after a newer one (sync ordering).
        if (repo.currentVersionId(op.file_id) === op.version_id) {
          const stats = repo.computeVersionStats(op.version_id);
          repo.setFileStats(op.file_id, stats.total, stats.present, stats.pinned);
        }
        repo.queueIndexJob(op.file_id, op.version_id, ctx.now);
        effects.push("version.created");
      } else {
        effects.push("version.already-present");
      }
      const file = repo.getFile(op.file_id)!;
      if (file.deleted_hlc !== null && file.deleted_hlc < hlcText) {
        detectDeleteModify(repo, op.file_id, file.deleted_hlc);
        effects.push("delete-modify-conflict");
      }
      detectContentConflict(repo, op.file_id, hlcText);
      autoCloseSupersededConflicts(repo, op.file_id, hlcText);
      break;
    }
    case "path.register": {
      requireFile(repo, op.file_id);
      repo.insertPathOp({ opId, kind: "register", fileId: op.file_id, path: op.path, hlc: hlcText, deviceId, seq, recordedAt: ctx.now });
      detectPathConflict(repo, pathKey(op.path), hlcText);
      autoClosePathConflicts(repo, pathKey(op.path), hlcText);
      effects.push("path.registered");
      break;
    }
    case "path.remove": {
      requireFile(repo, op.file_id);
      repo.insertPathOp({ opId, kind: "remove", fileId: op.file_id, path: op.path, hlc: hlcText, deviceId, seq, recordedAt: ctx.now });
      autoClosePathConflicts(repo, pathKey(op.path), hlcText);
      effects.push("path.removed");
      break;
    }
    case "file.delete": {
      requireFile(repo, op.file_id);
      repo.markDeleted(op.file_id, hlcText, deviceId, op.reason);
      repo.removeDocument(op.file_id);
      detectDeleteModify(repo, op.file_id, hlcText);
      effects.push("file.deleted");
      break;
    }
    case "version.select": {
      const version = repo.getVersion(op.version_id);
      if (!version) {
        throw new SvError("DEPENDENCY_MISSING", "selection refers to a version that has not arrived yet");
      }
      if (version.file_id !== op.file_id) {
        throw new SvError("CORRUPT_METADATA", "cannot select a version that belongs to another file");
      }
      repo.db.run(
        "INSERT INTO version_selection (file_id, version_id, hlc, device_id) VALUES (?, ?, ?, ?) ON CONFLICT(file_id) DO UPDATE SET version_id = excluded.version_id, hlc = excluded.hlc, device_id = excluded.device_id",
        op.file_id, op.version_id, hlcText, deviceId,
      );
      repo.setCurrentVersion(op.file_id, op.version_id);
      repo.queueIndexJob(op.file_id, op.version_id, ctx.now);
      effects.push("version.selected");
      break;
    }
    case "file.restore": {
      requireFile(repo, op.file_id);
      repo.clearDeleted(op.file_id);
      if (op.path !== undefined) {
        // Restoring a deleted file must make it reachable again: re-register a
        // path under a synthetic, auditable op id.
        repo.insertPathOp({
          opId: `${opId}#restore`,
          kind: "register",
          fileId: op.file_id,
          path: op.path,
          hlc: hlcText,
          deviceId,
          seq,
          recordedAt: ctx.now,
        });
        detectPathConflict(repo, pathKey(op.path), hlcText);
        autoClosePathConflicts(repo, pathKey(op.path), hlcText);
        effects.push("path.restored");
      }
      // Restoring the file is the explicit resolution of a delete/modify
      // conflict: close those rows deterministically so they do not linger.
      for (const row of repo.db.all<{ id: string }>(
        "SELECT id FROM conflicts WHERE file_id = ? AND kind = 'delete_modify' AND resolved_hlc IS NULL",
        op.file_id,
      )) {
        repo.resolveConflict(row.id, "restored", hlcText);
      }
      const head = repo.headIds(op.file_id)[0];
      if (head) repo.queueIndexJob(op.file_id, head, ctx.now);
      effects.push("file.restored");
      break;
    }
    case "tag.add": {
      requireFile(repo, op.file_id);
      repo.insertTagOp({ opId, fileId: op.file_id, tag: op.tag, kind: "add", observed: [], hlc: hlcText, deviceId, seq });
      effects.push("tag.added");
      break;
    }
    case "tag.remove": {
      requireFile(repo, op.file_id);
      repo.insertTagOp({ opId, fileId: op.file_id, tag: op.tag, kind: "remove", observed: op.observed, hlc: hlcText, deviceId, seq });
      effects.push("tag.removed");
      break;
    }
    case "note.set": {
      requireFile(repo, op.file_id);
      const current = repo.getNote(op.file_id);
      const concurrent = current !== undefined && current.op_id !== op.prev;
      repo.setNote({ opId, fileId: op.file_id, text: op.text, hlc: hlcText, deviceId });
      if (concurrent && current) {
        detectNoteConflict(repo, op.file_id, hlcText, opId, current.op_id);
        effects.push("note.conflict-kept-both");
      } else {
        effects.push("note.set");
      }
      break;
    }
    case "relation.add": {
      requireFile(repo, op.source_id);
      requireFile(repo, op.target_id);
      repo.applyRelation({ sourceId: op.source_id, relationType: op.relation_type, targetId: op.target_id, opId, hlc: hlcText, removed: false });
      effects.push("relation.added");
      break;
    }
    case "relation.remove": {
      requireFile(repo, op.source_id);
      requireFile(repo, op.target_id);
      const current = repo.db.get<{ op_id: string }>("SELECT op_id FROM relations WHERE source_id = ? AND relation_type = ? AND target_id = ? AND deleted = 0", op.source_id, op.relation_type, op.target_id);
      if (current && op.observed.includes(current.op_id)) {
        repo.applyRelation({ sourceId: op.source_id, relationType: op.relation_type, targetId: op.target_id, opId, hlc: hlcText, removed: true });
        effects.push("relation.removed");
      } else {
        effects.push("relation.remove-ignored-add-wins");
      }
      break;
    }
    case "conflict.resolve": {
      repo.resolveConflict(op.conflict_id, op.resolution, hlcText);
      if (op.resolution === "keep_both" && op.rename) {
        const target = normalizeVaultPath(op.rename.to_path);
        repo.insertPathOp({
          opId: `${opId}#rename`, kind: "register", fileId: op.rename.file_id, path: target,
          hlc: hlcText, deviceId, seq, recordedAt: ctx.now,
        });
        effects.push("conflict.renamed");
      }
      effects.push("conflict.resolved");
      break;
    }
    case "device.add": {
      let publicKey: Uint8Array;
      try {
        publicKey = base64UrlDecode(op.public_key);
      } catch {
        throw new SvError("CORRUPT_METADATA", "device public key encoding is invalid");
      }
      if (publicKey.length !== 32) {
        throw new SvError("CORRUPT_METADATA", "device public key must be 32 bytes");
      }
      if (deviceIdFromPublicKey(publicKey, blake3Bytes) !== op.device_id) {
        throw new SvError("CORRUPT_METADATA", "device id does not match its public key");
      }
      const existing = repo.getDevice(op.device_id);
      if (!existing) {
        repo.upsertDevice({
          device_id: op.device_id,
          public_key: bytesToHex(publicKey),
          name: op.name,
          added_at: ctx.now,
          added_by: deviceId,
          last_hlc: null,
        });
        effects.push("device.added");
      } else {
        if (existing.public_key !== bytesToHex(publicKey)) {
          throw new SvError("PERMISSION_DENIED", "device already exists with a different public key");
        }
        effects.push("device.already-known");
      }
      break;
    }
    case "device.revoke": {
      if (op.device_id === deviceId) {
        throw new SvError("PERMISSION_DENIED", "a device cannot revoke itself through an operation");
      }
      repo.revokeDevice(op.device_id, ctx.now, op.reason);
      effects.push("device.revoked");
      break;
    }
    case "directory.create": {
      const key = pathKey(op.path);
      if (!repo.db.get("SELECT 1 AS x FROM directories WHERE path_key = ? AND deleted_hlc IS NULL", key)) {
        repo.db.run(
          "INSERT INTO directories (path_key, path, created_hlc, created_device) VALUES (?, ?, ?, ?) ON CONFLICT(path_key) DO UPDATE SET deleted_hlc = NULL, deleted_device = NULL",
          key, op.path, hlcText, deviceId,
        );
        effects.push("directory.created");
      }
      break;
    }
    case "directory.remove": {
      repo.db.run("UPDATE directories SET deleted_hlc = ?, deleted_device = ? WHERE path_key = ?", hlcText, deviceId, pathKey(op.path));
      effects.push("directory.removed");
      break;
    }
  }

  if (seq > repo.lastAppliedSeq(deviceId)) repo.setLastAppliedSeq(deviceId, seq, hlcText);
  repo.touchDeviceHlc(deviceId, hlcText);
  return { applied: true, duplicate: false, opId, effects };
}
