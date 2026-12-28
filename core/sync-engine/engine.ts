// Deterministic synchronization state machine (task book §6.2):
//
//   DISCOVER -> PLAN -> TRANSFER_MISSING_CHUNKS -> VERIFY -> FETCH/APPLY_OPS
//            -> MERGE -> PUBLISH_LOCAL_VIEW -> ACK_CURSOR -> IDLE
//
// Invariants enforced here:
//   * the cursor advances only over operations that are fully persisted;
//   * a missing dependency buffers the operation instead of forcing it in;
//   * every downloaded chunk and operation is verified before it is trusted;
//   * "synced" is only reported after the relay acknowledged the operations.

import { SvError, isSvError } from "../protocol/ids-shim.ts";
import { bytesToHex, hexToBytes } from "../../packages/protocol/ids.ts";
import { canonicalJson } from "../../packages/protocol/canonical.ts";
import type { Vault } from "../vault-api/vault.ts";
import { decryptObject } from "../crypto/aead.ts";
import { verify } from "../crypto/device.ts";
import { canonicalOpPayload, openEnvelope, validateEnvelope, type OpEnvelope } from "../crdt/ops.ts";
import type { RelayTransport } from "./relay-client.ts";

export type SyncPhase =
  | "DISCOVER" | "PLAN" | "TRANSFER_MISSING_CHUNKS" | "VERIFY"
  | "FETCH_APPLY_OPERATIONS" | "MERGE" | "PUBLISH_LOCAL_VIEW" | "ACK_CURSOR" | "IDLE";

export interface SyncIssue {
  readonly phase: SyncPhase;
  readonly code: string;
  readonly message: string;
  readonly retryable: boolean;
  readonly opId?: string;
}

export interface SyncReport {
  readonly ok: boolean;
  readonly startedAt: number;
  readonly finishedAt: number;
  readonly phases: readonly { phase: SyncPhase; durationMs: number }[];
  readonly uploadedObjects: number;
  readonly uploadedOps: number;
  readonly fetchedOps: number;
  readonly appliedOps: number;
  readonly deferredOps: number;
  readonly downloadedObjects: number;
  readonly duplicateOps: number;
  readonly openConflicts: number;
  readonly cursor: number;
  readonly issues: readonly SyncIssue[];
}

export interface SyncEngineOptions {
  readonly objectBatchSize?: number;
  readonly opBatchSize?: number;
  readonly fetchBatchSize?: number;
  readonly maxPhaseIterations?: number;
  readonly downloadConcurrency?: number;
  readonly now?: () => number;
  readonly onPhase?: (phase: SyncPhase) => void;
}

export class SyncEngine {
  private readonly vault: Vault;
  private readonly transport: RelayTransport;
  private readonly options: Required<Omit<SyncEngineOptions, "onPhase">> & { onPhase?: (phase: SyncPhase) => void };
  private running = false;

  constructor(vault: Vault, transport: RelayTransport, options: SyncEngineOptions = {}) {
    this.vault = vault;
    this.transport = transport;
    this.options = {
      objectBatchSize: options.objectBatchSize ?? 64,
      opBatchSize: options.opBatchSize ?? 100,
      fetchBatchSize: options.fetchBatchSize ?? 200,
      maxPhaseIterations: options.maxPhaseIterations ?? 32,
      downloadConcurrency: Math.max(1, Math.min(8, options.downloadConcurrency ?? 4)),
      now: options.now ?? (() => Date.now()),
      ...(options.onPhase ? { onPhase: options.onPhase } : {}),
    };
  }

  get isRunning(): boolean {
    return this.running;
  }

  private phaseTimings: { phase: SyncPhase; durationMs: number }[] = [];

  private phase<T>(phase: SyncPhase, fn: () => Promise<T>): Promise<T> {
    this.phaseTimings.push({ phase, durationMs: 0 });
    const index = this.phaseTimings.length - 1;
    const started = performance.now();
    this.options.onPhase?.(phase);
    return fn().finally(() => {
      this.phaseTimings[index] = { phase, durationMs: Math.round(performance.now() - started) };
    });
  }

  async runOnce(): Promise<SyncReport> {
    if (this.running) throw new SvError("SYNC_PAUSED", "a synchronization run is already in progress");
    this.running = true;
    this.phaseTimings = [];
    const startedAt = this.options.now();
    const issues: SyncIssue[] = [];
    let uploadedObjects = 0;
    let uploadedOps = 0;
    let fetchedOps = 0;
    let appliedOps = 0;
    let deferredOps = 0;
    let downloadedObjects = 0;
    let duplicateOps = 0;
    const storedCursor = Number(this.vault.repo.getCursor("relay") ?? 0);
    let cursor = Number.isSafeInteger(storedCursor) && storedCursor >= 0 ? storedCursor : 0;
    try {
      await this.phase("DISCOVER", async () => {
        await this.transport.head();
      });
      await this.phase("PLAN", async () => {
        // Planning is deliberately cheap and side-effect free; the real plan is
        // encoded in the queries used by the transfer phases.
      });
      const objects = await this.phase("TRANSFER_MISSING_CHUNKS", () => this.uploadObjects(issues));
      uploadedObjects = objects.uploaded;
      const ops = await this.phase("VERIFY", () => this.uploadOperations(issues));
      uploadedOps = ops.uploaded;
      const fetch = await this.phase("FETCH_APPLY_OPERATIONS", () => this.fetchAndApply(cursor, issues));
      cursor = fetch.cursor;
      fetchedOps = fetch.fetched;
      appliedOps = fetch.applied;
      deferredOps = fetch.deferred;
      duplicateOps = fetch.duplicates;
      const drained = await this.phase("MERGE", () => this.drainPending(issues));
      appliedOps += drained.applied;
      deferredOps += drained.remaining;
      const pinned = await this.phase("PUBLISH_LOCAL_VIEW", async () => {
        const downloaded = await this.downloadPinnedContent(issues);
        await this.vault.processIndexJobs();
        return downloaded;
      });
      downloadedObjects = pinned;
      await this.phase("ACK_CURSOR", async () => {
        this.vault.repo.setCursor("relay", String(cursor));
        this.vault.repo.setSetting("last_sync_at", String(this.options.now()));
        if (issues.length === 0) this.vault.repo.setSetting("last_sync_error", "");
      });
      this.vault.repo.setSetting("last_sync_cursor", String(cursor));
    } catch (error) {
      const sv = isSvError(error) ? error : new SvError("OUTCOME_UNKNOWN", error instanceof Error ? error.message : String(error));
      issues.push({ phase: this.phaseTimings[this.phaseTimings.length - 1]?.phase ?? "DISCOVER", code: sv.code, message: sv.message, retryable: sv.retryable });
      this.vault.repo.setSetting("last_sync_error", `${sv.code}: ${sv.message}`);
    } finally {
      this.running = false;
    }
    const openConflicts = this.vault.conflicts().length;
    return {
      ok: issues.length === 0,
      startedAt,
      finishedAt: this.options.now(),
      phases: [...this.phaseTimings],
      uploadedObjects,
      uploadedOps,
      fetchedOps,
      appliedOps,
      deferredOps,
      downloadedObjects,
      duplicateOps,
      openConflicts,
      cursor,
      issues,
    };
  }

  // ------------------------------------------------------------- operations
  private async uploadOperations(issues: SyncIssue[]): Promise<{ uploaded: number }> {
    let uploaded = 0;
    for (let iteration = 0; iteration < this.options.maxPhaseIterations; iteration++) {
      const pending = this.vault.repo.unuploadedOps(this.options.opBatchSize).filter((row) => row.origin === "local" && row.envelope_json !== null);
      if (pending.length === 0) break;
      const envelopes: OpEnvelope[] = [];
      for (const row of pending) {
        if (!row.envelope_json) continue;
        envelopes.push(JSON.parse(row.envelope_json) as OpEnvelope);
      }
      if (envelopes.length === 0) break;
      try {
        const result = await this.transport.appendOps(envelopes);
        const confirmed = result.accepted + result.duplicated;
        if (confirmed !== envelopes.length) {
          issues.push({
            phase: "VERIFY",
            code: "OUTCOME_UNKNOWN",
            message: `relay acknowledged ${confirmed} of ${envelopes.length} operations; will retry`,
            retryable: true,
          });
          break;
        }
        uploaded += confirmed;
        // A revocation performed offline must also reach the relay, otherwise the
        // revoked device keeps write access.  Revocation operations stay
        // unuploaded until the relay confirms the device revocation so a failed
        // call is retried on the next synchronization pass.
        const revocations = pending.filter((row) => row.kind === "device.revoke");
        const ordinary = pending.filter((row) => row.kind !== "device.revoke");
        if (ordinary.length > 0) this.vault.repo.markUploaded(ordinary.map((row) => row.op_id));
        let revocationFailed = false;
        for (const row of revocations) {
          try {
            const payload = JSON.parse(row.payload_json) as { data?: { device_id?: string } };
            const target = payload.data?.device_id;
            if (target) await this.transport.revokeDevice(target);
            this.vault.repo.markUploaded([row.op_id]);
          } catch (error) {
            revocationFailed = true;
            const sv = isSvError(error) ? error : new SvError("NETWORK_UNAVAILABLE", String(error));
            issues.push({ phase: "VERIFY", code: sv.code, message: `relay revocation failed: ${sv.message}`, retryable: sv.retryable, opId: row.op_id });
          }
        }
        if (revocationFailed) break;
      } catch (error) {
        const sv = isSvError(error) ? error : new SvError("NETWORK_UNAVAILABLE", String(error));
        issues.push({ phase: "VERIFY", code: sv.code, message: sv.message, retryable: sv.retryable });
        break;
      }
    }
    return { uploaded };
  }

  private publicKeyFor(deviceId: string): Uint8Array | null {
    const device = this.vault.repo.getDevice(deviceId);
    if (!device) return null;
    try {
      return hexToBytes(device.public_key);
    } catch {
      return null;
    }
  }

  private applyEnvelope(envelope: OpEnvelope, serverSeq: number): "applied" | "duplicate" | "deferred" {
    const repo = this.vault.repo;
    validateEnvelope(envelope);
    if (repo.hasOp(envelope.op_id)) return "duplicate";
    // Per-device operations form a strict chain; never apply a later sequence
    // before the earlier ones are durable, unless the missing predecessors are
    // known poison operations that have been quarantined.
    const lastApplied = repo.lastAppliedSeq(envelope.device_id);
    if (envelope.seq > lastApplied + 1) {
      const poisoned = repo.poisonedSeqs(envelope.device_id);
      let missing = false;
      for (let seq = lastApplied + 1; seq < envelope.seq; seq++) {
        if (!poisoned.has(seq)) {
          missing = true;
          break;
        }
      }
      if (missing) {
        repo.addPendingOp(envelope.op_id, envelope.device_id, envelope.seq, canonicalJson(envelope as unknown as Record<string, unknown>));
        return "deferred";
      }
    }
    let opened: { op: import("../crdt/ops.ts").VaultOp; payload: unknown; hlc: import("../model/hlc.ts").Hlc };
    try {
      opened = openEnvelope(envelope, {
        vaultId: this.vault.vaultId,
        opKey: this.vault.keys.opKey,
        publicKeyFor: (deviceId) => this.publicKeyFor(deviceId),
        verify,
        decrypt: (key, bytes, aad) => decryptObject(key, bytes, aad),
      });
    } catch (error) {
      const sv = isSvError(error) ? error : new SvError("CORRUPT_METADATA", error instanceof Error ? error.message : String(error));
      if (sv.code === "DEPENDENCY_MISSING") {
        repo.addPendingOp(envelope.op_id, envelope.device_id, envelope.seq, canonicalJson(envelope as unknown as Record<string, unknown>));
        return "deferred";
      }
      throw new SvError(sv.code, `operation ${envelope.op_id} failed verification: ${sv.message}`, { cause: error });
    }
    const prevApplied = envelope.seq === 1 ? null : repo.envelopeHashAtSeq(envelope.device_id, envelope.seq - 1);
    const predecessorPoisoned = envelope.seq > 1 && prevApplied === null && repo.isPoisonedSeq(envelope.device_id, envelope.seq - 1);
    if (!predecessorPoisoned && envelope.prev !== prevApplied) {
      throw new SvError("PERMISSION_DENIED", `operation ${envelope.op_id} does not chain to the previous envelope for this device`);
    }
    const hlc = opened.hlc ?? null;
    if (!hlc) throw new SvError("CORRUPT_METADATA", "operation has no HLC");
    try {
      const result = this.vault.applyRemote({
        op: opened.op,
        hlc,
        opId: envelope.op_id,
        deviceId: envelope.device_id,
        seq: envelope.seq,
        payloadJson: canonicalOpPayload(opened.payload as never),
        envelopeJson: canonicalJson(envelope as unknown as Record<string, unknown>),
        envelopeHash: envelopeHashOf(envelope),
        prevHash: envelope.prev,
      });
      if (result.duplicate) return "duplicate";
      void serverSeq;
      return "applied";
    } catch (error) {
      if (!isSvError(error)) throw error;
      if (error.code === "DEPENDENCY_MISSING") {
        this.vault.repo.addPendingOp(envelope.op_id, envelope.device_id, envelope.seq, canonicalJson(envelope as unknown as Record<string, unknown>));
        return "deferred";
      }
      throw new SvError(error.code, `operation ${envelope.op_id} could not be applied: ${error.message}`, { cause: error });
    }
  }

  private quarantineEnvelope(envelope: unknown, serverSeq: number, error: SvError, issues: SyncIssue[], fallbackOpId?: string): void {
    const env = (typeof envelope === "object" && envelope !== null ? envelope : {}) as Partial<OpEnvelope>;
    const opId = typeof env.op_id === "string" && env.op_id.length > 0 ? env.op_id : fallbackOpId ?? `poison:${serverSeq}`;
    const deviceId = typeof env.device_id === "string" && env.device_id.length > 0 ? env.device_id : "unknown";
    const deviceSeq = typeof env.seq === "number" && Number.isSafeInteger(env.seq) && env.seq > 0 ? env.seq : 0;
    this.vault.repo.addPoisonOp({
      op_id: opId,
      server_seq: serverSeq,
      device_id: deviceId,
      device_seq: deviceSeq,
      error_code: error.code,
      error_message: error.message,
      envelope_json: safeEnvelopeJson(envelope),
      quarantined_at: this.options.now(),
    });
    issues.push({
      phase: "FETCH_APPLY_OPERATIONS",
      code: error.code,
      message: `quarantined operation ${opId}: ${error.message}`,
      retryable: error.retryable,
      opId,
    });
  }

  private async retryPoisonOps(issues: SyncIssue[]): Promise<{ applied: number; duplicates: number }> {
    const repo = this.vault.repo;
    const poisoned = repo.poisonOps().filter((row) => Number(row.server_seq) > 0);
    if (poisoned.length === 0) return { applied: 0, duplicates: 0 };
    const bySeq = new Map<number, (typeof poisoned)[number]>();
    for (const row of poisoned) bySeq.set(Number(row.server_seq), row);
    const minSeq = Math.min(...bySeq.keys());
    const maxSeq = Math.max(...bySeq.keys());
    let cursor = minSeq - 1;
    let applied = 0;
    let duplicates = 0;
    for (let iteration = 0; iteration < this.options.maxPhaseIterations && cursor < maxSeq; iteration++) {
      const limit = Math.min(this.options.fetchBatchSize, maxSeq - cursor);
      const batch = await this.transport.fetchOps(cursor, limit);
      if (batch.envelopes.length === 0) break;
      let advanced = false;
      for (const entry of batch.envelopes) {
        if (entry.serverSeq > cursor) {
          cursor = entry.serverSeq;
          advanced = true;
        }
        const row = bySeq.get(entry.serverSeq);
        if (!row) continue;
        try {
          const outcome = this.applyEnvelope(entry.envelope, entry.serverSeq);
          if (outcome === "applied") {
            applied++;
            repo.removePoisonOp(row.op_id);
          } else if (outcome === "duplicate") {
            duplicates++;
            repo.removePoisonOp(row.op_id);
          } else {
            // Deferred operations are buffered in pending_ops for a later dependency.
            repo.removePoisonOp(row.op_id);
          }
        } catch (error) {
          if (!isSvError(error)) throw error;
          this.quarantineEnvelope(entry.envelope, entry.serverSeq, error, issues);
        }
      }
      if (!advanced || batch.envelopes.length < limit) break;
    }
    return { applied, duplicates };
  }

  private async fetchAndApply(startCursor: number, issues: SyncIssue[]): Promise<{ cursor: number; fetched: number; applied: number; deferred: number; duplicates: number }> {
    let cursor = startCursor;
    let fetched = 0;
    let applied = 0;
    let deferred = 0;
    let duplicates = 0;
    const retried = await this.retryPoisonOps(issues);
    applied += retried.applied;
    duplicates += retried.duplicates;
    for (let iteration = 0; iteration < this.options.maxPhaseIterations; iteration++) {
      const batch = await this.transport.fetchOps(cursor, this.options.fetchBatchSize);
      if (batch.envelopes.length === 0) break;
      fetched += batch.envelopes.length;
      for (const entry of batch.envelopes) {
        let outcome: "applied" | "duplicate" | "deferred" | "poisoned";
        try {
          outcome = this.applyEnvelope(entry.envelope, entry.serverSeq);
        } catch (error) {
          if (!isSvError(error)) throw error;
          this.quarantineEnvelope(entry.envelope, entry.serverSeq, error, issues);
          outcome = "poisoned";
        }
        if (outcome === "applied") {
          applied++;
        } else if (outcome === "duplicate") {
          duplicates++;
        } else if (outcome === "deferred") {
          // The operation is durably buffered in pending_ops, so the cursor may
          // safely move past it; it is retried as soon as its dependency lands.
          deferred++;
        }
        cursor = Math.max(cursor, entry.serverSeq);
      }
      this.vault.repo.setCursor("relay", String(cursor));
      if (batch.envelopes.length < this.options.fetchBatchSize) break;
    }
    return { cursor, fetched, applied, deferred, duplicates };
  }

  private async drainPending(issues: SyncIssue[]): Promise<{ applied: number; remaining: number }> {
    let applied = 0;
    for (let round = 0; round < 8; round++) {
      const pending = this.vault.repo.pendingOps();
      if (pending.length === 0) break;
      let progressed = false;
      for (const row of pending) {
        const lastApplied = this.vault.repo.lastAppliedSeq(row.device_id);
        if (row.seq > lastApplied + 1) {
          const poisoned = this.vault.repo.poisonedSeqs(row.device_id);
          let missing = false;
          for (let seq = lastApplied + 1; seq < row.seq; seq++) {
            if (!poisoned.has(seq)) {
              missing = true;
              break;
            }
          }
          if (missing) continue;
        }
        if (row.attempts >= 5) {
          if (row.attempts === 5) {
            issues.push({
              phase: "MERGE", code: "DEPENDENCY_MISSING",
              message: `operation ${row.op_id} is still waiting for a dependency (${row.last_error ?? "unknown"})`,
              retryable: true, opId: row.op_id,
            });
            this.vault.repo.markPendingError(row.op_id, row.last_error ?? "quarantined");
          }
          continue;
        }
        let envelope: OpEnvelope | null = null;
        try {
          envelope = JSON.parse(row.envelope_json) as OpEnvelope;
        } catch (error) {
          this.vault.repo.removePendingOp(row.op_id);
          this.quarantineEnvelope(
            null,
            0,
            new SvError("CORRUPT_METADATA", `pending operation envelope is not valid JSON: ${error instanceof Error ? error.message : String(error)}`),
            issues,
            row.op_id,
          );
          continue;
        }
        try {
          const outcome = this.applyEnvelope(envelope, 0);
          if (outcome === "applied" || outcome === "duplicate") {
            this.vault.repo.removePendingOp(row.op_id);
            applied++;
            progressed = true;
          } else if (outcome === "deferred") {
            // Still missing a dependency; keep it durably buffered and try again
            // on the next synchronization pass.
            progressed = false;
          }
        } catch (error) {
          if (!isSvError(error)) throw error;
          if (error.code === "DEPENDENCY_MISSING") {
            progressed = false;
            continue;
          }
          // Verification/application failure: move the operation to the poison
          // quarantine so it cannot wedge the device stream, and keep it for
          // diagnostics and retry.
          this.vault.repo.removePendingOp(row.op_id);
          this.quarantineEnvelope(envelope, 0, error, issues, row.op_id);
        }
      }
      if (!progressed) break;
    }
    return { applied, remaining: this.vault.repo.pendingOps().length };
  }

  // ---------------------------------------------------------------- objects
  private async uploadObjects(issues: SyncIssue[]): Promise<{ uploaded: number }> {
    let uploaded = 0;
    for (let iteration = 0; iteration < this.options.maxPhaseIterations; iteration++) {
      const batch = this.vault.repo.chunksPendingUpload(this.vault.deviceId, this.options.objectBatchSize);
      if (batch.length === 0) break;
      const ids = batch.map((row) => row.storage_object_id);
      let missing: string[];
      try {
        missing = await this.transport.missingObjects(ids);
      } catch (error) {
        const sv = isSvError(error) ? error : new SvError("NETWORK_UNAVAILABLE", String(error));
        issues.push({ phase: "TRANSFER_MISSING_CHUNKS", code: sv.code, message: sv.message, retryable: sv.retryable });
        break;
      }
      const missingSet = new Set(missing);
      for (const row of batch) {
        if (!missingSet.has(row.storage_object_id)) {
          this.vault.repo.markChunkUploaded(row.chunk_id, this.vault.deviceId, this.options.now());
          continue;
        }
        try {
          const sealed = await this.vault.objects.readSealed(row.storage_object_id);
          await this.transport.putObject(row.storage_object_id, sealed);
          this.vault.repo.markChunkUploaded(row.chunk_id, this.vault.deviceId, this.options.now());
          uploaded++;
        } catch (error) {
          if (isSvError(error) && error.code === "OUTCOME_UNKNOWN") {
            // Retry outcome is unknown: verify by listing next iteration instead
            // of assuming success.
            issues.push({ phase: "TRANSFER_MISSING_CHUNKS", code: error.code, message: error.message, retryable: true });
            break;
          }
          if ((error as NodeJS.ErrnoException).code === "ENOENT") {
            issues.push({
              phase: "TRANSFER_MISSING_CHUNKS",
              code: "HASH_MISMATCH",
              message: `local object ${row.storage_object_id} is missing; marking chunk as remote-only`,
              retryable: false,
            });
            this.vault.repo.db.run("UPDATE chunk_locations SET state = 'remote' WHERE chunk_id = ? AND device_id = ?", row.chunk_id, this.vault.deviceId);
            continue;
          }
          const sv = isSvError(error) ? error : new SvError("NETWORK_UNAVAILABLE", String(error));
          issues.push({ phase: "TRANSFER_MISSING_CHUNKS", code: sv.code, message: sv.message, retryable: sv.retryable });
          break;
        }
      }
      if (missing.length === 0) break;
    }
    return { uploaded };
  }

  /** Downloads missing chunks for one file (read-on-demand and pinned sync). */
  async ensureLocalContent(fileId: string): Promise<{ downloaded: number; missing: number }> {
    const versionId = this.vault.visibleVersionId(fileId);
    if (!versionId) throw new SvError("NOT_FOUND", "file has no versions");
    const manifest = this.vault.repo.getManifest(versionId);
    if (!manifest) throw new SvError("CORRUPT_METADATA", "manifest is missing");
    const pending: { chunkId: string; storageObjectId: string }[] = [];
    for (const chunk of manifest.chunks) {
      const location = this.vault.repo.chunkState(chunk.chunk_id, this.vault.deviceId);
      if (!location) continue;
      if (location.state === "present" && this.vault.objects.chunkPresentSync(chunk.chunk_id)) continue;
      pending.push({ chunkId: chunk.chunk_id, storageObjectId: location.storage_object_id });
    }
    let downloaded = 0;
    let missing = 0;
    let firstError: unknown = null;
    let cursor = 0;
    const worker = async (): Promise<void> => {
      for (;;) {
        if (firstError) return;
        const index = cursor++;
        if (index >= pending.length) return;
        const item = pending[index]!;
        try {
          const sealed = await this.transport.getObject(item.storageObjectId);
          await this.vault.objects.putCiphertext(item.chunkId, item.storageObjectId, sealed);
          this.vault.repo.markChunkPresent(item.chunkId, this.vault.deviceId, this.options.now());
          downloaded++;
        } catch (error) {
          if (isSvError(error) && error.code === "NOT_FOUND") {
            missing++;
            continue;
          }
          firstError = error;
          return;
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(this.options.downloadConcurrency, pending.length || 1) }, () => worker()));
    if (firstError) throw firstError;
    if (missing > 0) {
      throw new SvError("DEPENDENCY_MISSING", `${missing} chunk(s) are missing from the relay`, {
        hint: "运行完整性检查；可能需要从持有该内容的设备重新上传。",
      });
    }
    return { downloaded, missing };
  }

  private async downloadPinnedContent(issues: SyncIssue[]): Promise<number> {
    let downloaded = 0;
    const rows = this.vault.repo.db.all<{ file_id: string }>(
      `SELECT DISTINCT v.file_id FROM version_chunks vc
       JOIN file_versions v ON v.version_id = vc.version_id
       JOIN chunk_locations l ON l.chunk_id = vc.chunk_id AND l.device_id = ?
       WHERE l.pinned = 1`,
      this.vault.deviceId,
    );
    for (const row of rows) {
      try {
        const result = await this.ensureLocalContent(row.file_id);
        downloaded += result.downloaded;
      } catch (error) {
        const sv = isSvError(error) ? error : new SvError("NETWORK_UNAVAILABLE", String(error));
        issues.push({ phase: "PUBLISH_LOCAL_VIEW", code: sv.code, message: sv.message, retryable: sv.retryable });
      }
    }
    return downloaded;
  }
}

function envelopeHashOf(envelope: OpEnvelope): string {
  // Local hash of the signed envelope, used for the per-device chain and stored
  // so a device can detect a relay that rewrote history.
  return bytesToHex(blake3Envelope(envelope));
}

function safeEnvelopeJson(envelope: unknown): string {
  try {
    return canonicalJson(envelope as Record<string, unknown>);
  } catch {
    try {
      return JSON.stringify(envelope) ?? "null";
    } catch {
      return "null";
    }
  }
}

import { blake3Bytes } from "../crypto/hash.ts";

function blake3Envelope(envelope: OpEnvelope): Uint8Array {
  return blake3Bytes(canonicalJsonToBytes(envelope));
}

function canonicalJsonToBytes(value: unknown): Uint8Array {
  return new TextEncoder().encode(canonicalJson(value as Record<string, unknown>));
}
