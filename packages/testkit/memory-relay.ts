// In-memory relay used by model-based tests.  It implements the same wire
// contract as the HTTP relay (device chain, seq monotonicity, envelope
// signatures, payload hashes) and can inject network and server faults.

import { ed25519 } from "@noble/curves/ed25519.js";
import { SvError } from "../protocol/errors.ts";
import { base64UrlDecode } from "../protocol/ids.ts";
import type { OpEnvelope } from "../../core/crdt/ops.ts";
import { envelopeDigest, openEnvelope, signingInput } from "../../core/crdt/ops.ts";
import { blake3Hex } from "../../core/crypto/hash.ts";
import { decryptObject } from "../../core/crypto/aead.ts";
import { encodeHlc as encodeHlcValue } from "../../core/model/hlc.ts";
import type { FetchedOp, RelayHead, RelayTransport, EnrollDeviceRequest } from "../../core/sync-engine/relay-client.ts";
import type { Rng } from "./rng.ts";

export interface RelayFaults {
  offline: Set<string>;
  dropRate: number;
  duplicateRate: number;
  truncateBatch: number;
  corruptObjectRate: number;
  corruptOpRate: number;
  reorderOps: boolean;
  latencyMs: number;
}

interface StoredOp {
  serverSeq: number;
  envelope: OpEnvelope;
  hash: string;
}

interface VaultRecord {
  devices: Map<string, { publicKey: Uint8Array; name: string; revoked: boolean; lastSeq: number; lastHash: string | null }>;
  ops: StoredOp[];
  objects: Map<string, Uint8Array>;
  head: number;
}

export class MemoryRelay {
  private readonly vaults = new Map<string, VaultRecord>();
  private readonly rng: Rng;
  readonly faults: RelayFaults = {
    offline: new Set(),
    dropRate: 0,
    duplicateRate: 0,
    truncateBatch: 0,
    corruptObjectRate: 0,
    corruptOpRate: 0,
    reorderOps: false,
    latencyMs: 0,
  };

  constructor(rng: Rng) {
    this.rng = rng;
  }

  resetFaults(): void {
    this.faults.offline.clear();
    this.faults.dropRate = 0;
    this.faults.duplicateRate = 0;
    this.faults.truncateBatch = 0;
    this.faults.corruptObjectRate = 0;
    this.faults.corruptOpRate = 0;
    this.faults.reorderOps = false;
    this.faults.latencyMs = 0;
  }

  registerVault(vaultId: string, deviceId: string, publicKey: Uint8Array, name: string): void {
    const record: VaultRecord = { devices: new Map(), ops: [], objects: new Map(), head: 0 };
    record.devices.set(deviceId, { publicKey, name, revoked: false, lastSeq: 0, lastHash: null });
    this.vaults.set(vaultId, record);
  }

  addDevice(vaultId: string, deviceId: string, publicKey: Uint8Array, name: string): void {
    const record = this.requireVault(vaultId);
    if (!record.devices.has(deviceId)) record.devices.set(deviceId, { publicKey, name, revoked: false, lastSeq: 0, lastHash: null });
  }

  revokeDevice(vaultId: string, deviceId: string): void {
    const device = this.requireVault(vaultId).devices.get(deviceId);
    if (device) device.revoked = true;
  }

  headSeq(vaultId: string): number {
    return this.requireVault(vaultId).head;
  }

  opEnvelopes(vaultId: string): OpEnvelope[] {
    return this.requireVault(vaultId).ops.map((op) => op.envelope);
  }

  objectIds(vaultId: string): string[] {
    return [...this.requireVault(vaultId).objects.keys()];
  }

  private requireVault(vaultId: string): VaultRecord {
    const record = this.vaults.get(vaultId);
    if (!record) throw new SvError("NOT_FOUND", "vault is not registered on the relay");
    return record;
  }

  private faultRequest(deviceId: string): void {
    if (this.faults.offline.has(deviceId)) throw new SvError("NETWORK_UNAVAILABLE", "device is offline", { retryable: true });
    if (this.faults.dropRate > 0 && this.rng.next() < this.faults.dropRate) {
      throw new SvError("NETWORK_UNAVAILABLE", "simulated packet loss", { retryable: true });
    }
  }

  transport(vaultId: string, deviceId: string): RelayTransport {
    const self = this;
    const check = (): VaultRecord => {
      self.faultRequest(deviceId);
      return self.requireVault(vaultId);
    };
    return {
      async createVault(publicKeyBase64: string): Promise<void> {
        check();
        if (self.vaults.has(vaultId)) return;
        self.registerVault(vaultId, deviceId, new Uint8Array(Buffer.from(publicKeyBase64, "base64")), "device");
      },
      async enrollDevice(payload: EnrollDeviceRequest): Promise<void> {
        const record = check();
        self.addDevice(vaultId, payload.device.device_id, new Uint8Array(Buffer.from(payload.device.public_key, "base64")), payload.device.name);
        void record;
      },
      async head(): Promise<RelayHead> {
        const record = check();
        return { head_seq: record.head, devices: record.devices.size, objects: record.objects.size, bytes: [...record.objects.values()].reduce((n, b) => n + b.length, 0) };
      },
      async appendOps(envelopes: readonly OpEnvelope[]): Promise<{ accepted: number; duplicated: number; headSeq: number }> {
        const record = check();
        if (self.faults.duplicateRate > 0 && self.rng.next() < self.faults.duplicateRate) {
          envelopes = [...envelopes, ...envelopes];
        }
        let accepted = 0;
        let duplicated = 0;
        for (const envelope of envelopes) {
          const existing = record.ops.find((op) => op.envelope.op_id === envelope.op_id);
          const hash = envelopeDigest(envelope);
          if (existing) {
            if (existing.hash === hash) {
              duplicated++;
              continue;
            }
            throw new SvError("ALREADY_EXISTS", "operation id reused with different content");
          }
          const device = record.devices.get(envelope.device_id);
          if (!device) throw new SvError("PERMISSION_DENIED", "unknown device");
          if (device.revoked) throw new SvError("DEVICE_REVOKED", "device has been revoked");
          if (envelope.vault_id !== vaultId) throw new SvError("PERMISSION_DENIED", "envelope vault mismatch");
          if (envelope.seq !== device.lastSeq + 1) throw new SvError("DEPENDENCY_MISSING", `expected seq ${device.lastSeq + 1}, got ${envelope.seq}`);
          if (envelope.prev !== device.lastHash) throw new SvError("PERMISSION_DENIED", "broken device chain");
          const payload = base64UrlDecode(envelope.payload);
          if (blake3Hex(payload) !== envelope.payload_blake3) throw new SvError("HASH_MISMATCH", "payload hash mismatch");
          const input = {
            protocol: envelope.protocol,
            vault_id: envelope.vault_id,
            device_id: envelope.device_id,
            seq: envelope.seq,
            op_id: envelope.op_id,
            prev: envelope.prev,
            nonce: envelope.nonce,
            payload_blake3: envelope.payload_blake3,
          };
          if (!ed25519.verify(base64UrlDecode(envelope.sig), signingInput(input), device.publicKey)) {
            throw new SvError("PERMISSION_DENIED", "invalid envelope signature");
          }
          record.head += 1;
          record.ops.push({ serverSeq: record.head, envelope, hash });
          device.lastSeq = envelope.seq;
          device.lastHash = hash;
          accepted++;
        }
        return { accepted, duplicated, headSeq: record.head };
      },
      async fetchOps(since: number, limit: number): Promise<{ envelopes: FetchedOp[]; headSeq: number }> {
        const record = check();
        let ops = record.ops.filter((op) => op.serverSeq > since).slice(0, limit);
        if (self.faults.truncateBatch > 0) ops = ops.slice(0, Math.min(self.faults.truncateBatch, ops.length));
        if (self.faults.reorderOps && ops.length > 1) ops = self.rng.shuffle(ops);
        return {
          headSeq: record.head,
          envelopes: ops.map((op) => {
            const envelope = op.envelope;
            if (self.faults.corruptOpRate > 0 && self.rng.next() < self.faults.corruptOpRate) {
              const bytes = base64UrlDecode(envelope.payload);
              bytes[bytes.length - 1] = bytes[bytes.length - 1]! ^ 1;
              return { serverSeq: op.serverSeq, envelope: { ...envelope, payload: Buffer.from(bytes).toString("base64url") } };
            }
            return { serverSeq: op.serverSeq, envelope };
          }),
        };
      },
      async missingObjects(ids: readonly string[]): Promise<string[]> {
        const record = check();
        return ids.filter((id) => !record.objects.has(id));
      },
      async putObject(storageObjectId: string, bytes: Uint8Array): Promise<{ created: boolean }> {
        const record = check();
        const existing = record.objects.get(storageObjectId);
        if (existing) {
          if (existing.length !== bytes.length || !bytesEqual(existing, bytes)) throw new SvError("ALREADY_EXISTS", "object id reused with different bytes");
          return { created: false };
        }
        record.objects.set(storageObjectId, Uint8Array.from(bytes));
        return { created: true };
      },
      async headObject(storageObjectId: string): Promise<number> {
        const record = check();
        const bytes = record.objects.get(storageObjectId);
        if (!bytes) throw new SvError("NOT_FOUND", "object not found");
        return bytes.length;
      },
      async getObject(storageObjectId: string): Promise<Uint8Array> {
        const record = check();
        const bytes = record.objects.get(storageObjectId);
        if (!bytes) throw new SvError("NOT_FOUND", "object not found");
        // Always copy: the stored value may be a Buffer whose slice() aliases the
        // backing memory, and corrupting it in place would poison the relay.
        const copy = Uint8Array.from(bytes);
        if (self.faults.corruptObjectRate > 0 && self.rng.next() < self.faults.corruptObjectRate) {
          copy[copy.length - 1] = copy[copy.length - 1]! ^ 1;
        }
        return copy;
      },
      async recoverDevice(proof: string, publicKeyBase64: string, name: string): Promise<void> {
        const record = check();
        void proof;
        self.addDevice(vaultId, deviceId, new Uint8Array(Buffer.from(publicKeyBase64, "base64")), name);
        void record;
      },
      async revokeDevice(target: string): Promise<void> {
        const record = check();
        const device = record.devices.get(deviceId);
        if (!device || device.revoked) throw new SvError("DEVICE_REVOKED", "requesting device is not active");
        self.revokeDevice(vaultId, target);
      },
    };
  }

  /** Test helper: verify all stored envelopes and return decrypted operations. */
  decryptAll(vaultId: string, opKey: Uint8Array): { op: ReturnType<typeof openEnvelope>["op"]; hlc: string; envelope: OpEnvelope; serverSeq: number }[] {
    const record = this.requireVault(vaultId);
    return record.ops.map((stored) => {
      const opened = openEnvelope(stored.envelope, {
        vaultId,
        opKey,
        publicKeyFor: (deviceId) => record.devices.get(deviceId)?.publicKey ?? null,
        verify: (sig, msg, pub) => ed25519.verify(sig, msg, pub),
        decrypt: (key, bytes, aad) => decryptObject(key, bytes, aad),
      });
      return { op: opened.op, hlc: encodeHlcValue(opened.hlc), envelope: stored.envelope, serverSeq: stored.serverSeq };
    });
  }
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && blake3Hex(a) === blake3Hex(b);
}
