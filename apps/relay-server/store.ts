// Relay persistence: SQLite for routing metadata and the filesystem for opaque
// ciphertext objects.  The relay never stores plaintext names, tags, notes or
// content; even StorageObjectIds are unpredictable HMACs derived by clients.

import { DatabaseSync } from "node:sqlite";
import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as fsp from "node:fs/promises";
import * as path from "node:path";
import { SvError } from "../../packages/protocol/errors.ts";
import { base64UrlDecode, bytesToHex, hexToBytes } from "../../packages/protocol/ids.ts";
import { canonicalJson } from "../../packages/protocol/canonical.ts";
import { blake3Hex, blake3Bytes } from "../../core/crypto/hash.ts";
import { verify as verifySignature } from "../../core/crypto/device.ts";
import { envelopeDigest, signingInput, validateEnvelope, type OpEnvelope } from "../../core/crdt/ops.ts";

export interface RelayConfig {
  readonly dataDir: string;
  readonly quotaBytesPerVault: number;
  readonly quotaObjectsPerVault: number;
  readonly maxObjectBytes: number;
  readonly maxOpsPerBatch: number;
  readonly maxRequestBytes: number;
  readonly now?: () => number;
}

export const DEFAULT_RELAY_LIMITS = {
  quotaBytesPerVault: 10 * 1024 * 1024 * 1024,
  quotaObjectsPerVault: 250_000,
  maxObjectBytes: 8 * 1024 * 1024,
  maxOpsPerBatch: 500,
  maxRequestBytes: 64 * 1024 * 1024,
} as const;

interface VaultRow {
  vault_id: string;
  created_at: number;
  quota_bytes: number;
  quota_objects: number;
  head_seq: number;
  recovery_hash: string | null;
}

interface DeviceRow {
  vault_id: string;
  device_id: string;
  public_key: string; // hex
  name: string;
  added_at: number;
  revoked_at: number | null;
  last_seq: number;
  last_envelope_hash: string | null;
}

export interface AppendResult {
  readonly accepted: number;
  readonly duplicated: number;
  readonly headSeq: number;
}

export class RelayStore {
  readonly config: RelayConfig;
  private readonly db: DatabaseSync;
  private readonly objectRoot: string;
  private readonly now: () => number;

  constructor(config: RelayConfig) {
    this.config = config;
    this.now = config.now ?? (() => Date.now());
    fs.mkdirSync(path.join(config.dataDir, "objects"), { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(path.join(config.dataDir, "relay.sqlite"), { timeout: 5000 });
    this.db.exec("PRAGMA journal_mode = WAL");
    this.db.exec("PRAGMA synchronous = FULL");
    this.db.exec("PRAGMA foreign_keys = ON");
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS vaults (
        vault_id TEXT PRIMARY KEY,
        created_at INTEGER NOT NULL,
        quota_bytes INTEGER NOT NULL,
        quota_objects INTEGER NOT NULL,
        head_seq INTEGER NOT NULL DEFAULT 0,
        recovery_hash TEXT
      ) STRICT;
      CREATE TABLE IF NOT EXISTS devices (
        vault_id TEXT NOT NULL REFERENCES vaults(vault_id) ON DELETE CASCADE,
        device_id TEXT NOT NULL,
        public_key TEXT NOT NULL,
        name TEXT NOT NULL,
        added_at INTEGER NOT NULL,
        revoked_at INTEGER,
        last_seq INTEGER NOT NULL DEFAULT 0,
        last_envelope_hash TEXT,
        PRIMARY KEY (vault_id, device_id)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS ops (
        vault_id TEXT NOT NULL REFERENCES vaults(vault_id) ON DELETE CASCADE,
        server_seq INTEGER NOT NULL,
        op_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        device_seq INTEGER NOT NULL,
        envelope_json TEXT NOT NULL,
        envelope_hash TEXT NOT NULL,
        received_at INTEGER NOT NULL,
        PRIMARY KEY (vault_id, server_seq),
        UNIQUE (vault_id, op_id),
        UNIQUE (vault_id, device_id, device_seq)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS objects (
        vault_id TEXT NOT NULL REFERENCES vaults(vault_id) ON DELETE CASCADE,
        storage_object_id TEXT NOT NULL,
        bytes INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (vault_id, storage_object_id)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS nonces (
        device_id TEXT NOT NULL,
        nonce TEXT NOT NULL,
        seen_at INTEGER NOT NULL,
        PRIMARY KEY (device_id, nonce)
      ) STRICT;
    `);
    this.objectRoot = path.join(config.dataDir, "objects");
    this.ensureColumn("vaults", "recovery_hash", "TEXT");
  }

  private ensureColumn(table: string, column: string, type: string): void {
    const columns = this.db.prepare(`PRAGMA table_info(${table})`).all() as { name: string }[];
    if (!columns.some((entry) => entry.name === column)) {
      this.db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${type}`);
    }
  }

  close(): void {
    this.db.close();
  }

  // ----------------------------------------------------------------- vaults
  createVault(vaultId: string, device: { deviceId: string; publicKeyHex: string; name: string }, recoveryHash: string | null = null): void {
    const existing = this.getVault(vaultId);
    if (existing) throw new SvError("ALREADY_EXISTS", "vault already exists on this relay");
    const now = this.now();
    this.db.exec("BEGIN IMMEDIATE");
    try {
      this.db
        .prepare("INSERT INTO vaults (vault_id, created_at, quota_bytes, quota_objects, head_seq, recovery_hash) VALUES (?, ?, ?, ?, 0, ?)")
        .run(vaultId, now, this.config.quotaBytesPerVault, this.config.quotaObjectsPerVault, recoveryHash);
      this.db
        .prepare("INSERT INTO devices (vault_id, device_id, public_key, name, added_at, last_seq) VALUES (?, ?, ?, ?, ?, 0)")
        .run(vaultId, device.deviceId, device.publicKeyHex, device.name, now);
      this.db.exec("COMMIT");
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  setRecoveryHash(vaultId: string, hash: string): void {
    this.db.prepare("UPDATE vaults SET recovery_hash = ? WHERE vault_id = ?").run(hash, vaultId);
  }

  getVault(vaultId: string): VaultRow | undefined {
    return this.db.prepare("SELECT * FROM vaults WHERE vault_id = ?").get(vaultId) as VaultRow | undefined;
  }

  listVaults(): VaultRow[] {
    return this.db.prepare("SELECT * FROM vaults ORDER BY created_at").all() as unknown as VaultRow[];
  }

  // ---------------------------------------------------------------- devices
  getDevice(vaultId: string, deviceId: string): DeviceRow | undefined {
    return this.db.prepare("SELECT * FROM devices WHERE vault_id = ? AND device_id = ?").get(vaultId, deviceId) as DeviceRow | undefined;
  }

  listDevices(vaultId: string): DeviceRow[] {
    return this.db.prepare("SELECT * FROM devices WHERE vault_id = ? ORDER BY added_at").all(vaultId) as unknown as DeviceRow[];
  }

  addDevice(vaultId: string, device: { deviceId: string; publicKeyHex: string; name: string }): void {
    const vault = this.getVault(vaultId);
    if (!vault) throw new SvError("NOT_FOUND", "unknown vault");
    if (this.getDevice(vaultId, device.deviceId)) return;
    this.db
      .prepare("INSERT INTO devices (vault_id, device_id, public_key, name, added_at, last_seq) VALUES (?, ?, ?, ?, ?, 0)")
      .run(vaultId, device.deviceId, device.publicKeyHex, device.name, this.now());
  }

  /** Enrolls a device that proves possession of the vault recovery key. */
  recoverDevice(vaultId: string, proofHash: string, device: { deviceId: string; publicKeyHex: string; name: string }): void {
    const vault = this.getVault(vaultId);
    if (!vault) throw new SvError("NOT_FOUND", "unknown vault");
    if (!vault.recovery_hash) throw new SvError("PERMISSION_DENIED", "this vault has no recovery hash registered");
    if (vault.recovery_hash !== proofHash) throw new SvError("PERMISSION_DENIED", "invalid recovery proof");
    this.addDevice(vaultId, device);
  }

  revokeDevice(vaultId: string, deviceId: string): void {
    this.db.prepare("UPDATE devices SET revoked_at = ? WHERE vault_id = ? AND device_id = ? AND revoked_at IS NULL").run(this.now(), vaultId, deviceId);
  }

  /** Rejects devices that are unknown to this vault or explicitly revoked. */
  requireActiveDevice(vaultId: string, deviceId: string): DeviceRow {
    const device = this.getDevice(vaultId, deviceId);
    if (!device) throw new SvError("PERMISSION_DENIED", "device is not a member of this vault");
    if (device.revoked_at !== null) throw new SvError("DEVICE_REVOKED", "device has been revoked");
    return device;
  }

  // ------------------------------------------------------------------- ops
  headSeq(vaultId: string): number {
    return Number(this.getVault(vaultId)?.head_seq ?? 0);
  }

  appendOps(vaultId: string, envelopes: OpEnvelope[]): AppendResult {
    const vault = this.getVault(vaultId);
    if (!vault) throw new SvError("NOT_FOUND", "unknown vault");
    if (envelopes.length === 0) return { accepted: 0, duplicated: 0, headSeq: vault.head_seq };
    if (envelopes.length > this.config.maxOpsPerBatch) {
      throw new SvError("UNSUPPORTED_OPERATION", `a batch may contain at most ${this.config.maxOpsPerBatch} operations`);
    }
    let accepted = 0;
    let duplicated = 0;
    this.db.exec("BEGIN IMMEDIATE");
    try {
      let head = vault.head_seq;
      for (const raw of envelopes) {
        const envelope = validateEnvelope(raw);
        const existing = this.db
          .prepare("SELECT envelope_hash FROM ops WHERE vault_id = ? AND op_id = ?")
          .get(vaultId, envelope.op_id) as { envelope_hash: string } | undefined;
        const hash = envelopeDigest(envelope);
        if (existing) {
          if (existing.envelope_hash === hash) {
            duplicated++;
            continue; // idempotent retry
          }
          throw new SvError("ALREADY_EXISTS", "an operation with this id but different content already exists");
        }
        if (envelope.vault_id !== vaultId) {
          throw new SvError("PERMISSION_DENIED", "operation belongs to a different vault");
        }
        const device = this.requireActiveDevice(vaultId, envelope.device_id);
        if (envelope.seq !== device.last_seq + 1) {
          throw new SvError("DEPENDENCY_MISSING", `expected device sequence ${device.last_seq + 1} but received ${envelope.seq}`, {
            details: { expected: device.last_seq + 1, received: envelope.seq },
          });
        }
        if (envelope.prev !== device.last_envelope_hash) {
          throw new SvError("PERMISSION_DENIED", "operation chain does not match the previous operation for this device");
        }
        if (bytesToHex(blake3BytesOfBase64(envelope.payload)) !== envelope.payload_blake3) {
          throw new SvError("HASH_MISMATCH", "operation payload hash mismatch");
        }
        let signature: Uint8Array;
        try {
          signature = base64UrlDecode(envelope.sig);
        } catch {
          throw new SvError("PERMISSION_DENIED", "operation signature encoding is invalid");
        }
        const signingPayload = {
          protocol: envelope.protocol,
          vault_id: envelope.vault_id,
          device_id: envelope.device_id,
          seq: envelope.seq,
          op_id: envelope.op_id,
          prev: envelope.prev,
          nonce: envelope.nonce,
          payload_blake3: envelope.payload_blake3,
        };
        if (!verifySignature(signature, signingInput(signingPayload), hexToBytes(device.public_key))) {
          throw new SvError("PERMISSION_DENIED", "operation signature is invalid");
        }
        head += 1;
        this.db
          .prepare(
            "INSERT INTO ops (vault_id, server_seq, op_id, device_id, device_seq, envelope_json, envelope_hash, received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
          )
          .run(vaultId, head, envelope.op_id, envelope.device_id, envelope.seq, canonicalJson(envelope as unknown as Record<string, unknown>), hash, this.now());
        this.db
          .prepare("UPDATE devices SET last_seq = ?, last_envelope_hash = ? WHERE vault_id = ? AND device_id = ?")
          .run(envelope.seq, hash, vaultId, envelope.device_id);
        accepted++;
      }
      this.db.prepare("UPDATE vaults SET head_seq = ? WHERE vault_id = ?").run(head, vaultId);
      this.db.exec("COMMIT");
      return { accepted, duplicated, headSeq: head };
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  fetchOps(vaultId: string, sinceSeq: number, limit: number): { envelopes: { serverSeq: number; envelope: OpEnvelope }[]; headSeq: number } {
    const headSeq = this.headSeq(vaultId);
    const rows = this.db
      .prepare("SELECT server_seq, envelope_json FROM ops WHERE vault_id = ? AND server_seq > ? ORDER BY server_seq LIMIT ?")
      .all(vaultId, sinceSeq, Math.min(limit, 500)) as { server_seq: number; envelope_json: string }[];
    return {
      envelopes: rows.map((row) => ({ serverSeq: Number(row.server_seq), envelope: JSON.parse(row.envelope_json) as OpEnvelope })),
      headSeq,
    };
  }

  // ---------------------------------------------------------------- objects
  private objectPath(vaultId: string, storageObjectId: string): string {
    if (!/^[0-9a-f]{64}$/u.test(storageObjectId)) throw new SvError("PERMISSION_DENIED", "invalid storage object id");
    return path.join(this.objectRoot, vaultId, storageObjectId.slice(0, 2), storageObjectId);
  }

  async putObject(vaultId: string, storageObjectId: string, bytes: Uint8Array): Promise<{ created: boolean; bytes: number }> {
    if (!this.getVault(vaultId)) throw new SvError("NOT_FOUND", "unknown vault");
    if (bytes.length === 0) throw new SvError("UNSUPPORTED_OPERATION", "empty objects are not accepted");
    if (bytes.length > this.config.maxObjectBytes) throw new SvError("QUOTA_EXCEEDED", "object exceeds the maximum size");
    const existing = this.db
      .prepare("SELECT bytes FROM objects WHERE vault_id = ? AND storage_object_id = ?")
      .get(vaultId, storageObjectId) as { bytes: number } | undefined;
    if (existing) {
      const stat = await fsp.stat(this.objectPath(vaultId, storageObjectId)).catch(() => null);
      if (stat && Number(existing.bytes) === stat.size) return { created: false, bytes: stat.size };
      throw new SvError("CORRUPT_METADATA", "object record exists without matching bytes");
    }
    const usage = this.db.prepare("SELECT COALESCE(SUM(bytes), 0) AS total, COUNT(*) AS n FROM objects WHERE vault_id = ?").get(vaultId) as { total: number; n: number };
    const vault = this.getVault(vaultId)!;
    if (Number(usage.n) + 1 > vault.quota_objects) throw new SvError("QUOTA_EXCEEDED", "vault object quota exceeded");
    if (Number(usage.total) + bytes.length > vault.quota_bytes) throw new SvError("QUOTA_EXCEEDED", "vault byte quota exceeded");
    const target = this.objectPath(vaultId, storageObjectId);
    const dir = path.dirname(target);
    await fsp.mkdir(dir, { recursive: true, mode: 0o700 });
    const temp = path.join(dir, `.${bytesToHex(randomBytes(6))}.part`);
    try {
      const handle = await fsp.open(temp, "wx", 0o600);
      try {
        await handle.writeFile(bytes);
        await handle.sync();
      } finally {
        await handle.close();
      }
      await fsp.rename(temp, target);
    } catch (error) {
      await fsp.rm(temp, { force: true }).catch(() => undefined);
      if ((error as NodeJS.ErrnoException).code === "ENOSPC") throw new SvError("QUOTA_EXCEEDED", "relay storage is full");
      throw error;
    }
    this.db
      .prepare("INSERT INTO objects (vault_id, storage_object_id, bytes, created_at) VALUES (?, ?, ?, ?)")
      .run(vaultId, storageObjectId, bytes.length, this.now());
    return { created: true, bytes: bytes.length };
  }

  async getObject(vaultId: string, storageObjectId: string): Promise<Uint8Array | null> {
    if (!this.getVault(vaultId)) throw new SvError("NOT_FOUND", "unknown vault");
    try {
      return await fsp.readFile(this.objectPath(vaultId, storageObjectId));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw error;
    }
  }

  async hasObject(vaultId: string, storageObjectId: string): Promise<boolean> {
    if (!this.getVault(vaultId)) throw new SvError("NOT_FOUND", "unknown vault");
    const stat = await fsp.stat(this.objectPath(vaultId, storageObjectId)).catch(() => null);
    return stat !== null;
  }

  missingObjects(vaultId: string, ids: string[]): string[] {
    if (!this.getVault(vaultId)) throw new SvError("NOT_FOUND", "unknown vault");
    if (ids.length > 10_000) throw new SvError("UNSUPPORTED_OPERATION", "too many object ids in one request");
    const stmt = this.db.prepare("SELECT 1 AS x FROM objects WHERE vault_id = ? AND storage_object_id = ?");
    const present = new Set<string>();
    for (const id of ids) if (stmt.get(vaultId, id)) present.add(id);
    return ids.filter((id) => !present.has(id));
  }

  stats(vaultId: string): { headSeq: number; devices: number; objects: number; bytes: number } {
    const vault = this.getVault(vaultId);
    if (!vault) throw new SvError("NOT_FOUND", "unknown vault");
    const objects = this.db.prepare("SELECT COUNT(*) AS n, COALESCE(SUM(bytes),0) AS total FROM objects WHERE vault_id = ?").get(vaultId) as { n: number; total: number };
    const devices = this.db.prepare("SELECT COUNT(*) AS n FROM devices WHERE vault_id = ? AND revoked_at IS NULL").get(vaultId) as { n: number };
    return { headSeq: Number(vault.head_seq), devices: Number(devices.n), objects: Number(objects.n), bytes: Number(objects.total) };
  }

  // ---------------------------------------------------------------- nonces
  rememberNonce(deviceId: string, nonce: string, now = this.now()): void {
    const result = this.db.prepare("INSERT OR IGNORE INTO nonces (device_id, nonce, seen_at) VALUES (?, ?, ?)").run(deviceId, nonce, now);
    if (Number(result.changes) === 0) throw new SvError("PERMISSION_DENIED", "request nonce has already been used (replay?)");
    if (Math.random() < 0.01) this.db.prepare("DELETE FROM nonces WHERE seen_at < ?").run(now - 15 * 60 * 1000);
  }
}

function blake3BytesOfBase64(base64url: string): Uint8Array {
  const bytes = Buffer.from(base64url.replaceAll("-", "+").replaceAll("_", "/"), "base64");
  return blake3Bytes(new Uint8Array(bytes));
}
