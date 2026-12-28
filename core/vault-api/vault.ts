// The Vault: the single entry point used by the CLI, the relay client, tests and
// (through the WASM subset) the browser.  Every mutation becomes a signed
// operation; every read is verified against the content hash.

import * as fs from "node:fs/promises";
import { existsSync } from "node:fs";
import * as path from "node:path";
import { blake3 } from "@noble/hashes/blake3.js";
import { blake3Bytes, blake3Hex } from "../crypto/hash.ts";
import { encryptObject } from "../crypto/aead.ts";
import { createKeyFile, deriveVaultKeys, unlockKeyFile, validateKeyFile, type Argon2Params, type VaultKeyFile, type VaultKeys } from "../crypto/keys.ts";
import { generateDeviceKeypair, openDeviceKey, sealDeviceKey, sign, verify, type DeviceKeypair, type EncryptedDeviceKey } from "../crypto/device.ts";
import { canonicalBytes, canonicalJson } from "../../packages/protocol/canonical.ts";
import {
  SvError, bytesToHex, formatOpId, isVaultId, newFileId, newVaultId, shortId,
} from "../protocol/ids-shim.ts";
import { DEFAULT_CHUNKER, buildManifest, validateManifest, type ChunkerParams, type FileManifest } from "../model/manifest.ts";
import { compareHlc, decodeHlc, encodeHlc, hlcNow, maxHlc, type Hlc } from "../model/hlc.ts";
import { conflictPath, basename as pathBasename, dirname as pathDirname, escapeLike, isInside, joinPath, likePrefix, normalizeVaultPath, pathKey } from "../model/path.ts";
import { VaultDb } from "../metadata/db.ts";
import { Repo, type FileRow, type VersionRow } from "../metadata/repo.ts";
import { ObjectStore } from "../cas/objects.ts";
import { bufferSource, chunkAndStore, fileBlockSource } from "../cas/chunker.ts";
import { applyOperation, type ApplyContext } from "../crdt/apply.ts";
import { canonicalOpPayload, createEnvelope, formatPathForOp, opPayload, type OpEnvelope, type VaultOp } from "../crdt/ops.ts";
import { detectContentConflict, conflictId } from "../crdt/conflicts.ts";
import { extractText, isIndexableText } from "../indexer/text.ts";
import { detectContentType, baseName } from "./mime.ts";
import { atomicWriteFile, pathExists, readJsonFile } from "./fsutil.ts";
import { bootstrapVault } from "./join.ts";
import { crashPoint } from "../testing/faults.ts";

export const VAULT_FORMAT_VERSION = 1;
const CONFIG_FILE = "vault.json";
const KEY_FILE = "vault.key";
const DEVICE_DIR = "devices";

interface VaultConfig {
  readonly format_version: 1;
  readonly vault_id: string;
  readonly created_at: number;
  readonly device_id: string;
  readonly device_name: string;
}

export interface CreateVaultOptions {
  readonly dir: string;
  readonly passphrase: string;
  readonly deviceName?: string;
  readonly kdf?: Partial<Argon2Params>;
  readonly chunker?: ChunkerParams;
  readonly now?: () => number;
}

export interface OpenVaultOptions {
  readonly dir: string;
  readonly passphrase: string;
  readonly now?: () => number;
}

export interface ImportOptions {
  readonly path?: string;
  readonly tags?: readonly string[];
  readonly contentType?: string;
  readonly autoRename?: boolean;
  readonly pin?: boolean;
  readonly onProgress?: (bytes: number) => void;
  readonly fileId?: string;
}

export interface ImportResult {
  readonly fileId: string;
  readonly versionId: string;
  readonly path: string;
  readonly size: number;
  readonly contentBlake3: string;
  readonly created: boolean;
}

export interface DirectoryImportResult {
  readonly imported: number;
  readonly skipped: number;
  readonly files: { path: string; fileId: string; versionId: string; size: number }[];
}

export type LocalAvailability = "local" | "partial" | "remote";

export interface FileEntry {
  readonly fileId: string;
  readonly versionId: string;
  readonly path: string | null;
  readonly size: number;
  readonly contentType: string;
  readonly contentBlake3: string;
  readonly tags: readonly string[];
  readonly status: LocalAvailability;
  readonly pinned: boolean;
  readonly deleted: boolean;
  readonly hasConflict: boolean;
  readonly createdHlc: string;
  /** HLC of the visible version (used for modified-time filters). */
  readonly modifiedHlc: string;
}

export interface SearchQuery {
  readonly text?: string;
  readonly tags?: readonly string[];
  readonly contentType?: string;
  readonly minSize?: number;
  readonly maxSize?: number;
  readonly modifiedAfter?: number;
  readonly modifiedBefore?: number;
  readonly hasConflict?: boolean;
  readonly localOnly?: boolean;
  readonly includeDeleted?: boolean;
  readonly limit?: number;
}

export interface SearchHit {
  readonly fileId: string;
  readonly versionId: string;
  readonly path: string | null;
  readonly size: number;
  readonly contentType: string;
  readonly tags: readonly string[];
  readonly status: LocalAvailability;
  readonly snippet: string | null;
  readonly indexStale: boolean;
}

export interface ConflictRecord {
  readonly id: string;
  readonly kind: string;
  readonly fileId: string | null;
  readonly summary: string;
  readonly versionA: string | null;
  readonly versionB: string | null;
  readonly path: string | null;
  readonly detectedHlc: string;
}

export interface DeviceInfo {
  readonly deviceId: string;
  readonly name: string;
  readonly publicKey: string;
  readonly addedAt: number;
  readonly revokedAt: number | null;
  readonly isSelf: boolean;
}

export interface VerifyIssue {
  readonly severity: "error" | "warning";
  readonly kind:
    | "missing_object" | "chunk_mac_failed" | "content_hash_mismatch" | "manifest_invalid"
    | "manifest_missing" | "orphan_object" | "index_missing" | "index_stale" | "chunk_not_referenced";
  readonly detail: string;
  readonly fileId?: string;
  readonly versionId?: string;
  readonly chunkId?: string;
}

export interface VerifyReport {
  readonly checkedVersions: number;
  readonly checkedChunks: number;
  readonly deep: boolean;
  readonly issues: readonly VerifyIssue[];
  readonly orphanObjects: readonly string[];
  readonly ok: boolean;
}

export interface BackupReport {
  readonly dir: string;
  readonly vaultId: string;
  readonly files: number;
  readonly objects: number;
  readonly bytes: number;
  readonly databaseBlake3: string;
  readonly createdAt: number;
}

export class Vault {
  readonly dir: string;
  readonly vaultId: string;
  readonly device: DeviceKeypair;
  readonly config: VaultConfig;
  readonly keys: VaultKeys;
  private readonly keyFile: VaultKeyFile;
  private readonly database: VaultDb;
  private readonly repository: Repo;
  private readonly objectStore: ObjectStore;
  private readonly chunker: ChunkerParams;
  private readonly clock: () => number;
  private locked = false;
  private applyContext: ApplyContext;

  private constructor(init: {
    dir: string;
    config: VaultConfig;
    keys: VaultKeys;
    keyFile: VaultKeyFile;
    device: DeviceKeypair;
    db: VaultDb;
    chunker: ChunkerParams;
    clock: () => number;
  }) {
    this.dir = init.dir;
    this.config = init.config;
    this.vaultId = init.config.vault_id;
    this.keys = init.keys;
    this.keyFile = init.keyFile;
    this.device = init.device;
    this.database = init.db;
    this.repository = new Repo(init.db);
    this.repository.setLocalDevice(init.device.deviceId);
    this.chunker = init.chunker;
    this.clock = init.clock;
    this.objectStore = new ObjectStore({
      root: init.dir,
      vaultId: this.vaultId,
      contentKey: init.keys.contentKey,
      dedupKey: init.keys.dedupKey,
    });
    this.applyContext = {
      repo: this.repository,
      localDeviceId: this.device.deviceId,
      now: this.clock(),
      chunkPresent: (chunkId) => this.objectStore.chunkPresentSync(chunkId),
      storageObjectIdFor: (chunkId) => this.objectStore.storageObjectIdForChunk(chunkId),
      observeHlc: (hlc) => this.observeHlc(hlc),
    };
  }

  // --------------------------------------------------------------- lifecycle
  static async create(options: CreateVaultOptions): Promise<Vault> {
    const dir = path.resolve(options.dir);
    const clock = options.now ?? (() => Date.now());
    if (existsSync(dir)) {
      const entries = await fs.readdir(dir);
      if (entries.length > 0) throw new SvError("ALREADY_EXISTS", `directory ${dir} is not empty`);
    } else {
      await fs.mkdir(dir, { recursive: true, mode: 0o700 });
    }
    const vaultId = newVaultId();
    const { keyFile, keys } = createKeyFile(options.passphrase, vaultId, options.kdf ?? {});
    const device = generateDeviceKeypair();
    const deviceName = options.deviceName ?? "this device";
    const config: VaultConfig = {
      format_version: VAULT_FORMAT_VERSION,
      vault_id: vaultId,
      created_at: clock(),
      device_id: device.deviceId,
      device_name: deviceName,
    };
    await atomicWriteFile(path.join(dir, CONFIG_FILE), `${canonicalJson(config as unknown as Record<string, unknown>)}\n`);
    await atomicWriteFile(path.join(dir, KEY_FILE), `${JSON.stringify(keyFile, null, 2)}\n`);
    await fs.mkdir(path.join(dir, DEVICE_DIR), { recursive: true, mode: 0o700 });
    const sealed = sealDeviceKey(device, keys.deviceWrapKey);
    await atomicWriteFile(path.join(dir, DEVICE_DIR, `${device.deviceId}.key`), `${JSON.stringify(sealed, null, 2)}\n`);
    const db = VaultDb.open({ dbPath: path.join(dir, "metadata.sqlite"), backupDir: path.join(dir, "backups") });
    const vault = new Vault({
      dir,
      config,
      keys,
      keyFile,
      device,
      db,
      chunker: options.chunker ?? DEFAULT_CHUNKER,
      clock,
    });
    db.tx(() => {
      vault.repository.setMeta("vault_id", vaultId);
      vault.repository.setMeta("device_id", device.deviceId);
      vault.repository.setMeta("format_version", String(VAULT_FORMAT_VERSION));
      vault.repository.setMeta("created_at", String(config.created_at));
      vault.repository.setMeta("chunker", canonicalJson(vault.chunker as unknown as Record<string, unknown>));
      vault.repository.upsertDevice({
        device_id: device.deviceId,
        public_key: bytesToHex(device.publicKey),
        name: deviceName,
        added_at: config.created_at,
        added_by: null,
      });
      vault.repository.setMeta("hlc", encodeHlc(hlcNow(null, device.deviceId, clock())));
    });
    await vault.objectStore.init();
    return vault;
  }

  /**
   * Creates a vault directory for a device that already holds the vault master
   * key (a paired device or a restored recovery kit).  The device gets its own
   * signing key and its own passphrase-protected key file.
   */
  static async createJoined(options: {
    dir: string;
    passphrase: string;
    vaultId: string;
    masterKey: Uint8Array;
    deviceName?: string;
    kdf?: Partial<Argon2Params>;
    chunker?: ChunkerParams;
    now?: () => number;
    trustedPeer?: { deviceId: string; publicKeyHex: string; name: string };
    deviceKeypair?: { privateKey: Uint8Array; publicKey: Uint8Array };
  }): Promise<Vault> {
    const boot = await bootstrapVault({
      dir: options.dir,
      passphrase: options.passphrase,
      vaultId: options.vaultId,
      masterKey: options.masterKey,
      ...(options.deviceName !== undefined ? { deviceName: options.deviceName } : {}),
      ...(options.kdf !== undefined ? { kdf: options.kdf } : {}),
      ...(options.chunker !== undefined ? { chunker: options.chunker } : {}),
      ...(options.now !== undefined ? { now: options.now } : {}),
      ...(options.deviceKeypair !== undefined ? { deviceKeypair: options.deviceKeypair } : {}),
    });
    const clock = options.now ?? (() => Date.now());
    if (options.trustedPeer) {
      const { trustDevice } = await import("./join.ts");
      boot.db.tx(() => {
        trustDevice(boot.repo, options.trustedPeer!.deviceId, options.trustedPeer!.publicKeyHex, options.trustedPeer!.name, clock());
      });
    }
    const vault = new Vault({
      dir: boot.dir,
      config: boot.config as unknown as VaultConfig,
      keys: boot.keys,
      keyFile: boot.keyFile,
      device: boot.device,
      db: boot.db,
      chunker: boot.chunker,
      clock,
    });
    await vault.objectStore.init();
    return vault;
  }

  static async open(options: OpenVaultOptions): Promise<Vault> {
    const dir = path.resolve(options.dir);
    const clock = options.now ?? (() => Date.now());
    const config = await readJsonFile<VaultConfig>(path.join(dir, CONFIG_FILE), "vault configuration");
    if (config.format_version !== VAULT_FORMAT_VERSION) {
      throw new SvError("UNSUPPORTED_OPERATION", `vault format version ${String(config.format_version)} is not supported`);
    }
    if (!isVaultId(config.vault_id)) throw new SvError("CORRUPT_METADATA", "vault id in configuration is invalid");
    const keyFile = validateKeyFile(await readJsonFile<unknown>(path.join(dir, KEY_FILE), "vault key file"));
    if (keyFile.vault_id !== config.vault_id) throw new SvError("CORRUPT_METADATA", "key file belongs to a different vault");
    const keys = unlockKeyFile(options.passphrase, keyFile);
    const sealed = await readJsonFile<EncryptedDeviceKey>(path.join(dir, DEVICE_DIR, `${config.device_id}.key`), "device key");
    const device = openDeviceKey(sealed, keys.deviceWrapKey);
    const db = VaultDb.open({ dbPath: path.join(dir, "metadata.sqlite"), backupDir: path.join(dir, "backups") });
    const chunker = loadStoredChunker(db);
    const vault = new Vault({ dir, config, keys, keyFile, device, db, chunker, clock });
    const storedVaultId = vault.repository.getMeta("vault_id");
    if (storedVaultId !== config.vault_id) {
      db.close();
      throw new SvError("CORRUPT_METADATA", "vault database belongs to a different vault");
    }
    if (!vault.repository.getMeta("device_id")) {
      // Upgraded from schema < v8: the cached chunk counts were device-agnostic.
      vault.repository.setMeta("device_id", device.deviceId);
      vault.repository.recomputeAllFileStats(device.deviceId);
    }
    await vault.objectStore.init();
    return vault;
  }

  get keysFile(): VaultKeyFile {
    return this.keyFile;
  }

  get db(): VaultDb {
    return this.database;
  }

  get repo(): Repo {
    return this.repository;
  }

  get objects(): ObjectStore {
    return this.objectStore;
  }

  get deviceId(): string {
    return this.device.deviceId;
  }

  private assertUnlocked(): void {
    if (this.locked) throw new SvError("VAULT_LOCKED", "vault is locked");
  }

  async lock(): Promise<void> {
    if (this.locked) return;
    this.locked = true;
    this.database.close();
    for (const key of Object.values(this.keys)) key.fill(0);
    this.device.privateKey.fill(0);
  }

  // ------------------------------------------------------------------- clock
  private storedHlc(): Hlc | null {
    const encoded = this.repository.getMeta("hlc");
    if (!encoded) return null;
    try {
      return decodeHlc(encoded);
    } catch {
      return null;
    }
  }

  private nextHlc(): Hlc {
    const next = hlcNow(this.storedHlc(), this.device.deviceId, this.clock());
    this.repository.setMeta("hlc", encodeHlc(next));
    return next;
  }

  private observeHlc(remote: Hlc): void {
    const current = this.storedHlc();
    const merged = maxHlc(current, remote);
    if (!merged) return;
    if (!current || compareHlc(merged, current) > 0) this.repository.setMeta("hlc", encodeHlc(merged));
  }

  /** Current observed HLC; used by the sync engine for diagnostics. */
  currentHlc(): Hlc | null {
    return this.storedHlc();
  }

  // -------------------------------------------------------------- operations
  private commitOp(op: VaultOp): { opId: string; hlc: Hlc; envelope: OpEnvelope } {
    this.assertUnlocked();
    return this.database.tx(() => {
      const hlc = this.nextHlc();
      const seq = this.repository.maxSeq(this.device.deviceId) + 1;
      const prev = this.repository.lastEnvelopeHash(this.device.deviceId);
      const payload = opPayload(op, hlc, this.device.deviceId);
      const { envelope, envelopeHash } = createEnvelope(payload, {
        vaultId: this.vaultId,
        deviceId: this.device.deviceId,
        seq,
        prev,
        opKey: this.keys.opKey,
        privateKey: this.device.privateKey,
        sign,
        encrypt: (key, plaintext, aad) => encryptObject(key, plaintext, aad).bytes,
      });
      this.applyContext = { ...this.applyContext, now: this.clock() };
      const result = applyOperation(this.applyContext, {
        op,
        hlc,
        opId: formatOpId(this.device.deviceId, seq),
        deviceId: this.device.deviceId,
        seq,
        payloadJson: canonicalOpPayload(payload),
        envelopeJson: canonicalJson(envelope as unknown as Record<string, unknown>),
        envelopeHash,
        prevHash: prev,
        origin: "local",
      });
      if (!result.applied) throw new SvError("CORRUPT_METADATA", "local operation was not applied (duplicate sequence?)");
      return { opId: result.opId, hlc, envelope };
    });
  }

  /** Applies an already verified remote operation inside one transaction. */
  applyRemote(input: {
    op: VaultOp;
    hlc: Hlc;
    opId: string;
    deviceId: string;
    seq: number;
    payloadJson: string;
    envelopeJson: string;
    envelopeHash: string;
    prevHash: string | null;
  }): { applied: boolean; duplicate: boolean; effects: readonly string[] } {
    this.assertUnlocked();
    return this.database.tx(() => {
      this.applyContext = { ...this.applyContext, now: this.clock() };
      return applyOperation(this.applyContext, { ...input, origin: "remote" });
    });
  }

  // ------------------------------------------------------------------ files
  private isActiveDirectory(key: string): boolean {
    return this.repository.db.get("SELECT 1 AS x FROM directories WHERE path_key = ? AND deleted_hlc IS NULL", key) !== undefined;
  }

  /** True when a file occupies this exact path or any ancestor of it. */
  private fileOccupiesKeyOrAncestor(key: string): boolean {
    const parts = key.split("/");
    for (let index = 1; index <= parts.length; index++) {
      const prefix = parts.slice(0, index).join("/");
      if (this.repository.activeRegistrations(prefix).length > 0) return true;
    }
    return false;
  }

  /** True when an active path exists underneath this key (so the key is a directory). */
  private hasDescendantPaths(key: string): boolean {
    return this.repository.db.get<{ x: number }>("SELECT 1 AS x FROM active_paths WHERE path_key LIKE ? ESCAPE '\\' LIMIT 1", likePrefix(key)) !== undefined;
  }

  private assertNamespaceAvailable(target: string, fileId: string): void {
    const key = pathKey(target);
    const ancestors = key.split("/");
    for (let index = 1; index < ancestors.length; index++) {
      const ancestorKey = ancestors.slice(0, index).join("/");
      const occupant = this.repository.activeRegistrations(ancestorKey).filter((registration) => registration.fileId !== fileId);
      if (occupant.length > 0) {
        throw new SvError("NAME_CONFLICT", `a file already occupies an ancestor of ${JSON.stringify(target)}`, {
          hint: "文件与目录不能嵌套冲突；重命名/删除占用该路径的文件。",
        });
      }
    }
  }

  private resolveFreePath(target: string, fileId: string, autoRename: boolean): string {
    this.assertNamespaceAvailable(target, fileId);
    const key = pathKey(target);
    const existing = this.repository.activeRegistrations(key).filter((r) => r.fileId !== fileId);
    const isDirectory = this.isActiveDirectory(key) || this.hasDescendantPaths(key);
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
      const candidate = conflictPath(target, this.device.deviceId, attempt);
      const candidateKey = pathKey(candidate);
      if (this.repository.activeRegistrations(candidateKey).length === 0 && !this.isActiveDirectory(candidateKey) && !this.hasDescendantPaths(candidateKey)) return candidate;
    }
    throw new SvError("NAME_CONFLICT", "could not find a free conflict path");
  }

  async importFile(localPath: string, options: ImportOptions = {}): Promise<ImportResult> {
    this.assertUnlocked();
    const stat = await fs.lstat(localPath);
    if (stat.isSymbolicLink()) {
      throw new SvError("UNSUPPORTED_OPERATION", "symbolic links are not imported in v1", { hint: "复制目标内容后再导入。" });
    }
    if (!stat.isFile()) throw new SvError("UNSUPPORTED_OPERATION", "only regular files can be imported");
    const targetPath = normalizeVaultPath(options.path ?? path.basename(localPath));
    const freePath = this.resolveFreePath(targetPath, options.fileId ?? "", options.autoRename ?? false);
    const head = await readHead(localPath, 8192);
    const contentType = options.contentType ?? detectContentType(freePath, head);
    crashPoint("import.before-chunks");
    const result = await chunkAndStore(fileBlockSource(localPath), this.chunker, this.objectStore, options.onProgress);
    crashPoint("import.after-chunks");
    const fileId = options.fileId ?? newFileId();
    const manifest = buildManifest({
      fileId,
      contentBlake3: result.contentBlake3,
      size: result.size,
      chunker: this.chunker,
      chunks: result.chunks.map((c) => ({ ordinal: c.ordinal, chunkId: c.chunkId, plainSize: c.plainSize, storedSize: c.storedSize })),
      contentType,
      createdBy: this.device.deviceId,
    });
    const existingFile = this.repository.getFile(fileId);
    const parents = existingFile ? this.parentsForWrite(fileId) : [];
    const versionOp: VaultOp = {
      kind: "version.put",
      file_id: fileId,
      version_id: manifest.version_id,
      parent_ids: parents,
      size: manifest.size,
      content_blake3: manifest.content_blake3,
      content_type: manifest.content_type,
      chunker: manifest.chunker,
      chunks: manifest.chunks.map((c) => ({ chunk_id: c.chunk_id, plain_size: c.plain_size })),
    };
    // One transaction for the whole logical import: after a crash the vault
    // holds either no file or a complete file, never a file record without a
    // version ("half file").
    this.database.tx(() => {
      if (!existingFile) {
        this.commitOp({ kind: "file.create", file_id: fileId, path: freePath, content_type: contentType });
        crashPoint("import.after-create");
      } else {
        this.commitOp({ kind: "path.register", file_id: fileId, path: freePath });
      }
      this.commitOp(versionOp);
      if (options.tags) {
        for (const tag of options.tags) this.commitOp({ kind: "tag.add", file_id: fileId, tag });
      }
      if (options.pin) {
        for (const chunk of manifest.chunks) this.repository.setPinned(chunk.chunk_id, this.device.deviceId, true);
      }
    });
    crashPoint("import.after-version");
    const versionId = manifest.version_id;
    await this.processIndexJobs();
    const storedPath = this.repository.displayPathFor(fileId) ?? freePath;
    return {
      fileId,
      versionId,
      path: storedPath,
      size: manifest.size,
      contentBlake3: manifest.content_blake3,
      created: !existingFile,
    };
  }

  async importDirectory(localDir: string, options: { destPath?: string; autoRename?: boolean; onFile?: (path: string) => void } = {}): Promise<DirectoryImportResult> {
    this.assertUnlocked();
    const stat = await fs.stat(localDir);
    if (!stat.isDirectory()) throw new SvError("UNSUPPORTED_OPERATION", "importDirectory expects a directory");
    const root = path.resolve(localDir);
    const base = options.destPath ? normalizeVaultPath(options.destPath) : pathBasename(root);
    const files: DirectoryImportResult["files"][number][] = [];
    let skipped = 0;
    await this.ensureDirectory(base);
    const walk = async (current: string, relative: string): Promise<void> => {
      const entries = await fs.readdir(current, { withFileTypes: true });
      entries.sort((a, b) => a.name.localeCompare(b.name));
      for (const entry of entries) {
        if (entry.name.startsWith(".") && entry.name !== ".gitignore") {
          // Hidden files are skipped by default (documented behavior).
          skipped++;
          continue;
        }
        const local = path.join(current, entry.name);
        const target = relative === "" ? entry.name : `${relative}/${entry.name}`;
        if (entry.isSymbolicLink()) {
          skipped++;
          continue;
        }
        if (entry.isDirectory()) {
          await this.ensureDirectory(`${base}/${target}`);
          await walk(local, target);
        } else if (entry.isFile()) {
          const imported = await this.importFile(local, { path: `${base}/${target}`, autoRename: options.autoRename ?? false });
          files.push({ path: imported.path, fileId: imported.fileId, versionId: imported.versionId, size: imported.size });
          options.onFile?.(imported.path);
        } else {
          skipped++;
        }
      }
    };
    await walk(root, "");
    return { imported: files.length, skipped, files };
  }

  async ensureDirectory(target: string): Promise<void> {
    const normalized = normalizeVaultPath(target);
    if (this.fileOccupiesKeyOrAncestor(pathKey(normalized))) {
      throw new SvError("NAME_CONFLICT", `path ${JSON.stringify(normalized)} is inside an existing file`, {
        hint: "目录不能位于文件路径之下；先移动占用该路径的文件。",
      });
    }
    const occupied = this.repository.activeRegistrations(pathKey(normalized));
    if (occupied.length > 0) {
      throw new SvError("NAME_CONFLICT", `path ${JSON.stringify(normalized)} is already used by a file`, {
        hint: "目录与文件不能共用同一个路径；先移动该文件。",
      });
    }
    const parts = normalized.split("/");
    for (let i = 1; i <= parts.length; i++) {
      const prefix = parts.slice(0, i).join("/");
      const key = pathKey(prefix);
      const exists = this.repository.db.get("SELECT 1 AS x FROM directories WHERE path_key = ? AND deleted_hlc IS NULL", key);
      if (!exists) this.commitOp({ kind: "directory.create", path: prefix });
    }
  }

  async mkdir(target: string): Promise<void> {
    const normalized = normalizeVaultPath(target);
    const key = pathKey(normalized);
    if (this.repository.db.get("SELECT 1 AS x FROM directories WHERE path_key = ? AND deleted_hlc IS NULL", key)) {
      throw new SvError("ALREADY_EXISTS", `directory ${JSON.stringify(normalized)} already exists`);
    }
    if (this.repository.activeRegistrations(key).length > 0) throw new SvError("NAME_CONFLICT", "a file already uses this path");
    await this.ensureDirectory(normalized);
  }

  async writeFileAtPath(target: string, data: Uint8Array | AsyncIterable<Uint8Array>, options: { contentType?: string; autoRename?: boolean } = {}): Promise<ImportResult> {
    this.assertUnlocked();
    const normalized = normalizeVaultPath(target);
    const key = pathKey(normalized);
    const winner = this.repository.activeRegistrations(key)[0];
    const fileId = winner?.fileId ?? newFileId();
    const source = data instanceof Uint8Array ? bufferSource(data) : data;
    const head = data instanceof Uint8Array ? data.subarray(0, 8192) : undefined;
    const contentType = options.contentType ?? detectContentType(normalized, head);
    const result = await chunkAndStore(source, this.chunker, this.objectStore);
    const existingFile = this.repository.getFile(fileId);
    const storedPath = this.resolveFreePath(normalized, fileId, options.autoRename ?? false);
    const parents = this.parentsForWrite(fileId);
    const manifest = buildManifest({
      fileId,
      contentBlake3: result.contentBlake3,
      size: result.size,
      chunker: this.chunker,
      chunks: result.chunks.map((c) => ({ ordinal: c.ordinal, chunkId: c.chunkId, plainSize: c.plainSize, storedSize: c.storedSize })),
      contentType,
      createdBy: this.device.deviceId,
      parentVersionIds: parents,
    });
    this.database.tx(() => {
      if (!existingFile) this.commitOp({ kind: "file.create", file_id: fileId, path: storedPath, content_type: contentType });
      this.commitOp({
        kind: "version.put",
        file_id: fileId,
        version_id: manifest.version_id,
        parent_ids: parents,
        size: manifest.size,
        content_blake3: manifest.content_blake3,
        content_type: manifest.content_type,
        chunker: manifest.chunker,
        chunks: manifest.chunks.map((c) => ({ chunk_id: c.chunk_id, plain_size: c.plain_size })),
      });
    });
    await this.processIndexJobs();
    return { fileId, versionId: manifest.version_id, path: storedPath, size: manifest.size, contentBlake3: manifest.content_blake3, created: !existingFile };
  }

  async rename(fromPath: string, toPath: string): Promise<void> {
    const from = normalizeVaultPath(fromPath);
    const to = normalizeVaultPath(toPath);
    if (pathKey(from) === pathKey(to)) return;
    if (isInside(from, to)) {
      throw new SvError("UNSUPPORTED_OPERATION", "cannot move a file into its own path", {
        hint: "目标路径位于源文件之下；请选择另一个目录。",
      });
    }
    const entry = this.entryByPath(from);
    if (!entry) throw new SvError("NOT_FOUND", `no file at ${JSON.stringify(from)}`);
    this.resolveFreePath(to, entry.fileId, false);
    this.database.tx(() => {
      this.commitOp({ kind: "path.remove", file_id: entry.fileId, path: from });
      this.commitOp({ kind: "path.register", file_id: entry.fileId, path: to });
    });
    const head = this.repository.headIds(entry.fileId)[0];
    if (head) this.repository.queueIndexJob(entry.fileId, head, this.clock());
    await this.processIndexJobs();
  }

  async copy(fromPath: string, toPath: string): Promise<ImportResult> {
    const from = normalizeVaultPath(fromPath);
    const to = normalizeVaultPath(toPath);
    const entry = this.entryByPath(from);
    if (!entry) throw new SvError("NOT_FOUND", `no file at ${JSON.stringify(from)}`);
    const version = this.repository.getVersion(entry.versionId);
    const manifest = this.repository.getManifest(entry.versionId);
    if (!version || !manifest) throw new SvError("CORRUPT_METADATA", "source version is missing its manifest");
    const chunks = this.repository.versionChunks(entry.versionId);
    for (const chunk of chunks) {
      if (!this.repository.chunkState(chunk.chunk_id, this.device.deviceId) || this.repository.chunkState(chunk.chunk_id, this.device.deviceId)!.state !== "present") {
        if (!this.objectStore.chunkPresentSync(chunk.chunk_id)) {
          throw new SvError("REMOTE_ONLY", "source content is not cached locally; download it before copying");
        }
      }
    }
    const target = this.resolveFreePath(to, "", false);
    const newId = newFileId();
    const newManifest = buildManifest({
      fileId: newId,
      contentBlake3: manifest.content_blake3,
      size: manifest.size,
      chunker: manifest.chunker,
      chunks: chunks.map((c) => ({ ordinal: c.ordinal, chunkId: c.chunk_id, plainSize: c.plain_size, storedSize: c.stored_size })),
      contentType: manifest.content_type,
      createdBy: this.device.deviceId,
    });
    this.database.tx(() => {
      this.commitOp({ kind: "file.create", file_id: newId, path: target, content_type: manifest.content_type });
      this.commitOp({
        kind: "version.put",
        file_id: newId,
        version_id: newManifest.version_id,
        parent_ids: [],
        size: newManifest.size,
        content_blake3: newManifest.content_blake3,
        content_type: newManifest.content_type,
        chunker: newManifest.chunker,
        chunks: newManifest.chunks.map((c) => ({ chunk_id: c.chunk_id, plain_size: c.plain_size })),
      });
    });
    await this.processIndexJobs();
    return {
      fileId: newId,
      versionId: newManifest.version_id,
      path: target,
      size: newManifest.size,
      contentBlake3: newManifest.content_blake3,
      created: true,
    };
  }

  async remove(targetPath: string, options: { reason?: string } = {}): Promise<{ fileId: string }> {
    const entry = this.entryByPath(normalizeVaultPath(targetPath));
    if (!entry) throw new SvError("NOT_FOUND", `no file at ${JSON.stringify(targetPath)}`);
    this.database.tx(() => {
      for (const registration of this.repository.pathsOfFile(entry.fileId)) {
        this.commitOp({ kind: "path.remove", file_id: entry.fileId, path: registration.path });
      }
      this.commitOp({ kind: "file.delete", file_id: entry.fileId, reason: options.reason ?? "user-delete" });
    });
    return { fileId: entry.fileId };
  }

  /**
   * Restores a deleted file.  When a path is given it is re-registered; without
   * one the most recent historical path is used so the file becomes reachable
   * again instead of being an invisible tombstone.
   */
  /**
   * POSIX rename-with-replace.  When the destination exists, the source content
   * becomes a new version of the destination file (stable FileId + version
   * history), then the source path/file is tombstoned.  This is the "temporary
   * file + atomic replace" save pattern used by editors.
   */
  async replaceFile(fromPath: string, toPath: string): Promise<void> {
    const from = normalizeVaultPath(fromPath);
    const to = normalizeVaultPath(toPath);
    if (pathKey(from) === pathKey(to)) return;
    if (isInside(from, to)) throw new SvError("UNSUPPORTED_OPERATION", "cannot move a file into its own path");
    const sourceEntry = this.entryByPath(from);
    if (!sourceEntry) throw new SvError("NOT_FOUND", `no file at ${JSON.stringify(from)}`, { details: { fs_errno: "ENOENT" } });
    if (this.isActiveDirectory(pathKey(to)) || this.hasDescendantPaths(pathKey(to))) {
      throw new SvError("UNSUPPORTED_OPERATION", "destination is a directory", { details: { fs_errno: "EISDIR" } });
    }
    this.assertNamespaceAvailable(to, sourceEntry.fileId);
    const targetRegistration = this.repository.activeRegistrations(pathKey(to))[0];
    if (!targetRegistration) {
      await this.rename(from, to);
      return;
    }
    if (targetRegistration.fileId === sourceEntry.fileId) return;
    const sourceVersionId = this.visibleVersionId(sourceEntry.fileId);
    const sourceManifest = sourceVersionId ? this.repository.getManifest(sourceVersionId) : undefined;
    if (!sourceVersionId || !sourceManifest) throw new SvError("CORRUPT_METADATA", "source version is missing its manifest");
    const targetHeads = this.repository.headIds(targetRegistration.fileId);
    const targetSelection = this.repository.db.get<{ version_id: string }>("SELECT version_id FROM version_selection WHERE file_id = ?", targetRegistration.fileId);
    if (targetHeads.length > 1 && !targetSelection) {
      throw new SvError("CONTENT_CONFLICT", "destination file has unresolved content conflicts", {
        hint: "先在冲突中心解决目标文件的冲突，再执行原子替换。",
      });
    }
    const newManifest = buildManifest({
      fileId: targetRegistration.fileId,
      contentBlake3: sourceManifest.content_blake3,
      size: sourceManifest.size,
      chunker: sourceManifest.chunker,
      chunks: sourceManifest.chunks.map((chunk) => ({
        ordinal: chunk.ordinal,
        chunkId: chunk.chunk_id,
        plainSize: chunk.plain_size,
        storedSize: chunk.stored_size,
      })),
      contentType: sourceManifest.content_type,
      createdBy: this.device.deviceId,
      parentVersionIds: [targetSelection?.version_id ?? targetHeads[0]!],
    });
    this.database.tx(() => {
      this.commitOp({
        kind: "version.put",
        file_id: targetRegistration.fileId,
        version_id: newManifest.version_id,
        parent_ids: newManifest.parent_version_ids,
        size: newManifest.size,
        content_blake3: newManifest.content_blake3,
        content_type: newManifest.content_type,
        chunker: newManifest.chunker,
        chunks: newManifest.chunks.map((chunk) => ({ chunk_id: chunk.chunk_id, plain_size: chunk.plain_size })),
      });
      this.commitOp({ kind: "version.select", file_id: targetRegistration.fileId, version_id: newManifest.version_id });
      for (const registration of this.repository.pathsOfFile(sourceEntry.fileId)) {
        this.commitOp({ kind: "path.remove", file_id: sourceEntry.fileId, path: registration.path });
      }
      this.commitOp({ kind: "file.delete", file_id: sourceEntry.fileId, reason: "moved-over-destination" });
    });
    this.repository.queueIndexJob(targetRegistration.fileId, newManifest.version_id, this.clock());
    await this.processIndexJobs();
  }

  /** Renames a directory subtree (POSIX `mv dir newdir`). */
  async renameDirectory(fromPath: string, toPath: string): Promise<{ moved: number }> {
    const from = normalizeVaultPath(fromPath);
    const to = normalizeVaultPath(toPath);
    if (pathKey(from) === pathKey(to)) return { moved: 0 };
    if (isInside(from, to)) throw new SvError("UNSUPPORTED_OPERATION", "cannot move a directory into itself");
    const fromKey = pathKey(from);
    const toKey = pathKey(to);
    const descendants = this.repository.db.all<{ path: string; path_key: string; file_id: string }>(
      "SELECT path, path_key, file_id FROM active_paths WHERE path_key LIKE ? ESCAPE '\\'",
      likePrefix(fromKey),
    );
    const explicitDirs = this.repository.db.all<{ path_key: string; path: string }>(
      "SELECT path_key, path FROM directories WHERE deleted_hlc IS NULL AND (path_key = ? OR path_key LIKE ? ESCAPE '\\')",
      fromKey,
      likePrefix(fromKey),
    );
    if (descendants.length === 0 && explicitDirs.length === 0) throw new SvError("NOT_FOUND", "directory does not exist", { details: { fs_errno: "ENOENT" } });
    if (this.repository.activeRegistrations(toKey).length > 0) throw new SvError("NAME_CONFLICT", "destination is a file");
    if (this.hasDescendantPaths(toKey) || this.isActiveDirectory(toKey)) throw new SvError("NAME_CONFLICT", "destination directory already exists");
    const destinationParent = pathDirname(to);
    if (destinationParent !== "" && !this.isActiveDirectory(pathKey(destinationParent)) && !this.hasDescendantPaths(pathKey(destinationParent))) {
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
    this.database.tx(() => {
      const created = new Set<string>();
      for (const entry of descendants) {
        const remainder = entry.path.slice(from.length);
        const target = `${to}${remainder}`;
        this.commitOp({ kind: "path.remove", file_id: entry.file_id, path: entry.path });
        this.commitOp({ kind: "path.register", file_id: entry.file_id, path: target });
      }
      for (const directory of explicitDirs) {
        this.commitOp({ kind: "directory.remove", path: directory.path });
      }
      for (const directory of targetDirectories) {
        if (created.has(pathKey(directory))) continue;
        created.add(pathKey(directory));
        this.commitOp({ kind: "directory.create", path: directory });
      }
    });
    for (const entry of descendants) {
      const head = this.repository.headIds(entry.file_id)[0];
      if (head) this.repository.queueIndexJob(entry.file_id, head, this.clock());
    }
    await this.processIndexJobs();
    return { moved: descendants.length };
  }

  /** Deletes an empty directory record; non-empty directories are refused. */
  async rmdir(targetPath: string): Promise<void> {
    const normalized = normalizeVaultPath(targetPath);
    const key = pathKey(normalized);
    const descendant = this.repository.db.get<{ x: number }>("SELECT 1 AS x FROM active_paths WHERE path_key LIKE ? ESCAPE '\\' LIMIT 1", likePrefix(key));
    if (descendant) {
      throw new SvError("UNSUPPORTED_OPERATION", "directory is not empty", { details: { fs_errno: "ENOTEMPTY" } });
    }
    if (this.repository.activeRegistrations(key)[0]) {
      throw new SvError("UNSUPPORTED_OPERATION", "path is a file", { details: { fs_errno: "ENOTDIR" } });
    }
    const directory = this.repository.db.get("SELECT 1 AS x FROM directories WHERE path_key = ? AND deleted_hlc IS NULL", key);
    // A directory that only exists implicitly (derived from child files) has no
    // row; after its last child moved away it is already gone, so rmdir is a
    // no-op rather than ENOENT for the VFS layer.
    if (!directory) return;
    this.commitOp({ kind: "directory.remove", path: normalized });
  }

  /** Commits a staged file (VFS write path) as a new immutable version. */
  async commitStagingFile(stagingPath: string, targetPath: string, options: { contentType?: string; keepStaging?: boolean } = {}): Promise<ImportResult> {
    const { createReadStream } = await import("node:fs");
    const stream = createReadStream(stagingPath, { highWaterMark: 1024 * 1024 });
    try {
      return await this.writeFileAtPath(targetPath, stream as unknown as AsyncIterable<Uint8Array>, {
        ...(options.contentType !== undefined ? { contentType: options.contentType } : {}),
      });
    } finally {
      if (!options.keepStaging) await fs.rm(stagingPath, { force: true }).catch(() => undefined);
    }
  }

  restore(fileId: string, restorePath?: string): void {
    const file = this.repository.getFile(fileId);
    if (!file) throw new SvError("NOT_FOUND", `file ${fileId} does not exist`);
    let target = restorePath;
    if (target === undefined) {
      const row = this.repository.db.get<{ path: string }>(
        "SELECT path FROM path_ops WHERE file_id = ? AND kind = 'register' ORDER BY hlc DESC, op_id DESC LIMIT 1",
        fileId,
      );
      target = row?.path;
    }
    const normalized = target === undefined ? undefined : normalizeVaultPath(target);
    if (normalized !== undefined) {
      const occupied = this.repository.activeRegistrations(pathKey(normalized)).some((registration) => registration.fileId !== fileId);
      if (occupied) {
        throw new SvError("NAME_CONFLICT", `path ${JSON.stringify(normalized)} is used by another file`, {
          hint: "换一个路径恢复，或先移动占用该路径的文件。",
        });
      }
    }
    this.commitOp({ kind: "file.restore", file_id: fileId, ...(normalized === undefined ? {} : { path: normalized }) });
  }

  /** Resolves a file id, an active path, or a recently deleted path. */
  resolveFileIdForRestore(fileIdOrPath: string): string {
    if (this.repository.getFile(fileIdOrPath)) return fileIdOrPath;
    let key: string;
    try {
      key = pathKey(fileIdOrPath);
    } catch {
      throw new SvError("NOT_FOUND", `no file or path ${JSON.stringify(fileIdOrPath)}`);
    }
    const active = this.repository.activeRegistrations(key)[0];
    if (active) return active.fileId;
    const historical = this.repository.db.get<{ file_id: string }>(
      "SELECT file_id FROM path_ops WHERE path_key = ? AND kind = 'register' ORDER BY hlc DESC, op_id DESC LIMIT 1",
      key,
    );
    if (historical) return historical.file_id;
    throw new SvError("NOT_FOUND", `no file or path ${JSON.stringify(fileIdOrPath)}`);
  }

  // ------------------------------------------------------------------ reads
  visibleVersionId(fileId: string): string | null {
    const current = this.repository.currentVersionId(fileId);
    if (current && this.repository.versionExists(current)) return current;
    return this.repository.headIds(fileId)[0] ?? null;
  }

  versionForRead(fileId: string, versionId?: string): { versionId: string; version: VersionRow; manifest: FileManifest } {
    const chosen = versionId ?? this.visibleVersionId(fileId);
    if (!chosen) throw new SvError("NOT_FOUND", `file ${fileId} has no versions`);
    const version = this.repository.getVersion(chosen);
    if (!version) throw new SvError("NOT_FOUND", `version ${chosen} does not exist`);
    // Manifests are validated when written and digest-checked/cached by the
    // repository; a read only needs the cheap identity cross-check.
    const manifest = this.repository.getManifest(chosen);
    if (!manifest) throw new SvError("CORRUPT_METADATA", `manifest for version ${chosen} is missing`);
    if (manifest.version_id !== chosen || manifest.file_id !== version.file_id) {
      throw new SvError("CORRUPT_METADATA", `manifest for version ${chosen} does not match its version record`);
    }
    return { versionId: chosen, version, manifest };
  }

  async readFile(fileId: string, versionId?: string): Promise<Uint8Array> {
    const { manifest } = this.versionForRead(fileId, versionId);
    const limit = 512 * 1024 * 1024;
    if (manifest.size > limit) throw new SvError("UNSUPPORTED_OPERATION", "file is too large to read into memory; use readStream()");
    const parts: Uint8Array[] = [];
    for await (const part of this.readStream(fileId, versionId)) parts.push(part);
    const total = parts.reduce((n, p) => n + p.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const part of parts) {
      out.set(part, offset);
      offset += part.length;
    }
    return out;
  }

  async *readStream(fileId: string, versionId?: string): AsyncGenerator<Uint8Array, void, unknown> {
    const { manifest } = this.versionForRead(fileId, versionId);
    const hasher = blake3.create({ dkLen: 32 });
    const missing: string[] = [];
    for (const chunk of manifest.chunks) {
      let plain: Uint8Array;
      try {
        plain = await this.objectStore.readChunkPlaintext(chunk.chunk_id);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT") {
          missing.push(chunk.chunk_id);
          continue;
        }
        throw error;
      }
      hasher.update(plain);
      yield plain;
    }
    if (missing.length > 0) {
      throw new SvError("REMOTE_ONLY", `content is not cached locally (${missing.length} chunk(s) missing)`, {
        details: { file_id: fileId, missing_chunks: missing.length },
      });
    }
    const digest = bytesToHex(hasher.digest());
    if (digest !== manifest.content_blake3) {
      throw new SvError("HASH_MISMATCH", "reassembled content does not match the manifest hash", {
        details: { expected: manifest.content_blake3, actual: digest },
      });
    }
  }

  async readPath(targetPath: string): Promise<Uint8Array> {
    const entry = this.entryByPath(normalizeVaultPath(targetPath));
    if (!entry) throw new SvError("NOT_FOUND", `no file at ${JSON.stringify(targetPath)}`);
    return this.readFile(entry.fileId);
  }

  // --------------------------------------------------------------- metadata
  private fileIdForPath(targetPath: string): string {
    const normalized = normalizeVaultPath(targetPath);
    const registration = this.repository.activeRegistrations(pathKey(normalized))[0];
    if (!registration) throw new SvError("NOT_FOUND", `no file at ${JSON.stringify(normalized)}`);
    return registration.fileId;
  }

  /** Looks up a visible path, including read-only conflict names. */
  entryByDisplayPath(targetPath: string): FileEntry | null {
    this.assertUnlocked();
    const normalized = normalizeVaultPath(targetPath);
    const row = this.repository.db.get<{ file_id: string }>(
      "SELECT file_id FROM files WHERE display_path = ? AND deleted_hlc IS NULL LIMIT 1",
      normalized,
    );
    if (!row) return null;
    return this.entriesForFileIds([row.file_id], false)[0] ?? null;
  }

  resolveFileId(fileIdOrPath: string): string {
    const file = this.repository.getFile(fileIdOrPath);
    if (file) return fileIdOrPath;
    return this.fileIdForPath(fileIdOrPath);
  }

  async addTag(target: string, tag: string): Promise<void> {
    const fileId = this.resolveFileId(target);
    this.commitOp({ kind: "tag.add", file_id: fileId, tag });
  }

  async removeTag(target: string, tag: string): Promise<void> {
    const fileId = this.resolveFileId(target);
    const observed = this.repository.addOpIdsForTag(fileId, tag.normalize("NFC"));
    this.commitOp({ kind: "tag.remove", file_id: fileId, tag, observed });
  }

  async setNote(target: string, text: string): Promise<void> {
    const fileId = this.resolveFileId(target);
    const current = this.repository.getNote(fileId);
    this.commitOp({ kind: "note.set", file_id: fileId, text, prev: current?.op_id ?? null });
  }

  getNote(target: string): { text: string; hlc: string } | null {
    const fileId = this.resolveFileId(target);
    const note = this.repository.getNote(fileId);
    return note ? { text: note.text, hlc: note.hlc } : null;
  }

  async addRelation(source: string, relationType: string, target: string): Promise<void> {
    const sourceId = this.resolveFileId(source);
    const targetId = this.resolveFileId(target);
    this.commitOp({ kind: "relation.add", source_id: sourceId, relation_type: relationType, target_id: targetId });
  }

  async removeRelation(source: string, relationType: string, target: string): Promise<void> {
    const sourceId = this.resolveFileId(source);
    const targetId = this.resolveFileId(target);
    const current = this.repository.db.get<{ op_id: string }>(
      "SELECT op_id FROM relations WHERE source_id = ? AND relation_type = ? AND target_id = ? AND deleted = 0",
      sourceId, relationType, targetId,
    );
    this.commitOp({ kind: "relation.remove", source_id: sourceId, relation_type: relationType, target_id: targetId, observed: current ? [current.op_id] : [] });
  }

  // ---------------------------------------------------------------- queries
  private static readonly ENTRY_SELECT = `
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

  private entryFromRow(row: {
    file_id: string; version_id: string | null; size: number | null; content_type: string;
    content_blake3: string | null; created_hlc: string; deleted_hlc: string | null; path: string | null;
    tag_list: string | null; total_chunks: number; present_chunks: number; pinned_chunks: number; open_conflicts: number;
    version_hlc: string | null;
  }): FileEntry {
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

  listEntries(options: { prefix?: string; includeDeleted?: boolean; limit?: number; offset?: number } = {}): FileEntry[] {
    this.assertUnlocked();
    const prefix = options.prefix === undefined || options.prefix === "" ? "" : normalizeVaultPath(options.prefix);
    const prefixKey = prefix === "" ? "" : pathKey(prefix);
    const limit = options.limit ?? 10_000;
    const offset = options.offset ?? 0;
    type EntryRow = Parameters<Vault["entryFromRow"]>[0];
    const rows = this.repository.db.all<EntryRow>(
      `${Vault.ENTRY_SELECT}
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
    const entries = rows.map((row) => this.entryFromRow(row));
    // The window function only yields the winner of a contested path; losers
    // get their deterministic conflict name here (rare, so the fallback is cheap).
    return entries.map((entry) => {
      if (entry.path !== null) return entry;
      const resolved = this.repository.displayPathFor(entry.fileId);
      return resolved === null ? entry : { ...entry, path: resolved };
    });
  }

  /**
   * A new version is based on the currently visible version.  If the file has
   * unresolved divergent heads, writing would silently merge two contents, so
   * it is refused until the user resolves the conflict.
   */
  private parentsForWrite(fileId: string): string[] {
    const heads = this.repository.headIds(fileId);
    const selection = this.repository.db.get<{ version_id: string }>("SELECT version_id FROM version_selection WHERE file_id = ?", fileId);
    if (heads.length > 1 && !selection) {
      throw new SvError("CONTENT_CONFLICT", "file has unresolved content conflicts; resolve them before writing", {
        hint: "打开冲突中心，选择保留版本或全部保留后再写入。",
        details: { file_id: fileId, heads: heads.length },
      });
    }
    const visible = this.visibleVersionId(fileId);
    return visible ? [visible] : [];
  }

  /** Targeted hydration: correlated lookups only for the requested ids. */
  private entriesForFileIds(fileIds: readonly string[], includeDeleted = true): FileEntry[] {
    if (fileIds.length === 0) return [];
    type EntryRow = Parameters<Vault["entryFromRow"]>[0];
    const entries = new Map<string, FileEntry>();
    for (let start = 0; start < fileIds.length; start += 400) {
      const chunk = fileIds.slice(start, start + 400);
      const placeholders = chunk.map(() => "?").join(",");
      const rows = this.repository.db.all<EntryRow>(
        `${Vault.ENTRY_SELECT} WHERE f.file_id IN (${placeholders}) ${includeDeleted ? "" : "AND f.deleted_hlc IS NULL"}`,
        ...chunk,
      );
      for (const row of rows) entries.set(row.file_id, this.entryFromRow(row));
    }
    const out: FileEntry[] = [];
    for (const id of fileIds) {
      const entry = entries.get(id);
      if (!entry) continue;
      if (entry.path === null) {
        const resolved = this.repository.displayPathFor(id);
        out.push(resolved === null ? entry : { ...entry, path: resolved });
      } else {
        out.push(entry);
      }
    }
    return out;
  }

  entryByPath(targetPath: string): FileEntry | null {
    this.assertUnlocked();
    const normalized = normalizeVaultPath(targetPath);
    const registration = this.repository.activeRegistrations(pathKey(normalized))[0];
    if (!registration) return null;
    return this.entriesForFileIds([registration.fileId])[0] ?? null;
  }

  /** Lightweight listing for VFS adapters: names and kinds only. */
  listNames(targetPath: string): { name: string; type: "file" | "dir"; size: number }[] {
    this.assertUnlocked();
    const normalized = targetPath === "" ? "" : normalizeVaultPath(targetPath);
    const prefix = normalized === "" ? "" : `${normalized}/`;
    const prefixKey = normalized === "" ? "" : likePrefix(pathKey(normalized));
    const out = new Map<string, { name: string; type: "file" | "dir"; size: number }>();
    const rows = this.repository.db.all<{ display_path: string; size: number | null }>(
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
    const dirs = this.repository.db.all<{ path: string }>(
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

  listDirectory(targetPath: string): { directories: string[]; files: FileEntry[] } {
    const normalized = targetPath === "" ? "" : normalizeVaultPath(targetPath);
    if (normalized !== "" && this.entryByPath(normalized) !== null) {
      throw new SvError("UNSUPPORTED_OPERATION", `${JSON.stringify(normalized)} is a file, not a directory`);
    }
    const prefix = normalized === "" ? "" : `${normalized}/`;
    const directories = new Set<string>();
    const dirRows = this.repository.db.all<{ path: string }>(
      "SELECT path FROM directories WHERE deleted_hlc IS NULL AND (? = '' OR path_key LIKE ? ESCAPE '\\')",
      normalized === "" ? "" : pathKey(normalized),
      normalized === "" ? "" : likePrefix(pathKey(normalized)),
    );
    for (const row of dirRows) directories.add(row.path);
    const allEntries = this.listEntries({ prefix: normalized, limit: 100_000 });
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

  search(query: SearchQuery): SearchHit[] {
    this.assertUnlocked();
    const limit = query.limit ?? 100;
    const hits = new Map<string, { snippet: string | null; rank: number }>();
    const text = query.text?.trim();
    if (text && text.length > 0) {
      const terms = text.split(/\s+/u).filter((term) => term.length > 0);
      const longTerms = terms.filter((term) => [...term].length >= 3);
      if (longTerms.length > 0) {
        const ftsQuery = longTerms.map((term) => `"${term.replaceAll('"', '""')}"`).join(" ");
        try {
          for (const row of this.repository.searchFts(ftsQuery, 200)) {
            hits.set(row.file_id, { snippet: row.snippet ?? null, rank: Number(row.rank) });
          }
        } catch {
          /* e.g. a phrase shorter than a trigram: the LIKE fallback covers it */
        }
      }
      for (const row of this.repository.searchPathLike(text, 200)) {
        if (!hits.has(row.file_id)) hits.set(row.file_id, { snippet: null, rank: 1e9 });
      }
      const tagLike = text.normalize("NFC").toLowerCase();
      for (const row of this.repository.db.all<{ file_id: string }>("SELECT DISTINCT file_id FROM tags WHERE lower(tag) = ? OR lower(tag) LIKE ? ESCAPE '\\'", tagLike, `%${escapeLike(tagLike)}%`)) {
        if (!hits.has(row.file_id)) hits.set(row.file_id, { snippet: null, rank: 1e9 });
      }
      // Trigram cannot match one- or two-character terms; fall back to a bounded
      // substring scan over the shadow table when any term is short or no FTS
      // hit was found at all.
      if (hits.size === 0 || terms.some((term) => [...term].length < 3)) {
        for (const row of this.repository.searchDocsLikeAll(terms, Math.min(limit * 2, 200))) {
          if (!hits.has(row.file_id)) hits.set(row.file_id, { snippet: row.snippet, rank: 1e8 });
        }
      }
    }
    const includeDeleted = query.includeDeleted === true;
    let candidates: FileEntry[];
    if (text && text.length > 0) {
      if (hits.size === 0) return [];
      candidates = this.entriesForFileIds([...hits.keys()], includeDeleted);
    } else if (query.tags && query.tags.length > 0) {
      const lowered = [...new Set(query.tags.map((tag) => tag.toLowerCase()))];
      const placeholders = lowered.map(() => "?").join(",");
      const ids = this.repository.db
        .all<{ file_id: string }>(
          `SELECT file_id FROM tags WHERE lower(tag) IN (${placeholders})
           GROUP BY file_id HAVING COUNT(DISTINCT lower(tag)) = ?
           LIMIT ?`,
          ...lowered,
          lowered.length,
          Math.min(limit * 2, 1000),
        )
        .map((row) => row.file_id);
      candidates = this.entriesForFileIds(ids, includeDeleted);
    } else {
      candidates = this.listEntries({ limit: 200_000, includeDeleted });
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
      const indexedVersion = this.repository.indexedVersionId(entry.fileId);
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

  versions(fileId: string): VersionRow[] {
    this.assertUnlocked();
    return this.repository.listVersions(fileId);
  }

  versionsAtPath(targetPath: string): VersionRow[] {
    return this.versions(this.fileIdForPath(targetPath));
  }

  conflicts(): ConflictRecord[] {
    this.assertUnlocked();
    return this.repository.openConflicts().map((row) => ({
      id: String(row.id),
      kind: String(row.kind),
      fileId: row.file_id === null ? null : String(row.file_id),
      summary: String(row.summary),
      versionA: row.version_a === null ? null : String(row.version_a),
      versionB: row.version_b === null ? null : String(row.version_b),
      path: row.path === null ? null : String(row.path),
      detectedHlc: String(row.detected_hlc),
    }));
  }

  resolveConflict(conflictIdValue: string, resolution: "keep_a" | "keep_b" | "keep_both"): void {
    this.assertUnlocked();
    const row = this.repository.db.get<Record<string, unknown>>("SELECT * FROM conflicts WHERE id = ? AND resolved_hlc IS NULL", conflictIdValue);
    if (!row) throw new SvError("NOT_FOUND", `conflict ${conflictIdValue} is not open`);
    const kind = String(row.kind);
    const fileId = row.file_id === null ? null : String(row.file_id);
    if (kind === "path") {
      const winner = row.version_a === null ? null : String(row.version_a);
      const loser = row.version_b === null ? null : String(row.version_b);
      const conflictPathValue = row.path === null ? null : String(row.path);
      if (!winner || !loser || !conflictPathValue) throw new SvError("CORRUPT_METADATA", "path conflict record is incomplete");
      const keepFile = resolution === "keep_b" ? loser : winner;
      const dropFile = resolution === "keep_b" ? winner : loser;
      this.database.tx(() => {
        const dropRegistrations = this.repository.pathsOfFile(dropFile).filter((r) => pathKey(r.path) === pathKey(conflictPathValue));
        for (const registration of dropRegistrations) this.commitOp({ kind: "path.remove", file_id: dropFile, path: registration.path });
        if (resolution === "keep_b") this.commitOp({ kind: "path.register", file_id: keepFile, path: conflictPathValue });
        if (resolution === "keep_both") {
          // The loser moves to a deterministic conflict name, which must free the
          // original path for the winner (otherwise the conflict re-appears).
          const loserRegistrations = this.repository.pathsOfFile(loser).filter((r) => pathKey(r.path) === pathKey(conflictPathValue));
          for (const registration of loserRegistrations) this.commitOp({ kind: "path.remove", file_id: loser, path: registration.path });
          let candidate = conflictPath(conflictPathValue, this.device.deviceId);
          for (let attempt = 1; this.repository.activeRegistrations(pathKey(candidate)).length > 0 && attempt < 100; attempt++) {
            candidate = conflictPath(conflictPathValue, this.device.deviceId, attempt);
          }
          this.commitOp({ kind: "conflict.resolve", conflict_id: conflictIdValue, resolution, rename: { file_id: loser, to_path: candidate } });
          return;
        }
        this.commitOp({ kind: "conflict.resolve", conflict_id: conflictIdValue, resolution });
      });
      return;
    }
    if (kind === "content" && fileId) {
      const a = row.version_a === null ? null : String(row.version_a);
      const b = row.version_b === null ? null : String(row.version_b);
      const selected = resolution === "keep_b" ? b : a;
      this.database.tx(() => {
        // keep_both keeps both branches in history but still selects a baseline
        // so the file remains writable instead of being stuck in CONTENT_CONFLICT.
        if (selected) this.commitOp({ kind: "version.select", file_id: fileId, version_id: selected });
        this.commitOp({ kind: "conflict.resolve", conflict_id: conflictIdValue, resolution });
      });
      return;
    }
    if (kind === "delete_modify" && fileId && resolution === "keep_a") this.restore(fileId);
    this.commitOp({ kind: "conflict.resolve", conflict_id: conflictIdValue, resolution });
  }

  // --------------------------------------------------------------- indexing
  /** Rebuilds the whole derived full-text index; safe to run at any time. */
  async rebuildSearchIndex(): Promise<{ queued: number; processed: number }> {
    this.assertUnlocked();
    let queued = 0;
    this.database.tx(() => {
      this.repository.db.run("DELETE FROM search_index");
      this.repository.db.run("DELETE FROM search_index_map");
      this.repository.db.run("DELETE FROM search_docs");
      this.repository.db.run("DELETE FROM index_jobs");
      const files = this.repository.db.all<{ file_id: string }>("SELECT file_id FROM files WHERE deleted_hlc IS NULL");
      for (const file of files) {
        const versionId = this.visibleVersionId(file.file_id);
        if (!versionId) continue;
        this.repository.queueIndexJob(file.file_id, versionId, this.clock());
        queued++;
      }
    });
    let processed = 0;
    for (;;) {
      const jobs = this.repository.pendingIndexJobs(200);
      if (jobs.length === 0) break;
      const batch = await this.processIndexJobs(200);
      processed += batch;
      if (batch === 0) break;
    }
    return { queued, processed };
  }

  async processIndexJobs(limit = 200): Promise<number> {
    let processed = 0;
    while (processed < limit) {
      const jobs = this.repository.pendingIndexJobs(Math.min(50, limit - processed));
      if (jobs.length === 0) break;
      for (const job of jobs) {
        try {
          const version = this.repository.getVersion(job.version_id);
          if (!version) throw new SvError("NOT_FOUND", "version disappeared before indexing");
          const manifest = this.repository.getManifest(job.version_id);
          if (!manifest) throw new SvError("CORRUPT_METADATA", "manifest missing before indexing");
          const displayPath = this.repository.displayPathFor(job.file_id) ?? "";
          const name = displayPath === "" ? "" : baseName(displayPath);
          let body = "";
          if (isIndexableText(manifest.content_type, displayPath)) {
            const parts: Uint8Array[] = [];
            let total = 0;
            for (const chunk of manifest.chunks) {
              if (total >= 256 * 1024) break;
              try {
                const plain = await this.objectStore.readChunkPlaintext(chunk.chunk_id);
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
          this.database.tx(() => {
            this.repository.indexDocument({
              fileId: job.file_id,
              versionId: job.version_id,
              path: displayPath,
              name,
              body,
              contentType: manifest.content_type,
            });
            this.repository.markIndexJob(job.id, "done");
          });
          processed++;
        } catch (error) {
          this.repository.markIndexJob(job.id, "failed", error instanceof Error ? error.message : String(error));
        }
      }
    }
    return processed;
  }

  // ------------------------------------------------------------ maintenance
  async verify(options: { deep?: boolean; withMac?: boolean } = {}): Promise<VerifyReport> {
    this.assertUnlocked();
    const deep = options.deep ?? false;
    const withMac = options.withMac ?? true;
    const issues: VerifyIssue[] = [];
    const versions = this.repository.db.all<{ version_id: string; file_id: string; size: number; content_blake3: string }>(
      "SELECT version_id, file_id, size, content_blake3 FROM file_versions",
    );
    let checkedChunks = 0;
    const referenced = new Set<string>();
    for (const version of versions) {
      let manifest: FileManifest | undefined;
      try {
        manifest = this.repository.getManifest(version.version_id);
      } catch (error) {
        issues.push({ severity: "error", kind: "manifest_invalid", detail: error instanceof Error ? error.message : String(error), fileId: version.file_id, versionId: version.version_id });
        continue;
      }
      if (!manifest) {
        issues.push({ severity: "error", kind: "manifest_missing", detail: "version has no stored manifest", fileId: version.file_id, versionId: version.version_id });
        continue;
      }
      try {
        validateManifest(manifest);
      } catch (error) {
        issues.push({ severity: "error", kind: "manifest_invalid", detail: error instanceof Error ? error.message : String(error), fileId: version.file_id, versionId: version.version_id });
        continue;
      }
      const currentManifest = manifest;
      const chunks: (string | null)[] = new Array(currentManifest.chunks.length).fill(null);
      let nextIndex = 0;
      const worker = async (): Promise<void> => {
        for (;;) {
          const index = nextIndex++;
          if (index >= currentManifest.chunks.length) return;
          const chunk = currentManifest.chunks[index]!;
          referenced.add(chunk.chunk_id);
          checkedChunks++;
          const stored = this.repository.chunkState(chunk.chunk_id, this.device.deviceId);
          if (!stored || stored.state !== "present") continue;
          if (!this.objectStore.chunkPresentSync(chunk.chunk_id)) {
            issues.push({ severity: "error", kind: "missing_object", detail: "chunk is marked present but the object file is missing", fileId: version.file_id, versionId: version.version_id, chunkId: chunk.chunk_id });
            continue;
          }
          if (withMac) {
            try {
              const sealed = await this.objectStore.readSealed(stored.storage_object_id);
              this.objectStore.verifyObject(stored.storage_object_id, chunk.chunk_id, sealed);
            } catch (error) {
              issues.push({ severity: "error", kind: "chunk_mac_failed", detail: error instanceof Error ? error.message : String(error), fileId: version.file_id, versionId: version.version_id, chunkId: chunk.chunk_id });
              continue;
            }
          }
          chunks[index] = chunk.chunk_id;
        }
      };
      const concurrency = Math.min(8, currentManifest.chunks.length || 1);
      await Promise.all(Array.from({ length: concurrency }, () => worker()));
      if (deep && chunks.every((c) => c !== null)) {
        const hasher = blake3.create({ dkLen: 32 });
        try {
          for (const chunkId of chunks) hasher.update(await this.objectStore.readChunkPlaintext(chunkId!));
          const digest = bytesToHex(hasher.digest());
          if (digest !== version.content_blake3) {
            issues.push({ severity: "error", kind: "content_hash_mismatch", detail: "reassembled content hash differs from the manifest", fileId: version.file_id, versionId: version.version_id });
          }
        } catch (error) {
          issues.push({ severity: "error", kind: "chunk_mac_failed", detail: error instanceof Error ? error.message : String(error), fileId: version.file_id, versionId: version.version_id });
        }
      }
    }
    const orphanObjects: string[] = [];
    const locationByObject = new Map<string, string>();
    for (const row of this.repository.db.all<{ storage_object_id: string; chunk_id: string }>("SELECT storage_object_id, chunk_id FROM chunk_locations")) {
      locationByObject.set(row.storage_object_id, row.chunk_id);
    }
    const objectDir = path.join(this.dir, "objects");
    const walk = async (dir: string): Promise<void> => {
      let entries: import("node:fs").Dirent[];
      try {
        entries = await fs.readdir(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const entry of entries) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) await walk(full);
        else if (entry.isFile()) {
          const id = entry.name;
          const chunkId = locationByObject.get(id);
          if (!chunkId || !referenced.has(chunkId)) orphanObjects.push(id);
        }
      }
    };
    await walk(objectDir);
    const indexRows = this.repository.db.all<{ file_id: string; version_id: string }>("SELECT file_id, version_id FROM search_index");
    const indexed = new Map(indexRows.map((r) => [r.file_id, r.version_id]));
    for (const file of this.repository.db.all<{ file_id: string }>("SELECT file_id FROM files WHERE deleted_hlc IS NULL")) {
      const visible = this.visibleVersionId(file.file_id);
      if (!visible) continue;
      const row = indexed.get(file.file_id);
      if (!row) issues.push({ severity: "warning", kind: "index_missing", detail: "file has no index document yet", fileId: file.file_id });
      else if (row !== visible) issues.push({ severity: "warning", kind: "index_stale", detail: "index document points at an older version", fileId: file.file_id, versionId: row });
    }
    return {
      checkedVersions: versions.length,
      checkedChunks,
      deep,
      issues,
      orphanObjects,
      ok: issues.every((issue) => issue.severity === "warning"),
    };
  }

  async gc(options: { graceMs?: number; dryRun?: boolean } = {}): Promise<{ removed: number; bytes: number; candidates: number }> {
    this.assertUnlocked();
    const graceMs = options.graceMs ?? 24 * 60 * 60 * 1000;
    const dryRun = options.dryRun ?? true;
    const referenced = this.repository.referencedChunkIds();
    const pinnedObjects = new Set(
      this.repository.db.all<{ storage_object_id: string }>("SELECT DISTINCT storage_object_id FROM chunk_locations WHERE pinned = 1").map((r) => r.storage_object_id),
    );
    const keep = new Set<string>();
    for (const chunkId of referenced) keep.add(this.objectStore.storageObjectIdForChunk(chunkId));
    let removed = 0;
    let bytes = 0;
    let candidates = 0;
    const now = this.clock();
    const walk = async (dir: string): Promise<void> => {
      let entries: import("node:fs").Dirent[];
      try {
        entries = await fs.readdir(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const entry of entries) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          await walk(full);
          continue;
        }
        if (!entry.isFile()) continue;
        const id = entry.name;
        if (keep.has(id)) continue;
        if (pinnedObjects.has(id)) continue;
        const stat = await fs.stat(full);
        if (now - stat.mtimeMs < graceMs) continue;
        candidates++;
        if (!dryRun) {
          await fs.rm(full, { force: true });
          removed++;
          bytes += stat.size;
        }
      }
    };
    await walk(path.join(this.dir, "objects"));
    return { removed, bytes, candidates };
  }

  async cleanupTemp(): Promise<number> {
    this.assertUnlocked();
    return this.objectStore.cleanupTemp();
  }

  stats(): { vaultId: string; deviceId: string; files: number; versions: number; chunks: number; ops: number; bytes: number; conflicts: number; devices: number } {
    this.assertUnlocked();
    return { vaultId: this.vaultId, deviceId: this.device.deviceId, ...this.repository.stats() };
  }

  async backup(targetDir: string): Promise<BackupReport> {
    this.assertUnlocked();
    const dest = path.resolve(targetDir);
    if (existsSync(dest)) {
      const entries = await fs.readdir(dest);
      if (entries.length > 0) throw new SvError("ALREADY_EXISTS", `backup directory ${dest} is not empty`);
    }
    await fs.mkdir(dest, { recursive: true, mode: 0o700 });
    await atomicWriteFile(path.join(dest, "vault.key"), `${JSON.stringify(this.keyFile, null, 2)}\n`);
    await atomicWriteFile(path.join(dest, CONFIG_FILE), `${canonicalJson(this.config as unknown as Record<string, unknown>)}\n`);
    await atomicWriteFile(path.join(dest, DEVICE_DIR, `${this.device.deviceId}.key`), `${JSON.stringify(sealDeviceKey(this.device, this.keys.deviceWrapKey), null, 2)}\n`);
    const dbPath = path.join(dest, "metadata.sqlite");
    this.database.vacuumInto(dbPath);
    const dbBytes = await fs.readFile(dbPath);
    let objects = 0;
    let bytes = 0;
    const walk = async (dir: string, rel: string): Promise<void> => {
      let entries: import("node:fs").Dirent[];
      try {
        entries = await fs.readdir(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const entry of entries) {
        const full = path.join(dir, entry.name);
        const targetRel = rel === "" ? entry.name : `${rel}/${entry.name}`;
        const targetFull = path.join(dest, "objects", targetRel);
        if (entry.isDirectory()) {
          await fs.mkdir(targetFull, { recursive: true, mode: 0o700 });
          await walk(full, targetRel);
        } else if (entry.isFile()) {
          await fs.mkdir(path.dirname(targetFull), { recursive: true, mode: 0o700 });
          try {
            await fs.link(full, targetFull);
          } catch {
            await fs.copyFile(full, targetFull);
          }
          const stat = await fs.stat(full);
          objects++;
          bytes += stat.size;
        }
      }
    };
    await fs.mkdir(path.join(dest, "objects"), { recursive: true, mode: 0o700 });
    await walk(path.join(this.dir, "objects"), "");
    const report: BackupReport = {
      dir: dest,
      vaultId: this.vaultId,
      files: this.repository.count("files"),
      objects,
      bytes,
      databaseBlake3: blake3Hex(dbBytes),
      createdAt: this.clock(),
    };
    await atomicWriteFile(path.join(dest, "backup.json"), `${JSON.stringify(report, null, 2)}\n`);
    return report;
  }

  static async restoreFromBackup(options: { backupDir: string; dir: string; passphrase: string }): Promise<Vault> {
    const backupDir = path.resolve(options.backupDir);
    const target = path.resolve(options.dir);
    if (existsSync(target)) {
      const entries = await fs.readdir(target);
      if (entries.length > 0) throw new SvError("ALREADY_EXISTS", `restore target ${target} is not empty`);
    }
    const report = await readJsonFile<BackupReport>(path.join(backupDir, "backup.json"), "backup manifest");
    const config = await readJsonFile<VaultConfig>(path.join(backupDir, CONFIG_FILE), "backup vault configuration");
    if (config.vault_id !== report.vaultId) throw new SvError("CORRUPT_METADATA", "backup manifest does not match the vault configuration");
    await fs.mkdir(path.join(target, DEVICE_DIR), { recursive: true, mode: 0o700 });
    await fs.copyFile(path.join(backupDir, KEY_FILE), path.join(target, KEY_FILE));
    await fs.copyFile(path.join(backupDir, CONFIG_FILE), path.join(target, CONFIG_FILE));
    for (const entry of await fs.readdir(path.join(backupDir, DEVICE_DIR))) {
      await fs.copyFile(path.join(backupDir, DEVICE_DIR, entry), path.join(target, DEVICE_DIR, entry));
    }
    await fs.copyFile(path.join(backupDir, "metadata.sqlite"), path.join(target, "metadata.sqlite"));
    await fs.mkdir(path.join(target, "objects"), { recursive: true, mode: 0o700 });
    const copyTree = async (from: string, to: string): Promise<void> => {
      for (const entry of await fs.readdir(from, { withFileTypes: true })) {
        const src = path.join(from, entry.name);
        const dst = path.join(to, entry.name);
        if (entry.isDirectory()) {
          await fs.mkdir(dst, { recursive: true, mode: 0o700 });
          await copyTree(src, dst);
        } else if (entry.isFile()) {
          await fs.mkdir(path.dirname(dst), { recursive: true, mode: 0o700 });
          await fs.copyFile(src, dst);
        }
      }
    };
    await copyTree(path.join(backupDir, "objects"), path.join(target, "objects"));
    const vault = await Vault.open({ dir: target, passphrase: options.passphrase });
    const report2 = await vault.verify({ deep: false });
    if (!report2.ok) {
      await vault.lock();
      throw new SvError("CORRUPT_METADATA", "restored vault failed integrity checks", {
        hint: "检查备份完整性；已恢复的数据已保留，可人工排查。",
      });
    }
    return vault;
  }

  // ---------------------------------------------------------------- devices
  listDevices(): DeviceInfo[] {
    this.assertUnlocked();
    return this.repository.listDevices().map((row) => ({
      deviceId: row.device_id,
      name: row.name,
      publicKey: row.public_key,
      addedAt: Number(row.added_at),
      revokedAt: row.revoked_at === null ? null : Number(row.revoked_at),
      isSelf: row.device_id === this.device.deviceId,
    }));
  }

  /** Registers another device's public key (used after a pairing exchange). */
  async enrollDevice(deviceId: string, publicKeyHex: string, name: string): Promise<void> {
    if (this.repository.getDevice(deviceId)) throw new SvError("ALREADY_EXISTS", "device is already enrolled");
    this.commitOp({ kind: "device.add", device_id: deviceId, public_key: encodeBase64Url(publicKeyHex), name });
  }

  async revokeDevice(deviceId: string, reason = "user-revoked"): Promise<void> {
    if (!this.repository.getDevice(deviceId)) throw new SvError("NOT_FOUND", "device is not enrolled");
    if (deviceId === this.device.deviceId) throw new SvError("PERMISSION_DENIED", "use another device to revoke this one");
    this.commitOp({ kind: "device.revoke", device_id: deviceId, reason });
  }

  /** Tests only: override the chunker (kept off the public surface). */
  static forTestingCreate(options: CreateVaultOptions & { chunker: ChunkerParams }): Promise<Vault> {
    return Vault.create(options);
  }
}

function encodeBase64Url(hex: string): string {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return Buffer.from(bytes).toString("base64url");
}

function loadStoredChunker(db: VaultDb): ChunkerParams {
  const stored = db.get<{ value: string }>("SELECT value FROM vault_meta WHERE key = 'chunker'");
  if (!stored) return DEFAULT_CHUNKER;
  try {
    const parsed = JSON.parse(stored.value) as ChunkerParams;
    if (parsed.algorithm !== "fastcdc" || !Number.isSafeInteger(parsed.min) || !Number.isSafeInteger(parsed.avg) || !Number.isSafeInteger(parsed.max)) {
      throw new Error("invalid chunker parameters");
    }
    return parsed;
  } catch (cause) {
    throw new SvError("CORRUPT_METADATA", "stored chunker parameters are invalid", { cause });
  }
}

async function readHead(file: string, bytes: number): Promise<Uint8Array> {
  const handle = await fs.open(file, "r");
  try {
    const buffer = new Uint8Array(bytes);
    const { bytesRead } = await handle.read(buffer, 0, bytes, 0);
    return buffer.subarray(0, bytesRead);
  } finally {
    await handle.close();
  }
}

export { joinPath, pathDirname, shortId, conflictId };
