// The Vault: the single entry point used by the CLI, the relay client, tests and
// (through the WASM subset) the browser.  Every mutation becomes a signed
// operation; every read is verified against the content hash.

import * as fs from "node:fs/promises";
import { existsSync } from "node:fs";
import * as path from "node:path";
import { blake3 } from "@noble/hashes/blake3.js";
import { encryptObject } from "../crypto/aead.ts";
import { createKeyFile, unlockKeyFile, validateKeyFile, type Argon2Params, type VaultKeyFile, type VaultKeys } from "../crypto/keys.ts";
import { generateDeviceKeypair, openDeviceKey, sealDeviceKey, sign, type DeviceKeypair, type EncryptedDeviceKey } from "../crypto/device.ts";
import { canonicalJson } from "../../packages/protocol/canonical.ts";
import {
  SvError, bytesToHex, formatOpId, isVaultId, newFileId, newVaultId, shortId,
} from "../protocol/ids-shim.ts";
import { DEFAULT_CHUNKER, buildManifest, type ChunkerParams, type FileManifest } from "../model/manifest.ts";
import { compareHlc, decodeHlc, encodeHlc, hlcNow, maxHlc, type Hlc } from "../model/hlc.ts";
import { basename as pathBasename, dirname as pathDirname, isInside, joinPath, normalizeVaultPath, pathKey } from "../model/path.ts";
import { VaultDb } from "../metadata/db.ts";
import { Repo, type VersionRow } from "../metadata/repo.ts";
import { ObjectStore } from "../cas/objects.ts";
import { bufferSource, chunkAndStore, fileBlockSource } from "../cas/chunker.ts";
import { applyOperation, type ApplyContext } from "../crdt/apply.ts";
import { canonicalOpPayload, createEnvelope, opPayload, type OpEnvelope, type VaultOp } from "../crdt/ops.ts";
import { conflictId } from "../crdt/conflicts.ts";
import { detectContentType } from "./mime.ts";
import { atomicWriteFile, readJsonFile } from "./fsutil.ts";
import { bootstrapVault } from "./join.ts";
import { crashPoint } from "../testing/faults.ts";
import {
  CONFIG_FILE,
  DEVICE_DIR,
  KEY_FILE,
  VAULT_FORMAT_VERSION,
  type BackupReport,
  type ConflictRecord,
  type CreateVaultOptions,
  type DeviceInfo,
  type DirectoryImportResult,
  type FileEntry,
  type ImportOptions,
  type ImportResult,
  type OpenVaultOptions,
  type SearchHit,
  type SearchQuery,
  type VaultConfig,
  type VerifyReport,
} from "./types.ts";
import {
  assertNamespaceAvailable,
  ensureVaultDirectory,
  hasDescendantPaths,
  isActiveDirectory,
  mkdirVault,
  renameVaultDirectory,
  resolveFreePath,
  rmdirVault,
} from "./directories.ts";
import {
  findEntryByDisplayPath,
  findEntryByPath,
  listVaultDirectory,
  listVaultEntries,
  listVaultNames,
  searchVault,
} from "./queries.ts";
import { listVaultConflicts, resolveVaultConflict } from "./conflicts.ts";
import { processVaultIndexJobs, rebuildVaultSearchIndex } from "./indexing.ts";
import { backupVault, gcVault, restoreVaultFromBackup, verifyVault } from "./maintenance.ts";
import { enrollVaultDevice, listVaultDevices, revokeVaultDevice } from "./devices.ts";

export { VAULT_FORMAT_VERSION } from "./types.ts";
export type {
  BackupReport,
  ConflictRecord,
  CreateVaultOptions,
  DeviceInfo,
  DirectoryImportResult,
  FileEntry,
  ImportOptions,
  ImportResult,
  LocalAvailability,
  OpenVaultOptions,
  SearchHit,
  SearchQuery,
  VerifyIssue,
  VerifyReport,
} from "./types.ts";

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
  async importFile(localPath: string, options: ImportOptions = {}): Promise<ImportResult> {
    this.assertUnlocked();
    const stat = await fs.lstat(localPath);
    if (stat.isSymbolicLink()) {
      throw new SvError("UNSUPPORTED_OPERATION", "symbolic links are not imported in v1", { hint: "复制目标内容后再导入。" });
    }
    if (!stat.isFile()) throw new SvError("UNSUPPORTED_OPERATION", "only regular files can be imported");
    const targetPath = normalizeVaultPath(options.path ?? path.basename(localPath));
    const freePath = resolveFreePath(this.repository, this.device.deviceId, targetPath, options.fileId ?? "", options.autoRename ?? false);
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

  private directoryContext() {
    return {
      database: this.database,
      repo: this.repository,
      clock: this.clock,
      commitOp: (op: VaultOp) => this.commitOp(op),
      processIndexJobs: (limit?: number) => this.processIndexJobs(limit),
    };
  }

  async ensureDirectory(target: string): Promise<void> {
    await ensureVaultDirectory(this.directoryContext(), target);
  }

  async mkdir(target: string): Promise<void> {
    await mkdirVault(this.directoryContext(), target);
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
    const storedPath = resolveFreePath(this.repository, this.device.deviceId, normalized, fileId, options.autoRename ?? false);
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
    resolveFreePath(this.repository, this.device.deviceId, to, entry.fileId, false);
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
    const target = resolveFreePath(this.repository, this.device.deviceId, to, "", false);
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
    if (isActiveDirectory(this.repository, pathKey(to)) || hasDescendantPaths(this.repository, pathKey(to))) {
      throw new SvError("UNSUPPORTED_OPERATION", "destination is a directory", { details: { fs_errno: "EISDIR" } });
    }
    assertNamespaceAvailable(this.repository, to, sourceEntry.fileId);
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
    return renameVaultDirectory(this.directoryContext(), fromPath, toPath);
  }

  /** Deletes an empty directory record; non-empty directories are refused. */
  async rmdir(targetPath: string): Promise<void> {
    await rmdirVault(this.directoryContext(), targetPath);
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

  /**
   * Restores a deleted file.  When a path is given it is re-registered; without
   * one the most recent historical path is used so the file becomes reachable
   * again instead of being an invisible tombstone.
   */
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
    return findEntryByDisplayPath(this.repository, targetPath);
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
  listEntries(options: { prefix?: string; includeDeleted?: boolean; limit?: number; offset?: number } = {}): FileEntry[] {
    this.assertUnlocked();
    return listVaultEntries(this.repository, options);
  }

  entryByPath(targetPath: string): FileEntry | null {
    this.assertUnlocked();
    return findEntryByPath(this.repository, targetPath);
  }

  /** Lightweight listing for VFS adapters: names and kinds only. */
  listNames(targetPath: string): { name: string; type: "file" | "dir"; size: number }[] {
    this.assertUnlocked();
    return listVaultNames(this.repository, targetPath);
  }

  listDirectory(targetPath: string): { directories: string[]; files: FileEntry[] } {
    this.assertUnlocked();
    return listVaultDirectory(this.repository, targetPath);
  }

  search(query: SearchQuery): SearchHit[] {
    this.assertUnlocked();
    return searchVault(this.repository, query);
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
    return listVaultConflicts(this.repository);
  }

  resolveConflict(conflictIdValue: string, resolution: "keep_a" | "keep_b" | "keep_both"): void {
    this.assertUnlocked();
    resolveVaultConflict(
      {
        database: this.database,
        repo: this.repository,
        deviceId: this.device.deviceId,
        commitOp: (op) => this.commitOp(op),
        restore: (fileId, restorePath) => this.restore(fileId, restorePath),
      },
      conflictIdValue,
      resolution,
    );
  }

  // --------------------------------------------------------------- indexing
  private indexContext() {
    return {
      database: this.database,
      repo: this.repository,
      objectStore: this.objectStore,
      clock: this.clock,
      visibleVersionId: (fileId: string) => this.visibleVersionId(fileId),
    };
  }

  /** Rebuilds the whole derived full-text index; safe to run at any time. */
  async rebuildSearchIndex(): Promise<{ queued: number; processed: number }> {
    this.assertUnlocked();
    return rebuildVaultSearchIndex(this.indexContext());
  }

  async processIndexJobs(limit = 200): Promise<number> {
    return processVaultIndexJobs(this.indexContext(), limit);
  }

  // ------------------------------------------------------------ maintenance
  async verify(options: { deep?: boolean; withMac?: boolean } = {}): Promise<VerifyReport> {
    this.assertUnlocked();
    return verifyVault(
      {
        dir: this.dir,
        deviceId: this.device.deviceId,
        repo: this.repository,
        objectStore: this.objectStore,
        visibleVersionId: (fileId) => this.visibleVersionId(fileId),
      },
      options,
    );
  }

  async gc(options: { graceMs?: number; dryRun?: boolean } = {}): Promise<{ removed: number; bytes: number; candidates: number }> {
    this.assertUnlocked();
    return gcVault(
      {
        dir: this.dir,
        repo: this.repository,
        objectStore: this.objectStore,
        clock: this.clock,
      },
      options,
    );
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
    return backupVault(
      {
        dir: this.dir,
        vaultId: this.vaultId,
        config: this.config,
        keyFile: this.keyFile,
        keys: this.keys,
        device: this.device,
        database: this.database,
        repo: this.repository,
        clock: this.clock,
      },
      targetDir,
    );
  }

  static async restoreFromBackup(options: { backupDir: string; dir: string; passphrase: string }): Promise<Vault> {
    return restoreVaultFromBackup(options, (openOptions) => Vault.open(openOptions));
  }

  // ---------------------------------------------------------------- devices
  listDevices(): DeviceInfo[] {
    this.assertUnlocked();
    return listVaultDevices(this.repository, this.device.deviceId);
  }

  /** Registers another device's public key (used after a pairing exchange). */
  async enrollDevice(deviceId: string, publicKeyHex: string, name: string): Promise<void> {
    await enrollVaultDevice(
      { repo: this.repository, selfDeviceId: this.device.deviceId, commitOp: (op) => this.commitOp(op) },
      deviceId,
      publicKeyHex,
      name,
    );
  }

  async revokeDevice(deviceId: string, reason = "user-revoked"): Promise<void> {
    await revokeVaultDevice(
      { repo: this.repository, selfDeviceId: this.device.deviceId, commitOp: (op) => this.commitOp(op) },
      deviceId,
      reason,
    );
  }

  /** Tests only: override the chunker (kept off the public surface). */
  static forTestingCreate(options: CreateVaultOptions & { chunker: ChunkerParams }): Promise<Vault> {
    return Vault.create(options);
  }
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
