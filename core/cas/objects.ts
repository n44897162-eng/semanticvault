// Content-addressed, encrypted object store on the local filesystem.
//
// Write path (task book §3.3): write temp object -> fsync -> verify MAC and
// plaintext hash -> atomic rename -> fsync directory -> transaction commit.
// A crash at any point leaves either the old state or a stale temp file, never
// a partially published object that is referenced by metadata.

import { randomBytes } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import * as fs from "node:fs/promises";
import { existsSync } from "node:fs";
import * as path from "node:path";
import { SvError } from "../protocol/ids-shim.ts";
import { bytesToHex, hexToBytes, isStorageObjectId } from "../../packages/protocol/ids.ts";
import { kmac } from "./ids.ts";
import { chunkAad, decryptObject, encryptObject, MAX_OBJECT_BYTES } from "../crypto/aead.ts";
import { blake3Bytes } from "../crypto/hash.ts";
import { crashPoint, maybeFailWrite } from "../testing/faults.ts";

export interface ObjectStoreInit {
  readonly root: string;
  readonly vaultId: string;
  readonly contentKey: Uint8Array;
  readonly dedupKey: Uint8Array;
}

export interface PutChunkResult {
  readonly storageObjectId: string;
  readonly storedSize: number;
  readonly created: boolean;
}

function enospc(cause: unknown): SvError {
  return new SvError("DISK_FULL", "disk is full while writing an object", {
    hint: "释放磁盘空间或清理未固定缓存后重试；已存在的元数据不会被破坏。",
    cause,
  });
}

export class ObjectStore {
  readonly root: string;
  readonly vaultId: string;
  private readonly objectRoot: string;
  private readonly tmpRoot: string;
  private readonly contentKey: Uint8Array;
  private readonly dedupKey: Uint8Array;
  /** Objects verified in this session; cleared on process start (fail-safe). */
  private readonly verified = new Set<string>();

  constructor(init: ObjectStoreInit) {
    this.root = init.root;
    this.vaultId = init.vaultId;
    this.objectRoot = path.join(init.root, "objects");
    this.tmpRoot = path.join(init.root, "tmp");
    this.contentKey = init.contentKey;
    this.dedupKey = init.dedupKey;
  }

  async init(): Promise<void> {
    await fs.mkdir(this.objectRoot, { recursive: true, mode: 0o700 });
    await fs.mkdir(this.tmpRoot, { recursive: true, mode: 0o700 });
  }

  storageObjectIdForChunk(chunkIdHex: string): string {
    return kmac(this.dedupKey, "chunk", hexToBytes(chunkIdHex));
  }

  objectPath(storageObjectId: string): string {
    if (!isStorageObjectId(storageObjectId)) throw new Error("invalid storage object id");
    return path.join(this.objectRoot, storageObjectId.slice(0, 2), storageObjectId);
  }

  private async fsyncDir(dir: string): Promise<void> {
    // Directory fsync makes the rename durable.  Not supported everywhere, so a
    // failure here is reported but does not corrupt anything.
    let handle: fs.FileHandle | null = null;
    try {
      handle = await fs.open(dir, fsConstants.O_RDONLY);
      await handle.sync();
    } catch {
      /* best effort on filesystems that reject directory fsync */
    } finally {
      await handle?.close().catch(() => undefined);
    }
  }

  private async writeVerified(target: string, bytes: Uint8Array, storageObjectId: string, chunkId: string): Promise<void> {
    const dir = path.dirname(target);
    await fs.mkdir(dir, { recursive: true, mode: 0o700 });
    const temp = path.join(this.tmpRoot, `${bytesToHex(randomBytes(8))}.part`);
    let handle: fs.FileHandle | null = null;
    try {
      handle = await fs.open(temp, "wx", 0o600);
      maybeFailWrite();
      await handle.writeFile(bytes);
      await handle.sync();
      await handle.close();
      handle = null;
      crashPoint("object.temp-written");
      // Verify before publishing: authenticate, decrypt and re-hash.
      const onDisk = await fs.readFile(temp);
      this.verifyObject(storageObjectId, chunkId, onDisk);
      crashPoint("object.verified");
      try {
        await fs.rename(temp, target);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "EEXIST" || (error as NodeJS.ErrnoException).code === "ENOTEMPTY") {
          // Another writer won the race; identical content, keep theirs.
          await fs.rm(temp, { force: true });
        } else {
          throw error;
        }
      }
      await this.fsyncDir(dir);
      crashPoint("object.published");
    } catch (error) {
      if (handle) await handle.close().catch(() => undefined);
      await fs.rm(temp, { force: true }).catch(() => undefined);
      if ((error as NodeJS.ErrnoException).code === "ENOSPC" || (error as NodeJS.ErrnoException).code === "EDQUOT") throw enospc(error);
      throw error;
    }
  }

  /** Encrypts and stores a chunk; identical content is stored once per vault. */
  async putChunk(chunkId: string, plaintext: Uint8Array): Promise<PutChunkResult> {
    const actual = bytesToHex(blake3Bytes(plaintext));
    if (actual !== chunkId) {
      throw new SvError("HASH_MISMATCH", "chunk content does not match its chunk id", {
        details: { expected: chunkId, actual },
      });
    }
    const storageObjectId = this.storageObjectIdForChunk(chunkId);
    const target = this.objectPath(storageObjectId);
    const existing = await this.statObject(storageObjectId);
    if (existing) {
      // Never overwrite orphan bytes, but do not pay a full decrypt+hash for
      // every duplicate chunk: verify once per session (a corrupted object is
      // still detected on first use in each process).
      if (this.verified.has(storageObjectId)) {
        return { storageObjectId, storedSize: existing.size, created: false };
      }
      const onDisk = await fs.readFile(target);
      try {
        this.verifyObject(storageObjectId, chunkId, onDisk);
        this.verified.add(storageObjectId);
      } catch (cause) {
        throw new SvError("MAC_VERIFICATION_FAILED", "existing stored object failed verification; refusing to overwrite", { cause });
      }
      return { storageObjectId, storedSize: existing.size, created: false };
    }
    const sealed = encryptObject(this.contentKey, plaintext, chunkAad(this.vaultId, storageObjectId));
    await this.writeVerified(target, sealed.bytes, storageObjectId, chunkId);
    return { storageObjectId, storedSize: sealed.bytes.length, created: true };
  }

  /** ChunkSink adapter used by the streaming pipeline. */
  async put(chunkId: string, plaintext: Uint8Array): Promise<PutChunkResult> {
    return this.putChunk(chunkId, plaintext);
  }

  /** Adopts a ciphertext object downloaded from the relay after full verification. */
  async putCiphertext(chunkId: string, storageObjectId: string, sealedBytes: Uint8Array): Promise<void> {
    const expected = this.storageObjectIdForChunk(chunkId);
    if (expected !== storageObjectId) {
      throw new SvError("HASH_MISMATCH", "storage object id does not match the chunk id for this vault");
    }
    if (sealedBytes.length > MAX_OBJECT_BYTES) {
      throw new SvError("UNSUPPORTED_OPERATION", "object exceeds the maximum accepted size", {
        details: { length: sealedBytes.length, max: MAX_OBJECT_BYTES },
      });
    }
    this.verifyObject(storageObjectId, chunkId, sealedBytes);
    this.verified.add(storageObjectId);
    const target = this.objectPath(storageObjectId);
    const existing = await this.statObject(storageObjectId);
    if (existing) return;
    await this.writeVerified(target, sealedBytes, storageObjectId, chunkId);
  }

  verifyObject(storageObjectId: string, chunkId: string, sealedBytes: Uint8Array): void {
    if (this.storageObjectIdForChunk(chunkId) !== storageObjectId) {
      throw new SvError("HASH_MISMATCH", "storage object id mismatch");
    }
    const plain = decryptObject(this.contentKey, sealedBytes, chunkAad(this.vaultId, storageObjectId));
    const digest = bytesToHex(blake3Bytes(plain));
    if (digest !== chunkId) {
      throw new SvError("HASH_MISMATCH", "decrypted chunk does not match its chunk id", {
        details: { expected: chunkId, actual: digest },
      });
    }
  }

  async readSealed(storageObjectId: string): Promise<Uint8Array> {
    return fs.readFile(this.objectPath(storageObjectId));
  }

  async readChunkPlaintext(chunkId: string): Promise<Uint8Array> {
    const storageObjectId = this.storageObjectIdForChunk(chunkId);
    const sealed = await this.readSealed(storageObjectId);
    return decryptObject(this.contentKey, sealed, chunkAad(this.vaultId, storageObjectId));
  }

  async statObject(storageObjectId: string): Promise<{ size: number } | null> {
    try {
      const st = await fs.stat(this.objectPath(storageObjectId));
      return { size: st.size };
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw error;
    }
  }

  async hasObject(storageObjectId: string): Promise<boolean> {
    return (await this.statObject(storageObjectId)) !== null;
  }

  hasObjectSync(storageObjectId: string): boolean {
    return existsSync(this.objectPath(storageObjectId));
  }

  chunkPresentSync(chunkId: string): boolean {
    return this.hasObjectSync(this.storageObjectIdForChunk(chunkId));
  }

  async removeObject(storageObjectId: string): Promise<void> {
    await fs.rm(this.objectPath(storageObjectId), { force: true });
  }

  /** Cleans temp files left behind by a crash; never touches published objects. */
  async cleanupTemp(): Promise<number> {
    let removed = 0;
    let entries: string[] = [];
    try {
      entries = await fs.readdir(this.tmpRoot);
    } catch {
      return 0;
    }
    for (const entry of entries) {
      await fs.rm(path.join(this.tmpRoot, entry), { force: true }).catch(() => undefined);
      removed++;
    }
    return removed;
  }

  async diskUsageBytes(): Promise<number> {
    let total = 0;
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
        else if (entry.isFile()) total += (await fs.stat(full)).size;
      }
    };
    await walk(this.objectRoot);
    return total;
  }
}
