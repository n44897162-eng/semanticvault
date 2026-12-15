// Small durable file helpers used for vault metadata (key file, vault.json,
// backups).  Content objects have their own stricter path in core/cas.

import * as fs from "node:fs/promises";
import * as path from "node:path";
import { randomBytes } from "node:crypto";
import { SvError } from "../protocol/ids-shim.ts";

export async function atomicWriteFile(target: string, contents: string | Uint8Array, mode = 0o600): Promise<void> {
  const dir = path.dirname(target);
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  const temp = path.join(dir, `.${path.basename(target)}.${randomBytes(6).toString("hex")}.tmp`);
  let handle: import("node:fs/promises").FileHandle | null = null;
  try {
    handle = await fs.open(temp, "wx", mode);
    await handle.writeFile(contents);
    await handle.sync();
    await handle.close();
    handle = null;
    await fs.rename(temp, target);
    // Directory fsync is best effort: Windows rejects fsync on directories with
    // EPERM.  The handle is closed in `finally`, otherwise a rejected fsync
    // leaks the descriptor until garbage collection (DEP0137 / "Closing file
    // descriptor N on garbage collection").
    let dirHandle: import("node:fs/promises").FileHandle | null = null;
    try {
      dirHandle = await fs.open(dir, "r");
      await dirHandle.sync();
    } catch {
      /* best effort on filesystems that reject directory fsync */
    } finally {
      await dirHandle?.close().catch(() => undefined);
    }
  } catch (error) {
    if (handle) await handle.close().catch(() => undefined);
    await fs.rm(temp, { force: true }).catch(() => undefined);
    if ((error as NodeJS.ErrnoException).code === "ENOSPC") {
      throw new SvError("DISK_FULL", "disk is full while writing vault metadata", { cause: error });
    }
    throw error;
  }
}

export async function readJsonFile<T>(file: string, what: string): Promise<T> {
  let text: string;
  try {
    text = await fs.readFile(file, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      throw new SvError("NOT_FOUND", `${what} not found at ${file}`);
    }
    throw error;
  }
  try {
    return JSON.parse(text) as T;
  } catch (cause) {
    throw new SvError("CORRUPT_METADATA", `${what} is not valid JSON`, { cause });
  }
}

export async function pathExists(target: string): Promise<boolean> {
  try {
    await fs.stat(target);
    return true;
  } catch {
    return false;
  }
}
