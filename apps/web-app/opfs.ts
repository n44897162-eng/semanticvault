// OPFS helpers.  Only ciphertext and signed envelopes are ever stored here:
// decrypted paths, notes and content stay in memory for this tab's lifetime.

const ROOT = "semanticvault";

async function directoryHandle(parts: readonly string[], create: boolean): Promise<FileSystemDirectoryHandle | null> {
  const storage = navigator.storage as StorageManager & { getDirectory?: () => Promise<FileSystemDirectoryHandle> };
  if (!storage || typeof storage.getDirectory !== "function") return null;
  let handle = await storage.getDirectory();
  for (const part of [ROOT, ...parts]) {
    try {
      handle = await handle.getDirectoryHandle(part, { create });
    } catch {
      return null;
    }
  }
  return handle;
}

export function opfsAvailable(): boolean {
  return typeof navigator !== "undefined" && typeof navigator.storage?.getDirectory === "function";
}

export async function writeOpfs(path: readonly string[], name: string, bytes: Uint8Array): Promise<boolean> {
  const dir = await directoryHandle(path, true);
  if (!dir) return false;
  const lock = navigator.locks?.request(`sv-opfs:${[...path, name].join("/")}`, async () => {
    const file = await dir.getFileHandle(name, { create: true });
    const writable = await file.createWritable();
    await writable.write(bytes as unknown as BufferSource);
    await writable.close();
  });
  if (lock) await lock;
  return true;
}

export async function readOpfs(path: readonly string[], name: string): Promise<Uint8Array | null> {
  const dir = await directoryHandle(path, false);
  if (!dir) return null;
  try {
    const file = await dir.getFileHandle(name);
    const blob = await file.getFile();
    return new Uint8Array(await blob.arrayBuffer());
  } catch {
    return null;
  }
}

export async function listOpfs(path: readonly string[]): Promise<string[]> {
  const dir = await directoryHandle(path, false);
  if (!dir) return [];
  const names: string[] = [];
  // @ts-expect-error async iteration over directory handles is supported in Chromium
  for await (const [name] of dir.entries()) names.push(String(name));
  return names;
}

export async function storeEnvelope(vaultId: string, serverSeq: number, envelope: unknown): Promise<void> {
  const json = new TextEncoder().encode(JSON.stringify(envelope));
  await writeOpfs(["vaults", vaultId, "ops"], `${String(serverSeq).padStart(12, "0")}.json`, json);
}

export async function loadEnvelopes(vaultId: string): Promise<{ seq: number; envelope: unknown }[]> {
  const names = (await listOpfs(["vaults", vaultId, "ops"])).filter((name) => name.endsWith(".json")).sort();
  const out: { seq: number; envelope: unknown }[] = [];
  for (const name of names) {
    const bytes = await readOpfs(["vaults", vaultId, "ops"], name);
    if (!bytes) continue;
    try {
      out.push({ seq: Number(name.slice(0, name.indexOf("."))), envelope: JSON.parse(new TextDecoder().decode(bytes)) });
    } catch {
      /* skip corrupt cache entry */
    }
  }
  return out;
}

export async function cacheObject(vaultId: string, storageObjectId: string, bytes: Uint8Array): Promise<void> {
  await writeOpfs(["vaults", vaultId, "objects", storageObjectId.slice(0, 2)], storageObjectId, bytes);
}

export async function loadObject(vaultId: string, storageObjectId: string): Promise<Uint8Array | null> {
  return readOpfs(["vaults", vaultId, "objects", storageObjectId.slice(0, 2)], storageObjectId);
}

export async function cacheSizeBytes(vaultId: string): Promise<number> {
  const objects = await listOpfs(["vaults", vaultId, "objects"]);
  let total = 0;
  for (const bucket of objects) {
    for (const name of await listOpfs(["vaults", vaultId, "objects", bucket])) {
      const bytes = await readOpfs(["vaults", vaultId, "objects", bucket], name);
      total += bytes?.length ?? 0;
    }
  }
  return total;
}
