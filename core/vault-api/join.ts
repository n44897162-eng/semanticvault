// Bootstrapping a vault on a device that already holds the master key (device
// pairing, restore from a recovery kit, or tests).  Split out of vault.ts so the
// create/open/join paths share one on-disk layout.

import * as fs from "node:fs/promises";
import { existsSync } from "node:fs";
import * as path from "node:path";
import { VaultDb } from "../metadata/db.ts";
import { Repo } from "../metadata/repo.ts";
import { createKeyFileFromMaster, deriveVaultKeys, type Argon2Params, type VaultKeys } from "../crypto/keys.ts";
import { generateDeviceKeypair, sealDeviceKey, type DeviceKeypair } from "../crypto/device.ts";
import { deviceIdFromPublicKey, hexToBytes, isDeviceId } from "../../packages/protocol/ids.ts";
import { blake3Bytes } from "../crypto/hash.ts";
import { canonicalJson } from "../../packages/protocol/canonical.ts";
import { SvError, bytesToHex } from "../protocol/ids-shim.ts";
import { encodeHlc, hlcNow } from "../model/hlc.ts";
import { DEFAULT_CHUNKER, type ChunkerParams } from "../model/manifest.ts";

export interface JoinOptions {
  readonly dir: string;
  readonly passphrase: string;
  readonly vaultId: string;
  readonly masterKey: Uint8Array;
  readonly deviceName?: string;
  readonly kdf?: Partial<Argon2Params>;
  readonly chunker?: ChunkerParams;
  readonly now?: () => number;
  /** Device signing key to reuse (pairing); a fresh one is generated otherwise. */
  readonly deviceKeypair?: { readonly privateKey: Uint8Array; readonly publicKey: Uint8Array };
}

export interface Bootstrapped {
  readonly dir: string;
  readonly vaultId: string;
  readonly device: DeviceKeypair;
  readonly keys: VaultKeys;
  readonly db: VaultDb;
  readonly repo: Repo;
  readonly keyFile: ReturnType<typeof createKeyFileFromMaster>["keyFile"];
  readonly config: Record<string, unknown>;
  readonly chunker: ChunkerParams;
}

export async function bootstrapVault(options: JoinOptions): Promise<Bootstrapped> {
  const dir = path.resolve(options.dir);
  const clock = options.now ?? (() => Date.now());
  if (existsSync(dir)) {
    const entries = await fs.readdir(dir);
    if (entries.length > 0) throw new SvError("ALREADY_EXISTS", `directory ${dir} is not empty`);
  } else {
    await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  }
  const { keyFile, keys } = createKeyFileFromMaster(options.passphrase, options.vaultId, options.masterKey, options.kdf ?? {});
  const device = options.deviceKeypair
    ? (() => {
        const publicKey = options.deviceKeypair!.publicKey;
        const privateKey = options.deviceKeypair!.privateKey;
        return { deviceId: deviceIdFromPublicKey(publicKey, blake3Bytes), publicKey, privateKey } as DeviceKeypair;
      })()
    : generateDeviceKeypair();
  const deviceName = options.deviceName ?? "this device";
  const config = {
    format_version: 1,
    vault_id: options.vaultId,
    created_at: clock(),
    device_id: device.deviceId,
    device_name: deviceName,
  };
  const chunker = options.chunker ?? DEFAULT_CHUNKER;
  await fs.mkdir(path.join(dir, "devices"), { recursive: true, mode: 0o700 });
  const { atomicWriteFile } = await import("./fsutil.ts");
  await atomicWriteFile(path.join(dir, "vault.json"), `${canonicalJson(config)}\n`);
  await atomicWriteFile(path.join(dir, "vault.key"), `${JSON.stringify(keyFile, null, 2)}\n`);
  await atomicWriteFile(path.join(dir, "devices", `${device.deviceId}.key`), `${JSON.stringify(sealDeviceKey(device, keys.deviceWrapKey), null, 2)}\n`);
  const db = VaultDb.open({ dbPath: path.join(dir, "metadata.sqlite"), backupDir: path.join(dir, "backups") });
  const repo = new Repo(db);
  db.tx(() => {
    repo.setMeta("vault_id", options.vaultId);
    repo.setMeta("device_id", device.deviceId);
    repo.setMeta("format_version", "1");
    repo.setMeta("created_at", String(config.created_at));
    repo.setMeta("chunker", canonicalJson(chunker as unknown as Record<string, unknown>));
    repo.upsertDevice({
      device_id: device.deviceId,
      public_key: bytesToHex(device.publicKey),
      name: deviceName,
      added_at: config.created_at,
      added_by: null,
      last_hlc: null,
    });
    repo.setMeta("hlc", encodeHlc(hlcNow(null, device.deviceId, clock())));
  });
  return { dir, vaultId: options.vaultId, device, keys, db, repo, keyFile, config, chunker };
}

/** Seeds trust for a peer device before any of its operations arrive. */
export function trustDevice(repo: Repo, deviceId: string, publicKeyHex: string, name: string, now = Date.now()): void {
  if (!/^[0-9a-f]{64}$/u.test(publicKeyHex)) throw new SvError("CORRUPT_METADATA", "peer public key must be 32-byte hex");
  if (!isDeviceId(deviceId)) throw new SvError("CORRUPT_METADATA", "peer device id is invalid");
  if (deviceIdFromPublicKey(hexToBytes(publicKeyHex), blake3Bytes) !== deviceId) {
    throw new SvError("CORRUPT_METADATA", "peer device id does not match its public key");
  }
  repo.upsertDevice({ device_id: deviceId, public_key: publicKeyHex, name, added_at: now, added_by: null, last_hlc: null });
}
