// Device roster listing, enrollment, and revocation helpers.

import { SvError } from "../protocol/ids-shim.ts";
import type { Repo } from "../metadata/repo.ts";
import type { VaultOp } from "../crdt/ops.ts";
import type { DeviceInfo } from "./types.ts";

export interface DeviceOpContext {
  readonly repo: Repo;
  readonly selfDeviceId: string;
  readonly commitOp: (op: VaultOp) => unknown;
}

export function encodeBase64Url(hex: string): string {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return Buffer.from(bytes).toString("base64url");
}

export function listVaultDevices(repo: Repo, selfDeviceId: string): DeviceInfo[] {
  return repo.listDevices().map((row) => ({
    deviceId: row.device_id,
    name: row.name,
    publicKey: row.public_key,
    addedAt: Number(row.added_at),
    revokedAt: row.revoked_at === null ? null : Number(row.revoked_at),
    isSelf: row.device_id === selfDeviceId,
  }));
}

/** Registers another device's public key (used after a pairing exchange). */
export async function enrollVaultDevice(ctx: DeviceOpContext, deviceId: string, publicKeyHex: string, name: string): Promise<void> {
  if (ctx.repo.getDevice(deviceId)) throw new SvError("ALREADY_EXISTS", "device is already enrolled");
  ctx.commitOp({ kind: "device.add", device_id: deviceId, public_key: encodeBase64Url(publicKeyHex), name });
}

export async function revokeVaultDevice(ctx: DeviceOpContext, deviceId: string, reason = "user-revoked"): Promise<void> {
  if (!ctx.repo.getDevice(deviceId)) throw new SvError("NOT_FOUND", "device is not enrolled");
  if (deviceId === ctx.selfDeviceId) throw new SvError("PERMISSION_DENIED", "use another device to revoke this one");
  ctx.commitOp({ kind: "device.revoke", device_id: deviceId, reason });
}
