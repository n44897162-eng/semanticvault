// Request authentication shared by the relay client and the relay server.
//
// Every API call is signed by the device's Ed25519 key over a canonical
// description of the request.  The server also enforces a timestamp window and
// a per-device nonce cache, so a captured request cannot be replayed.

import { canonicalBytes } from "./canonical.ts";
import { SvError } from "./errors.ts";
import { isDeviceId, isVaultId } from "./ids.ts";

export const AUTH_MAX_SKEW_MS = 5 * 60 * 1000;
export const NONCE_TTL_MS = 10 * 60 * 1000;

export interface RequestSignaturePayload {
  readonly domain: "sv1/request";
  readonly device_id: string;
  readonly vault_id: string;
  readonly method: string;
  readonly path_and_query: string;
  readonly timestamp: number;
  readonly nonce: string;
  readonly body_blake3: string;
}

export interface RequestAuthHeaders {
  readonly "x-sv-device": string;
  readonly "x-sv-vault": string;
  readonly "x-sv-timestamp": string;
  readonly "x-sv-nonce": string;
  readonly "x-sv-signature": string;
}

export function requestSigningInput(payload: RequestSignaturePayload): Uint8Array {
  return canonicalBytes(payload);
}

export function buildSignaturePayload(input: {
  deviceId: string;
  vaultId: string;
  method: string;
  pathAndQuery: string;
  timestamp: number;
  nonce: string;
  bodyBlake3: string;
}): RequestSignaturePayload {
  if (!isDeviceId(input.deviceId)) throw new Error("invalid device id");
  if (!isVaultId(input.vaultId)) throw new Error("invalid vault id");
  return {
    domain: "sv1/request",
    device_id: input.deviceId,
    vault_id: input.vaultId,
    method: input.method.toUpperCase(),
    path_and_query: input.pathAndQuery,
    timestamp: input.timestamp,
    nonce: input.nonce,
    body_blake3: input.bodyBlake3,
  };
}

export function parseAuthHeaders(headers: Record<string, string | string[] | undefined>): RequestAuthHeaders {
  const pick = (name: keyof RequestAuthHeaders): string => {
    const value = headers[name];
    if (typeof value !== "string" || value.length === 0) {
      throw new SvError("PERMISSION_DENIED", `missing authentication header ${name}`);
    }
    return value;
  };
  return {
    "x-sv-device": pick("x-sv-device"),
    "x-sv-vault": pick("x-sv-vault"),
    "x-sv-timestamp": pick("x-sv-timestamp"),
    "x-sv-nonce": pick("x-sv-nonce"),
    "x-sv-signature": pick("x-sv-signature"),
  };
}

export function checkTimestamp(timestampText: string, now = Date.now()): number {
  const timestamp = Number(timestampText);
  if (!Number.isSafeInteger(timestamp) || timestamp <= 0) throw new SvError("PERMISSION_DENIED", "invalid request timestamp");
  if (Math.abs(now - timestamp) > AUTH_MAX_SKEW_MS) {
    throw new SvError("PERMISSION_DENIED", "request timestamp is outside the accepted window", {
      hint: "检查设备时间；时钟偏差过大会被中继拒绝。",
    });
  }
  return timestamp;
}

export function validateNonce(nonce: string): string {
  if (!/^[0-9a-f]{16,64}$/u.test(nonce)) throw new SvError("PERMISSION_DENIED", "invalid request nonce");
  return nonce;
}
