// Hash primitives.  BLAKE3-256 is the only content hash used by the format;
// SHA-256/HMAC are used where the protocol names them (StorageObjectId, HKDF).

import { blake3 } from "@noble/hashes/blake3.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "../protocol/ids-shim.ts";

export function blake3Bytes(data: Uint8Array): Uint8Array {
  return blake3(data, { dkLen: 32 });
}

export function blake3Hex(data: Uint8Array | string): string {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  return bytesToHex(blake3Bytes(bytes));
}

export function hashHex(data: Uint8Array): string {
  return blake3Hex(data);
}

export function sha256Bytes(data: Uint8Array): Uint8Array {
  return sha256(data);
}

export function hmacSha256(key: Uint8Array, message: Uint8Array): Uint8Array {
  return hmac(sha256, key, message);
}

export function hkdf32(ikm: Uint8Array, salt: Uint8Array, info: string, length = 32): Uint8Array {
  if (length < 16 || length > 64) throw new Error("hkdf length out of range");
  return hkdf(sha256, ikm, salt, new TextEncoder().encode(info), length);
}

/** Stable short pseudonym for diagnostics (never reversible to plaintext). */
export function blindIndex(value: string | Uint8Array, bytes = 8): string {
  const input = typeof value === "string" ? new TextEncoder().encode(value) : value;
  return bytesToHex(blake3Bytes(input).slice(0, bytes));
}

export { hexToBytes };
