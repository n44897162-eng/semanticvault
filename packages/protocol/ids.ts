// Identity encodings used across the wire and on disk.  All identifiers are
// lowercase hex (or UUID text) so that they are safe in file names, logs,
// URL paths and SQL keys without escaping.

import { randomBytes } from "@noble/hashes/utils.js";

export const HEX_RE = /^[0-9a-f]*$/;
const HEX_32 = /^[0-9a-f]{32}$/; // 16 bytes
const HEX_64 = /^[0-9a-f]{64}$/; // 32 bytes
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const DEVICE_RE = /^dev_[0-9a-f]{32}$/;
const VAULT_RE = /^vlt_[0-9a-f]{32}$/;
const OP_RE = /^op_(dev_[0-9a-f]{32}):([1-9][0-9]{0,15})$/;

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i]!.toString(16).padStart(2, "0");
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !HEX_RE.test(hex)) throw new Error("invalid hex string");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  const b64 = btoa(bin);
  return b64.replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}

export function base64UrlDecode(text: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new Error("invalid base64url text");
  const pad = text.length % 4 === 0 ? "" : "=".repeat(4 - (text.length % 4));
  const b64 = text.replaceAll("-", "+").replaceAll("_", "/") + pad;
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** 128-bit random vault identifier. */
export function newVaultId(): string {
  return `vlt_${bytesToHex(randomBytes(16))}`;
}

/** Random RFC 4122 version 4 UUID; FileId never changes on rename/move. */
export function newFileId(): string {
  const b = randomBytes(16);
  b[6] = (b[6]! & 0x0f) | 0x40;
  b[8] = (b[8]! & 0x3f) | 0x80;
  const h = bytesToHex(b);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

export function isVaultId(value: string): boolean {
  return VAULT_RE.test(value);
}
export function isFileId(value: string): boolean {
  return UUID_RE.test(value);
}
export function isDeviceId(value: string): boolean {
  return DEVICE_RE.test(value);
}
export function isVersionId(value: string): boolean {
  return HEX_64.test(value);
}
export function isChunkId(value: string): boolean {
  return HEX_64.test(value);
}
export function isStorageObjectId(value: string): boolean {
  return HEX_64.test(value);
}

export function formatOpId(deviceId: string, seq: number): string {
  if (!isDeviceId(deviceId)) throw new Error("invalid device id");
  if (!Number.isSafeInteger(seq) || seq < 1) throw new Error("invalid operation sequence");
  return `op_${deviceId}:${seq}`;
}

export function parseOpId(value: string): { deviceId: string; seq: number } {
  const m = OP_RE.exec(value);
  if (!m) throw new Error("invalid operation id");
  const seq = Number(m[2]);
  if (!Number.isSafeInteger(seq) || String(seq) !== m[2]) throw new Error("invalid operation id");
  return { deviceId: m[1]!, seq };
}

/** Deterministic, stable device identifier derived from the Ed25519 public key. */
export function deviceIdFromPublicKey(publicKey: Uint8Array, digest: (bytes: Uint8Array) => Uint8Array): string {
  if (publicKey.length !== 32) throw new Error("ed25519 public key must be 32 bytes");
  return `dev_${bytesToHex(digest(publicKey).slice(0, 16))}`;
}

/** Short stable pseudonym used in conflict names and logs (never a secret). */
export function shortId(id: string): string {
  const clean = id.replace(/^(vlt_|dev_)/u, "").replaceAll("-", "");
  return clean.slice(0, 8);
}
