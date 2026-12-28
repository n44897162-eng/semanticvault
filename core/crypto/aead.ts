// Chunk/object authenticated encryption.
//
// Wire format (format_version 1), byte-for-byte:
//
//   [0]      version = 0x01
//   [1..25)  24-byte random nonce (XChaCha20 extended nonce)
//   [25..]   ciphertext || 16-byte Poly1305 tag
//
// The associated data binds the ciphertext to the vault and object kind, so a
// blob cannot be replayed into another vault or interpreted as another type.
// Nonces are random per encryption: the same plaintext encrypted twice produces
// different bytes, which is why StorageObjectId is derived from the plaintext
// ChunkId and never from the ciphertext (task book §4.1).

import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { SvError } from "../protocol/ids-shim.ts";

export const OBJECT_FORMAT_VERSION = 1;
export const NONCE_BYTES = 24;
export const TAG_BYTES = 16;
export const OBJECT_OVERHEAD = 1 + NONCE_BYTES + TAG_BYTES; // 41
export const MAX_OBJECT_BYTES = 8 * 1024 * 1024; // hard cap on any single stored object

/** Associated data for a stored chunk object. */
export function chunkAad(vaultId: string, storageObjectId: string): Uint8Array {
  return new TextEncoder().encode(`sv1/chunk/${vaultId}/${storageObjectId}`);
}

/** Associated data for an operation payload inside a signed envelope. */
export function opAad(vaultId: string, deviceId: string, seq: number, opId: string): Uint8Array {
  return new TextEncoder().encode(`sv1/op/${vaultId}/${deviceId}/${seq}/${opId}`);
}

export interface EncryptedObject {
  readonly version: number;
  readonly nonce: Uint8Array;
  readonly bytes: Uint8Array;
}

export function encryptObject(key: Uint8Array, plaintext: Uint8Array, aad: Uint8Array, nonce?: Uint8Array): EncryptedObject {
  if (key.length !== 32) throw new Error("content key must be 32 bytes");
  const n = nonce ?? randomBytes(NONCE_BYTES);
  if (n.length !== NONCE_BYTES) throw new Error("nonce must be 24 bytes");
  const sealed = xchacha20poly1305(key, n, aad).encrypt(plaintext);
  const bytes = new Uint8Array(1 + NONCE_BYTES + sealed.length);
  bytes[0] = OBJECT_FORMAT_VERSION;
  bytes.set(n, 1);
  bytes.set(sealed, 1 + NONCE_BYTES);
  return { version: OBJECT_FORMAT_VERSION, nonce: n, bytes };
}

/**
 * Decrypts and authenticates an object.  Every failure is a hard failure: the
 * caller must never fall back to unauthenticated bytes.
 */
export function decryptObject(key: Uint8Array, object: Uint8Array, aad: Uint8Array): Uint8Array {
  if (object.length > MAX_OBJECT_BYTES) {
    throw new SvError("UNSUPPORTED_OPERATION", "object exceeds the maximum accepted size", {
      details: { length: object.length, max: MAX_OBJECT_BYTES },
    });
  }
  if (object.length < OBJECT_OVERHEAD) {
    throw new SvError("MAC_VERIFICATION_FAILED", "ciphertext is shorter than the object header", {
      details: { length: object.length },
    });
  }
  const version = object[0];
  if (version !== OBJECT_FORMAT_VERSION) {
    throw new SvError("UNSUPPORTED_OPERATION", `unsupported object format version ${String(version)}`, {
      details: { version: String(version) },
    });
  }
  const nonce = object.subarray(1, 1 + NONCE_BYTES);
  const sealed = object.subarray(1 + NONCE_BYTES);
  try {
    return xchacha20poly1305(key, nonce, aad).decrypt(sealed);
  } catch (cause) {
    throw new SvError("MAC_VERIFICATION_FAILED", "ciphertext authentication failed", { cause });
  }
}
