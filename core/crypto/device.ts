// Device identity: Ed25519 sign/verify for operation envelopes and relay
// requests, plus the encrypted-at-rest private key blob.

import { ed25519 } from "@noble/curves/ed25519.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { base64UrlDecode, base64UrlEncode, bytesToHex, deviceIdFromPublicKey } from "../protocol/ids-shim.ts";
import { SvError } from "../protocol/ids-shim.ts";
import { blake3Bytes } from "./hash.ts";
import { decryptObject, encryptObject } from "./aead.ts";

export interface DeviceKeypair {
  readonly deviceId: string;
  readonly publicKey: Uint8Array;
  readonly privateKey: Uint8Array;
}

export interface EncryptedDeviceKey {
  readonly format_version: 1;
  readonly device_id: string;
  readonly public_key: string;
  readonly nonce: string;
  readonly ciphertext: string;
  readonly created_at: number;
}

export function generateDeviceKeypair(): DeviceKeypair {
  const privateKey = ed25519.utils.randomSecretKey();
  const publicKey = ed25519.getPublicKey(privateKey);
  return { deviceId: deviceIdFromPublicKey(publicKey, blake3Bytes), publicKey, privateKey };
}

export function sign(message: Uint8Array, privateKey: Uint8Array): Uint8Array {
  return ed25519.sign(message, privateKey);
}

export function verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
  try {
    return ed25519.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

function deviceKeyAad(deviceId: string): Uint8Array {
  return new TextEncoder().encode(`sv1/device-key/${deviceId}`);
}

export function sealDeviceKey(keypair: DeviceKeypair, deviceWrapKey: Uint8Array): EncryptedDeviceKey {
  const wrapped = encryptObject(deviceWrapKey, keypair.privateKey, deviceKeyAad(keypair.deviceId));
  return {
    format_version: 1,
    device_id: keypair.deviceId,
    public_key: base64UrlEncode(keypair.publicKey),
    nonce: base64UrlEncode(wrapped.nonce),
    ciphertext: base64UrlEncode(wrapped.bytes.subarray(1 + 24)),
    created_at: Date.now(),
  };
}

export function openDeviceKey(blob: EncryptedDeviceKey, deviceWrapKey: Uint8Array): DeviceKeypair {
  if (blob.format_version !== 1) throw new SvError("UNSUPPORTED_OPERATION", "unsupported device key format");
  const publicKey = base64UrlDecode(blob.public_key);
  const nonce = base64UrlDecode(blob.nonce);
  const ct = base64UrlDecode(blob.ciphertext);
  const bytes = new Uint8Array(1 + nonce.length + ct.length);
  bytes[0] = 1;
  bytes.set(nonce, 1);
  bytes.set(ct, 1 + nonce.length);
  let privateKey: Uint8Array;
  try {
    privateKey = decryptObject(deviceWrapKey, bytes, deviceKeyAad(blob.device_id));
  } catch (cause) {
    throw new SvError("VAULT_LOCKED", "device signing key could not be decrypted", { cause });
  }
  if (bytesToHex(ed25519.getPublicKey(privateKey)) !== bytesToHex(publicKey)) {
    throw new SvError("CORRUPT_METADATA", "device signing key does not match its stored public key");
  }
  if (deviceIdFromPublicKey(publicKey, blake3Bytes) !== blob.device_id) {
    throw new SvError("CORRUPT_METADATA", "device id does not match the stored public key");
  }
  return { deviceId: blob.device_id, publicKey, privateKey };
}

/** Deterministic 4-byte device fingerprint for pairing code confirmation. */
export function deviceFingerprint(publicKey: Uint8Array): string {
  return bytesToHex(blake3Bytes(publicKey).slice(0, 4));
}

export function randomNonce(): Uint8Array {
  return randomBytes(16);
}
