// Vault key hierarchy (task book §9.1).
//
//   passphrase --Argon2id(salt,params)--> KEK
//   KEK --XChaCha20-Poly1305 wrap--> MasterKey (32 random bytes, never derived from the passphrase)
//   MasterKey --HKDF-SHA256--> ContentKey | DedupKey | OpKey | DeviceWrapKey
//
// ContentKey encrypts chunks, DedupKey derives StorageObjectIds (HMAC-SHA256),
// OpKey encrypts operation payloads, DeviceWrapKey protects the device signing
// key at rest.  The keys are independent: a server that learns one gains
// nothing about the others.  Keys are stable for the vault lifetime, so
// revocation is enforced by the relay and by removing device signing keys; the
// UI must not claim forward secrecy against a device that already holds the
// vault key (see docs/security/threat-model.md).

import { argon2id } from "@noble/hashes/argon2.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { SvError, base64UrlDecode, base64UrlEncode, canonicalJson, isVaultId } from "../protocol/ids-shim.ts";
import { blake3Hex, hkdf32 } from "./hash.ts";
import { decryptObject, encryptObject } from "./aead.ts";

export interface Argon2Params {
  readonly algo: "argon2id";
  readonly salt: string; // base64url, 16 bytes
  readonly m_cost_kib: number;
  readonly t_cost: number;
  readonly p_cost: number;
}

export const DEFAULT_ARGON2_PARAMS: Readonly<Omit<Argon2Params, "salt">> = {
  algo: "argon2id",
  // Chosen from the measured device baseline (docs/security/kdf-benchmark.md):
  // 64 MiB keeps unlock under ~1.5 s on the reference laptop while making
  // offline guessing expensive.
  m_cost_kib: 64 * 1024,
  t_cost: 3,
  p_cost: 1,
};

const KDF_BOUNDS = { minMemory: 8 * 1024, maxMemory: 256 * 1024, minTime: 1, maxTime: 8, minParallel: 1, maxParallel: 4 };
const MAX_WRAP_CIPHERTEXT_BYTES = 1024;

export interface VaultKeyFile {
  readonly format_version: 1;
  readonly vault_id: string;
  readonly kdf: Argon2Params;
  readonly wrap: { readonly algo: "xchacha20poly1305"; readonly nonce: string; readonly ciphertext: string };
  readonly verifier: string; // blake3(master)[0..16] hex, for a clear "wrong passphrase" error
  readonly created_at: number;
}

export interface VaultKeys {
  readonly masterKey: Uint8Array;
  readonly contentKey: Uint8Array;
  readonly dedupKey: Uint8Array;
  readonly opKey: Uint8Array;
  readonly deviceWrapKey: Uint8Array;
}

const HKDF_SALT = new TextEncoder().encode("semanticvault/key-hierarchy/v1");

export function deriveVaultKeys(masterKey: Uint8Array): VaultKeys {
  if (masterKey.length !== 32) throw new Error("master key must be 32 bytes");
  return {
    masterKey,
    contentKey: hkdf32(masterKey, HKDF_SALT, "sv1/content"),
    dedupKey: hkdf32(masterKey, HKDF_SALT, "sv1/dedup"),
    opKey: hkdf32(masterKey, HKDF_SALT, "sv1/ops"),
    deviceWrapKey: hkdf32(masterKey, HKDF_SALT, "sv1/device-wrap"),
  };
}

function wrapAad(vaultId: string): Uint8Array {
  return new TextEncoder().encode(`sv1/master/${vaultId}`);
}

function deriveKek(passphrase: string, params: Argon2Params): Uint8Array {
  if (typeof passphrase !== "string" || passphrase.length < 8 || passphrase.length > 4096) {
    throw new SvError("PERMISSION_DENIED", "passphrase must contain between 8 and 4096 characters");
  }
  const { m_cost_kib: m, t_cost: t, p_cost: p } = params;
  if (params.algo !== "argon2id") throw new SvError("UNSUPPORTED_OPERATION", "unsupported KDF algorithm");
  if (
    !Number.isSafeInteger(m) ||
    m < KDF_BOUNDS.minMemory ||
    m > KDF_BOUNDS.maxMemory ||
    !Number.isSafeInteger(t) ||
    t < KDF_BOUNDS.minTime ||
    t > KDF_BOUNDS.maxTime ||
    !Number.isSafeInteger(p) ||
    p < KDF_BOUNDS.minParallel ||
    p > KDF_BOUNDS.maxParallel
  ) {
    throw new SvError("UNSUPPORTED_OPERATION", "Argon2id parameters outside the supported safety bounds");
  }
  return argon2id(passphrase, base64UrlDecode(params.salt), { m, t, p, dkLen: 32 });
}

export function createKeyFile(passphrase: string, vaultId: string, kdf: Partial<Argon2Params> = {}): { keyFile: VaultKeyFile; keys: VaultKeys } {
  return createKeyFileFromMaster(passphrase, vaultId, randomBytes(32), kdf);
}

/** Wraps an existing master key (used when a new device joins by pairing). */
export function createKeyFileFromMaster(
  passphrase: string,
  vaultId: string,
  masterKey: Uint8Array,
  kdf: Partial<Argon2Params> = {},
): { keyFile: VaultKeyFile; keys: VaultKeys } {
  if (!isVaultId(vaultId)) throw new Error("invalid vault id");
  if (masterKey.length !== 32) throw new Error("master key must be 32 bytes");
  const params: Argon2Params = {
    algo: "argon2id",
    salt: base64UrlEncode(randomBytes(16)),
    m_cost_kib: kdf.m_cost_kib ?? DEFAULT_ARGON2_PARAMS.m_cost_kib,
    t_cost: kdf.t_cost ?? DEFAULT_ARGON2_PARAMS.t_cost,
    p_cost: kdf.p_cost ?? DEFAULT_ARGON2_PARAMS.p_cost,
  };
  const kek = deriveKek(passphrase, params);
  const aad = wrapAad(vaultId);
  const wrapped = encryptObject(kek, masterKey, aad);
  const keyFile: VaultKeyFile = {
    format_version: 1,
    vault_id: vaultId,
    kdf: params,
    wrap: {
      algo: "xchacha20poly1305",
      nonce: base64UrlEncode(wrapped.nonce),
      ciphertext: base64UrlEncode(wrapped.bytes.subarray(1 + 24)),
    },
    verifier: blake3Hex(masterKey).slice(0, 32),
    created_at: Date.now(),
  };
  return { keyFile, keys: deriveVaultKeys(masterKey) };
}

export function validateKeyFile(value: unknown): VaultKeyFile {
  const bad = (why: string): never => {
    throw new SvError("CORRUPT_METADATA", `vault key file is invalid: ${why}`);
  };
  const decode = (text: string, why: string): Uint8Array => {
    try {
      return base64UrlDecode(text);
    } catch {
      return bad(why);
    }
  };
  if (typeof value !== "object" || value === null || Array.isArray(value)) bad("not an object");
  const v = value as Record<string, unknown>;
  if (v.format_version !== 1) bad("unsupported format_version");
  if (typeof v.vault_id !== "string" || !isVaultId(v.vault_id)) bad("bad vault_id");
  const kdfRaw = v.kdf as Record<string, unknown> | undefined;
  if (!kdfRaw || typeof kdfRaw !== "object" || kdfRaw.algo !== "argon2id") bad("bad kdf");
  const kdf = kdfRaw as Record<string, unknown>;
  if (typeof kdf.salt !== "string" || typeof kdf.m_cost_kib !== "number" || typeof kdf.t_cost !== "number" || typeof kdf.p_cost !== "number") {
    bad("bad kdf parameters");
  }
  const salt = decode(kdf.salt as string, "bad kdf salt encoding");
  if (salt.length !== 16) bad("kdf salt must be 16 bytes");
  const m = kdf.m_cost_kib as number;
  const t = kdf.t_cost as number;
  const p = kdf.p_cost as number;
  if (
    !Number.isSafeInteger(m) || m < KDF_BOUNDS.minMemory || m > KDF_BOUNDS.maxMemory ||
    !Number.isSafeInteger(t) || t < KDF_BOUNDS.minTime || t > KDF_BOUNDS.maxTime ||
    !Number.isSafeInteger(p) || p < KDF_BOUNDS.minParallel || p > KDF_BOUNDS.maxParallel
  ) {
    bad("kdf parameters outside the supported safety bounds");
  }
  const wrap = v.wrap as Record<string, unknown> | undefined;
  if (!wrap || typeof wrap !== "object" || wrap.algo !== "xchacha20poly1305" || typeof wrap.nonce !== "string" || typeof wrap.ciphertext !== "string") {
    return bad("bad wrap block");
  }
  const nonce = decode(wrap.nonce as string, "bad wrap nonce encoding");
  if (nonce.length !== 24) bad("wrap nonce must be 24 bytes");
  const ciphertext = decode(wrap.ciphertext as string, "bad wrap ciphertext encoding");
  if (ciphertext.length === 0 || ciphertext.length > MAX_WRAP_CIPHERTEXT_BYTES) bad("bad wrap ciphertext length");
  if (typeof v.verifier !== "string" || !/^[0-9a-f]{32}$/.test(v.verifier)) bad("bad verifier");
  return value as VaultKeyFile;
}

/** Unlocks the master key; a wrong passphrase yields VAULT_LOCKED with a clear hint. */
export function unlockKeyFile(passphrase: string, keyFile: VaultKeyFile): VaultKeys {
  if (keyFile.format_version !== 1) throw new SvError("UNSUPPORTED_OPERATION", "unsupported vault key file version");
  const kek = deriveKek(passphrase, keyFile.kdf);
  const nonce = base64UrlDecode(keyFile.wrap.nonce);
  const ciphertext = base64UrlDecode(keyFile.wrap.ciphertext);
  const bytes = new Uint8Array(1 + nonce.length + ciphertext.length);
  bytes[0] = 1;
  bytes.set(nonce, 1);
  bytes.set(ciphertext, 1 + nonce.length);
  let masterKey: Uint8Array;
  try {
    masterKey = decryptObject(kek, bytes, wrapAad(keyFile.vault_id));
  } catch (cause) {
    throw new SvError("VAULT_LOCKED", "cannot unlock vault: wrong passphrase or damaged key file", {
      hint: "确认口令；若口令正确则密钥文件可能损坏，请从恢复密钥重建。",
      cause,
    });
  }
  if (blake3Hex(masterKey).slice(0, 32) !== keyFile.verifier) {
    throw new SvError("VAULT_LOCKED", "vault key verification failed after unwrap");
  }
  return deriveVaultKeys(masterKey);
}

/** Key file canonical digest, used by the recovery kit and diagnostics. */
export function keyFileDigest(keyFile: VaultKeyFile): string {
  return blake3Hex(canonicalJson(keyFile as unknown as Record<string, unknown>));
}
