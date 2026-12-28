// Short-lived, single-use device pairing with explicit man-in-the-middle
// confirmation (task book §9.1 / §7.4).
//
// The vault master key never travels in clear: both sides derive the same
// wrapping key from an ephemeral X25519 exchange, and a 6-digit code derived
// from the exchange transcript must be compared by the user on both screens
// before the inviter releases the wrapped key.  A wrong code aborts before any
// key material is wrapped.

import { x25519 } from "@noble/curves/ed25519.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { SvError, base64UrlDecode, base64UrlEncode, bytesToHex, canonicalBytes, deviceIdFromPublicKey, isDeviceId, isVaultId } from "../protocol/ids-shim.ts";
import { blake3Bytes, hkdf32 } from "./hash.ts";
import { decryptObject, encryptObject } from "./aead.ts";
import type { DeviceKeypair } from "./device.ts";

export const PAIRING_TTL_MS = 10 * 60 * 1000;

export interface PairingInvite {
  readonly format_version: 1;
  readonly vault_id: string;
  readonly invite_id: string;
  readonly inviter_ephemeral_pub: string;
  readonly created_at: number;
  readonly expires_at: number;
}

export interface PairingInviterIdentity {
  readonly device_id: string;
  readonly public_key: string;
}

export interface PairingInviteSecret {
  readonly invite: PairingInvite;
  readonly ephemeral_secret: Uint8Array;
  readonly master_key: Uint8Array;
  readonly inviter?: PairingInviterIdentity;
}

export interface PairingRequest {
  readonly format_version: 1;
  readonly invite_id: string;
  readonly joiner_ephemeral_pub: string;
  readonly joiner_public_key: string;
  readonly joiner_device_id: string;
  readonly joiner_device_name: string;
  readonly code: string;
}

export interface PairingGrant {
  readonly format_version: 1;
  readonly join_request_digest: string;
  readonly wrapped_master: { readonly nonce: string; readonly ciphertext: string };
  readonly granted_at: number;
  readonly inviter_device_id: string;
  readonly inviter_public_key: string;
}

function grantAad(vaultId: string, inviterDeviceId: string, inviterPublicKey: Uint8Array): Uint8Array {
  return new TextEncoder().encode(`sv1/pairing-grant/${vaultId}/${inviterDeviceId}/${bytesToHex(inviterPublicKey)}`);
}

function decodeInviterIdentity(identity: PairingInviterIdentity): Uint8Array {
  if (typeof identity.device_id !== "string" || !isDeviceId(identity.device_id)) {
    throw new SvError("CORRUPT_METADATA", "pairing inviter device id is invalid");
  }
  if (typeof identity.public_key !== "string") {
    throw new SvError("CORRUPT_METADATA", "pairing inviter public key is invalid");
  }
  let publicKey: Uint8Array;
  try {
    publicKey = base64UrlDecode(identity.public_key);
  } catch (cause) {
    throw new SvError("CORRUPT_METADATA", "pairing inviter public key is invalid", { cause });
  }
  if (publicKey.length !== 32 || deviceIdFromPublicKey(publicKey, blake3Bytes) !== identity.device_id) {
    throw new SvError("CORRUPT_METADATA", "pairing inviter identity does not match its public key");
  }
  return publicKey;
}

function transcript(invite: PairingInvite, joinerEphemeralPub: string, joinerPublicKey: string): Uint8Array {
  return canonicalBytes({
    domain: "sv1/pairing",
    vault_id: invite.vault_id,
    invite_id: invite.invite_id,
    inviter_ephemeral_pub: invite.inviter_ephemeral_pub,
    joiner_ephemeral_pub: joinerEphemeralPub,
    joiner_public_key: joinerPublicKey,
  });
}

export function pairingCode(invite: PairingInvite, joinerEphemeralPub: string, joinerPublicKey: string): string {
  const digest = blake3Bytes(transcript(invite, joinerEphemeralPub, joinerPublicKey));
  let n = 0;
  for (let i = 0; i < 4; i++) n = n * 256 + digest[i]!;
  return String(n % 1_000_000).padStart(6, "0");
}

export function createPairingInvite(masterKey: Uint8Array, vaultId: string, now?: number): PairingInviteSecret;
export function createPairingInvite(masterKey: Uint8Array, vaultId: string, inviter?: PairingInviterIdentity, now?: number): PairingInviteSecret;
export function createPairingInvite(
  masterKey: Uint8Array,
  vaultId: string,
  inviterOrNow?: PairingInviterIdentity | number,
  now = Date.now(),
): PairingInviteSecret {
  if (!isVaultId(vaultId)) throw new Error("invalid vault id");
  if (masterKey.length !== 32) throw new Error("master key must be 32 bytes");
  const inviter = typeof inviterOrNow === "object" ? inviterOrNow : undefined;
  const timestamp = typeof inviterOrNow === "number" ? inviterOrNow : now;
  if (inviter) decodeInviterIdentity(inviter);
  const ephemeralSecret = x25519.utils.randomSecretKey();
  const inviterEphemeralPub = x25519.getPublicKey(ephemeralSecret);
  const invite: PairingInvite = {
    format_version: 1,
    vault_id: vaultId,
    invite_id: bytesToHex(randomBytes(8)),
    inviter_ephemeral_pub: base64UrlEncode(inviterEphemeralPub),
    created_at: timestamp,
    expires_at: timestamp + PAIRING_TTL_MS,
  };
  return { invite, ephemeral_secret: ephemeralSecret, master_key: masterKey, ...(inviter ? { inviter } : {}) };
}

function sharedKey(secret: Uint8Array, peerPub: string, inviteId: string, purpose: string): Uint8Array {
  const shared = x25519.getSharedSecret(secret, base64UrlDecode(peerPub));
  const salt = new TextEncoder().encode(`sv1/pairing/${inviteId}`);
  return hkdf32(shared, salt, purpose);
}

export interface JoinerState {
  readonly ephemeral_secret: Uint8Array;
  readonly ephemeral_pub: string;
  readonly request: PairingRequest;
}

/** Joiner side, step 1: build the pairing request and the code to be compared. */
export function beginJoin(
  invite: PairingInvite,
  device: DeviceKeypair,
  deviceName: string,
  now = Date.now(),
): JoinerState {
  if (invite.expires_at <= now) throw new SvError("PERMISSION_DENIED", "pairing invitation has expired");
  const ephemeralSecret = x25519.utils.randomSecretKey();
  const ephemeralPub = base64UrlEncode(x25519.getPublicKey(ephemeralSecret));
  const request: PairingRequest = {
    format_version: 1,
    invite_id: invite.invite_id,
    joiner_ephemeral_pub: ephemeralPub,
    joiner_public_key: base64UrlEncode(device.publicKey),
    joiner_device_id: device.deviceId,
    joiner_device_name: deviceName,
    code: pairingCode(invite, ephemeralPub, base64UrlEncode(device.publicKey)),
  };
  return { ephemeral_secret: ephemeralSecret, ephemeral_pub: ephemeralPub, request };
}

/** Inviter side: verify the displayed code, then wrap the master key + device key. */
export function completePairing(
  state: PairingInviteSecret,
  request: PairingRequest,
  expectedCode: string,
  now = Date.now(),
): PairingGrant {
  const invite = state.invite;
  if (invite.expires_at <= now) throw new SvError("PERMISSION_DENIED", "pairing invitation has expired");
  if (request.format_version !== 1) throw new SvError("UNSUPPORTED_OPERATION", "unsupported pairing request version");
  if (request.invite_id !== invite.invite_id) throw new SvError("PERMISSION_DENIED", "pairing request does not match this invitation");
  const actual = pairingCode(invite, request.joiner_ephemeral_pub, request.joiner_public_key);
  if (actual !== expectedCode || request.code !== actual) {
    throw new SvError("PERMISSION_DENIED", "pairing confirmation code mismatch", {
      hint: "不要授权：短码不一致说明可能被中间人；重新生成邀请。",
    });
  }
  let joinerPublicKey: Uint8Array;
  try {
    joinerPublicKey = base64UrlDecode(request.joiner_public_key);
  } catch (cause) {
    throw new SvError("PERMISSION_DENIED", "joiner public key is invalid", { cause });
  }
  if (joinerPublicKey.length !== 32 || deviceIdFromPublicKey(joinerPublicKey, blake3Bytes) !== request.joiner_device_id) {
    throw new SvError("PERMISSION_DENIED", "joiner device id does not match its public key");
  }
  if (!state.inviter) {
    throw new SvError("PERMISSION_DENIED", "pairing invitation is missing the inviter identity");
  }
  const inviterPublicKey = decodeInviterIdentity(state.inviter);
  const wrapKey = sharedKey(state.ephemeral_secret, request.joiner_ephemeral_pub, invite.invite_id, "master");
  const wrapped = encryptObject(wrapKey, state.master_key, grantAad(invite.vault_id, state.inviter.device_id, inviterPublicKey));
  // Only the wrapped master key is returned: the joining device creates and
  // seals its own signing key locally, so no private key ever crosses devices.
  return {
    format_version: 1,
    join_request_digest: bytesToHex(blake3Bytes(canonicalBytes(request as unknown as Record<string, unknown>))),
    wrapped_master: { nonce: base64UrlEncode(wrapped.nonce), ciphertext: base64UrlEncode(wrapped.bytes.subarray(1 + 24)) },
    granted_at: now,
    inviter_device_id: state.inviter.device_id,
    inviter_public_key: state.inviter.public_key,
  };
}

/** Joiner side, step 2: unwrap the master key after the user confirmed the code. */
export function finishJoin(state: JoinerState, grant: PairingGrant, invite: PairingInvite): Uint8Array {
  if (grant.format_version !== 1) throw new SvError("UNSUPPORTED_OPERATION", "unsupported pairing grant version");
  const expectedDigest = bytesToHex(blake3Bytes(canonicalBytes(state.request as unknown as Record<string, unknown>)));
  if (grant.join_request_digest !== expectedDigest) {
    throw new SvError("PERMISSION_DENIED", "pairing grant does not match this join request");
  }
  const inviterPublicKey = decodeInviterIdentity({
    device_id: grant.inviter_device_id,
    public_key: grant.inviter_public_key,
  });
  const wrapKey = sharedKey(state.ephemeral_secret, invite.inviter_ephemeral_pub, invite.invite_id, "master");
  let nonce: Uint8Array;
  let ct: Uint8Array;
  try {
    nonce = base64UrlDecode(grant.wrapped_master.nonce);
    ct = base64UrlDecode(grant.wrapped_master.ciphertext);
  } catch (cause) {
    throw new SvError("CORRUPT_METADATA", "pairing grant wrap block is invalid", { cause });
  }
  if (nonce.length !== 24 || ct.length === 0) {
    throw new SvError("CORRUPT_METADATA", "pairing grant wrap block is invalid");
  }
  const bytes = new Uint8Array(1 + nonce.length + ct.length);
  bytes[0] = 1;
  bytes.set(nonce, 1);
  bytes.set(ct, 1 + nonce.length);
  try {
    return decryptObject(wrapKey, bytes, grantAad(invite.vault_id, grant.inviter_device_id, inviterPublicKey));
  } catch (cause) {
    throw new SvError("MAC_VERIFICATION_FAILED", "pairing grant failed authentication", { cause });
  }
}
