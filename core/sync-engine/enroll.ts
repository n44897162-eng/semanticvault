// Device enrollment: an existing (authorizer) device signs the new device's
// identity so the relay will accept its operations.  The signature covers the
// vault, the new device id/key/name and an expiry, preventing the relay or a
// third party from enrolling silently.

import { canonicalJson } from "../../packages/protocol/canonical.ts";
import { base64UrlDecode, base64UrlEncode, bytesToHex, deviceIdFromPublicKey } from "../../packages/protocol/ids.ts";
import { randomBytes } from "@noble/hashes/utils.js";
import { sign, verify } from "../crypto/device.ts";
import { blake3Bytes } from "../crypto/hash.ts";
import type { EnrollDeviceRequest } from "./relay-client.ts";

export interface EnrollmentInput {
  readonly vaultId: string;
  readonly authorizerDeviceId: string;
  readonly authorizerPrivateKey: Uint8Array;
  readonly deviceId: string;
  readonly publicKey: Uint8Array;
  readonly name: string;
  readonly now?: number;
  readonly ttlMs?: number;
}

export function enrollmentSigningPayload(input: {
  vaultId: string;
  deviceId: string;
  publicKey: string;
  name: string;
  authorizer: string;
  expiresAt: number;
  nonce: string;
}): string {
  return canonicalJson({
    domain: "sv1/enroll",
    vault_id: input.vaultId,
    device_id: input.deviceId,
    public_key: input.publicKey,
    name: input.name,
    authorizer: input.authorizer,
    expires_at: input.expiresAt,
    nonce: input.nonce,
  });
}

export function createEnrollment(input: EnrollmentInput): EnrollDeviceRequest {
  const now = input.now ?? Date.now();
  const expiresAt = now + (input.ttlMs ?? 24 * 60 * 60 * 1000);
  const publicKey = base64UrlEncode(input.publicKey);
  const nonce = bytesToHex(randomBytes(16));
  const signature = sign(
    new TextEncoder().encode(
      enrollmentSigningPayload({
        vaultId: input.vaultId,
        deviceId: input.deviceId,
        publicKey,
        name: input.name,
        authorizer: input.authorizerDeviceId,
        expiresAt,
        nonce,
      }),
    ),
    input.authorizerPrivateKey,
  );
  return {
    device: { device_id: input.deviceId, public_key: publicKey, name: input.name },
    enrollment: {
      authorizer: input.authorizerDeviceId,
      expires_at: expiresAt,
      nonce,
      signature: base64UrlEncode(signature),
    },
  };
}

/** Verifies that an enrollment grant was signed by the expected authorizer device. */
export function verifyEnrollment(input: {
  vaultId: string;
  enrollment: EnrollDeviceRequest;
  authorizerPublicKey: Uint8Array;
}): boolean {
  const e = input.enrollment;
  if (!e || typeof e !== "object" || !e.device || !e.enrollment) return false;
  if (typeof e.device.device_id !== "string" || typeof e.device.public_key !== "string" || typeof e.device.name !== "string") return false;
  if (
    typeof e.enrollment.authorizer !== "string" ||
    typeof e.enrollment.expires_at !== "number" ||
    typeof e.enrollment.nonce !== "string" ||
    typeof e.enrollment.signature !== "string"
  ) {
    return false;
  }
  let signature: Uint8Array;
  let payload: string;
  let devicePublicKey: Uint8Array;
  try {
    signature = base64UrlDecode(e.enrollment.signature);
    devicePublicKey = base64UrlDecode(e.device.public_key);
    payload = enrollmentSigningPayload({
      vaultId: input.vaultId,
      deviceId: e.device.device_id,
      publicKey: e.device.public_key,
      name: e.device.name,
      authorizer: e.enrollment.authorizer,
      expiresAt: e.enrollment.expires_at,
      nonce: e.enrollment.nonce,
    });
  } catch {
    return false;
  }
  if (devicePublicKey.length !== 32 || deviceIdFromPublicKey(devicePublicKey, blake3Bytes) !== e.device.device_id) return false;
  return verify(signature, new TextEncoder().encode(payload), input.authorizerPublicKey);
}
