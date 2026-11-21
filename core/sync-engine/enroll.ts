// Device enrollment: an existing (authorizer) device signs the new device's
// identity so the relay will accept its operations.  The signature covers the
// vault, the new device id/key/name and an expiry, preventing the relay or a
// third party from enrolling silently.

import { canonicalJson } from "../../packages/protocol/canonical.ts";
import { base64UrlEncode, bytesToHex } from "../../packages/protocol/ids.ts";
import { randomBytes } from "@noble/hashes/utils.js";
import { sign } from "../crypto/device.ts";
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
