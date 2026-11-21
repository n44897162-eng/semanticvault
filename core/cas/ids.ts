// StorageObjectId derivation: HMAC-SHA256(VaultDedupKey, "chunk" || ChunkId).
// The relay only ever sees this opaque id, so it cannot enumerate guesses for
// known content; equality leaks only within one vault, which is documented.

import { hmacSha256 } from "../crypto/hash.ts";
import { bytesToHex } from "../../packages/protocol/ids.ts";

export function kmac(dedupKey: Uint8Array, label: string, payload: Uint8Array): string {
  const labelBytes = new TextEncoder().encode(label);
  const message = new Uint8Array(labelBytes.length + payload.length);
  message.set(labelBytes, 0);
  message.set(payload, labelBytes.length);
  return bytesToHex(hmacSha256(dedupKey, message));
}
