// Recovery proof: possession of the vault master key authorizes a fresh device
// to enroll on the relay after every existing device was lost.  The relay only
// stores a hash of the HMAC proof, so it cannot itself reconstruct the key.
//
//   recoveryKey = HKDF-SHA256(master, "sv1/recovery")
//   proof       = HMAC-SHA256(recoveryKey, "recover:" || vaultId)
//
// This is deliberately separate from VaultDedupKey/ContentKey so that leaking a
// recovery hash gives no other capability.

import { bytesToHex } from "../../packages/protocol/ids.ts";
import { hkdf32, hmacSha256 } from "./hash.ts";

export function recoveryKey(masterKey: Uint8Array): Uint8Array {
  if (masterKey.length !== 32) throw new Error("master key must be 32 bytes");
  return hkdf32(masterKey, new TextEncoder().encode("sv1/recovery"), "sv1/recovery");
}

export function recoveryProof(masterKey: Uint8Array, vaultId: string): string {
  return bytesToHex(hmacSha256(recoveryKey(masterKey), new TextEncoder().encode(`recover:${vaultId}`)));
}
