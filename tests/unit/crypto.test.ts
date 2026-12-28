import { test } from "node:test";
import assert from "node:assert/strict";
import { bytesToHex } from "../../packages/protocol/ids.ts";
import { SvError } from "../../packages/protocol/errors.ts";
import { decryptObject, encryptObject, OBJECT_OVERHEAD } from "../../core/crypto/aead.ts";
import { createKeyFile, deriveVaultKeys, unlockKeyFile, validateKeyFile } from "../../core/crypto/keys.ts";
import { generateDeviceKeypair, openDeviceKey, sealDeviceKey, sign, verify } from "../../core/crypto/device.ts";
import { beginJoin, completePairing, createPairingInvite, finishJoin, pairingCode } from "../../core/crypto/pairing.ts";
import { blake3Hex } from "../../core/crypto/hash.ts";

// Fast KDF parameters are used only in tests; production defaults are in
// DEFAULT_ARGON2_PARAMS and enforced by bounds checks.
const TEST_KDF = { m_cost_kib: 8 * 1024, t_cost: 1, p_cost: 1 };

test("XChaCha20-Poly1305 object format is stable (vector)", () => {
  const key = new Uint8Array(32).fill(1);
  const nonce = new Uint8Array(24).fill(2);
  const aad = new TextEncoder().encode("sv1/chunk/vlt_test/abc");
  const plaintext = new TextEncoder().encode("semantic vault vector 1");
  const sealed = encryptObject(key, plaintext, aad, nonce);
  assert.equal(sealed.bytes.length, plaintext.length + OBJECT_OVERHEAD);
  // Pinned vector: any change to the AEAD, nonce placement or AAD breaks this.
  assert.equal(
    bytesToHex(sealed.bytes),
    "01" + "02".repeat(24) + "bf035b8ec403952e801700e41e2459e8a8b685c747c61a7ebb5713172e2b61638867b3827f3fe6",
  );
  assert.deepEqual(decryptObject(key, sealed.bytes, aad), plaintext);
});

test("any single-bit flip in ciphertext, nonce, tag or version fails authentication", () => {
  const key = new Uint8Array(32).fill(3);
  const aad = new TextEncoder().encode("aad");
  const sealed = encryptObject(key, new TextEncoder().encode("hello world"), aad);
  for (let i = 0; i < sealed.bytes.length; i++) {
    for (const bit of [0x01, 0x80]) {
      const tampered = sealed.bytes.slice();
      tampered[i] = tampered[i]! ^ bit;
      assert.throws(
        () => decryptObject(key, tampered, aad),
        (error: unknown) => error instanceof SvError && (error.code === "MAC_VERIFICATION_FAILED" || error.code === "UNSUPPORTED_OPERATION"),
        `flip at byte ${i} bit ${bit}`,
      );
    }
  }
  const truncated = sealed.bytes.subarray(0, sealed.bytes.length - 1);
  assert.throws(() => decryptObject(key, truncated, aad), SvError);
  const wrongAad = new TextEncoder().encode("other");
  assert.throws(() => decryptObject(key, sealed.bytes, wrongAad), SvError);
});

test("key hierarchy: independent subkeys, wrong passphrase stays locked", () => {
  const vaultId = `vlt_${"a".repeat(32)}`;
  const { keyFile, keys } = createKeyFile("correct horse battery", vaultId, TEST_KDF);
  validateKeyFile(keyFile);
  assert.equal(keyFile.vault_id, vaultId);
  const unlocked = unlockKeyFile("correct horse battery", keyFile);
  assert.equal(bytesToHex(unlocked.masterKey), bytesToHex(keys.masterKey));
  assert.equal(bytesToHex(unlocked.contentKey), bytesToHex(keys.contentKey));
  const labels = new Set([keys.contentKey, keys.dedupKey, keys.opKey, keys.deviceWrapKey].map(bytesToHex));
  assert.equal(labels.size, 4);
  assert.throws(
    () => unlockKeyFile("wrong passphrase", keyFile),
    (error: unknown) => error instanceof SvError && error.code === "VAULT_LOCKED",
  );
  assert.throws(() => createKeyFile("short", vaultId, TEST_KDF), SvError);
  const reserialized = JSON.parse(JSON.stringify(keyFile)) as unknown;
  assert.deepEqual(validateKeyFile(reserialized), keyFile);
  assert.throws(() => validateKeyFile({ ...keyFile, format_version: 99 }), SvError);
});

test("device keys: sign/verify and sealed-at-rest round-trip", () => {
  const device = generateDeviceKeypair();
  assert.match(device.deviceId, /^dev_[0-9a-f]{32}$/);
  const message = new TextEncoder().encode("operation envelope");
  const signature = sign(message, device.privateKey);
  assert.equal(verify(signature, message, device.publicKey), true);
  assert.equal(verify(signature, new TextEncoder().encode("other"), device.publicKey), false);
  const wrapKey = new Uint8Array(32).fill(9);
  const blob = sealDeviceKey(device, wrapKey);
  const opened = openDeviceKey(blob, wrapKey);
  assert.equal(bytesToHex(opened.privateKey), bytesToHex(device.privateKey));
  assert.equal(opened.deviceId, device.deviceId);
  const wrongKey = new Uint8Array(32).fill(10);
  assert.throws(() => openDeviceKey(blob, wrongKey), SvError);
  assert.match(blob.ciphertext, /^[A-Za-z0-9_-]+$/);
  assert.notEqual(blob.ciphertext, device.privateKey.toString());
});

test("pairing: matching code releases the master key, wrong code refuses", () => {
  const device = generateDeviceKeypair();
  const inviterDevice = generateDeviceKeypair();
  const masterKey = new Uint8Array(32).fill(5);
  const vaultId = `vlt_${"b".repeat(32)}`;
  const inviter = createPairingInvite(masterKey, vaultId, {
    device_id: inviterDevice.deviceId,
    public_key: Buffer.from(inviterDevice.publicKey).toString("base64url"),
  });
  const joiner = beginJoin(inviter.invite, device, "new phone");
  assert.equal(joiner.request.code, pairingCode(inviter.invite, joiner.ephemeral_pub, joiner.request.joiner_public_key));
  assert.match(joiner.request.code, /^[0-9]{6}$/);
  const wrong = joiner.request.code === "000000" ? "000001" : "000000";
  assert.throws(() => completePairing(inviter, joiner.request, wrong), (e: unknown) => e instanceof SvError && e.code === "PERMISSION_DENIED");
  const grant = completePairing(inviter, joiner.request, joiner.request.code);
  assert.equal(grant.inviter_device_id, inviterDevice.deviceId);
  assert.equal(grant.inviter_public_key, Buffer.from(inviterDevice.publicKey).toString("base64url"));
  const recovered = finishJoin(joiner, grant, inviter.invite);
  assert.equal(bytesToHex(recovered), bytesToHex(masterKey));
  // Tampering with the inviter identity or the request digest must fail.
  assert.throws(
    () => finishJoin(joiner, { ...grant, inviter_device_id: device.deviceId, inviter_public_key: Buffer.from(device.publicKey).toString("base64url") }, inviter.invite),
    (e: unknown) => e instanceof SvError && (e.code === "MAC_VERIFICATION_FAILED" || e.code === "CORRUPT_METADATA"),
  );
  assert.throws(
    () => finishJoin(joiner, { ...grant, join_request_digest: "0".repeat(64) }, inviter.invite),
    (e: unknown) => e instanceof SvError && e.code === "PERMISSION_DENIED",
  );
  const expired = { ...inviter, invite: { ...inviter.invite, expires_at: Date.now() - 1 } };
  assert.throws(() => completePairing(expired, joiner.request, joiner.request.code), SvError);
  const digest = blake3Hex(masterKey);
  assert.equal(digest.length, 64);
});
