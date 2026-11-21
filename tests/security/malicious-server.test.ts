import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { Vault } from "../../core/vault-api/vault.ts";
import { SyncEngine } from "../../core/sync-engine/engine.ts";
import { MemoryRelay } from "../../packages/testkit/memory-relay.ts";
import { Rng } from "../../packages/testkit/rng.ts";
import { makeTmpDir } from "../../packages/testkit/tmp.ts";
import { SvError } from "../../packages/protocol/errors.ts";

const PASSPHRASE = "security-test-passphrase";
const TEST_KDF = { m_cost_kib: 8 * 1024, t_cost: 1, p_cost: 1 };
const TEST_CHUNKER = { algorithm: "fastcdc" as const, min: 1024, avg: 4096, max: 16384 };

async function setup(rng: Rng): Promise<{ source: Vault; peer: Vault; relay: MemoryRelay; fileId: string; versionId: string; payload: Uint8Array }> {
  const relay = new MemoryRelay(rng);
  const source = await Vault.create({ dir: makeTmpDir("sv-sec-a-"), passphrase: PASSPHRASE, deviceName: "a", kdf: TEST_KDF, chunker: TEST_CHUNKER });
  relay.registerVault(source.vaultId, source.deviceId, source.device.publicKey, "a");
  const peer = await Vault.createJoined({
    dir: makeTmpDir("sv-sec-b-"), passphrase: PASSPHRASE, vaultId: source.vaultId, masterKey: source.keys.masterKey,
    deviceName: "b", kdf: TEST_KDF, chunker: TEST_CHUNKER,
    trustedPeer: { deviceId: source.deviceId, publicKeyHex: Buffer.from(source.device.publicKey).toString("hex"), name: "a" },
  });
  relay.addDevice(source.vaultId, peer.deviceId, peer.device.publicKey, "b");
  await source.enrollDevice(peer.deviceId, Buffer.from(peer.device.publicKey).toString("hex"), "b");
  const payload = rng.bytes(80_000);
  const file = path.join(makeTmpDir("sv-sec-src-"), "secret.bin");
  fs.writeFileSync(file, payload);
  const imported = await source.importFile(file, { path: "secret.bin" });
  const engine = new SyncEngine(source, relay.transport(source.vaultId, source.deviceId));
  const report = await engine.runOnce();
  assert.equal(report.ok, true, JSON.stringify(report.issues));
  return { source, peer, relay, fileId: imported.fileId, versionId: imported.versionId, payload };
}

test("malicious relay: tampered ciphertext is rejected and never adopted", async () => {
  const rng = new Rng("malicious-object");
  const { source, peer, relay, fileId } = await setup(rng);
  const peerEngine = new SyncEngine(peer, relay.transport(peer.vaultId, peer.deviceId));
  assert.equal((await peerEngine.runOnce()).ok, true);
  relay.faults.corruptObjectRate = 1;
  await assert.rejects(() => peerEngine.ensureLocalContent(fileId), (error: unknown) => error instanceof SvError && (error.code === "MAC_VERIFICATION_FAILED" || error.code === "HASH_MISMATCH"));
  const entry = peer.entryByPath("secret.bin");
  assert.equal(entry?.status, "remote", "corrupt bytes must not mark the file local");
  relay.faults.corruptObjectRate = 0;
  await peerEngine.ensureLocalContent(fileId);
  assert.equal(peer.entryByPath("secret.bin")?.status, "local");
  await source.lock();
  await peer.lock();
});

test("malicious relay: tampered operations are rejected without corrupting state", async () => {
  const rng = new Rng("malicious-op");
  const { source, peer, relay, fileId } = await setup(rng);
  const before = peer.listEntries().length;
  relay.faults.corruptOpRate = 1;
  const peerEngine = new SyncEngine(peer, relay.transport(peer.vaultId, peer.deviceId));
  const report = await peerEngine.runOnce();
  assert.equal(report.ok, false);
  assert.ok(report.issues.some((issue) => issue.code === "HASH_MISMATCH" || issue.code === "MAC_VERIFICATION_FAILED"), JSON.stringify(report.issues));
  assert.equal(peer.listEntries().length, before);
  assert.equal(peer.entryByPath("secret.bin"), null);
  relay.faults.corruptOpRate = 0;
  const healed = await peerEngine.runOnce();
  assert.equal(healed.ok, true, JSON.stringify(healed.issues));
  assert.ok(peer.entryByPath("secret.bin"));
  await peerEngine.ensureLocalContent(fileId);
  assert.deepEqual(await peer.readFile(fileId), (await source.readFile(fileId)));
  await source.lock();
  await peer.lock();
});

test("malicious relay: reordered and duplicated operations still converge", async () => {
  const rng = new Rng("malicious-order");
  const { source, peer, relay, fileId } = await setup(rng);
  relay.faults.reorderOps = true;
  relay.faults.duplicateRate = 0.5;
  const peerEngine = new SyncEngine(peer, relay.transport(peer.vaultId, peer.deviceId));
  for (let i = 0; i < 3; i++) await peerEngine.runOnce();
  relay.faults.reorderOps = false;
  relay.faults.duplicateRate = 0;
  for (let i = 0; i < 4; i++) await peerEngine.runOnce();
  assert.ok(peer.entryByPath("secret.bin"));
  assert.equal(peer.repo.count("file_versions"), 1, "duplicated operations must not duplicate versions");
  await peerEngine.ensureLocalContent(fileId);
  assert.deepEqual(await peer.readFile(fileId), await source.readFile(fileId));
  await source.lock();
  await peer.lock();
});

test("relay rejects replayed requests, oversized bodies, and unknown endpoints", async () => {
  const rng = new Rng("relay-limits");
  const { RelayServer } = await import("../../apps/relay-server/http.ts");
  const server = new RelayServer({ port: 0, host: "127.0.0.1", dataDir: makeTmpDir("sv-relay-limits-"), quiet: true, limits: { maxObjectBytes: 1024, quotaObjectsPerVault: 2, quotaBytesPerVault: 4096 } });
  await server.listen();
  try {
    const vault = await Vault.create({ dir: makeTmpDir("sv-limits-"), passphrase: PASSPHRASE, deviceName: "limits", kdf: TEST_KDF, chunker: TEST_CHUNKER });
    const { HttpRelayClient } = await import("../../core/sync-engine/relay-client.ts");
    const client = new HttpRelayClient({ baseUrl: server.url, vaultId: vault.vaultId, deviceId: vault.deviceId, privateKey: vault.device.privateKey });
    await client.createVault(Buffer.from(vault.device.publicKey).toString("base64url"), "limits");
    const head = await client.head();
    assert.equal(head.head_seq, 0);
    // Sending the same signed request twice must be rejected as a replay.
    const { buildSignaturePayload, requestSigningInput } = await import("../../packages/protocol/request-auth.ts");
    const { sign } = await import("../../core/crypto/device.ts");
    const { randomBytes } = await import("@noble/hashes/utils.js");
    const { bytesToHex, base64UrlEncode } = await import("../../packages/protocol/ids.ts");
    const { blake3Hex } = await import("../../core/crypto/hash.ts");
    const timestamp = Date.now();
    const nonce = bytesToHex(randomBytes(16));
    const signaturePayload = buildSignaturePayload({
      deviceId: vault.deviceId, vaultId: vault.vaultId, method: "GET",
      pathAndQuery: `/v1/vaults/${vault.vaultId}/head`, timestamp, nonce, bodyBlake3: blake3Hex(new Uint8Array(0)),
    });
    const signature = base64UrlEncode(sign(requestSigningInput(signaturePayload), vault.device.privateKey));
    const headers = {
      "x-sv-device": vault.deviceId, "x-sv-vault": vault.vaultId, "x-sv-timestamp": String(timestamp),
      "x-sv-nonce": nonce, "x-sv-signature": signature,
    };
    const first = await fetch(`${server.url}/v1/vaults/${vault.vaultId}/head`, { headers });
    assert.equal(first.status, 200);
    const second = await fetch(`${server.url}/v1/vaults/${vault.vaultId}/head`, { headers });
    assert.equal(second.status, 403);
    // Oversized objects are refused by quota/size limits, not silently truncated.
    const big = new Uint8Array(4096);
    await assert.rejects(() => client.putObject("aa".repeat(32), big), (error: unknown) => error instanceof SvError && (error.code === "QUOTA_EXCEEDED" || error.code === "UNSUPPORTED_OPERATION"));
    // Unknown endpoints are a clean 404.
    const missing = await fetch(`${server.url}/v1/nope`);
    assert.equal(missing.status, 404);
    await vault.lock();
  } finally {
    await server.close();
  }
});
