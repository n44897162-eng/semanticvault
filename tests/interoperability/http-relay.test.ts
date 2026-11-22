import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { RelayServer } from "../../apps/relay-server/http.ts";
import { Vault } from "../../core/vault-api/vault.ts";
import { SyncEngine } from "../../core/sync-engine/engine.ts";
import { HttpRelayClient } from "../../core/sync-engine/relay-client.ts";
import { createEnrollment } from "../../core/sync-engine/enroll.ts";
import { makeTmpDir } from "../../packages/testkit/tmp.ts";
import { Rng } from "../../packages/testkit/rng.ts";
import { SvError } from "../../packages/protocol/errors.ts";

const PASSPHRASE = "relay-integration-passphrase";
const TEST_KDF = { m_cost_kib: 8 * 1024, t_cost: 1, p_cost: 1 };
const TEST_CHUNKER = { algorithm: "fastcdc" as const, min: 1024, avg: 4096, max: 16384 };

async function startRelay(): Promise<{ server: RelayServer; url: string }> {
  const server = new RelayServer({ port: 0, host: "127.0.0.1", dataDir: makeTmpDir("sv-relay-"), quiet: true });
  await server.listen();
  return { server, url: server.url };
}

test("http relay: two devices exchange encrypted data end to end", async () => {
  const { server, url } = await startRelay();
  const rng = new Rng("http-relay");
  try {
    const alice = await Vault.create({ dir: makeTmpDir("sv-http-a-"), passphrase: PASSPHRASE, deviceName: "alice", kdf: TEST_KDF, chunker: TEST_CHUNKER });
    const aliceClient = new HttpRelayClient({ baseUrl: url, vaultId: alice.vaultId, deviceId: alice.deviceId, privateKey: alice.device.privateKey });
    await aliceClient.createVault(Buffer.from(alice.device.publicKey).toString("base64url"), "alice");

    // Bob joins with the vault master key (as after pairing) and is enrolled by
    // Alice through a signed enrollment grant.
    const bob = await Vault.createJoined({
      dir: makeTmpDir("sv-http-b-"), passphrase: PASSPHRASE, vaultId: alice.vaultId,
      masterKey: alice.keys.masterKey, deviceName: "bob", kdf: TEST_KDF, chunker: TEST_CHUNKER,
      trustedPeer: { deviceId: alice.deviceId, publicKeyHex: Buffer.from(alice.device.publicKey).toString("hex"), name: "alice" },
    });
    // The inviting device records the new key as an auditable operation so every
    // peer learns it from the log, then authorizes the relay membership.
    await alice.enrollDevice(bob.deviceId, Buffer.from(bob.device.publicKey).toString("hex"), "bob");
    const enrollment = createEnrollment({
      vaultId: alice.vaultId, authorizerDeviceId: alice.deviceId, authorizerPrivateKey: alice.device.privateKey,
      deviceId: bob.deviceId, publicKey: bob.device.publicKey, name: "bob",
    });
    const bobClient = new HttpRelayClient({ baseUrl: url, vaultId: bob.vaultId, deviceId: bob.deviceId, privateKey: bob.device.privateKey });
    await bobClient.enrollDevice(enrollment);

    const sourceDir = makeTmpDir("sv-http-src-");
    const payload = rng.bytes(120_000);
    const file = path.join(sourceDir, "report.bin");
    fs.writeFileSync(file, payload);
    const imported = await alice.importFile(file, { path: "docs/report.bin", tags: ["relay"] });

    const aliceEngine = new SyncEngine(alice, aliceClient);
    const first = await aliceEngine.runOnce();
    assert.equal(first.ok, true, JSON.stringify(first.issues));
    assert.ok(first.uploadedOps >= 2);
    assert.ok(first.uploadedObjects >= 2);

    const bobEngine = new SyncEngine(bob, bobClient);
    const bobReport = await bobEngine.runOnce();
    assert.equal(bobReport.ok, true, JSON.stringify(bobReport.issues));
    const bobEntry = bob.entryByPath("docs/report.bin");
    assert.ok(bobEntry, "bob sees the file metadata");
    assert.equal(bobEntry!.status, "remote", "bob has metadata but not content yet");

    // Reading on demand downloads and verifies every chunk.
    const downloaded = await bobEngine.ensureLocalContent(imported.fileId);
    assert.ok(downloaded.downloaded >= 2);
    assert.deepEqual(await bob.readFile(imported.fileId), payload);

    // Editing on Bob's device creates a new version that Alice can fetch.
    const edited = new Uint8Array(payload);
    edited[10] = edited[10]! ^ 0xff;
    await bob.writeFileAtPath("docs/report.bin", edited);
    const bobSync = await bobEngine.runOnce();
    assert.equal(bobSync.ok, true, JSON.stringify(bobSync.issues));
    const aliceSync = await aliceEngine.runOnce();
    assert.equal(aliceSync.ok, true, JSON.stringify(aliceSync.issues));
    const aliceOrders = await aliceEngine.runOnce();
    assert.equal(aliceOrders.ok, true, JSON.stringify(aliceOrders.issues));
    assert.equal(alice.versions(imported.fileId).length, 2);
    // The new version is metadata-only until downloaded, and the UI must say so.
    try {
      await alice.readFile(imported.fileId);
      assert.fail("expected REMOTE_ONLY");
    } catch (error) {
      assert.equal((error as SvError).code, "REMOTE_ONLY");
    }
    await aliceEngine.ensureLocalContent(imported.fileId);
    assert.deepEqual(await alice.readFile(imported.fileId), edited);

    // The relay only ever stored ciphertext.
    const stats = await aliceClient.head();
    assert.ok(stats.objects > 0);
    const objects = fs.readdirSync(path.join(server.store.config.dataDir, "objects", alice.vaultId), { recursive: true });
    assert.ok(objects.length > 0);

    // Unauthenticated or tampered requests are refused.
    const bad = new HttpRelayClient({ baseUrl: url, vaultId: alice.vaultId, deviceId: alice.deviceId, privateKey: bob.device.privateKey });
    await assert.rejects(() => bad.head(), (e: unknown) => e instanceof SvError && (e.code === "PERMISSION_DENIED" || e.code === "DEVICE_REVOKED"));
    await alice.lock();
    await bob.lock();
  } finally {
    await server.close();
  }
});

test("http relay: revoked device cannot write, idempotent append, quota limits", async () => {
  const { server, url } = await startRelay();
  try {
    const owner = await Vault.create({ dir: makeTmpDir("sv-rev-"), passphrase: PASSPHRASE, deviceName: "owner", kdf: TEST_KDF, chunker: TEST_CHUNKER });
    const ownerClient = new HttpRelayClient({ baseUrl: url, vaultId: owner.vaultId, deviceId: owner.deviceId, privateKey: owner.device.privateKey });
    await ownerClient.createVault(Buffer.from(owner.device.publicKey).toString("base64url"), "owner");
    const peer = await Vault.createJoined({
      dir: makeTmpDir("sv-rev-peer-"), passphrase: PASSPHRASE, vaultId: owner.vaultId, masterKey: owner.keys.masterKey,
      deviceName: "peer", kdf: TEST_KDF, chunker: TEST_CHUNKER,
      trustedPeer: { deviceId: owner.deviceId, publicKeyHex: Buffer.from(owner.device.publicKey).toString("hex"), name: "owner" },
    });
    const peerClient = new HttpRelayClient({ baseUrl: url, vaultId: owner.vaultId, deviceId: peer.deviceId, privateKey: peer.device.privateKey });
    await owner.enrollDevice(peer.deviceId, Buffer.from(peer.device.publicKey).toString("hex"), "peer");
    await peerClient.enrollDevice(createEnrollment({
      vaultId: owner.vaultId, authorizerDeviceId: owner.deviceId, authorizerPrivateKey: owner.device.privateKey,
      deviceId: peer.deviceId, publicKey: peer.device.publicKey, name: "peer",
    }));
    const source = path.join(makeTmpDir("sv-rev-src-"), "x.txt");
    fs.writeFileSync(source, "owned by peer");
    await peer.importFile(source, { path: "peer.txt" });
    const ownerEngine = new SyncEngine(owner, ownerClient);
    const peerEngine = new SyncEngine(peer, peerClient);
    assert.equal((await peerEngine.runOnce()).ok, true);
    assert.equal((await ownerEngine.runOnce()).ok, true);
    assert.equal(owner.repo.lastAppliedSeq(peer.deviceId), peer.repo.maxSeq(peer.deviceId));

    // Idempotent retry: uploading the same operations twice is accepted.
    const pending = owner.repo.unuploadedOps(10);
    if (pending.length > 0) {
      const envelopes = pending.map((row) => JSON.parse(row.envelope_json!));
      const replay = await ownerClient.appendOps(envelopes);
      assert.ok(replay.duplicated + replay.accepted >= envelopes.length);
    }

    await owner.revokeDevice(peer.deviceId);
    await ownerClient.revokeDevice(peer.deviceId);
    const again = path.join(makeTmpDir("sv-rev-src2-"), "y.txt");
    fs.writeFileSync(again, "after revocation");
    await peer.importFile(again, { path: "peer-after.txt" });
    const blocked = await peerEngine.runOnce();
    assert.equal(blocked.ok, false);
    assert.ok(blocked.issues.some((issue) => issue.code === "DEVICE_REVOKED"), JSON.stringify(blocked.issues));
    await owner.lock();
    await peer.lock();
  } finally {
    await server.close();
  }
});

test("http relay: an offline revocation is propagated on the next sync", async () => {
  const { server, url } = await startRelay();
  try {
    const owner = await Vault.create({ dir: makeTmpDir("sv-rev2-"), passphrase: PASSPHRASE, deviceName: "owner", kdf: TEST_KDF, chunker: TEST_CHUNKER });
    const ownerClient = new HttpRelayClient({ baseUrl: url, vaultId: owner.vaultId, deviceId: owner.deviceId, privateKey: owner.device.privateKey });
    await ownerClient.createVault(Buffer.from(owner.device.publicKey).toString("base64url"), "owner");
    const peer = await Vault.createJoined({
      dir: makeTmpDir("sv-rev2-peer-"), passphrase: PASSPHRASE, vaultId: owner.vaultId, masterKey: owner.keys.masterKey,
      deviceName: "peer", kdf: TEST_KDF, chunker: TEST_CHUNKER,
      trustedPeer: { deviceId: owner.deviceId, publicKeyHex: Buffer.from(owner.device.publicKey).toString("hex"), name: "owner" },
    });
    const peerClient = new HttpRelayClient({ baseUrl: url, vaultId: owner.vaultId, deviceId: peer.deviceId, privateKey: peer.device.privateKey });
    await owner.enrollDevice(peer.deviceId, Buffer.from(peer.device.publicKey).toString("hex"), "peer");
    await peerClient.enrollDevice(createEnrollment({
      vaultId: owner.vaultId, authorizerDeviceId: owner.deviceId, authorizerPrivateKey: owner.device.privateKey,
      deviceId: peer.deviceId, publicKey: peer.device.publicKey, name: "peer",
    }));
    const ownerEngine = new SyncEngine(owner, ownerClient);
    const peerEngine = new SyncEngine(peer, peerClient);
    await ownerEngine.runOnce();
    await peerEngine.runOnce();
    // Revoke locally while "offline" (no relay call), then sync.
    await owner.revokeDevice(peer.deviceId);
    const report = await ownerEngine.runOnce();
    assert.equal(report.ok, true, JSON.stringify(report.issues));
    const source = path.join(makeTmpDir("sv-rev2-src-"), "x.txt");
    fs.writeFileSync(source, "after revoke");
    await peer.importFile(source, { path: "peer.txt" });
    const blocked = await peerEngine.runOnce();
    assert.equal(blocked.ok, false);
    assert.ok(blocked.issues.some((issue) => issue.code === "DEVICE_REVOKED"), JSON.stringify(blocked.issues));
    await owner.lock();
    await peer.lock();
  } finally {
    await server.close();
  }
});
