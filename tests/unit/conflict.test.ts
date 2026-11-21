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

const PASSPHRASE = "conflict-test-passphrase";
const TEST_KDF = { m_cost_kib: 8 * 1024, t_cost: 1, p_cost: 1 };
const TEST_CHUNKER = { algorithm: "fastcdc" as const, min: 1024, avg: 4096, max: 16384 };

test("concurrent edits keep both versions and block silent merging", async () => {
  const relay = new MemoryRelay(new Rng("conflict-scenario"));
  const a = await Vault.create({ dir: makeTmpDir("sv-cf-a-"), passphrase: PASSPHRASE, deviceName: "a", kdf: TEST_KDF, chunker: TEST_CHUNKER });
  relay.registerVault(a.vaultId, a.deviceId, a.device.publicKey, "a");
  const b = await Vault.createJoined({
    dir: makeTmpDir("sv-cf-b-"), passphrase: PASSPHRASE, vaultId: a.vaultId, masterKey: a.keys.masterKey,
    deviceName: "b", kdf: TEST_KDF, chunker: TEST_CHUNKER,
    trustedPeer: { deviceId: a.deviceId, publicKeyHex: Buffer.from(a.device.publicKey).toString("hex"), name: "a" },
  });
  relay.addDevice(a.vaultId, b.deviceId, b.device.publicKey, "b");
  await a.enrollDevice(b.deviceId, Buffer.from(b.device.publicKey).toString("hex"), "b");
  const ea = new SyncEngine(a, relay.transport(a.vaultId, a.deviceId));
  const eb = new SyncEngine(b, relay.transport(b.vaultId, b.deviceId));
  const src = makeTmpDir("sv-cf-src-");
  const base = path.join(src, "doc.txt");
  fs.writeFileSync(base, "base content");
  const imported = await a.importFile(base, { path: "doc.txt" });
  await ea.runOnce();
  await eb.runOnce();
  assert.ok(b.entryByPath("doc.txt"));

  // Both devices edit the same parent while the peer is offline.
  await a.writeFileAtPath("doc.txt", new TextEncoder().encode("version from A"));
  await b.writeFileAtPath("doc.txt", new TextEncoder().encode("version from B"));
  for (let round = 0; round < 4; round++) {
    await ea.runOnce();
    await eb.runOnce();
  }
  for (const vault of [a, b]) {
    assert.equal(vault.repo.headIds(imported.fileId).length, 2, "both heads must be kept");
    assert.equal(vault.versions(imported.fileId).length, 3);
    const conflicts = vault.conflicts().filter((conflict) => conflict.kind === "content");
    assert.ok(conflicts.length >= 1, "content conflict must be explicit");
  }
  // A new write must not silently merge two divergent contents.
  await assert.rejects(
    () => a.writeFileAtPath("doc.txt", new TextEncoder().encode("sneaky merge")),
    (error: unknown) => error instanceof SvError && error.code === "CONTENT_CONFLICT",
  );
  const conflict = a.conflicts().find((candidate) => candidate.kind === "content")!;
  a.resolveConflict(conflict.id, "keep_a");
  await ea.runOnce();
  await eb.runOnce();
  assert.equal(a.repo.headIds(imported.fileId).length, 2, "selecting a version does not delete the other branch");
  assert.equal(a.visibleVersionId(imported.fileId), conflict.versionA);
  await a.writeFileAtPath("doc.txt", new TextEncoder().encode("after resolution"));
  assert.deepEqual(new TextDecoder().decode(await a.readPath("doc.txt")), "after resolution");
  await a.lock();
  await b.lock();
});
