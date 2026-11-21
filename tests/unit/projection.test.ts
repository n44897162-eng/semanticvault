import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { Vault } from "../../core/vault-api/vault.ts";
import { SyncEngine } from "../../core/sync-engine/engine.ts";
import { MemoryRelay } from "../../packages/testkit/memory-relay.ts";
import { Rng } from "../../packages/testkit/rng.ts";
import { makeTmpDir } from "../../packages/testkit/tmp.ts";
import { Projection } from "../../core/crdt/projection.ts";

const PASSPHRASE = "projection-test-passphrase";
const TEST_KDF = { m_cost_kib: 8 * 1024, t_cost: 1, p_cost: 1 };
const TEST_CHUNKER = { algorithm: "fastcdc" as const, min: 1024, avg: 4096, max: 16384 };

test("browser projection matches the SQLite materialized view", async () => {
  const rng = new Rng("projection-parity");
  const relay = new MemoryRelay(rng);
  const a = await Vault.create({ dir: makeTmpDir("sv-proj-a-"), passphrase: PASSPHRASE, deviceName: "a", kdf: TEST_KDF, chunker: TEST_CHUNKER });
  relay.registerVault(a.vaultId, a.deviceId, a.device.publicKey, "a");
  const b = await Vault.createJoined({
    dir: makeTmpDir("sv-proj-b-"), passphrase: PASSPHRASE, vaultId: a.vaultId, masterKey: a.keys.masterKey,
    deviceName: "b", kdf: TEST_KDF, chunker: TEST_CHUNKER,
    trustedPeer: { deviceId: a.deviceId, publicKeyHex: Buffer.from(a.device.publicKey).toString("hex"), name: "a" },
  });
  relay.addDevice(a.vaultId, b.deviceId, b.device.publicKey, "b");
  await a.enrollDevice(b.deviceId, Buffer.from(b.device.publicKey).toString("hex"), "b");
  const engines = new Map([[a, new SyncEngine(a, relay.transport(a.vaultId, a.deviceId))], [b, new SyncEngine(b, relay.transport(b.vaultId, b.deviceId))]]);
  const dirs = [makeTmpDir("sv-proj-src-"), makeTmpDir("sv-proj-src-")];
  for (let i = 0; i < 12; i++) {
    const vault = i % 2 === 0 ? a : b;
    const dir = dirs[i % 2]!;
    const local = path.join(dir, `f${i}.txt`);
    fs.writeFileSync(local, `payload ${i} ${rng.nextU32()}`);
    await vault.importFile(local, { path: `group-${i % 3}/f${i}.txt`, tags: i % 4 === 0 ? ["even"] : [] });
    if (i % 3 === 0) await vault.addTag(`group-${i % 3}/f${i}.txt`, "tagged");
    if (i === 5) await vault.setNote(`group-2/f5.txt`, "a note");
    if (i % 5 === 0) await vault.remove(`group-${i % 3}/f${i}.txt`);
    await engines.get(vault)!.runOnce();
  }
  for (let round = 0; round < 4; round++) for (const engine of engines.values()) await engine.runOnce();
  const envelopes = relay.decryptAll(a.vaultId, a.keys.opKey).map((item) => item.envelope);
  const projection = new Projection({
    vaultId: a.vaultId,
    opKey: a.keys.opKey,
    trustedDevices: [
      { deviceId: a.deviceId, publicKey: a.device.publicKey },
      { deviceId: b.deviceId, publicKey: b.device.publicKey },
    ],
  });
  for (const envelope of envelopes) projection.applyEnvelope(envelope);
  assert.equal(projection.deferredCount, 0, "all operations must be projected");

  const sqliteEntries = a.listEntries({ includeDeleted: true, limit: 1000 });
  const projected = projection.listEntries({ includeDeleted: true });
  assert.equal(projected.length, sqliteEntries.length, "file count must match");
  for (const entry of sqliteEntries) {
    const other = projected.find((candidate) => candidate.fileId === entry.fileId);
    assert.ok(other, `projection is missing ${entry.fileId}`);
    assert.equal(other!.versionId, entry.versionId, `visible version mismatch for ${entry.path}`);
    assert.equal(other!.size, entry.size, `size mismatch for ${entry.path}`);
    assert.deepEqual(other!.tags, [...entry.tags].sort(), `tags mismatch for ${entry.path}`);
    assert.equal(other!.deleted, entry.deleted, `deleted flag mismatch for ${entry.path}`);
    assert.equal(other!.versionCount, a.versions(entry.fileId).length, `version count mismatch for ${entry.path}`);
    // Concurrent path conflicts are intentionally displayed differently; all
    // uncontested paths must match exactly.
    if (!entry.hasConflict) assert.equal(other!.path, entry.path, `path mismatch for ${entry.fileId}`);
  }
  const stats = projection.stats();
  assert.equal(stats.ops, envelopes.length);
  assert.equal(stats.deferred, 0);
  await a.lock();
  await b.lock();
});
