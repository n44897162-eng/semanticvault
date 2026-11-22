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

test("path conflict: resolving keep_both moves the loser and frees the path", async () => {
  const relay = new MemoryRelay(new Rng("path-conflict-resolve"));
  const a = await Vault.create({ dir: makeTmpDir("sv-pc-a-"), passphrase: PASSPHRASE, deviceName: "a", kdf: TEST_KDF, chunker: TEST_CHUNKER });
  relay.registerVault(a.vaultId, a.deviceId, a.device.publicKey, "a");
  const b = await Vault.createJoined({
    dir: makeTmpDir("sv-pc-b-"), passphrase: PASSPHRASE, vaultId: a.vaultId, masterKey: a.keys.masterKey,
    deviceName: "b", kdf: TEST_KDF, chunker: TEST_CHUNKER,
    trustedPeer: { deviceId: a.deviceId, publicKeyHex: Buffer.from(a.device.publicKey).toString("hex"), name: "a" },
  });
  relay.addDevice(a.vaultId, b.deviceId, b.device.publicKey, "b");
  await a.enrollDevice(b.deviceId, Buffer.from(b.device.publicKey).toString("hex"), "b");
  const ea = new SyncEngine(a, relay.transport(a.vaultId, a.deviceId));
  const eb = new SyncEngine(b, relay.transport(b.vaultId, b.deviceId));
  const src = makeTmpDir("sv-pc-src-");
  fs.writeFileSync(path.join(src, "a.txt"), "from a");
  fs.writeFileSync(path.join(src, "b.txt"), "from b");
  const ia = await a.importFile(path.join(src, "a.txt"), { path: "shared/same.txt", autoRename: true });
  const ib = await b.importFile(path.join(src, "b.txt"), { path: "shared/same.txt", autoRename: true });
  for (let round = 0; round < 3; round++) {
    await ea.runOnce();
    await eb.runOnce();
  }
  const conflict = a.conflicts().find((candidate) => candidate.kind === "path")!;
  assert.ok(conflict, "path conflict exists on both devices");
  assert.deepEqual(
    a.listEntries().map((entry) => entry.path).sort(),
    b.listEntries().map((entry) => entry.path).sort(),
    "both devices show the same conflict names",
  );
  a.resolveConflict(conflict.id, "keep_both");
  for (let round = 0; round < 4; round++) {
    await ea.runOnce();
    await eb.runOnce();
  }
  const aPaths = a.listEntries().map((entry) => entry.path).sort();
  const bPaths = b.listEntries().map((entry) => entry.path).sort();
  assert.deepEqual(aPaths, bPaths);
  assert.ok(aPaths.some((value) => value === "shared/same.txt"), "winner keeps the original path");
  assert.ok(aPaths.some((value) => value?.includes("(conflict ") && value.endsWith(".txt")), "loser keeps its content under a conflict name");
  assert.equal(a.conflicts().filter((candidate) => candidate.kind === "path").length, 0);
  assert.equal(b.conflicts().filter((candidate) => candidate.kind === "path").length, 0);
  assert.ok(a.entryByPath("shared/same.txt"));
  assert.ok(b.entryByPath("shared/same.txt"));
  await a.lock();
  await b.lock();
  void ia;
  void ib;
});

test("delete/modify: restore keeps the later edit and closes the conflict on every device", async () => {
  const relay = new MemoryRelay(new Rng("delete-modify-restore"));
  const a = await Vault.create({ dir: makeTmpDir("sv-dm-a-"), passphrase: PASSPHRASE, deviceName: "a", kdf: TEST_KDF, chunker: TEST_CHUNKER });
  relay.registerVault(a.vaultId, a.deviceId, a.device.publicKey, "a");
  const b = await Vault.createJoined({
    dir: makeTmpDir("sv-dm-b-"), passphrase: PASSPHRASE, vaultId: a.vaultId, masterKey: a.keys.masterKey,
    deviceName: "b", kdf: TEST_KDF, chunker: TEST_CHUNKER,
    trustedPeer: { deviceId: a.deviceId, publicKeyHex: Buffer.from(a.device.publicKey).toString("hex"), name: "a" },
  });
  relay.addDevice(a.vaultId, b.deviceId, b.device.publicKey, "b");
  await a.enrollDevice(b.deviceId, Buffer.from(b.device.publicKey).toString("hex"), "b");
  const ea = new SyncEngine(a, relay.transport(a.vaultId, a.deviceId));
  const eb = new SyncEngine(b, relay.transport(b.vaultId, b.deviceId));
  const src = makeTmpDir("sv-dm-src-");
  fs.writeFileSync(path.join(src, "doc.txt"), "base");
  const imported = await a.importFile(path.join(src, "doc.txt"), { path: "doc.txt" });
  await ea.runOnce();
  await eb.runOnce();
  await a.remove("doc.txt");
  await b.writeFileAtPath("doc.txt", new TextEncoder().encode("edited after delete"));
  for (let round = 0; round < 4; round++) {
    await ea.runOnce();
    await eb.runOnce();
  }
  assert.ok(a.conflicts().some((conflict) => conflict.kind === "delete_modify"));
  a.restore(a.resolveFileIdForRestore("doc.txt"), "doc.txt");
  for (let round = 0; round < 4; round++) {
    await ea.runOnce();
    await eb.runOnce();
  }
  for (const [vault, engine] of [[a, ea], [b, eb]] as const) {
    assert.equal(vault.conflicts().filter((conflict) => conflict.kind === "delete_modify").length, 0);
    assert.ok(vault.entryByPath("doc.txt"), "path restored on both devices");
    await engine.ensureLocalContent(imported.fileId);
    assert.equal(new TextDecoder().decode(await vault.readPath("doc.txt")), "edited after delete", "the later edit wins the visible view");
  }
  assert.equal(a.versions(imported.fileId).length, 2);
  assert.equal(b.versions(imported.fileId).length, 2);
  await a.lock();
  await b.lock();
});

test("atomic replace refuses an unresolved destination and versions after resolution", async () => {
  const relay = new MemoryRelay(new Rng("replace-conflict"));
  const a = await Vault.create({ dir: makeTmpDir("sv-rc-a-"), passphrase: PASSPHRASE, deviceName: "a", kdf: TEST_KDF, chunker: TEST_CHUNKER });
  relay.registerVault(a.vaultId, a.deviceId, a.device.publicKey, "a");
  const b = await Vault.createJoined({
    dir: makeTmpDir("sv-rc-b-"), passphrase: PASSPHRASE, vaultId: a.vaultId, masterKey: a.keys.masterKey,
    deviceName: "b", kdf: TEST_KDF, chunker: TEST_CHUNKER,
    trustedPeer: { deviceId: a.deviceId, publicKeyHex: Buffer.from(a.device.publicKey).toString("hex"), name: "a" },
  });
  relay.addDevice(a.vaultId, b.deviceId, b.device.publicKey, "b");
  await a.enrollDevice(b.deviceId, Buffer.from(b.device.publicKey).toString("hex"), "b");
  const ea = new SyncEngine(a, relay.transport(a.vaultId, a.deviceId));
  const eb = new SyncEngine(b, relay.transport(b.vaultId, b.deviceId));
  const src = makeTmpDir("sv-rc-src-");
  fs.writeFileSync(path.join(src, "doc.txt"), "base");
  fs.writeFileSync(path.join(src, "tmp.txt"), "replacement");
  const target = await a.importFile(path.join(src, "doc.txt"), { path: "doc.txt" });
  await ea.runOnce();
  await eb.runOnce();
  await a.writeFileAtPath("doc.txt", new TextEncoder().encode("from a"));
  await b.writeFileAtPath("doc.txt", new TextEncoder().encode("from b"));
  for (let round = 0; round < 4; round++) {
    await ea.runOnce();
    await eb.runOnce();
  }
  assert.equal(a.repo.headIds(target.fileId).length, 2);
  await a.importFile(path.join(src, "tmp.txt"), { path: "tmp.txt" });
  await assert.rejects(
    () => a.replaceFile("tmp.txt", "doc.txt"),
    (error: unknown) => error instanceof SvError && error.code === "CONTENT_CONFLICT",
  );
  const conflict = a.conflicts().find((candidate) => candidate.kind === "content")!;
  a.resolveConflict(conflict.id, "keep_a");
  const before = a.versions(target.fileId).length;
  await a.replaceFile("tmp.txt", "doc.txt");
  assert.deepEqual(new TextDecoder().decode(await a.readPath("doc.txt")), "replacement");
  assert.equal(a.versions(target.fileId).length, before + 1, "replace becomes a new version");
  assert.equal(a.entryByPath("tmp.txt"), null, "source temporary is removed");
  assert.equal(a.repo.getFile(target.fileId)!.deleted_hlc, null);
  await a.lock();
  await b.lock();
});
