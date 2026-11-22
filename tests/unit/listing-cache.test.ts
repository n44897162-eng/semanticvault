import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { Vault } from "../../core/vault-api/vault.ts";
import { SyncEngine } from "../../core/sync-engine/engine.ts";
import { MemoryRelay } from "../../packages/testkit/memory-relay.ts";
import { Rng } from "../../packages/testkit/rng.ts";
import { makeTmpDir } from "../../packages/testkit/tmp.ts";

const PASSPHRASE = "listing-cache-passphrase";
const KDF = { m_cost_kib: 8 * 1024, t_cost: 1, p_cost: 1 };
const CHUNKER = { algorithm: "fastcdc" as const, min: 1024, avg: 4096, max: 16384 };

test("listing cache: path and chunk stats stay correct across rename/sync/pin", async () => {
  const relay = new MemoryRelay(new Rng("listing-cache"));
  const a = await Vault.create({ dir: makeTmpDir("sv-lc-a-"), passphrase: PASSPHRASE, deviceName: "a", kdf: KDF, chunker: CHUNKER });
  relay.registerVault(a.vaultId, a.deviceId, a.device.publicKey, "a");
  const b = await Vault.createJoined({
    dir: makeTmpDir("sv-lc-b-"), passphrase: PASSPHRASE, vaultId: a.vaultId, masterKey: a.keys.masterKey,
    deviceName: "b", kdf: KDF, chunker: CHUNKER,
    trustedPeer: { deviceId: a.deviceId, publicKeyHex: Buffer.from(a.device.publicKey).toString("hex"), name: "a" },
  });
  relay.addDevice(a.vaultId, b.deviceId, b.device.publicKey, "b");
  await a.enrollDevice(b.deviceId, Buffer.from(b.device.publicKey).toString("hex"), "b");
  const ea = new SyncEngine(a, relay.transport(a.vaultId, a.deviceId));
  const eb = new SyncEngine(b, relay.transport(b.vaultId, b.deviceId));
  const source = makeTmpDir("sv-lc-src-");
  const payload = new Rng("listing-cache-payload").bytes(120_000);
  fs.writeFileSync(path.join(source, "file.bin"), payload);
  const imported = await a.importFile(path.join(source, "file.bin"), { path: "docs/file.bin" });

  const before = a.listEntries()[0]!;
  assert.equal(before.path, "docs/file.bin");
  assert.equal(before.status, "local");
  assert.equal(before.size, payload.length);
  await a.rename("docs/file.bin", "archive/file.bin");
  assert.equal(a.listEntries()[0]!.path, "archive/file.bin");
  assert.equal(a.entryByPath("docs/file.bin"), null);

  assert.equal((await ea.runOnce()).ok, true);
  assert.equal((await eb.runOnce()).ok, true);
  const remote = b.listEntries()[0]!;
  assert.equal(remote.path, "archive/file.bin");
  assert.equal(remote.status, "remote");
  await eb.ensureLocalContent(imported.fileId);
  assert.equal(b.listEntries()[0]!.status, "local");
  const chunks = b.repo.versionChunks(imported.versionId);
  b.repo.setPinned(chunks[0]!.chunk_id, b.deviceId, true);
  assert.equal(b.listEntries()[0]!.pinned, true);
  b.repo.setPinned(chunks[0]!.chunk_id, b.deviceId, false);
  assert.equal(b.listEntries()[0]!.pinned, false);

  // A path conflict must still show a deterministic name for the loser.
  fs.writeFileSync(path.join(source, "second.bin"), "second");
  await a.importFile(path.join(source, "second.bin"), { path: "archive/file.bin", autoRename: true });
  const entries = a.listEntries();
  const paths = entries.map((entry) => entry.path ?? "").sort();
  assert.equal(paths.length, 2);
  const loser = entries.find((entry) => entry.path?.includes("conflict"));
  assert.ok(loser?.path, "loser keeps a deterministic conflict path");
  assert.equal(a.entryByDisplayPath(loser.path!)?.fileId, loser.fileId, "conflict names resolve for the VFS layer");
  const parent = path.dirname(loser.path!);
  const names = a.listNames(parent === "." ? "" : parent);
  assert.ok(names.some((entry) => entry.name === path.basename(loser.path!)), "conflict name appears in its directory listing");
  await a.lock();
  await b.lock();
});
