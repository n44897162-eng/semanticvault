import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { Vault } from "../../core/vault-api/vault.ts";
import { SyncEngine } from "../../core/sync-engine/engine.ts";
import { MemoryRelay } from "../../packages/testkit/memory-relay.ts";
import { Rng } from "../../packages/testkit/rng.ts";
import { makeTmpDir } from "../../packages/testkit/tmp.ts";
import { ReferenceModel } from "./reference.ts";

const PASSPHRASE = "model-test-passphrase";
const TEST_KDF = { m_cost_kib: 8 * 1024, t_cost: 1, p_cost: 1 };
const TEST_CHUNKER = { algorithm: "fastcdc" as const, min: 1024, avg: 4096, max: 16384 };

interface Device {
  readonly name: string;
  readonly vault: Vault;
  readonly engine: SyncEngine;
}

async function createCluster(count: number, rng: Rng): Promise<{ devices: Device[]; relay: MemoryRelay; vaultId: string; masterKey: Uint8Array }> {
  const relay = new MemoryRelay(rng);
  const baseDir = makeTmpDir("sv-model-");
  const clockBase = Date.UTC(2026, 0, 15, 12, 0, 0);
  const offsets = [0, 37 * 60 * 1000, -19 * 60 * 1000, 5 * 60 * 1000, -55 * 60 * 1000];
  let tick = 0;
  const first = await Vault.create({
    dir: path.join(baseDir, "dev0"),
    passphrase: PASSPHRASE,
    deviceName: "dev0",
    kdf: TEST_KDF,
    chunker: TEST_CHUNKER,
    now: () => clockBase + offsets[0]! + tick++,
  });
  const vaultId = first.vaultId;
  const masterKey = first.keys.masterKey.slice();
  relay.registerVault(vaultId, first.deviceId, first.device.publicKey, "dev0");
  const devices: Device[] = [{
    name: "dev0",
    vault: first,
    engine: new SyncEngine(first, relay.transport(vaultId, first.deviceId), { objectBatchSize: 8, opBatchSize: 20, fetchBatchSize: 17 }),
  }];
  for (let index = 1; index < count; index++) {
    const joined = await Vault.createJoined({
      dir: path.join(baseDir, `dev${index}`),
      passphrase: PASSPHRASE,
      vaultId,
      masterKey,
      deviceName: `dev${index}`,
      kdf: TEST_KDF,
      chunker: TEST_CHUNKER,
      now: () => clockBase + offsets[index]! + tick++,
      trustedPeer: { deviceId: first.deviceId, publicKeyHex: Buffer.from(first.device.publicKey).toString("hex"), name: "dev0" },
    });
    relay.addDevice(vaultId, joined.deviceId, joined.device.publicKey, `dev${index}`);
    // The first device learns the peer key through an auditable operation.
    await first.enrollDevice(joined.deviceId, Buffer.from(joined.device.publicKey).toString("hex"), `dev${index}`);
    devices.push({
      name: `dev${index}`,
      vault: joined,
      engine: new SyncEngine(joined, relay.transport(vaultId, joined.deviceId), { objectBatchSize: 8, opBatchSize: 20, fetchBatchSize: 17 }),
    });
  }
  return { devices, relay, vaultId, masterKey };
}

function randomData(rng: Rng, maxBytes: number): Uint8Array {
  const size = rng.int(1, maxBytes);
  const bytes = rng.bytes(size);
  return bytes;
}

async function syncAll(devices: Device[], rounds = 1): Promise<number> {
  let applied = 0;
  for (let round = 0; round < rounds; round++) {
    for (const device of devices) {
      const report = await device.engine.runOnce();
      applied += report.appliedOps;
    }
  }
  return applied;
}

function compareDeviceToModel(device: Device, model: ReferenceModel): string[] {
  const vault = device.vault;
  const problems: string[] = [];
  const entries = vault.listEntries({ includeDeleted: true, limit: 100_000 });
  const deviceFiles = new Set(entries.map((entry) => entry.fileId));
  for (const fileId of model.files.keys()) {
    if (!deviceFiles.has(fileId)) problems.push(`${device.name}: missing file ${fileId}`);
  }
  for (const [fileId, ref] of model.files) {
    const fileRow = vault.repo.getFile(fileId);
    if (!fileRow) {
      problems.push(`${device.name}: missing file record ${fileId}`);
      continue;
    }
    const versions = vault.repo.listVersions(fileId);
    const versionIds = new Set(versions.map((v) => v.version_id));
    for (const versionId of ref.versions.keys()) {
      if (!versionIds.has(versionId)) problems.push(`${device.name}: missing version ${versionId.slice(0, 8)} of ${fileId.slice(0, 8)}`);
    }
    for (const versionId of versionIds) {
      if (!ref.versions.has(versionId)) problems.push(`${device.name}: unexpected version ${versionId.slice(0, 8)}`);
    }
    const expectedHeads = model.heads(fileId).sort();
    const actualHeads = vault.repo.headIds(fileId).sort();
    if (JSON.stringify(expectedHeads) !== JSON.stringify(actualHeads)) {
      problems.push(`${device.name}: head mismatch for ${fileId.slice(0, 8)} (expected ${expectedHeads.length}, got ${actualHeads.length})`);
    }
    const visible = vault.visibleVersionId(fileId);
    if (visible !== model.visibleVersion(fileId)) problems.push(`${device.name}: visible version mismatch for ${fileId.slice(0, 8)}`);
    if ((fileRow.deleted_hlc !== null) !== ref.deleted) problems.push(`${device.name}: deleted flag mismatch for ${fileId.slice(0, 8)}`);
    const tags = vault.repo.tagsOfFile(fileId).sort();
    const expectedTags = model.tagsOf(fileId);
    if (JSON.stringify(tags) !== JSON.stringify(expectedTags)) {
      problems.push(`${device.name}: tags mismatch for ${fileId.slice(0, 8)} (${tags} vs ${expectedTags})`);
    }
  }
  const expectedPaths = model.activePathSet().map((entry) => `${entry.pathKey}|${entry.fileId}|${entry.hlc}`).sort();
  const actualPaths = vault.repo
    .listAllActivePaths()
    .map((entry) => `${entry.pathKey}|${entry.fileId}|${entry.hlc}`)
    .sort();
  if (JSON.stringify(expectedPaths) !== JSON.stringify(actualPaths)) {
    problems.push(`${device.name}: active path set mismatch (${actualPaths.length} vs ${expectedPaths.length})`);
  }
  const expectedConflicts = model.expectedContentConflicts().map((entry) => `${entry.fileId}|${entry.pair[0]}|${entry.pair[1]}`).sort();
  const actualConflicts = vault
    .conflicts()
    .filter((conflict) => conflict.kind === "content")
    .map((conflict) => {
      const pair = [conflict.versionA ?? "", conflict.versionB ?? ""].sort();
      return `${conflict.fileId}|${pair[0]}|${pair[1]}`;
    })
    .sort();
  for (const expected of expectedConflicts) {
    if (!actualConflicts.includes(expected)) problems.push(`${device.name}: missing content conflict ${expected.slice(0, 40)}`);
  }
  return problems;
}

test("model-based: three offline-capable devices converge without losing content", async () => {
  const seed = process.env.SV_MODEL_SEED ?? "model-sync-1";
  const rng = new Rng(seed);
  const { devices, relay, vaultId, masterKey } = await createCluster(3, rng);
  const dirs: string[] = [];
  const filesByDevice = devices.map(() => [] as string[]);
  let step = 0;
  try {
    for (let index = 0; index < 45; index++) {
      step = index;
      const deviceIndex = rng.int(0, devices.length - 1);
      const device = devices[deviceIndex]!;
      const action = rng.next();
      const sourceDir = makeTmpDir("sv-model-src-");
      dirs.push(sourceDir);
      try {
        if (action < 0.5) {
          const data = randomData(rng, 30_000);
          const local = path.join(sourceDir, `f${index}.bin`);
          fs.writeFileSync(local, data);
          const entryPath = rng.bool(0.3) ? `dir${rng.int(0, 2)}/f${index}.bin` : `f${index}.bin`;
          const result = await device.vault.importFile(local, { path: entryPath, autoRename: true });
          filesByDevice[deviceIndex]!.push(result.fileId);
        } else if (action < 0.65) {
          const files = device.vault.listEntries();
          if (files.length > 0) {
            const target = rng.pick(files);
            const local = path.join(sourceDir, "edit.bin");
            fs.writeFileSync(local, randomData(rng, 20_000));
            const entry = device.vault.entryByPath(target.path ?? "");
            if (entry?.path) await device.vault.writeFileAtPath(entry.path, fs.readFileSync(local));
          }
        } else if (action < 0.75) {
          const files = device.vault.listEntries();
          if (files.length > 0) {
            const target = rng.pick(files);
            if (target.path) {
              try {
                await device.vault.rename(target.path, `renamed-${index}-${target.path}`);
              } catch {
                /* collisions are acceptable in random exploration */
              }
            }
          }
        } else if (action < 0.82) {
          const files = device.vault.listEntries();
          if (files.length > 0) {
            const target = rng.pick(files);
            if (target.path) {
              try {
                await device.vault.remove(target.path);
              } catch {
                /* already gone */
              }
            }
          }
        } else if (action < 0.9) {
          const files = device.vault.listEntries();
          if (files.length > 0) {
            const target = rng.pick(files);
            await device.vault.addTag(target.fileId, rng.pick(["work", "inbox", "archive", "重要"]));
            if (rng.bool(0.3)) await device.vault.removeTag(target.fileId, "work");
          }
        } else if (action < 0.96) {
          const files = device.vault.listEntries();
          if (files.length > 0) {
            const target = rng.pick(files);
            await device.vault.setNote(target.fileId, `note ${index}`);
          }
        } else {
          // Random partition: take a device offline for a while.
          relay.faults.offline.add(device.vault.deviceId);
          if (rng.bool(0.6)) relay.faults.offline.delete(device.vault.deviceId);
        }
        if (rng.bool(0.55)) await device.engine.runOnce();
      } finally {
        // Random fault injection, then heal.
        if (rng.bool(0.1)) relay.faults.dropRate = 0.3;
        if (rng.bool(0.05)) relay.faults.corruptOpRate = 0.2;
        relay.faults.offline.delete(device.vault.deviceId);
      }
    }
    relay.resetFaults();
    let progress = true;
    let rounds = 0;
    while (progress && rounds < 10) {
      progress = false;
      for (const device of devices) {
        const report = await device.engine.runOnce();
        if (report.appliedOps > 0 || report.uploadedOps > 0 || report.fetchedOps > 0) progress = true;
      }
      rounds++;
    }
    await syncAll(devices, 2);

    // Build the independent reference model from the relay's signed log.
    const opKey = devices[0]!.vault.keys.opKey;
    const decrypted = relay.decryptAll(vaultId, opKey);
    const modelFinal = new ReferenceModel();
    for (const item of decrypted) {
      modelFinal.apply({ op: item.op, opId: item.envelope.op_id, hlc: item.hlc });
    }

    const problems: string[] = [];
    for (const device of devices) problems.push(...compareDeviceToModel(device, modelFinal));
    assert.deepEqual(problems.slice(0, 20), [], `seed=${seed} step=${step}`);

    // No content was lost: every model version is present on every device.
    const versionCount = [...modelFinal.files.values()].reduce((n, file) => n + file.versions.size, 0);
    assert.ok(versionCount > 5, `expected several versions, got ${versionCount}`);
    const fileCount = modelFinal.files.size;
    assert.ok(fileCount >= 3, `expected several files, got ${fileCount}`);

    // Replaying the whole log into a fresh device must be idempotent.
    const fresh = await Vault.createJoined({
      dir: path.join(makeTmpDir("sv-replay-"), "vault"),
      passphrase: PASSPHRASE,
      vaultId,
      masterKey,
      deviceName: "replay",
      kdf: TEST_KDF,
      chunker: TEST_CHUNKER,
      trustedPeer: {
        deviceId: devices[0]!.vault.deviceId,
        publicKeyHex: Buffer.from(devices[0]!.vault.device.publicKey).toString("hex"),
        name: "dev0",
      },
    });
    const replayEngine = new SyncEngine(fresh, relay.transport(vaultId, fresh.deviceId), { objectBatchSize: 8, opBatchSize: 20, fetchBatchSize: 11 });
    try {
      let replayProgress = true;
      let replayRounds = 0;
      while (replayProgress && replayRounds < 20) {
        const report = await replayEngine.runOnce();
        replayProgress = report.appliedOps > 0 || report.fetchedOps > 0;
        replayRounds++;
      }
      process.stderr.write(`DEBUG clusterDevices=${JSON.stringify(devices.map((d)=>({name:d.name, id:d.vault.deviceId})))} opDevices=${JSON.stringify(Object.entries(decrypted.reduce((acc, i) => { const id=i.envelope.device_id; acc[id]=(acc[id]??0)+1; return acc; }, {} as Record<string, number>)))}\n`);
      const problems2 = compareDeviceToModel({ name: "replay", vault: fresh, engine: replayEngine }, modelFinal);
      assert.deepEqual(problems2.slice(0, 10), [], "replay device diverged");
      assert.equal(fresh.repo.count("metadata_ops"), decrypted.length, "each operation applied exactly once");
    } finally {
      await fresh.lock();
    }
  } finally {
    for (const device of devices) {
      if (!("locked" in device.vault)) continue;
      try {
        await device.vault.lock();
      } catch {
        /* already locked */
      }
    }
  }
});

