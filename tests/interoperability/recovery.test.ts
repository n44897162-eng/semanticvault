import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { RelayServer } from "../../apps/relay-server/http.ts";
import { Vault } from "../../core/vault-api/vault.ts";
import { SyncEngine } from "../../core/sync-engine/engine.ts";
import { HttpRelayClient } from "../../core/sync-engine/relay-client.ts";
import { recoveryProof } from "../../core/crypto/recovery.ts";
import { unlockKeyFile, validateKeyFile } from "../../core/crypto/keys.ts";
import { makeTmpDir } from "../../packages/testkit/tmp.ts";
import { Rng } from "../../packages/testkit/rng.ts";
import { bytesToHex } from "../../packages/protocol/ids.ts";

const PASSPHRASE = "recovery-test-passphrase";
const TEST_KDF = { m_cost_kib: 8 * 1024, t_cost: 1, p_cost: 1 };
const TEST_CHUNKER = { algorithm: "fastcdc" as const, min: 1024, avg: 4096, max: 16384 };

test("disaster recovery: rebuild a vault from relay ciphertext + recovery key only", async () => {
  const server = new RelayServer({ port: 0, host: "127.0.0.1", dataDir: makeTmpDir("sv-rec-relay-"), quiet: true });
  await server.listen();
  try {
    const alice = await Vault.create({ dir: makeTmpDir("sv-rec-alice-"), passphrase: PASSPHRASE, deviceName: "alice", kdf: TEST_KDF, chunker: TEST_CHUNKER });
    const aliceClient = new HttpRelayClient({ baseUrl: server.url, vaultId: alice.vaultId, deviceId: alice.deviceId, privateKey: alice.device.privateKey });
    await aliceClient.createVault(Buffer.from(alice.device.publicKey).toString("base64url"), "alice", recoveryProof(alice.keys.masterKey, alice.vaultId));
    const rng = new Rng("recovery");
    const payload = rng.bytes(140_000);
    const source = path.join(makeTmpDir("sv-rec-src-"), "important.bin");
    fs.writeFileSync(source, payload);
    const imported = await alice.importFile(source, { path: "keep/important.bin", tags: ["recover"] });
    const aliceEngine = new SyncEngine(alice, aliceClient);
    assert.equal((await aliceEngine.runOnce()).ok, true);

    // Everything local is lost except a backup of vault.key (the recovery kit).
    const keyFile = validateKeyFile(JSON.parse(fs.readFileSync(path.join(alice.dir, "vault.key"), "utf8")));
    const recoveredKeys = unlockKeyFile(PASSPHRASE, keyFile);
    assert.equal(bytesToHex(recoveredKeys.masterKey), bytesToHex(alice.keys.masterKey));
    const kitDevices = alice.listDevices().map((device) => ({ deviceId: device.deviceId, publicKey: device.publicKey, name: device.name }));
    await alice.lock();

    // The recovery kit is the trust anchor: key file + the device public keys
    // that existed at backup time.
    const recovered = await Vault.createJoined({
      dir: makeTmpDir("sv-rec-new-"), passphrase: PASSPHRASE, vaultId: keyFile.vault_id, masterKey: recoveredKeys.masterKey,
      deviceName: "recovered", kdf: TEST_KDF, chunker: TEST_CHUNKER,
      trustedPeer: kitDevices[0] ? { deviceId: kitDevices[0].deviceId, publicKeyHex: kitDevices[0].publicKey, name: kitDevices[0].name } : undefined,
    });
    try {
      const client = new HttpRelayClient({ baseUrl: server.url, vaultId: keyFile.vault_id, deviceId: recovered.deviceId, privateKey: recovered.device.privateKey });
      await client.recoverDevice(recoveryProof(recoveredKeys.masterKey, keyFile.vault_id), Buffer.from(recovered.device.publicKey).toString("base64url"), "recovered");
      const engine = new SyncEngine(recovered, client);
      let rounds = 0;
      while (rounds < 10) {
        const report = await engine.runOnce();
        if (report.fetchedOps === 0 && report.appliedOps === 0) break;
        rounds++;
      }
      const entry = recovered.entryByPath("keep/important.bin");
      assert.ok(entry, "metadata recovered from relay");
      assert.deepEqual(entry!.tags, ["recover"]);
      await engine.ensureLocalContent(imported.fileId);
      assert.deepEqual(await recovered.readFile(imported.fileId), payload);
      assert.equal((await recovered.verify({ deep: true })).ok, true);
      // A wrong recovery proof is refused.
      const intruder = await Vault.createJoined({
        dir: makeTmpDir("sv-rec-intruder-"), passphrase: "another-passphrase", vaultId: keyFile.vault_id,
        masterKey: new Uint8Array(32).fill(7), deviceName: "intruder", kdf: TEST_KDF, chunker: TEST_CHUNKER,
      });
      try {
        const badClient = new HttpRelayClient({ baseUrl: server.url, vaultId: keyFile.vault_id, deviceId: intruder.deviceId, privateKey: intruder.device.privateKey });
        await assert.rejects(() => badClient.recoverDevice(recoveryProof(new Uint8Array(32).fill(7), keyFile.vault_id), Buffer.from(intruder.device.publicKey).toString("base64url"), "intruder"));
      } finally {
        await intruder.lock();
      }
    } finally {
      await recovered.lock();
    }
  } finally {
    await server.close();
  }
});
