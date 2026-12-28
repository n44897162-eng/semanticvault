import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as net from "node:net";
import * as path from "node:path";
import { RelayServer } from "../../apps/relay-server/http.ts";
import { DEFAULT_RELAY_LIMITS, RelayStore } from "../../apps/relay-server/store.ts";
import { Vault } from "../../core/vault-api/vault.ts";
import { SyncEngine } from "../../core/sync-engine/engine.ts";
import { HttpRelayClient, type FetchedOp, type RelayTransport } from "../../core/sync-engine/relay-client.ts";
import { makeTmpDir } from "../../packages/testkit/tmp.ts";
import { SvError } from "../../packages/protocol/errors.ts";
import { bytesToHex, formatOpId } from "../../packages/protocol/ids.ts";
import { createEnvelope, envelopeDigest, opPayload, validateEnvelope, type OpEnvelope, type VaultOp } from "../../core/crdt/ops.ts";
import { generateDeviceKeypair, sign, type DeviceKeypair } from "../../core/crypto/device.ts";
import { encryptObject, MAX_OBJECT_BYTES } from "../../core/crypto/aead.ts";
import type { Hlc } from "../../core/model/hlc.ts";

const PASSPHRASE = "regression-sync-passphrase";
const TEST_KDF = { m_cost_kib: 8 * 1024, t_cost: 1, p_cost: 1 };
const TEST_CHUNKER = { algorithm: "fastcdc" as const, min: 1024, avg: 4096, max: 16384 };

async function newVault(prefix: string): Promise<Vault> {
  return Vault.create({ dir: makeTmpDir(prefix), passphrase: PASSPHRASE, deviceName: "regression", kdf: TEST_KDF, chunker: TEST_CHUNKER });
}

function makeEnvelope(input: {
  vaultId: string;
  device: DeviceKeypair;
  opKey: Uint8Array;
  seq: number;
  prev: string | null;
  op: VaultOp;
  hlc: Hlc;
}): { envelope: OpEnvelope; envelopeHash: string } {
  const payload = opPayload(input.op, input.hlc, input.device.deviceId);
  return createEnvelope(payload, {
    vaultId: input.vaultId,
    deviceId: input.device.deviceId,
    seq: input.seq,
    prev: input.prev,
    opKey: input.opKey,
    privateKey: input.device.privateKey,
    sign,
    encrypt: (key, plaintext, aad) => encryptObject(key, plaintext, aad).bytes,
  });
}

function fakeTransport(envelopes: FetchedOp[] = [], overrides: Partial<RelayTransport> = {}): RelayTransport {
  const base: RelayTransport = {
    async createVault() {},
    async enrollDevice() {},
    async head() {
      return { head_seq: envelopes.length, devices: 1, objects: 0, bytes: 0 };
    },
    async appendOps(batch) {
      return { accepted: batch.length, duplicated: 0, headSeq: envelopes.length };
    },
    async fetchOps(since, limit) {
      return { headSeq: envelopes.length, envelopes: envelopes.filter((entry) => entry.serverSeq > since).slice(0, limit) };
    },
    async missingObjects() {
      return [];
    },
    async putObject() {
      return { created: true };
    },
    async getObject() {
      throw new SvError("NOT_FOUND", "object not found");
    },
    async headObject() {
      throw new SvError("NOT_FOUND", "object not found");
    },
    async revokeDevice() {},
    async recoverDevice() {},
  };
  return { ...base, ...overrides };
}

function flipPayload(payload: string): string {
  const first = payload[0] === "A" ? "B" : "A";
  return first + payload.slice(1);
}

test("regression F-001: malformed request URLs return 400 without crashing the relay", async () => {
  const server = new RelayServer({ port: 0, host: "127.0.0.1", dataDir: makeTmpDir("sv-f001-"), quiet: true });
  await server.listen();
  try {
    const port = Number(new URL(server.url).port);
    const response = await new Promise<string>((resolve, reject) => {
      const socket = net.connect(port, "127.0.0.1", () => {
        socket.write("GET //[ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
      });
      let data = "";
      socket.setEncoding("utf8");
      socket.on("data", (chunk) => {
        data += chunk;
      });
      socket.on("end", () => resolve(data));
      socket.on("error", reject);
      socket.setTimeout(5000, () => {
        socket.destroy();
        reject(new Error("timed out waiting for relay response"));
      });
    });
    assert.match(response, /^HTTP\/1\.1 400/u, response.slice(0, 200));
    const health = await fetch(`${server.url}/health`);
    assert.equal(health.status, 200);
  } finally {
    await server.close();
  }
});

test("regression F-003: a poisoned operation is quarantined and the cursor advances", async () => {
  const vault = await newVault("sv-f003-");
  const device = vault.device;
  const opKey = vault.keys.opKey;
  const vaultId = vault.vaultId;
  const first = makeEnvelope({
    vaultId, device, opKey, seq: 1, prev: null,
    op: { kind: "directory.create", path: "poisoned" },
    hlc: { wall: 1_700_000_000_000, counter: 0, device: device.deviceId },
  });
  const corrupted: OpEnvelope = { ...first.envelope, payload: flipPayload(first.envelope.payload) };
  const second = makeEnvelope({
    vaultId, device, opKey, seq: 2, prev: envelopeDigest(corrupted),
    op: { kind: "directory.create", path: "after-poison" },
    hlc: { wall: 1_700_000_000_001, counter: 0, device: device.deviceId },
  });
  const transport = fakeTransport([
    { serverSeq: 1, envelope: corrupted },
    { serverSeq: 2, envelope: second.envelope },
  ]);
  const report = await new SyncEngine(vault, transport).runOnce();
  assert.equal(report.ok, false);
  assert.ok(report.issues.some((issue) => issue.code === "HASH_MISMATCH"), JSON.stringify(report.issues));
  assert.equal(report.cursor, 2);
  assert.equal(vault.repo.getCursor("relay"), "2");
  assert.deepEqual(vault.listDirectory("").directories, ["after-poison"]);
  const poison = vault.repo.poisonOps();
  assert.equal(poison.length, 1);
  assert.equal(poison[0]!.device_seq, 1);
  assert.equal(poison[0]!.server_seq, 1);
  await vault.lock();
});

test("regression F-009: the sync engine rejects envelopes with a spoofed op id", async () => {
  const vault = await newVault("sv-f009-");
  const device = vault.device;
  const opKey = vault.keys.opKey;
  const vaultId = vault.vaultId;
  const victim = makeEnvelope({
    vaultId, device, opKey, seq: 1, prev: null,
    op: { kind: "directory.create", path: "victim" },
    hlc: { wall: 1_700_000_000_000, counter: 0, device: device.deviceId },
  });
  const spoofed: OpEnvelope = { ...victim.envelope, op_id: formatOpId(device.deviceId, 2) };
  assert.throws(
    () => validateEnvelope(spoofed),
    (error: unknown) => error instanceof SvError && error.code === "CORRUPT_METADATA",
  );
  const transport = fakeTransport([
    { serverSeq: 1, envelope: spoofed },
    { serverSeq: 2, envelope: victim.envelope },
  ]);
  const report = await new SyncEngine(vault, transport).runOnce();
  assert.equal(report.ok, false);
  assert.ok(report.issues.some((issue) => issue.code === "CORRUPT_METADATA"), JSON.stringify(report.issues));
  assert.deepEqual(vault.listDirectory("").directories, ["victim"]);
  const poison = vault.repo.poisonOps();
  assert.equal(poison.length, 1);
  assert.equal(poison[0]!.op_id, formatOpId(device.deviceId, 2));
  await vault.lock();
});

test("regression F-010: an envelope that does not chain to the previous hash is rejected", async () => {
  const vault = await newVault("sv-f010-");
  const device = vault.device;
  const opKey = vault.keys.opKey;
  const vaultId = vault.vaultId;
  const first = makeEnvelope({
    vaultId, device, opKey, seq: 1, prev: null,
    op: { kind: "directory.create", path: "first" },
    hlc: { wall: 1_700_000_000_000, counter: 0, device: device.deviceId },
  });
  const second = makeEnvelope({
    vaultId, device, opKey, seq: 2, prev: "0".repeat(64),
    op: { kind: "directory.create", path: "second" },
    hlc: { wall: 1_700_000_000_001, counter: 0, device: device.deviceId },
  });
  const transport = fakeTransport([
    { serverSeq: 1, envelope: first.envelope },
    { serverSeq: 2, envelope: second.envelope },
  ]);
  const report = await new SyncEngine(vault, transport).runOnce();
  assert.equal(report.ok, false);
  assert.ok(
    report.issues.some((issue) => issue.code === "PERMISSION_DENIED" && issue.message.includes("does not chain")),
    JSON.stringify(report.issues),
  );
  assert.deepEqual(vault.listDirectory("").directories, ["first"]);
  const poison = vault.repo.poisonOps();
  assert.equal(poison.length, 1);
  assert.equal(poison[0]!.device_seq, 2);
  assert.equal(report.cursor, 2);
  await vault.lock();
});

test("regression F-014: a relay that under-reports accepted operations is not trusted", async () => {
  const vault = await newVault("sv-f014-");
  const src = makeTmpDir("sv-f014-src-");
  fs.writeFileSync(path.join(src, "a.txt"), "ack");
  await vault.importFile(path.join(src, "a.txt"), { path: "a.txt" });
  const pendingBefore = vault.repo.unuploadedOps(100).length;
  assert.ok(pendingBefore >= 1);
  const transport = fakeTransport([], {
    appendOps: async (batch) => ({ accepted: batch.length - 1, duplicated: 0, headSeq: 0 }),
  });
  const report = await new SyncEngine(vault, transport).runOnce();
  assert.equal(report.ok, false);
  assert.ok(report.issues.some((issue) => issue.code === "OUTCOME_UNKNOWN"), JSON.stringify(report.issues));
  assert.equal(vault.repo.unuploadedOps(100).length, pendingBefore);
  await vault.lock();
});

test("regression F-008: a failed relay revocation is retried on the next sync", async () => {
  const vault = await newVault("sv-f008-");
  const peer = generateDeviceKeypair();
  await vault.enrollDevice(peer.deviceId, bytesToHex(peer.publicKey), "peer");
  await vault.revokeDevice(peer.deviceId);
  let revokeCalls = 0;
  const transport = fakeTransport([], {
    revokeDevice: async () => {
      revokeCalls++;
      if (revokeCalls === 1) throw new SvError("NETWORK_UNAVAILABLE", "relay offline", { retryable: true });
    },
  });
  const engine = new SyncEngine(vault, transport);
  const first = await engine.runOnce();
  assert.equal(first.ok, false);
  assert.ok(first.issues.some((issue) => issue.code === "NETWORK_UNAVAILABLE"), JSON.stringify(first.issues));
  assert.equal(revokeCalls, 1);
  assert.ok(vault.repo.unuploadedOps(100).some((row) => row.kind === "device.revoke"), "revocation must stay pending");
  const second = await engine.runOnce();
  assert.equal(second.ok, true, JSON.stringify(second.issues));
  assert.equal(revokeCalls, 2);
  assert.equal(vault.repo.unuploadedOps(100).filter((row) => row.kind === "device.revoke").length, 0);
  await vault.lock();
});

test("regression F-007: relay store verifies envelope signatures and vault binding", () => {
  const dataDir = makeTmpDir("sv-f007-");
  const store = new RelayStore({ dataDir, ...DEFAULT_RELAY_LIMITS });
  try {
    const owner = generateDeviceKeypair();
    const attacker = generateDeviceKeypair();
    const vaultId = `vlt_${"a".repeat(32)}`;
    const otherVaultId = `vlt_${"b".repeat(32)}`;
    store.createVault(vaultId, { deviceId: owner.deviceId, publicKeyHex: bytesToHex(owner.publicKey), name: "owner" });
    const op: VaultOp = { kind: "directory.create", path: "ok" };
    const hlc: Hlc = { wall: 1000, counter: 0, device: owner.deviceId };
    const valid = makeEnvelope({ vaultId, device: owner, opKey: new Uint8Array(32).fill(1), seq: 1, prev: null, op, hlc });
    assert.deepEqual(store.appendOps(vaultId, [valid.envelope]), { accepted: 1, duplicated: 0, headSeq: 1 });
    const wrongVault = makeEnvelope({
      vaultId: otherVaultId, device: owner, opKey: new Uint8Array(32).fill(1), seq: 2, prev: valid.envelopeHash, op, hlc,
    });
    assert.throws(
      () => store.appendOps(vaultId, [wrongVault.envelope]),
      (error: unknown) => error instanceof SvError && error.code === "PERMISSION_DENIED",
    );
    const badSig = makeEnvelope({
      vaultId, device: { ...owner, privateKey: attacker.privateKey }, opKey: new Uint8Array(32).fill(1), seq: 2, prev: valid.envelopeHash, op, hlc,
    });
    assert.throws(
      () => store.appendOps(vaultId, [badSig.envelope]),
      (error: unknown) => error instanceof SvError && error.code === "PERMISSION_DENIED",
    );
    assert.throws(
      () => store.appendOps(vaultId, [{ ...valid.envelope, seq: 0 } as unknown as OpEnvelope]),
      (error: unknown) => error instanceof SvError && error.code === "CORRUPT_METADATA",
    );
  } finally {
    store.close();
  }
});

test("regression F-016: relay client rejects oversized objects and lying content lengths", async () => {
  const base = {
    baseUrl: "http://relay.invalid",
    vaultId: `vlt_${"a".repeat(32)}`,
    deviceId: `dev_${"b".repeat(32)}`,
    privateKey: new Uint8Array(32).fill(1),
    maxAttempts: 1,
    sleep: async () => undefined,
  };
  let getCalls = 0;
  const oversizedHead: typeof fetch = async (_input, init) => {
    if (init?.method === "HEAD") {
      return new Response(null, { status: 200, headers: { "content-length": String(MAX_OBJECT_BYTES + 1) } });
    }
    getCalls++;
    return new Response(new Uint8Array(0), { status: 200 });
  };
  const client1 = new HttpRelayClient({ ...base, fetchImpl: oversizedHead });
  await assert.rejects(
    () => client1.getObject("a".repeat(64)),
    (error: unknown) => error instanceof SvError && error.code === "UNSUPPORTED_OPERATION",
  );
  assert.equal(getCalls, 0, "oversized HEAD must be rejected before downloading");
  const lyingHead: typeof fetch = async (_input, init) => {
    if (init?.method === "HEAD") {
      return new Response(null, { status: 200, headers: { "content-length": "10" } });
    }
    return new Response(new Uint8Array(20), { status: 200 });
  };
  const client2 = new HttpRelayClient({ ...base, fetchImpl: lyingHead });
  await assert.rejects(
    () => client2.getObject("a".repeat(64)),
    (error: unknown) => error instanceof SvError && error.code === "UNSUPPORTED_OPERATION",
  );
});

test("regression F-032: relay client validates error codes, server sequences and sets a timeout", async () => {
  const base = {
    baseUrl: "http://relay.invalid",
    vaultId: `vlt_${"a".repeat(32)}`,
    deviceId: `dev_${"b".repeat(32)}`,
    privateKey: new Uint8Array(32).fill(1),
    maxAttempts: 1,
    sleep: async () => undefined,
  };
  let seenSignal: AbortSignal | undefined;
  const okFetch: typeof fetch = async (_input, init) => {
    seenSignal = init?.signal as AbortSignal | undefined;
    return new Response(JSON.stringify({ head_seq: 0, devices: 0, objects: 0, bytes: 0 }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  };
  const client = new HttpRelayClient({ ...base, fetchImpl: okFetch });
  await client.head();
  assert.ok(seenSignal instanceof AbortSignal, "request must carry an AbortSignal timeout");
  const badCodeFetch: typeof fetch = async () =>
    new Response(JSON.stringify({ error: { code: "EVIL_CODE", message: "boom" } }), {
      status: 400,
      headers: { "content-type": "application/json" },
    });
  const badCodeClient = new HttpRelayClient({ ...base, fetchImpl: badCodeFetch });
  await assert.rejects(
    () => badCodeClient.head(),
    (error: unknown) => error instanceof SvError && error.code === "OUTCOME_UNKNOWN",
  );
  const nonMonotonicFetch: typeof fetch = async () =>
    new Response(JSON.stringify({
      headSeq: 2,
      envelopes: [{ serverSeq: 2, envelope: {} }, { serverSeq: 1, envelope: {} }],
    }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  const nonMonotonicClient = new HttpRelayClient({ ...base, fetchImpl: nonMonotonicFetch });
  await assert.rejects(
    () => nonMonotonicClient.fetchOps(0, 10),
    (error: unknown) => error instanceof SvError && error.code === "CORRUPT_METADATA",
  );
});
