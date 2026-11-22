import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { VaultService } from "../../apps/vault-service/server.ts";
import { Vault } from "../../core/vault-api/vault.ts";
import { makeTmpDir } from "../../packages/testkit/tmp.ts";

const PASSPHRASE = "service-test-passphrase";
const KDF = { m_cost_kib: 8 * 1024, t_cost: 1, p_cost: 1 };
const CHUNKER = { algorithm: "fastcdc" as const, min: 1024, avg: 4096, max: 16384 };

async function start(): Promise<{ service: VaultService; endpoint: string; headers: Record<string, string>; vaultDir: string }> {
  const dir = makeTmpDir("sv-svc-");
  const vault = await Vault.create({ dir, passphrase: PASSPHRASE, deviceName: "svc", kdf: KDF, chunker: CHUNKER });
  await vault.lock();
  const service = await VaultService.open({ vaultDir: dir, passphrase: PASSPHRASE });
  await service.listen();
  return {
    service,
    endpoint: service.url,
    headers: { "x-sv-service-token": service.token, "content-type": "application/json" },
    vaultDir: dir,
  };
}

async function rpc(ctx: { endpoint: string; headers: Record<string, string> }, op: string, args: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
  const response = await fetch(`${ctx.endpoint}/rpc`, { method: "POST", headers: ctx.headers, body: JSON.stringify({ op, args }) });
  const json = (await response.json()) as { error?: { code: string; message: string } } & Record<string, unknown>;
  if (!response.ok) throw Object.assign(new Error(`${op}: ${json.error?.message}`), { code: json.error?.code });
  return json;
}

async function read(ctx: { endpoint: string; headers: Record<string, string> }, args: Record<string, unknown>): Promise<string> {
  const response = await fetch(`${ctx.endpoint}/read`, { method: "POST", headers: ctx.headers, body: JSON.stringify(args) });
  return response.text();
}

async function writeHandle(ctx: { endpoint: string; headers: Record<string, string> }, handle: string, offset: number, data: string): Promise<void> {
  const response = await fetch(`${ctx.endpoint}/write?handle=${handle}&offset=${offset}`, {
    method: "POST",
    headers: { "x-sv-service-token": ctx.headers["x-sv-service-token"]! },
    body: data,
  });
  assert.equal(response.status, 200);
}

test("vault service: O_RDWR read sees base content before the first write", async () => {
  const ctx = await start();
  try {
    await rpc(ctx, "mkdir", { path: "/d" });
    const opened = await rpc(ctx, "open_write", { path: "/d/a.txt", truncate: true });
    await writeHandle(ctx, String(opened.handle), 0, "base content");
    await rpc(ctx, "commit", { handle: opened.handle });
    const rewrite = await rpc(ctx, "open_write", { path: "/d/a.txt", truncate: false });
    assert.equal(await read(ctx, { handle: rewrite.handle, offset: 0, size: 100 }), "base content");
    await writeHandle(ctx, String(rewrite.handle), 5, "-new");
    await rpc(ctx, "commit", { handle: rewrite.handle });
    assert.equal(await read(ctx, { path: "/d/a.txt", offset: 0, size: 100 }), "base -newent", "prefix overwrite keeps the tail");
  } finally {
    await ctx.service.close();
  }
});

test("vault service: unlink while open does not resurrect the name on close", async () => {
  const ctx = await start();
  try {
    const opened = await rpc(ctx, "open_write", { path: "/gone.txt", truncate: true });
    await writeHandle(ctx, String(opened.handle), 0, "temporary");
    await rpc(ctx, "unlink", { path: "/gone.txt" });
    await rpc(ctx, "commit", { handle: opened.handle });
    await assert.rejects(() => rpc(ctx, "stat", { path: "/gone.txt" }), /no such file/);
    const list = await rpc(ctx, "list", { path: "/" });
    assert.deepEqual((list.entries as unknown[]).length, 0);
  } finally {
    await ctx.service.close();
  }
});

test("vault service: rename while open follows the new name; ENOTDIR for file parents", async () => {
  const ctx = await start();
  try {
    const opened = await rpc(ctx, "open_write", { path: "/old.txt", truncate: true });
    await writeHandle(ctx, String(opened.handle), 0, "moved content");
    await rpc(ctx, "rename", { from: "/old.txt", to: "/new.txt" });
    await rpc(ctx, "commit", { handle: opened.handle });
    assert.equal(await read(ctx, { path: "/new.txt", offset: 0, size: 100 }), "moved content");
    await assert.rejects(() => rpc(ctx, "stat", { path: "/old.txt" }), /no such file/);
    const file = await rpc(ctx, "open_write", { path: "/file", truncate: true });
    await writeHandle(ctx, String(file.handle), 0, "x");
    await rpc(ctx, "commit", { handle: file.handle });
    await assert.rejects(
      () => rpc(ctx, "open_write", { path: "/file/child", truncate: true }),
      (error: unknown) => (error as { code?: string }).code === "UNSUPPORTED_OPERATION",
    );
  } finally {
    await ctx.service.close();
  }
});

test("vault service: renaming an uncommitted create over an existing file versions the target", async () => {
  const ctx = await start();
  try {
    const first = await rpc(ctx, "open_write", { path: "/target.txt", truncate: true });
    await writeHandle(ctx, String(first.handle), 0, "old");
    await rpc(ctx, "commit", { handle: first.handle });
    const tmp = await rpc(ctx, "open_write", { path: "/tmp.txt", truncate: true });
    await writeHandle(ctx, String(tmp.handle), 0, "new content");
    await rpc(ctx, "rename", { from: "/tmp.txt", to: "/target.txt" });
    await rpc(ctx, "commit", { handle: tmp.handle });
    assert.equal(await read(ctx, { path: "/target.txt", offset: 0, size: 100 }), "new content");
    await assert.rejects(() => rpc(ctx, "stat", { path: "/tmp.txt" }), /no such file/);
    const vault = await Vault.open({ dir: ctx.vaultDir, passphrase: PASSPHRASE });
    try {
      const entry = vault.entryByPath("target.txt")!;
      assert.equal(vault.versions(entry.fileId).length, 2, "target keeps identity and gains a version");
    } finally {
      await vault.lock();
    }
  } finally {
    await ctx.service.close();
  }
});

test("vault service: reading a remote-only file hydrates it from the relay", async () => {
  const { RelayServer } = await import("../../apps/relay-server/http.ts");
  const { HttpRelayClient } = await import("../../core/sync-engine/relay-client.ts");
  const { SyncEngine } = await import("../../core/sync-engine/engine.ts");
  const { createEnrollment } = await import("../../core/sync-engine/enroll.ts");
  const { Rng } = await import("../../packages/testkit/rng.ts");
  const relay = new RelayServer({ port: 0, host: "127.0.0.1", dataDir: makeTmpDir("sv-svc-relay-"), quiet: true });
  await relay.listen();
  const alice = await Vault.create({ dir: makeTmpDir("sv-svc-alice-"), passphrase: PASSPHRASE, deviceName: "alice", kdf: KDF, chunker: CHUNKER });
  const aliceClient = new HttpRelayClient({ baseUrl: relay.url, vaultId: alice.vaultId, deviceId: alice.deviceId, privateKey: alice.device.privateKey });
  await aliceClient.createVault(Buffer.from(alice.device.publicKey).toString("base64url"), "alice");
  const bob = await Vault.createJoined({
    dir: makeTmpDir("sv-svc-bob-"), passphrase: PASSPHRASE, vaultId: alice.vaultId, masterKey: alice.keys.masterKey,
    deviceName: "bob", kdf: KDF, chunker: CHUNKER,
    trustedPeer: { deviceId: alice.deviceId, publicKeyHex: Buffer.from(alice.device.publicKey).toString("hex"), name: "alice" },
  });
  await alice.enrollDevice(bob.deviceId, Buffer.from(bob.device.publicKey).toString("hex"), "bob");
  const bobClient = new HttpRelayClient({ baseUrl: relay.url, vaultId: bob.vaultId, deviceId: bob.deviceId, privateKey: bob.device.privateKey });
  await bobClient.enrollDevice(createEnrollment({
    vaultId: alice.vaultId, authorizerDeviceId: alice.deviceId, authorizerPrivateKey: alice.device.privateKey,
    deviceId: bob.deviceId, publicKey: bob.device.publicKey, name: "bob",
  }));
  const payload = new Rng("svc-remote").bytes(200_000);
  const source = path.join(makeTmpDir("sv-svc-remote-src-"), "remote.bin");
  fs.writeFileSync(source, payload);
  await alice.importFile(source, { path: "remote.bin" });
  assert.equal((await new SyncEngine(alice, aliceClient).runOnce()).ok, true);
  assert.equal((await new SyncEngine(bob, bobClient).runOnce()).ok, true);
  assert.equal(bob.entryByPath("remote.bin")?.status, "remote");
  await alice.lock();
  await bob.lock();

  const service = await VaultService.open({ vaultDir: bob.dir, passphrase: PASSPHRASE, relayUrl: relay.url });
  await service.listen();
  const ctx = { endpoint: service.url, headers: { "x-sv-service-token": service.token, "content-type": "application/json" } };
  try {
    const response = await fetch(`${ctx.endpoint}/read`, { method: "POST", headers: ctx.headers, body: JSON.stringify({ path: "/remote.bin", offset: 0, size: 200_000 }) });
    assert.equal(response.status, 200);
    const bytes = new Uint8Array(await response.arrayBuffer());
    assert.equal(Buffer.compare(Buffer.from(bytes), Buffer.from(payload)), 0);
  } finally {
    await service.close();
    await relay.close();
  }
});
