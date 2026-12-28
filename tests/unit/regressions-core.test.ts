import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { Vault } from "../../core/vault-api/vault.ts";
import { SyncEngine } from "../../core/sync-engine/engine.ts";
import { MemoryRelay } from "../../packages/testkit/memory-relay.ts";
import { Rng } from "../../packages/testkit/rng.ts";
import { makeTmpDir } from "../../packages/testkit/tmp.ts";
import { SvError } from "../../packages/protocol/errors.ts";
import { base64UrlEncode, bytesToHex, formatOpId, parseOpId } from "../../packages/protocol/ids.ts";
import { createEnvelope, envelopeDigest, opPayload, validateEnvelope, validateOpData, type OpEnvelope, type VaultOp } from "../../core/crdt/ops.ts";
import { applyOperation } from "../../core/crdt/apply.ts";
import { Projection } from "../../core/crdt/projection.ts";
import { generateDeviceKeypair, sign, type DeviceKeypair } from "../../core/crypto/device.ts";
import { decryptObject, encryptObject, MAX_OBJECT_BYTES } from "../../core/crypto/aead.ts";
import { createKeyFile, unlockKeyFile, validateKeyFile } from "../../core/crypto/keys.ts";
import { beginJoin, completePairing, createPairingInvite, finishJoin } from "../../core/crypto/pairing.ts";
import { createEnrollment, verifyEnrollment } from "../../core/sync-engine/enroll.ts";
import { trustDevice } from "../../core/vault-api/join.ts";
import { detectContentType } from "../../core/vault-api/mime.ts";
import { blake3Hex } from "../../core/crypto/hash.ts";
import type { Hlc } from "../../core/model/hlc.ts";

const PASSPHRASE = "regression-test-passphrase";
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

test("regression F-002: LIKE wildcards in directory names are escaped", async () => {
  const vault = await newVault("sv-f002-");
  const src = makeTmpDir("sv-f002-src-");
  fs.writeFileSync(path.join(src, "f1.txt"), "one");
  fs.writeFileSync(path.join(src, "f2.txt"), "two");
  await vault.importFile(path.join(src, "f1.txt"), { path: "a_b/f1.txt" });
  await vault.importFile(path.join(src, "f2.txt"), { path: "axb/f2.txt" });
  assert.deepEqual(vault.listEntries({ prefix: "a_b" }).map((entry) => entry.path), ["a_b/f1.txt"]);
  assert.deepEqual(vault.listDirectory("a_b").files.map((entry) => entry.path), ["a_b/f1.txt"]);
  assert.deepEqual(vault.listNames("a_b").map((entry) => entry.name), ["f1.txt"]);
  await vault.renameDirectory("a_b", "moved");
  assert.equal(vault.entryByPath("moved/f1.txt")?.path, "moved/f1.txt");
  assert.equal(vault.entryByPath("axb/f2.txt")?.path, "axb/f2.txt");
  assert.equal(vault.entryByPath("moved/f2.txt"), null);
  // A file named a_b must not be rejected because axb/f2.txt exists.
  await vault.importFile(path.join(src, "f1.txt"), { path: "a_b" });
  assert.equal(vault.entryByPath("a_b")?.path, "a_b");
  // rmdir on an empty directory must not see axb/child as a descendant.
  await vault.mkdir("empty_b");
  await vault.mkdir("emptyxb");
  await vault.importFile(path.join(src, "f2.txt"), { path: "emptyxb/child.txt" });
  await vault.rmdir("empty_b");
  assert.equal(vault.listDirectory("").directories.includes("empty_b"), false);
  assert.equal(vault.entryByPath("emptyxb/child.txt")?.path, "emptyxb/child.txt");
  await vault.lock();
});

test("regression F-004: file.create and version.put reject malformed content types", () => {
  const fileId = "11111111-1111-4111-8111-111111111111";
  assert.equal(validateOpData("file.create", { file_id: fileId, path: "a.txt", content_type: "text/plain" }).kind, "file.create");
  assert.throws(
    () => validateOpData("file.create", { file_id: fileId, path: "a.txt", content_type: "text/plain\r\nX: y" }),
    (error: unknown) => error instanceof SvError && error.code === "CORRUPT_METADATA",
  );
  assert.throws(
    () => validateOpData("file.create", { file_id: fileId, path: "a.txt", content_type: "not a mime" }),
    (error: unknown) => error instanceof SvError && error.code === "CORRUPT_METADATA",
  );
  const versionData = {
    file_id: fileId,
    version_id: "a".repeat(64),
    parent_ids: [],
    size: 0,
    content_blake3: "b".repeat(64),
    content_type: "text/plain",
    chunker: TEST_CHUNKER,
    chunks: [],
  };
  assert.equal(validateOpData("version.put", versionData).kind, "version.put");
  assert.throws(
    () => validateOpData("version.put", { ...versionData, content_type: "bad" }),
    (error: unknown) => error instanceof SvError && error.code === "CORRUPT_METADATA",
  );
});

test("regression F-006/F-012: notes converge with explicit conflicts and keep_both keeps the file writable", async () => {
  const relay = new MemoryRelay(new Rng("regression-notes"));
  const a = await Vault.create({ dir: makeTmpDir("sv-f006-a-"), passphrase: PASSPHRASE, deviceName: "a", kdf: TEST_KDF, chunker: TEST_CHUNKER });
  relay.registerVault(a.vaultId, a.deviceId, a.device.publicKey, "a");
  const b = await Vault.createJoined({
    dir: makeTmpDir("sv-f006-b-"), passphrase: PASSPHRASE, vaultId: a.vaultId, masterKey: a.keys.masterKey,
    deviceName: "b", kdf: TEST_KDF, chunker: TEST_CHUNKER,
    trustedPeer: { deviceId: a.deviceId, publicKeyHex: Buffer.from(a.device.publicKey).toString("hex"), name: "a" },
  });
  relay.addDevice(a.vaultId, b.deviceId, b.device.publicKey, "b");
  await a.enrollDevice(b.deviceId, Buffer.from(b.device.publicKey).toString("hex"), "b");
  const ea = new SyncEngine(a, relay.transport(a.vaultId, a.deviceId));
  const eb = new SyncEngine(b, relay.transport(b.vaultId, b.deviceId));
  const src = makeTmpDir("sv-f006-src-");
  fs.writeFileSync(path.join(src, "doc.txt"), "base");
  const imported = await a.importFile(path.join(src, "doc.txt"), { path: "doc.txt" });
  await ea.runOnce();
  await eb.runOnce();

  await a.setNote("doc.txt", "note from A");
  await b.setNote("doc.txt", "note from B");
  for (let round = 0; round < 4; round++) {
    await ea.runOnce();
    await eb.runOnce();
  }
  const noteA = a.getNote(imported.fileId)?.text;
  const noteB = b.getNote(imported.fileId)?.text;
  assert.ok(noteA === "note from A" || noteA === "note from B");
  assert.equal(noteA, noteB, "both devices must converge on the same note");
  assert.ok(a.conflicts().some((conflict) => conflict.kind === "note"), "concurrent notes must be recorded as a conflict");
  assert.ok(b.conflicts().some((conflict) => conflict.kind === "note"));

  await a.writeFileAtPath("doc.txt", new TextEncoder().encode("version from A"));
  await b.writeFileAtPath("doc.txt", new TextEncoder().encode("version from B"));
  for (let round = 0; round < 4; round++) {
    await ea.runOnce();
    await eb.runOnce();
  }
  assert.equal(a.repo.headIds(imported.fileId).length, 2);
  const conflict = a.conflicts().find((candidate) => candidate.kind === "content");
  assert.ok(conflict, "content conflict must be explicit");
  a.resolveConflict(conflict!.id, "keep_both");
  assert.ok(a.visibleVersionId(imported.fileId), "keep_both must select a baseline version");
  await a.writeFileAtPath("doc.txt", new TextEncoder().encode("after keep_both"));
  assert.equal(new TextDecoder().decode(await a.readPath("doc.txt")), "after keep_both");
  await a.lock();
  await b.lock();
});

test("regression F-011: device.add validates key length and binding; upsert never overwrites keys", async () => {
  const vault = await newVault("sv-f011-");
  const other = generateDeviceKeypair();
  const validKey = base64UrlEncode(other.publicKey);
  assert.equal(validateOpData("device.add", { device_id: other.deviceId, public_key: validKey, name: "other" }).kind, "device.add");
  assert.throws(
    () => validateOpData("device.add", { device_id: other.deviceId, public_key: base64UrlEncode(new Uint8Array(31)), name: "x" }),
    (error: unknown) => error instanceof SvError && error.code === "CORRUPT_METADATA",
  );
  assert.throws(
    () => validateOpData("device.add", { device_id: vault.deviceId, public_key: validKey, name: "x" }),
    (error: unknown) => error instanceof SvError && error.code === "CORRUPT_METADATA",
  );
  const original = vault.repo.getDevice(vault.deviceId)!;
  vault.repo.upsertDevice({ device_id: vault.deviceId, public_key: "00".repeat(32), name: "renamed", added_at: 1, added_by: null });
  const after = vault.repo.getDevice(vault.deviceId)!;
  assert.equal(after.public_key, original.public_key);
  assert.equal(after.name, "renamed");
  const ctx = {
    repo: vault.repo,
    localDeviceId: vault.deviceId,
    now: Date.now(),
    chunkPresent: () => true,
    storageObjectIdFor: (chunkId: string) => vault.objects.storageObjectIdForChunk(chunkId),
    observeHlc: () => undefined,
  };
  const badOp: VaultOp = { kind: "device.add", device_id: other.deviceId, public_key: base64UrlEncode(vault.device.publicKey), name: "x" };
  assert.throws(
    () => vault.repo.db.tx(() => applyOperation(ctx, {
      op: badOp,
      hlc: { wall: 1, counter: 0, device: vault.deviceId },
      opId: formatOpId(vault.deviceId, 999),
      deviceId: vault.deviceId,
      seq: 999,
      payloadJson: "{}",
      envelopeJson: null,
      envelopeHash: null,
      prevHash: null,
      origin: "remote",
    })),
    (error: unknown) => error instanceof SvError && error.code === "CORRUPT_METADATA",
  );
  assert.throws(
    () => trustDevice(vault.repo, other.deviceId, bytesToHex(vault.device.publicKey), "x"),
    (error: unknown) => error instanceof SvError && error.code === "CORRUPT_METADATA",
  );
  await vault.lock();
});

test("regression F-017: key file validation enforces KDF bounds and wrap block lengths", () => {
  const vaultId = `vlt_${"f".repeat(32)}`;
  const { keyFile } = createKeyFile("correct horse battery", vaultId, TEST_KDF);
  validateKeyFile(keyFile);
  const badCases: unknown[] = [
    { ...keyFile, kdf: { ...keyFile.kdf, m_cost_kib: 1024 * 1024 } },
    { ...keyFile, kdf: { ...keyFile.kdf, m_cost_kib: 1024 } },
    { ...keyFile, kdf: { ...keyFile.kdf, t_cost: 0 } },
    { ...keyFile, kdf: { ...keyFile.kdf, t_cost: 9 } },
    { ...keyFile, kdf: { ...keyFile.kdf, p_cost: 0 } },
    { ...keyFile, kdf: { ...keyFile.kdf, p_cost: 5 } },
    { ...keyFile, kdf: { ...keyFile.kdf, salt: base64UrlEncode(new Uint8Array(8)) } },
    { ...keyFile, wrap: { ...keyFile.wrap, nonce: base64UrlEncode(new Uint8Array(12)) } },
    { ...keyFile, wrap: { ...keyFile.wrap, ciphertext: "" } },
    { ...keyFile, wrap: { ...keyFile.wrap, ciphertext: base64UrlEncode(new Uint8Array(2048)) } },
    { ...keyFile, wrap: { ...keyFile.wrap, nonce: "!!!" } },
  ];
  for (const bad of badCases) {
    assert.throws(
      () => validateKeyFile(bad),
      (error: unknown) => error instanceof SvError && error.code === "CORRUPT_METADATA",
    );
  }
  assert.throws(
    () => unlockKeyFile("correct horse battery", { ...keyFile, kdf: { ...keyFile.kdf, m_cost_kib: 1024 * 1024 } }),
    (error: unknown) => error instanceof SvError && error.code === "UNSUPPORTED_OPERATION",
  );
});

test("regression F-018: search excludes deleted files unless includeDeleted is requested", async () => {
  const vault = await newVault("sv-f018-");
  const src = makeTmpDir("sv-f018-src-");
  const file = path.join(src, "deleted.txt");
  fs.writeFileSync(file, "unique-deleted-search-term");
  const imported = await vault.importFile(file, { path: "deleted.txt", tags: ["gone-tag"] });
  await vault.remove("deleted.txt");
  assert.equal(vault.search({ text: "unique-deleted-search-term" }).length, 0);
  assert.equal(vault.search({ tags: ["gone-tag"] }).length, 0);
  const tagDeleted = vault.search({ tags: ["gone-tag"], includeDeleted: true });
  assert.equal(tagDeleted.length, 1);
  assert.equal(tagDeleted[0]!.fileId, imported.fileId);
  await vault.lock();
});

test("regression F-019: extension lookup ignores Object.prototype properties", async () => {
  assert.equal(detectContentType("x.constructor"), "application/octet-stream");
  assert.equal(detectContentType("x.toString"), "application/octet-stream");
  assert.equal(detectContentType("x.__proto__"), "application/octet-stream");
  assert.equal(detectContentType("x.txt"), "text/plain");
  const vault = await newVault("sv-f019-");
  const src = makeTmpDir("sv-f019-src-");
  const file = path.join(src, "x.constructor");
  fs.writeFileSync(file, "plain bytes");
  await vault.importFile(file, { path: "x.constructor" });
  assert.equal(vault.entryByPath("x.constructor")?.contentType, "text/plain");
  await vault.lock();
});

test("regression F-020: verify bounds chunk verification concurrency", async () => {
  const vault = await newVault("sv-f020-");
  const src = makeTmpDir("sv-f020-src-");
  const file = path.join(src, "many.bin");
  fs.writeFileSync(file, new Rng("verify-concurrency").bytes(200_000));
  const imported = await vault.importFile(file, { path: "many.bin" });
  const chunks = vault.repo.versionChunks(imported.versionId);
  assert.ok(chunks.length >= 20, `expected many chunks, got ${chunks.length}`);
  const original = vault.objects.readSealed.bind(vault.objects);
  let active = 0;
  let maxActive = 0;
  let calls = 0;
  vault.objects.readSealed = async (storageObjectId: string) => {
    active++;
    calls++;
    if (active > maxActive) maxActive = active;
    await new Promise((resolve) => setTimeout(resolve, 2));
    try {
      return await original(storageObjectId);
    } finally {
      active--;
    }
  };
  const report = await vault.verify({ deep: false, withMac: true });
  assert.equal(report.ok, true, JSON.stringify(report.issues));
  assert.ok(calls >= chunks.length);
  assert.ok(maxActive <= 8, `verify ran ${maxActive} chunk reads concurrently`);
  assert.ok(maxActive >= 2, "verify should verify chunks concurrently");
  await vault.lock();
});

test("regression F-021: tampered manifest digest is detected on read and verify", async () => {
  const vault = await newVault("sv-f021-");
  const src = makeTmpDir("sv-f021-src-");
  const file = path.join(src, "manifest.txt");
  fs.writeFileSync(file, "manifest integrity");
  const imported = await vault.importFile(file, { path: "manifest.txt" });
  const dir = vault.dir;
  await vault.lock();
  const db = new DatabaseSync(path.join(dir, "metadata.sqlite"));
  try {
    const row = db.prepare("SELECT manifest_json FROM manifests WHERE version_id = ?").get(imported.versionId) as { manifest_json: string };
    const tampered = JSON.parse(row.manifest_json) as Record<string, unknown>;
    tampered.content_type = "text/html";
    db.prepare("UPDATE manifests SET manifest_json = ? WHERE version_id = ?").run(JSON.stringify(tampered), imported.versionId);
  } finally {
    db.close();
  }
  const reopened = await Vault.open({ dir, passphrase: PASSPHRASE });
  try {
    await assert.rejects(
      () => reopened.readPath("manifest.txt"),
      (error: unknown) => error instanceof SvError && error.code === "CORRUPT_METADATA",
    );
    const report = await reopened.verify({ deep: false });
    assert.equal(report.ok, false);
    assert.ok(report.issues.some((issue) => issue.kind === "manifest_invalid"), JSON.stringify(report.issues));
  } finally {
    await reopened.lock();
  }
});

test("regression F-023: version parents must belong to the same file and cross-file links cannot hide heads", async () => {
  const vault = await newVault("sv-f023-");
  const src = makeTmpDir("sv-f023-src-");
  fs.writeFileSync(path.join(src, "a.txt"), "a");
  fs.writeFileSync(path.join(src, "b.txt"), "b");
  const a = await vault.importFile(path.join(src, "a.txt"), { path: "a.txt" });
  const b = await vault.importFile(path.join(src, "b.txt"), { path: "b.txt" });
  const va = vault.versions(a.fileId)[0]!;
  const vb = vault.versions(b.fileId)[0]!;
  const ctx = {
    repo: vault.repo,
    localDeviceId: vault.deviceId,
    now: Date.now(),
    chunkPresent: () => true,
    storageObjectIdFor: (chunkId: string) => vault.objects.storageObjectIdForChunk(chunkId),
    observeHlc: () => undefined,
  };
  const baseInput = {
    hlc: { wall: 1, counter: 0, device: vault.deviceId },
    deviceId: vault.deviceId,
    payloadJson: "{}",
    envelopeJson: null,
    envelopeHash: null,
    prevHash: null,
    origin: "remote" as const,
  };
  const crossFileOp: VaultOp = {
    kind: "version.put", file_id: b.fileId, version_id: "1".repeat(64), parent_ids: [va.version_id],
    size: 0, content_blake3: "0".repeat(64), content_type: "text/plain", chunker: TEST_CHUNKER, chunks: [],
  };
  assert.throws(
    () => vault.repo.db.tx(() => applyOperation(ctx, { ...baseInput, op: crossFileOp, opId: formatOpId(vault.deviceId, 900), seq: 900 })),
    (error: unknown) => error instanceof SvError && error.code === "CORRUPT_METADATA",
  );
  const selfParentOp: VaultOp = { ...crossFileOp, file_id: a.fileId, version_id: "2".repeat(64), parent_ids: ["2".repeat(64)] };
  assert.throws(
    () => vault.repo.db.tx(() => applyOperation(ctx, { ...baseInput, op: selfParentOp, opId: formatOpId(vault.deviceId, 901), seq: 901 })),
    (error: unknown) => error instanceof SvError && error.code === "CORRUPT_METADATA",
  );
  const missingParentOp: VaultOp = { ...crossFileOp, file_id: a.fileId, version_id: "3".repeat(64), parent_ids: ["9".repeat(64)] };
  assert.throws(
    () => vault.repo.db.tx(() => applyOperation(ctx, { ...baseInput, op: missingParentOp, opId: formatOpId(vault.deviceId, 902), seq: 902 })),
    (error: unknown) => error instanceof SvError && error.code === "DEPENDENCY_MISSING",
  );
  vault.repo.db.run("INSERT INTO version_parents (version_id, parent_id) VALUES (?, ?)", va.version_id, vb.version_id);
  assert.ok(vault.repo.headIds(b.fileId).includes(vb.version_id));
  assert.ok(vault.repo.headIds(a.fileId).includes(va.version_id));
  await vault.lock();
});

test("regression F-027: tag search escapes LIKE wildcards", async () => {
  const vault = await newVault("sv-f027-");
  const src = makeTmpDir("sv-f027-src-");
  fs.writeFileSync(path.join(src, "one.txt"), "alpha");
  fs.writeFileSync(path.join(src, "two.txt"), "beta");
  const one = await vault.importFile(path.join(src, "one.txt"), { path: "one.txt", tags: ["a_b"] });
  await vault.importFile(path.join(src, "two.txt"), { path: "two.txt", tags: ["axb"] });
  const hits = vault.search({ text: "a_b" });
  assert.deepEqual(hits.map((hit) => hit.fileId), [one.fileId]);
  const percent = await vault.importFile(path.join(src, "one.txt"), { path: "three.txt", tags: ["100%"] });
  await vault.importFile(path.join(src, "two.txt"), { path: "four.txt", tags: ["100x"] });
  const percentHits = vault.search({ text: "100%" });
  assert.deepEqual(percentHits.map((hit) => hit.fileId), [percent.fileId]);
  await vault.lock();
});

test("regression F-030: maintenance operations refuse a locked vault", async () => {
  const vault = await newVault("sv-f030-");
  await vault.lock();
  await assert.rejects(() => vault.verify(), (error: unknown) => error instanceof SvError && error.code === "VAULT_LOCKED");
  await assert.rejects(() => vault.gc(), (error: unknown) => error instanceof SvError && error.code === "VAULT_LOCKED");
  await assert.rejects(() => vault.cleanupTemp(), (error: unknown) => error instanceof SvError && error.code === "VAULT_LOCKED");
});

test("regression F-043: parseOpId rejects non-safe sequence numbers", () => {
  const deviceId = `dev_${"a".repeat(32)}`;
  assert.deepEqual(parseOpId(`op_${deviceId}:1`), { deviceId, seq: 1 });
  assert.throws(() => parseOpId(`op_${deviceId}:9007199254740993`), /invalid operation id/);
  assert.throws(() => parseOpId(`op_${deviceId}:9007199254740992`), /invalid operation id/);
  assert.throws(() => formatOpId(deviceId, 9007199254740992), /invalid operation sequence/);
});

test("regression F-016: object size limits are enforced on decrypt and adopt", async () => {
  const key = new Uint8Array(32).fill(4);
  assert.throws(
    () => decryptObject(key, new Uint8Array(MAX_OBJECT_BYTES + 1), new Uint8Array(0)),
    (error: unknown) => error instanceof SvError && error.code === "UNSUPPORTED_OPERATION",
  );
  const vault = await newVault("sv-f016-");
  const chunkId = blake3Hex(new TextEncoder().encode("chunk"));
  const storageObjectId = vault.objects.storageObjectIdForChunk(chunkId);
  await assert.rejects(
    () => vault.objects.putCiphertext(chunkId, storageObjectId, new Uint8Array(MAX_OBJECT_BYTES + 1)),
    (error: unknown) => error instanceof SvError && error.code === "UNSUPPORTED_OPERATION",
  );
  await vault.lock();
});

test("regression F-015: pairing binds the inviter identity and enrollment verifies the authorizer", () => {
  const inviterDevice = generateDeviceKeypair();
  const joinerDevice = generateDeviceKeypair();
  const masterKey = new Uint8Array(32).fill(9);
  const vaultId = `vlt_${"e".repeat(32)}`;
  const inviterIdentity = { device_id: inviterDevice.deviceId, public_key: base64UrlEncode(inviterDevice.publicKey) };
  const invite = createPairingInvite(masterKey, vaultId, inviterIdentity);
  const joiner = beginJoin(invite.invite, joinerDevice, "new device");
  const grant = completePairing(invite, joiner.request, joiner.request.code);
  assert.equal(bytesToHex(finishJoin(joiner, grant, invite.invite)), bytesToHex(masterKey));
  const anonymous = createPairingInvite(masterKey, vaultId);
  assert.throws(
    () => completePairing(anonymous, joiner.request, joiner.request.code),
    (error: unknown) => error instanceof SvError && error.code === "PERMISSION_DENIED",
  );
  const mismatched = { ...joiner.request, joiner_device_id: inviterDevice.deviceId };
  assert.throws(
    () => completePairing(invite, mismatched, joiner.request.code),
    (error: unknown) => error instanceof SvError && error.code === "PERMISSION_DENIED",
  );
  assert.throws(
    () => finishJoin(joiner, {
      ...grant,
      inviter_device_id: joinerDevice.deviceId,
      inviter_public_key: base64UrlEncode(joinerDevice.publicKey),
    }, invite.invite),
    (error: unknown) => error instanceof SvError && (error.code === "MAC_VERIFICATION_FAILED" || error.code === "CORRUPT_METADATA"),
  );
  assert.throws(
    () => finishJoin(joiner, { ...grant, join_request_digest: "0".repeat(64) }, invite.invite),
    (error: unknown) => error instanceof SvError && error.code === "PERMISSION_DENIED",
  );
  const enrollment = createEnrollment({
    vaultId,
    authorizerDeviceId: inviterDevice.deviceId,
    authorizerPrivateKey: inviterDevice.privateKey,
    deviceId: joinerDevice.deviceId,
    publicKey: joinerDevice.publicKey,
    name: "new device",
  });
  assert.equal(verifyEnrollment({ vaultId, enrollment, authorizerPublicKey: inviterDevice.publicKey }), true);
  assert.equal(verifyEnrollment({ vaultId, enrollment, authorizerPublicKey: joinerDevice.publicKey }), false);
  assert.equal(verifyEnrollment({
    vaultId,
    enrollment: { ...enrollment, device: { ...enrollment.device, name: "evil" } },
    authorizerPublicKey: inviterDevice.publicKey,
  }), false);
  assert.equal(verifyEnrollment({
    vaultId,
    enrollment: { ...enrollment, enrollment: { ...enrollment.enrollment, authorizer: joinerDevice.deviceId } },
    authorizerPublicKey: inviterDevice.publicKey,
  }), false);
  const mismatchedEnrollment = createEnrollment({
    vaultId,
    authorizerDeviceId: inviterDevice.deviceId,
    authorizerPrivateKey: inviterDevice.privateKey,
    deviceId: inviterDevice.deviceId,
    publicKey: joinerDevice.publicKey,
    name: "mismatch",
  });
  assert.equal(verifyEnrollment({ vaultId, enrollment: mismatchedEnrollment, authorizerPublicKey: inviterDevice.publicKey }), false);
});

test("regression F-022: projection enforces revocation, LWW notes and version parent rules", () => {
  const vaultId = `vlt_${"d".repeat(32)}`;
  const opKey = new Uint8Array(32).fill(7);
  const a = generateDeviceKeypair();
  const b = generateDeviceKeypair();
  const c = generateDeviceKeypair();
  const d = generateDeviceKeypair();
  const e = generateDeviceKeypair();
  const projection = new Projection({
    vaultId,
    opKey,
    trustedDevices: [
      { deviceId: a.deviceId, publicKey: a.publicKey },
      { deviceId: b.deviceId, publicKey: b.publicKey },
      { deviceId: c.deviceId, publicKey: c.publicKey },
    ],
  });
  const fileId = "11111111-1111-4111-8111-111111111111";
  const otherFileId = "22222222-2222-4222-8222-222222222222";
  const v1 = "1".repeat(64);
  const v2 = "2".repeat(64);
  const v3 = "3".repeat(64);
  const v4 = "4".repeat(64);
  const v5 = "5".repeat(64);
  const seqs = new Map<string, number>();
  const send = (device: DeviceKeypair, op: VaultOp, wall: number): { outcome: string; opId: string } => {
    const seq = (seqs.get(device.deviceId) ?? 0) + 1;
    seqs.set(device.deviceId, seq);
    const hlc: Hlc = { wall, counter: 0, device: device.deviceId };
    const { envelope } = makeEnvelope({ vaultId, device, opKey, seq, prev: null, op, hlc });
    return { outcome: projection.applyEnvelope(envelope), opId: envelope.op_id };
  };
  assert.equal(send(a, { kind: "file.create", file_id: fileId, path: "a.txt", content_type: "text/plain" }, 100).outcome, "applied");
  assert.equal(send(b, { kind: "tag.add", file_id: fileId, tag: "b-tag" }, 110).outcome, "applied");
  assert.equal(send(a, { kind: "device.revoke", device_id: b.deviceId, reason: "test" }, 120).outcome, "applied");
  assert.equal(projection.stats().devices, 2);
  assert.equal(send(b, { kind: "tag.add", file_id: fileId, tag: "after-revoke" }, 130).outcome, "rejected");
  assert.deepEqual(projection.tagsOf(fileId), ["b-tag"]);
  const note1 = send(a, { kind: "note.set", file_id: fileId, text: "first", prev: null }, 200);
  assert.equal(note1.outcome, "applied");
  const note2 = send(a, { kind: "note.set", file_id: fileId, text: "second", prev: note1.opId }, 210);
  assert.equal(note2.outcome, "applied");
  assert.equal(projection.search("second").length, 1);
  const older = send(c, { kind: "note.set", file_id: fileId, text: "older", prev: note2.opId }, 150);
  assert.equal(older.outcome, "applied");
  assert.equal(projection.search("second").length, 1, "older note must not overwrite the newer one");
  assert.equal(projection.search("older").length, 0);
  const concurrent = send(c, { kind: "note.set", file_id: fileId, text: "concurrent", prev: "op_other" }, 300);
  assert.equal(concurrent.outcome, "applied");
  const noteConflict = projection.conflictsList().find((conflict) => conflict.kind === "note");
  assert.ok(noteConflict, "concurrent note edit must be recorded");
  assert.equal(projection.hasConflict(fileId), true);
  assert.equal(send(a, { kind: "conflict.resolve", conflict_id: noteConflict!.id, resolution: "keep_a" }, 310).outcome, "applied");
  assert.equal(projection.hasConflict(fileId), false);
  assert.equal(send(a, { kind: "version.put", file_id: fileId, version_id: v1, parent_ids: [], size: 0, content_blake3: "0".repeat(64), content_type: "text/plain", chunker: TEST_CHUNKER, chunks: [] }, 320).outcome, "applied");
  assert.equal(send(a, { kind: "version.put", file_id: fileId, version_id: v2, parent_ids: [v1], size: 0, content_blake3: "0".repeat(64), content_type: "text/plain", chunker: TEST_CHUNKER, chunks: [] }, 330).outcome, "applied");
  assert.equal(send(a, { kind: "version.select", file_id: fileId, version_id: v2 }, 340).outcome, "applied");
  assert.equal(projection.visibleVersionId(fileId), v2);
  assert.equal(send(a, { kind: "file.create", file_id: otherFileId, path: "b.txt", content_type: "text/plain" }, 350).outcome, "applied");
  assert.equal(send(a, { kind: "version.put", file_id: otherFileId, version_id: v3, parent_ids: [v1], size: 0, content_blake3: "0".repeat(64), content_type: "text/plain", chunker: TEST_CHUNKER, chunks: [] }, 360).outcome, "rejected");
  assert.equal(send(a, { kind: "version.put", file_id: otherFileId, version_id: v4, parent_ids: [v4], size: 0, content_blake3: "0".repeat(64), content_type: "text/plain", chunker: TEST_CHUNKER, chunks: [] }, 370).outcome, "rejected");
  assert.equal(send(a, { kind: "device.add", device_id: d.deviceId, public_key: base64UrlEncode(e.publicKey), name: "mismatch" }, 380).outcome, "rejected");
  assert.equal(send(a, { kind: "version.put", file_id: otherFileId, version_id: v5, parent_ids: ["9".repeat(64)], size: 0, content_blake3: "0".repeat(64), content_type: "text/plain", chunker: TEST_CHUNKER, chunks: [] }, 390).outcome, "deferred");
  assert.equal(projection.deferredCount, 1);
  assert.equal(projection.rejectedCount, 4);
  assert.ok(projection.rejectedList().some((row) => row.code === "DEVICE_REVOKED"));
  assert.ok(projection.rejectedList().some((row) => row.code === "CORRUPT_METADATA"));
});

test("regression F-009: validateEnvelope rejects spoofed op ids", () => {
  const device = generateDeviceKeypair();
  const other = generateDeviceKeypair();
  const vaultId = `vlt_${"a".repeat(32)}`;
  const opKey = new Uint8Array(32).fill(3);
  const { envelope } = makeEnvelope({
    vaultId,
    device,
    opKey,
    seq: 1,
    prev: null,
    op: { kind: "directory.create", path: "victim" },
    hlc: { wall: 100, counter: 0, device: device.deviceId },
  });
  assert.throws(
    () => validateEnvelope({ ...envelope, op_id: formatOpId(other.deviceId, 1) }),
    (error: unknown) => error instanceof SvError && error.code === "CORRUPT_METADATA",
  );
  assert.throws(
    () => validateEnvelope({ ...envelope, op_id: formatOpId(device.deviceId, 2) }),
    (error: unknown) => error instanceof SvError && error.code === "CORRUPT_METADATA",
  );
  assert.equal(envelopeDigest(envelope).length, 64);
});
