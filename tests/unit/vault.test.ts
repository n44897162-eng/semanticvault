import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { Vault } from "../../core/vault-api/vault.ts";
import { Rng } from "../../packages/testkit/rng.ts";
import { makeTmpDir } from "../../packages/testkit/tmp.ts";
import { SvError } from "../../packages/protocol/errors.ts";
import { blake3Hex } from "../../core/crypto/hash.ts";

const PASSPHRASE = "correct horse battery staple";
const TEST_KDF = { m_cost_kib: 8 * 1024, t_cost: 1, p_cost: 1 };
const TEST_CHUNKER = { algorithm: "fastcdc" as const, min: 1024, avg: 4096, max: 16384 };

async function newVault(): Promise<{ vault: Vault; dir: string }> {
  const dir = makeTmpDir("sv-vault-");
  const vault = await Vault.create({ dir, passphrase: PASSPHRASE, deviceName: "laptop", kdf: TEST_KDF, chunker: TEST_CHUNKER });
  return { vault, dir };
}

function writeFixture(dir: string, name: string, bytes: number, seed = "fixture"): { file: string; data: Uint8Array; hash: string } {
  const data = new Rng(seed).bytes(bytes);
  const file = path.join(dir, name);
  fs.writeFileSync(file, data);
  return { file, data, hash: blake3Hex(data) };
}

test("vault: create, import, read round-trip with content verification", async () => {
  const { vault, dir } = await newVault();
  const source = makeTmpDir("sv-src-");
  const { file, data, hash } = writeFixture(source, "notes.txt", 200_000, "roundtrip");
  const imported = await vault.importFile(file, { path: "docs/notes.txt", tags: ["work"] });
  assert.equal(imported.size, data.length);
  assert.equal(imported.contentBlake3, hash);
  assert.equal(imported.path, "docs/notes.txt");
  const entries = vault.listEntries();
  assert.equal(entries.length, 1);
  assert.equal(entries[0]!.fileId, imported.fileId);
  assert.equal(entries[0]!.status, "local");
  assert.deepEqual(entries[0]!.tags, ["work"]);
  const read = await vault.readPath("docs/notes.txt");
  assert.deepEqual(read, data);
  const entry = vault.entryByPath("docs/notes.txt");
  assert.equal(entry?.size, data.length);
  const report = await vault.verify({ deep: true });
  assert.equal(report.ok, true, JSON.stringify(report.issues));
  assert.equal(report.orphanObjects.length, 0);
  await vault.lock();
  assert.throws(() => vault.listEntries(), (e: unknown) => e instanceof SvError && e.code === "VAULT_LOCKED");
  void dir;
});

test("vault: wrong passphrase leaves the vault locked and data intact", async () => {
  const { vault, dir } = await newVault();
  const source = makeTmpDir("sv-src-");
  const { file } = writeFixture(source, "a.bin", 10_000, "wrongpass");
  await vault.importFile(file, { path: "a.bin" });
  await vault.lock();
  await assert.rejects(() => Vault.open({ dir, passphrase: "not the passphrase" }), (e: unknown) => e instanceof SvError && e.code === "VAULT_LOCKED");
  const reopened = await Vault.open({ dir, passphrase: PASSPHRASE });
  assert.equal(reopened.listEntries().length, 1);
  await reopened.lock();
});

test("vault: rename, copy, delete and restore keep history and content", async () => {
  const { vault } = await newVault();
  const source = makeTmpDir("sv-src-");
  const { file, data } = writeFixture(source, "report.md", 40_000, "rename");
  const imported = await vault.importFile(file, { path: "inbox/report.md" });
  await vault.rename("inbox/report.md", "archive/report.md");
  assert.equal(vault.entryByPath("inbox/report.md"), null);
  const moved = vault.entryByPath("archive/report.md");
  assert.equal(moved?.fileId, imported.fileId);
  const copied = await vault.copy("archive/report.md", "archive/report-copy.md");
  assert.notEqual(copied.fileId, imported.fileId);
  assert.deepEqual(await vault.readPath("archive/report-copy.md"), data);
  const removed = await vault.remove("archive/report-copy.md");
  assert.equal(vault.entryByPath("archive/report-copy.md"), null);
  assert.equal(vault.listEntries().length, 1);
  await vault.restore(removed.fileId);
  assert.equal(vault.versions(removed.fileId).length, 1);
  const withDeleted = vault.listEntries({ includeDeleted: true });
  assert.equal(withDeleted.length, 2);
  const report = await vault.verify({ deep: true });
  assert.equal(report.ok, true, JSON.stringify(report.issues));
});

test("vault: identical content is stored once and new versions form a DAG", async () => {
  const { vault } = await newVault();
  const source = makeTmpDir("sv-src-");
  const { file, data } = writeFixture(source, "same.bin", 120_000, "dedup");
  const otherFile = path.join(source, "same-copy.bin");
  fs.copyFileSync(file, otherFile);
  const a = await vault.importFile(file, { path: "a/same.bin" });
  const b = await vault.importFile(otherFile, { path: "b/same.bin" });
  assert.notEqual(a.fileId, b.fileId);
  const chunksA = vault.repo.versionChunks(a.versionId);
  const chunksB = vault.repo.versionChunks(b.versionId);
  assert.deepEqual(chunksA.map((c) => c.chunk_id), chunksB.map((c) => c.chunk_id));
  const objectRoot = path.join(vault.dir, "objects");
  let objectFiles = 0;
  const walkObjects = (dir: string): void => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) walkObjects(path.join(dir, entry.name));
      else objectFiles++;
    }
  };
  walkObjects(objectRoot);
  assert.equal(objectFiles, new Set(chunksA.map((c) => c.chunk_id)).size, "identical content must share stored objects");
  const second = await vault.writeFileAtPath("a/same.bin", data);
  assert.equal(second.created, false);
  const versions = vault.versions(a.fileId);
  assert.equal(versions.length, 2);
  assert.deepEqual(vault.repo.parentIds(versions[0]!.version_id)[0], versions.find((v) => v.version_id !== versions[0]!.version_id)!.version_id);
  assert.deepEqual(await vault.readPath("a/same.bin"), data);
});

test("vault: tags, notes, relations and search", async () => {
  const { vault } = await newVault();
  const source = makeTmpDir("sv-src-");
  const semantic = path.join(source, "semantic.md");
  fs.writeFileSync(semantic, "# Semantic Vault\n\n本地优先 语义 数据 中枢 personal data hub\n");
  const plain = path.join(source, "todo.txt");
  fs.writeFileSync(plain, "buy milk\ncall alice\n");
  const a = await vault.importFile(semantic, { path: "docs/semantic.md", tags: ["research", "local-first"] });
  const b = await vault.importFile(plain, { path: "docs/todo.txt", tags: ["inbox"] });
  await vault.addTag(a.fileId, "important");
  await vault.removeTag(a.fileId, "research");
  const entry = vault.entryByPath("docs/semantic.md")!;
  assert.deepEqual([...entry.tags].sort(), ["important", "local-first"]);
  await vault.setNote(a.fileId, "seed note");
  assert.equal(vault.getNote(a.fileId)?.text, "seed note");
  await vault.addRelation(a.fileId, "references", b.fileId);
  assert.deepEqual(vault.repo.listRelations(a.fileId), [{ relation_type: "references", target_id: b.fileId }]);
  await vault.removeRelation(a.fileId, "references", b.fileId);
  assert.deepEqual(vault.repo.listRelations(a.fileId), []);
  const byName = vault.search({ text: "semantic" });
  assert.equal(byName.length, 1);
  assert.equal(byName[0]!.fileId, a.fileId);
  assert.equal(byName[0]!.indexStale, false);
  const byBody = vault.search({ text: "milk" });
  assert.equal(byBody.length, 1);
  assert.equal(byBody[0]!.fileId, b.fileId);
  const byTag = vault.search({ tags: ["inbox"] });
  assert.equal(byTag.length, 1);
  const byLocal = vault.search({ tags: ["inbox"], localOnly: true });
  assert.equal(byLocal.length, 1);
  assert.equal(vault.search({ text: "does-not-exist-anywhere" }).length, 0);
});

test("vault: backup and restore reproduce a verifiable vault", async () => {
  const { vault, dir } = await newVault();
  const source = makeTmpDir("sv-src-");
  const { file, data } = writeFixture(source, "payload.bin", 70_000, "backup");
  await vault.importFile(file, { path: "payload.bin", tags: ["keep"] });
  const backupDir = path.join(makeTmpDir("sv-backup-"), "snapshot");
  const report = await vault.backup(backupDir);
  assert.equal(report.files, 1);
  assert.ok(report.objects > 0);
  await vault.lock();
  const restoredDir = path.join(makeTmpDir("sv-restored-"), "vault");
  const restored = await Vault.restoreFromBackup({ backupDir, dir: restoredDir, passphrase: PASSPHRASE });
  assert.deepEqual(await restored.readPath("payload.bin"), data);
  assert.equal(restored.listEntries()[0]!.tags[0], "keep");
  assert.equal((await restored.verify({ deep: true })).ok, true);
  await restored.lock();
  void dir;
});

test("vault: name conflicts are explicit and never overwrite", async () => {
  const { vault } = await newVault();
  const source = makeTmpDir("sv-src-");
  const a = writeFixture(source, "a.txt", 1000, "conflict-a");
  const b = writeFixture(source, "b.txt", 2000, "conflict-b");
  await vault.importFile(a.file, { path: "same.txt" });
  await assert.rejects(() => vault.importFile(b.file, { path: "same.txt" }), (e: unknown) => e instanceof SvError && e.code === "NAME_CONFLICT");
  const renamed = await vault.importFile(b.file, { path: "same.txt", autoRename: true });
  assert.match(renamed.path, /same \(conflict [0-9a-f]+\)\.txt$/);
  const entries = vault.listEntries();
  assert.equal(entries.length, 2);
  const autoRenamed = entries.find((e) => e.fileId === renamed.fileId)!;
  assert.match(autoRenamed.path ?? "", /conflict/);
  assert.equal(vault.conflicts().filter((c) => c.kind === "path").length, 0);
});
