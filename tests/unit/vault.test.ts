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

test("vault: restore by path re-registers the file after deletion", async () => {
  const { vault } = await newVault();
  const source = makeTmpDir("sv-src-");
  const { file, data } = writeFixture(source, "keep.md", 9000, "restore-path");
  const imported = await vault.importFile(file, { path: "docs/keep.md", tags: ["keep"] });
  await vault.remove("docs/keep.md");
  assert.equal(vault.entryByPath("docs/keep.md"), null);
  // Restore by the deleted path: the historical registration is found and the
  // path becomes active again.
  const restoreId = vault.resolveFileIdForRestore("docs/keep.md");
  assert.equal(restoreId, imported.fileId);
  vault.restore(restoreId);
  const entry = vault.entryByPath("docs/keep.md");
  assert.equal(entry?.fileId, imported.fileId);
  assert.deepEqual(entry?.tags, ["keep"]);
  assert.deepEqual(await vault.readPath("docs/keep.md"), data);
  // Restoring into an occupied path must be refused, not silently overwritten.
  const other = writeFixture(source, "other.md", 100, "restore-occupied");
  await vault.importFile(other.file, { path: "docs/other.md" });
  await vault.importFile(other.file, { path: "docs/keep.md", autoRename: false }).then(
    () => assert.fail("expected NAME_CONFLICT"),
    (error: unknown) => assert.equal((error as SvError).code, "NAME_CONFLICT"),
  );
  const otherEntry = vault.entryByPath("docs/other.md")!;
  assert.throws(
    () => vault.restore(otherEntry.fileId, "docs/keep.md"),
    (error: unknown) => error instanceof SvError && error.code === "NAME_CONFLICT",
  );
});

test("maintenance: verify detects a missing object and gc never removes referenced chunks", async () => {
  const { vault } = await newVault();
  const source = makeTmpDir("sv-src-");
  const { file } = writeFixture(source, "obj.bin", 30_000, "maintenance");
  const imported = await vault.importFile(file, { path: "obj.bin" });
  const chunks = vault.repo.versionChunks(imported.versionId);
  const location = vault.repo.chunkState(chunks[0]!.chunk_id, vault.deviceId)!;
  const target = vault.objects.objectPath(location.storage_object_id);
  fs.rmSync(target, { force: true });
  const report = await vault.verify({ deep: true });
  assert.equal(report.ok, false);
  assert.ok(report.issues.some((issue) => issue.kind === "missing_object" && issue.chunkId === chunks[0]!.chunk_id));
  const gc = await vault.gc({ graceMs: 0, dryRun: false });
  assert.equal(gc.removed, 0, "referenced chunks must never be collected");
  // The metadata remains intact even though the object is missing.
  assert.equal(vault.listEntries().length, 1);
  await assert.rejects(() => vault.readFile(imported.fileId), (error: unknown) => error instanceof SvError && ["REMOTE_ONLY", "HASH_MISMATCH"].includes(error.code));
});

test("paths: files and directories cannot share a path, and case variants collide", async () => {
  const { vault } = await newVault();
  const source = makeTmpDir("sv-src-");
  const { file } = writeFixture(source, "file.txt", 100, "dir-collision");
  await vault.mkdir("projects");
  await assert.rejects(() => vault.importFile(file, { path: "projects" }), (error: unknown) => error instanceof SvError && error.code === "NAME_CONFLICT");
  await vault.importFile(file, { path: "projects/a.txt" });
  await assert.rejects(() => vault.mkdir("projects/a.txt"), (error: unknown) => error instanceof SvError && error.code === "NAME_CONFLICT");
  // Case-insensitive uniqueness prevents two entries that Windows would merge.
  await assert.rejects(
    () => vault.importFile(file, { path: "Projects/A.txt" }),
    (error: unknown) => error instanceof SvError && error.code === "NAME_CONFLICT",
  );
  await assert.rejects(
    () => vault.importDirectory(source, { destPath: "projects/a.txt" }),
    (error: unknown) => error instanceof SvError && error.code === "NAME_CONFLICT",
  );
  assert.equal(vault.listEntries().length, 1);
  assert.deepEqual(vault.listDirectory("").directories, ["projects"]);
});

test("search: Chinese substring and multi-term queries work, and the index rebuilds", async () => {
  const { vault } = await newVault();
  const source = makeTmpDir("sv-src-");
  const chinese = path.join(source, "cn.md");
  fs.writeFileSync(chinese, "个人语义数据中枢：本地优先的数据层。SemanticVault 是一个本地优先的项目。");
  await vault.importFile(chinese, { path: "notes/cn.md", tags: ["中文"] });
  assert.equal(vault.search({ text: "语义" }).length, 1, "two-character CJK query");
  assert.equal(vault.search({ text: "本地优先" }).length, 1, "four-character CJK phrase");
  assert.equal(vault.search({ text: "数据 中枢" }).length, 1, "multi-term CJK AND");
  assert.equal(vault.search({ text: "不存在的词" }).length, 0);
  const rebuilt = await vault.rebuildSearchIndex();
  assert.ok(rebuilt.queued >= 1);
  assert.equal(vault.search({ text: "本地优先" }).length, 1, "index rebuild keeps results");
  assert.equal((await vault.verify({ deep: false })).issues.filter((issue) => issue.kind === "index_missing").length, 0);
});

test("paths: a file cannot shadow a directory subtree", async () => {
  const { vault } = await newVault();
  const source = makeTmpDir("sv-src-");
  const { file } = writeFixture(source, "x.bin", 100, "namespace");
  await vault.importFile(file, { path: "a" });
  await assert.rejects(
    () => vault.importFile(file, { path: "a/b.txt" }),
    (error: unknown) => error instanceof SvError && error.code === "NAME_CONFLICT",
  );
  await vault.importFile(file, { path: "docs/readme.md" });
  await assert.rejects(
    () => vault.importFile(file, { path: "docs" }),
    (error: unknown) => error instanceof SvError && error.code === "NAME_CONFLICT",
  );
  await assert.rejects(
    () => vault.mkdir("a/sub"),
    (error: unknown) => error instanceof SvError && error.code === "NAME_CONFLICT",
  );
  await assert.rejects(
    () => vault.rename("docs/readme.md", "a/moved.md"),
    (error: unknown) => error instanceof SvError && error.code === "NAME_CONFLICT",
  );
});

test("paths: rename cannot move a file into its own path", async () => {
  const { vault } = await newVault();
  const source = makeTmpDir("sv-src-");
  const { file } = writeFixture(source, "self.bin", 100, "self-move");
  await vault.importFile(file, { path: "self" });
  await assert.rejects(
    () => vault.rename("self", "self/child"),
    (error: unknown) => error instanceof SvError && error.code === "UNSUPPORTED_OPERATION",
  );
  await assert.rejects(
    () => vault.copy("self", "self/copy"),
    (error: unknown) => error instanceof SvError && error.code === "NAME_CONFLICT",
  );
});

test("directories: root listing contains only direct children", async () => {
  const { vault } = await newVault();
  const source = makeTmpDir("sv-src-");
  const { file } = writeFixture(source, "leaf.txt", 100, "root-listing");
  await vault.importFile(file, { path: "top.txt" });
  await vault.importFile(file, { path: "docs/nested.txt" });
  await vault.mkdir("empty");
  const root = vault.listDirectory("");
  assert.deepEqual(root.directories, ["docs", "empty"]);
  assert.deepEqual(root.files.map((entry) => entry.path), ["top.txt"]);
  const docs = vault.listDirectory("docs");
  assert.deepEqual(docs.files.map((entry) => entry.path), ["docs/nested.txt"]);
  assert.deepEqual(docs.directories, []);
});

test("directories: rename moves the subtree and requires an existing parent", async () => {
  const { vault } = await newVault();
  const source = makeTmpDir("sv-src-");
  const { file } = writeFixture(source, "leaf.txt", 100, "dir-rename");
  await vault.mkdir("docs/sub");
  await vault.importFile(file, { path: "docs/sub/leaf.txt" });
  await assert.rejects(
    () => vault.renameDirectory("docs", "missing-parent/docs"),
    (error: unknown) => error instanceof SvError && error.code === "NOT_FOUND",
  );
  await vault.mkdir("archive");
  const result = await vault.renameDirectory("docs", "archive/docs");
  assert.equal(result.moved, 1);
  assert.equal(vault.entryByPath("docs/sub/leaf.txt"), null);
  assert.equal(vault.entryByPath("archive/docs/sub/leaf.txt")?.fileId !== undefined, true);
  assert.deepEqual(vault.listDirectory("").directories, ["archive"]);
  assert.deepEqual(vault.listDirectory("archive").directories, ["archive/docs"]);
  assert.equal((await vault.verify({ deep: true })).ok, true);
});
