import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { Vault } from "../../core/vault-api/vault.ts";
import { makeTmpDir } from "../../packages/testkit/tmp.ts";
import { Rng } from "../../packages/testkit/rng.ts";

const PASSPHRASE = "crash-test-passphrase";
const TEST_KDF = { m_cost_kib: 8 * 1024, t_cost: 1, p_cost: 1 };
const TEST_CHUNKER = { algorithm: "fastcdc" as const, min: 1024, avg: 4096, max: 16384 };
const CHILD = path.resolve("scripts/crash-child.ts");

async function createVault(): Promise<{ dir: string; payload: Uint8Array; source: string }> {
  const dir = makeTmpDir("sv-crash-");
  const vault = await Vault.create({ dir, passphrase: PASSPHRASE, deviceName: "crash", kdf: TEST_KDF, chunker: TEST_CHUNKER });
  await vault.lock();
  const payload = new Rng(`crash-${dir}`).bytes(150_000);
  const source = path.join(makeTmpDir("sv-crash-src-"), "payload.bin");
  fs.writeFileSync(source, payload);
  return { dir, payload, source };
}

function runChild(args: string[], env: Record<string, string>): { status: number | null; signal: NodeJS.Signals | null } {
  const result = spawnSync(process.execPath, [CHILD, ...args], { env: { ...process.env, ...env }, encoding: "utf8" });
  return { status: result.status, signal: result.signal };
}

async function assertConsistent(dir: string, expectedPayload: Uint8Array | null): Promise<void> {
  const vault = await Vault.open({ dir, passphrase: PASSPHRASE });
  try {
    const report = await vault.verify({ deep: true, withMac: true });
    assert.equal(report.ok, true, JSON.stringify(report.issues));
    const entries = vault.listEntries({ includeDeleted: true });
    assert.ok(entries.length <= 1);
    if (entries.length === 1) {
      assert.deepEqual(await vault.readFile(entries[0]!.fileId), expectedPayload);
      assert.equal(entries[0]!.status, "local");
    }
    const pending = vault.repo.countPending();
    assert.equal(pending, 0);
    const unuploaded = vault.repo.unuploadedOps(10).length;
    assert.ok(unuploaded >= 0);
  } finally {
    await vault.lock();
  }
}

const CRASH_POINTS = [
  "object.temp-written",
  "object.verified",
  "object.published",
  "db.before-commit",
  "db.after-commit",
  "import.after-create",
];

test("crash consistency: every injected crash point recovers to a valid state", async () => {
  const outcomes: string[] = [];
  for (const point of CRASH_POINTS) {
    for (let index = 0; index < 2; index++) {
      const { dir, payload, source } = await createVault();
      const result = runChild(["import", dir, PASSPHRASE, source, "payload.bin"], {
        SV_CRASH_AT: point,
        SV_CRASH_INDEX: String(index),
      });
      outcomes.push(`${point}#${index}:exit=${result.status ?? result.signal}`);
      // A crash may happen before the metadata commit; in that case the vault is
      // empty and the source can be imported again, which is the safe outcome.
      try {
        await assertConsistent(dir, payload);
      } catch (error) {
        throw new Error(`crash point ${point}#${index} (exit ${result.status ?? result.signal}) left an inconsistent vault: ${(error as Error).message}`);
      }
      const vault = await Vault.open({ dir, passphrase: PASSPHRASE });
      try {
        const entries = vault.listEntries({ includeDeleted: true });
        if (entries.length === 0) {
          const imported = await vault.importFile(source, { path: "payload.bin" });
          assert.equal(imported.size, payload.length);
          assert.deepEqual(await vault.readPath("payload.bin"), payload);
        }
        assert.ok((await vault.verify({ deep: true })).ok);
      } finally {
        await vault.lock();
      }
    }
  }
  assert.ok(outcomes.length === CRASH_POINTS.length * 2);
});

test("crash consistency: SIGKILL during repeated imports never corrupts committed data", async () => {
  const dir = makeTmpDir("sv-kill-");
  const vault = await Vault.create({ dir, passphrase: PASSPHRASE, deviceName: "kill", kdf: TEST_KDF, chunker: TEST_CHUNKER });
  const source = path.join(makeTmpDir("sv-kill-src-"), "data.bin");
  fs.writeFileSync(source, new Rng("kill-data").bytes(200_000));
  await vault.lock();

  for (let attempt = 0; attempt < 3; attempt++) {
    const child = spawn(process.execPath, [CHILD, "import", dir, PASSPHRASE, source, `attempt-${attempt}.bin`], {
      env: { ...process.env },
      stdio: "ignore",
    });
    await new Promise((resolve) => setTimeout(resolve, 120 + attempt * 80));
    child.kill("SIGKILL");
    await new Promise<void>((resolve) => child.once("exit", () => resolve()));
    const reopened = await Vault.open({ dir, passphrase: PASSPHRASE });
    try {
      const report = await reopened.verify({ deep: true });
      assert.equal(report.ok, true, JSON.stringify(report.issues));
      for (const entry of reopened.listEntries({ includeDeleted: true })) {
        const bytes = await reopened.readFile(entry.fileId);
        assert.equal(bytes.length, 200_000);
      }
    } finally {
      await reopened.lock();
    }
  }
  const finalVault = await Vault.open({ dir, passphrase: PASSPHRASE });
  try {
    assert.ok((await finalVault.verify({ deep: true })).ok);
  } finally {
    await finalVault.lock();
  }
});

test("disk full: writes fail cleanly and never damage existing data", async () => {
  const { dir, payload, source } = await createVault();
  const vault = await Vault.open({ dir, passphrase: PASSPHRASE });
  try {
    await vault.importFile(source, { path: "first.bin" });
  } finally {
    await vault.lock();
  }
  // Fail the second object write of a genuinely new payload (the first payload is
  // already deduplicated, so importing it again would not write anything).
  const failingSource = path.join(makeTmpDir("sv-disk-src-"), "failing.bin");
  fs.writeFileSync(failingSource, new Rng("disk-full-failing").bytes(payload.length));
  const result = runChild(["import", dir, PASSPHRASE, failingSource, "second.bin"], { SV_FAIL_WRITE_AFTER: "1" });
  assert.notEqual(result.status, 0);
  const reopened = await Vault.open({ dir, passphrase: PASSPHRASE });
  try {
    const report = await reopened.verify({ deep: true });
    assert.equal(report.ok, true, JSON.stringify(report.issues));
    assert.equal(reopened.listEntries({ includeDeleted: true }).length, 1);
    assert.deepEqual(await reopened.readPath("first.bin"), payload);
    const second = path.join(makeTmpDir("sv-disk-src-"), "second.bin");
    fs.writeFileSync(second, new Rng("disk-full-second").bytes(payload.length));
    const retry = await reopened.importFile(second, { path: "second.bin" });
    assert.equal(retry.size, payload.length);
    assert.ok((await reopened.verify({ deep: true })).ok);
  } finally {
    await reopened.lock();
  }
});
