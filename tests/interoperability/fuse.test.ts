import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { Vault } from "../../core/vault-api/vault.ts";
import { makeTmpDir } from "../../packages/testkit/tmp.ts";
import { Rng } from "../../packages/testkit/rng.ts";

const PASSPHRASE = "fuse-test-passphrase";
const TEST_KDF = { m_cost_kib: 8 * 1024, t_cost: 1, p_cost: 1 };
const TEST_CHUNKER = { algorithm: "fastcdc" as const, min: 1024, avg: 4096, max: 16384 };
const BINARY = path.resolve("apps/fuse-vfs/target/release/semanticvault-fuse");
const LAUNCHER = path.resolve("apps/fuse-vfs/mount.ts");

/* The launcher mounts with allow_other, which fusermount3 refuses unless
   /etc/fuse.conf grants it. Check that prerequisite too, otherwise the test
   fails with an environment error that looks like a product defect. */
function userAllowOther(): boolean {
  try {
    return fs.readFileSync("/etc/fuse.conf", "utf8").split("\n").some((line) => line.trim() === "user_allow_other");
  } catch {
    return false;
  }
}

const available =
  process.platform === "linux" &&
  fs.existsSync("/dev/fuse") &&
  fs.existsSync(BINARY) &&
  fs.existsSync("/usr/bin/fusermount") &&
  userAllowOther();

async function waitFor<T>(fn: () => T | null | undefined | false, timeoutMs = 4000, label = "condition"): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  let last: unknown;
  while (Date.now() < deadline) {
    try {
      const value = fn();
      if (value) return value as T;
    } catch (error) {
      last = error;
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`timeout waiting for ${label}${last ? `: ${String(last)}` : ""}`);
}

function sh(command: string): string {
  return execFileSync("bash", ["-c", command], { encoding: "utf8" }).trim();
}

async function waitMounted(child: ReturnType<typeof spawn>, dir: string): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    /* The launcher announces readiness on stdout but writes every diagnosis
       (service died, mount did not appear, bad arguments) to stderr. Collecting
       only stdout made a real failure read "launcher exited early (0); log:" with
       nothing after the colon, which is a 20-minute CI round trip to diagnose.
       Merge both streams into the log, and let stderr explain a non-zero exit. */
    let log = "";
    let stderr = "";
    const detail = () => (stderr.trim() ? `${log.slice(-800)}\n--- stderr ---\n${stderr.slice(-800)}` : log.slice(-800));
    const timer = setTimeout(() => reject(new Error(`mount timeout; log: ${detail()}`)), 30_000);
    const onOut = (chunk: Buffer) => {
      log += chunk.toString();
      if (log.includes(`MOUNTED ${dir}`)) {
        clearTimeout(timer);
        resolve();
      }
    };
    child.stdout?.on("data", onOut);
    child.stderr?.on("data", (chunk: Buffer) => { stderr += chunk.toString(); });
    child.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`launcher exited early (${code}); log: ${detail()}`));
    });
  });
}

test("fuse: real mount supports editor-style open/write/save/rename/delete", { skip: !available ? "FUSE or adapter binary unavailable (run scripts/build-fuse.sh)" : false }, async () => {
  const root = makeTmpDir("sv-fuse-");
  const vaultDir = path.join(root, "vault");
  const mountDir = path.join(root, "mnt");
  fs.mkdirSync(mountDir, { recursive: true });
  const setup = await Vault.create({ dir: vaultDir, passphrase: PASSPHRASE, deviceName: "fuse", kdf: TEST_KDF, chunker: TEST_CHUNKER });
  await setup.lock();
  const launcher = spawn(process.execPath, [LAUNCHER, "--vault", vaultDir, "--mount", mountDir], {
    env: { ...process.env, SV_PASSPHRASE: PASSPHRASE },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stderr = "";
  launcher.stderr?.on("data", (chunk: Buffer) => { stderr += chunk.toString(); });
  const vault = await Vault.open({ dir: vaultDir, passphrase: PASSPHRASE });
  try {
    await waitMounted(launcher, mountDir);
    const m = mountDir;

    // create + read + append
    sh(`echo "hello fuse" > '${m}/hello.txt'`);
    assert.equal(fs.readFileSync(`${m}/hello.txt`, "utf8"), "hello fuse\n");
    fs.appendFileSync(`${m}/hello.txt`, "second\n");
    assert.equal(fs.readFileSync(`${m}/hello.txt`, "utf8"), "hello fuse\nsecond\n");

    // directories, nested files, rename
    fs.mkdirSync(`${m}/docs`);
    fs.mkdirSync(`${m}/docs/sub`);
    fs.writeFileSync(`${m}/docs/sub/n.txt`, "nested\n");
    fs.renameSync(`${m}/hello.txt`, `${m}/docs/moved.txt`);
    await waitFor(() => { try { return fs.readFileSync(`${m}/docs/moved.txt`, "utf8") === "hello fuse\nsecond\n"; } catch { return false; } }, 5000, "renamed file visible");

    // editor-style atomic replace: write temp, rename over target
    fs.writeFileSync(`${m}/docs/save.txt`, "v1\n");
    const before = await waitFor(() => vault.entryByPath("docs/save.txt"), 5000, "docs/save.txt indexed");
    const beforeId = before.fileId;
    fs.writeFileSync(`${m}/docs/save.txt.tmp`, "v2\n");
    fs.renameSync(`${m}/docs/save.txt.tmp`, `${m}/docs/save.txt`);
    await new Promise((resolve) => setTimeout(resolve, 1100));
    await waitFor(() => fs.readFileSync(`${m}/docs/save.txt`, "utf8") === "v2\n", 5000, "atomic replace content");
    const after = await waitFor(() => {
      const entry = vault.entryByPath("docs/save.txt");
      return entry && vault.versions(entry.fileId).length >= 2 ? entry : null;
    }, 5000, "new version of docs/save.txt");
    assert.equal(after.fileId, beforeId, "atomic replace keeps the target FileId");
    assert.equal(vault.versions(beforeId).length, 2, "atomic replace becomes a new version");

    // large file round-trip and truncate
    const big = new Rng("fuse-big").bytes(1_500_000);
    fs.writeFileSync(`${root}/big.src`, big);
    assert.ok(fs.existsSync(`${root}/big.src`));
    sh(`cp '${root}/big.src' '${m}/big.bin'`);
    assert.equal(sh(`sha256sum '${root}/big.src' '${m}/big.bin' | awk '{print $1}' | sort -u | wc -l`), "1");
    fs.truncateSync(`${m}/big.bin`, 100);
    assert.equal(fs.statSync(`${m}/big.bin`).size, 100);

    // copy, unlink, rmdir
    sh(`cp '${m}/docs/save.txt' '${m}/docs/copy.txt'`);
    fs.unlinkSync(`${m}/docs/copy.txt`);
    fs.unlinkSync(`${m}/docs/sub/n.txt`);
    fs.rmdirSync(`${m}/docs/sub`);
    assert.throws(() => fs.statSync(`${m}/docs/copy.txt`));

    // directory rename moves the whole subtree
    fs.mkdirSync(`${m}/dir/sub`, { recursive: true });
    fs.writeFileSync(`${m}/dir/sub/x.txt`, "x\n");
    fs.renameSync(`${m}/dir`, `${m}/archive`);
    await waitFor(() => {
      try { return fs.readFileSync(`${m}/archive/sub/x.txt`, "utf8") === "x\n"; } catch { return false; }
    }, 5000, "directory rename visible");

    // listing shows the virtual tree
    assert.deepEqual(fs.readdirSync(m).sort(), ["archive", "big.bin", "docs"]);
    assert.deepEqual(fs.readdirSync(`${m}/docs`).sort(), ["moved.txt", "save.txt"]);

    // unmount and verify the vault independently of the adapter
    sh(`fusermount -u '${m}'`);
    await new Promise<void>((resolve) => launcher.once("exit", () => resolve()));
    assert.equal(fs.existsSync(`${m}/hello.txt`), false, "mount point is empty again");
  } finally {
    execFileSync("bash", ["-c", `fusermount -u '${mountDir}' 2>/dev/null || true`]);
    if (launcher.exitCode === null) launcher.kill("SIGTERM");
    await new Promise((resolve) => setTimeout(resolve, 300));
  }
  try {
    // The vault connection is still valid after the mount is gone.
    const report = await vault.verify({ deep: true });
    assert.equal(report.ok, true, `${JSON.stringify(report.issues)}\nlauncher stderr: ${stderr.slice(-500)}`);
    assert.equal(new TextDecoder().decode(await vault.readPath("docs/save.txt")), "v2\n");
    assert.equal(new TextDecoder().decode(await vault.readPath("docs/moved.txt")), "hello fuse\nsecond\n");
    assert.equal((await vault.readPath("big.bin")).length, 100);
  } finally {
    await vault.lock();
  }
});
