import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { Vault } from "../../core/vault-api/vault.ts";
import { VaultService } from "../../apps/vault-service/server.ts";
import { makeTmpDir } from "../../packages/testkit/tmp.ts";

const PASSPHRASE = "regression-apps-passphrase";
const TEST_KDF = { m_cost_kib: 8 * 1024, t_cost: 1, p_cost: 1 };
const TEST_CHUNKER = { algorithm: "fastcdc" as const, min: 1024, avg: 4096, max: 16384 };

const CLI_PATH = fileURLToPath(new URL("../../apps/cli/main.ts", import.meta.url));
const REPO_ROOT = path.resolve(path.dirname(CLI_PATH), "../..");

test("regression F-005: the CLI entry guard runs on Windows", () => {
  const output = execFileSync(process.execPath, [CLI_PATH, "--help"], { encoding: "utf8", cwd: REPO_ROOT });
  assert.match(output, /SemanticVault CLI \(sv\)/u);
});

test("regression F-013/F-037: sv rm deletes a file and passphrase files keep significant whitespace", async () => {
  const vaultDir = makeTmpDir("sv-f013-");
  const passphrase = "passphrase with trailing space ";
  const vault = await Vault.create({ dir: vaultDir, passphrase, deviceName: "cli", kdf: TEST_KDF, chunker: TEST_CHUNKER });
  const src = makeTmpDir("sv-f013-src-");
  fs.writeFileSync(path.join(src, "note.txt"), "cli rm content");
  await vault.importFile(path.join(src, "note.txt"), { path: "docs/note.txt" });
  await vault.lock();
  const passFile = path.join(makeTmpDir("sv-f013-pass-"), "pass.txt");
  fs.writeFileSync(passFile, `${passphrase}\n`);
  const rmOutput = execFileSync(
    process.execPath,
    [CLI_PATH, "rm", vaultDir, "docs/note.txt", "--passphrase-file", passFile],
    { encoding: "utf8", cwd: REPO_ROOT },
  );
  assert.match(rmOutput, /deleted docs\/note\.txt/u);
  const statusOutput = execFileSync(
    process.execPath,
    [CLI_PATH, "status", vaultDir, "--passphrase-file", passFile, "--json"],
    { encoding: "utf8", cwd: REPO_ROOT },
  );
  const status = JSON.parse(statusOutput) as { vaultId: string };
  assert.equal(status.vaultId, vault.vaultId);
  const reopened = await Vault.open({ dir: vaultDir, passphrase });
  try {
    assert.equal(reopened.entryByPath("docs/note.txt"), null);
    assert.equal(reopened.listEntries({ includeDeleted: true }).length, 1);
  } finally {
    await reopened.lock();
  }
});

test("regression F-024/F-002: vault service truncate is bounded and path checks escape LIKE wildcards", async () => {
  const dir = makeTmpDir("sv-f024-");
  const vault = await Vault.create({ dir, passphrase: PASSPHRASE, deviceName: "svc", kdf: TEST_KDF, chunker: TEST_CHUNKER });
  await vault.lock();
  const service = await VaultService.open({ vaultDir: dir, passphrase: PASSPHRASE });
  await service.listen();
  const headers = { "x-sv-service-token": service.token, "content-type": "application/json" };
  const rpc = async (op: string, args: Record<string, unknown> = {}): Promise<Record<string, unknown>> => {
    const response = await fetch(`${service.url}/rpc`, { method: "POST", headers, body: JSON.stringify({ op, args }) });
    const json = (await response.json()) as { error?: { code: string; message: string } } & Record<string, unknown>;
    if (!response.ok) throw Object.assign(new Error(`${op}: ${json.error?.message}`), { code: json.error?.code });
    return json;
  };
  try {
    await rpc("truncate", { path: "/big.bin", size: 1024 * 1024 });
    const stat = await rpc("stat", { path: "/big.bin" });
    assert.equal(stat.size, 1024 * 1024);
    await assert.rejects(
      () => rpc("truncate", { path: "/big.bin", size: 64 * 1024 * 1024 * 1024 + 1 }),
      (error: unknown) => (error as { code?: string }).code === "UNSUPPORTED_OPERATION",
    );
    await rpc("mkdir", { path: "/axb" });
    const opened = await rpc("open_write", { path: "/axb/f.txt", truncate: true });
    const writeResponse = await fetch(`${service.url}/write?handle=${String(opened.handle)}&offset=0`, {
      method: "POST",
      headers: { "x-sv-service-token": service.token },
      body: "content",
    });
    assert.equal(writeResponse.status, 200);
    await rpc("commit", { handle: opened.handle });
    await assert.rejects(
      () => rpc("stat", { path: "/a_b" }),
      (error: unknown) => (error as { code?: string }).code === "NOT_FOUND",
    );
    const created = await rpc("open_write", { path: "/a_b", truncate: true });
    await rpc("abort", { handle: created.handle });
  } finally {
    await service.close();
  }
});
