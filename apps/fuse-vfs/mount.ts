#!/usr/bin/env node
// Launcher: starts the local Vault service, mounts the Rust FUSE adapter, and
// tears both down on exit.  All vault semantics stay in the service; this file
// only wires the two processes together.
//
//   node apps/fuse-vfs/mount.ts --vault ./vault --mount /mnt/sv [--relay URL]

import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import * as readline from "node:readline";

function arg(name: string): string | undefined {
  const index = process.argv.indexOf(name);
  return index === -1 ? undefined : process.argv[index + 1];
}

const vaultDir = path.resolve(arg("--vault") ?? "");
const mountDir = path.resolve(arg("--mount") ?? "");
if (!arg("--vault") || !arg("--mount")) {
  process.stderr.write("usage: node apps/fuse-vfs/mount.ts --vault <dir> --mount <dir> [--relay URL]\n");
  process.exit(64);
}
if (!fs.existsSync(vaultDir)) {
  process.stderr.write(`vault not found: ${vaultDir}\n`);
  process.exit(66);
}
fs.mkdirSync(mountDir, { recursive: true });
if (fs.readdirSync(mountDir).length > 0) {
  process.stderr.write(`mount point is not empty: ${mountDir}\n`);
  process.exit(65);
}
const repoRoot = path.resolve(import.meta.dirname, "..", "..");
const binary = process.env.SV_FUSE_BIN ?? path.join(repoRoot, "apps/fuse-vfs/target/release/semanticvault-fuse");
if (!fs.existsSync(binary)) {
  process.stderr.write(`fuse adapter not built; run scripts/build-fuse.sh (expected ${binary})\n`);
  process.exit(69);
}

const serviceArgs = [path.join(repoRoot, "apps/vault-service/main.ts"), "--dir", vaultDir];
const relayUrl = arg("--relay");
const serviceEnv: NodeJS.ProcessEnv = { ...process.env };
if (relayUrl) serviceEnv.SV_RELAY_URL = relayUrl;
const service = spawn(process.execPath, serviceArgs, { stdio: ["ignore", "pipe", "inherit"], env: serviceEnv });

let fuse: ChildProcess | null = null;
let shuttingDown = false;

function shutdown(reason: string): void {
  if (shuttingDown) return;
  shuttingDown = true;
  process.stderr.write(`shutting down (${reason})\n`);
  spawnSync("fusermount", ["-u", mountDir], { stdio: "ignore" });
  if (fuse && fuse.exitCode === null) fuse.kill("SIGTERM");
  if (service.exitCode === null) service.kill("SIGTERM");
  setTimeout(() => process.exit(0), 300);
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));

const lines = readline.createInterface({ input: service.stdout! });
let started = false;
lines.on("line", (line) => {
  if (started) return;
  if (!line.startsWith("SERVICE ")) {
    process.stderr.write(`${line}\n`);
    return;
  }
  started = true;
  const info = JSON.parse(line.slice("SERVICE ".length)) as { port: number; token: string };
  const url = `http://127.0.0.1:${info.port}`;
  fuse = spawn(binary, [mountDir], {
    stdio: ["ignore", "inherit", "inherit"],
    env: { ...process.env, SV_SERVICE_URL: url, SV_SERVICE_TOKEN: info.token },
  });
  fuse.once("exit", (code) => {
    process.stderr.write(`fuse adapter exited (code ${code})\n`);
    shutdown("fuse exited");
  });
  // Wait until the kernel lists the mount before announcing readiness.
  const deadline = Date.now() + 20_000;
  const poll = (): void => {
    if (fs.existsSync("/proc/self/mounts") && fs.readFileSync("/proc/self/mounts", "utf8").includes(mountDir)) {
      process.stdout.write(`MOUNTED ${mountDir}\n`);
      process.stdout.write(`service ${url}\n`);
      return;
    }
    if (Date.now() > deadline) {
      process.stderr.write("mount did not appear within 20s\n");
      shutdown("mount timeout");
      return;
    }
    setTimeout(poll, 100);
  };
  poll();
});

service.once("exit", (code) => {
  process.stderr.write(`vault service exited (code ${code})\n`);
  shutdown("service exited");
});
