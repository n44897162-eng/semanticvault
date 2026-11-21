#!/usr/bin/env node
// Child process used by crash-consistency tests.  It performs one vault
// operation and may exit abruptly at an injected crash point.

import { Vault } from "../core/vault-api/vault.ts";
import { HttpRelayClient } from "../core/sync-engine/relay-client.ts";
import { SyncEngine } from "../core/sync-engine/engine.ts";

const [mode, dir, passphrase, extra, extra2] = process.argv.slice(2);
if (!mode || !dir || !passphrase) {
  process.stderr.write("usage: crash-child.ts <import|sync|backup> <vaultDir> <passphrase> <extra>\n");
  process.exit(64);
}
const vault = await Vault.open({ dir, passphrase });
try {
  if (mode === "import") {
    if (!extra) throw new Error("missing import source");
    const result = await vault.importFile(extra, { path: extra2 ?? "imported.bin" });
    process.stdout.write(`${JSON.stringify(result)}\n`);
  } else if (mode === "sync") {
    if (!extra) throw new Error("missing relay url");
    const client = new HttpRelayClient({ baseUrl: extra, vaultId: vault.vaultId, deviceId: vault.deviceId, privateKey: vault.device.privateKey });
    const engine = new SyncEngine(vault, client);
    const report = await engine.runOnce();
    process.stdout.write(`${JSON.stringify({ ok: report.ok, uploadedOps: report.uploadedOps, appliedOps: report.appliedOps })}\n`);
  } else if (mode === "backup") {
    if (!extra) throw new Error("missing backup target");
    const report = await vault.backup(extra);
    process.stdout.write(`${JSON.stringify(report)}\n`);
  } else {
    throw new Error(`unknown mode ${mode}`);
  }
} finally {
  await vault.lock();
}
