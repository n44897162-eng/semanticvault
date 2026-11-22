#!/usr/bin/env node
// Entry point: prints one machine-readable line for the adapter, then serves.
//
//   SERVICE {"port":12345,"token":"..."}
//
// The passphrase comes from SV_PASSPHRASE or --passphrase-file; it is never
// printed or logged.

import { VaultService } from "./server.ts";
import * as fsp from "node:fs/promises";

function arg(name: string): string | undefined {
  const index = process.argv.indexOf(name);
  return index === -1 ? undefined : process.argv[index + 1];
}

const dir = arg("--dir");
if (!dir) {
  process.stderr.write("usage: vault-service --dir <vault> [--port 0] [--passphrase-file file]\n");
  process.exit(64);
}
let passphrase = process.env.SV_PASSPHRASE;
const passphraseFile = arg("--passphrase-file");
if (!passphrase && passphraseFile) passphrase = (await fsp.readFile(passphraseFile, "utf8")).trim();
if (!passphrase) {
  process.stderr.write("no passphrase: set SV_PASSPHRASE or --passphrase-file\n");
  process.exit(65);
}

const relayUrl = arg("--relay") ?? process.env.SV_RELAY_URL;
const service = await VaultService.open({
  vaultDir: dir,
  passphrase,
  port: Number(arg("--port") ?? "0"),
  ...(relayUrl ? { relayUrl } : {}),
});
await service.listen();
process.stdout.write(`SERVICE ${JSON.stringify({ port: Number(new URL(service.url).port), token: service.token })}\n`);

const shutdown = async (): Promise<void> => {
  await service.close();
  process.exit(0);
};
process.on("SIGINT", () => void shutdown());
process.on("SIGTERM", () => void shutdown());
