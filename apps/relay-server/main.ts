// Relay entry point.  Usage:
//   node apps/relay-server/main.ts --port 8787 --data ./relay-data --web ./dist/web
//
// The relay is self-hosted: there is no hosted default, no telemetry and no
// outbound network access.

import { RelayServer } from "./http.ts";
import * as fs from "node:fs";

interface RelayArgs {
  port: number;
  host: string;
  dataDir: string;
  webRoot?: string;
  quiet: boolean;
  tlsCert?: string;
  tlsKey?: string;
}

function parseArgs(argv: readonly string[]): RelayArgs {
  const args: RelayArgs = { port: 8787, host: "127.0.0.1", dataDir: "./relay-data", quiet: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    const next = (): string => {
      const value = argv[++i];
      if (value === undefined) throw new Error(`missing value for ${arg}`);
      return value;
    };
    switch (arg) {
      case "--port": args.port = Number(next()); break;
      case "--host": args.host = next(); break;
      case "--data": args.dataDir = next(); break;
      case "--web": args.webRoot = next(); break;
      case "--tls-cert": args.tlsCert = next(); break;
      case "--tls-key": args.tlsKey = next(); break;
      case "--quiet": args.quiet = true; break;
      case "--help":
        process.stdout.write("semanticvault relay: --port <n> --host <addr> --data <dir> --web <dir> [--quiet]\n");
        process.exit(0);
      // eslint-disable-next-line no-fallthrough
      default: throw new Error(`unknown argument ${arg}`);
    }
  }
  if (!Number.isSafeInteger(args.port) || args.port < 1 || args.port > 65535) throw new Error("invalid port");
  if (args.webRoot !== undefined) args.webRoot = args.webRoot;
  return args;
}

const args = parseArgs(process.argv.slice(2));
if ((args.tlsCert === undefined) !== (args.tlsKey === undefined)) throw new Error("--tls-cert and --tls-key must be provided together");
const server = new RelayServer({
  port: args.port,
  host: args.host,
  dataDir: args.dataDir,
  ...(args.webRoot ? { webRoot: args.webRoot } : {}),
  quiet: args.quiet,
  ...(args.tlsCert && args.tlsKey
    ? { tls: { cert: fs.readFileSync(args.tlsCert, "utf8"), key: fs.readFileSync(args.tlsKey, "utf8") } }
    : {}),
});

await server.listen();
process.stdout.write(`semanticvault relay listening on ${server.url}\n`);

const shutdown = async (): Promise<void> => {
  await server.close();
  process.exit(0);
};
process.on("SIGINT", () => void shutdown());
process.on("SIGTERM", () => void shutdown());
