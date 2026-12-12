// Temporary directories for tests, removed on exit.

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

const created = new Set<string>();

export function makeTmpDir(prefix = "sv-test-"): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  created.add(dir);
  return dir;
}

export function cleanupTmpDirs(): void {
  for (const dir of created) {
    // Best effort: on Windows a handle held by the test process (or by an
    // indexer/antivirus scanning the fresh directory) can still be open when the
    // `exit` handler runs, and rmSync then throws EPERM. Cleanup must never turn
    // a passing run into a non-zero exit status; a leftover temp dir is not worth
    // failing over.
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        fs.rmSync(dir, { recursive: true, force: true });
        break;
      } catch (err) {
        if (attempt === 2) {
          process.emitWarning(
            `could not remove temp dir ${dir}: ${(err as Error).message}`,
            "SemanticVaultTestkitWarning",
          );
        }
      }
    }
  }
  created.clear();
}

process.on("exit", cleanupTmpDirs);

export function writeRandomFile(dir: string, name: string, bytes: number, rng?: { bytes(n: number): Uint8Array }): string {
  const full = path.join(dir, name);
  const data = rng ? rng.bytes(bytes) : Buffer.alloc(bytes, 0x5a);
  fs.writeFileSync(full, data);
  return full;
}
