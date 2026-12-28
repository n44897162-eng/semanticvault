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
    try {
      fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    } catch {
      // Windows may still hold SQLite WAL handles at process exit; cleanup is best-effort.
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
