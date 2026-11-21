// Fault injection for crash-consistency and disk-full tests.
//
// This is deliberately tiny and inert unless an environment variable is set,
// so the production path pays only one undefined comparison per call.
//
//   SV_CRASH_AT=<point>      kill the process at the Nth occurrence of <point>
//   SV_CRASH_INDEX=<n>       occurrence index (default 0)
//   SV_FAIL_WRITE_AFTER=<n>  fail the (n+1)-th object write with ENOSPC

let writeCount = 0;

export function crashPoint(point: string): void {
  const target = process.env.SV_CRASH_AT;
  if (!target || target !== point) return;
  const wanted = Number(process.env.SV_CRASH_INDEX ?? "0");
  const seen = (occurrences.get(point) ?? 0) + 1;
  occurrences.set(point, seen);
  if (Number.isFinite(wanted) && seen - 1 === wanted) {
    // SIGKILL-style exit: no cleanup, no flush, no transaction commit.
    process.exit(137);
  }
}

const occurrences = new Map<string, number>();

export function maybeFailWrite(): void {
  const after = process.env.SV_FAIL_WRITE_AFTER;
  if (!after) return;
  const limit = Number(after);
  if (!Number.isFinite(limit)) return;
  writeCount++;
  if (writeCount > limit) {
    const error = new Error("ENOSPC: no space left on device (injected)") as NodeJS.ErrnoException;
    error.code = "ENOSPC";
    throw error;
  }
}

export function resetFaultCounters(): void {
  occurrences.clear();
  writeCount = 0;
}

export function injectedWriteCount(): number {
  return writeCount;
}
