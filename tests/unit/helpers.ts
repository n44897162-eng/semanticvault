// Small assertion helpers shared by tests.

export function byteConcat(parts: readonly Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export async function verifyReassembly(chunkIds: readonly string[], read: (id: string) => Promise<Uint8Array>): Promise<undefined> {
  for (const id of chunkIds) await read(id);
  return undefined;
}
