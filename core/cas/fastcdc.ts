// Content-defined chunking (FastCDC, normalized chunking variant).
//
// The 256-entry gear table is generated from a fixed seed at module load, so
// every implementation (Node, browser, future native port) produces identical
// boundaries for identical bytes.  Parameters are part of the manifest, so a
// future algorithm change is explicit and old versions stay readable.

import type { ChunkerParams } from "../model/manifest.ts";

const GEAR_SEED = 0x53565f6661737463n; // "SV_fastc"

function splitmix64(seed: bigint): () => number {
  let state = seed;
  const MASK = (1n << 64n) - 1n;
  return () => {
    state = (state + 0x9e3779b97f4a7c15n) & MASK;
    let z = state;
    z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & MASK;
    z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & MASK;
    z = z ^ (z >> 31n);
    return Number(z & 0xffffffffn) >>> 0;
  };
}

export const GEAR_TABLE: Uint32Array = (() => {
  const next = splitmix64(GEAR_SEED);
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) table[i] = next();
  return table;
})();

export interface ChunkCutState {
  readonly params: ChunkerParams;
  readonly maskSmall: number;
  readonly maskLarge: number;
}

export function prepareCutState(params: ChunkerParams): ChunkCutState {
  if (params.algorithm !== "fastcdc") throw new Error("unsupported chunker");
  if (!(params.min > 0) || !(params.avg >= 2 * params.min) || !(params.max >= 2 * params.avg)) {
    throw new Error("invalid chunker parameters");
  }
  const avgBits = Math.round(Math.log2(params.avg));
  if (avgBits < 10 || avgBits > 28) throw new Error("chunker average size outside supported range");
  return {
    params,
    maskSmall: (1 << Math.min(avgBits + 2, 30)) - 1,
    maskLarge: (1 << Math.max(avgBits - 2, 8)) - 1,
  };
}

/**
 * Scans for a definite chunk boundary starting at `start`, given `available`
 * buffered bytes.  Returns the chunk length, or 0 when more input is required
 * before the boundary is known.  The "avoid a tiny tail" rule is applied when
 * the window reaches the maximum chunk size; a cut at exactly `available` is
 * allowed and leaves no pending bytes.
 */
export function findBoundary(bytes: Uint8Array, start: number, available: number, state: ChunkCutState): number {
  const { min, max, avg } = state.params;
  if (available < min) return 0;
  const limit = Math.min(available, max);
  let hash = 0;
  for (let i = min; i < limit; i++) {
    hash = ((hash >>> 1) + GEAR_TABLE[bytes[start + i]!]!) >>> 0;
    const mask = i < avg ? state.maskSmall : state.maskLarge;
    if ((hash & mask) === 0) {
      const candidate = i + 1;
      const rest = available - candidate;
      if (rest > 0 && rest < min) return 0; // wait: a smaller tail may still grow
      return candidate;
    }
  }
  if (available >= max) return max;
  return 0;
}

export interface RawChunk {
  readonly ordinal: number;
  readonly offset: number;
  readonly data: Uint8Array;
}

/**
 * Incremental splitter: push arbitrary byte blocks, receive complete chunks.
 * Memory is bounded by `max` plus the current input block.
 */
export class ChunkSplitter {
  private readonly state: ChunkCutState;
  private buffer: Uint8Array;
  private filled = 0;
  private offset = 0;
  private ordinal = 0;
  private readonly minSize: number;
  private readonly maxSize: number;

  constructor(params: ChunkerParams) {
    this.state = prepareCutState(params);
    this.minSize = params.min;
    this.maxSize = params.max;
    this.buffer = new Uint8Array(params.max + (1 << 20));
  }

  private ensure(capacity: number): void {
    if (capacity <= this.buffer.length) return;
    let next = this.buffer.length * 2;
    while (next < capacity) next *= 2;
    const grown = new Uint8Array(next);
    grown.set(this.buffer.subarray(0, this.filled));
    this.buffer = grown;
  }

  push(block: Uint8Array): RawChunk[] {
    if (block.length === 0) return [];
    this.ensure(this.filled + block.length);
    this.buffer.set(block, this.filled);
    this.filled += block.length;
    const out: RawChunk[] = [];
    let pos = 0;
    while (this.filled - pos >= this.minSize) {
      const available = this.filled - pos;
      const cut = findBoundary(this.buffer, pos, available, this.state);
      if (cut === 0) break;
      if (!Number.isSafeInteger(cut) || cut <= 0 || cut > available) throw new Error("invalid chunk cut");
      const data = this.buffer.slice(pos, pos + cut);
      out.push({ ordinal: this.ordinal++, offset: this.offset, data });
      this.offset += cut;
      pos += cut;
    }
    if (pos > 0) {
      this.buffer.copyWithin(0, pos, this.filled);
      this.filled -= pos;
    }
    return out;
  }

  end(): RawChunk[] {
    const out: RawChunk[] = [];
    if (this.filled > 0) {
      if (this.filled > this.maxSize) throw new Error("internal error: buffered tail exceeds max chunk size");
      out.push({ ordinal: this.ordinal++, offset: this.offset, data: this.buffer.slice(0, this.filled) });
      this.offset += this.filled;
      this.filled = 0;
    }
    return out;
  }
}

/** Splits a complete buffer (tests, small files). */
export function chunkBuffer(bytes: Uint8Array, params: ChunkerParams): RawChunk[] {
  const splitter = new ChunkSplitter(params);
  const out = splitter.push(bytes);
  out.push(...splitter.end());
  return out;
}
