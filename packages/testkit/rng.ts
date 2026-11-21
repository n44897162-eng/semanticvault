// Deterministic PRNG for property tests and reproducible failure seeds.
// Algorithm: splitmix64 output munged into 32-bit words (xoshiro-like stream).
// Every randomized test logs its seed so a failure can be replayed exactly.

import { blake3 } from "@noble/hashes/blake3.js";

function seedToBigInt(seed: string | bigint | number): bigint {
  if (typeof seed === "bigint") return seed;
  if (typeof seed === "number") return BigInt(Math.floor(Math.abs(seed)));
  const hex = /^0x[0-9a-f]+$/iu.test(seed) ? seed : null;
  if (hex) return BigInt(hex);
  const digest = blake3(new TextEncoder().encode(seed), { dkLen: 8 });
  let value = 0n;
  for (const byte of digest) value = (value << 8n) | BigInt(byte);
  return value;
}

export class Rng {
  private state: bigint;
  constructor(seed: string | bigint | number) {
    this.state = seedToBigInt(seed) & ((1n << 64n) - 1n);
    if (this.state === 0n) this.state = 0x9e3779b97f4a7c15n;
  }
  nextU64(): bigint {
    const MASK = (1n << 64n) - 1n;
    this.state = (this.state + 0x9e3779b97f4a7c15n) & MASK;
    let z = this.state;
    z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & MASK;
    z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & MASK;
    return z ^ (z >> 31n);
  }
  nextU32(): number {
    return Number(this.nextU64() & 0xffffffffn) >>> 0;
  }
  /** Uniform float in [0, 1). */
  next(): number {
    return this.nextU32() / 0x1_0000_0000;
  }
  int(minInclusive: number, maxInclusive: number): number {
    if (!(maxInclusive >= minInclusive)) throw new Error("invalid range");
    const span = maxInclusive - minInclusive + 1;
    return minInclusive + Math.floor(this.next() * span);
  }
  bool(probability = 0.5): boolean {
    return this.next() < probability;
  }
  pick<T>(items: readonly T[]): T {
    if (items.length === 0) throw new Error("cannot pick from an empty array");
    return items[this.int(0, items.length - 1)]!;
  }
  bytes(length: number): Uint8Array {
    const out = new Uint8Array(length);
    for (let i = 0; i < length; i++) out[i] = this.nextU32() & 0xff;
    return out;
  }
  shuffle<T>(items: readonly T[]): T[] {
    const copy = [...items];
    for (let i = copy.length - 1; i > 0; i--) {
      const j = this.int(0, i);
      const tmp = copy[i]!;
      copy[i] = copy[j]!;
      copy[j] = tmp;
    }
    return copy;
  }
}

export function randomSeed(): string {
  return `${Date.now().toString(16)}-${Math.floor(Math.random() * 0xffffffff).toString(16)}`;
}
