// Hybrid Logical Clock (task book §4.3/§4.4).  Wall time gives human ordering;
// the counter and device id give a total order that survives clock rollback and
// equal timestamps.  The encoded form is zero-padded so lexicographic order
// equals logical order in SQLite.

import { isDeviceId } from "../protocol/ids-shim.ts";

export interface Hlc {
  readonly wall: number;
  readonly counter: number;
  readonly device: string;
}

export const MAX_COUNTER = 999_999;

export function hlcNow(previous: Hlc | null, device: string, physicalNow = Date.now()): Hlc {
  if (!isDeviceId(device)) throw new Error("invalid device id for HLC");
  if (!Number.isSafeInteger(physicalNow) || physicalNow < 0) throw new Error("invalid physical time");
  if (previous) {
    if (physicalNow > previous.wall) return { wall: physicalNow, counter: 0, device };
    const counter = previous.counter + 1;
    if (counter > MAX_COUNTER) return { wall: previous.wall + 1, counter: 0, device };
    return { wall: previous.wall, counter, device };
  }
  return { wall: physicalNow, counter: 0, device };
}

/** Merges a received timestamp; call and persist before applying the remote op. */
export function hlcReceive(local: Hlc | null, remote: Hlc, device: string, physicalNow = Date.now()): Hlc {
  const wall = Math.max(physicalNow, local?.wall ?? 0, remote.wall);
  let counter: number;
  if (wall === local?.wall && wall === remote.wall) counter = Math.max(local.counter, remote.counter) + 1;
  else if (wall === local?.wall) counter = local.counter + 1;
  else if (wall === remote.wall) counter = remote.counter + 1;
  else counter = 0;
  if (counter > MAX_COUNTER) return { wall: wall + 1, counter: 0, device };
  return { wall, counter, device };
}

export function encodeHlc(hlc: Hlc): string {
  const wall = hlc.wall.toString().padStart(15, "0");
  const counter = hlc.counter.toString().padStart(9, "0");
  const device = hlc.device;
  if (!/^dev_[0-9a-f]{32}$/.test(device)) throw new Error("invalid HLC device");
  return `${wall}.${counter}.${device}`;
}

export function decodeHlc(text: string): Hlc {
  const m = /^([0-9]{15})\.([0-9]{9})\.(dev_[0-9a-f]{32})$/u.exec(text);
  if (!m) throw new Error("invalid encoded HLC");
  return { wall: Number(m[1]), counter: Number(m[2]), device: m[3]! };
}

export function compareHlc(a: Hlc, b: Hlc): number {
  if (a.wall !== b.wall) return a.wall < b.wall ? -1 : 1;
  if (a.counter !== b.counter) return a.counter < b.counter ? -1 : 1;
  if (a.device === b.device) return 0;
  return a.device < b.device ? -1 : 1;
}

export function maxHlc(a: Hlc | null, b: Hlc | null): Hlc | null {
  if (!a) return b;
  if (!b) return a;
  return compareHlc(a, b) >= 0 ? a : b;
}
