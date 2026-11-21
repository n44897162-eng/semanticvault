// Canonical JSON encoding for SemanticVault.
//
// Every hash, signature and content identity in the vault is computed over this
// encoding.  The rules are deliberately boring and strict (see
// docs/protocol/format.md, ADR-0003):
//
//   * object keys sorted ascending by UTF-16 code unit,
//   * no insignificant whitespace,
//   * numbers must be safe integers (no floats, NaN, Infinity, -0),
//   * strings are accepted only if they are well-formed Unicode
//     (no lone surrogates) and are emitted by JSON.stringify escaping,
//   * arrays keep their order, null/true/false are lowercase,
//   * duplicate object keys and non-JSON values are rejected.
//
// Decoding is *not* part of this module: all untrusted input must additionally
// pass a schema validator (see core/model/manifest.ts and core/crdt/ops.ts).

export type Json = null | boolean | number | string | readonly Json[] | { readonly [key: string]: Json };

export class CanonicalJsonError extends Error {
  override name = "CanonicalJsonError";
}

function isWellFormedUnicode(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = s.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return false;
    }
  }
  return true;
}

function encodeValue(value: unknown, path: string, seen: Set<object>): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "number": {
      if (!Number.isFinite(value)) throw new CanonicalJsonError(`${path}: non-finite number`);
      if (!Number.isSafeInteger(value)) throw new CanonicalJsonError(`${path}: only safe integers are allowed`);
      if (Object.is(value, -0)) return "0";
      if (value < 0) {
        // String(-0) already handled; avoid "-0" leaking through.
        return String(value);
      }
      return String(value);
    }
    case "string": {
      if (!isWellFormedUnicode(value)) throw new CanonicalJsonError(`${path}: lone surrogate in string`);
      return JSON.stringify(value);
    }
    case "object": {
      if (seen.has(value as object)) throw new CanonicalJsonError(`${path}: cyclic value`);
      seen.add(value as object);
      let out: string;
      if (Array.isArray(value)) {
        const parts: string[] = [];
        for (let i = 0; i < value.length; i++) {
          const item = (value as readonly unknown[])[i];
          if (item === undefined) throw new CanonicalJsonError(`${path}[${i}]: undefined array element`);
          parts.push(encodeValue(item, `${path}[${i}]`, seen));
        }
        out = `[${parts.join(",")}]`;
      } else {
        const proto = Object.getPrototypeOf(value);
        if (proto !== Object.prototype && proto !== null) {
          throw new CanonicalJsonError(`${path}: only plain objects are allowed`);
        }
        const keys = Object.keys(value as Record<string, unknown>).sort();
        const parts: string[] = [];
        for (const key of keys) {
          if (!isWellFormedUnicode(key)) throw new CanonicalJsonError(`${path}: lone surrogate in key`);
          const item = (value as Record<string, unknown>)[key];
          if (item === undefined) throw new CanonicalJsonError(`${path}.${key}: undefined value`);
          parts.push(`${JSON.stringify(key)}:${encodeValue(item, `${path}.${key}`, seen)}`);
        }
        out = `{${parts.join(",")}}`;
      }
      seen.delete(value as object);
      return out;
    }
    default:
      throw new CanonicalJsonError(`${path}: unsupported JSON value type ${typeof value}`);
  }
}

/** Encode a JSON value into the canonical byte representation. */
export function canonicalJson(value: unknown): string {
  return encodeValue(value, "$", new Set());
}

const textEncoder = new TextEncoder();
export function canonicalBytes(value: unknown): Uint8Array {
  return textEncoder.encode(canonicalJson(value));
}

/** Asserts that a value survives a canonical round-trip (used by untrusted parsers). */
export function isCanonicalizable(value: unknown): boolean {
  try {
    canonicalJson(value);
    return true;
  } catch {
    return false;
  }
}
