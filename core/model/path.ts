// Vault path rules.  The same rules apply on every platform: the vault must be
// portable, so a path that a Windows client cannot represent is rejected
// everywhere instead of silently diverging (capability matrix in
// docs/protocol/capability-matrix.md).
//
// Rejected (UNSUPPORTED_OPERATION, with a machine-readable reason):
//   * control characters, NUL, backslash, and the Windows reserved set <>:"|?*
//   * components with a trailing dot or space, and Windows device names
//     (CON, PRN, AUX, NUL, COM1-9, LPT1-9) with or without an extension
//   * empty, "." or ".." components, absolute paths, drive letters
//   * components longer than 255 UTF-8 bytes, paths longer than 4096 bytes
//   * empty paths, and leading/trailing separators
//
// Accepted: Unicode (NFC applied), emoji, spaces, dots inside names, mixed
// case (stored as written; uniqueness is case-insensitive -- see pathKey).

import { SvError, shortId } from "../protocol/ids-shim.ts";
import { blake3Hex } from "../crypto/hash.ts";

export const MAX_PATH_BYTES = 4096;
export const MAX_COMPONENT_BYTES = 255;

const RESERVED_CHARS = /[<>:"|?*\u0000-\u001f\u007f]/u;
const RESERVED_NAMES = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/iu;
const DRIVE_LETTER = /^[a-zA-Z]:/u;
const textEncoder = new TextEncoder();

export interface PathRuleViolation {
  readonly reason:
    | "empty"
    | "absolute"
    | "control-or-reserved-char"
    | "backslash"
    | "reserved-name"
    | "trailing-dot-or-space"
    | "dot-segment"
    | "drive-letter"
    | "component-too-long"
    | "path-too-long"
    | "not-unicode"
    | "symlink";
  readonly component: string;
}

export class PathError extends SvError {
  readonly violation: PathRuleViolation;
  constructor(violation: PathRuleViolation) {
    super("UNSUPPORTED_OPERATION", describeViolation(violation), {
      details: { reason: violation.reason, component: violation.component },
      retryable: false,
    });
    this.violation = violation;
  }
}

function describeViolation(v: PathRuleViolation): string {
  switch (v.reason) {
    case "empty": return "path is empty";
    case "absolute": return "absolute paths are not allowed inside a vault";
    case "control-or-reserved-char": return `path component contains a reserved character: ${JSON.stringify(v.component)}`;
    case "backslash": return "backslash is not a path separator inside a vault";
    case "reserved-name": return `path component is a reserved device name: ${JSON.stringify(v.component)}`;
    case "trailing-dot-or-space": return `path component ends with a dot or space: ${JSON.stringify(v.component)}`;
    case "dot-segment": return `path contains a '.' or '..' segment: ${JSON.stringify(v.component)}`;
    case "drive-letter": return "drive-letter paths are not allowed inside a vault";
    case "component-too-long": return `path component exceeds ${MAX_COMPONENT_BYTES} UTF-8 bytes: ${JSON.stringify(v.component)}`;
    case "path-too-long": return `path exceeds ${MAX_PATH_BYTES} UTF-8 bytes`;
    case "not-unicode": return "path contains invalid Unicode (lone surrogate)";
    case "symlink": return "symbolic links are not synced in v1";
  }
}

function fail(reason: PathRuleViolation["reason"], component: string): never {
  throw new PathError({ reason, component });
}

function assertWellFormed(s: string): void {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = s.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) fail("not-unicode", s);
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      fail("not-unicode", s);
    }
  }
}

/** Validates and normalizes a vault path (no leading slash, NFC, LF-separated components). */
export function normalizeVaultPath(input: string): string {
  assertWellFormed(input);
  if (input.length === 0) fail("empty", input);
  if (input.startsWith("/")) fail("absolute", input);
  if (/[\\]/u.test(input)) fail("backslash", input);
  if (DRIVE_LETTER.test(input)) fail("drive-letter", input);
  const normalized = input.normalize("NFC");
  if (normalized.endsWith("/")) fail("empty", input);
  const components = normalized.split("/");
  for (const component of components) {
    if (component === "" || component === "." || component === "..") fail("dot-segment", component);
    if (RESERVED_CHARS.test(component)) fail("control-or-reserved-char", component);
    if (RESERVED_NAMES.test(component)) fail("reserved-name", component);
    if (/[. ]$/u.test(component)) fail("trailing-dot-or-space", component);
    if (textEncoder.encode(component).length > MAX_COMPONENT_BYTES) fail("component-too-long", component);
  }
  const joined = components.join("/");
  if (textEncoder.encode(joined).length > MAX_PATH_BYTES) fail("path-too-long", joined);
  return joined;
}

/**
 * Case-insensitive uniqueness key.  We normalize compatibility forms and lower
 * case so two clients that differ only by case can never create two entries;
 * the original spelling is preserved for display.
 */
export function pathKey(path: string): string {
  return normalizeVaultPath(path).normalize("NFC").toLowerCase();
}

/** Escapes LIKE wildcards so a literal path key can be embedded in a pattern. */
export function escapeLike(value: string): string {
  return value.replaceAll("\\", "\\\\").replaceAll("%", "\\%").replaceAll("_", "\\_");
}

/** LIKE pattern matching every descendant of a path key; use with ESCAPE '\'. */
export function likePrefix(key: string): string {
  return `${escapeLike(key)}/%`;
}

export function pathComponents(path: string): string[] {
  return normalizeVaultPath(path).split("/");
}

export function dirname(path: string): string {
  const parts = pathComponents(path);
  return parts.slice(0, -1).join("/");
}

export function basename(path: string): string {
  const parts = pathComponents(path);
  return parts[parts.length - 1]!;
}

export function joinPath(base: string, relative: string): string {
  if (relative === "") return normalizeVaultPath(base);
  return normalizeVaultPath(base === "" ? relative : `${base}/${relative}`);
}

export function isInside(parent: string, child: string): boolean {
  const p = pathKey(parent);
  const c = pathKey(child);
  return c === p || c.startsWith(`${p}/`);
}

/** Deterministic, readable name for a kept-both path conflict. */
export function conflictPath(path: string, deviceId: string, attempt = 0): string {
  const normalized = normalizeVaultPath(path);
  const slash = normalized.lastIndexOf("/");
  const dir = slash === -1 ? "" : normalized.slice(0, slash);
  const name = slash === -1 ? normalized : normalized.slice(slash + 1);
  const dot = name.lastIndexOf(".");
  const stem = dot > 0 ? name.slice(0, dot) : name;
  const ext = dot > 0 ? name.slice(dot) : "";
  const suffix = attempt === 0 ? shortId(deviceId) : `${shortId(deviceId)}-${attempt + 1}`;
  const candidate = `${stem} (conflict ${suffix})${ext}`;
  return dir === "" ? candidate : `${dir}/${candidate}`;
}

/** Stable short pseudonym for logs: never the plaintext path. */
export function pathPseudonym(path: string): string {
  return `p_${blake3Hex(pathKey(path)).slice(0, 12)}`;
}
