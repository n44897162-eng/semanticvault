// Path helpers shared by the operation validator and the apply engine.

import { canonicalBytes, canonicalJson } from "../../packages/protocol/canonical.ts";
import { SvError } from "../protocol/ids-shim.ts";
import { normalizeVaultPath } from "../model/path.ts";

export const OP_FORMAT_VERSION = 1;

/** Validates and normalizes a path embedded in an operation. */
export function formatPathForOp(value: unknown): string {
  if (typeof value !== "string") {
    throw new SvError("CORRUPT_METADATA", "operation path must be a string");
  }
  return normalizeVaultPath(value);
}

export { canonicalBytes, canonicalJson, normalizeVaultPath };
