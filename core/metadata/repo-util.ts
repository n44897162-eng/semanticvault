// Small helpers shared by the metadata layer.

import { SvError, type ErrorCode } from "../../packages/protocol/errors.ts";

export function svError(code: ErrorCode, message: string, hint?: string): SvError {
  return new SvError(code, message, hint === undefined ? {} : { hint });
}
