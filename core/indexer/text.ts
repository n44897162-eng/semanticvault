// P0 text extraction.  Only an explicit whitelist of text types is indexed, and
// the extractor treats every byte as untrusted input: it caps the amount read,
// decodes UTF-8 leniently, drops NUL/control noise and never interprets markup
// or executes anything.  A parser failure never affects the original file.

export const MAX_INDEX_BYTES = 256 * 1024;

const TEXT_TYPES = new Set([
  "text/plain",
  "text/markdown",
  "text/x-markdown",
  "text/csv",
  "text/tab-separated-values",
  "text/html",
  "text/xml",
  "application/json",
  "application/xml",
  "application/x-yaml",
  "application/yaml",
  "application/toml",
  "application/javascript",
  "application/typescript",
  "application/x-sh",
  "application/sql",
  "inode/x-empty",
]);

const CODE_EXTENSIONS = new Set([
  ".txt", ".md", ".markdown", ".json", ".jsonl", ".csv", ".tsv", ".yaml", ".yml", ".toml", ".ini",
  ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".rs", ".go", ".py", ".java", ".kt", ".kts", ".c", ".h",
  ".cc", ".cpp", ".hpp", ".cs", ".rb", ".php", ".sh", ".bash", ".zsh", ".sql", ".css", ".scss", ".html",
  ".htm", ".xml", ".log", ".conf", ".cfg", ".env", ".gradle", ".properties", ".dockerfile", ".gitignore",
]);

export function isIndexableText(contentType: string, path: string): boolean {
  if (TEXT_TYPES.has(contentType.toLowerCase())) return true;
  if (contentType.startsWith("text/")) return true;
  const lowered = path.toLowerCase();
  const dot = lowered.lastIndexOf(".");
  if (dot === -1) return lowered.endsWith("dockerfile") || lowered.endsWith("makefile") || lowered.endsWith("license");
  return CODE_EXTENSIONS.has(lowered.slice(dot));
}

export interface ExtractedText {
  readonly text: string;
  readonly truncated: boolean;
  readonly binary: boolean;
}

/** Bounded, non-executing text extraction for the local full-text index. */
export function extractText(bytes: Uint8Array, maxBytes = MAX_INDEX_BYTES): ExtractedText {
  const slice = bytes.length > maxBytes ? bytes.subarray(0, maxBytes) : bytes;
  const truncated = bytes.length > maxBytes;
  // A NUL byte in the first 8 KiB is a strong binary signal: do not index.
  const probe = slice.subarray(0, Math.min(slice.length, 8192));
  if (probe.includes(0)) return { text: "", truncated, binary: true };
  const decoded = new TextDecoder("utf-8", { fatal: false }).decode(slice);
  const text = decoded
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/gu, " ")
    .replace(/\r\n?/gu, "\n");
  return { text, truncated, binary: false };
}
