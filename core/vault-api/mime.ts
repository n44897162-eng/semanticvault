// Content-type detection.  MIME is only a hint (task book §4.2): every parser
// downstream must treat the bytes as untrusted regardless of the declared type.

const BY_EXTENSION: Readonly<Record<string, string>> = {
  txt: "text/plain", md: "text/markdown", markdown: "text/markdown",
  json: "application/json", jsonl: "application/json", csv: "text/csv", tsv: "text/tab-separated-values",
  html: "text/html", htm: "text/html", xml: "application/xml", svg: "image/svg+xml",
  yaml: "application/yaml", yml: "application/yaml", toml: "application/toml", ini: "text/plain",
  ts: "application/typescript", tsx: "application/typescript", js: "application/javascript", jsx: "application/javascript",
  mjs: "application/javascript", cjs: "application/javascript", rs: "text/plain", go: "text/plain",
  py: "text/plain", rb: "text/plain", php: "text/plain", java: "text/plain", kt: "text/plain", kts: "text/plain",
  c: "text/plain", h: "text/plain", cc: "text/plain", cpp: "text/plain", hpp: "text/plain", cs: "text/plain",
  sh: "application/x-sh", bash: "application/x-sh", zsh: "application/x-sh", sql: "application/sql",
  css: "text/css", scss: "text/css", pdf: "application/pdf", png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg",
  gif: "image/gif", webp: "image/webp", ico: "image/x-icon", mp3: "audio/mpeg", wav: "audio/wav",
  flac: "audio/flac", ogg: "audio/ogg", mp4: "video/mp4", webm: "video/webm", mov: "video/quicktime",
  zip: "application/zip", gz: "application/gzip", tar: "application/x-tar", "7z": "application/x-7z-compressed",
  doc: "application/msword", docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  xls: "application/vnd.ms-excel", xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  ppt: "application/vnd.ms-powerpoint", pptx: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
  epub: "application/epub+zip", opf: "application/oebps-package+xml",
};

export function detectContentType(path: string, sniff?: Uint8Array): string {
  const dot = path.lastIndexOf(".");
  const slash = path.lastIndexOf("/");
  if (dot > slash + 1) {
    const ext = path.slice(dot + 1).toLowerCase();
    if (Object.hasOwn(BY_EXTENSION, ext)) return BY_EXTENSION[ext]!;
  }
  if (sniff && sniff.length > 0) {
    if (sniff.subarray(0, 8192).includes(0)) return "application/octet-stream";
    return "text/plain";
  }
  return "application/octet-stream";
}

/** Best-effort name used for search indexing (path basename without directories). */
export function baseName(path: string): string {
  const slash = path.lastIndexOf("/");
  return slash === -1 ? path : path.slice(slash + 1);
}
