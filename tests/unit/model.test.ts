import { test } from "node:test";
import assert from "node:assert/strict";
import {
  PathError, basename, conflictPath, dirname, isInside, joinPath, normalizeVaultPath,
  pathComponents, pathKey, pathPseudonym,
} from "../../core/model/path.ts";
import { compareHlc, decodeHlc, encodeHlc, hlcNow, hlcReceive, maxHlc } from "../../core/model/hlc.ts";
import { buildManifest, computeFormatDigest, computeVersionId, DEFAULT_CHUNKER, validateManifest } from "../../core/model/manifest.ts";
import { Rng } from "../../packages/testkit/rng.ts";
import { SvError } from "../../packages/protocol/errors.ts";
import { blake3Hex, blake3Bytes } from "../../core/crypto/hash.ts";
import { bytesToHex } from "../../packages/protocol/ids.ts";

const DEVICE_A = `dev_${"a".repeat(32)}`;
const FILE_A = "11111111-1111-4111-8111-111111111111";

test("path rules accept realistic names and normalize to NFC", () => {
  assert.equal(normalizeVaultPath("docs/report 2026.pdf"), "docs/report 2026.pdf");
  assert.equal(normalizeVaultPath("e\u0301te\u0301.txt"), "été.txt".normalize("NFC"));
  assert.equal(normalizeVaultPath("图片/旅行 🏔️/说明.md"), "图片/旅行 🏔️/说明.md");
  assert.equal(normalizeVaultPath("a.b.c"), "a.b.c");
  assert.equal(pathComponents("a/b/c.txt").length, 3);
  assert.equal(dirname("a/b/c.txt"), "a/b");
  assert.equal(basename("a/b/c.txt"), "c.txt");
});

test("path rules reject escapes, reserved characters and device names", () => {
  const bad = [
    "", "/etc/passwd", "../x", "a/../../b", "a//b", "a/./b", "a\\b", "C:/x",
    "con", "CON.txt", "aux", "LPT9.log", "a/b:", "x\u0000y", "x/y?", "trai. ", "trail.",
  ];
  for (const value of bad) {
    assert.throws(() => normalizeVaultPath(value), PathError, `expected rejection for ${JSON.stringify(value)}`);
  }
  const longComponent = "a".repeat(256);
  assert.throws(() => normalizeVaultPath(longComponent), PathError);
  assert.throws(() => normalizeVaultPath("a".repeat(3000) + "/" + "b".repeat(3000)), PathError);
  assert.throws(() => normalizeVaultPath("\ud800"), PathError);
});

test("property: any normalized path joined with a root stays inside it", () => {
  const rng = new Rng("path-property-1");
  const alphabet = [..."abcXYZ019 .-_", "é", "你", "🏔", "\\", "/", "..", "\u0000", ":", "?"];
  for (let i = 0; i < 3000; i++) {
    let s = "";
    const length = rng.int(0, 24);
    for (let j = 0; j < length; j++) s += rng.pick(alphabet);
    let normalized: string;
    try {
      normalized = normalizeVaultPath(s);
    } catch (error) {
      assert.ok(error instanceof PathError);
      continue;
    }
    assert.ok(!normalized.startsWith("/"));
    assert.ok(!normalized.split("/").some((c) => c === "" || c === "." || c === ".."));
    assert.equal(normalizeVaultPath(normalized), normalized);
    const base = "root";
    const joined = `${base}/${normalized}`;
    assert.ok(isInside(base, joined), `escape via ${JSON.stringify(normalized)}`);
  }
});

test("path keys are case-insensitive and conflict names are deterministic", () => {
  assert.equal(pathKey("Docs/Readme.MD"), pathKey("docs/readme.md"));
  const name = conflictPath("notes/todo.md", DEVICE_A);
  assert.equal(name, "notes/todo (conflict aaaaaaaa).md");
  assert.notEqual(conflictPath("notes/todo.md", DEVICE_A, 1), name);
  assert.notEqual(pathPseudonym("secret.txt"), "secret.txt");
  assert.equal(pathPseudonym("secret.txt"), pathPseudonym("secret.txt"));
});

test("HLC total order survives clock rollback and equal wall times", () => {
  const t0 = 1_700_000_000_000;
  const a1 = hlcNow(null, DEVICE_A, t0);
  const a2 = hlcNow(a1, DEVICE_A, t0 - 5000); // clock rolled back
  assert.equal(a2.wall, a1.wall);
  assert.equal(a2.counter, a1.counter + 1);
  assert.ok(compareHlc(a1, a2) < 0);
  const b1 = hlcNow(null, `dev_${"b".repeat(32)}`, t0);
  assert.ok(compareHlc(b1, a2) < 0, "same wall, higher counter wins before device id");
  const received = hlcReceive(a2, b1, DEVICE_A, t0 - 1000);
  assert.equal(received.wall, t0);
  assert.ok(compareHlc(received, a2) > 0);
  assert.equal(decodeHlc(encodeHlc(received)).counter, received.counter);
  assert.equal(encodeHlc(a2) < encodeHlc(received), true, "encoded HLC compares lexicographically");
  assert.deepEqual(maxHlc(a1, null), a1);
  assert.deepEqual(maxHlc(a2, b1), a2);
});

function sampleManifest(size = 600 * 1024) {
  const data = new Rng("manifest-fill").bytes(size);
  const chunks: { ordinal: number; chunkId: string; plainSize: number; storedSize: number }[] = [];
  const params = { algorithm: "fastcdc" as const, min: 1024, avg: 4096, max: 16384 };
  // Deterministic chopped chunks are fine for manifest validation tests.
  const step = 5000;
  let ordinal = 0;
  for (let offset = 0; offset < data.length; offset += step) {
    const slice = data.subarray(offset, Math.min(data.length, offset + step));
    chunks.push({ ordinal: ordinal++, chunkId: bytesToHex(blake3Bytes(slice)), plainSize: slice.length, storedSize: slice.length + 41 });
  }
  return buildManifest({
    fileId: FILE_A,
    contentBlake3: blake3Hex(data),
    size: data.length,
    chunker: params,
    chunks,
    contentType: "application/octet-stream",
    createdBy: DEVICE_A,
  });
}

test("manifest: valid manifest round-trips and rejects every single-field tamper", () => {
  const manifest = sampleManifest();
  assert.equal(validateManifest(manifest).version_id, manifest.version_id);
  assert.equal(manifest.chunks.length, Math.ceil((600 * 1024) / 5000));
  const tamper = (mutate: (m: Record<string, unknown>) => void) => {
    const copy = JSON.parse(JSON.stringify(manifest)) as Record<string, unknown>;
    mutate(copy);
    assert.throws(() => validateManifest(copy), SvError);
  };
  tamper((m) => { m.size = 1; });
  tamper((m) => { m.content_blake3 = "0".repeat(64); });
  tamper((m) => { m.version_id = "0".repeat(64); });
  tamper((m) => { m.format_digest = "0".repeat(64); });
  tamper((m) => { m.format_version = 2; });
  tamper((m) => { m.file_id = "not-a-uuid"; });
  tamper((m) => { m.created_by = "dev_x"; });
  tamper((m) => { (m.chunks as Record<string, unknown>[])[1]!.plain_size = 1; });
  tamper((m) => { (m.chunks as Record<string, unknown>[])[1]!.ordinal = 7; });
  tamper((m) => { (m.chunks as Record<string, unknown>[])[0]!.stored_size = 3; });
  tamper((m) => { m.extra = 1; });
  tamper((m) => { m.content_type = "nonsense"; });
  tamper((m) => { m.parent_version_ids = ["0".repeat(64), "1".repeat(64)]; });
  tamper((m) => { m.chunker = { algorithm: "fastcdc", min: 1, avg: 2, max: 3 }; });
});

test("manifest: empty files and chunker boundaries", () => {
  const empty = buildManifest({
    fileId: FILE_A,
    contentBlake3: blake3Hex(new Uint8Array(0)),
    size: 0,
    chunks: [],
    contentType: "text/plain",
    createdBy: DEVICE_A,
  });
  assert.equal(empty.chunks.length, 0);
  assert.equal(validateManifest(empty).version_id, empty.version_id);
  // A final chunk smaller than min is legal, a non-final one is not.  Build a
  // well-formed manifest, then shrink the first chunk and recompute the digests
  // so that only the boundary rule can be the reason for rejection.
  const params = { algorithm: "fastcdc" as const, min: 1024, avg: 4096, max: 16384 };
  const big = buildManifest({
    fileId: FILE_A,
    contentBlake3: blake3Hex(new Uint8Array(10_000)),
    size: 10_000,
    chunker: params,
    chunks: [
      { ordinal: 0, chunkId: bytesToHex(blake3Bytes(new Uint8Array(2000))), plainSize: 2000, storedSize: 2041 },
      { ordinal: 1, chunkId: bytesToHex(blake3Bytes(new Uint8Array(8000).fill(1))), plainSize: 8000, storedSize: 8041 },
    ],
    contentType: "text/plain",
    createdBy: DEVICE_A,
  });
  const mutated = {
    ...big,
    chunks: [
      { ...big.chunks[0]!, plain_size: 1000, stored_size: 1041 },
      { ...big.chunks[1]!, plain_size: 9000, stored_size: 9041 },
    ],
    size: 10_000,
  };
  const digest = computeFormatDigest(mutated);
  const versionId = computeVersionId(mutated, digest);
  assert.throws(
    () => validateManifest({ ...mutated, format_digest: digest, version_id: versionId }),
    (e: unknown) => e instanceof SvError && /non-final chunk/.test(e.message),
  );
});

test("manifest defaults are the documented FastCDC parameters", () => {
  assert.deepEqual(DEFAULT_CHUNKER, { algorithm: "fastcdc", min: 262144, avg: 1048576, max: 4194304 });
});
