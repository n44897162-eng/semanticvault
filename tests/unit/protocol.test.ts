import { test } from "node:test";
import assert from "node:assert/strict";
import { canonicalJson, canonicalBytes, CanonicalJsonError } from "../../packages/protocol/canonical.ts";
import { base64UrlDecode, base64UrlEncode, bytesToHex, deviceIdFromPublicKey, formatOpId, hexToBytes, isFileId, newFileId, newVaultId, parseOpId, shortId } from "../../packages/protocol/ids.ts";
import { SvError } from "../../packages/protocol/errors.ts";
import { blake3Bytes } from "../../core/crypto/hash.ts";

test("canonical JSON sorts keys and has no whitespace", () => {
  assert.equal(canonicalJson({ b: 1, a: [true, null, "x"] }), '{"a":[true,null,"x"],"b":1}');
  const bytes = canonicalBytes({ z: "é", a: 0 });
  assert.deepEqual([...bytes], [...new TextEncoder().encode('{"a":0,"z":"é"}')]);
});

test("canonical JSON numbers are safe integers only", () => {
  assert.equal(canonicalJson(0), "0");
  assert.equal(canonicalJson(-0), "0");
  assert.equal(canonicalJson(-12), "-12");
  assert.throws(() => canonicalJson(1.5), CanonicalJsonError);
  assert.throws(() => canonicalJson(Number.NaN), CanonicalJsonError);
  assert.throws(() => canonicalJson(Number.POSITIVE_INFINITY), CanonicalJsonError);
  assert.throws(() => canonicalJson(Number.MAX_SAFE_INTEGER + 2), CanonicalJsonError);
});

test("canonical JSON rejects unsupported input", () => {
  assert.throws(() => canonicalJson(undefined), CanonicalJsonError);
  assert.throws(() => canonicalJson({ a: undefined }), CanonicalJsonError);
  assert.throws(() => canonicalJson([undefined]), CanonicalJsonError);
  assert.throws(() => canonicalJson("\ud800"), CanonicalJsonError);
  assert.throws(() => canonicalJson(new Date()), CanonicalJsonError);
  const cyclic: Record<string, unknown> = {};
  cyclic.self = cyclic;
  assert.throws(() => canonicalJson(cyclic), CanonicalJsonError);
});

test("canonical JSON is independent of insertion order", () => {
  const a = { x: 1, y: { c: [1, 2], b: "q" } };
  const b = { y: { b: "q", c: [1, 2] }, x: 1 };
  assert.equal(canonicalJson(a), canonicalJson(b));
});

test("ids round-trip and validate", () => {
  const vaultId = newVaultId();
  assert.match(vaultId, /^vlt_[0-9a-f]{32}$/);
  const fileId = newFileId();
  assert.ok(isFileId(fileId));
  // Mutate the version nibble explicitly: the string may contain another "-4".
  assert.ok(!isFileId(`${fileId.slice(0, 14)}1${fileId.slice(15)}`));
  const bytes = new Uint8Array([0, 1, 254, 255]);
  assert.deepEqual(hexToBytes(bytesToHex(bytes)), bytes);
  assert.deepEqual(base64UrlDecode(base64UrlEncode(bytes)), bytes);
  const deviceId = deviceIdFromPublicKey(new Uint8Array(32).fill(7), blake3Bytes);
  const opId = formatOpId(deviceId, 42);
  assert.deepEqual(parseOpId(opId), { deviceId, seq: 42 });
  assert.throws(() => parseOpId(opId.replace(":42", ":0")));
  assert.equal(shortId(fileId).length, 8);
});

test("errors carry actionable hints and retryability", () => {
  const e = new SvError("DISK_FULL", "no space");
  assert.equal(e.code, "DISK_FULL");
  assert.match(e.hint, /磁盘/);
  assert.equal(e.retryable, false);
  assert.equal(new SvError("NETWORK_UNAVAILABLE", "offline").retryable, true);
  assert.equal(e.toJSON().code, "DISK_FULL");
});
