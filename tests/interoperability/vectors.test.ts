import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { canonicalJson } from "../../packages/protocol/canonical.ts";
import { bytesToHex, hexToBytes } from "../../packages/protocol/ids.ts";
import { blake3Hex } from "../../core/crypto/hash.ts";
import { decryptObject, encryptObject } from "../../core/crypto/aead.ts";
import { deriveVaultKeys } from "../../core/crypto/keys.ts";
import { kmac } from "../../core/cas/ids.ts";
import { chunkBuffer } from "../../core/cas/fastcdc.ts";
import { buildManifest, validateManifest } from "../../core/model/manifest.ts";

const VECTORS_PATH = path.resolve("fixtures/reference-data/vectors-v1.json");

test("cross-platform vectors: canonical JSON, BLAKE3, AEAD, key hierarchy, storage ids", () => {
  const vectors = JSON.parse(fs.readFileSync(VECTORS_PATH, "utf8")) as Record<string, never>;
  assert.equal(vectors.format_version, 1);
  const canonical = vectors.canonical_json as unknown as { input: unknown; expected_utf8: string };
  assert.equal(canonicalJson(canonical.input), canonical.expected_utf8);
  for (const entry of vectors.blake3 as unknown as { input_utf8: string; expected_hex: string }[]) {
    assert.equal(blake3Hex(entry.input_utf8), entry.expected_hex);
  }
  const aead = vectors.aead_xchacha20poly1305 as unknown as {
    key_hex: string; nonce_hex: string; aad_utf8: string; plaintext_utf8: string; ciphertext_hex: string;
  };
  const reencrypted = encryptObject(hexToBytes(aead.key_hex), new TextEncoder().encode(aead.plaintext_utf8), new TextEncoder().encode(aead.aad_utf8), hexToBytes(aead.nonce_hex));
  assert.equal(bytesToHex(reencrypted.bytes), aead.ciphertext_hex);
  assert.equal(new TextDecoder().decode(decryptObject(hexToBytes(aead.key_hex), hexToBytes(aead.ciphertext_hex), new TextEncoder().encode(aead.aad_utf8))), aead.plaintext_utf8);
  const hierarchy = vectors.key_hierarchy as unknown as Record<string, string>;
  const keys = deriveVaultKeys(hexToBytes(hierarchy.master_key_hex!));
  assert.equal(bytesToHex(keys.contentKey), hierarchy.content_key_hex);
  assert.equal(bytesToHex(keys.dedupKey), hierarchy.dedup_key_hex);
  assert.equal(bytesToHex(keys.opKey), hierarchy.op_key_hex);
  assert.equal(bytesToHex(keys.deviceWrapKey), hierarchy.device_wrap_key_hex);
  const storage = vectors.storage_object_id as unknown as Record<string, string>;
  assert.equal(kmac(hexToBytes(storage.dedup_key_hex!), "chunk", hexToBytes(storage.chunk_id_hex!)), storage.expected_hex);
});

test("cross-platform vectors: FastCDC boundaries and manifest identity", () => {
  const vectors = JSON.parse(fs.readFileSync(VECTORS_PATH, "utf8")) as Record<string, never>;
  const fast = vectors.fastcdc as unknown as {
    chunker: { algorithm: "fastcdc"; min: number; avg: number; max: number };
    input_length: number; boundaries: number[]; chunk_ids: string[];
  };
  const pattern = new Uint8Array(fast.input_length);
  for (let i = 0; i < pattern.length; i++) pattern[i] = (i * 31 + 7) & 0xff;
  const chunks = chunkBuffer(pattern, fast.chunker);
  assert.deepEqual(chunks.map((chunk) => chunk.data.length), fast.boundaries);
  assert.deepEqual(chunks.map((chunk) => blake3Hex(chunk.data)), fast.chunk_ids);

  const stored = vectors.file_manifest as unknown as Parameters<typeof validateManifest>[0];
  const manifest = validateManifest(stored);
  assert.equal(manifest.version_id, (stored as { version_id: string }).version_id);
  const rebuilt = buildManifest({
    fileId: manifest.file_id,
    contentBlake3: manifest.content_blake3,
    size: manifest.size,
    chunker: manifest.chunker,
    chunks: manifest.chunks.map((chunk) => ({ ordinal: chunk.ordinal, chunkId: chunk.chunk_id, plainSize: chunk.plain_size, storedSize: chunk.stored_size })),
    contentType: manifest.content_type,
    createdBy: manifest.created_by,
    parentVersionIds: manifest.parent_version_ids,
  });
  assert.equal(rebuilt.version_id, manifest.version_id);
  assert.equal(rebuilt.format_digest, manifest.format_digest);
  assert.equal(rebuilt.chunks.length, fast.boundaries.length);
});
