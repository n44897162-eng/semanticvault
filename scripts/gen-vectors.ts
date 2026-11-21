#!/usr/bin/env node
// Emits the frozen cross-platform test vectors.  Every implementation (Node,
// browser/WASM, future native ports) must reproduce these bytes exactly.

import * as fs from "node:fs";
import * as path from "node:path";
import { canonicalJson } from "../packages/protocol/canonical.ts";
import { bytesToHex, hexToBytes } from "../packages/protocol/ids.ts";
import { blake3Bytes, blake3Hex } from "../core/crypto/hash.ts";
import { encryptObject } from "../core/crypto/aead.ts";
import { deriveVaultKeys } from "../core/crypto/keys.ts";
import { kmac } from "../core/cas/ids.ts";
import { chunkBuffer } from "../core/cas/fastcdc.ts";
import { buildManifest } from "../core/model/manifest.ts";

const master = new Uint8Array(32);
for (let i = 0; i < 32; i++) master[i] = i + 1;
const keys = deriveVaultKeys(master);

const aeadKey = hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
const nonce = hexToBytes("101112131415161718191a1b1c1d1e1f2021222324252627");
const aad = new TextEncoder().encode("sv1/chunk/vlt_00000000000000000000000000000001/" + "ab".repeat(32));
const plaintext = new TextEncoder().encode("SemanticVault frozen test vector v1\n");
const sealed = encryptObject(aeadKey, plaintext, aad, nonce);

const chunker = { algorithm: "fastcdc" as const, min: 1024, avg: 4096, max: 16384 };
const pattern = new Uint8Array(200_000);
for (let i = 0; i < pattern.length; i++) pattern[i] = (i * 31 + 7) & 0xff;
const chunks = chunkBuffer(pattern, chunker);
const chunkIds = chunks.map((chunk) => blake3Hex(chunk.data));
const storedSizes = chunks.map((chunk) => chunk.data.length + 41);
const manifest = buildManifest({
  fileId: "00000000-0000-4000-8000-000000000001",
  contentBlake3: blake3Hex(pattern),
  size: pattern.length,
  chunker,
  chunks: chunks.map((chunk, index) => ({ ordinal: index, chunkId: chunkIds[index]!, plainSize: chunk.data.length, storedSize: storedSizes[index]! })),
  contentType: "text/plain",
  createdBy: `dev_${"0".repeat(32)}`,
});

const dedupKey = hexToBytes("11".repeat(32));
const chunkId = blake3Hex(new TextEncoder().encode("chunk"));
const vectors = {
  format_version: 1,
  description: "Frozen SemanticVault v1 vectors. Byte-exact; changing any value is a format change.",
  canonical_json: {
    input: { b: [true, null, "é"], a: 42, c: { z: 0, y: -1 } },
    expected_utf8: canonicalJson({ b: [true, null, "é"], a: 42, c: { z: 0, y: -1 } }),
  },
  blake3: [
    { input_utf8: "", expected_hex: blake3Hex("") },
    { input_utf8: "abc", expected_hex: blake3Hex("abc") },
    { input_utf8: "SemanticVault", expected_hex: blake3Hex("SemanticVault") },
  ],
  aead_xchacha20poly1305: {
    key_hex: bytesToHex(aeadKey),
    nonce_hex: bytesToHex(nonce),
    aad_utf8: new TextDecoder().decode(aad),
    plaintext_utf8: new TextDecoder().decode(plaintext),
    ciphertext_hex: bytesToHex(sealed.bytes),
  },
  key_hierarchy: {
    master_key_hex: bytesToHex(master),
    content_key_hex: bytesToHex(keys.contentKey),
    dedup_key_hex: bytesToHex(keys.dedupKey),
    op_key_hex: bytesToHex(keys.opKey),
    device_wrap_key_hex: bytesToHex(keys.deviceWrapKey),
  },
  storage_object_id: {
    dedup_key_hex: bytesToHex(dedupKey),
    chunk_id_hex: chunkId,
    expected_hex: kmac(dedupKey, "chunk", hexToBytes(chunkId)),
  },
  fastcdc: {
    chunker,
    input_length: pattern.length,
    input_rule: "byte[i] = (i * 31 + 7) & 0xff",
    boundaries: chunks.map((chunk) => chunk.data.length),
    chunk_ids: chunkIds,
  },
  file_manifest: manifest,
};

const outIndex = process.argv.indexOf("--out");
const outPath = outIndex === -1 ? "fixtures/reference-data/vectors-v1.json" : process.argv[outIndex + 1]!;
fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, `${JSON.stringify(vectors, null, 2)}\n`);
process.stdout.write(`vectors written to ${outPath}\n`);
