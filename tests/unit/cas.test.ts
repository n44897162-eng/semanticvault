import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { chunkBuffer, ChunkSplitter, GEAR_TABLE, findBoundary, prepareCutState } from "../../core/cas/fastcdc.ts";
import { ObjectStore } from "../../core/cas/objects.ts";
import { bufferSource, chunkAndStore, fileBlockSource } from "../../core/cas/chunker.ts";
import { Rng } from "../../packages/testkit/rng.ts";
import { makeTmpDir } from "../../packages/testkit/tmp.ts";
import { byteConcat, verifyReassembly } from "./helpers.ts";
import { blake3Hex } from "../../core/crypto/hash.ts";
import { SvError } from "../../packages/protocol/errors.ts";

const PARAMS = { algorithm: "fastcdc" as const, min: 1024, avg: 4096, max: 16384 };

test("FastCDC is deterministic and independent of read block boundaries", () => {
  const rng = new Rng("fastcdc-blocks");
  const data = rng.bytes(300_000);
  const once = chunkBuffer(data, PARAMS);
  for (const blockSize of [1, 7, 1023, 4096, 65_536]) {
    const splitter = new ChunkSplitter(PARAMS);
    const chunks = [];
    for (let offset = 0; offset < data.length; offset += blockSize) {
      chunks.push(...splitter.push(data.subarray(offset, Math.min(data.length, offset + blockSize))));
    }
    chunks.push(...splitter.end());
    assert.equal(chunks.length, once.length, `block size ${blockSize}`);
    assert.deepEqual(chunks.map((c) => c.data.length), once.map((c) => c.data.length));
    assert.deepEqual(byteConcat(chunks.map((c) => c.data)), data);
  }
});

test("FastCDC respects min/avg/max on a large deterministic corpus", () => {
  const rng = new Rng("fastcdc-bounds");
  const data = rng.bytes(24 * 1024 * 1024);
  const params = { algorithm: "fastcdc" as const, min: 256 * 1024, avg: 1024 * 1024, max: 4 * 1024 * 1024 };
  const chunks = chunkBuffer(data, params);
  assert.deepEqual(byteConcat(chunks.map((c) => c.data)), data);
  for (let i = 0; i < chunks.length; i++) {
    const size = chunks[i]!.data.length;
    assert.ok(size <= params.max);
    if (i < chunks.length - 1) assert.ok(size >= params.min, `chunk ${i} smaller than min`);
  }
  const mean = data.length / chunks.length;
  assert.ok(mean > 0.7 * params.avg && mean < 1.6 * params.avg, `mean chunk size ${mean} outside expected band`);
  assert.equal(GEAR_TABLE.length, 256);
  assert.equal(prepareCutState(params).maskSmall, (1 << 22) - 1);
});

test("FastCDC handles empty and tiny inputs", () => {
  assert.equal(chunkBuffer(new Uint8Array(0), PARAMS).length, 0);
  const tiny = chunkBuffer(new Uint8Array(10), PARAMS);
  assert.equal(tiny.length, 1);
  assert.equal(tiny[0]!.data.length, 10);
  assert.equal(findBoundary(new Uint8Array(100), 0, 100, prepareCutState(PARAMS)), 0);
});

test("chunking deduplicates shared regions across similar files", () => {
  const rng = new Rng("dedup");
  const base = rng.bytes(4 * 1024 * 1024);
  const edited = new Uint8Array(base);
  edited.set(rng.bytes(4096), 2 * 1024 * 1024); // single local edit
  const a = chunkBuffer(base, { algorithm: "fastcdc", min: 256 * 1024, avg: 1024 * 1024, max: 4 * 1024 * 1024 });
  const b = chunkBuffer(edited, { algorithm: "fastcdc", min: 256 * 1024, avg: 1024 * 1024, max: 4 * 1024 * 1024 });
  const idsA = new Set(a.map((c) => blake3Hex(c.data)));
  const shared = b.filter((c) => idsA.has(blake3Hex(c.data))).length;
  assert.ok(shared >= b.length - 2, `expected most chunks shared, got ${shared}/${b.length}`);
});

async function makeStore(): Promise<{ store: ObjectStore; dir: string; vaultId: string }> {
  const dir = makeTmpDir("sv-objects-");
  const vaultId = `vlt_${"c".repeat(32)}`;
  const contentKey = new Uint8Array(32).fill(11);
  const dedupKey = new Uint8Array(32).fill(12);
  const store = new ObjectStore({ root: dir, vaultId, contentKey, dedupKey });
  await store.init();
  return { store, dir, vaultId };
}

test("object store: encrypted round-trip, dedup, tamper rejection", async () => {
  const { store } = await makeStore();
  const plain = new TextEncoder().encode("a small but perfectly formed chunk");
  const chunkId = blake3Hex(plain);
  const first = await store.putChunk(chunkId, plain);
  assert.equal(first.created, true);
  assert.equal(first.storedSize, plain.length + 41);
  const second = await store.putChunk(chunkId, plain);
  assert.equal(second.created, false);
  assert.equal(second.storageObjectId, first.storageObjectId);
  assert.deepEqual(await store.readChunkPlaintext(chunkId), plain);
  const sealed = await store.readSealed(first.storageObjectId);
  assert.notDeepEqual(sealed.subarray(25, 25 + plain.length), plain, "plaintext must not appear in the object");
  // Tampered ciphertext must never be adopted.
  const tampered = sealed.slice();
  const lastByte = tampered.length - 1;
  tampered[lastByte] = tampered[lastByte]! ^ 1;
  await assert.rejects(() => store.putCiphertext(chunkId, first.storageObjectId, tampered), (e: unknown) => e instanceof SvError && e.code === "MAC_VERIFICATION_FAILED");
  // Wrong chunk id must not be accepted for encryption.
  await assert.rejects(() => store.putChunk("0".repeat(64), plain), (e: unknown) => e instanceof SvError && e.code === "HASH_MISMATCH");
  // A different storage id for the same bytes is rejected.
  await assert.rejects(() => store.putCiphertext(chunkId, "1".repeat(64), sealed), SvError);
});

test("object store: crash leftovers are cleaned, published objects survive", async () => {
  const { store, dir } = await makeStore();
  const plain = new TextEncoder().encode("durable");
  const { storageObjectId } = await store.putChunk(blake3Hex(plain), plain);
  fs.writeFileSync(path.join(dir, "tmp", "abandoned.part"), "junk");
  const removed = await store.cleanupTemp();
  assert.equal(removed, 1);
  assert.equal(await store.hasObject(storageObjectId), true);
  assert.ok((await store.diskUsageBytes()) > 0);
  await store.removeObject(storageObjectId);
  assert.equal(await store.hasObject(storageObjectId), false);
});

test("streaming chunk+store produces a manifest-ready result and matching reassembly", async () => {
  const { store, dir } = await makeStore();
  const rng = new Rng("stream");
  const data = rng.bytes(3_000_000);
  const file = path.join(dir, "input.bin");
  fs.writeFileSync(file, data);
  const result = await chunkAndStore(fileBlockSource(file), { algorithm: "fastcdc", min: 256 * 1024, avg: 1024 * 1024, max: 4 * 1024 * 1024 }, store);
  assert.equal(result.size, data.length);
  assert.equal(result.contentBlake3, blake3Hex(data));
  assert.equal(result.chunks.length, 3);
  await verifyReassembly(result.chunks.map((c) => c.chunkId), async (id) => store.readChunkPlaintext(id));
  const reassembled = byteConcat(await Promise.all(result.chunks.map((c) => store.readChunkPlaintext(c.chunkId))));
  assert.deepEqual(reassembled, data);
  // bufferSource agrees with fileBlockSource.
  const memory = await chunkAndStore(bufferSource(data), { algorithm: "fastcdc", min: 256 * 1024, avg: 1024 * 1024, max: 4 * 1024 * 1024 }, store);
  assert.equal(memory.contentBlake3, result.contentBlake3);
  assert.deepEqual(memory.chunks.map((c) => c.chunkId), result.chunks.map((c) => c.chunkId));
});
