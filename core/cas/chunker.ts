// Streaming chunking + hashing pipeline: reads a file in bounded blocks, emits
// encrypted chunks, and computes the whole-file content hash without ever
// holding the file in memory.

import { createReadStream } from "node:fs";
import { blake3 } from "@noble/hashes/blake3.js";
import { ChunkSplitter, type RawChunk } from "./fastcdc.ts";
import { bytesToHex } from "../../packages/protocol/ids.ts";
import type { ChunkerParams } from "../model/manifest.ts";

export interface StreamChunk extends RawChunk {
  readonly chunkId: string;
  readonly storedSize: number;
}

export interface ChunkSink {
  put(chunkId: string, data: Uint8Array): Promise<{ storageObjectId: string; storedSize: number; created: boolean }>;
}

export interface ChunkAndHashResult {
  readonly size: number;
  readonly contentBlake3: string;
  readonly chunks: readonly { ordinal: number; chunkId: string; plainSize: number; storedSize: number; storageObjectId: string }[];
}

const READ_BLOCK = 1024 * 1024;

async function* readBlocks(source: AsyncIterable<Uint8Array>): AsyncGenerator<Uint8Array> {
  for await (const block of source) yield block;
}

export async function chunkAndStore(
  source: AsyncIterable<Uint8Array>,
  params: ChunkerParams,
  sink: ChunkSink,
  onProgress?: (bytes: number) => void,
): Promise<ChunkAndHashResult> {
  const splitter = new ChunkSplitter(params);
  const hasher = blake3.create({ dkLen: 32 });
  const chunks: ChunkAndHashResult["chunks"][number][] = [];
  let size = 0;

  const emit = async (chunk: RawChunk): Promise<void> => {
    hasher.update(chunk.data);
    size += chunk.data.length;
    const chunkId = bytesToHex(blake3(chunk.data, { dkLen: 32 }));
    const stored = await sink.put(chunkId, chunk.data);
    chunks.push({ ordinal: chunk.ordinal, chunkId, plainSize: chunk.data.length, storedSize: stored.storedSize, storageObjectId: stored.storageObjectId });
    onProgress?.(size);
  };

  for await (const block of readBlocks(source)) {
    for (const chunk of splitter.push(block)) await emit(chunk);
  }
  for (const chunk of splitter.end()) await emit(chunk);
  const digest = hasher.digest();
  return { size, contentBlake3: bytesToHex(digest), chunks };
}

export function fileBlockSource(filePath: string): AsyncIterable<Uint8Array> {
  return createReadStream(filePath, { highWaterMark: READ_BLOCK }) as unknown as AsyncIterable<Uint8Array>;
}

export function bufferSource(buffer: Uint8Array): AsyncIterable<Uint8Array> {
  return (async function* () {
    for (let offset = 0; offset < buffer.length; offset += READ_BLOCK) {
      yield buffer.subarray(offset, Math.min(buffer.length, offset + READ_BLOCK));
    }
    if (buffer.length === 0) {
      // Empty file: no chunks, hash of empty content.
    }
  })();
}
