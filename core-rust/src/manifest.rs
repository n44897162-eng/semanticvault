//! FileManifest identity rules (docs/protocol/format.md).  `version_id` covers
//! logical content fields only; `format_digest` covers chunking/boundaries.

use crate::crypto::blake3_hex;
use crate::canonical::canonical_bytes;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChunkerParams {
    pub algorithm: String,
    pub min: u64,
    pub avg: u64,
    pub max: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChunkRef {
    pub ordinal: u64,
    pub chunk_id: String,
    pub plain_size: u64,
    pub stored_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileManifest {
    pub format_version: u8,
    pub file_id: String,
    pub version_id: String,
    pub parent_version_ids: Vec<String>,
    pub size: u64,
    pub content_blake3: String,
    pub chunker: ChunkerParams,
    pub chunks: Vec<ChunkRef>,
    pub content_type: String,
    pub created_by: String,
    pub format_digest: String,
}

pub struct BuildManifestInput<'a> {
    pub file_id: &'a str,
    pub content_blake3: &'a str,
    pub size: u64,
    pub chunker: ChunkerParams,
    pub chunks: Vec<ChunkRef>,
    pub content_type: &'a str,
    pub created_by: &'a str,
    pub parent_version_ids: Vec<String>,
}

fn identity_view(input: &BuildManifestInput<'_>) -> Value {
    let mut parents = input.parent_version_ids.clone();
    parents.sort();
    let chunks: Vec<Value> = input
        .chunks
        .iter()
        .map(|chunk| json!({ "ordinal": chunk.ordinal, "chunk_id": chunk.chunk_id, "plain_size": chunk.plain_size }))
        .collect();
    json!({
        "format_version": 1,
        "file_id": input.file_id,
        "parent_version_ids": parents,
        "size": input.size,
        "content_blake3": input.content_blake3,
        "chunker": {
            "algorithm": input.chunker.algorithm,
            "min": input.chunker.min,
            "avg": input.chunker.avg,
            "max": input.chunker.max,
        },
        "chunks": chunks,
        "content_type": input.content_type,
        "created_by": input.created_by,
    })
}

pub fn compute_format_digest(chunker: &ChunkerParams, chunks: &[ChunkRef]) -> String {
    let identity_chunks: Vec<Value> = chunks
        .iter()
        .map(|chunk| json!({ "ordinal": chunk.ordinal, "chunk_id": chunk.chunk_id, "plain_size": chunk.plain_size }))
        .collect();
    let view = json!({
        "manifest_format": 1,
        "chunker": {
            "algorithm": chunker.algorithm,
            "min": chunker.min,
            "avg": chunker.avg,
            "max": chunker.max,
        },
        "chunks": identity_chunks,
    });
    blake3_hex(&canonical_bytes(&view).expect("manifest view is canonicalizable"))
}

pub fn build_manifest(input: BuildManifestInput<'_>) -> FileManifest {
    let format_digest = compute_format_digest(&input.chunker, &input.chunks);
    let mut view = identity_view(&input);
    view["format_digest"] = Value::String(format_digest.clone());
    let version_id = blake3_hex(&canonical_bytes(&view).expect("manifest view is canonicalizable"));
    FileManifest {
        format_version: 1,
        file_id: input.file_id.to_string(),
        version_id,
        parent_version_ids: {
            let mut parents = input.parent_version_ids.clone();
            parents.sort();
            parents
        },
        size: input.size,
        content_blake3: input.content_blake3.to_string(),
        chunker: input.chunker,
        chunks: input.chunks,
        content_type: input.content_type.to_string(),
        created_by: input.created_by.to_string(),
        format_digest,
    }
}
