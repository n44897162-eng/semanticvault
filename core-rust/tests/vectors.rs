//! Verifies the Rust core against the frozen cross-language test vectors.

use semanticvault_core::canonical::canonical_json;
use semanticvault_core::chunker;
use semanticvault_core::crypto;
use semanticvault_core::manifest;
use serde_json::Value;
use std::fs;
use std::path::PathBuf;

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("fixtures/reference-data/vectors-v1.json");
    serde_json::from_str(&fs::read_to_string(path).expect("read vectors")).expect("parse vectors")
}

fn bytes32(hex: &str) -> [u8; 32] {
    let decoded = crypto::hex_decode(hex).expect("hex");
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    out
}

#[test]
fn canonical_json_matches_js() {
    let v = vectors();
    let input = &v["canonical_json"]["input"];
    assert_eq!(canonical_json(input).unwrap(), v["canonical_json"]["expected_utf8"].as_str().unwrap());
}

#[test]
fn blake3_matches_js() {
    let v = vectors();
    for entry in v["blake3"].as_array().unwrap() {
        let input = entry["input_utf8"].as_str().unwrap();
        assert_eq!(crypto::blake3_hex(input.as_bytes()), entry["expected_hex"].as_str().unwrap());
    }
}

#[test]
fn aead_matches_js() {
    let v = vectors();
    let aead = &v["aead_xchacha20poly1305"];
    let key = bytes32(aead["key_hex"].as_str().unwrap());
    let nonce = crypto::hex_decode(aead["nonce_hex"].as_str().unwrap()).unwrap();
    let mut nonce_array = [0u8; 24];
    nonce_array.copy_from_slice(&nonce);
    let aad = aead["aad_utf8"].as_str().unwrap().as_bytes();
    let plaintext = aead["plaintext_utf8"].as_str().unwrap().as_bytes();
    let sealed = crypto::encrypt_object(&key, &nonce_array, aad, plaintext);
    assert_eq!(crypto::hex_encode(&sealed), aead["ciphertext_hex"].as_str().unwrap());
    assert_eq!(crypto::decrypt_object(&key, &sealed, aad).unwrap(), plaintext);
}

#[test]
fn key_hierarchy_and_storage_id_match_js() {
    let v = vectors();
    let hierarchy = &v["key_hierarchy"];
    let keys = crypto::derive_vault_keys(bytes32(hierarchy["master_key_hex"].as_str().unwrap()));
    assert_eq!(crypto::hex_encode(&keys.content_key), hierarchy["content_key_hex"].as_str().unwrap());
    assert_eq!(crypto::hex_encode(&keys.dedup_key), hierarchy["dedup_key_hex"].as_str().unwrap());
    assert_eq!(crypto::hex_encode(&keys.op_key), hierarchy["op_key_hex"].as_str().unwrap());
    assert_eq!(crypto::hex_encode(&keys.device_wrap_key), hierarchy["device_wrap_key_hex"].as_str().unwrap());
    let storage = &v["storage_object_id"];
    let dedup = bytes32(storage["dedup_key_hex"].as_str().unwrap());
    let chunk_id = crypto::hex_decode(storage["chunk_id_hex"].as_str().unwrap()).unwrap();
    assert_eq!(crypto::hex_encode(&crypto::storage_object_id(&dedup, &chunk_id)), storage["expected_hex"].as_str().unwrap());
}

#[test]
fn fastcdc_matches_js() {
    let v = vectors();
    let fast = &v["fastcdc"];
    let length = fast["input_length"].as_u64().unwrap() as usize;
    let mut pattern = vec![0u8; length];
    for (index, byte) in pattern.iter_mut().enumerate() {
        *byte = ((index as u64 * 31 + 7) & 0xff) as u8;
    }
    let params = chunker::ChunkerParams {
        min: fast["chunker"]["min"].as_u64().unwrap() as usize,
        avg: fast["chunker"]["avg"].as_u64().unwrap() as usize,
        max: fast["chunker"]["max"].as_u64().unwrap() as usize,
    };
    let chunks = chunker::split(&pattern, &params);
    let lengths: Vec<u64> = chunks.iter().map(|chunk| chunk.len() as u64).collect();
    let expected_lengths: Vec<u64> = fast["boundaries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_u64().unwrap())
        .collect();
    assert_eq!(lengths, expected_lengths);
    let ids: Vec<String> = chunks.iter().map(|chunk| crypto::blake3_hex(chunk)).collect();
    let expected_ids: Vec<String> = fast["chunk_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap().to_string())
        .collect();
    assert_eq!(ids, expected_ids);
}

#[test]
fn manifest_identity_matches_js() {
    let v = vectors();
    let stored: manifest::FileManifest = serde_json::from_value(v["file_manifest"].clone()).unwrap();
    let rebuilt = manifest::build_manifest(manifest::BuildManifestInput {
        file_id: &stored.file_id,
        content_blake3: &stored.content_blake3,
        size: stored.size,
        chunker: stored.chunker.clone(),
        chunks: stored.chunks.clone(),
        content_type: &stored.content_type,
        created_by: &stored.created_by,
        parent_version_ids: stored.parent_version_ids.clone(),
    });
    assert_eq!(rebuilt.format_digest, stored.format_digest);
    assert_eq!(rebuilt.version_id, stored.version_id);
}
