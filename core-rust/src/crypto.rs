//! Key hierarchy, object encryption and opaque storage ids (ADR-0003).

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;

pub const OBJECT_FORMAT_VERSION: u8 = 1;
pub const NONCE_BYTES: usize = 24;
pub const TAG_BYTES: usize = 16;
pub const OBJECT_OVERHEAD: usize = 1 + NONCE_BYTES + TAG_BYTES;
pub const HKDF_SALT: &[u8] = b"semanticvault/key-hierarchy/v1";

pub struct VaultKeys {
    pub master_key: [u8; 32],
    pub content_key: [u8; 32],
    pub dedup_key: [u8; 32],
    pub op_key: [u8; 32],
    pub device_wrap_key: [u8; 32],
}

fn expand(master_key: &[u8; 32], label: &str) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), master_key);
    let mut output = [0u8; 32];
    hk.expand(label.as_bytes(), &mut output)
        .expect("32 bytes is a valid HKDF output length");
    output
}

pub fn derive_vault_keys(master_key: [u8; 32]) -> VaultKeys {
    VaultKeys {
        master_key,
        content_key: expand(&master_key, "sv1/content"),
        dedup_key: expand(&master_key, "sv1/dedup"),
        op_key: expand(&master_key, "sv1/ops"),
        device_wrap_key: expand(&master_key, "sv1/device-wrap"),
    }
}

/// HMAC-SHA256(VaultDedupKey, "chunk" || ChunkId)
pub fn storage_object_id(dedup_key: &[u8; 32], chunk_id: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(dedup_key).expect("HMAC accepts any key length");
    mac.update(b"chunk");
    mac.update(chunk_id);
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn chunk_aad(vault_id: &str, storage_object_id_hex: &str) -> Vec<u8> {
    format!("sv1/chunk/{vault_id}/{storage_object_id_hex}").into_bytes()
}

/// `version || nonce || ciphertext || tag`
pub fn encrypt_object(key: &[u8; 32], nonce: &[u8; NONCE_BYTES], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let sealed = cipher
        .encrypt(XNonce::from_slice(nonce), Payload { msg: plaintext, aad })
        .expect("XChaCha20-Poly1305 encryption cannot fail for valid lengths");
    let mut out = Vec::with_capacity(1 + NONCE_BYTES + sealed.len());
    out.push(OBJECT_FORMAT_VERSION);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&sealed);
    out
}

pub fn decrypt_object(key: &[u8; 32], object: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
    if object.len() < OBJECT_OVERHEAD {
        return Err("ciphertext is shorter than the object header".to_string());
    }
    if object[0] != OBJECT_FORMAT_VERSION {
        return Err(format!("unsupported object format version {}", object[0]));
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(XNonce::from_slice(&object[1..1 + NONCE_BYTES]), Payload { msg: &object[1 + NONCE_BYTES..], aad })
        .map_err(|_| "ciphertext authentication failed".to_string())
}

pub fn blake3_hex(bytes: &[u8]) -> String {
    hex_encode(blake3::hash(bytes).as_bytes())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub fn hex_decode(text: &str) -> Result<Vec<u8>, String> {
    if text.len() % 2 != 0 {
        return Err("invalid hex length".to_string());
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for index in (0..text.len()).step_by(2) {
        out.push(u8::from_str_radix(&text[index..index + 2], 16).map_err(|error| error.to_string())?);
    }
    Ok(out)
}
