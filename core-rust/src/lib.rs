//! SemanticVault protocol core (authoritative format implementation).
//!
//! This crate implements the byte-level protocol shared by every platform:
//! canonical JSON, the key hierarchy, object encryption, the opaque storage id,
//! FastCDC chunking and manifest identity.  It is validated against the frozen
//! cross-language vectors in `fixtures/reference-data/vectors-v1.json`, so a
//! future full Rust core (sync engine, metadata, VFS adapters) can be swapped in
//! without a format change.

pub mod canonical;
pub mod chunker;
pub mod crypto;
pub mod manifest;

pub use canonical::{canonical_bytes, canonical_json};
pub use chunker::{split, ChunkerParams};
pub use crypto::{decrypt_object, derive_vault_keys, encrypt_object, storage_object_id, VaultKeys};
pub use manifest::{build_manifest, BuildManifestInput, ChunkRef, FileManifest};
