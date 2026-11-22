# Changelog

## 0.1.0 — 2026-11-22

P0 reference implementation, Linux + read-only Web.

- Content-addressed encrypted vault (BLAKE3, FastCDC, XChaCha20-Poly1305), SQLite
  metadata with schema v8 persisted listing state, signed HLC operation log,
  CRDT merge with explicit path/content/delete-modify conflicts.
- Self-hosted relay (auth, revocation, quota, rate limit, Range resume, optional TLS).
- CLI (`sv`) for import/read/versions/conflicts/search/sync/pair/recovery/backup/GC/verify.
- Rust FUSE virtual disk backed by a token-protected local service; editor-style
  saves, atomic replace, directory rename, truncate, conflict names read-only.
- Read-only Web client (pairing, projection, OPFS ciphertext cache, cached full-text,
  offline reload).
- Interop vectors shared with the Rust parity crate; 69 JS/TS tests, 6 Rust tests,
  real FUSE mount test, browser E2E; 100k metadata benchmark within budgets.
- Windows (WinFsp) and Android DocumentsProvider remain `NOT_RUN`; see
  `docs/platform/windows-android.md`.
