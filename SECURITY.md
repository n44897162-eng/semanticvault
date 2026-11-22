# Security policy

## Reporting

Please report suspected vulnerabilities privately through GitHub Security
Advisories ("Report a vulnerability") rather than a public issue. Include a
reproduction, affected version/commit, and the security impact. We aim to
acknowledge reports within 7 days.

## Scope and known limitations

This repository is a **P0 reference implementation**, not an audited product.

- Cryptography uses audited primitives (`@noble/hashes`, `@noble/ciphers`,
  `@noble/curves`); the protocol composition has **not** had an external review.
- The relay can be self-hosted; TLS is optional (`--tls-cert/--tls-key`). Without
  TLS, run it on loopback or behind a trusted reverse proxy. The recovery proof
  is a bearer credential over plaintext HTTP.
- Local VFS service uses a random token over loopback; it is not intended to be
  exposed on a network interface.
- Web P0 is read-only and keeps the master key in session/persisted storage only
  when the user opts in; OPFS stores ciphertext only.
- No Windows WinFsp or Android DocumentsProvider implementation is shipped
  (`NOT_RUN`); do not assume platform sandboxing that is not present.
- Metadata retention/GC is intentionally not implemented without all-device
  acknowledgements; storage can grow with operation history.

See `docs/security/` and `docs/KNOWN-LIMITATIONS.md` for the full model.
