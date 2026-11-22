# Contributing

Thanks for taking a look. This repository is a P0 reference implementation of the
SemanticVault protocol; correctness and honest reporting matter more than feature
count.

## Development setup

Requirements:

- Node.js **24+** (uses `node:sqlite`, tested with v24.22.3);
- Rust **1.89+** (`rust-toolchain.toml` pins it) for `core-rust` and the FUSE adapter;
- Linux with `/dev/fuse` + `fusermount` for real virtual-disk tests (optional; the
  FUSE suite skips when unavailable);
- Chrome/Chromium for `npm run test:browser` (`SV_CHROME` overrides the binary).

```bash
npm ci
npm run typecheck
npm test                 # unit tests
npm run test:model       # model-based random sync
npm run test:crash       # crash consistency
npm run test:security    # malicious relay
npm run test:interop     # relay/recovery/vectors/FUSE/service (needs built adapter)
npm run build:fuse       # cargo build --release (FUSE adapter)
npm run test:all         # scripts/ci.sh: typecheck + all suites + vectors + SBOM + web build
```

## Ground rules

- **No fabricated results.** If something was not executed on a real platform,
  mark it `NOT_RUN` in `README.md`, `docs/KNOWN-LIMITATIONS.md` and `docs/REPORT.md`.
- Protocol changes must keep the frozen vectors in `fixtures/vectors.json` valid;
  `core-rust/tests/vectors.rs` and `tests/interoperability/vectors.test.ts` are the
  cross-language contract.
- Any change to metadata requires a **new schema migration** (append-only
  `MIGRATIONS` in `core/metadata/schema.ts`) and a note in
  `docs/protocol/schema.md`.
- Bug fixes should add a regression test and a `BUGLOG.md` entry.
- Do not commit plaintext user data, vault files, tokens, private keys, or build
  artifacts (`node_modules`, `dist`, `target`, local `*.sqlite`).

## Pull requests

- Keep changes focused; include the commands you ran and their results.
- Run `bash scripts/ci.sh` before opening the PR.
- Security-sensitive changes (crypto, envelope format, relay auth, VFS paths)
  should explain the threat model impact.
