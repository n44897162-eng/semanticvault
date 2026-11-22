#!/usr/bin/env bash
# Builds the Rust FUSE adapter (release). Requires cargo; harmless to re-run.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="${HOME}/.cargo/bin:${PATH}"
if ! command -v cargo >/dev/null 2>&1; then
  echo "cargo not found; FUSE adapter build skipped (NOT_RUN)" >&2
  exit 0
fi
( cd apps/fuse-vfs && cargo build --release --quiet )
echo "fuse adapter: apps/fuse-vfs/target/release/semanticvault-fuse"
