#!/usr/bin/env bash
# Local CI gate mirroring the task book §11.5 requirements that are available
# without Windows/Android toolchains.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== typecheck =="
npx tsc -p tsconfig.json

echo "== fuse adapter =="
bash scripts/build-fuse.sh

echo "== unit + model + crash + security + interoperability =="
node --test \
  "tests/unit/*.test.ts" \
  "tests/model-based/*.test.ts" \
  "tests/crash-consistency/*.test.ts" \
  "tests/security/*.test.ts" \
  "tests/interoperability/*.test.ts"

echo "== vectors are frozen =="
node scripts/gen-vectors.ts --out /tmp/sv-vectors-check.json >/dev/null
if ! cmp -s /tmp/sv-vectors-check.json fixtures/reference-data/vectors-v1.json; then
  echo "fixtures/reference-data/vectors-v1.json is stale; regenerate and review the format change" >&2
  exit 1
fi

echo "== sbom =="
node scripts/sbom.mjs >/dev/null

echo "== rust protocol core =="
if command -v cargo >/dev/null 2>&1 || [ -x "$HOME/.cargo/bin/cargo" ]; then
  (cd core-rust && PATH="$HOME/.cargo/bin:$PATH" cargo test --quiet)
else
  echo "cargo not found: rust protocol core tests NOT_RUN" >&2
fi

echo "== web build =="
node scripts/build-web.mjs

echo "CI OK"
