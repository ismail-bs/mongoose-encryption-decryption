#!/usr/bin/env bash
# Installs the comparison packages into a temporary folder (install scripts
# disabled) and runs bench/compare.js against this build. Needs MongoDB:
#   MED_BENCH_URI='mongodb://127.0.0.1:27108/med_bench?directConnection=true' npm run bench:compare
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
(cd "$ROOT" && npm run -s build)
cd "$WORK"
npm init -y >/dev/null
npm install --ignore-scripts --no-audit --no-fund \
  "mongoose@${MONGOOSE:-8}" mongoose-field-encryption mongoose-encryption \
  med-v1@npm:mongoose-encryption-decryption@1.2.1 >/dev/null
cp "$ROOT/bench/compare.js" .
MED_PATH="$ROOT" node --expose-gc compare.js
