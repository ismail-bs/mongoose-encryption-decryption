#!/usr/bin/env bash
# Every pre-publish gate, in one script, the same locally and in CI.
# It never publishes. Exits non-zero at the first failing gate.
#
#   npm run gates              # all gates; needs MongoDB (MED_TEST_MONGODB_URI)
#   npm run gates -- --quick   # skip the database suites and the clean-room install
#
# Gates: format, lint, types, TSDoc/API docs, unit + integration tests with
# coverage, compatibility suite (1.2.1), npm audit, build, publint,
# arethetypeswrong, size-limit, tarball allowlist, examples and README
# samples, clean-room install of the packed tarball (see scripts/clean-room.mjs).
set -euo pipefail
cd "$(dirname "$0")/.."

QUICK=0
[[ "${1:-}" == "--quick" ]] && QUICK=1

gate() {
  echo
  echo "▶ $1"
  shift
  "$@"
}

gate "format" npx prettier --check .
gate "lint" npx eslint .
gate "types" npx tsc -p tsconfig.json --noEmit
gate "TSDoc / API reference" npx typedoc --emit none
gate "build" npm run -s build
gate "publint + arethetypeswrong" npm run -s lint:package
gate "size-limit" npx size-limit
gate "tarball allowlist" node scripts/check-pack.mjs
# Runtime dependencies only: the package ships with none, so this checks the
# install surface users get. Dev-tool advisories are reviewed separately
# (docs/RELEASING.md) and do not reach users.
# In a temporary folder: npm writes a package-lock.json to audit, and also
# rewrites yarn.lock when one is present, which would leave the checkout dirty.
# The copy of package.json has no devDependencies or resolutions: the audit is
# about what users install (dependencies and the mongoose peer), and resolving
# the dev tools only adds time (and has crashed npm's resolver).
gate "npm audit (production, high+)" bash -c 'dir=$(mktemp -d) && node -e "const p=require(\"./package.json\"); delete p.devDependencies; delete p.resolutions; require(\"fs\").writeFileSync(process.argv[1], JSON.stringify(p))" "$dir/package.json" && cd "$dir" && npm install --package-lock-only --ignore-scripts --no-audit --no-fund >/dev/null 2>&1 && npm audit --omit=dev --audit-level=high; status=$?; rm -rf "$dir"; exit $status'

if [[ "$QUICK" == 0 ]]; then
  : "${MED_TEST_MONGODB_URI:?set MED_TEST_MONGODB_URI to a throwaway MongoDB for the database gates}"
  gate "unit + integration tests with coverage (>= 90%)" npx vitest run --coverage
  [[ -d compat/node_modules/med-v1 ]] || npm run -s compat:install
  # The suite needs a Mongoose that 1.2.1 supports (6 to 8): with the dev
  # default on 9 it would skip everything, so it runs on 8 and the default is
  # put back afterwards, even if the gate fails.
  default_mongoose="$(node -p 'require("mongoose/package.json").version')"
  if [[ "${default_mongoose%%.*}" -ge 9 ]]; then
    restore_mongoose() { npm install --no-save --no-package-lock --ignore-scripts "mongoose@${default_mongoose}" >/dev/null 2>&1; }
    trap restore_mongoose EXIT
    npm install --no-save --no-package-lock --ignore-scripts mongoose@8 >/dev/null 2>&1
  fi
  gate "compatibility suite (1.2.1 <-> this build, Mongoose $(node -p 'require("mongoose/package.json").version'))" npx vitest run -c vitest.compat.config.ts
  if [[ "${default_mongoose%%.*}" -ge 9 ]]; then
    restore_mongoose
    trap - EXIT
  fi
  gate "examples and README samples" node scripts/check-examples.mjs
  gate "clean-room install of the packed tarball" node scripts/clean-room.mjs
fi

echo
echo "✔ all gates passed"
