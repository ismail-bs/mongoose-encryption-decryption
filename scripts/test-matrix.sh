#!/usr/bin/env bash
# Runs the unit/integration suite (and optionally the compatibility suite)
# across Node.js x Mongoose x MongoDB.
#
# Modes:
#   docker (default): each Node.js version runs in a node:<v> container on a
#     clean copy of the repository; MongoDB comes from docker-compose.yml.
#   local (MODE=local): uses Node.js versions installed with nvm and MongoDB
#     servers you already run (set MONGO_URIS).
#
# Settings (environment variables):
#   NODE_VERSIONS      default "22 24 26"
#   MONGOOSE_VERSIONS  default "6.6.0 6 7.0.0 7 8 9"
#   MONGO_VERSIONS     default "7 8 9" (docker mode; compose profiles mongoN)
#   MONGO_URIS         local mode: "name=uri name=uri", e.g.
#                      "6.0=mongodb://127.0.0.1:27106/?directConnection=true"
#   COMPAT=1           also run the 1.2.1 compatibility suite
#
# Never point a URI at a database with real data: the tests drop their database.
set -euo pipefail

MODE="${MODE:-docker}"
NODE_VERSIONS="${NODE_VERSIONS:-22 24 26}"
MONGOOSE_VERSIONS="${MONGOOSE_VERSIONS:-6.6.0 6 7.0.0 7 8 9}"
MONGO_VERSIONS="${MONGO_VERSIONS:-7 8 9}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# A project name of its own, so this never starts, recreates or removes the
# containers of a `docker compose` stack the developer runs in this folder.
PROJECT="med-matrix"
RESULTS=()
FAILED=0

# Mongoose 9 needs Node.js >= 20.19; skip combinations that cannot run.
supported() {
  local node="$1" mongoose="$2"
  if [[ "$mongoose" == 9* && "${node%%.*}" -lt 20 ]]; then return 1; fi
  return 0
}

# The test runner for a Node.js major: Vitest 4 needs Node.js 20+, and the
# package supports Node.js 18, where the same tests run with Vitest 3. Named
# explicitly every time, so a shared working folder never keeps the other one.
vitest_for() {
  if [[ "${1%%.*}" -lt 20 ]]; then
    echo "vitest@3.2.7 @vitest/coverage-v8@3.2.7"
  else
    echo "vitest@4.1.12 @vitest/coverage-v8@4.1.12"
  fi
}

record() {
  RESULTS+=("$1")
  [[ "$1" == *FAIL* ]] && FAILED=1 || true
}

run_docker() {
  local mongo node mongoose service network
  for mongo in $MONGO_VERSIONS; do
    service="mongo${mongo}"
    docker compose -p "$PROJECT" -f "$ROOT/docker-compose.yml" --profile "$service" up -d --wait
    # The servers publish their ports on 127.0.0.1 only, so the test
    # containers join the compose network and reach the server by name.
    network="$(docker inspect -f '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}}{{end}}' \
      "$(docker compose -p "$PROJECT" -f "$ROOT/docker-compose.yml" --profile "$service" ps -q "$service")")"
    for node in $NODE_VERSIONS; do
      for mongoose in $MONGOOSE_VERSIONS; do
        supported "$node" "$mongoose" || continue
        local label="node ${node} | mongoose ${mongoose} | mongodb ${mongo}"
        echo "=== ${label}"
        if docker run --rm \
          --network "$network" \
          -v "$ROOT:/src:ro" \
          -e "MED_TEST_MONGODB_URI=mongodb://${service}:27017/med_matrix?directConnection=true" \
          -e "MONGOOSE=${mongoose}" -e "COMPAT=${COMPAT:-0}" -e "VITEST=$(vitest_for "$node")" \
          "node:${node}" bash -c '
            set -e
            mkdir /app && cd /src && tar --exclude=./node_modules --exclude=./compat/node_modules --exclude=./dist --exclude=./.backup -cf - . | (cd /app && tar xf -)
            cd /app
            # node:26 images no longer include yarn; use the version package.json names.
            command -v yarn >/dev/null || npm install -g --silent yarn@1.22.22
            yarn install --frozen-lockfile --ignore-engines --silent
            # shellcheck disable=SC2086 # VITEST holds two package names
            npm install --no-save --no-package-lock --ignore-scripts "mongoose@${MONGOOSE}" $VITEST >/dev/null
            npx vitest run
            if [ "$COMPAT" = "1" ]; then npm run -s build >/dev/null && npm run -s compat:install >/dev/null && npx vitest run -c vitest.compat.config.ts; fi
          '; then record "PASS  ${label}"; else record "FAIL  ${label}"; fi
      done
    done
    docker compose -p "$PROJECT" -f "$ROOT/docker-compose.yml" --profile "$service" down
  done
}

run_local() {
  : "${MONGO_URIS:?set MONGO_URIS for local mode}"
  # shellcheck disable=SC1091
  source "${NVM_DIR:-$HOME/.nvm}/nvm.sh"
  WORK_DIR=""
  WORK_DIR="$(mktemp -d)"; local work="$WORK_DIR"
  trap 'rm -rf "$WORK_DIR"' EXIT
  (cd "$ROOT" && tar --exclude=./node_modules --exclude=./compat/node_modules --exclude=./dist --exclude=./.backup -cf - .) | (cd "$work" && tar xf -)
  cp -R "$ROOT/node_modules" "$work/node_modules"
  [[ -d "$ROOT/compat/node_modules" ]] && cp -R "$ROOT/compat/node_modules" "$work/compat/node_modules"
  # The compatibility suite runs the migration scripts, which load the built
  # package by name: build once (the build does not depend on Mongoose's version).
  (cd "$work" && npm run -s build >/dev/null)
  for node in $NODE_VERSIONS; do
    nvm use --silent "$node" >/dev/null
    for mongoose in $MONGOOSE_VERSIONS; do
      supported "$(node -p 'process.versions.node')" "$mongoose" || continue
      # shellcheck disable=SC2046 # two package names, split on purpose
      (cd "$work" && npm install --no-save --no-package-lock --ignore-scripts "mongoose@${mongoose}" $(vitest_for "$(node -p 'process.versions.node')") >/dev/null 2>&1)
      local actual
      actual="$(cd "$work" && node -p 'require("mongoose").version')"
      for entry in $MONGO_URIS; do
        local name="${entry%%=*}" uri="${entry#*=}"
        local label
        label="node $(node -v) | mongoose ${actual} | mongodb ${name}"
        echo "=== ${label}"
        if (cd "$work" && MED_TEST_MONGODB_URI="${uri%/*}/med_matrix?directConnection=true" npx vitest run >"$work/last.log" 2>&1 &&
          { [[ "${COMPAT:-0}" != 1 ]] || MED_TEST_MONGODB_URI="${uri%/*}/med_matrix?directConnection=true" npx vitest run -c vitest.compat.config.ts >>"$work/last.log" 2>&1; }); then
          # Both suites' counts: the full suite first, then the compatibility suite.
          record "PASS  ${label}  ($(grep -Eo 'Tests +[0-9]+ passed' "$work/last.log" | sed -E 's/ +/ /g' | paste -sd ';' -))"
        else
          record "FAIL  ${label}"
          tail -40 "$work/last.log"
        fi
      done
    done
  done
}

if [[ "$MODE" == local ]]; then run_local; else run_docker; fi

printf '\n%s\n' "${RESULTS[@]}"
exit "$FAILED"
