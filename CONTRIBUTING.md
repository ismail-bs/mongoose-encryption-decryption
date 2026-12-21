# Contributing

Thanks for helping. Security problems: please report privately, see
[SECURITY.md](SECURITY.md).

## Setup

```bash
yarn install
docker compose --profile mongo8 up -d --wait      # MongoDB 8.0 replica set on port 27108
export MED_TEST_MONGODB_URI='mongodb://127.0.0.1:27108/med_test?directConnection=true'
npm test
```

The tests drop their database: never point `MED_TEST_MONGODB_URI` at real
data. Other servers: profiles `mongo6`, `mongo7`, `mongo9` (ports 27106,
27107, 27109). Data lives in tmpfs, so `docker compose … down` leaves nothing.
`test/sharded.spec.ts` runs only when the URI points at a `mongos` (it skips
otherwise). A one-shard cluster, in memory:

```bash
docker network create med-shard
docker run -d --rm --name med-cfg --network med-shard --tmpfs /data/db --tmpfs /data/configdb mongo:8 --configsvr --replSet cfg --port 27017 --bind_ip_all
docker run -d --rm --name med-sh1 --network med-shard --tmpfs /data/db --tmpfs /data/configdb mongo:8 --shardsvr --replSet sh1 --port 27017 --bind_ip_all
docker exec med-cfg mongosh --eval 'rs.initiate({_id:"cfg",configsvr:true,members:[{_id:0,host:"med-cfg:27017"}]})'
docker exec med-sh1 mongosh --eval 'rs.initiate({_id:"sh1",members:[{_id:0,host:"med-sh1:27017"}]})'
docker run -d --rm --name med-mongos --network med-shard -p 127.0.0.1:27140:27017 mongo:8 mongos --configdb cfg/med-cfg:27017 --bind_ip_all --port 27017
docker exec med-mongos mongosh --eval 'sh.addShard("sh1/med-sh1:27017")'
MED_TEST_MONGODB_URI='mongodb://127.0.0.1:27140/med_sharded' npx vitest run
```

| Task | Command |
| --- | --- |
| Lint / format / types | `npm run lint`, `npm run format`, `npm run typecheck` |
| Unit + integration tests | `npm test` (`npm run test:coverage` for the ≥ 90 % gate) |
| Compatibility suite vs 1.2.1 | `npm run compat:install && npm run test:compat` |
| Node × Mongoose × MongoDB matrix | `npm run test:matrix` (Docker), or `MODE=local MONGO_URIS="8.0=mongodb://127.0.0.1:27108/?directConnection=true" npm run test:matrix` |
| Examples and doc samples | `npm run build && npm run test:examples` |
| Benchmarks | `npm run bench`, `MED_BENCH_URI=… npm run bench:compare` |
| API reference | `npm run docs` (writes `docs/api/`) |
| Every release gate | `npm run gates` |

## Changes that need extra care

- **Stored formats** (`src/crypto.ts`): never change how existing values
  are read. A new format gets a new prefix and a decision in docs/ARCHITECTURE.md. Golden fixtures
  (`test/fixtures/golden.json`) must keep passing; regenerate them only to
  add cases, never to make a failing test pass.
- **Public API and behavior**: anything a 1.2.x user could observe needs an
  entry in docs/MIGRATION.md and maintainer approval. Deprecate with a
  one-time warning (`src/warnings.ts`, stable code) before removing, and
  remove only in a major version.

## Adding a cipher or a key source

There is deliberately no plugin interface for ciphers (ADR 0001). A new
cipher means a new envelope version in `src/crypto.ts` (`med3.`), reading
all older versions, golden fixtures, a decision in docs/ARCHITECTURE.md, and a `writeFormat` value. Key
sources are application code: resolve keys before `schema.plugin()`
(examples/custom-key-provider.mjs), or load them at run time with
`createKeyProvider` (ADR 0010, examples/key-provider-kms.mjs).

## Comments and docs

- Explain why, not what: intent, trade-offs, constraints, which attack a
  security choice prevents, which Mongoose versions behave differently.
- Each module starts with a header: responsibility, dependencies, dependents.
- Every export has TSDoc (`@param`, `@returns`, `@throws` with code,
  `@example`, `@since`; `@deprecated` with the replacement). TypeDoc
  validation fails the build on missing docs.
- No secrets or real-looking personal data in code, comments, tests or docs.
- TODO/FIXME only with a reason and an issue link.
- Update comments and docs in the same commit as the code.

## Commits and pull requests

Conventional commits (`feat:`, `fix:`, `docs:`, `chore:`, `test:`), small
and each passing build, lint and tests. Add a changeset for user-facing
changes (`npx changeset`). Fill in the PR template checklist.

CI on a pull request tests the edges of the support range: every Mongoose
line on the oldest and the newest Node.js, and the oldest and newest MongoDB
(20 checks). Pushes to `main` and release branches, a weekly run and a manual
run ("Run workflow" on the `ci` workflow) test every combination (43 checks),
so nothing is released without the full matrix.

The tests run with Vitest 4, which needs Node.js 20 or newer. The package
still supports Node.js 18, so the Node.js 18 jobs (in CI and in
`npm run test:matrix`) install Vitest 3 instead and run the same tests and
configuration with it. Keep tests compatible with both until Node.js 18
support is dropped.

Every tool loads a CommonJS package in its own way, so CI also packs the
package and loads it in Bun, Deno, Next.js 14 to 16, webpack, Rspack, Rollup,
Vite, esbuild, Jest and Vitest (`node scripts/runtimes.mjs`, no database
needed). One job runs the tests that need no database, and some of these
tools, on Windows. The weekly `canary` workflow runs the tests on the next Node.js and
on Mongoose's main branch; a red run there is an early warning and blocks
nothing.
