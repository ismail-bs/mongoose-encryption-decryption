# Releasing

The release and rollback runbook. Only the maintainer publishes. Nothing in
this repository publishes automatically, and no npm token exists anywhere:
the `release` workflow uses npm **trusted publishing** (OIDC) and needs two
approvals by the maintainer: the `npm-publish` environment on GitHub, then
the staged version on npmjs.com (with 2FA). A taken-over GitHub account alone
cannot publish.

Facts below about npm and GitHub were checked on 2026-12-18 against
<https://docs.npmjs.com/trusted-publishers>,
<https://docs.npmjs.com/generating-provenance-statements> and the GitHub
Actions docs. Trusted publishing needs npm CLI ≥ 11.5.1, Node.js ≥ 22.14,
`id-token: write`, and a GitHub-hosted runner; provenance is attached
automatically for a public repository and package. Staged publishing
(<https://docs.npmjs.com/staged-publishing>, checked 2026-12-20) needs npm
CLI ≥ 11.15.0; `npm stage publish <tarball> --tag next --access public
--provenance` was dry-run with npm 11.21.3 on 2026-12-20. Not documented by
npm on that date: whether provenance is attached to a staged version, and
whether staging counts as the first use a new trusted publisher needs within
2 days (if it expires, delete and recreate it).

## Model

- Trunk-based. `main` is protected; work happens on short-lived branches and
  merges by pull request. A `release/1.x` branch exists only if a 1.x
  maintenance release is cut.
- Semver. Every user-facing change adds a changeset (`npx changeset`).
- On every push to `main`, `version-pr` keeps a "chore: version packages"
  pull request up to date (version bump + CHANGELOG). Merging it publishes
  nothing. GitHub does not start workflows for pull requests opened with the
  built-in `GITHUB_TOKEN`, so CI does not run on that PR by itself: close and
  reopen it (or push an empty commit to its branch) to start CI before
  merging. To avoid this, give `changesets/action` a GitHub App token
  (`actions/create-github-app-token`) instead.
- Publishing: **Actions → release → Run workflow** on `main` (or
  `release/1.x`), type the version and the dist-tag, then approve the
  `npm-publish` environment. The workflow runs every gate, packs once,
  checksums, and **stages** that exact tarball on npm. Then approve it on
  npmjs.com → package → **Staged Packages** (2FA); until then nobody can
  install it. The workflow waits up to 2 hours, smoke-tests the public version
  from the registry, and only then creates the tag and the GitHub Release
  (tarball + `SHA256SUMS.txt` attached, notes from CHANGELOG.md). Not approved
  in time: no tag or release; approve or reject on npmjs.com, then re-run the
  failed jobs.

### dist-tags

| Step | Version | dist-tag |
| --- | --- | --- |
| Prereleases of 2.0.0 | `2.0.0-next.N` | `next` (the workflow refuses `latest` for a prerelease) |
| Stable 2.x | `2.0.0`, `2.0.1`, … | `latest` |
| 1.x maintenance (if any) | `1.2.2`, … | `v1` |

`latest` stays on 1.2.1 until you promote 2.0.0.

## Pre-publish gates

All run in CI and locally with one command:

```bash
MED_TEST_MONGODB_URI='mongodb://127.0.0.1:27108/med_gates?directConnection=true' npm run gates
```

format · lint (incl. TSDoc syntax) · types · TypeDoc validation (missing docs fail) · build · publint · arethetypeswrong · size-limit · tarball allowlist (`scripts/check-pack.mjs`) · `npm audit --omit=dev` (high/critical block) · tests with ≥ 90 % coverage · compatibility suite vs 1.2.1 · examples and README samples · clean-room install (CJS, ESM, TypeScript). The Node × Mongoose × MongoDB matrix runs in the `ci` workflow (`npm run test:matrix` locally).

Dev-dependency advisories do not reach users (the package has no runtime
dependencies); the weekly `audit` workflow reports them for review.

## Staged release plan for 2.0.0

1. Merge `upgrade/v2` into `main` by pull request (CI and compat green).
2. Merge the "chore: version packages" PR → `2.0.0-next.0` (prerelease mode
   is already entered: `.changeset/pre.json`). Close and reopen it first so
   CI runs on it (see above).
3. Run **release** with version `2.0.0-next.0`, dist-tag `next`; approve on
   GitHub, then approve the staged version on npmjs.com.
4. Prerelease smoke test (the workflow does it; repeat by hand):

   ```bash
   npm view mongoose-encryption-decryption dist-tags
   npm view mongoose-encryption-decryption@next dist.attestations --json
   MED_TEST_MONGODB_URI='mongodb://127.0.0.1:27108/med_smoke?directConnection=true' node scripts/clean-room.mjs --from-registry 2.0.0-next.0
   ```

   Also try it in one real application on a staging database, including a
   rollback to 1.2.1 with a 1.x-style config.
5. Exit prerelease mode on a branch, open a PR, merge, then merge the new
   version PR → `2.0.0`:

   ```bash
   npx changeset pre exit
   ```

6. Run **release** with version `2.0.0`, dist-tag `latest`; approve on GitHub,
   then approve the staged version on npmjs.com.
7. Post-publish verification (record results in the release report):
   - `npm view mongoose-encryption-decryption@2.0.0` shows the provenance
     attestation; the npm page shows the provenance badge and renders the
     README, badges and links.
   - The GitHub Release `v2.0.0` exists with the tarball and checksum.
   - `node scripts/clean-room.mjs --from-registry 2.0.0` passes.

A compatible 1.x minor first is optional here: 2.0.0 is already
backward-compatible by default. If you still want one (for example to ship
only the 1.2.1 plaintext fix to users who cannot upgrade), branch
`release/1.x` from tag-less commit `8f654aa` (1.2.1) and fix it there. That
commit has no release workflow, so before releasing from it, copy in
`.github/workflows/release.yml`, `.github/actions/mongodb/` and a gates
script that fits the 1.x code (the 2.x gates would fail on it), so the npm
trusted publisher (bound to `release.yml`) accepts the run; then release
with dist-tag `v1`.

## Rollback

Never `npm unpublish`. For a bad version `X` with last good version `G`:

```bash
npm dist-tag add mongoose-encryption-decryption@G latest
npm deprecate mongoose-encryption-decryption@X "Broken: <one-line reason>. Use G or X+1. See <issue URL>."
```

Then fix forward with a patch release through the normal workflow. For a bad
prerelease only `next` needs moving (`npm dist-tag add …@G next` or
`npm dist-tag rm mongoose-encryption-decryption next`). These commands need
your interactive npm session with 2FA; they are not in any workflow.

Who: the maintainer runs the npm commands, edits the GitHub Release to mark
it as bad, and pins an issue with the workaround.

## Data-format incident

If a release writes data that other versions cannot read, or reads data
wrongly:

1. Move `latest` back and deprecate the version (above). Do not ask users to
   run `reencryptAll()` until the cause is understood.
2. Tell users, in a pinned issue and the GitHub Release: which versions, which
   configs (`writeFormat`, `keys` vs `privateKey`), what symptom, and that
   stored data is not lost as long as keys are kept (values are never
   overwritten without being decrypted first).
3. Ship a patch that reads both the correct and the faulty output, plus a
   golden fixture and a compatibility test for the case.
4. Add a CHANGELOG entry describing the incident and the recovery steps.

## Security incident

1. Triage the private report (GitHub Security Advisories) within 7 days.
2. Create a draft advisory and a temporary private fork from it; fix and test
   there (never on a public branch).
3. Agree a disclosure date with the reporter; request a CVE through the
   advisory if warranted.
4. Release the fix (normal workflow, from the merged fix), publish the
   advisory, add a "Security" note to CHANGELOG.md and the README, and
   `npm deprecate` affected versions with the advisory URL.

## Manual setup checklist (maintainer)

None of this is done by the repository; do it once.

**npm** (npmjs.com, signed in as the package owner):

1. Account → Settings → Two-Factor Authentication: enabled for auth and writes.
2. Packages → `mongoose-encryption-decryption` → Settings → **Trusted
   Publisher** → GitHub Actions: owner `ismail-bs`, repository
   `mongoose-encryption-decryption`, workflow `release.yml`, environment
   `npm-publish`. Allowed actions: leave **Allow npm publish** and **Allow
   npm dist-tag** unticked, so this publisher can only stage. Use it within
   2 days (npm expires unused configurations), or recreate it.
3. Same page → Publishing access → "Require two-factor authentication and
   disallow tokens" (trusted publishing keeps working).
4. Revoke any old automation or granular tokens (Account → Access Tokens).
5. Review collaborators (`npm owner ls mongoose-encryption-decryption`).

**GitHub** (repository settings):

1. Settings → Environments → New environment `npm-publish` → Required
   reviewers: yourself; Deployment branches: `main` and `release/*` only.
2. Settings → Rules → Rulesets (or Branches) for `main`: require a pull
   request, require status checks that run on every pull request
   (`ci / Lint, types, docs, package`, `ci / Plan the test matrix`, the
   `compat` jobs, `CodeQL`; not single `test` matrix jobs, since pull requests
   run only part of the matrix), block force pushes and deletions; optionally
   require linear history and signed commits.
3. Settings → Code security: enable secret scanning, push protection,
   Dependabot alerts and security updates, private vulnerability reporting,
   and CodeQL (the `codeql` workflow is included).
4. Settings → Actions → General: workflow permissions "Read repository
   contents" (the workflows request more per job), allow GitHub Actions to
   create pull requests (for `version-pr`).
5. Optional: Settings → Pages → Source "GitHub Actions" to enable the `docs`
   workflow.
6. About (repo home → ⚙):
   - Description: `Field-level encryption plugin for Mongoose: AES-256-GCM, key rotation, equality search on encrypted fields, nested objects and arrays, TypeScript.`
   - Topics: `mongoose mongoose-plugin mongodb encryption field-level-encryption aes-256-gcm aes-gcm decryption key-rotation blind-index searchable-encryption data-protection pii nodejs typescript security crypto`
