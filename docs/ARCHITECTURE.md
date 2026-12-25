# Architecture

How `mongoose-encryption-decryption` 2.x is built. Keep this file in sync
with the code: a change to a module's responsibility updates this page in
the same commit.


## Components

```mermaid
flowchart LR
  subgraph App["Your application"]
    Code["Models, queries, documents"]
  end
  subgraph Mongoose
    Hooks["Hooks, casting, setters,\nvalidation, defaults"]
    Coll["Model collection\n(NativeCollection)"]
  end
  subgraph Plugin["mongoose-encryption-decryption"]
    P["plugin.ts\noptions, registry, proxy, statics"]
    E["engine.ts\nrewrite documents, filters,\nupdates, results"]
    PI["pipeline.ts\nfollow fields through\naggregation stages"]
    C["crypto.ts\nKeyRing: formats, keys,\nblind index, value codec"]
    PA["paths.ts\npath compiler (once per schema)"]
    K["keys.ts\nkey provider (load, refresh),\ntenant key provider (cache per tenant)"]
    CI["cipher.ts\nfield cipher (no model)"]
    ER["errors.ts / warnings.ts"]
  end
  Driver["MongoDB Node.js driver"]
  DB[("MongoDB")]

  Code --> Hooks --> Coll
  Coll -. "replaced by" .-> P
  P --> E --> C
  E --> PI --> PA
  P --> PA
  P --> K
  CI --> P
  P --> Driver --> DB
  C --> ER
  E --> ER
```

| Module | Responsibility | Depends on |
| --- | --- | --- |
| `src/index.ts` | Public API surface only | all below (re-exports) |
| `src/plugin.ts` | Validates options once at `schema.plugin()`; records each plugin use as a schema static (so it survives `clone()`, `add()`, discriminators); puts a proxy in front of the model's collection, and checks before every operation that it is still there ([ADR 0022](#adr-0022)); defines the statics | engine, crypto, paths, errors, warnings |
| `src/engine.ts` | Pure rewriting of plain objects: encrypt a document, transform a filter / update / aggregation pipeline, decrypt results, plan re-encryption. Never mutates its input. Tracks the `_id` of the document in hand to bind values (`bindToDocument`), and its tenant (`tenantKeys`: the tenant field of the document, or an equality in the filter) to pick that tenant's key ring; gets the key ring through a function, so a key provider can replace it | crypto, paths, errors |
| `src/pipeline.ts` | Follows the encrypted fields through the stages of an aggregation: where `$match` can be rewritten, where MongoDB would compute with encrypted text (warning), and what `$merge` / `$out` would write ([ADR 0023](#adr-0023)) | paths, crypto, errors, warnings |
| `src/crypto.ts` | `KeyRing`: v2 envelope (AES-256-GCM), v1 format (read always; write in rollback-safe mode), passphrase derivation, blind index (HMAC-SHA-256), value encoding with types | Node `crypto`, Mongoose's BSON (lazy, optional) |
| `src/paths.ts` | Compiles the field list against the schema into a path tree, once; validates paths; adds blind-index indexes to the schema; derives the field list of `encryptAllExcept` | errors |
| `src/keys.ts` | Key providers: load key material at run time, keep the last good set, refresh on a timer, let every user check a new set first; fail closed. Tenant key providers: load each tenant's keys on demand into a bounded, optionally expiring cache (`tenantKeys`, [ADR 0014](#adr-0014)) | crypto, errors, warnings |
| `src/diagnostics.ts` | `diagnostics_channel` events: reads (`DECRYPT`), decryption errors, key loads, re-encryption runs; collected only while someone subscribes | — |
| `src/cipher.ts` | `createFieldCipher`: the engine on plain objects without a model (schemaless, or with a schema for identical results) | plugin (shared engine builder), engine, paths |
| `src/errors.ts` | Error classes with stable codes | — |
| `src/warnings.ts` | One-time `process.emitWarning` with stable codes | — |

## Why the driver boundary

1.x used document and query hooks (`pre('save')`, `post('find')`, …). Hooks
see different objects per operation, differ between Mongoose versions, and
miss whole paths: 1.2.1 never encrypted `updateMany` and stored `$set`
values in plaintext (found by the compatibility suite). 2.x instead wraps
the collection object every model uses to talk to the driver
(`wrapModel` → `createProxy`). Every write and every read passes there,
after Mongoose has done its own work on plain values. See
[ADR 0002](#adr-0002).

Invariants:

- Paths are compiled once, when the plugin is added; later changes to the
  schema are not picked up.
- The engine works on copies: a document in memory never holds encrypted
  values, and a failed write leaves the document's plain values in place.
- Each value is encrypted with one cipher call; nonces come from a pooled
  CSPRNG buffer (one `randomFillSync` per 512 nonces), every nonce used once.

## Write path

```mermaid
sequenceDiagram
  participant App
  participant M as Mongoose
  participant P as Proxy (plugin.ts)
  participant E as Engine
  participant K as KeyRing
  participant D as Driver / MongoDB
  App->>M: doc.save() / updateMany(filter, update)
  M->>M: hooks, cast, setters, defaults, validate (plain values)
  M->>P: collection.insertOne / updateMany(...)
  P->>E: encryptDocument / transformFilter / transformUpdate
  E->>K: encrypt(value, fieldPath) per value
  K-->>E: med2.<keyId>.<nonce|ciphertext|tag>  (or 1.x format in v1 mode)
  E->>K: blindIndex(path, value) for searchable fields
  E-->>P: rewritten copy (refuses $inc, $regex, sort on encrypted fields)
  P->>D: driver call with encrypted data
```

## Read path

```mermaid
sequenceDiagram
  participant App
  participant M as Mongoose
  participant P as Proxy (plugin.ts)
  participant E as Engine
  participant K as KeyRing
  participant D as Driver / MongoDB
  App->>M: Model.find(filter).lean()
  M->>P: collection.find(filter)
  P->>E: transformFilter (equality → blind index)
  P->>D: driver find
  D-->>P: stored documents / cursor batches
  P->>E: decryptInPlace + hideIndexes
  E->>K: decrypt(value, strict, fieldPath)
  K-->>E: plain typed value, or DecryptionError (wrong key, tampered, moved)
  P-->>M: plain documents
  M-->>App: documents (hydrated or lean)
```

With `tenantKeys`, the engine takes each result's tenant field and asks the
tenant key provider for that tenant's ring (loaded beforehand by an async
hook or `ready()`, since this path is synchronous). With `decrypt: false`
(lean reads only), the proxy returns results as stored and skips this. When
someone subscribes to `DiagnosticChannels.DECRYPT`, each decrypted document
publishes one read event.

## Stored formats

| Format | Written when | Shape |
| --- | --- | --- |
| v2 | `keys` configs, `fields` configs, or `writeFormat: 'v2'` | `med2.<keyId>.<base64url(nonce[12] \| ciphertext \| tag[16])>`; AAD = `med2.<keyId>\n<fieldPath>` |
| v2, bound | `bindToDocument: true` or `'require'` | `med2d.<keyId>.<base64url(nonce[12] \| ciphertext \| tag[16])>`; AAD = `med2d.<keyId>\n<fieldPath>\n<encoded _id>` |
| v1 | default for `encodedFields` + `privateKey` configs; `writeFormat: 'v1'` | `hex(iv[16]) @ hex(AES-256-CBC ciphertext)`, exactly as 1.2.x |

See [ADR 0003](#adr-0003) and
[SECURITY-MODEL.md](SECURITY-MODEL.md).

## Decisions
The design decisions behind 2.x, one per section: context, options, the
decision and its trade-offs. A new decision gets the next number here; a
changed one is edited in place, with its date.

- [ADR 0001: AES-256-GCM as the cipher](#adr-0001)
- [ADR 0002: Encrypt at the driver boundary, not in document hooks](#adr-0002)
- [ADR 0003: Versioned ciphertext envelope](#adr-0003)
- [ADR 0004: Keys and passphrase derivation](#adr-0004)
- [ADR 0005: Supported version policy](#adr-0005)
- [ADR 0006: Compatibility approach for 1.x users](#adr-0006)
- [ADR 0007: Release process](#adr-0007)
- [ADR 0008: Blind index for equality search](#adr-0008)
- [ADR 0009: Optional binding of values to their document](#adr-0009)
- [ADR 0010: Key providers (keys loaded at run time)](#adr-0010)
- [ADR 0011: Field cipher without a model](#adr-0011)
- [ADR 0012: Encrypt everything except listed fields](#adr-0012)
- [ADR 0013: Audit events and a key CLI](#adr-0013)
- [ADR 0014: Keys per tenant (`tenantKeys`)](#adr-0014)
- [ADR 0015: Read audit event and `decrypt: false`](#adr-0015)
- [ADR 0016: Changing the search key](#adr-0016)
- [ADR 0017: `decryptAll()`](#adr-0017)
- [ADR 0018: Searchable fields inside arrays](#adr-0018)
- [ADR 0019: `encryptionStatus()`](#adr-0019)
- [ADR 0020: Searching by the start or end of a value](#adr-0020)
- [ADR 0021: Decrypted change streams](#adr-0021)
- [ADR 0022: Other plugins in front of the collection](#adr-0022)
- [ADR 0023: Following fields through aggregation stages](#adr-0023)

<a id="adr-0001"></a>

### ADR 0001: AES-256-GCM as the cipher

Status: accepted (2.0.0). Date: 2026-12-18.

#### Context
1.x used AES-256-CBC without a MAC (configurable through `ALGORITHM`), so
stored values could be modified without detection. Users need confidentiality
and integrity, from Node.js built-ins only (no native add-ons).

#### Options
1. AES-256-CBC + HMAC-SHA-256 (encrypt-then-MAC): two keys, two passes, easy to get wrong.
2. AES-256-GCM: AEAD in OpenSSL, one pass, hardware-accelerated, in every supported Node.js.
3. XChaCha20-Poly1305: larger nonce, but not in Node.js `crypto` (needs a dependency).
4. AES-256-GCM-SIV: misuse-resistant, not available in Node.js `crypto`.

#### Decision
AES-256-GCM, 96-bit random nonce, 128-bit tag, key id and field path as AAD.

#### Trade-offs
Random 96-bit nonces limit one key to about 2³² encryptions (birthday bound);
documented in SECURITY-MODEL.md with rotation advice. A cipher abstraction
(`CipherProvider`) was not added: one cipher, versioned by the envelope
prefix, keeps the code small; a future cipher gets a new prefix (`med3.`).

<a id="adr-0002"></a>

### ADR 0002: Encrypt at the driver boundary, not in document hooks

Status: accepted (2.0.0). Date: 2026-12-18.

#### Context
1.x registered `pre/post` hooks per operation. The compatibility suite showed
the consequences in 1.2.1: `$set` updates and `updateMany` stored plaintext,
errors skipped remaining fields, numbers and subdocuments were dropped, and
Mongoose 9 crashed the save hook.

#### Options
1. Fix and extend the hooks per operation and per Mongoose version.
2. Wrap the model's collection (the object Mongoose uses to call the driver)
   and rewrite every driver call and result.
3. MongoDB driver auto-encryption (CSFLE): needs `mongodb-client-encryption`,
   a KMS and, for automatic mode, Enterprise or Atlas.

#### Decision
Option 2. Mongoose finishes its own work (casting, setters, defaults,
validation, user hooks) on plain values first; every write and read path
passes one place.

#### Trade-offs
Depends on Mongoose internals (`$__collection`, `NativeCollection`), so every
Mongoose line is tested in CI; Mongoose < 6.6 is refused with a clear error.
Mongoose 6 reassigns `$__collection` after creating the collection, so the
wrapper is an accessor that wraps whatever is assigned. Models that Mongoose
derives from another one (`mongoose.model(name, undefined, collection)`)
inherit that accessor: an assignment through them makes a property of their
own, as it would without the accessor (2.1.1; before, it changed the first
model). On Mongoose 6 to 8 they also get an `insertMany` of their own, because
Mongoose ties the inherited one to the first model once a hook exists.
Access around the model (`connection.db.collection`) is not covered (documented).

<a id="adr-0003"></a>

### ADR 0003: Versioned ciphertext envelope

Status: accepted (2.0.0). Date: 2026-12-18.

#### Context
1.x stored `hex(iv)@hex(ciphertext)`: no version, no key id, no integrity.
Rotation and format evolution need both.

#### Decision
`med2.<keyId>.<base64url(nonce | ciphertext | tag)>`. The plaintext starts
with one type byte (string, number, boolean, date, buffer, bigint, BSON,
JSON) so values keep their type. AAD = `med2.<keyId>\n<fieldPath>`.

#### Options considered for binding
Binding the document `_id` as AAD would stop copying values between
documents, but updates by filter (`updateMany`, upserts) cannot know the
`_id` before sending. Rejected as the default, to keep full operation
coverage. Later added as an opt-in (`bindToDocument`, its own `med2d.`
prefix) for users who prefer that protection over `updateMany`: see
[ADR 0009](#adr-0009).

#### Trade-offs
A string prefix (not a BSON binary subtype) keeps values readable in any
tool and works in every field type; costs ~33% base64 overhead.

<a id="adr-0004"></a>

### ADR 0004: Keys and passphrase derivation

Status: accepted (2.0.0). Date: 2026-12-18.

#### Context
1.x took a passphrase and used the first 32 hex characters of its SHA-256 as
an ASCII key: 128 bits of strength, no stretching.

#### Decision
- Primary input: `keys`, each 32 random bytes with an id (`generateKey()`).
- `privateKey` stays (compatibility): v2 values use scrypt (Node defaults
  N=16384, r=8, p=1) with fixed, purpose-separated salts
  (`…/v2/encryption`, `…/v2/search`), cached per process.
- The 1.x derivation is kept only to read and (in v1 mode) write 1.x values.

#### Options
HKDF (fast; wrong for low-entropy passphrases), PBKDF2 (weaker than scrypt
per cost), Argon2 (not in Node.js `crypto`), random salt stored per value
(would need the salt in every value or a key store).

#### Trade-offs
A fixed salt makes equal passphrases yield equal keys across deployments;
acceptable because `keys` is the recommended path and passphrases should be
unique. No per-operation async key lookup: it would put a network call on
every query. (Superseded in part by [ADR 0010](#adr-0010): keys
can now be loaded at run time and refreshed by a key provider, still not per
operation.)

<a id="adr-0005"></a>

### ADR 0005: Supported version policy

Status: accepted (2.0.0), approved by the maintainer 2026-12-18.

#### Context
Checked 2026-12-18. Node.js 18 and 20 are end of life (2025-04-30,
2026-04-30); 22 and 24 are maintenance LTS; 26 is active LTS. MongoDB 6.0
is end of life (2025-07-31); 7.0, 8.0, 9.0 are supported. Mongoose 6 is
supported until 2027-02-01, 7 until 2027-11-01; 8 and 9 are maintained.
Sources: <https://github.com/nodejs/Release> (schedule.json),
<https://www.mongodb.com/legal/support-policy/lifecycles>,
<https://mongoosejs.com/docs/version-support.html>,
<https://mongoosejs.com/docs/compatibility.html>.

#### Decision
- `engines.node: >=18` (no drop); CI tests 18, 20, 22, 24, 26.
- Peer `mongoose: ^6.6.0 || ^7.0.0 || ^8.0.0 || ^9.0.0`, wider than 1.2.1
  (`^7.4.1`). Mongoose 6 and 7.0–7.3 ship MongoDB drivers that lose errors
  thrown in a cursor transform; a cursor guard handles them
  (`decryptingCursor` in src/plugin.ts). Mongoose 6 also replaces the model
  collection after creating it; the wrapper re-wraps it. Below 6.6 is refused
  at runtime: Mongoose and its driver use different BSON copies there, so
  ObjectIds in encrypted objects come back as the wrong class, and 6.0.x can
  hang on a value that cannot be decrypted. CI tests the oldest (6.6.0,
  7.0.0) and latest release of each line.
- MongoDB 6.0, 7.0, 8.0, 9.0 tested.
- Dropping a line needs a deprecation notice first and a major release.

#### Trade-offs
Testing EOL runtimes costs CI time but avoids silently breaking users.

<a id="adr-0006"></a>

### ADR 0006: Compatibility approach for 1.x users

Status: accepted (2.0.0), approved by the maintainer 2026-12-18.

#### Context
The policy: v2 must read all 1.x data, by default keep writing data 1.2.x can
read, deprecate before removing, and never silently re-encrypt.

#### Decision
- `writeFormat` option. Default `'v1'` only for configs 1.2.x itself can run
  (`encodedFields` + `privateKey`, no `keys`); `'v2'` for anything using new
  options. One `MED_SEC001` warning explains the upgrade path.
- v1 environment variables honoured with `MED_DEP001`.
- `encodedFields` keeps 1.x leniency (empty, undeclared, duplicates → warn).
- Migration is explicit: `reencryptAll()` with `dryRun`, `batchSize`,
  resumable `filter`, optimistic concurrency (skips changed documents).
- Verified by a compatibility suite against 1.2.1 from npm plus golden fixtures.

#### Trade-offs
Keeping the weak format as a default contradicts "never keep writing weak
formats by default"; rollback safety was chosen because it is the more
specific rule for data. The default flips in 3.0.0 unless decided otherwise.

<a id="adr-0007"></a>

### ADR 0007: Release process

Status: accepted (2.0.0), approved by the maintainer 2026-12-18.

#### Decision
- Trunk-based: protected `main`, short-lived branches, `release/1.x` only if
  a 1.x maintenance release is needed.
- Changesets (not release-please): explicit per-PR release notes, a
  prerelease mode (`changeset pre enter next`) for `2.0.0-next.N`, and no
  need for strict conventional-commit history in a repo whose history is not
  conventional. Conventional commits are still the convention.
- Publishing only from the manual `release` workflow, gated by the protected
  `npm-publish` environment, with npm trusted publishing (OIDC, no token) and
  provenance. Prereleases on `next`; promote to `latest` after the registry
  smoke test. Rollback with `npm dist-tag` and `npm deprecate`, never
  `npm unpublish`.

#### Trade-offs
Manual dispatch is slower than publish-on-merge but keeps a human approval on
every release, which the maintainer asked for.

<a id="adr-0008"></a>

### ADR 0008: Blind index for equality search

Status: accepted (2.0.0). Date: 2026-12-18.

#### Context
Randomized encryption makes queries impossible; users need lookups by email
or ID number.

#### Decision
Opt-in per field: HMAC-SHA-256(searchKey, path ‖ 0x00 ‖ typed value) stored in
`<field>__bidx`, indexed (optionally unique), filters rewritten for `$eq`,
`$ne`, `$in`, `$nin`; optional `normalize`.

#### Options
Deterministic encryption of the value itself (leaks the same, but couples
search and confidentiality keys); order-preserving encryption (leaks order;
rejected); MongoDB Queryable Encryption (needs Enterprise/Atlas for automatic mode).

#### Trade-offs
Equal values are linkable; low-cardinality fields can be guessed by
frequency. Documented in QUERYING.md; never the default.

<a id="adr-0009"></a>

### ADR 0009: Optional binding of values to their document

Status: accepted (2.0.0), requested by the maintainer 2026-12-18. Date: 2026-12-18.

#### Context
v2 values are bound to their field and key id, not to their document
(ADR 0003). Someone with write access to the database but no key can copy an
encrypted value from one document into the same field of another, and it
decrypts there: one user's data shown on, or acted on through, another
user's record. mongoose-encryption prevents this by authenticating with
`_id`.

#### Decision
Opt-in `bindToDocument: true | 'require'`, default `false`.
- Bound values: `med2d.<keyId>.<base64url(nonce | ciphertext | tag)>`, same
  AES-256-GCM. AAD = `med2d.<keyId>\n<path>\n<encoded _id>`. The `_id` is
  encoded exactly as stored, with its BSON type (binary data with its
  subtype), never cast: an ObjectId and its hex string, a number and its
  text, or a UUID and the same bytes of another subtype bind differently.
  An early version cast stored ids through the schema; a review showed that
  this let a copied value decrypt in a document whose `_id` has another
  type but casts to the victim's, so casting was removed (regression test in
  test/bind-to-document.spec.ts).
- Numbers are the exception when reading: MongoDB returns a `BigInt` or
  `Double` `_id` as a plain number, so the type it was written with is not
  known. The other number types with exactly the same value are tried too
  (`numericBindings`, since 2.1.3; before, such values could not be read).
  No copied value gets through: equal numbers of any type are one `_id` to
  MongoDB, so a collection cannot hold a second document with it.
- A distinct prefix (not a flag inside the ciphertext): a reader knows which
  AAD to use before decrypting, and the prefix is authenticated, so a bound
  value renamed to `med2.` fails.
- Writes take the `_id` from the document (inserts, saves), or from a filter
  that names exactly one (`{ _id: x }`, `{ _id: { $eq: x } }`) for updates and
  replaces. Otherwise, writing a bound field throws `UnsupportedOperationError`
  before anything is sent.
- Reads take `_id` from the result. A projection with `_id: 0` is sent
  without that exclusion and `_id` is removed after decryption. `distinct` on
  a bound field throws; aggregations that drop or regroup `_id` fail with
  `DecryptionError`.
- Migration: `true` still reads unbound values; `reencryptAll()` binds them;
  `'require'` rejects unbound encrypted values. Re-encryption never unbinds a
  bound value, also with the option off.
- Not combinable with the v1 write format.

#### Options
Whole-document authentication like mongoose-encryption (a MAC over all
encrypted and chosen readable fields): covers readable fields too, but every
partial update would need the whole document. Binding inside every value
keeps partial `$set` by `_id` working. Binding by default: would break
`updateMany` and upserts for everyone.

#### Trade-offs
Bound fields lose `updateMany` by other filters, upserts without `_id`, and
`distinct`. Plain JSON turns an ObjectId `_id` into a string, which then no
longer matches: bound values sent as JSON need EJSON (or the `_id` revived
to its type) to be decrypted with the field cipher. Readable fields are not covered. Golden fixtures:
`test/fixtures/golden-bound.json`.

The collection is not part of the binding: a value copied to the same field
of a document with the same `_id` in another collection decrypts there
(found in review, 2026-12-19; adding it would be a new format).

<a id="adr-0010"></a>

### ADR 0010: Key providers (keys loaded at run time)

Status: accepted (2.0.0), requested by the maintainer 2026-12-18. Date: 2026-12-18.

#### Context
`keys` must be known when `schema.plugin()` runs. Applications that keep
data keys wrapped by a KMS (envelope encryption), or that rotate keys
without a restart, had to write that plumbing themselves.

#### Decision
`createKeyProvider({ load, refreshInterval?, onError? })`, passed as
`keyProvider` (plugin and field cipher). `load` returns `[{ id, key }]` or
`{ keys, searchKey }`; the package has no KMS dependency.
- Fail closed: until a load succeeded, any read or write of an encrypted
  value throws `KeysUnavailableError` (`ERR_MED_KEYS`).
- A new set is committed only if every user of the provider accepts it (each
  builds its key ring with it: malformed keys, a reserved id, a missing search
  key for searchable fields are rejected). A failed or rejected refresh keeps
  the previous set and is reported to `onError`, or as warning `MED_KEY001`
  without the error text.
- A load that drops the search key in use is refused (all stored hashes
  depend on it); it changes through a list ([ADR 0016](#adr-0016)). Leaving
  it out of a later load keeps the loaded one.
- The engine reads its key ring through a function and rebuilds it when the
  provider's version changes, so models created before the first load work.
- The refresh timer is `unref()`ed; `close()` stops it. `refreshInterval`
  is limited to 2³¹−1 ms (above it, Node.js would fire every 1 ms).
- `loadTimeout` (default 30 s) ends a `load` that never answers, so a hung
  KMS call cannot block every later refresh.
- `refresh()` while a load runs queues one more load after it, so keys
  rotated during a slow load are not missed.
- Checks are held through a weak reference to their owner (model engine or
  cipher), so a discarded cipher no longer vetoes rotations; a setup that
  fails registers no check.
- Loaded keys (including Buffers) are copied, so the caller changing its
  objects afterwards does not change the keys in use; every set is also
  validated by the provider itself.

#### Options
Async plugin registration (would change Mongoose's synchronous
`schema.plugin` contract); a per-operation `getKey()` callback (a KMS call
per value: slow, and a failure mode per operation); bundling KMS SDKs (heavy
dependencies, picks vendors).

#### Trade-offs
Data keys are in process memory once loaded, as with `keys`; only the KMS
master key stays outside. Operations right after start fail until
`ready()` resolved; applications must await it.

<a id="adr-0011"></a>

### ADR 0011: Field cipher without a model

Status: accepted (2.0.0), requested by the maintainer 2026-12-18. Date: 2026-12-18.

#### Context
Protected data also leaves through queues, exports, backups and services
that use the plain MongoDB driver. `Model.encryptFields` / `decryptFields`
need a model.

#### Decision
`createFieldCipher(options)` returns `encrypt`, `decrypt` (copies, never the
input), `encryptValue`, `decryptValue`, `blindIndex`. It uses the same engine
builder as the plugin, so the format is identical.
- Without `schema`, a schemaless path tree is used: each listed path is one
  value (an array is encrypted whole). No Mongoose import is needed for that.
- With `schema`, results equal the plugin's for that schema (arrays of
  values element by element, setters, search hashes); `searchable` and
  `encryptAllExcept` need it. The schema is not changed (no indexes added).
- `keyProvider` and `bindToDocument` behave as in the plugin.

#### Options
A separate format for non-Mongoose use (two formats to secure and read);
exposing `KeyRing` (internal; no path or type handling).

#### Trade-offs
Without a schema, an array field written by the cipher differs from one
written by a model with an array-of-values schema; pass the schema to share
array fields.

<a id="adr-0012"></a>

### ADR 0012: Encrypt everything except listed fields

Status: accepted (2.0.0), requested by the maintainer 2026-12-18. Date: 2026-12-18.

#### Context
With `fields`, a sensitive field that someone forgets to list (or adds
later) is stored readable, silently. mongoose-encryption encrypts every
field except excluded ones by default.

#### Decision
`encryptAllExcept: string[]`, an alternative to `fields`. The field list is
derived from the schema when the plugin is added: every declared field,
through nested objects, subdocuments and arrays of subdocuments, except the
listed paths (and everything below them), `_id` at every level, the version
key, the discriminator key and the timestamp fields. Fail-safe rules:
- a listed path that is not in the schema throws (a typo must not leave the
  intended field readable);
- a non-strict schema is refused (undeclared fields could not be known);
- a discriminator whose own fields are neither encrypted nor listed by any
  plugin on its schema throws at model creation;
- indexed fields that are not listed throw (existing check, with a hint);
- subdocuments with embedded discriminators (their fields are not in the
  schema) or a non-strict schema, and schemas that contain themselves, are
  refused unless listed,
  also when the discriminator is added after the plugin (checked again when
  the model is created).

- at write time, a field that is neither encrypted nor listed as readable
  (possible with `{ strict: false }`, `Model.collection`, update pipelines
  or the field cipher) throws `UnsupportedOperationError`; update pipelines
  may only use `$set`/`$addFields`/`$unset` stages.

#### Options
Encrypting timestamps too: Mongoose adds their paths after the plugin runs,
and they are commonly sorted by; they stay readable (use `fields` to encrypt
them). Encrypting undeclared fields of non-strict schemas: possible only by
encrypting unknown keys at write time, which changes queries on them
unpredictably; refused instead.

#### Trade-offs
Filters, sorts and populates on fields that are not listed fail loudly
(`ERR_MED_UNSUPPORTED`), so users add those fields to the list.

<a id="adr-0013"></a>

### ADR 0013: Audit events and a key CLI

Status: accepted (2.0.0). Date: 2026-12-19.

#### Context
Operators need to know when encrypted data cannot be read (tampering, a
wrong key, a value copied between documents), when keys load or fail, and
how re-encryption runs went, without the package logging anything itself.
Users also had to write a `node -e` one-liner to create a key.

#### Decision
- Events through Node.js `diagnostics_channel` on stable channel names
  (`DiagnosticChannels`): decrypt errors `{ model?, path?, keyId?, code }`,
  key loads `{ keyIds, version }`, failed loads `{ code?, keysInUse }`,
  `reencryptAll` summaries. Published only when someone subscribes; never
  values, keys or error messages written by user code. A decrypt error is
  published once, where it leaves the plugin or cipher.
- A `bin` entry, `mongoose-encryption-decryption generate-key [--count n]
  [--format base64|hex]`: keys to stdout only (pipe into a secret manager),
  advice to stderr on a terminal, nothing written to disk.

#### Options
Callback options (`onDecryptError` …): an API surface per event and a place
for user code inside the read path. A logger dependency: picks a library and
risks logging data.

#### Trade-offs
`diagnostics_channel` rethrows a subscriber's error as an uncaught
exception (Node.js behavior); documented. No event for every successful
read (volume; use APM tracing for that).

Amended 2026-12-19 by [ADR 0015](#adr-0015): a
read event (`DECRYPT`) was added after all, for access logs.

<a id="adr-0014"></a>

### ADR 0014: Keys per tenant (`tenantKeys`)

Status: accepted (2.0.0). Date: 2026-12-19.

#### Context
SaaS applications keep many customers ("tenants") in one collection. When a
customer leaves, or asks for their data to be erased, deleting their
documents does not reach backups, replicas being rebuilt, or exports. With
one key for everyone, anyone who later holds that key and an old backup can
still read the departed customer's data. With a key per tenant, deleting
that tenant's key makes every copy of their encrypted values unreadable
("crypto-shredding"), without touching backups. Neither mongoose-field-
encryption nor mongoose-encryption documents per-tenant keys
([COMPARISON.md](COMPARISON.md)).

#### Decision
- A `tenantKeys: { field, provider }` option. `field` is a top-level,
  readable String/Number/ObjectId path; `provider` comes from
  `createTenantKeyProvider({ load(tenantId), maxTenants?, maxAge?,
  loadTimeout? })`. `load` returns the tenant's keys (and its own search
  key), or `null` once they were deleted.
- One `KeyRing` per tenant, built from that tenant's keys only. The stored
  format is unchanged (`med2.` / `med2d.`): the key id inside each value
  names a key of the tenant's ring, so a value copied into another tenant's
  document fails with `DecryptionError` (the other ring lacks the key).
- The engine stays synchronous (it runs where Mongoose hands data to the
  driver, and cursor transforms are synchronous). It takes the tenant from
  the document, or from an equality in the filter, and the key ring from
  the provider's cache. Async hooks (`save`, queries, `aggregate`) load the
  keys a document or filter names first; `provider.ready(tenantId)` covers
  what hooks cannot see (populate, `bulkWrite`, `insertMany`, reads across
  tenants). Missing keys fail closed with `KeysUnavailableError`.
- `save()` must name the tenant of an existing document: the plugin adds
  the tenant field to the schema's `shardKey`, which Mongoose (6.6–9,
  checked) adds to the filter of `save()` with the value the document was
  loaded with. Queries always return the tenant field, even when the
  projection leaves it out, so that value exists.
- The tenant field cannot be changed by an update (except `$set` or
  `$setOnInsert` to the tenant the filter names): values encrypted with one
  tenant's keys would sit under another tenant. Replacing the document
  encrypts everything again with the new tenant's keys.
- Search hashes use a search key per tenant, so they are shredded too;
  queries on searchable fields must name the tenant.
- When the filter's tenant chooses the keys of an update, matching must be
  exact, or `{ tenantId: 'acme' }` could match a document of `ACME`. An
  update with a non-simple collation option is refused; otherwise the
  plugin sends `collation: { locale: 'simple' }`, because a default
  collation set on the collection itself is not visible to the plugin
  (found in review, 2026-12-19). Updates that write no encrypted value keep
  the collection's collation.
- The failure cache and the cache of keys are both capped at `maxTenants`:
  tenant ids can come from requests, so made-up ids must not grow memory.

#### Options
- Bind the tenant id into the AAD (a new format): would also detect a value
  moved between tenants that share key material, but needs a new stored
  format; separate keys already stop the move for distinct keys.
- Derive tenant keys from one master key (HKDF): no KMS call per tenant, but
  a derived key cannot be deleted while the master exists, which defeats
  shredding.
- Async key loading inside the collection proxy: impossible for cursors,
  whose transform is synchronous.

#### Trade-offs
- Operations hooks cannot see need `ready()` first; documented, and they
  fail loudly (never write plaintext, never use another tenant's keys).
- A key cached in a process stays usable there until `forget()` or `maxAge`;
  copies of a key made before it was deleted still work.
- Readable fields (names, ids, timestamps) are not shredded.
- The `shardKey` addition is visible to Mongoose; with real sharding by
  another key, the tenant field becomes part of the `save()` filter, which
  only narrows it (the document has that tenant).

<a id="adr-0015"></a>

### ADR 0015: Read audit event and `decrypt: false`

Status: accepted (2.0.0). Date: 2026-12-19.

#### Context
Health and finance applications must often answer "who read this record's
sensitive fields, and when" (access logs). ADR 0013 left successful reads
out for volume. Separately, exports, backups and admin lists sometimes need
the stored, encrypted form, without plaintext ever entering memory.

#### Decision
- A `DiagnosticChannels.DECRYPT` channel: one event per document whose
  encrypted fields were decrypted, `{ model, operation, documentId, paths }`.
  The paths are collected only while someone subscribes, so the read path
  costs nothing otherwise. `documentId` is the `_id`: an access log has to
  name the record; it is an identifier, not an encrypted field, and the
  docs say to treat events as personal data where `_id`s are personal. The
  event runs in the async context of the query, so `AsyncLocalStorage`
  gives the user (tested on every Mongoose line). The drivers of Mongoose 6
  and 7.0 to 7.3 call callbacks and cursor transforms from the connection
  pool's context, so while someone listens, the plugin binds them to the
  caller's context (`AsyncResource.bind`); without a listener nothing
  changes.
- A `decrypt: false` read option for `find`, `findOne` and `aggregate`:
  results exactly as stored. It requires `lean()`, because a Mongoose
  document of encrypted values could be saved, which would encrypt the
  encrypted text again. Write operations refuse it. The option is removed
  before the driver sees it.

#### Options
A callback option on the plugin (`onDecrypt`): per-schema configuration and
user code inside the read path; the channel is what ADR 0013 already chose.

#### Trade-offs
Volume: an application that reads many documents and subscribes gets many
events; filter in the subscriber. Results of `decrypt: false` written back
with `create`/`insertMany` would be encrypted twice; documented.

<a id="adr-0016"></a>

### ADR 0016: Changing the search key

Status: accepted (2.1.0). Date: 2026-12-21.

#### Context
Encryption keys rotate without downtime (each value names its key). The
search key did not: after changing it, searches missed every document until
`reencryptAll()` had rebuilt all hashes.

#### Decision
`searchKey` also takes a list. The first key makes hashes; filters look for
the hashes of all keys. `reencryptAll()` needed no change: it rebuilds every
hash that is not the first key's. With one key, the filters sent are exactly
those of 2.0. A key provider accepts a new list only if the key that was
making hashes is still in it.

#### Options
A key id stored with each hash: a new stored format, and queries would still
need every key. A second hash field during the change: more indexes and a
migration of its own. Both rejected.

#### Trade-offs
A unique index cannot see a duplicate across two keys; it surfaces as
`E11000` in `reencryptAll()`. Documented, with stopping writes as the way to
avoid it. `$in` with one hash per key costs a little more per query while the
list has several keys.

<a id="adr-0017"></a>

### ADR 0017: `decryptAll()`

Status: accepted (2.1.0). Date: 2026-12-21.

#### Context
There was no supported way to stop encrypting a field or to leave the
package; users had to write a script that touches every sensitive value.

#### Decision
`Model.decryptAll({ confirmPlaintext: true, fields? })`: the same loop as
`reencryptAll()` (batches in `_id` order, the old value in the write's
filter, `dryRun`, resume, `continueOnError`), writing plain values with their
type and removing the hashes. It is refused without the confirmation, for a
field that is not encrypted, and with `requireEncrypted`. It publishes
`DiagnosticChannels.DECRYPT_ALL`. New statics do not replace a static of the
same name that the schema already has.

#### Options
A documented script only: every user would repeat the hard parts (types,
bound values, tenants, concurrent changes). An option that makes the plugin
write plain values while running: a configuration mistake away from storing
everything readable; rejected.

#### Trade-offs
Writes have to stop during the last run, since the plugin keeps encrypting. A
plain value that itself looks like an encrypted one (`med2.…`) fails to read
in a second run.

<a id="adr-0018"></a>

### ADR 0018: Searchable fields inside arrays

Status: accepted (2.1.0). Date: 2026-12-21. Extends [ADR 0008](#adr-0008).

#### Context
Fields of subdocuments in an array (`contacts.phone`) could be encrypted but
not searched.

#### Decision
The hash is stored in the element, next to the value, as at the top level.
MongoDB's multikey index and its rules for conditions on arrays then apply to
the hashes unchanged, and positional updates write value and hash together.
`unique` and upserts filtered by such a field are refused.

#### Options
For fields of subdocuments, one array of hashes per document: it would have to
follow every update, and `$elemMatch` could not work. Rejected.

#### Arrays of values
Elements of `tags: [String]` have no place for a hash, so these fields do have
a parallel array, `tags__bidx`, with `null` for `null` elements. It stays in
step because each allowed operator does the same to both arrays (`$push` with
`$position` and `$slice`, `$pop`, positions), and the operators that choose
elements by value (`$pull`, `$addToSet`) or order them (`$sort`) were already
refused. `reencryptAll()` compares and repairs the whole array. After
`$unwind`, every row still has all hashes, so a `$match` there is refused.
So is `$` with a filter on such an array: MongoDB takes the position from the
hashes, and for a document written before the field was searchable that can be
another element, whose value the update would overwrite.

#### Trade-offs
The same as for every blind index: equal values can be linked, here also
between elements of one document.

<a id="adr-0019"></a>

### ADR 0019: `encryptionStatus()`

Status: accepted (2.1.0). Date: 2026-12-21.

#### Context
Deleting a key is final. Nothing showed whether a stored value still needed it,
or whether plain values were left, except a `reencryptAll({ dryRun: true })`
total without fields or keys.

#### Decision
A read-only static that counts values per field and form. Every value of the
version 2 format names its key, so nothing is decrypted and no key is loaded:
values of deleted keys and shredded tenants are counted too.

#### Trade-offs
It does not prove that a value can be decrypted, and it does not check the
search hashes; the dry run of `reencryptAll()` does both. A plain text that
looks like an encrypted value counts as one.

<a id="adr-0020"></a>

### ADR 0020: Searching by the start or end of a value

Status: accepted (2.1.0). Date: 2026-12-21. Extends [ADR 0008](#adr-0008).

#### Context
Finding a record by the last digits of a number or the first letters of a name
is common in support tools, and impossible with a hash of the whole value.

#### Decision
Opt-in per field and length (`prefix`, `suffix`): one more HMAC per length,
stored with the hash of the whole value as an array in `<field>__bidx`, so the
index and every write path stay the same. The input of a part's hash has a
zero byte where that of a whole value has its type byte, so the two can never
be equal. Queries keep MongoDB's syntax: exactly anchored literal patterns are
rewritten, every other pattern is refused with the lengths that work. At least
3 characters.

#### Options
All n-grams (search anywhere in the value): enough hashes to rebuild short
values by their overlaps; rejected. A query API of its own: one more thing to
learn, and Mongoose's `strictQuery` can drop unknown conditions; rejected.

#### Trade-offs
Reveals which documents share a part; short parts have few possible values.
Documented, never the default.

<a id="adr-0021"></a>

### ADR 0021: Decrypted change streams

Status: accepted (2.1.0). Date: 2026-12-21.

#### Context
Events of `Model.watch()` hold stored values. Applications had to call
`decryptFields()`, which does not cover `updateDescription`.

#### Decision
`watch(pipeline, { decrypt: true })` decrypts `fullDocument`,
`fullDocumentBeforeChange` and the changed fields, and removes the hashes.
Opt-in, unlike other reads: consumers often copy events elsewhere, and plain
values must not start to appear there after a minor update. An event that
cannot be decrypted is an error, also one of a base model whose field two
discriminators encrypt differently, without `fullDocument` to tell them apart.

#### Trade-offs
Not with `tenantKeys`: keys load asynchronously, per tenant, and an update
event without `fullDocument` does not name its tenant.

<a id="adr-0022"></a>

### ADR 0022: Other plugins in front of the collection

Status: accepted (2.1.1). Date: 2026-12-24. Extends [ADR 0002](#adr-0002).

#### Context
Up to 2.1.0, only plain properties that held the collection were replaced. If
another plugin had put a getter there first, it was skipped, nothing checked
the result, and every write stored plain text without an error. In the other
order, `reencryptAll()` went through the other plugin's proxy and encrypted
values twice.

#### Decision
- The places that hold the collection are known by name (`collection` and
  `$__collection` on the model; `collection`, `$collection` and a symbol on
  its prototype), also when they are inherited. Only these are read through a
  getter: other getters of the prototype belong to schema fields and fail
  without a document.
- A getter found there is kept and wrapped. Its value is checked on every
  read, because it can return a different collection each time.
- An encrypting collection answers a private symbol with itself. The question
  passes through the proxies of other plugins, so encryption is not added a
  second time, and `reencryptAll()` finds the real collection below it.
- Every operation checks all places first, puts encryption back where it is
  missing, and throws `EncryptionConfigError` where it cannot. The check is
  a hook marked as one of Mongoose's own, so `{ middleware: false }` does not
  skip it. `Model.bulkWrite()` has hooks since Mongoose 8.2; before that the
  function of the model is wrapped.

#### Options
Properties that cannot be redefined: nobody could take encryption away, but
plugins that work today when registered second would fail; rejected. A check on
the driver's collection: other models and direct access share it; rejected.

#### Trade-offs
`Model.collection` has no hooks, so a later replacement is noticed only by the
next operation through the model. The mark for hooks is internal to Mongoose:
without it, only the check under `{ middleware: false }` is lost.

<a id="adr-0023"></a>

### ADR 0023: Following fields through aggregation stages

Status: accepted (2.2.0). Date: 2026-12-25.

#### Context
Up to 2.1, only the stages before the first one that changes documents were
looked at. A search after `$addFields` or inside `$facet` matched nothing,
`$sum` of an encrypted field gave 0, and `$merge` could store plain text in an
encrypted field, all without a sign.

#### Decision
- `pipeline.ts` keeps, for each encrypted field, what the documents hold after
  every stage: the encrypted value, a plain value, nothing, or not known; and
  whether the search hash is still next to it. `$match` is rewritten only for
  fields that still have both.
- Problems before the first stage that changes documents stay errors. After
  it, they are warnings (`MED_AGG001`) in 2.x, because such pipelines run
  today; they can become errors in the next major version.
- `$merge` and `$out` are an error at once when a value is known to be plain:
  what this stops would store readable values in an encrypted field, or replace
  one by an object. When it is not known what a value is, that is a warning, not
  an error. The pipeline of `whenMatched` is read by the schema of the target.
- Missing keys and a failing `normalize` are warnings too after such a stage:
  before, these searches ran without either.
- Warnings name the encrypted field, never the path that was asked for (in a
  `Mixed` field, its keys can be data). Those that can hold the name of an
  operator stop after 100 cases, so that input cannot fill the memory; those
  about `$merge` never stop.
- A stage that is not known makes everything unknown: no rewriting after it.

#### Options
Rewriting expressions (`$eq: ['$email', v]` to a comparison of hashes):
possible for equality only, and easy to get subtly wrong; rejected for now.
Encrypting what `$merge` writes: MongoDB computes it, the client never sees
it; not possible.

#### Trade-offs
More code for a part of MongoDB that keeps growing: a new stage is treated as
unknown until it is added. A search after a stage now misses values that are
still stored readable, like one at the start of a pipeline. Random pipelines are compared with the results of
an ordinary collection in `test/pipeline.spec.ts`.
