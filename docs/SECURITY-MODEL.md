# Security model

What `mongoose-encryption-decryption` protects, what it does not, and how
to manage keys. This package has not had an independent security audit.

## Threat model

Assets: the plaintext of the listed fields. Trusted: the application process
and wherever it gets its keys from. Untrusted: anyone who can read (or
write) the database, its backups, logs of database traffic, or a copy of a
dump.

| Threat | Protected? | How |
| --- | --- | --- |
| Reading the database, a backup or a dump | Yes | Listed fields are AES-256 encrypted; keys never reach the database |
| Changing an encrypted value (bit flips, truncation) | Yes (v2); **no** for 1.x values while 1.x reading is on | GCM authentication tag → `DecryptionError`; see "The 1.x format" |
| Moving an encrypted value to another field | Yes (v2); **no** for 1.x values while 1.x reading is on | Field path is additional authenticated data (1.x values have none) |
| Relabelling a value with another key id | Yes (v2) | Key id is additional authenticated data |
| Replacing an encrypted value with a plain one | With `requireEncrypted: true` | Plain values are then rejected |
| Copying an encrypted value to the same field of another document | With `bindToDocument` | The document `_id` is additional authenticated data (`med2d.` values); off by default (see below) |
| Copying an encrypted value into a document of another tenant | With `tenantKeys` | Each tenant's values use its own keys; the other tenant's ring cannot decrypt them |
| Reading a departed tenant's data from old backups | With `tenantKeys`, after its key is deleted | Crypto-shredding: no key decrypts its values any more (see below) |
| Rolling a field back to an older encrypted value | **No** | No versioning of values |
| An attacker with the database **and** the key, or control of the app server | **No** | Out of scope for any application-level encryption |
| Learning metadata | **No** | Which fields are encrypted, approximate value length, which are `null`, and for searchable fields which documents share a value |

### Binding values to the document `_id` (`bindToDocument`)

Off by default: `updateMany`, upserts and `$set` by a filter other than
`_id` do not know which documents they will touch, so a bound value could
not be encrypted before the update is sent. With `bindToDocument: true` the
document `_id` (exactly as stored, with its BSON type, never cast) is part of the
additional authenticated data, and the stored value gets its own prefix,
`med2d.`, which is itself authenticated (renaming a bound value to look
unbound fails). Equal numbers count as one `_id`, whatever their type, as they
do in MongoDB, which returns a 64-bit integer or a double as a plain number.
Then:

- a value copied into another document fails with `DecryptionError`;
- writes of bound fields that do not name one `_id` throw
  `UnsupportedOperationError` before anything is sent;
- reads need `_id` (added to projections that drop it, removed again);
  `distinct` on a bound field and aggregations that drop `_id` throw;
- unbound values written before stay readable with `true` (migration), and
  `reencryptAll()` binds them; `'require'` then rejects unbound values;
- key rotation never turns a bound value back into an unbound one, even with
  the option off.

Not covered: readable fields (an attacker can still change a readable
`role` field; mongoose-encryption's `additionalAuthenticatedFields` covers
that case); moving a value within the same document between elements of
an array of subdocuments; and the collection: a value copied to the same
field of a document with the same `_id` in another collection decrypts
there (use other keys for that collection if this matters). `'require'`
refuses encrypted values that are not bound, not plain text written in their
place: add `requireEncrypted: true` for that. See [ADR 0009](ARCHITECTURE.md#adr-0009).

### Keys per tenant (`tenantKeys`) and crypto-shredding

Each document's encrypted values use the key ring of the tenant its tenant
field names, built from the keys your `load(tenantId)` returns. The stored
format does not change. What it gives:

- deleting a tenant's key in your KMS makes every encrypted value of that
  tenant unreadable, in the database and in every backup or export, without
  touching them; its search hashes too, since each tenant has its own
  search key;
- a value copied into another tenant's document fails with
  `DecryptionError` (that tenant's keys cannot decrypt it), as long as
  tenants do not share key material;
- missing keys fail closed (`KeysUnavailableError`): nothing is written
  unencrypted and no other tenant's key is ever used.

What it does not give: readable fields (names, ids, timestamps) stay
readable; a process keeps a loaded key in memory until `forget(tenantId)`
or `maxAge`; a copy of a key made before deletion still works; the tenant
id is not authenticated with the value, so two tenants given the same key
could read each other's moved values. Keep `load` strict about which
tenant it returns keys for (it is called with the tenant id stored in the
document). See [ADR 0014](ARCHITECTURE.md#adr-0014).

### Read audit events and `decrypt: false`

`DiagnosticChannels.DECRYPT` reports every document whose encrypted fields
were decrypted (`model`, `operation`, `documentId`, `paths`), for access
logs. It carries the document `_id`; treat events as personal data if your
`_id`s are personal. `decrypt: false` returns values as stored for exports
that must not hold plaintext; it requires `lean()` so the encrypted values
cannot be saved back and encrypted twice. See
[ADR 0015](ARCHITECTURE.md#adr-0015).

### Other Mongoose plugins

Encryption sits in front of the collection of the model. Another plugin can
put something of its own there (a tenant guard, a query logger). Encryption
works with it in both orders of registration, and a value is encrypted once.
The collection is checked when the model is made, right after that, and
before every operation, also with Mongoose 9's `{ middleware: false }`. If
the other plugin has taken encryption away, it is put back. If that is not
possible (the property cannot be changed), `mongoose.model()` or the
operation fails with `EncryptionConfigError`, and nothing is stored.

What this cannot cover:

- Calls on `Model.collection` itself run no Mongoose hook. If another plugin
  replaces the collection of a finished model, or locks it after this plugin
  has run, such a call can store plain text without an error until the next
  operation through the model checks it. The same goes for a base model
  without this plugin whose discriminator has it.
- A plugin whose own object passes some calls to the real collection,
  around the one it was given.
- An object in front of the encrypting collection that is not a `Proxy` and
  hides properties it does not know. Values are then encrypted twice: still
  readable with that plugin in place, but not without it.

To notice plain values however they got there, use `encryptionStatus()` and
`requireEncrypted: true`. See [ADR 0022](ARCHITECTURE.md#adr-0022).

## Cryptography

- **v2 values:** AES-256-GCM (Node.js `crypto`, OpenSSL), 96-bit random
  nonce per value from the OS CSPRNG, 128-bit tag. Random nonces are safe
  for about 2³² values per key (NIST SP 800-38D); rotate keys well before
  that on very large data sets.
- **Blind index:** HMAC-SHA-256 with a separate `searchKey` over
  `fieldPath \0 typed value`. Deterministic on purpose: equal values give
  equal hashes, which is what makes equality queries possible and is also
  its leak.
- **Passphrases (`privateKey`):** stretched with scrypt (N=16384, r=8, p=1,
  Node defaults) with a fixed, domain-separating salt per purpose. The
  derived key is computed once per process. A fixed salt means equal
  passphrases give equal keys across applications: use a unique, high-entropy
  passphrase, or better, `keys`.
- **Constant-time comparison:** not needed for decryption (GCM verifies the
  tag inside OpenSSL); blind indexes are compared by MongoDB, not in JS.

## The 1.x format (legacy)

1.x encrypted strings with AES-256-CBC, a random IV and **no integrity
check**, using as key the first 32 hex characters of SHA-256(passphrase) as
ASCII bytes, which is **128 bits of key strength**, not 256. Consequences:
ciphertext can be modified undetected (bit flips in CBC alter predictable
plaintext bytes), and a padding check is the only error signal on a wrong
key.

2.x behavior, per the compatibility policy:

- 1.x values are always readable (unless `legacy: false`).
- For a 1.x-style config (`encodedFields` + `privateKey`, no `keys`), new
  string values are still written in the 1.x format **by default**, so an
  upgrade can be rolled back to 1.2.1. A one-time `MED_SEC001` warning says
  so. This keeps a weak format in use until you opt in: the trade-off was
  made for rollback safety and approved by the maintainer (see
  [ADR 0006](ARCHITECTURE.md#adr-0006)). Re-encryption never
  rewrites a v2 value in the v1 format.
- While 1.x reading is on (any config with `privateKey`, unless
  `legacy: false`), the weaknesses of the 1.x format apply to every 1.x
  value an attacker can put into the database, including old values from a
  backup: CBC without integrity is a **padding oracle**, so someone who can
  write to the database and see whether a read fails (an error page versus a
  normal one) can recover the plaintext of 1.x values, not only change them;
  and 1.x values carry no field path, so they can be moved into any
  encrypted string field. Once `reencryptAll()` has upgraded your data, set
  `legacy: false` to stop reading the 1.x format.
- Upgrade path: set `writeFormat: 'v2'`, deploy, run
  `Model.reencryptAll()`; later move to `keys` and drop `privateKey`.
- The planned 3.0.0 makes `'v2'` the default for every config (see
  [MIGRATION.md](MIGRATION.md)).

## Key management guidance

- Generate keys with `generateKey()` (32 bytes from `crypto.randomBytes`).
- Store keys in a secret manager (AWS Secrets Manager, GCP Secret Manager,
  Vault, …) or a KMS-wrapped data key; inject at startup, or load them with
  `createKeyProvider` (envelope encryption: only the KMS-encrypted data key
  is in your configuration). Never commit keys, log them, or put them in
  example code.
- Key provider behavior: it fails closed (no keys loaded → reads and writes
  of encrypted fields throw `KeysUnavailableError`, nothing is stored
  unencrypted); a failed or invalid refresh keeps the previous keys; every
  user of the provider checks a new key set before it is used; a load that
  drops the search key in use is refused; a `load` that hangs times out
  (`loadTimeout`); refresh errors are reported without
  their text (`MED_KEY001`) unless `onError` is given. The keys are in
  process memory once loaded, as with `keys`: a KMS keeps the master key
  out of the process, not the data keys. See
  [ADR 0010](ARCHITECTURE.md#adr-0010).
- Use a different `searchKey` from the encryption keys.
- Rotate with a new key id first in `keys`, `reencryptAll()`, then remove
  the old key. Never reuse a key id for a different key. With several app
  instances, deploy the new key as decrypt-only (last in `keys`) everywhere
  before making it the encryption key (first), so no instance meets a value
  it cannot read.
- `prefix` and `suffix` of a searchable field reveal which documents share
  that part of the value ([details](QUERYING.md#searching-by-the-start-or-end-of-a-value)).
  They are off by default.
- `Model.watch()` returns stored, encrypted values unless `decrypt: true` is
  passed: change streams often feed other systems.
- A leaked search key lets its holder test guesses against the stored hashes
  (is this email in the database?), not decrypt values. Replace it with
  `searchKey: [newKey, oldKey]` and `reencryptAll()`
  ([steps](QUERYING.md#changing-the-search-key)).
- `Model.decryptAll()` writes readable values. MongoDB's oplog and every
  later backup hold them too. It runs only with `confirmPlaintext: true` and
  publishes `DiagnosticChannels.DECRYPT_ALL` for your audit log. Whoever can
  call it already has the keys in process; it gives no access that
  `find()` does not.
- Losing every key that encrypted a value means losing the value. Back up
  keys separately from the database.
- With `encryptAllExcept`, mistakes fail safe: a forgotten or new field is
  encrypted, a typo in the list or an uncovered discriminator field throws at
  startup, and non-strict schemas are refused. See
  [ADR 0012](ARCHITECTURE.md#adr-0012).
- Keys live in process memory: in the key ring, encryption keys as
  `KeyObject`s and the search key, the 1.x key and keys derived from a
  passphrase as Buffers (copied from what you pass); key providers also keep
  the keys their `load()` returned. Key rings, providers and field ciphers
  print as `[keys hidden]` in `util.inspect`, `console.log`, loggers and
  `JSON.stringify` (tested). A process memory dump exposes them, as with any
  application-level encryption.

## What never leaks through this package

- Error messages and warnings contain field paths, key ids and operator
  names, never values, keys, passphrases or tenant ids (tested). Mongoose's
  own errors are not covered: a `CastError` or `ValidationError` can contain
  the value a client sent for an encrypted field, so do not log them as they
  are.
- Stored values must be exactly the text this package writes: a value
  changed anywhere, even in unused bits of its encoding, fails with
  `DecryptionError`. A key given as text must be the exact hex or base64 of
  32 bytes, so a passphrase is not taken as a raw key by accident.
- Blind-index fields are removed from every result.
- Untrusted input cannot change object prototypes: a `__proto__` key (for
  example in JSON from a queue) is kept as a field when documents are
  copied, never assigned as a prototype.
- Failed writes restore the document's plain values in memory; nothing is
  written unencrypted when encryption fails.

Report vulnerabilities privately: [SECURITY.md](../SECURITY.md).
