# Comparison sources

The facts behind the [comparison table in the README](../README.md#compared-with-mongoose-encryption-mongoose-field-encryption-and-mongodb-csfle),
with the dates they were checked and where they come from. Corrections
welcome: open an issue with a link to the source.

Checked 2026-12-18. Downloads: <https://api.npmjs.org/downloads/point/last-week/PKG>
(week 2026-12-11…17); versions: <https://registry.npmjs.org/PKG>; issues: GitHub API.

| Package | Weekly dl | Latest | Algorithm | Keys / rotation | Query | Types | Open issues | Weaknesses |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| mongoose-field-encryption | 32,356 | 7.0.1 (2023-07-24) | AES-256-CBC | single secret (SHA-256); no rotation documented | equality via a fixed salt (deterministic) | yes | 10 + 4 PRs | no MAC; no release since 2023 |
| mongoose-encryption | 15,627 | 3.0.0 (2026-12-17) | AES-256-CBC + HMAC-SHA-512 (whole document) | enc + signing key; no rotation documented | none | yes (new in 3.x) | 0 | maintenance mode; `insertMany` not encrypted (measured) |
| mongoose-aes-encryption | 57 | 1.1.2 (2026-04-26) | AES-256-GCM | single key; no rotation documented | none documented | none declared | 0 | small adoption |
| mongoose-encryption-decryption 1.2.1 | 109 | 1.2.1 (2023-08-29) | AES-256-CBC | passphrase | none | yes | 1 | no integrity check; `$set`/`updateMany` stored in plaintext; 128-bit key from the passphrase |
| MongoDB CSFLE / QE | — | Mongoose ≥ 8.15 | AEAD AES-256 | key vault + KMS | QE: equality, range, prefix/suffix/substring | via driver | — | automatic mode needs Atlas/Enterprise; QE needs replica set; extra native deps |

Sources: <https://mongoosejs.com/docs/field-level-encryption.html>,
<https://www.mongodb.com/docs/manual/core/queryable-encryption/reference/compatibility/>,
<https://www.mongodb.com/docs/manual/core/queryable-encryption/reference/supported-operations/>.
GA status per QE query type: unverified.

Feature details, checked 2026-12-18 in the READMEs
(<https://github.com/joegoldbeck/mongoose-encryption>,
<https://github.com/wheresvic/mongoose-field-encryption>), for the feature
comparison in the README:

- mongoose-encryption signs the encrypted data together with `_id` "to
  prevent copy/paste attacks by an attacker with database write access";
  `additionalAuthenticatedFields` adds readable fields to the signature.
  By default it encrypts every field except `_id`, `__v` and indexed fields
  (`excludeFromEncryption` adds exceptions; `encryptedFields` lists fields).
- mongoose-field-encryption adds `encryptFieldsSync`, `decryptFieldsSync`
  and `stripEncryptionFieldMarkers` to documents, and exposes
  `fieldEncryption.encrypt` / `decrypt` for single values.
- Whether MongoDB CSFLE / QE ties values to their document: not checked.
- Keys per tenant (checked 2026-12-19 in the READMEs of the installed
  mongoose-field-encryption 7.0.1 and mongoose-encryption 3.0.0): neither
  documents a key per document or per tenant. mongoose-field-encryption's
  `secret` is "a string cipher (or a synchronous factory function which
  returns a string cipher)"; its source calls that function without
  arguments, so it cannot depend on the document. Whether MongoDB CSFLE / QE
  can use a data key per tenant: not checked.

## Measured behavior (2026-12-19)

Run by [test/compat/competitors.spec.ts](../test/compat/competitors.spec.ts)
against mongoose-encryption 3.0.0 and mongoose-field-encryption 7.0.1, part
of `npm run test:compat` (run locally with Node.js 22.23, Mongoose 7.4.1 and
MongoDB 8.3; the `compat` CI workflow also runs it on Mongoose 7 and 8):

- mongoose-encryption stores `insertMany` and `updateOne` `$set` values of
  encrypted fields readable, and a query on an encrypted field finds nothing.
- mongoose-field-encryption encrypts `insertMany`, stores `updateMany` and
  `bulkWrite` values readable, stores a nested path (`nested.ssn`) readable,
  and decrypts a changed ciphertext into a different value without an error.

Not measured here: mongoose-field-encryption's `useAes256Ctr` option, which
an independent review found to fail on Node.js 22 (`crypto.createCipher` was
removed from Node.js).
