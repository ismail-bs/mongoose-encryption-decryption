# Migrating from 1.2.x to 2.x

**Short version: change nothing.** 2.x accepts every 1.2.x configuration,
reads all 1.2.x data, and with a 1.x-style config keeps writing data that
1.2.1 can read, so you can upgrade and roll back safely. Then opt in to the
stronger format when you are ready.

Every claim on this page is checked by the compatibility suite
(`test/compat/`), which runs the published 1.2.1 against this build on a
real MongoDB in CI.

## Step by step

1. **Upgrade** (`npm install mongoose-encryption-decryption@2`). Keep your
   options. You will see one `MED_SEC001` warning: new values still use the
   1.x format. Rolling back to 1.2.1 is still possible.
2. **Opt in to v2** when you no longer need to roll back. One-way: 1.2.1
   cannot read v2 values.

   Before:

   ```ts
   import mongoose from 'mongoose';
   import { mongooseEncryptionDecryption } from 'mongoose-encryption-decryption';

   const schema = new mongoose.Schema({ email: String });
   schema.plugin(mongooseEncryptionDecryption, {
     encodedFields: ['email'],
     privateKey: process.env.ENCRYPTION_PASSPHRASE!,
   });
   ```

   After:

   ```ts
   import mongoose from 'mongoose';
   import { mongooseEncryptionDecryption } from 'mongoose-encryption-decryption';

   const schema = new mongoose.Schema({ email: String });
   schema.plugin(mongooseEncryptionDecryption, {
     encodedFields: ['email'],
     privateKey: process.env.ENCRYPTION_PASSPHRASE!,
     writeFormat: 'v2',
   });
   ```

3. **Re-encrypt stored data**: `await Model.reencryptAll({ dryRun: true })`,
   then `await Model.reencryptAll()`. It works in batches, is safe while the
   app is live, skips documents that change meanwhile (run again until
   `updated` and `skipped` are `0`), and can resume with
   `filter: { _id: { $gt: lastId } }` using the `lastId` it returns. Back up
   the collection first. When it is done, set `legacy: false`: while 1.x
   reading is on, 1.x values (including old ones from a backup) keep the
   weaknesses of that format (see docs/SECURITY-MODEL.md).
4. **Move from a passphrase to a key** (recommended): give both, re-encrypt,
   then drop `privateKey`.

   ```ts
   import mongoose from 'mongoose';
   import { mongooseEncryptionDecryption } from 'mongoose-encryption-decryption';

   const schema = new mongoose.Schema({ email: String });
   schema.plugin(mongooseEncryptionDecryption, {
     fields: ['email'],
     keys: [{ id: 'k1', key: process.env.FIELD_KEY! }],
     privateKey: process.env.ENCRYPTION_PASSPHRASE!, // reads old values; remove after reencryptAll()
   });
   ```

5. Optionally set `requireEncrypted: true` once everything is encrypted.

**Rollback note:** before step 2, roll back by reinstalling 1.2.1. After
step 2, values written since are unreadable by 1.2.1 (1.2.1 returns
`undefined` for them; the data in the database is intact), so roll back
only to a 2.x version.

## Behavior differences from 1.2.1

| Area | 1.2.1 | 2.x | Why |
| --- | --- | --- | --- |
| `$set` in `updateOne` / `findOneAndUpdate` | stored **plaintext** | encrypted | bug fix (security) |
| `updateMany`, `bulkWrite`, `replaceOne` | not encrypted | encrypted | bug fix (security) |
| Encryption error | swallowed silently: the field is dropped, and an error while walking a path leaves the remaining fields unencrypted | throws, nothing stored | bug fix (security) |
| Wrong key / tampered value on read | ciphertext returned, remaining fields of the document skipped | `DecryptionError` (v2 values always; v1 values when the padding check fails) | fail loudly |
| Plain (never encrypted) stored value | read as `undefined` | returned as is | bug fix |
| Query on an encrypted field | silently matched nothing | throws `UnsupportedOperationError` (or works with `searchable`) | fail loudly |
| Non-string values (Number, Date, …) | silently dropped: never stored (verified with 1.2.1) | encrypted with their type (v2 format) | bug fix + feature |
| Path not in a strict schema (`encodedFields`) | ignored | ignored, `MED_CFG001` warning | unchanged + warning |
| Empty `encodedFields` | accepted | accepted, `MED_CFG001` warning | unchanged + warning |
| Duplicate path in `encodedFields` | encrypted twice, decrypted twice | deduplicated, `MED_CFG001` warning. Caveat: 1.2.1 then reads 2.x-written values of that field as `undefined`; remove the duplicate before relying on rollback | correctness |
| Subdocument as a path | silently dropped: never stored (verified with 1.2.1) | `EncryptionConfigError` at startup | data-loss fix |
| Plugin on a schema used only as a subdocument | not checked | first write fails (Mongoose validation error wrapping `EncryptionConfigError`) | correctness |
| `ALGORITHM`, `HASH_ALGORITHM`, `IV_DIVIDER_SIGN` env vars | read | read, `MED_DEP001` deprecation | unchanged + deprecation |
| Error type | `Error` | `EncryptionError` subclasses (still `instanceof Error`) with `code` | additive |
| `mongoose` dependency | regular dependency `^7.4.1` (+ unused `bcrypt`) | peer dependency `^6.6.0 \|\| ^7 \|\| ^8 \|\| ^9` (wider than 1.2.1); Mongoose < 6.6 fails with a clear error | no more forced Mongoose copy |
| Node.js | not declared | `engines: >=18` (advisory) | documents what is tested |
| Module format | CommonJS | CommonJS + ES module entry, bundled types | additive |
| Mongoose 9 | crashes in its save hook | supported | — |
| `Model.collection.findAndModify` / `findAndRemove` / `mapReduce` (and `Model.mapReduce`, Mongoose 6), `connection.bulkWrite()` with an encrypted model (Mongoose 8.9+) | not encrypted | throws `UnsupportedOperationError` (use `findOneAndUpdate`, `findOneAndDelete`, `aggregate`, `Model.bulkWrite`) | bug fix (security): they wrote or read values past the plugin |

## New in 2.x, all opt-in

None of these change anything for an existing configuration:

- `bindToDocument` locks values to their document (needs the v2 format;
  `reencryptAll()` binds existing values).
- `keyProvider` (with `createKeyProvider`) loads keys at run time instead of
  `keys`.
- `createFieldCipher` encrypts plain data in the same format, without a
  model.
- `encryptAllExcept` lists the readable fields instead of the encrypted ones.
- `tenantKeys` (with `createTenantKeyProvider`) gives each tenant its own
  keys, for crypto-shredding. It replaces `keys`, so it is for new schemas,
  or for existing data after a migration with your own script (values
  written with `keys` cannot be read with tenant keys).
- `DiagnosticChannels.DECRYPT` publishes a read audit event per document
  (nothing is published unless you subscribe).
- The `decrypt: false` read option returns values as stored (lean reads).

See the README for each.

## Deprecation schedule

| Item | Status in 2.x | Warning | Removal |
| --- | --- | --- | --- |
| `ALGORITHM` / `HASH_ALGORITHM` / `IV_DIVIDER_SIGN` env vars | deprecated; use the `legacy` option | `MED_DEP001` (DeprecationWarning) | 3.0.0 |
| v1 write format as default for 1.x configs | default (rollback safety) | `MED_SEC001` | default flips to `'v2'` in 3.0.0; `writeFormat: 'v1'` stays available |
| `encodedFields`, `privateKey` | supported, not deprecated | — | not planned |

Removals happen only in a major version and are listed here first.
