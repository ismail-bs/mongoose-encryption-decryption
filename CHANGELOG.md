# Changelog

## 2.2.1

### Patch Changes

- 6e35fd1: Events (`DiagnosticChannels`) are no longer lost on older Node.js versions. On Node.js 18, 20, 22 before 22.21 and 24 before 24.9, a subscriber added after the package was already in use could receive nothing, because of a garbage collection bug in Node.js ([nodejs/node#59910](https://github.com/nodejs/node/pull/59910)): a read audit log could miss reads without an error. The package now keeps its channels for the life of the process. Encryption, decryption and stored values are not affected.

## 2.2.0

### Minor Changes

- 1d263c4: Aggregations: more searches work, wrong results give a warning, and plain text is not stored.

  - **Searches in more places.** A `$match` on a `searchable` field now also works after stages that keep the field, such as `$addFields`, `$set`, `$unset`, `$setWindowFields`, a `$project` that leaves other fields out, or a `$replaceRoot` back to the whole document; inside `$facet`; and in the `query` of `$geoNear`. Before, it was compared with the encrypted text and matched nothing. As at the start of a pipeline, it finds values by their hash: a value that is still stored readable is not found there any more until `reencryptAll()` has run.
  - **Warnings (`MED_AGG001`).** Where MongoDB would compute with the encrypted text, you now get a warning, once per case: `$sum`, `$avg`, `$min`, `$max`, `$concat`, comparisons and similar operators on an encrypted field; `$lookup` by one; sorting, grouping or an impossible search after a stage that changes documents; and a projection of a part of an encrypted field (`'profile.city': 1`). These warnings do not change results. Turn them off with `MED_NO_WARNINGS=MED_AGG001`.
  - **`$merge` and `$out` are refused** with `UnsupportedOperationError` when they would store plain text in an encrypted field, for example after `{ $set: { email: '$name' } }`, in the model's own collection or that of another model of the connection. MongoDB writes these results itself, so the plugin cannot encrypt them. If you run such a pipeline today, it stores readable values: check them with `Model.encryptionStatus()`. Where it is not known what a value is, there is a warning.
  - With `tenantKeys`, the keys of every tenant that a `$match` of the pipeline names are loaded, not only those of the first stage.

## 2.1.3

### Patch Changes

- 21f4e68: **Security: input with certain keys was stored as plain text.** An object with a key named `$__`, or with `_bsontype` set to `null`, was taken for an object of Mongoose or BSON, and its encrypted fields were stored readable. A request body can hold such keys. Affected: encrypted fields inside a `Mixed` field, models with `strict: false`, writes through `Model.collection`, and objects given to `Model.encryptFields()` or a field cipher. Other writes to a strict schema were not affected, because Mongoose drops unknown keys.

  - The same happened to a `Map` or class instance used inside an update: as `{ $each: [...] }` of `$push`, or as a stage, or the argument of a stage, of an update pipeline. The first is now encrypted; the second is refused, as it is for plain objects.
  - To check existing data, run `Model.encryptionStatus()`. `Model.reencryptAll()` encrypts what it finds. Neither can see what you encrypted with `encryptFields()` or a field cipher and stored elsewhere: check that yourself.

  Also fixed:

  - **`bindToDocument` with a `BigInt` or `Double` `_id`:** values were written but could not be read. They can be read now, including those already stored.
  - **`reencryptAll()` with a searchable `Double` field:** searches no longer found the documents. To repair them, run `reencryptAll()` again.
  - An encrypted field named like a property of every object, such as `toString`, is no longer treated as searchable, and an undeclared one such as `constructor` is refused.
  - `$rename` to an encrypted field names that field in its error.

## 2.1.2

### Patch Changes

- f460481: **`aggregate()` now decrypts the documents inside `$facet`.** They came back encrypted (`med2.…`), with their `__bidx` hashes. This also fixes `aggregatePaginate()` of `mongoose-aggregate-paginate-v2`, which reads each page with a `$facet`: `useFacet: false` is no longer needed.

  - To get the stored values, as before, use `.option({ decrypt: false })`. Check this if you copy `$facet` results to a place that must not hold plain text.
  - The rules are those of every other aggregation: a value that cannot be decrypted throws, for example when a stage dropped the `_id` with `bindToDocument`.
  - A `$match` on an encrypted field inside `$facet` still finds nothing. Put it before the `$facet`.

## 2.1.1

### Patch Changes

- 228ce87: **One model on several collections: reads, writes and deletes could go to the wrong collection.** With this plugin, `mongoose.model('User', undefined, 'users_b')` (also `connection.model()`) returned a model for `users_b`, but moved the first `User` model, and every other model made from it this way, to `users_b` as well (2.0.0 to 2.1.0). On Mongoose 8 and 9, `useConnection()` on a discriminator did the same to its base. An update or `deleteMany()` on the first model then changed or deleted documents of `users_b`. Values were always encrypted. Now each model keeps its own collection.

  Check this if you use one model with several collections, for example one per customer: after the update, each model reads its own collection again. Documents that an earlier version wrote to the wrong collection stay there until you move them. They can be copied as they are; encrypted values are not tied to a collection.

  `insertMany()` on such a model stored documents in the collection of the first model on Mongoose 6 to 8. This is a Mongoose problem that appears as soon as a schema has a hook for `insertMany`, which this plugin adds; it is avoided here.

- 228ce87: **Security: fields could be stored in plain text next to certain other plugins.** If another Mongoose plugin replaces the model's collection (`Model.collection`) with a getter, and was registered before this one, 2.0.0 to 2.1.0 stored every field unencrypted, without an error. The same happened, whichever was registered first, in a model made from another one with `mongoose.model(name, undefined, collection)`, if the getter keeps a collection for each model. No published plugin that does this is known. Without such a plugin, nothing changes.

  - Encryption now works with such plugins, whichever is registered first.
  - Every operation first checks that encryption is in place. If another plugin has removed it, it is put back; if that is not possible, `mongoose.model()` or the operation fails with `EncryptionConfigError` (`ERR_MED_CONFIG`) and nothing is stored. Calls on `Model.collection` itself have no such check; see [Other Mongoose plugins](https://github.com/ismail-bs/mongoose-encryption-decryption/blob/main/docs/SECURITY-MODEL.md#other-mongoose-plugins).
  - `reencryptAll()` encrypted values twice if another plugin had put a proxy in front of the collection after this one. It no longer does.

  To check your data, run `Model.encryptionStatus()`: `plain` should be 0. If it is not, `Model.reencryptAll()` encrypts those values. If reads return text that starts with `med2.`, values were encrypted twice: take a backup, stop writes, then run `Model.decryptAll({ confirmPlaintext: true })` followed by `Model.reencryptAll()`. Between the two, some values are stored in plain text.

## 2.1.0

### Minor Changes

- c1ec947: New, all opt-in; nothing changes for existing configurations. `reencryptAll()` is also much faster: it writes in batches instead of one document at a time.

  - **Search inside lists:** fields of subdocuments in an array (`contacts.phone`), with `$elemMatch` and positional updates, and arrays of values (`tags: [String]`), with `$all`.
  - **Search by the start or end of a value:** `searchable: { phone: { suffix: 4 } }` answers `{ phone: /5678$/ }`. It reveals which documents share that part; read the docs before turning it on.
  - **Decrypted change streams:** `Model.watch(pipeline, { decrypt: true })`.
  - **Change the search key without missing results:** `searchKey` takes a list; the first key makes new hashes and queries find the hashes of all of them, until `reencryptAll()` has rebuilt them. `Model.blindIndexes()` gives all hashes for custom queries.
  - **See how stored values are encrypted:** `Model.encryptionStatus()` counts plain, 1.x and v2 values per field and key, without decrypting, so you know when an old key can go.
  - **Stop encrypting a field, or leave the package:** `Model.decryptAll({ confirmPlaintext: true, fields })` turns stored values back into plain ones with their type and removes their search hashes. It publishes the audit event `DiagnosticChannels.DECRYPT_ALL`.

  Fixed:

  - **Upserts could delete the search hash of an existing document** (2.0.0 and 2.0.1): when an upsert matched a document and the update had `$setOnInsert: { field: null }`, which Mongoose adds itself for a searchable field with `default: null`. Searches then missed the document, and a `unique` field accepted a duplicate. The values themselves were never affected. If you use `searchable` with such a default and upserts, run `Model.reencryptAll()` once: it restores missing hashes (and stops with MongoDB's `E11000` at a duplicate, if one got in).
  - `$elemMatch` in a projection on an encrypted field returned nothing; it now works on searchable fields and is refused on others.
  - Another condition on an encrypted field next to `$elemMatch` gave wrong results; it is now refused with a hint.

## 2.0.1

### Patch Changes

- 5de0f88: Fix every `import` from the package (default and named) being `undefined` in Bun, in Next.js with Turbopack (14, 15, 16), and when webpack 5, Rollup or Vite SSR bundle the package. It failed with "First param to `schema.plugin()` must be a function". The ES module entry now loads the CommonJS build in a way Node.js, Bun and every bundler read the same. Node.js itself, Deno, `require()`, and Next.js with webpack were not affected. ([#2](https://github.com/ismail-bs/mongoose-encryption-decryption/issues/2))

## 2.0.0

### Major Changes

- 78b27d6: Rewrite with AES-256-GCM, key rotation, searchable fields and full Mongoose operation coverage. Every 1.2.x configuration and stored value keeps working, and 1.x-style configs keep writing the 1.2.x format by default so you can roll back. Fixes 1.2.1 storing `$set` and `updateMany` values in plaintext. Works with Mongoose 6.6 through 9. New: values locked to their document (`bindToDocument`), keys from any KMS with refresh (`createKeyProvider`), keys per tenant with crypto-shredding (`tenantKeys`), a read audit event, encryption outside Mongoose (`createFieldCipher`), and `encryptAllExcept`. See docs/MIGRATION.md.

### Patch Changes

- Clearer messages, found by using the published prerelease as a new user would: a regular expression or range query on an encrypted field now says that patterns and ranges cannot work on encrypted values (it suggested "searchable", which only serves equality); the `MED_SEC001` upgrade warning links to the migration guide with a full URL (the installed package has no `docs/` folder); the README lists its contents before the quick start.

### Details

A rewrite. Every 1.2.x configuration and stored value keeps working, and 1.x-style configurations keep writing the 1.2.x format by default so an upgrade can be rolled back. See [docs/MIGRATION.md](docs/MIGRATION.md) for every behavior difference.

#### How it works now

Values are encrypted where Mongoose hands data to the MongoDB driver, and decrypted where results come back. Mongoose has finished its own work by then, so hooks, setters, validators and defaults see plain values and behave as they do without the plugin, and a document in memory never holds encrypted values.

#### Security

- Values written in the v2 format use AES-256-GCM, which also detects changed values. Version 1 used AES-256-CBC without any integrity check. The v2 format is the default for configurations using `keys` or `fields`, and opt-in (`writeFormat: 'v2'`) for 1.x-style configurations.
- A value is tied to the path of its field: copied to another field, it is refused.
- A value is never stored unencrypted when encryption fails. Version 1 logged the error and stored the plain value.
- A wrong key or a changed value throws a `DecryptionError`. Version 1 returned the encrypted text.
- `$set` updates and `updateMany` are encrypted. 1.2.1 stored them in plaintext.
- Numbers, dates and subdocument paths are no longer silently dropped (1.2.1 never stored them).
- Keys are 32 random bytes. A passphrase (`privateKey`) is turned into a key with scrypt; version 1 used the first half of a SHA-256 hash.
- Text that looks like an encrypted value is encrypted like any other text.
- Schema defaults of encrypted fields are encrypted, also when Mongoose adds them during an upsert or to a subdocument in an update.
- Untrusted input cannot change object prototypes: a `__proto__` key is kept as a field.
- Values that BSON would silently change inside an object (a `Set`, an invalid `Date`, functions, symbols) throw `EncryptionError` instead of being stored changed.
- Operations that would silently compare encrypted text now throw `UnsupportedOperationError`: grouping by an encrypted field (`$group`, `$bucket`, `$bucketAuto`, `$sortByCount`), `arrayFilters` conditions and `$push` with `$sort` on one, sorts on `Model.collection` in every form, `$expr` through `$$ROOT`/`$getField`, indexes created on one, and the legacy `initializeOrderedBulkOp()`/`initializeUnorderedBulkOp()` API (use `bulkWrite`).
- Unknown option names throw (`EncryptionConfigError`), so a misspelled protection such as `bindToDocumnet` is not silently off; 1.x-style configs (`encodedFields`) only warn (`MED_CFG001`), as 1.x ignored them.
- A field encrypted by two uses of the plugin on one schema (for example a global `mongoose.plugin()` and the schema's own) is refused instead of encrypted twice; 1.x-style configs drop the duplicate with a warning.
- A `searchKey` equal to an encryption key is refused.
- `reencryptAll()` no longer gives a document that changed during the run the search hash of its old value; it reads in `_id` order and returns `lastId` for resuming.
- GCM nonces stay unique in processes started from a V8 startup snapshot.
- A filter that compares a whole subdocument containing an encrypted field (`{ sub: { ssn, kind } }`, `$ne`, `$in`, an array element) is refused through Mongoose too: an upsert with it stored the value in plaintext, and queries sent it to the server.
- `tenantKeys`: an update with a collation cannot write encrypted fields (it could match another tenant's documents); `forget()` during a running load no longer brings deleted keys back; a shredded tenant's documents can still be counted, deleted and updated on readable fields; tenant ids in filters are cast like the schema casts them; `load()` failures arrive as `KeysUnavailableError` with the original as `cause` and are remembered for 5 seconds.
- `decrypt: false` is refused on every operation but `find`, `findOne` and `aggregate` (on `distinct` it used to return plain text).
- Options inside `searchable` and `legacy` are validated, and an empty 1.x field list still checks the other options.
- A searchable field set to `undefined` through `Model.collection` loses its old search hash.
- `tenantKeys`: updates that write encrypted fields are sent with an exact collation, so a collection's default collation cannot match another tenant's documents; failed loads are capped at `maxTenants` and expire, so made-up tenant ids cannot grow memory.
- `Model.collection.distinct(…, { decrypt: false })` is refused like `Model.distinct` (it returned plain text).
- Key rings, key providers and field ciphers print as `[keys hidden]` in `util.inspect`, `console.log`, loggers and `JSON.stringify`; they printed the raw keys.
- `tenantKeys`: `forget()` cancels every load already running for the tenant, so it can never bring deleted keys back; `collation: null` or `false` no longer lets a collection's default collation choose another tenant's document.
- Mongoose 6: `Model.update()`, `Query#update()`, `Document#update()`, `Model.remove()` and `Model.collection.insert/update/remove` are encrypted and rewritten (they bypassed the plugin and stored plain text); `findAndModify`, `findAndRemove` and `mapReduce` on the collection are refused.
- Mongoose 8.9+: `connection.bulkWrite()` with operations of an encrypted model is refused on every connection (it sent them past the plugin, in plain text); use `Model.bulkWrite()`. Mongoose receives copies of the operations as they were checked.
- A stored value that differs from the text this package writes (even in unused bits of its base64) fails with `DecryptionError`; a key given as text must be the exact hex or base64 of 32 bytes (a 43-character passphrase was taken as a raw key).
- Values are encoded with the BSON library of the model's own Mongoose, so two installed copies of Mongoose (pnpm, `npm link`, monorepos) no longer break encryption of objects.
- A damaged or truncated value of a configured key (`med2.<id>.` with invalid data) throws `DecryptionError` instead of being returned as text.
- The older `bulkWrite` form `{ insertOne: <document> }`, `Map` updates and documents, and `_id` filters that are patterns or lists (with `bindToDocument`) are handled safely.

#### Added

- Fields of any type: numbers, dates, booleans, ObjectIds, buffers, decimals and arrays of them come back with their type. Version 1 was for strings.
- Key rotation: `keys` takes several keys, and every value records the key it was written with.
- `Model.reencryptAll()` rewrites stored data with the current key. It also encrypts data stored before the plugin was added and upgrades version 1 data.
- Searchable fields: query encrypted fields for equality through a keyed hash, with optional `normalize` and `unique`, also in `$match` stages at the start of an aggregation.
- `updateMany`, `replaceOne`, `findOneAndReplace`, `bulkWrite`, `bulkSave` and `document.updateOne`.
- `$push` with `$each`, positional updates (`a.$.b`, `a.$[].b`, `a.$[x].b`, `a.0.b`), upserts and `$setOnInsert`.
- Arrays of values, arrays of subdocuments, arrays inside subdocuments, discriminators.
- `lean()` results, `populate`, cursors, `distinct` and `aggregate` (with its cursors) are decrypted.
- `Mixed` fields keep the type of what they hold, including the types inside objects.
- `requireEncrypted` rejects stored values that are not encrypted.
- `Model.encryptFields()`, `Model.decryptFields()` and `Model.blindIndex()`.
- Error classes: `EncryptionError`, `EncryptionConfigError`, `DecryptionError`, `UnsupportedOperationError`, each with a stable `code` (`ERR_MED_*`).
- `writeFormat` option (`'v1'` rollback-safe, `'v2'` authenticated) and one-time warnings with stable codes (`MED_SEC001`, `MED_DEP001`, `MED_CFG001`).
- `bindToDocument`: lock encrypted values to the `_id` of their document, so a value copied into another document fails to decrypt (opt-in; `med2d.` format).
- `createKeyProvider` and the `keyProvider` option: keys loaded at run time from any KMS or vault (envelope encryption), refreshed without a restart, failing closed (`KeysUnavailableError`, `ERR_MED_KEYS`; warning `MED_KEY001`).
- `createFieldCipher`: encrypt and decrypt plain data in the plugin's format without a model (queues, exports, the plain MongoDB driver).
- `encryptAllExcept`: encrypt every field except the listed ones, so fields added later are encrypted by default.
- Audit and metrics events through `diagnostics_channel` (`DiagnosticChannels`): decryption failures, key loads, re-encryption runs; never values or keys.
- `tenantKeys` with `createTenantKeyProvider`: keys per tenant for multi-tenant apps. Deleting a tenant's key makes all of its encrypted data unreadable, backups included (crypto-shredding); a value copied into another tenant's document fails to decrypt.
- A read audit event, `DiagnosticChannels.DECRYPT`: one event per document whose encrypted fields were read (model, operation, document `_id`, field paths; never values).
- The `decrypt: false` read option (`find`, `findOne` and `aggregate`, with `lean()`): documents exactly as stored, for exports that must not hold plaintext.
- `Model.blindIndex(path, value, tenantId)` takes the tenant with `tenantKeys`.
- `npx mongoose-encryption-decryption generate-key` prints new random keys.
- `reencryptAll({ continueOnError: true })` counts unreadable documents (`failed`, `failedIds`) instead of stopping.
- Tested migration scripts from mongoose-encryption 3.x and mongoose-field-encryption 7.x ([docs/MIGRATING-FROM-OTHER-PLUGINS.md](docs/MIGRATING-FROM-OTHER-PLUGINS.md)).
- TypeScript types for the options and the model statics. ES module entry point.
- Mongoose 6.6+, all of Mongoose 7, Mongoose 8 and 9.

#### Changed

- `mongoose` is a peer dependency (`^6.6 || ^7 || ^8 || ^9`, wider than 1.2.1's `^7.4.1`). The package has no dependencies; `bcrypt` is removed.
- The options are checked when the plugin is added: with `fields`, unknown fields and overlapping paths throw an `EncryptionConfigError`. With `encodedFields`, the 1.x leniency stays (unknown paths, duplicates and an empty list warn instead).
- The plugin must be added to the schema of the model. On a schema that is used for subdocuments, the first write fails with a Mongoose validation error wrapping an `EncryptionConfigError`.
- A query on an encrypted field throws unless the field is searchable, and so does sorting by one. In version 1 such a query matched nothing.
- Operators that cannot work on encrypted values (`$inc`, `$rename`, `$pull` by value, ...) throw an `UnsupportedOperationError`.
- `Model.collection` encrypts and decrypts too.
- Node.js 18 or newer.

#### Deprecated

- The environment variables `ALGORITHM`, `HASH_ALGORITHM` and `IV_DIVIDER_SIGN` (still read, `MED_DEP001` warning). Use the `legacy` option; they will be ignored from 3.0.0.

#### Fixed

- The plugin failed on Mongoose 9 (`Cannot read properties of undefined (reading 'length')`).

## 2.0.0-next.0

### Major Changes

- 78b27d6: Rewrite with AES-256-GCM, key rotation, searchable fields and full Mongoose operation coverage. Every 1.2.x configuration and stored value keeps working, and 1.x-style configs keep writing the 1.2.x format by default so you can roll back. Fixes 1.2.1 storing `$set` and `updateMany` values in plaintext. Works with Mongoose 6.6 through 9. New: values locked to their document (`bindToDocument`), keys from any KMS with refresh (`createKeyProvider`), keys per tenant with crypto-shredding (`tenantKeys`), a read audit event, encryption outside Mongoose (`createFieldCipher`), and `encryptAllExcept`. See docs/MIGRATION.md.

## 1.2.1

- Documentation.

## 1.2.0

- Encryption and decryption of nested objects.

## 1.0.0

- Initial release.
