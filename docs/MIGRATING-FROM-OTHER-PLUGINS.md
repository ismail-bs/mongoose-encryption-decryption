# Migrating from mongoose-encryption or mongoose-field-encryption

Two scripts move a collection from another encryption plugin to this one:

- [examples/migrations/migrate-from-mongoose-encryption.cjs](../examples/migrations/migrate-from-mongoose-encryption.cjs) (mongoose-encryption 3.x: whole-document and `encryptedFields` modes, with authentication)
- [examples/migrations/migrate-from-mongoose-field-encryption.cjs](../examples/migrations/migrate-from-mongoose-field-encryption.cjs) (mongoose-field-encryption 7.x: removes its `__enc_*` marker fields)

Both are tested against data written by the real packages
([test/compat/migrations.spec.ts](../test/compat/migrations.spec.ts), part of
`npm run test:compat`). Copy the one you need into your project.

## What the scripts guarantee

- **Never plaintext in the database.** Each document is decrypted by the old
  plugin itself (so mongoose-encryption's signature check runs), encrypted with
  this plugin in memory, checked to decrypt back to the same data, and only
  then written, in one atomic replace.
- **No downgrade.** A field the old plugin kept encrypted is never stored
  readable unless you list it in `acknowledgeReadable`. Otherwise the run
  stops before writing that batch.
- **No lost writes.** The replace only matches if the stored document is still
  exactly what was read; a document changed meanwhile is skipped and reported.
- **Verified.** Every written document is read back and checked.
- **Re-runnable and resumable.** Migrated documents are not read again;
  `--after '<EJSON _id>'` skips ahead, `--max-batches` stops early, `--dry-run`
  writes nothing.
- **Documents the old plugin left readable** (mongoose-encryption does not
  encrypt `insertMany`; mongoose-field-encryption does not encrypt
  `updateMany`/`bulkWrite`) are encrypted too: by `reencryptAll()` at the end,
  or, for mongoose-field-encryption fields marked encrypted but holding
  plaintext, reported as `inconsistent` and taken with
  `onInconsistent: 'use-stored-value'`.
- **Nothing sensitive in the output:** ids, counts and error class names only.

## Steps

1. **Back up the collection.**
2. Install this package next to the old one (keep the old one until the
   migration is done).
3. Write a config module (see the header of the script for every option):

   ```js
   // users.migration.cjs
   module.exports = (mongoose) => ({
     uri: process.env.MONGODB_URI,
     collection: 'users',
     modelName: 'User', // mongoose-encryption only: the name it signed with
     schema: () => new mongoose.Schema({ name: String, email: String, ssn: String }),
     // Exactly the options your app passes to the old plugin:
     source: { encryptionKey: process.env.OLD_ENC_KEY, signingKey: process.env.OLD_SIG_KEY },
     // The new plugin's options:
     target: { fields: ['email', 'ssn'], keys: [{ id: 'k1', key: process.env.FIELD_KEY }] },
     acknowledgeReadable: [], // fields the old plugin encrypted that may become readable
   });
   ```

4. **Dry run**, and read the summary:

   ```bash
   node migrate-from-mongoose-encryption.cjs --config ./users.migration.cjs --dry-run
   ```

5. **Stop the application's writes** (the old app cannot read the new format,
   and the new app cannot read the old one), run without `--dry-run`, and run
   again until the summary reports nothing left (`remainingLegacy: 0`, no
   `failed`, no `changedMeanwhile`). Exit code 0 means done, 2 means some
   documents were left alone (their ids are in the summary), 1 means aborted.
6. Deploy the app with this plugin, then remove the old one.

## Differences to know

- mongoose-encryption in whole-document mode also encrypts timestamps and
  subdocument `_id`s; with `encryptAllExcept` they stay readable here, so the
  first dry run stops and names them: list them in `acknowledgeReadable` if
  that is acceptable, or encrypt them with `fields`.
- mongoose-encryption's `additionalAuthenticatedFields` (signing readable
  fields) and `collectionId` have no equivalent; `bindToDocument` ties
  encrypted values to their document.
- Values the old plugin encrypted as `null` become readable `null`.
- mongoose-field-encryption stores nested paths (`a.b`) readable; this plugin
  encrypts them if you list them in `target`.
- Measured differences between the plugins: [COMPARISON.md](COMPARISON.md#measured-behavior-2026-12-19).
