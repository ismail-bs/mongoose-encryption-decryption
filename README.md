# mongoose-encryption-decryption

[![npm version](https://img.shields.io/npm/v/mongoose-encryption-decryption.svg)](https://www.npmjs.com/package/mongoose-encryption-decryption)
[![CI](https://github.com/ismail-bs/mongoose-encryption-decryption/actions/workflows/ci.yml/badge.svg)](https://github.com/ismail-bs/mongoose-encryption-decryption/actions/workflows/ci.yml)
![types: included](https://img.shields.io/badge/types-included-blue.svg)
[![license: MIT](https://img.shields.io/npm/l/mongoose-encryption-decryption.svg)](LICENSE)

**Field-level encryption for Mongoose.** A Mongoose plugin that encrypts fields with AES-256-GCM before they reach MongoDB, decrypts them when you read them, and lets you search them. Needs no MongoDB Enterprise or Atlas-only features (it works on MongoDB Community), no driver add-ons and no runtime dependencies.

- Encrypt chosen fields, or everything except a few: nested objects, arrays, numbers, dates, any type
- Key rotation with `reencryptAll()`; keys from AWS KMS, Google Cloud KMS, Azure Key Vault or Vault, refreshed without a restart
- Searchable encrypted fields (blind index): whole values, inside arrays, and optionally by their start or end, such as the last 4 digits
- Tamper detection, optional binding of each value to its document, and audit events for reads and failures
- Keys per customer for multi-tenant apps: delete one tenant's key and all of its data is unreadable, backups included (crypto-shredding)
- Every Mongoose read and write method, including `updateMany`, `bulkWrite`, `lean()`, `populate` and `aggregate` (change streams on request); Mongoose 6.6–9, Node.js 18+, TypeScript types included
- Drop-in upgrade from 1.x: reads the 1.2.x format and, by default, still writes it (rollback-safe)

```bash
npm install mongoose-encryption-decryption
```

## Contents

- **Start:** [Quick start](#quick-start) · [Keys](#keys) · [Migrating from v1](#migrating-from-v1)
- **Encrypt:** [Fields in Mongoose](#encrypt-fields-in-mongoose) · [Everything except a few fields](#encrypt-everything-except-a-few-fields) · [Lock values to their document](#lock-values-to-their-document) · [Supported Mongoose methods](#supported-mongoose-methods) · [Querying encrypted fields](#querying-encrypted-fields) · [Search by start or end](#search-by-the-start-or-end-of-a-value)
- **Keys and operations:** [Key rotation](#key-rotation) · [Encryption status](#see-how-stored-values-are-encrypted) · [Change the search key](#change-the-search-key) · [Stop encrypting a field](#stop-encrypting-a-field) · [Keys from a KMS or vault](#keys-from-a-kms-or-vault) · [Keys per customer (multi-tenant)](#keys-per-customer-multi-tenant-crypto-shredding) · [Outside Mongoose](#encrypt-and-decrypt-outside-mongoose) · [Audit and monitoring](#audit-and-monitoring) · [Read values as stored](#read-values-as-stored-decrypt-false) · [Change streams](#change-streams) · [NestJS](#nestjs)
- **Reference:** [Limitations](#limitations) · [Options](#options) · [Errors](#errors) · [Security](#security) · [Checklist for production](#checklist-for-production) · [Supported versions](#supported-versions) · [Performance](#performance)
- **Choosing:** [Comparison with other plugins and CSFLE](#compared-with-mongoose-encryption-mongoose-field-encryption-and-mongodb-csfle) · [Why this package / when not to use it](#why-this-package--when-not-to-use-it) · [FAQ](#faq)

## Quick start

```ts
// ES module or TypeScript (top-level await)
import mongoose from 'mongoose';
import {
  mongooseEncryptionDecryption,
} from 'mongoose-encryption-decryption';

const userSchema = new mongoose.Schema({
  name: String,
  email: String,
  phone: String,
});
userSchema.plugin(mongooseEncryptionDecryption, {
  fields: ['email', 'phone'],
  // 32 random bytes, see "Keys" below
  keys: [{ id: 'k1', key: process.env.FIELD_KEY! }],
});
const User = mongoose.model('User', userSchema);

await mongoose.connect(process.env.MONGODB_URI!);
const user = await User.create({
  name: 'Ada',
  email: 'ada@example.com',
  phone: '+44 20 0000 0000',
});
console.log(user.email); // 'ada@example.com'
// stored in MongoDB as 'med2.k1.…'
```

Using 1.x? Your existing configuration and data keep working unchanged: see [Migrating from v1](#migrating-from-v1).

## Keys

A key is 32 random bytes. Create one once:

```bash
npx mongoose-encryption-decryption generate-key
```

(`--count 2` prints two, for example an encryption key and a search key; `--format hex` prints hex. In code: `generateKey()`.)

Keep it in a secret manager or an environment variable, never in code, and back it up separately from the database: losing every key that encrypted a value means losing the value. Use a second, different key as `searchKey` if you use searchable fields. To load keys from a KMS or vault at run time, see [Keys from a KMS or vault](#keys-from-a-kms-or-vault); to change keys, see [Key rotation](#key-rotation).

## Encrypt fields in Mongoose

List paths with dots. Array positions are not part of a path: `contacts.phone` means the `phone` of every element of `contacts`.

| Schema                                     | Path to list            | What is encrypted                      |
| ------------------------------------------ | ----------------------- | -------------------------------------- |
| `email: String`                            | `email`                 | the value                              |
| `salary: Number`, `birthDate: Date`, …     | `salary`, `birthDate`   | the value; it comes back with its type |
| `address: { street: String }`              | `address.street`        | the nested value                       |
| `contacts: [{ phone: String }]`            | `contacts.phone`        | `phone` of every element               |
| `allergies: [String]`                      | `allergies`             | every element, one by one              |
| `notes: Schema.Types.Mixed`                | `notes`                 | the whole value, of any type           |

Paths are checked against the schema once, when the plugin is added (a misspelled path throws `EncryptionConfigError`). `null` and missing values are stored as they are. Not possible: `Map` fields, a whole subdocument as one field (list the fields inside it), arrays of arrays. Use `Schema.Types.Mixed` to encrypt a whole object.

Encryption happens where Mongoose hands data to the MongoDB driver, after your hooks, setters, defaults and validators ran on plain values; decryption happens before Mongoose builds documents from results. So a document in memory never holds encrypted values, and nothing your hooks do can leave a value unencrypted. More: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

Runnable examples: [basic](examples/basic.mjs), [nested and arrays](examples/nested-and-arrays.cjs), [key rotation](examples/key-rotation.mjs), [blind index](examples/blind-index.mjs), [keys loaded at startup](examples/custom-key-provider.mjs), [key provider with KMS](examples/key-provider-kms.mjs), [lock to document](examples/bind-to-document.mjs), [encrypt everything except](examples/encrypt-all-except.mjs), [outside Mongoose](examples/field-cipher-queue.mjs), [audit events](examples/audit-events.mjs), [read audit log](examples/read-audit.mjs), [keys per customer](examples/tenant-keys.mjs), [TypeScript](examples/typescript.ts).

### Encrypt everything except a few fields

With `fields`, forgetting to list a new sensitive field stores it in plain text. With `encryptAllExcept`, you list what stays **readable** instead, and everything else is encrypted, including fields added to the schema later:

```ts
import mongoose from 'mongoose';
import { mongooseEncryptionDecryption } from 'mongoose-encryption-decryption';

const patientSchema = new mongoose.Schema(
  { name: String, status: String, email: String, diagnosis: String, passportNumber: String },
  { timestamps: true },
);
patientSchema.plugin(mongooseEncryptionDecryption, {
  encryptAllExcept: ['name', 'status'], // readable; email, diagnosis, passportNumber are encrypted
  keys: [{ id: 'k1', key: process.env.FIELD_KEY! }],
});
```

**Never encrypted:** `_id` (at every level), the version key, the discriminator key and the timestamps.

**Keep readable** the fields you filter, sort, index or populate by. Using an encrypted one for that throws an error. In an aggregation, after a stage that changes documents, it is a warning (`MED_AGG001`) instead, where the plugin can [follow the field](docs/QUERYING.md#aggregations).

**Startup stops with an error for:**

- a typo in the list
- a schema that is not strict (undeclared fields could not be known)
- a discriminator that adds fields without covering them
- fields that cannot be encrypted and are not listed as readable: `Map` fields, arrays of arrays, schemas that contain themselves, and subdocuments with embedded discriminators or a schema that is not strict

**Writing a field the schema does not declare** throws `UnsupportedOperationError`, since it would be stored readable. This covers `{ strict: false }`, `Model.collection` and the field cipher.

### Lock values to their document

By default an encrypted value is tied to its field, not to its document: someone with write access to the database (but not the key) could copy Alice's encrypted `ssn` into Mallory's document, and it would decrypt there. With `bindToDocument`, the document's `_id` is authenticated with every value, so the copy fails with `DecryptionError`:

```ts
import mongoose from 'mongoose';
import { mongooseEncryptionDecryption } from 'mongoose-encryption-decryption';

const accountSchema = new mongoose.Schema({ name: String, ssn: String });
accountSchema.plugin(mongooseEncryptionDecryption, {
  fields: ['ssn'],
  keys: [{ id: 'k1', key: process.env.FIELD_KEY! }],
  bindToDocument: true, // 'require' once reencryptAll() has bound existing values
});
```

- **Format:** bound values are stored as `med2d.<key id>.…`. This needs the v2 format.
- **Writes** work where the `_id` is known: `create`, `save`, `insertMany`, `bulkWrite` inserts, and updates or replaces filtered by `{ _id }`. `updateMany` with another filter and upserts without `_id` throw `UnsupportedOperationError` for bound fields.
- **Reads** need the `_id`. A projection without it gets it added and removed again; `distinct` on a bound field and aggregations that drop `_id` throw.
- **Existing data:** with `true`, unbound values stay readable, and `reencryptAll()` binds them. After that, `'require'` rejects encrypted values that are not bound. Add `requireEncrypted: true` to also reject plain text.
- **Only some fields:** add the plugin twice with the same `keys`, once for the bound fields with `bindToDocument: true` and once for the others.

## Supported Mongoose methods

| Area | Supported |
| --- | --- |
| Writing | `save`, `create`, `insertMany`, `updateOne`, `updateMany`, `findOneAndUpdate`, `findByIdAndUpdate`, `replaceOne`, `findOneAndReplace`, `bulkWrite`, `bulkSave`, `document.updateOne`, and the same calls on `Model.collection`; on Mongoose 6 also `update`, `remove` and `Model.collection.insert/update/remove` |
| Update operators | `$set`, `$setOnInsert`, `$unset`, `$push` (with `$each`, `$position`, `$slice`), `$addToSet` / `$pull` on arrays of subdocuments, positional paths (`a.0.b`, `a.$.b`, `a.$[].b`, `a.$[x].b`), upserts |
| Reading | `find`, `findOne`, `findById`, `findOneAndUpdate`, `findOneAndDelete`, `findOneAndReplace`, with or without `lean()`, `populate`, cursors and streams, `aggregate` and its cursors, `distinct` |
| Schema features | nested paths, subdocuments, arrays of subdocuments, arrays of values, `Mixed`, discriminators, setters, validators, defaults, aliases, virtuals, timestamps, `select: false`, sessions and transactions |

**These throw `UnsupportedOperationError`** on an encrypted field, instead of silently doing the wrong thing:

- calculating: `$inc`, `$mul`, `$min`, `$max`
- `$rename`, and `$pull` or `$addToSet` by an encrypted value
- update pipelines that write the field
- sorting, grouping, `arrayFilters` and `$push` with `$sort` by the field
- an index on the field (use [`searchable`](#querying-encrypted-fields))
- older APIs: `initializeOrderedBulkOp()`, `initializeUnorderedBulkOp()`, `findAndModify`, `findAndRemove`, `mapReduce` (use `bulkWrite` and the methods above)
- `connection.bulkWrite()` of Mongoose 8.9+ (use `Model.bulkWrite`)

**These are not covered**, and give no error:

- access around the model: `connection.db.collection(…)`, `connection.collection(name)`, `connection.client.bulkWrite()`, the shell, other apps
- documents joined by `$lookup`, and fields that a later aggregation stage renamed
- what `$merge` and `$out` write (they are [refused](docs/QUERYING.md#aggregations) where they are known to store plain text in an encrypted field)
- change streams without [`decrypt: true`](#change-streams)
- `Model.hydrate()`: pass it `Model.decryptFields(raw)`
- another Mongoose plugin that replaces the collection of a finished model, until the next operation on the model puts encryption back ([details](docs/SECURITY-MODEL.md#other-mongoose-plugins))
- objects with their own `toBSON()` passed to `Model.collection` (Mongoose documents are fine)

`Model.decryptFields(doc)` decrypts a document you got one of these ways. Full list: [docs/QUERYING.md](docs/QUERYING.md).

## Querying encrypted fields

Encryption is randomized, so MongoDB cannot compare encrypted values. For fields you need to look up, mark them `searchable`: the plugin stores a keyed hash (HMAC-SHA-256, a "blind index") next to the value and rewrites equality queries to use it.

```ts
import mongoose from 'mongoose';
import { mongooseEncryptionDecryption } from 'mongoose-encryption-decryption';

const customerSchema = new mongoose.Schema({ email: String, passport: String });
customerSchema.plugin(mongooseEncryptionDecryption, {
  fields: ['email', 'passport'],
  keys: [{ id: 'k1', key: process.env.FIELD_KEY! }],
  searchKey: process.env.SEARCH_KEY!, // a second key, used only for hashes
  searchable: {
    email: { normalize: (value: string) => value.trim().toLowerCase() },
    passport: { unique: true },
  },
});
const Customer = mongoose.model('Customer', customerSchema);

await Customer.findOne({ email: 'Ada@Example.com' });
await Customer.find({ email: { $in: ['a@example.com', 'b@example.com'] } });
```

| You can search by | Example |
| --- | --- |
| the exact value | `{ email: 'a@example.com' }`, `$eq`, `$ne`, `$in`, `$nin` |
| no value | `{ email: null }`, `$exists` |
| a field in a list of objects (2.1.0) | `{ 'contacts.phone': '…' }`, `$elemMatch` |
| a value in a list (2.1.0) | `{ tags: 'vip' }`, `$all` |
| the start or end, if turned on (2.1.0) | `{ phone: /5678$/ }`, see [below](#search-by-the-start-or-end-of-a-value) |

This also works inside `$and`, `$or` and `$nor`, and in the `$match` stages of an aggregation, as long as the field is still in the documents ([details](docs/QUERYING.md#aggregations)).

**Not possible:** ranges (`$gt`, `$lt`), sorting, and any other pattern.

**Good to know:** a blind index reveals which documents share a value. Do not use it for fields with few possible values (yes/no, a handful of statuses). Details: [docs/QUERYING.md](docs/QUERYING.md).

### Search by the start or end of a value

Since 2.1.0, a searchable text field can also be found by its first or last characters, such as the last 4 digits of a phone number:

```ts
import mongoose from 'mongoose';
import { mongooseEncryptionDecryption } from 'mongoose-encryption-decryption';

const schema = new mongoose.Schema({ phone: String });
schema.plugin(mongooseEncryptionDecryption, {
  fields: ['phone'],
  keys: [{ id: 'k1', key: process.env.FIELD_KEY! }],
  searchKey: process.env.SEARCH_KEY!,
  searchable: { phone: { suffix: 4 } }, // or prefix: 3
});
const Contact = mongoose.model('Contact', schema);

await Contact.find({ phone: /5678$/ });
```

**This reveals more than equality:** someone with a copy of the database sees which documents share those characters. Turn it on only where you need it. Only the lengths you set can be searched (3 to 64 characters); any other pattern throws. Run `reencryptAll()` once for existing data. Details: [docs/QUERYING.md](docs/QUERYING.md#searching-by-the-start-or-end-of-a-value).

## Key rotation

`keys` is a list: the first key encrypts, every key decrypts, and each stored value records the id of its key.

```ts
import mongoose from 'mongoose';
import { mongooseEncryptionDecryption, type EncryptionStatics } from 'mongoose-encryption-decryption';

const schema = new mongoose.Schema({ email: String });
schema.plugin(mongooseEncryptionDecryption, {
  fields: ['email'],
  keys: [
    { id: '2026-12', key: process.env.FIELD_KEY_2026_12! }, // encrypts from now on
    { id: '2026-01', key: process.env.FIELD_KEY_2026_01! }, // still decrypts old data
  ],
});
const Account = mongoose.model<{ email: string }, mongoose.Model<{ email: string }> & EncryptionStatics>(
  'Account',
  schema,
);

console.log(await Account.reencryptAll({ dryRun: true })); // what would change
console.log(await Account.reencryptAll({ batchSize: 500 })); // { scanned, updated, skipped }
```

**Several app instances?** Rotate in two deploys, or old instances cannot read what new ones write during the rollout (they fail with `DecryptionError`, never with wrong data): first add the new key **last** everywhere (it only decrypts), then, once every instance has it, move it **first** (it encrypts) and run `reencryptAll()`. The same applies to a `keyProvider`: instances refresh at different times.

**About `reencryptAll()`:**

- **It is safe while the app is live.** A document that changes during the run is skipped and counted in `skipped`.
- **Run it again** until `updated` and `skipped` are `0`. Then remove the old key.
- **Unreadable documents** stop the run with an error. Pass `continueOnError: true` to count them in `failed` (with their `_id` in `failedIds`) and go on.
- **To resume a large run,** pass `filter: { _id: { $gt: lastId } }` with the `lastId` it returned.

Key management guidance: [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md).

### See how stored values are encrypted

Since 2.1.0, `Model.encryptionStatus()` counts the stored values per field: still plain, in the 1.x format, or encrypted with which key. Check it before you delete an old key, or to show that nothing is readable. It only reads, and decrypts nothing.

```ts
import mongoose from 'mongoose';
import type { EncryptionStatics } from 'mongoose-encryption-decryption';

declare const User: mongoose.Model<{ email: string }> & EncryptionStatics;

const { fields } = await User.encryptionStatus();
console.log(fields.email);
// { plain: 0, v1: 0, keys: { k2: 1200, k1: 3 }, bound: 0 }
// 3 values still need k1: run reencryptAll() before removing it
```

It reads every document, so run it like a report, not per request. Backups can still need a key that no stored value uses.

### Change the search key

Since 2.1.0, `searchKey` takes a list too, so a leaked search key can be replaced while searches keep working: the first key makes new hashes, and queries find the hashes of every key in the list.

```ts
import mongoose from 'mongoose';
import { mongooseEncryptionDecryption } from 'mongoose-encryption-decryption';

const schema = new mongoose.Schema({ email: String });
schema.plugin(mongooseEncryptionDecryption, {
  fields: ['email'],
  keys: [{ id: 'k1', key: process.env.FIELD_KEY! }],
  // the new key first; remove the old one after reencryptAll()
  searchKey: [
    process.env.SEARCH_KEY_NEW!,
    process.env.SEARCH_KEY_OLD!,
  ],
  searchable: ['email'],
});
```

Several app instances, `unique` fields and custom queries need a little care: [docs/QUERYING.md](docs/QUERYING.md#changing-the-search-key).

### Stop encrypting a field

Since 2.1.0, `Model.decryptAll()` turns stored values back into plain ones and removes their search hashes, for all fields or some:

```ts
import mongoose from 'mongoose';
import type { EncryptionStatics } from 'mongoose-encryption-decryption';

declare const User: mongoose.Model<{ phone: string }> & EncryptionStatics;

console.log(await User.decryptAll({ dryRun: true })); // only counts
await User.decryptAll({
  confirmPlaintext: true, // the values become readable
  fields: ['phone'], // leave out for every field
});
```

1. Stop writes to the collection: the plugin encrypts whatever it writes.
2. Run it until `updated` and `skipped` are `0`. It takes the same `filter`, `batchSize`, `dryRun` and `continueOnError` options as `reencryptAll()`.
3. Deploy the schema without the field in `fields` (or without the plugin), then allow writes again. The indexes named `…__bidx` can be dropped.

Backups made before the run stay encrypted, so keep the keys as long as you keep those backups.

## Keys from a KMS or vault

`keys` takes keys you already have. `keyProvider` loads them at run time instead, from AWS KMS, Google Cloud KMS, Azure Key Vault, HashiCorp Vault or anything else, and can refresh them without a restart. The package has no dependency on any of them: your `load` function makes the call. With envelope encryption, only a KMS-encrypted data key is stored in your configuration, so a stolen `.env` file is useless without access to the KMS:

```ts
import mongoose from 'mongoose';
import { createKeyProvider, mongooseEncryptionDecryption } from 'mongoose-encryption-decryption';

declare const kms: { decrypt(wrapped: Buffer): Promise<Buffer> }; // your KMS client

const keyProvider = createKeyProvider({
  async load() {
    const key = await kms.decrypt(Buffer.from(process.env.WRAPPED_DATA_KEY!, 'base64'));
    return [{ id: 'k2026', key }]; // or { keys, searchKey }
  },
  refreshInterval: 60 * 60 * 1000, // optional: reload every hour
  onError: (error) => console.error('key refresh failed', error), // previous keys stay in use
});

const schema = new mongoose.Schema({ ssn: String });
schema.plugin(mongooseEncryptionDecryption, { fields: ['ssn'], keyProvider });
await keyProvider.ready(); // before serving requests
```

It fails closed: until keys are loaded, reading or writing encrypted fields throws `KeysUnavailableError` (`ERR_MED_KEYS`), and nothing is stored unencrypted. A failed, invalid or hung refresh (`loadTimeout`, default 30 s) never replaces working keys. To rotate, return the new key first and keep the old ones until `reencryptAll()` ran. The search key changes the same way, with a [list](#change-the-search-key); a load that drops the key in use is refused. One provider can serve many models and ciphers.

## Keys per customer (multi-tenant, crypto-shredding)

A SaaS app that keeps many customers ("tenants") in one collection can give each tenant its own keys with `tenantKeys`. Each document's encrypted fields use the keys of the tenant named by its tenant field. When a customer leaves, delete that tenant's key in your KMS: every encrypted value of that tenant becomes unreadable, in the database and in every old backup, while other tenants keep working. The package stores no keys; your `load` function fetches each tenant's key:

```ts
import mongoose from 'mongoose';
import { createTenantKeyProvider, mongooseEncryptionDecryption } from 'mongoose-encryption-decryption';

declare const vault: { tenantKey(tenantId: string): Promise<Buffer | null> }; // your KMS or vault

const tenantKeys = createTenantKeyProvider({
  async load(tenantId) {
    const key = await vault.tenantKey(tenantId);
    return key ? [{ id: 'k1', key }] : null; // null: this tenant's keys were deleted
  },
  maxAge: 10 * 60 * 1000, // optional: reload keys after 10 minutes
});

const customerSchema = new mongoose.Schema({ tenantId: String, name: String, email: String });
customerSchema.plugin(mongooseEncryptionDecryption, {
  fields: ['email'],
  tenantKeys: { field: 'tenantId', provider: tenantKeys },
});
const Customer = mongoose.model('Customer', customerSchema);

await Customer.create({ tenantId: 'acme', name: 'Ada', email: 'ada@acme.example' });
const acme = await Customer.find({ tenantId: 'acme' }); // decrypted with acme's key
```

How it works:

- **Writes** take the tenant from the document (`create`, `save`, `insertMany`) or from the filter (`updateOne({ tenantId: 'acme', … })`, `updateMany`).
- **Updates that cannot write encrypted fields:** those without the tenant in the filter, and those with a collation (one that ignores case could match another tenant's documents). The package sends an exact collation itself, so a default collation of the collection cannot widen the match either.
- **`document.updateOne()`** filters by `_id` only before Mongoose 9, so it cannot write encrypted fields there. Use `save()` or `Model.updateOne({ _id, tenantId }, …)`.
- **Moving a document to another tenant:** replace the document. An update cannot change the tenant field.
- **`bulkSave()`** of loaded documents needs Mongoose 7.8 or later here (older versions build its filters without the tenant).
- **Reads** use each result's tenant field, so a query can return several tenants. The tenant field is always returned, even when a projection leaves it out. A value copied into another tenant's document fails with `DecryptionError`.
- **Keys are loaded on demand** by the plugin's hooks for the tenant a document or filter names, and cached (`maxTenants`, default 1000). For `populate`, `bulkWrite`, `insertMany` and reads across tenants, call `await tenantKeys.ready(tenantId)` first (for example in a request middleware); otherwise they fail with `KeysUnavailableError`.
- **Searchable fields** need a search key per tenant (`load` returns `{ keys, searchKey }`), so the search hashes are shredded too; queries on them must name the tenant.
- **Shredding:** delete the key in your KMS, then call `tenantKeys.forget(tenantId)`. Or set `maxAge`, so every process stops using the key within that time. A load that is already running does not bring it back.
- **After shredding,** reads and writes of that tenant's encrypted fields fail with `KeysUnavailableError`. Counting, deleting and updating its readable fields still work, so you can remove the documents.
- **Errors of `load()`** reach you as `KeysUnavailableError`, with the original as `cause`. A failed or empty load is remembered for 5 seconds.
- **One provider, several models:** if one of them has searchable fields, `load` must return a `searchKey` for every tenant. The field cipher has no `tenantKeys` option: build one cipher per tenant with that tenant's keys.
- **Rotation:** return the tenant's new key first and the old one after it from `load`, then run `reencryptAll()`; it loads each tenant's keys itself.

What this does not do: it does not delete documents or remove readable fields (names, ids, timestamps stay as they are), and a copy of a key someone made before you deleted it still works. Example: [examples/tenant-keys.mjs](examples/tenant-keys.mjs).

## Encrypt and decrypt outside Mongoose

`createFieldCipher` encrypts plain objects in exactly the plugin's format, without a model or a database: for messages on a queue, exports, backups, or services that use the plain MongoDB driver. What it writes, a model reads, and the other way round.

```ts
import { createFieldCipher } from 'mongoose-encryption-decryption';

const cipher = createFieldCipher({
  fields: ['email', 'ssn'],
  keys: [{ id: 'k1', key: process.env.FIELD_KEY! }],
});
const message = cipher.encrypt({ name: 'Ada', email: 'ada@example.com', ssn: '123-45-6789' });
// { name: 'Ada', email: 'med2.k1.…', ssn: 'med2.k1.…' } → send it anywhere
const plain = cipher.decrypt(message); // in the consumer, with the same keys
console.log(plain.email, cipher.decryptValue('ssn', message.ssn));
```

- **`schema`:** pass the model's schema to get the same results as the model for arrays of values, setters and search hashes. `searchable` and `encryptAllExcept` need it. `cipher.blindIndex(path, value)` gives the hash to query with the plain driver.
- **`keyProvider` and `bindToDocument`** work as in the plugin. With `bindToDocument`, the `_id` must keep its type: `JSON.stringify` turns an ObjectId into a string, so send such messages as EJSON (`EJSON.stringify` and `EJSON.parse` from `mongoose.mongo.BSON`).
- **Values that BSON would silently change** (a `Set`, an invalid `Date` inside an object, functions) throw `EncryptionError`.
- **With a model at hand,** `Model.encryptFields(data)` and `Model.decryptFields(data)` do the same.

## Audit and monitoring

The package publishes events through Node.js [`diagnostics_channel`](https://nodejs.org/api/diagnostics_channel.html), for audit logs, alerts and metrics:

- a document's encrypted fields were read (a read audit log)
- a value could not be decrypted: tampering, a wrong or missing key, or a value copied from another document
- a key provider loaded its keys, or failed to
- `reencryptAll()` or `decryptAll()` finished

Events contain model names, field paths, key ids, error codes and, for reads, the document `_id`. **They never contain values or keys.** They cost nothing when nobody subscribes.

```ts
import { subscribe } from 'node:diagnostics_channel';
import { DiagnosticChannels, type DecryptErrorEvent } from 'mongoose-encryption-decryption';

subscribe(DiagnosticChannels.DECRYPT_ERROR, (message) => {
  const event = message as DecryptErrorEvent; // { model, path, keyId, code }
  console.warn('encrypted field could not be read', event);
});
```

To log who read which record, combine the read event with your own request context (for example `AsyncLocalStorage`; the event runs in the context the query runs in, so execute the query inside it, `context.run(store, () => Model.find().exec())`; on Mongoose 6.6.x only, documents populated from a model *without* this plugin may report no context, a driver 4.9 limitation not seen from 6.7.5 on):

```ts
import { subscribe } from 'node:diagnostics_channel';
import { DiagnosticChannels, type DecryptEvent } from 'mongoose-encryption-decryption';

subscribe(DiagnosticChannels.DECRYPT, (message) => {
  const event = message as DecryptEvent; // { model, operation, documentId, paths }
  console.log('read', event.model, String(event.documentId), event.paths.join(','));
});
```

| Channel | Message |
| --- | --- |
| `DiagnosticChannels.DECRYPT` | `{ model?, operation, documentId?, paths }`, one per document read (`operation` is `find`, `findOne`, `aggregate`, `distinct`, …). `documentId` is the result's `_id`: none when a projection drops it, and a projection or pipeline can change it; with `bindToDocument` a changed `_id` fails to decrypt |
| `DiagnosticChannels.DECRYPT_ERROR` | `{ model?, path?, keyId?, code }` |
| `DiagnosticChannels.KEYS_LOADED` | `{ keyIds, version }` |
| `DiagnosticChannels.KEYS_LOAD_FAILED` | `{ code?, keysInUse }` |
| `DiagnosticChannels.REENCRYPT` | `{ model, scanned, updated, skipped, failed, dryRun }` |
| `DiagnosticChannels.DECRYPT_ALL` | the same, and `fields?` |

A subscriber must not throw: Node.js reports a subscriber's error as an uncaught exception. If your `_id`s hold personal data (an email as `_id`), treat read events as personal data. Examples: [examples/audit-events.mjs](examples/audit-events.mjs), [examples/read-audit.mjs](examples/read-audit.mjs).

## Read values as stored (`decrypt: false`)

For exports, backups or admin lists that must not hold plaintext, read documents exactly as they are stored, encrypted:

```ts
import mongoose from 'mongoose';
import { mongooseEncryptionDecryption } from 'mongoose-encryption-decryption';

const schema = new mongoose.Schema({ name: String, ssn: String });
schema.plugin(mongooseEncryptionDecryption, { fields: ['ssn'], keys: [{ id: 'k1', key: process.env.FIELD_KEY! }] });
const Patient = mongoose.model('Patient', schema);

const rows = await Patient.find().setOptions({ decrypt: false }).lean(); // rows[0].ssn: 'med2.k1.…'
const stats = await Patient.aggregate([{ $match: {} }]).option({ decrypt: false } as any);
```

- **Works on** `find`, `findOne` and `aggregate`. Every other operation refuses it, so an export never gets plain text by mistake.
- **Needs `lean()`:** a Mongoose document of encrypted values could be saved back, which would encrypt them twice.
- **Do not write such results back** with `create` or `insertMany`: their encrypted text would be encrypted again as if it were the value.
- **`populate`:** documents it adds are read through their own model and are decrypted.
- Queries on searchable fields still work. No read audit event is sent, since nothing is decrypted.

## Change streams

Since 2.1.0, `Model.watch()` can decrypt its events:

```ts
import mongoose from 'mongoose';
import type { EncryptionStatics } from 'mongoose-encryption-decryption';

declare const User: mongoose.Model<{ email: string }> & EncryptionStatics;

const stream = User.watch([], {
  fullDocument: 'updateLookup',
  decrypt: true,
});
stream.on('change', (change) => console.log(change));
stream.on('error', (error) => console.error(error));
```

Without `decrypt: true`, events stay encrypted, because they are often copied to other systems. An event that cannot be decrypted is an `error`, never skipped. Not with `tenantKeys`: there, call `Model.decryptFields()` on `change.fullDocument` yourself. Conditions in the pipeline see the stored, encrypted values.

## NestJS

The plugin works with `@nestjs/mongoose` like any Mongoose plugin:

- **Where:** call `schema.plugin()` with `mongooseEncryptionDecryption` and its options on the schema that `SchemaFactory.createForClass()` returns, before `MongooseModule.forFeature()` builds the model.
- **Only once per schema:** not in a `forFeatureAsync` factory that can run more than once for the same schema. Adding the plugin again for a field it already encrypts throws (with a 1.x-style config, it is skipped with a warning), so nothing is ever encrypted twice.
- **Errors:** map the codes (`ErrorCodes`) to HTTP responses in an exception filter.
- **Keys per tenant:** call `tenantKeys.ready(tenantId)` in a request middleware.

## Options

| Option             | Default                                   | Description |
| ------------------ | ----------------------------------------- | ----------- |
| `fields`           | —                                         | Paths to encrypt. Strictly checked against the schema. |
| `encodedFields`    | —                                         | The 1.x name of `fields`; permanent alias, with 1.x leniency (see MIGRATION). |
| `encryptAllExcept` | —                                         | Encrypt every field except these (instead of `fields`). See [above](#encrypt-everything-except-a-few-fields). |
| `keys`             | —                                         | `{ id, key }[]`; first key encrypts. A key is 32 random bytes (Buffer, 64 hex chars or base64). |
| `keyProvider`      | —                                         | Keys loaded at run time (instead of `keys`), from `createKeyProvider`. See [Keys from a KMS or vault](#keys-from-a-kms-or-vault). |
| `privateKey`       | —                                         | Passphrase, as in 1.x (stretched with scrypt for v2 values). Prefer `keys`. |
| `writeFormat`      | `'v1'` for a 1.x config¹, else `'v2'`     | Format of new values. `'v2'` = AES-256-GCM, authenticated, one-way. `'v1'` = 1.2.x format, rollback-safe. |
| `searchable`       | —                                         | Fields queryable for equality: `string[]` or `{ path: { normalize?, unique?, prefix?, suffix? } \| true }`. |
| `searchKey`        | derived from `privateKey`                 | Key of the blind indexes. Required with `keys` when `searchable` is used. A list while you [change it](#change-the-search-key). |
| `requireEncrypted` | `false`                                   | Throw on stored values that are not encrypted (turn on after migrating). |
| `bindToDocument`   | `false`                                   | `true` or `'require'`: lock values to the `_id` of their document. See [above](#lock-values-to-their-document). |
| `legacy`           | 1.x defaults, or the 1.x env variables    | How 1.x wrote values (`algorithm`, `hashAlgorithm`, `ivDivider`, `typedValues` for unreleased 1.3 builds), or `false` to stop reading 1.x data (recommended once `reencryptAll()` has upgraded it). |
| `tenantKeys`       | —                                         | `{ field, provider }`: keys per tenant (instead of `keys`). See [Keys per customer](#keys-per-customer-multi-tenant-crypto-shredding). |

¹ `encodedFields` + `privateKey` without `keys` — a configuration 1.2.x itself can run. Every option has TSDoc in the bundled types (shown by your editor); `npm run docs` generates the HTML API reference.

Statics added to the model: `encryptFields(data)`, `decryptFields(data)`, `blindIndex(path, value, tenantId?)`, `blindIndexes(path, value, tenantId?)`, `reencryptAll(options)`, `decryptAll(options)`, `encryptionStatus(options)`. Type them with `Model<T> & EncryptionStatics`.

## Errors

All errors extend `EncryptionError` and carry a stable `code`. Messages never contain values or keys.

| Error and `code` | When |
| --- | --- |
| `EncryptionConfigError` (`ERR_MED_CONFIG`) | Invalid options, at `schema.plugin()` time; or encryption cannot work on this model, for example because another plugin has locked its collection |
| `DecryptionError` (`ERR_MED_DECRYPT`) | Wrong key, tampered or damaged value |
| `UnsupportedOperationError` (`ERR_MED_UNSUPPORTED`) | A query/update that cannot work on encrypted data |
| `EncryptionError` (`ERR_MED_ENCRYPT`) | A value cannot be serialized |
| `KeysUnavailableError` (`ERR_MED_KEYS`) | A key provider has not loaded keys (yet), or a tenant's keys are not loaded or were deleted |

Warnings (once per process, via `process.emitWarning`; silence with `MED_NO_WARNINGS=1` or a comma-separated list of codes): `MED_SEC001` new values use the 1.x format (also silenced by setting `writeFormat: 'v1'` explicitly), `MED_DEP001` the 1.x environment variables are in use, `MED_CFG001` a 1.x-tolerated option has no effect, `MED_KEY001` a key provider's initial or timed load failed (once per run of failures, unless `onError` is given; a failed `refresh()` rejects instead), `MED_AGG001` an aggregation or projection cannot give the right result with an encrypted field (once per case).

## Security

- **Cipher:** AES-256-GCM via Node.js `crypto`, a fresh random 96-bit nonce per value, 128-bit authentication tag. The key id and the field path are authenticated with the value, so a changed value, or one copied to another field, fails with `DecryptionError`.
- **Format:** `med2.<key id>.<base64url(nonce | ciphertext | tag)>`; one type byte inside keeps numbers, dates, booleans, buffers and objects (as BSON) typed.
- **Not protected:** someone with both the database and the key; copying a value to the same field of another document (unless `bindToDocument` is on); the length of values; which values are `null`; for searchable fields, which documents share a value (and with `prefix` or `suffix`, a start or end).
- **1.x data** (AES-256-CBC, no integrity check, a key with 128 bits of strength) stays readable. Move it to v2 with `writeFormat: 'v2'` + `reencryptAll()`.

Threat model and key management: [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md). Report vulnerabilities privately: [SECURITY.md](SECURITY.md). This package has not had an independent security audit.

### Checklist for production

1. Create keys with `generate-key`, one for encryption and another as `searchKey`. Never commit them.
2. Back up the keys, apart from the database, and test that you can restore them. Without them the data is lost.
3. Coming from 1.x: when you no longer need to roll back, set `writeFormat: 'v2'` and run `reencryptAll()`.
4. Try `reencryptAll()` and `decryptAll()` with `dryRun: true` first, and take a backup.
5. Once `encryptionStatus()` shows no `plain` values, set `requireEncrypted: true`, so values written around the plugin are noticed.
6. Consider `bindToDocument` if someone could write to the database but not read the keys.
7. Make only fields searchable that you must search, and use `prefix` and `suffix` sparingly.
8. Subscribe to `DiagnosticChannels.DECRYPT_ERROR` to hear about tampering or a missing key.

## Migrating from v1

Nothing to change to upgrade: 2.x accepts every 1.2.x configuration, reads all 1.2.x data, and (for a 1.x-style config) keeps **writing the 1.2.x format by default**, so you can roll back to 1.2.1. A one-time `MED_SEC001` warning tells you when you are ready for the stronger format:

```ts
import mongoose from 'mongoose';
import { mongooseEncryptionDecryption } from 'mongoose-encryption-decryption';

const schema = new mongoose.Schema({ email: String, profile: { ssn: String } });
schema.plugin(mongooseEncryptionDecryption, {
  encodedFields: ['email', 'profile.ssn'], // unchanged 1.x options
  privateKey: process.env.ENCRYPTION_PASSPHRASE!,
  writeFormat: 'v2', // opt in once you no longer need to roll back (one-way)
});
```

Then run `Model.reencryptAll()` to upgrade stored values. 2.x also fixes 1.2.1 bugs that stored `$set`/`updateMany` values in plaintext. Every behavior difference, before/after examples and the deprecation schedule: [docs/MIGRATION.md](docs/MIGRATION.md).

## Supported versions

| | CI matrix | Tested | Notes |
| --- | --- | --- | --- |
| Node.js | 18, 20, 22, 24, 26 | 18, 20, 22, 24, 26 | 18 and 20 are end of life upstream; still allowed by `engines` (`>=18`) |
| Mongoose | 6.6.0, 6.x, 7.0.0, 7.x, 8.x, 9.x | 6.6.0, 6.13, 7.0.0, 7.3, 7.4.0, 7.8, 8.0.0, 8.24, 9.0.0, 9.13 | peer dependency `^6.6.0 \|\| ^7.0.0 \|\| ^8.0.0 \|\| ^9.0.0`; Mongoose 9 needs Node.js 20.19+; below 6.6 is refused |
| MongoDB | 6.0, 7.0, 8.0, 9.0 | 6.0, 7.0, 8.3, 9.0 | 6.0 is end of life upstream. Sharded cluster: tested with one shard, including a collection sharded by the tenant field; not run in CI |

## Performance

Measured with [`bench/compare.js`](bench/compare.js) (`npm run bench:compare`): 2,000 documents with four encrypted string fields, median of 5 rounds, two runs on a developer laptop. A rough guide only: numbers on your hardware will differ.

| Variant                                    | insertMany docs/s | find docs/s     |
| ------------------------------------------ | ----------------- | --------------- |
| No encryption                              | 52,762 – 55,555   | 118,555 – 138,615 |
| **This package, `keys` (v2 format)**       | 23,664 – 25,255   | 44,335 – 44,394 |
| This package, 1.x config (v1 format)       | 20,478 – 25,189   | 42,117 – 51,017 |
| 1.2.1                                      | 18,591 – 18,620   | 40,771 – 43,056 |
| mongoose-field-encryption 7.0.1            | 20,351 – 21,094   | 28,559 – 29,145 |
| mongoose-encryption 3.0.0²                 | 4,861 – 5,287     | 42,319 – 48,858 |

² inserted with `create`, because mongoose-encryption does not encrypt `insertMany`. Single-document `save` and `findById` p95 latencies were within 0.9–3.6 ms for every variant and dominated by the database round trip; run-to-run noise was larger than the differences, so no ranking is claimed. Encrypting one short string takes about 2 µs (`npm run bench`). Details: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## Compared with mongoose-encryption, mongoose-field-encryption and MongoDB CSFLE

CSFLE / QE: MongoDB Client-Side Field Level Encryption and Queryable Encryption. Checked 2026-12-18 against each project's README and npm metadata; the rows marked † were measured on 2026-12-19 by tests in this repository that run the real packages ([test/compat/competitors.spec.ts](test/compat/competitors.spec.ts); [sources](docs/COMPARISON.md)). Corrections welcome.

| | This package 2.x | mongoose-field-encryption 7.0.1 | mongoose-encryption 3.0.0 | MongoDB CSFLE / QE |
| --- | --- | --- | --- | --- |
| Cipher | AES-256-GCM | AES-256-CBC | AES-256-CBC + HMAC-SHA-512 | AES-256 (AEAD), by the driver |
| What is encrypted | fields, nested, arrays, or all but listed fields | top-level fields only † | whole document but excluded fields, or listed fields | per field |
| Tamper detection | yes | no † | yes | yes |
| Values tied to their document | opt-in | no | yes | not checked |
| Key rotation built in | yes | no | no | yes |
| Equality queries | yes (opt-in) | with a fixed salt | no | yes ¹ |
| `insertMany` encrypted | yes | yes † | no † | yes |
| `$set`, `updateMany`, `bulkWrite` encrypted | yes | no † ² | no † ² | yes |
| Runs on any MongoDB | yes | yes | yes | with limits ³ |
| KMS integration | yes, any KMS | no | no | yes |
| Keys per tenant | yes | not documented | not documented | not checked |
| Use without a model | yes | values only | no | yes ⁴ |
| Audit events | yes | no | no | driver events |
| TypeScript types | bundled | bundled | bundled | via the driver |
| Migration to this package | — | [tested script](docs/MIGRATING-FROM-OTHER-PLUGINS.md) | [tested script](docs/MIGRATING-FROM-OTHER-PLUGINS.md) | — |

**How this package does it:**

- values tied to their document: `bindToDocument`
- key rotation: key ids and `reencryptAll()`
- equality queries: a blind index (`searchable`)
- any KMS: `keyProvider`, refreshed without a restart
- keys per tenant: `tenantKeys` (crypto-shredding)
- without a model: `createFieldCipher` (documents and values)
- audit events: `diagnostics_channel` (reads and failures)

**About the others:**

- **mongoose-field-encryption:** a nested path is stored readable †, and a changed value decrypts to a different value without an error †. Equality queries need a fixed salt (deterministic encryption). Outside a model it encrypts single values (`fieldEncryption.encrypt`/`decrypt`).
- **mongoose-encryption:** authenticates values with an HMAC and the document's `_id`.
- **CSFLE:** rotates keys with a key vault and a KMS (cloud KMS providers, KMIP).

**Notes on the table:**

- ¹ Queryable Encryption adds range queries, and prefix, suffix and substring queries on recent servers.
- ² mongoose-field-encryption stores `updateMany` and `bulkWrite` values readable †; mongoose-encryption stores `$set` values readable †.
- ³ Automatic encryption needs Atlas or Enterprise; Queryable Encryption needs a replica set.
- ⁴ With the driver's explicit encryption.

**Where the others are stronger:**

- **MongoDB's native encryption** supports richer queries and keeps keys out of your app process (the KMS decrypts data keys). A `keyProvider` still brings them into the process.
- **mongoose-encryption** can also authenticate readable fields you choose (`additionalAuthenticatedFields`) and tie values to a collection (`collectionId`). `bindToDocument` covers the encrypted fields of one document.
- **mongoose-field-encryption** can encrypt `null` values. Here `null` stays `null`.

**Switching from mongoose-encryption or mongoose-field-encryption?** Tested migration scripts and a step-by-step guide: [docs/MIGRATING-FROM-OTHER-PLUGINS.md](docs/MIGRATING-FROM-OTHER-PLUGINS.md).

## Limitations

Good to know before you start. Where something cannot work, the package throws a clear error instead of returning wrong results, except where noted.

**Encrypted fields cannot be**

- searched by range or by a free pattern, or sorted or grouped by: only equality works, and the start or end of a text if you turn that on, on `searchable` fields
- used in `$inc`, `$mul`, `$min`, `$max` and other operators that compute on the stored value
- compared by `$addToSet`: a subdocument with an encrypted field is always added, also when the array has an equal one
- a `Map`, a whole subdocument (list the fields inside it, or use `Mixed`), or an array of arrays

**A `Mixed` field that is encrypted as a whole**

- can only be read or changed as a whole. For a part of it there is no error, only a warning (`MED_AGG001`) for a projection: `select('notes.title')` returns nothing, `select('-notes.secret')` still returns the secret, and `$unset: { 'notes.secret': 1 }` removes nothing. Set the whole field again instead.

**Searchable fields**

- reveal which documents share a value; do not use them for values with few possibilities (yes/no, a country)
- cannot be `unique` inside an array, or together with `prefix` or `suffix`
- are not found in data written before you made them searchable, until you run `reencryptAll()` once; for arrays of values, run it [before you deploy](docs/QUERYING.md#fields-inside-arrays)
- that are arrays of values (`tags`) cannot be used with `tags.$`

**Not encrypted or decrypted for you**

- a schema for subdocuments that has the plugin when its parent schema does not: add the plugin to the parent, with paths such as `contacts.phone`. `create()` and `save()` refuse the wrong setup, but `updateOne()`, `findOneAndUpdate()`, `replaceOne()` and `insertMany()` with `lean` store **plain text without an error**
- a schema made with Mongoose's `schema.pick()`: it does not copy plugins, so add this one again
- change streams without `decrypt: true`, documents joined with `$lookup`, and access around the model such as `connection.db.collection()`: no error here; use `Model.decryptFields()` / `encryptFields()`

**Running it**

- It is a server library for Node.js (CI also loads it in Bun and Deno), not for browsers.
- Losing every key that encrypted a value means losing the value. Back up keys separately.
- Encrypted text is longer than the value: about 47 bytes plus a third.
- `reencryptAll()`, `decryptAll()` and `encryptionStatus()` read the whole collection (or your `filter`): run them as jobs, not per request.
- It does not protect against someone who has both the database and the keys, or who controls your application server.
- Encrypting fields can help with rules such as GDPR or HIPAA, but using this package does not make an application compliant.

Every query and operator: [docs/QUERYING.md](docs/QUERYING.md). What is protected: [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md).

## Why this package / when not to use it

Use it when you want field-level encryption on any MongoDB edition (including Community and standalone servers), with Mongoose semantics unchanged, keys you manage, rotation, and equality search. Do not use it when you need range or text search on encrypted data, keys that never enter your application (use a KMS-backed solution such as MongoDB CSFLE), or protection against an attacker who controls your application server.

## FAQ

**Does it support `updateMany`?** Yes, and `bulkWrite`, `replaceOne`, upserts and `$push`. (1.2.1 stored `updateMany` values in plaintext; 2.x encrypts them.)

**How do I rotate keys?** Put a new key first in `keys`, deploy, run `Model.reencryptAll()`, then remove the old key. See [Key rotation](#key-rotation).

**Can I stop using it later?** Yes. `Model.decryptAll()` turns the stored values back into plain ones. See [Stop encrypting a field](#stop-encrypting-a-field).

**How do I query encrypted fields?** Mark them `searchable` for equality queries. Ranges, sorting and free patterns are not possible. See [Querying encrypted fields](#querying-encrypted-fields).

**Can I search by the last 4 digits or the first letters?** Yes, if you turn it on for the field: `searchable: { phone: { suffix: 4 } }`, then `{ phone: /5678$/ }`. It reveals more than equality. See [Search by the start or end of a value](#search-by-the-start-or-end-of-a-value).

**Which Mongoose versions work?** 6.6 through 9. The oldest and latest release of each line are in the CI matrix and were verified locally on Node.js 18–26 with MongoDB 6.0, 7.0, 8.3 and 9.0 (see the table above).

**Can I add it to a collection that already has plain data?** Yes. Plain values are read as they are; run `reencryptAll()` to encrypt them, then set `requireEncrypted: true`.

**Can I roll back to 1.2.1 after upgrading?** Yes, as long as you keep the default `writeFormat` for a 1.x config. After switching to `writeFormat: 'v2'`, 1.2.1 cannot read new values.

**Does `lean()` return decrypted values?** Yes.

**Can someone copy an encrypted value from one document to another?** Without `bindToDocument`, yes, and it decrypts there; with it, the copy fails with `DecryptionError` (except into a document with the same `_id` in another collection). See [Lock values to their document](#lock-values-to-their-document).

**Can the keys come from AWS KMS or Vault?** Yes, with `createKeyProvider`. See [Keys from a KMS or vault](#keys-from-a-kms-or-vault).

**Can each customer of a multi-tenant app have its own key?** Yes, with `tenantKeys`. Deleting a customer's key then makes all of their encrypted data unreadable, backups included. See [Keys per customer](#keys-per-customer-multi-tenant-crypto-shredding).

**Can I log who read encrypted data?** Yes: subscribe to `DiagnosticChannels.DECRYPT` for one event per document read. See [Audit and monitoring](#audit-and-monitoring).

**Does it work with NestJS?** Yes, with `@nestjs/mongoose`. See [NestJS](#nestjs).

**Is this an alternative to MongoDB CSFLE or Queryable Encryption?** For many apps, yes: it needs no Enterprise or Atlas-only features and no extra native libraries, and keeps Mongoose behavior unchanged. CSFLE/QE are stronger when keys must never enter your app process, or when you need range or text queries on encrypted data. See [the comparison](#compared-with-mongoose-encryption-mongoose-field-encryption-and-mongodb-csfle).

**How is it different from mongoose-encryption and mongoose-field-encryption?** Authenticated AES-256-GCM, key rotation, searchable fields, nested and typed values, every write path (including `insertMany`, `updateMany` and `bulkWrite`), keys from a KMS, audit events. Details and sources: [the comparison](#compared-with-mongoose-encryption-mongoose-field-encryption-and-mongodb-csfle). To switch, use the [migration scripts](docs/MIGRATING-FROM-OTHER-PLUGINS.md).

**What is `fieldEncryption`?** A shorter name for `mongooseEncryptionDecryption` (the same function; also the default export). It is not related to the `mongoose-field-encryption` package.

**Does it work with Next.js?** Yes, in server code (route handlers, server components, server actions) on the Node.js runtime. Every change is checked by building a Next.js app with Turbopack and with webpack. Use 2.0.1 or later: in 2.0.0, imports were `undefined` under Turbopack.

**Does it work with Bun, Deno and bundlers?** Yes, on the server. CI loads it in Bun, Deno, webpack, Rspack, Rollup, Vite and esbuild on every change. Two notes: when bundling to ESM with esbuild, add the usual `createRequire` banner for packages that use `require('crypto')`, or keep it external. And webpack 5.114.0 and 5.114.1 have a bug in their new minifier that breaks bundled server code ("Cannot access … before initialization", checked 2026-12-21): use 5.113, or `optimization: { minimize: false }`.

## Contributing and releases

[CONTRIBUTING](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Releasing](docs/RELEASING.md) · [Architecture](docs/ARCHITECTURE.md)

## License

[MIT](LICENSE)
