# Querying encrypted fields

Encryption is randomized: the same value encrypts differently every time,
so MongoDB cannot compare encrypted values. What is possible depends on
whether the field is `searchable`.

## Not searchable (the default)

Any condition on the field throws `UnsupportedOperationError`, because it
could never match. 1.x silently matched nothing.

Allowed without `searchable`: `null` checks, `$exists`, `$type`, `$size`
(they do not look at the content), and queries on other fields.

## Searchable fields (blind index)

```ts
import mongoose from 'mongoose';
import { mongooseEncryptionDecryption } from 'mongoose-encryption-decryption';

const schema = new mongoose.Schema({ email: String });
schema.plugin(mongooseEncryptionDecryption, {
  fields: ['email'],
  keys: [{ id: 'k1', key: process.env.FIELD_KEY! }],
  searchKey: process.env.SEARCH_KEY!,
  searchable: { email: { normalize: (value: string) => value.trim().toLowerCase(), unique: true } },
});
```

The plugin stores `HMAC-SHA-256(searchKey, path \0 value)` in
`<field>__bidx` (indexed; unique with `unique: true`) and rewrites
conditions on the field to that hash.

| Query | Supported |
| --- | --- |
| `{ email: v }`, `$eq`, `$ne`, `$in`, `$nin` | yes |
| `null`, `$exists`, `$type`, `$size` | yes |
| `$in` / `$nin` mixing `null` and values | no — write `$or: [{ f: null }, { f: { $in: [...] } }]` |
| inside `$and`, `$or`, `$nor` | yes |
| `$match` stages of `aggregate` before the first stage that reshapes documents (only `$sort`, `$limit`, `$skip`, `$sample`, `$unwind`, `$lookup` may come first) | yes (`$match` rewritten) |
| upsert with an equality on the field | yes (value and hash written on insert) |
| ranges (`$gt`, `$lt`, …), `$regex` | no — `UnsupportedOperationError` |
| `$text` | sent as is: it searches only text indexes, and an index on an encrypted field is refused, so it never searches encrypted values |
| sort by the field | no — `UnsupportedOperationError` |
| `$expr` / `$where` naming the field (`'$ssn'`, `'$$ROOT.ssn'`, `{ $getField: 'ssn' }`) | no — refused |
| `$expr` reaching the field through its parent or the whole document (`'$address'`, `'$$ROOT'`, `$let`, `$$this`, `$function`), or `$where` building the name (`this['ss' + 'n']`) | not detected: compares the encrypted text, so it matches nothing |
| fields inside arrays, undeclared fields | cannot be searchable |
| `$match` after a reshaping stage, inside `$facet` / `$lookup` / `$unionWith`, and the filters of `$geoNear` (`query`) and `$graphLookup` (`restrictSearchWithMatch`) | not rewritten (no match) |
| `$group` / `$bucket` / `$bucketAuto` / `$sortByCount` keyed by the field | no — refused (equal values encrypt differently) |
| `arrayFilters` conditions on the field, `$push` with `$sort` by it | no — refused |

Documents joined by `$lookup` are not decrypted (they come from another
collection path): decrypt them with `Model.decryptFields(...)`. A `normalize`
function receives the value after Mongoose cast it to the field's type.

`Model.blindIndex(path, value)` returns the stored hash for your own
aggregation stages.

With `tenantKeys`, each tenant has its own search key, so a query on a
searchable field must name the tenant as an equality (`{ tenantId: 'acme',
email: v }`, or inside `$and`); otherwise it throws
`UnsupportedOperationError`. `Model.blindIndex(path, value, tenantId)` takes
the tenant. The same holds for `distinct` on an encrypted field, and for
updates that write encrypted fields.

## Reading values as stored (`decrypt: false`)

`find().setOptions({ decrypt: false }).lean()`, `findOne(...)` the same way,
and `aggregate(...).option({ decrypt: false })` return documents exactly as
stored: encrypted values and their `__bidx` hashes. Conditions on
searchable fields are still rewritten. It needs `lean()` and is refused on
`findOneAndUpdate` / `findOneAndReplace` / `findOneAndDelete`.

## Trade-offs

- A blind index reveals which documents share a value, and with outside
  knowledge, possibly the value (a field with few possible values, such as
  yes/no or a country, can be guessed by counting). Only make fields
  searchable where that is acceptable.
- `normalize` runs on writes and on queries; changing it, or `searchKey`,
  requires `reencryptAll()` to rebuild every hash.
- Random encryption stays the default; searchability is opted into per field.

## Alternatives for richer queries

MongoDB Queryable Encryption supports equality and range queries (and,
depending on the server version, prefix/suffix/substring) with keys in a
KMS. Automatic encryption needs MongoDB Atlas or Enterprise and a replica
set or sharded cluster. Mongoose supports it from 8.15
([Mongoose docs](https://mongoosejs.com/docs/field-level-encryption.html)).
