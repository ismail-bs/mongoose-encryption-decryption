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
| `null`, `$exists`, `$size` | yes |
| `$type` | sees the stored type: an encrypted value is always a `'string'`, also for a number or a date |
| `$in` / `$nin` mixing `null` and values | no — write `$or: [{ f: null }, { f: { $in: [...] } }]` |
| inside `$and`, `$or`, `$nor` | yes |
| `$match` stages of `aggregate` before the first stage that reshapes documents (only `$sort`, `$limit`, `$skip`, `$sample`, `$unwind`, `$lookup` may come first) | yes (`$match` rewritten) |
| upsert with an equality on the field | yes (value and hash written on insert) |
| ranges (`$gt`, `$lt`, …) | no — `UnsupportedOperationError` |
| `$regex`, `/…/` | only the start or end of the value, if [turned on](#searching-by-the-start-or-end-of-a-value); else `UnsupportedOperationError` |
| `$all` | yes, since 2.1.0 |
| `$text` | sent as is: it searches only text indexes, and an index on an encrypted field is refused, so it never searches encrypted values |
| sort by the field | no — `UnsupportedOperationError` |
| `$expr` / `$where` naming the field (`'$ssn'`, `'$$ROOT.ssn'`, `{ $getField: 'ssn' }`) | no — refused |
| `$expr` reaching the field through its parent or the whole document (`'$address'`, `'$$ROOT'`, `$let`, `$$this`, `$function`), or `$where` building the name (`this['ss' + 'n']`) | not detected: compares the encrypted text, so it matches nothing |
| fields of subdocuments in an array (`contacts.phone`), with `$elemMatch`, positions and `contacts.$.phone` updates | yes, since 2.1.0; not `unique`, and not in the filter of an upsert |
| arrays of values (`tags: [String]`): one value, `$in`, `$all`, a position, `$push`, `$pop` and position updates | yes, since 2.1.0; not `unique`, a whole array, `$elemMatch`, `$` (`tags.$`), an upsert's filter, or a `$match` after `$unwind` of it |
| undeclared fields | cannot be searchable |
| `$elemMatch` in a projection (`{ contacts: { $elemMatch: { phone: v } } }`) | yes, since 2.1.0, on searchable fields |
| `$addToSet` of a subdocument with an encrypted field | always adds it: encrypted values are never equal |
| `$match` after a reshaping stage, inside `$facet` / `$lookup` / `$unionWith`, and the filters of `$geoNear` (`query`) and `$graphLookup` (`restrictSearchWithMatch`) | not rewritten (no match) |
| `$group` / `$bucket` / `$bucketAuto` / `$sortByCount` keyed by the field | no — refused (equal values encrypt differently) |
| `arrayFilters` conditions on the field, `$push` with `$sort` by it | no — refused |

Documents inside `$facet` are decrypted like other results, since 2.1.2. That
includes the pages of `mongoose-aggregate-paginate-v2`; with an older version,
pass it `useFacet: false`. Put a `$match` on an encrypted field before the
`$facet`, not inside it.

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

## Fields inside arrays

For a field of subdocuments in an array, every element keeps the hash of its
own value next to it, so queries mean what they mean on plain data: `{
'contacts.phone': v }` matches a document with such an element, `$ne` one
without any, and `$elemMatch` one element that meets all conditions.

- **Data written before the field was searchable** has no hashes and is not
  found until you run `reencryptAll()` once.
- **`unique` is refused:** MongoDB indexes an element without the field as
  `null`, so two documents with such elements would count as duplicates.
- **Upserts** cannot filter by it: MongoDB would create an object where the
  schema has an array.

For an array of values (`tags: [String]`), the hashes are an array of their
own, `tags__bidx`, with one hash per value at the same position. Every update
the package allows changes both arrays the same way.

- **Turning it on for existing data:** run `reencryptAll()` from a script that
  already has the new `searchable`, *before* you deploy it to the application,
  and once more after. In between, old instances write values without hashes:
  those are not found until the second run. Deploying first instead makes
  updates by position (`tags.1`) and later `$push`es fail on documents that
  have no hashes yet (MongoDB: "must be an array"), until `reencryptAll()` has
  put them right.
- **`$` is refused** in updates and projections (`tags.$`, `contacts.$`) when the
  filter has a condition on such an array: MongoDB would count the position in
  the hashes, and on a document that is not up to date change the wrong
  element. Read the document and save it, or use a number (`tags.1`).

## Searching by the start or end of a value

`searchable: { phone: { suffix: 4 }, name: { prefix: [3, 5] } }` stores one
more hash per length, and answers exactly these patterns:

| Query | With `prefix: 3, suffix: 4` |
| --- | --- |
| `{ phone: /^017/ }`, `{ phone: /5678$/ }`, `{ phone: { $regex: '5678$' } }` | yes |
| `/^01/`, `/678$/` (another length) | no — refused, with the possible lengths |
| `/567/`, `/^01.*78$/`, `/^(017)/` | no — refused |
| `/^smi/i` | only if `normalize` ignores case (`toLowerCase`) |

- **What it reveals:** whoever can read the database sees which documents share
  the same start or end, without knowing the characters. The last 4 digits
  have only 10,000 possibilities, so frequent ones may be guessed by counting,
  and with a leaked search key all of them can be. Use it for a field only if
  that is acceptable, and prefer longer parts.
- For `String` fields outside arrays, lengths 3 to 64 (in characters), not
  together with `unique`.
- `normalize` runs on the value and on the text of the pattern, so it must
  treat a part like the whole: lower case and removing spaces do, adding a
  country code does not.
- A value that ends with a line break is searched with it: MongoDB's `$` also
  matches before a final line break, the hash does not. `normalize: (v) =>
  v.trim()` avoids the difference.
- After turning it on or off, run `reencryptAll()`.

## Changing the search key

A stored hash is only found with the key that made it. Since 2.1.0,
`searchKey` can be a list: the first key makes new hashes, and queries look
for the hashes of every key (`$eq` becomes `$in`, `$ne` becomes `$nin`), so
nothing is missed while the stored hashes are rebuilt.

1. Deploy `searchKey: [oldKey, newKey]`: every instance can find both. With
   a single instance, skip this step.
2. Deploy `searchKey: [newKey, oldKey]`: new hashes use the new key.
3. Run `Model.reencryptAll()` until `updated` and `skipped` are `0`.
4. Deploy `searchKey: newKey`.

With a `keyProvider` or `tenantKeys`, return the same lists from `load()`; no
restart is needed. A key provider refuses a load that drops the key it was
making hashes with.

- **`unique` fields:** the unique index compares hashes, so between steps 2
  and 3 it cannot see that a new document has the value of an old one. Such a
  duplicate is not hidden: `reencryptAll()` stops at it with MongoDB's
  duplicate key error (`E11000`). Remove one of the two and run it again, or
  stop writes to the collection between steps 2 and 3.
- **Fields in arrays:** `$eq` and `$in` on the same field in one condition are
  refused while there are several keys. Use `$and` with two conditions.
- **Custom queries:** use `Model.blindIndexes(path, value)` with `$in`;
  `blindIndex()` returns only the hash of the first key.
- **A key derived from `privateKey`** cannot be put in a list. Changing from
  it to a `searchKey` of your own still means that searches miss documents
  until `reencryptAll()` has finished.
- Remove the old key when you are done: a leaked key in the list can still be
  used to guess the values behind the hashes made with it.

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
- `normalize` runs on writes and on queries; changing it
  requires `reencryptAll()` to rebuild every hash, and searches miss
  documents until then. To change `searchKey`, see
  [above](#changing-the-search-key).
- Random encryption stays the default; searchability is opted into per field.

## Alternatives for richer queries

MongoDB Queryable Encryption supports equality and range queries (and,
depending on the server version, prefix/suffix/substring) with keys in a
KMS. Automatic encryption needs MongoDB Atlas or Enterprise and a replica
set or sharded cluster. Mongoose supports it from 8.15
([Mongoose docs](https://mongoosejs.com/docs/field-level-encryption.html)).
