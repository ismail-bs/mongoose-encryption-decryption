---
'mongoose-encryption-decryption': minor
---

New, all opt-in; nothing changes for existing configurations. `reencryptAll()` is also much faster: it writes in batches instead of one document at a time.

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
