---
'mongoose-encryption-decryption': patch
---

**Security: input with certain keys was stored as plain text.** An object with a key named `$__`, or with `_bsontype` set to `null`, was taken for an object of Mongoose or BSON, and its encrypted fields were stored readable. A request body can hold such keys. Affected: encrypted fields inside a `Mixed` field, models with `strict: false`, writes through `Model.collection`, and objects given to `Model.encryptFields()` or a field cipher. Other writes to a strict schema were not affected, because Mongoose drops unknown keys.

- The same happened to a `Map` or class instance used inside an update: as `{ $each: [...] }` of `$push`, or as a stage, or the argument of a stage, of an update pipeline. The first is now encrypted; the second is refused, as it is for plain objects.
- To check existing data, run `Model.encryptionStatus()`. `Model.reencryptAll()` encrypts what it finds. Neither can see what you encrypted with `encryptFields()` or a field cipher and stored elsewhere: check that yourself.

Also fixed:

- **`bindToDocument` with a `BigInt` or `Double` `_id`:** values were written but could not be read. They can be read now, including those already stored.
- **`reencryptAll()` with a searchable `Double` field:** searches no longer found the documents. To repair them, run `reencryptAll()` again.
- An encrypted field named like a property of every object, such as `toString`, is no longer treated as searchable, and an undeclared one such as `constructor` is refused.
- `$rename` to an encrypted field names that field in its error.
