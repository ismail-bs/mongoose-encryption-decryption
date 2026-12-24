---
'mongoose-encryption-decryption': patch
---

**One model on several collections: reads, writes and deletes could go to the wrong collection.** With this plugin, `mongoose.model('User', undefined, 'users_b')` (also `connection.model()`) returned a model for `users_b`, but moved the first `User` model, and every other model made from it this way, to `users_b` as well (2.0.0 to 2.1.0). On Mongoose 8 and 9, `useConnection()` on a discriminator did the same to its base. An update or `deleteMany()` on the first model then changed or deleted documents of `users_b`. Values were always encrypted. Now each model keeps its own collection.

Check this if you use one model with several collections, for example one per customer: after the update, each model reads its own collection again. Documents that an earlier version wrote to the wrong collection stay there until you move them. They can be copied as they are; encrypted values are not tied to a collection.

`insertMany()` on such a model stored documents in the collection of the first model on Mongoose 6 to 8. This is a Mongoose problem that appears as soon as a schema has a hook for `insertMany`, which this plugin adds; it is avoided here.
