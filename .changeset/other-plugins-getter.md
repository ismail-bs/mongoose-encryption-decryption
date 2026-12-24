---
'mongoose-encryption-decryption': patch
---

**Security: fields could be stored in plain text next to certain other plugins.** If another Mongoose plugin replaces the model's collection (`Model.collection`) with a getter, and was registered before this one, 2.0.0 to 2.1.0 stored every field unencrypted, without an error. The same happened, whichever was registered first, in a model made from another one with `mongoose.model(name, undefined, collection)`, if the getter keeps a collection for each model. No published plugin that does this is known. Without such a plugin, nothing changes.

- Encryption now works with such plugins, whichever is registered first.
- Every operation first checks that encryption is in place. If another plugin has removed it, it is put back; if that is not possible, `mongoose.model()` or the operation fails with `EncryptionConfigError` (`ERR_MED_CONFIG`) and nothing is stored. Calls on `Model.collection` itself have no such check; see [Other Mongoose plugins](https://github.com/ismail-bs/mongoose-encryption-decryption/blob/main/docs/SECURITY-MODEL.md#other-mongoose-plugins).
- `reencryptAll()` encrypted values twice if another plugin had put a proxy in front of the collection after this one. It no longer does.

To check your data, run `Model.encryptionStatus()`: `plain` should be 0. If it is not, `Model.reencryptAll()` encrypts those values. If reads return text that starts with `med2.`, values were encrypted twice: take a backup, stop writes, then run `Model.decryptAll({ confirmPlaintext: true })` followed by `Model.reencryptAll()`. Between the two, some values are stored in plain text.
