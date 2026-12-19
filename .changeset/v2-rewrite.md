---
'mongoose-encryption-decryption': major
---

Rewrite with AES-256-GCM, key rotation, searchable fields and full Mongoose operation coverage. Every 1.2.x configuration and stored value keeps working, and 1.x-style configs keep writing the 1.2.x format by default so you can roll back. Fixes 1.2.1 storing `$set` and `updateMany` values in plaintext. Works with Mongoose 6.6 through 9. New: values locked to their document (`bindToDocument`), keys from any KMS with refresh (`createKeyProvider`), keys per tenant with crypto-shredding (`tenantKeys`), a read audit event, encryption outside Mongoose (`createFieldCipher`), and `encryptAllExcept`. See docs/MIGRATION.md.
