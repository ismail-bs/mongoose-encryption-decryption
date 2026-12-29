---
'mongoose-encryption-decryption': patch
---

Events (`DiagnosticChannels`) are no longer lost on older Node.js versions. On Node.js 18, 20, 22 before 22.21 and 24 before 24.9, a subscriber added after the package was already in use could receive nothing, because of a garbage collection bug in Node.js ([nodejs/node#59910](https://github.com/nodejs/node/pull/59910)): a read audit log could miss reads without an error. The package now keeps its channels for the life of the process. Encryption, decryption and stored values are not affected.
