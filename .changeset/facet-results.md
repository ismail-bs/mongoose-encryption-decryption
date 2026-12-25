---
'mongoose-encryption-decryption': patch
---

**`aggregate()` now decrypts the documents inside `$facet`.** They came back encrypted (`med2.…`), with their `__bidx` hashes. This also fixes `aggregatePaginate()` of `mongoose-aggregate-paginate-v2`, which reads each page with a `$facet`: `useFacet: false` is no longer needed.

- To get the stored values, as before, use `.option({ decrypt: false })`. Check this if you copy `$facet` results to a place that must not hold plain text.
- The rules are those of every other aggregation: a value that cannot be decrypted throws, for example when a stage dropped the `_id` with `bindToDocument`.
- A `$match` on an encrypted field inside `$facet` still finds nothing. Put it before the `$facet`.
