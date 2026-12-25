---
'mongoose-encryption-decryption': minor
---

Aggregations: more searches work, wrong results give a warning, and plain text is not stored.

- **Searches in more places.** A `$match` on a `searchable` field now also works after stages that keep the field, such as `$addFields`, `$set`, `$unset`, `$setWindowFields`, a `$project` that leaves other fields out, or a `$replaceRoot` back to the whole document; inside `$facet`; and in the `query` of `$geoNear`. Before, it was compared with the encrypted text and matched nothing. As at the start of a pipeline, it finds values by their hash: a value that is still stored readable is not found there any more until `reencryptAll()` has run.
- **Warnings (`MED_AGG001`).** Where MongoDB would compute with the encrypted text, you now get a warning, once per case: `$sum`, `$avg`, `$min`, `$max`, `$concat`, comparisons and similar operators on an encrypted field; `$lookup` by one; sorting, grouping or an impossible search after a stage that changes documents; and a projection of a part of an encrypted field (`'profile.city': 1`). These warnings do not change results. Turn them off with `MED_NO_WARNINGS=MED_AGG001`.
- **`$merge` and `$out` are refused** with `UnsupportedOperationError` when they would store plain text in an encrypted field, for example after `{ $set: { email: '$name' } }`, in the model's own collection or that of another model of the connection. MongoDB writes these results itself, so the plugin cannot encrypt them. If you run such a pipeline today, it stores readable values: check them with `Model.encryptionStatus()`. Where it is not known what a value is, there is a warning.
- With `tenantKeys`, the keys of every tenant that a `$match` of the pipeline names are loaded, not only those of the first stage.
