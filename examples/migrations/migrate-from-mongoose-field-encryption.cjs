#!/usr/bin/env node
'use strict';
/**
 * Migrate one collection from mongoose-field-encryption (7.x) to
 * mongoose-encryption-decryption (2.x), removing its `__enc_*` marker fields.
 *
 *   node migrate-from-mongoose-field-encryption.cjs --config ./users.migration.cjs [--dry-run]
 *        [--batch-size 500] [--after '<EJSON _id>'] [--max-batches N]
 *
 * Per batch of documents that still carry `__enc_<field>` or
 * `__enc_<field>_d` (in `_id` order):
 *   1. checks the stored values are what mongoose-field-encryption writes
 *      (`<32 hex iv>:<hex ciphertext>`). mongoose-field-encryption does not
 *      encrypt `updateMany`, `bulkWrite`, `replaceOne` or `$setOnInsert`
 *      values, so a field can be marked encrypted but hold plaintext; on
 *      Node.js <= 20 the plugin "decrypts" such a value with AES-256-CTR into
 *      garbage without an error. These documents are left alone and reported
 *      (`inconsistent`), unless `onInconsistent: 'use-stored-value'`;
 *   2. decrypts the rest with mongoose-field-encryption itself;
 *   3. encrypts with `Model.encryptFields()` of the new plugin, checks the
 *      round trip in memory and that every field that was encrypted stays
 *      encrypted;
 *   4. replaces the document atomically, only if it is still exactly what
 *      was read, without the marker fields;
 *   5. reads every written document back and verifies it.
 * Then `Model.reencryptAll()` encrypts documents that have no markers at all
 * (written around the old plugin).
 *
 * Plaintext only exists in this process's memory; logs contain ids, counts
 * and error classes only. Re-runnable: migrated documents have no markers and
 * are not read again. Stop the application's writes during the migration and
 * back up the collection first.
 *
 * Config module (CommonJS), called with the mongoose instance:
 *   module.exports = (mongoose) => ({
 *     uri: 'mongodb://…', collection: 'users',
 *     schema: () => new mongoose.Schema({...}),   // your schema, no encryption plugin
 *     source: { fields: [...], secret, saltGenerator?, useAes256Ctr? }, // as in the app
 *     target: { fields: [...] | encryptAllExcept: [...], keys: [...], ... },
 *     acknowledgeReadable: [],        // fields that were encrypted and may become readable
 *     onInconsistent: 'fail',         // or 'use-stored-value'
 *     sourcePlugin: require('mongoose-field-encryption').fieldEncryption, // optional
 *   });
 *
 * Exit codes: 0 done, 1 aborted, 2 finished with documents left alone.
 */
const path = require('path');
const mongoose = require('mongoose');
const { mongooseEncryptionDecryption } = require('mongoose-encryption-decryption');

const { BSON } = mongoose.mongo;
const EJSON = BSON.EJSON;
const PREFIX = '__enc_';
const CBC_VALUE = /^[0-9a-f]{32}:(?:[0-9a-f]{32})+$/;

function parseArgs(argv) {
  const args = { dryRun: false, batchSize: 500, after: undefined, maxBatches: Infinity };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--config') args.config = argv[++i];
    else if (a === '--dry-run') args.dryRun = true;
    else if (a === '--batch-size') args.batchSize = Number(argv[++i]);
    else if (a === '--after') args.after = EJSON.parse(argv[++i], { relaxed: false });
    else if (a === '--max-batches') args.maxBatches = Number(argv[++i]);
    else throw new Error(`Unknown argument ${a}`);
  }
  if (!args.config) throw new Error('--config <file> is required');
  if (!Number.isInteger(args.batchSize) || args.batchSize < 1) throw new Error('bad --batch-size');
  return args;
}

const clone = (doc) => BSON.deserialize(BSON.serialize(doc));
function sortKeys(v) {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (v && typeof v === 'object') {
    return Object.fromEntries(
      Object.keys(v)
        .sort()
        .map((k) => [k, sortKeys(v[k])]),
    );
  }
  return v;
}
const canonical = (v) =>
  JSON.stringify(
    sortKeys(EJSON.serialize(BSON.deserialize(BSON.serialize({ v })), { relaxed: false })),
  );
function unsetPath(obj, dotted) {
  const parts = dotted.split('.');
  let cur = obj;
  for (const part of parts.slice(0, -1)) {
    if (cur === null || typeof cur !== 'object') return;
    cur = cur[part];
  }
  if (cur !== null && typeof cur === 'object') delete cur[parts[parts.length - 1]];
}
const errorClass = (e) => [e && e.name, e && e.code].filter(Boolean).join(' ') || 'Error';
const hasMarkers = (doc) => Object.keys(doc).some((k) => k.startsWith(PREFIX));

/**
 * Fields whose stored state is not something mongoose-field-encryption wrote
 * (see 1. above). Returns [] for a consistent document.
 */
function inconsistentFields(stored, fields, ctr) {
  const out = [];
  for (const f of fields) {
    if (stored[PREFIX + f] !== true) continue;
    const data = stored[`${PREFIX}${f}_d`];
    const value = stored[f];
    if (data) {
      // Non-string values live in _d; a readable value next to it was written around the plugin.
      const extra =
        value !== undefined && value !== null && !(Array.isArray(value) && value.length === 0);
      if (typeof data !== 'string' || !CBC_VALUE.test(data) || extra) out.push(f);
    } else if (value !== undefined && value !== null && value !== '') {
      if (
        typeof value !== 'string' ||
        !(CBC_VALUE.test(value) || (ctr && /^[0-9a-f]+$/.test(value)))
      )
        out.push(f);
    }
  }
  return out;
}

async function migrate(config, args, log = console.log) {
  const fieldEncryption =
    config.sourcePlugin || require('mongoose-field-encryption').fieldEncryption;
  const fields = config.source.fields;
  const acknowledged = config.acknowledgeReadable || [];
  const onInconsistent = config.onInconsistent || 'fail';
  if (!['fail', 'use-stored-value'].includes(onInconsistent)) throw new Error('bad onInconsistent');
  if (fields.some((f) => f.includes('.'))) {
    // The old plugin silently stores dotted fields readable; they are encrypted by `target`
    // like any other readable field, but are not "encrypted fields" of the source.
    log(
      JSON.stringify({
        note: 'dotted source fields were never encrypted by mongoose-field-encryption',
      }),
    );
  }
  const connection = config.connection || (await mongoose.createConnection(config.uri).asPromise());
  const ownConnection = !config.connection;
  const tag = `${config.collection}_${process.pid}`;

  const sourceSchema = config.schema();
  // notifyDecryptFails: a value that fails to decrypt must throw, not become ''.
  sourceSchema.plugin(fieldEncryption, { ...config.source, notifyDecryptFails: true });
  const Source = connection.model(`__migrateSource_${tag}`, sourceSchema, config.collection);
  const targetSchema = config.schema();
  targetSchema.plugin(mongooseEncryptionDecryption, config.target);
  const Target = connection.model(`__migrateTarget_${tag}`, targetSchema, config.collection);

  const raw = connection.db.collection(config.collection);
  const markerPaths = fields.flatMap((f) => [PREFIX + f, `${PREFIX}${f}_d`]);
  const legacy = { $or: markerPaths.map((p) => ({ [p]: { $exists: true } })) };

  const stats = {
    scanned: 0,
    migrated: 0,
    failed: [],
    inconsistent: [],
    changedMeanwhile: [],
    batches: 0,
  };
  let lastId = args.after;
  const started = Date.now();
  try {
    while (stats.batches < args.maxBatches) {
      const filter = lastId === undefined ? legacy : { $and: [legacy, { _id: { $gt: lastId } }] };
      const batch = await raw.find(filter, { sort: { _id: 1 }, limit: args.batchSize }).toArray();
      if (batch.length === 0) break;
      stats.batches++;
      lastId = batch[batch.length - 1]._id;

      const ops = [];
      const expected = new Map();
      for (const stored of batch) {
        stats.scanned++;
        const id = EJSON.stringify(stored._id, { relaxed: false });
        const wasEncrypted = fields.filter((f) => stored[PREFIX + f] === true);
        const input = clone(stored);
        const bad = inconsistentFields(stored, fields, config.source.useAes256Ctr);
        if (bad.length) {
          if (onInconsistent === 'fail') {
            stats.inconsistent.push({ _id: id, fields: bad });
            continue;
          }
          for (const f of bad) {
            // Take the stored (readable) value: drop the marker so the old plugin leaves it.
            delete input[PREFIX + f];
            delete input[`${PREFIX}${f}_d`];
          }
        }
        let plain;
        try {
          const doc = Source.hydrate(input); // post-init hook of the old plugin decrypts
          plain = doc.toObject({
            depopulate: true,
            virtuals: false,
            getters: false,
            transform: false,
          });
          for (const p of Object.keys(Source.schema.paths)) {
            if (p !== '_id' && doc.$isDefault(p)) unsetPath(plain, p);
          }
          for (const k of Object.keys(plain)) if (k.startsWith(PREFIX)) delete plain[k];
        } catch (e) {
          stats.failed.push({ _id: id, error: errorClass(e) });
          continue;
        }

        const encrypted = Target.encryptFields(plain);
        for (const f of wasEncrypted) {
          const before = plain[f];
          if (before === null || before === undefined) continue; // null is stored as null
          if (Array.isArray(before) && before.length === 0) continue;
          if (canonical(encrypted[f]) === canonical(before) && !acknowledged.includes(f)) {
            throw Object.assign(
              new Error(
                `"${f}" is encrypted by mongoose-field-encryption but would be stored readable by the ` +
                  'new configuration. Encrypt it in `target` or list it in `acknowledgeReadable`. ' +
                  'Nothing was written for this batch.',
              ),
              { fatal: true },
            );
          }
        }
        const plainCanonical = canonical(plain);
        if (canonical(Target.decryptFields(clone(encrypted))) !== plainCanonical) {
          throw Object.assign(new Error(`Round trip mismatch for _id ${id}; nothing written.`), {
            fatal: true,
          });
        }
        expected.set(id, { encrypted: canonical(encrypted), plainCanonical });
        ops.push({
          replaceOne: {
            filter: { _id: stored._id, $expr: { $eq: ['$$ROOT', { $literal: stored }] } },
            replacement: encrypted,
          },
        });
      }

      if (!args.dryRun && ops.length > 0) {
        await raw.bulkWrite(ops, { ordered: false });
        const ids = ops.map((op) => op.replaceOne.filter._id);
        for (const doc of await raw.find({ _id: { $in: ids } }).toArray()) {
          const id = EJSON.stringify(doc._id, { relaxed: false });
          const want = expected.get(id);
          if (hasMarkers(doc)) {
            stats.changedMeanwhile.push(id);
            continue;
          }
          if (
            canonical(doc) !== want.encrypted ||
            canonical(Target.decryptFields(doc)) !== want.plainCanonical
          ) {
            throw Object.assign(new Error(`Read-back verification failed for _id ${id}.`), {
              fatal: true,
            });
          }
          stats.migrated++;
        }
      } else {
        stats.migrated += ops.length;
      }
      log(
        JSON.stringify({
          batch: stats.batches,
          scanned: stats.scanned,
          migrated: stats.migrated,
          failed: stats.failed.length,
          inconsistent: stats.inconsistent.length,
          lastId: EJSON.stringify(lastId, { relaxed: false }),
          dryRun: args.dryRun,
        }),
      );
    }

    let plainDocs = null;
    if (stats.batches < args.maxBatches) {
      plainDocs = await Target.reencryptAll({
        filter: { $nor: legacy.$or },
        batchSize: args.batchSize,
        dryRun: args.dryRun,
      });
      delete plainDocs.lastId;
    }
    const summary = {
      dryRun: args.dryRun,
      scanned: stats.scanned,
      migrated: stats.migrated,
      failed: stats.failed,
      inconsistent: stats.inconsistent,
      changedMeanwhile: stats.changedMeanwhile,
      plainDocuments: plainDocs,
      remainingLegacy: await raw.countDocuments(legacy),
      lastId: lastId === undefined ? null : EJSON.stringify(lastId, { relaxed: false }),
      seconds: (Date.now() - started) / 1000,
    };
    // Long id lists are shortened in the log; the returned summary has them all.
    const short = (k, v) =>
      Array.isArray(v) &&
      v.length > 20 &&
      ['failed', 'inconsistent', 'changedMeanwhile'].includes(k)
        ? { count: v.length, first: v.slice(0, 20) }
        : v;
    log(JSON.stringify(summary, short));
    return summary;
  } finally {
    connection.deleteModel(Source.modelName);
    connection.deleteModel(Target.modelName);
    if (ownConnection) await connection.close();
  }
}

if (require.main === module) {
  const args = parseArgs(process.argv.slice(2));
  const config = require(path.resolve(args.config))(mongoose);
  migrate(config, args).then(
    (s) =>
      process.exit(s.failed.length || s.inconsistent.length || s.changedMeanwhile.length ? 2 : 0),
    (e) => {
      console.error(e.fatal ? `ABORTED: ${e.message}` : `ABORTED: ${errorClass(e)} ${e.message}`);
      process.exit(1);
    },
  );
}

module.exports = { migrate };
