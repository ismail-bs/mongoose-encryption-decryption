#!/usr/bin/env node
'use strict';
/**
 * Migrate one collection from mongoose-encryption (3.x) to
 * mongoose-encryption-decryption (2.x).
 *
 *   node migrate-from-mongoose-encryption.cjs --config ./users.migration.cjs [--dry-run]
 *        [--batch-size 500] [--after '<EJSON _id>'] [--max-batches N]
 *
 * What it does, per batch of documents that still carry `_ct` / `_ac`
 * (in `_id` order):
 *   1. decrypts and authenticates each one with mongoose-encryption itself
 *      (a model with your old plugin options, so its HMAC check runs);
 *   2. encrypts the result with `Model.encryptFields()` of the new plugin and
 *      checks, in memory, that it decrypts back to the same data and that no
 *      value mongoose-encryption kept encrypted would now be stored readable;
 *   3. replaces the stored document in one atomic `replaceOne` that only
 *      matches if the document is still byte-for-byte what was read (a
 *      document changed meanwhile is skipped, not overwritten);
 *   4. reads every written document back and checks it decrypts to the same
 *      data.
 * Then it lets `Model.reencryptAll()` encrypt documents that never had
 * `_ct` (mongoose-encryption does not encrypt `insertMany`).
 *
 * Plaintext only ever exists in this process's memory: every write is the
 * final, encrypted document. Nothing is logged except ids, counts and error
 * classes (error messages of the old plugin or of JSON parsing can quote data).
 *
 * Safe to stop and run again: migrated documents no longer match the query,
 * so a new run continues with what is left; `--after` skips ahead. Stop the
 * application's writes during the migration (the old app cannot read the new
 * format and the new app cannot read the old one). Back up the collection
 * first.
 *
 * Config module (CommonJS), called with the mongoose instance:
 *   module.exports = (mongoose) => ({
 *     uri: 'mongodb://…',            // or pass a `connection`
 *     collection: 'users',
 *     modelName: 'User',             // the model name mongoose-encryption signed with
 *     schema: () => new mongoose.Schema({...}, {...}), // your schema, no encryption plugin
 *     source: { encryptionKey, signingKey },  // or { secret }, plus encryptedFields /
 *                                    // excludeFromEncryption / additionalAuthenticatedFields /
 *                                    // collectionId exactly as in the app
 *     target: { encryptAllExcept: [...] | fields: [...], keys: [...], ... }, // new plugin options
 *     acknowledgeReadable: [],       // paths mongoose-encryption encrypted that you accept
 *                                    // to store readable from now on (e.g. timestamps)
 *     sourcePlugin: require('mongoose-encryption'), // optional: the old plugin (default: require)
 *   });
 *
 * Exit codes: 0 done, 1 aborted (configuration or verification), 2 finished
 * with documents left alone (failed or changed meanwhile: see the ids).
 */
const path = require('path');
const mongoose = require('mongoose');
const { mongooseEncryptionDecryption } = require('mongoose-encryption-decryption');

const { BSON } = mongoose.mongo;
const EJSON = BSON.EJSON;

// ---------------------------------------------------------------- helpers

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

/** Deep copy with BSON types intact (the old plugin decrypts into what it is given). */
const clone = (doc) => BSON.deserialize(BSON.serialize(doc));

const isContainer = (v) =>
  v !== null &&
  typeof v === 'object' &&
  !v._bsontype &&
  !(v instanceof Date) &&
  !ArrayBuffer.isView(v);

function sortKeys(v) {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (v && typeof v === 'object' && !Array.isArray(v)) {
    return Object.fromEntries(
      Object.keys(v)
        .sort()
        .map((k) => [k, sortKeys(v[k])]),
    );
  }
  return v;
}
/** Type-aware, key-order-independent comparison key of a value (in memory only). */
const canonical = (v) =>
  JSON.stringify(
    sortKeys(EJSON.serialize(BSON.deserialize(BSON.serialize({ v })), { relaxed: false })),
  );

/** Dotted paths of the leaves of a plain object (array positions included). */
function leaves(value, prefix = '', out = []) {
  if (isContainer(value)) {
    const keys = Array.isArray(value) ? value.map((_, i) => String(i)) : Object.keys(value);
    for (const k of keys) leaves(value[k], prefix ? `${prefix}.${k}` : k, out);
  } else {
    out.push(prefix);
  }
  return out;
}
function hasPath(obj, dotted) {
  let cur = obj;
  for (const part of dotted.split('.')) {
    if (!isContainer(cur) || !(part in cur)) return false;
    cur = cur[part];
  }
  return true;
}
function getPath(obj, dotted) {
  let cur = obj;
  for (const part of dotted.split('.')) {
    if (!isContainer(cur)) return { value: cur, stoppedEarly: true };
    cur = cur[part];
  }
  return { value: cur, stoppedEarly: false };
}
function unsetPath(obj, dotted) {
  const parts = dotted.split('.');
  let cur = obj;
  for (const part of parts.slice(0, -1)) {
    if (!isContainer(cur)) return;
    cur = cur[part];
  }
  if (isContainer(cur)) delete cur[parts[parts.length - 1]];
}
/** Array positions are not part of a configured path: `contacts.0._id` is `contacts._id`. */
const schemaPath = (leaf) => leaf.replace(/\.\d+(?=\.|$)/g, '');
const covered = (leaf, list) => {
  const p = schemaPath(leaf);
  return list.some((a) => p === a || p.startsWith(`${a}.`));
};
const errorClass = (e) => [e && e.name, e && e.code].filter(Boolean).join(' ') || 'Error';

// ---------------------------------------------------------------- migration

async function migrate(config, args, log = console.log) {
  const mongooseEncryption = config.sourcePlugin || require('mongoose-encryption');
  const acknowledged = config.acknowledgeReadable || [];
  const connection = config.connection || (await mongoose.createConnection(config.uri).asPromise());
  const ownConnection = !config.connection;
  const tag = `${config.modelName}_${process.pid}`;

  // The old plugin, unchanged, so that its authentication runs. Its signature
  // covers the model name, so pin it with collectionId.
  const sourceSchema = config.schema();
  sourceSchema.plugin(mongooseEncryption, {
    ...config.source,
    collectionId: config.source.collectionId || config.modelName,
    requireAuthenticationCode: config.source.requireAuthenticationCode ?? true,
  });
  const Source = connection.model(`__migrateSource_${tag}`, sourceSchema, config.collection);

  const targetSchema = config.schema();
  targetSchema.plugin(mongooseEncryptionDecryption, config.target);
  const Target = connection.model(`__migrateTarget_${tag}`, targetSchema, config.collection);

  // Plain driver collection: what is written here is exactly what is stored.
  const raw = connection.db.collection(config.collection);
  const legacy = { $or: [{ _ct: { $exists: true } }, { _ac: { $exists: true } }] };

  const stats = { scanned: 0, migrated: 0, failed: [], changedMeanwhile: [], batches: 0 };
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
      const expected = new Map(); // id -> { encrypted, plainCanonical }
      for (const stored of batch) {
        stats.scanned++;
        const id = EJSON.stringify(stored._id, { relaxed: false });
        let plain;
        try {
          // hydrate runs the old plugin's init hook: HMAC check, then decryption.
          const doc = Source.hydrate(clone(stored));
          plain = doc.toObject({
            depopulate: true,
            virtuals: false,
            getters: false,
            transform: false,
          });
          delete plain._ct;
          delete plain._ac;
          // Defaults Mongoose filled in on hydrate were never stored: leave them out.
          for (const p of Object.keys(Source.schema.paths)) {
            if (p !== '_id' && doc.$isDefault(p)) unsetPath(plain, p);
          }
        } catch (e) {
          // Only the old plugin's authentication message is known to contain no data.
          const reason = /^Authentication failed/.test(String(e && e.message))
            ? 'authentication failed'
            : errorClass(e);
          stats.failed.push({ _id: id, error: reason });
          continue;
        }

        const encrypted = Target.encryptFields(plain);

        // No downgrade: what came out of _ct must not be stored as it is.
        for (const leaf of leaves(plain)) {
          if (leaf === '_id' || leaf === '__v' || hasPath(stored, leaf)) continue; // was readable
          const before = getPath(plain, leaf).value;
          if (before === null || before === undefined) continue; // null stays null (documented)
          if (isContainer(before)) continue; // empty object/array: nothing to protect
          const after = getPath(encrypted, leaf);
          if (
            !after.stoppedEarly &&
            canonical(after.value) === canonical(before) &&
            !covered(leaf, acknowledged)
          ) {
            throw Object.assign(
              new Error(
                `"${schemaPath(leaf)}" is encrypted by mongoose-encryption but would be ` +
                  'stored readable by the new configuration. Encrypt it in `target`, or list it in ' +
                  '`acknowledgeReadable`. Nothing was written for this batch.',
              ),
              { fatal: true },
            );
          }
        }

        // Round trip in memory before anything is written.
        const plainCanonical = canonical(plain);
        if (canonical(Target.decryptFields(clone(encrypted))) !== plainCanonical) {
          throw Object.assign(new Error(`Round trip mismatch for _id ${id}; nothing written.`), {
            fatal: true,
          });
        }
        expected.set(id, { encrypted: canonical(encrypted), plainCanonical });
        ops.push({
          replaceOne: {
            // Matches only if the document is still exactly what was read.
            filter: { _id: stored._id, $expr: { $eq: ['$$ROOT', { $literal: stored }] } },
            replacement: encrypted,
          },
        });
      }

      if (!args.dryRun && ops.length > 0) {
        await raw.bulkWrite(ops, { ordered: false });
        const ids = ops.map((op) => op.replaceOne.filter._id);
        const after = await raw.find({ _id: { $in: ids } }).toArray();
        for (const doc of after) {
          const id = EJSON.stringify(doc._id, { relaxed: false });
          const want = expected.get(id);
          if ('_ct' in doc || '_ac' in doc) {
            stats.changedMeanwhile.push(id); // not replaced; a later run picks it up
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
        stats.migrated += ops.length; // would be migrated
      }
      log(
        JSON.stringify({
          batch: stats.batches,
          scanned: stats.scanned,
          migrated: stats.migrated,
          failed: stats.failed.length,
          lastId: EJSON.stringify(lastId, { relaxed: false }),
          dryRun: args.dryRun,
        }),
      );
    }

    // Documents mongoose-encryption never encrypted (insertMany, plain data):
    // the new plugin's own re-encryption, which skips what is already current.
    let plainDocs = null;
    if (stats.batches < args.maxBatches) {
      plainDocs = await Target.reencryptAll({
        filter: { _ct: { $exists: false }, _ac: { $exists: false } },
        batchSize: args.batchSize,
        dryRun: args.dryRun,
      });
      delete plainDocs.lastId;
    }
    const remaining = await raw.countDocuments(legacy);
    const summary = {
      dryRun: args.dryRun,
      scanned: stats.scanned,
      migrated: stats.migrated,
      failed: stats.failed,
      changedMeanwhile: stats.changedMeanwhile,
      plainDocuments: plainDocs,
      remainingLegacy: remaining,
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
    (s) => process.exit(s.failed.length || s.changedMeanwhile.length ? 2 : 0),
    (e) => {
      console.error(e.fatal ? `ABORTED: ${e.message}` : `ABORTED: ${errorClass(e)} ${e.message}`);
      process.exit(1);
    },
  );
}

module.exports = { migrate };
