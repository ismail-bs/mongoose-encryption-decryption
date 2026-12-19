/**
 * Methods that exist only in some Mongoose versions (final review round,
 * 2026-12-19): Mongoose 6's update/remove family and Model.collection
 * insert/update/remove, and Mongoose 8.9+'s connection.bulkWrite(). Each
 * stored or sent values unencrypted. Tests run where the method exists.
 */
import mongoose, { Schema } from 'mongoose';
import { mongooseEncryptionDecryption } from '../src';
import { connect, disconnect } from './database';

const KEYS = [{ id: 'k1', key: Buffer.alloc(32, 1) }];
const SEARCH = Buffer.alloc(32, 2);
let counter = 0;

beforeAll(connect);
afterAll(disconnect);

const build = () => {
  const schema = new Schema({ name: String, ssn: String, email: String });
  schema.plugin(mongooseEncryptionDecryption as any, {
    fields: ['ssn', 'email'],
    keys: KEYS,
    searchable: ['email'],
    searchKey: SEARCH,
  });
  return mongoose.model(`Legacy${++counter}`, schema) as any;
};
const stored = async (M: any) =>
  JSON.stringify(
    await mongoose.connection.db!.collection(M.collection.collectionName).find().toArray(),
  );

const mongoose6 = typeof (mongoose.Model as any).update === 'function';

describe.runIf(mongoose6)('Mongoose 6: update, remove and collection.insert/update/remove', () => {
  test('Model.update, Query#update and Document#update encrypt', async () => {
    const M = build();
    const doc = await M.create({ name: 'a', ssn: 'x', email: 'a@x.test' });
    await M.update({ _id: doc._id }, { $set: { ssn: 'PLAIN-1' } });
    await M.where({ _id: doc._id }).update({ $set: { ssn: 'PLAIN-2' } });
    await doc.update({ $set: { ssn: 'PLAIN-3' } });
    await M.update({ email: 'up@x.test' }, { $set: { name: 'u' } }, { upsert: true });
    const raw = await stored(M);
    for (const plain of ['PLAIN-1', 'PLAIN-2', 'PLAIN-3', 'up@x.test'])
      expect(raw).not.toContain(plain);
    expect(((await M.findById(doc._id).lean()) as any).ssn).toBe('PLAIN-3');
    expect(await M.countDocuments({ email: 'up@x.test' })).toBe(1);
  });

  test('Model.remove by a searchable field deletes the document', async () => {
    const M = build();
    await M.create({ name: 'gone', email: 'rm@x.test' });
    await M.remove({ email: 'rm@x.test' });
    expect(await M.countDocuments({})).toBe(0);
  });

  test('Model.collection.insert and update encrypt', async () => {
    const M = build();
    await M.collection.insert([{ name: 'i', ssn: 'PLAIN-4' }]);
    await M.collection.insert({ name: 'j', ssn: 'PLAIN-5' });
    await M.collection.update({ name: 'i' }, { $set: { ssn: 'PLAIN-6' } });
    const raw = await stored(M);
    for (const plain of ['PLAIN-4', 'PLAIN-5', 'PLAIN-6']) expect(raw).not.toContain(plain);
    expect(((await M.findOne({ name: 'i' }).lean()) as any).ssn).toBe('PLAIN-6');
    expect(((await M.findOne({ name: 'j' }).lean()) as any).ssn).toBe('PLAIN-5');
  });
});

const connectionBulk = typeof (mongoose.connection as any).bulkWrite === 'function';

describe.runIf(connectionBulk)('Mongoose 8.9+: connection.bulkWrite()', () => {
  test('operations of an encrypted model are refused; others still work', async () => {
    const M = build();
    const Plain: any = mongoose.model(`LegacyPlain${++counter}`, new Schema({ name: String }));
    const connection: any = mongoose.connection;
    await expect(
      connection.bulkWrite([{ model: M, name: 'insertOne', document: { ssn: 'PLAIN-8' } }]),
    ).rejects.toMatchObject({ code: 'ERR_MED_UNSUPPORTED' });
    await expect(
      connection.bulkWrite([
        { model: M.modelName, name: 'insertOne', document: { ssn: 'PLAIN-9' } },
      ]),
    ).rejects.toMatchObject({ code: 'ERR_MED_UNSUPPORTED' });
    expect(await stored(M)).not.toContain('PLAIN-');
    // Every connection and every iterable: the method is wrapped on the prototype.
    const other: any = mongoose.createConnection(process.env.MED_TEST_MONGODB_URI!);
    await other.asPromise();
    try {
      const attempts = [
        () => other.bulkWrite([{ model: M, name: 'insertOne', document: { ssn: 'PLAIN-A' } }]),
        () =>
          connection
            .useDb(connection.name)
            .bulkWrite([{ model: M, name: 'insertOne', document: { ssn: 'PLAIN-B' } }]),
        () =>
          connection.bulkWrite(
            new Set([{ model: M, name: 'insertOne', document: { ssn: 'PLAIN-C' } }]),
          ),
        () =>
          connection.bulkWrite(
            (function* () {
              yield { model: M, name: 'insertOne', document: { ssn: 'PLAIN-D' } };
            })(),
          ),
      ];
      // Operations that change between reads, or that are not plain objects.
      let reads = 0;
      const changing = {
        name: 'insertOne',
        document: { ssn: 'PLAIN-E' },
        get model() {
          return reads++ === 0 ? undefined : M;
        },
      };
      const op = { model: M, name: 'insertOne', document: { ssn: 'PLAIN-F' } };
      attempts.push(
        () => connection.bulkWrite([changing]),
        () => connection.bulkWrite([Object.assign([], op)]),
        () => connection.bulkWrite([{ ...op, _bsontype: 'X' }]),
        () => connection.bulkWrite([{ ...op, $__: 1 }]),
        () => connection.bulkWrite([Object.assign(new Date(), op)]),
        () => connection.bulkWrite({ length: 1, 0: op }, { ordered: false }),
        () =>
          connection.bulkWrite(
            Object.assign(function (_a: unknown) {}, { 0: op }),
            { ordered: false },
          ),
        () =>
          connection.bulkWrite(
            Object.assign(function () {}, {
              [Symbol.iterator]: function* () {
                yield op;
              },
            }),
          ),
        () => connection.bulkWrite(42 as any),
      );
      for (const attempt of attempts) {
        await expect(attempt()).rejects.toBeDefined();
      }
      // A model getter that throws still arrives as a rejection.
      const throwing = connection.bulkWrite([
        {
          get model() {
            throw new Error('boom');
          },
        },
      ]);
      await expect(throwing).rejects.toThrow('boom');
    } finally {
      await other.close();
    }
    expect(await stored(M)).not.toContain('PLAIN-');
    // Plain models still go through. The client-level bulk write needs
    // MongoDB 8.0+; the refusals above happen before anything is sent.
    const { version } = await mongoose.connection.db!.admin().serverInfo();
    if (Number(version.split('.')[0]) >= 8) {
      await connection.bulkWrite(
        (function* () {
          yield { model: Plain, name: 'insertOne', document: { name: 'gen' } };
        })(),
      );
      expect(await Plain.countDocuments({ name: 'gen' })).toBe(1);
      await connection.bulkWrite([{ model: Plain, name: 'insertOne', document: { name: 'ok' } }]);
      expect(await Plain.countDocuments({ name: 'ok' })).toBe(1);
    }
  });
});

test('older driver methods that bypass the plugin are refused', () => {
  const M = build();
  for (const name of ['findAndModify', 'findAndRemove', 'mapReduce']) {
    const method = M.collection[name];
    if (typeof method === 'function') {
      expect(() => method.call(M.collection, {}, {})).toThrow(
        /not supported with encrypted fields/,
      );
    }
  }
});
