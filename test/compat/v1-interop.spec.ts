/**
 * Compatibility suite: the published 1.2.1 release (installed from npm into
 * compat/node_modules/med-v1) against this build, on one real database.
 *
 * It proves the contract of the compatibility policy (docs/MIGRATION.md):
 *  1. data written by 1.2.1 is read correctly by v2;
 *  2. data written by v2 with a 1.x-style config is read by 1.2.1 (rollback);
 *  3. 1.x-style configs are accepted and behave the same;
 *  4. the methods 1.2.1 supported return the same plain values.
 * Known, approved differences are asserted explicitly at the end, so a new
 * difference fails the suite instead of slipping in.
 *
 * Run: npm run test:compat (needs `npm run compat:install` and MongoDB).
 */
import { existsSync } from 'fs';
import { join } from 'path';
import mongoose, { Schema } from 'mongoose';
import { mongooseEncryptionDecryption } from '../../src';
import { connect, disconnect, driver, mongooseMajor } from '../database';

const V1_PATH = join(__dirname, '../../compat/node_modules/med-v1');
if (!existsSync(V1_PATH)) {
  throw new Error(
    'Run "npm run compat:install" first: the compatibility suite needs the 1.2.1 release.',
  );
}

const v1Plugin = require(V1_PATH).mongooseEncryptionDecryption;

// Fake test passphrase; the same options object is given to both versions.
const OPTIONS = { encodedFields: ['email', 'profile.ssn'], privateKey: 'fake-compat-passphrase' };
const V1_FORMAT = /^[0-9a-f]{32}@(?:[0-9a-f]{32})+$/;

const definition = () => ({ name: String, email: String, profile: { ssn: String, city: String } });
const sample = (i: number) => ({
  name: `n${i}`,
  email: `u${i}@example.com`,
  profile: { ssn: `ssn-${i}`, city: 'Dhaka' },
});

let counter = 0;
function pair(collection = `compat${++counter}`) {
  const v1Schema = new Schema(definition(), { versionKey: false });
  v1Schema.plugin(v1Plugin, { ...OPTIONS });
  const v2Schema = new Schema(definition(), { versionKey: false });
  v2Schema.plugin(mongooseEncryptionDecryption as any, { ...OPTIONS });
  return {
    V1: mongoose.model(`V1x${counter}`, v1Schema, collection) as any,
    V2: mongoose.model(`V2x${counter}`, v2Schema, collection) as any,
    raw: () => driver({ collection: { name: collection } }),
  };
}
const plain = (doc: any) => ({
  name: doc.name,
  email: doc.email,
  ssn: doc.profile?.ssn,
  city: doc.profile?.city,
});

// 1.2.1 cannot run on Mongoose 9: its save hook reads `documents.length`
// from an argument Mongoose 9 no longer passes, and it crashes. 1.2.1 users
// are therefore on Mongoose 7 or 8, which is where this suite runs.
const suite = mongooseMajor >= 9 ? describe.skip : describe;

beforeAll(connect);
afterAll(disconnect);

suite('1. v2 reads what 1.2.1 wrote', () => {
  test('create, insertMany, updateOne and findOneAndUpdate data is readable by v2', async () => {
    const { V1, V2, raw } = pair();
    const created = await V1.create(sample(1));
    await V1.insertMany([sample(2), sample(3)]);
    await V1.updateOne({ name: 'n2' }, { $set: { email: 'changed2@example.com' } });
    await V1.findOneAndUpdate({ name: 'n3' }, { email: 'changed3@example.com' });

    const stored = await raw().findOne({ _id: created._id });
    expect(stored.email).toMatch(V1_FORMAT);
    expect(stored.profile.ssn).toMatch(V1_FORMAT);

    const read = (await V2.find().sort({ name: 1 }).lean()).map(plain);
    expect(read).toEqual([
      { name: 'n1', email: 'u1@example.com', ssn: 'ssn-1', city: 'Dhaka' },
      { name: 'n2', email: 'changed2@example.com', ssn: 'ssn-2', city: 'Dhaka' },
      { name: 'n3', email: 'changed3@example.com', ssn: 'ssn-3', city: 'Dhaka' },
    ]);
  });
});

suite('2. 1.2.1 reads what v2 wrote with a 1.x-style config (rollback safety)', () => {
  test('save, create, insertMany, updateOne, updateMany, findOneAndUpdate and bulkWrite', async () => {
    const { V1, V2, raw } = pair();
    const doc = new V2(sample(1));
    await doc.save();
    await V2.create(sample(2));
    await V2.insertMany([sample(3), sample(4)]);
    await V2.updateOne({ name: 'n2' }, { $set: { email: 'a2@example.com' } });
    await V2.updateMany({ name: { $in: ['n3', 'n4'] } }, { $set: { 'profile.ssn': 'many' } });
    await V2.findOneAndUpdate({ name: 'n1' }, { $set: { email: 'a1@example.com' } });
    await V2.bulkWrite([{ insertOne: { document: sample(5) } }]);

    for (const stored of await raw().find().toArray()) {
      expect(stored.email).toMatch(V1_FORMAT);
      expect(stored.profile.ssn).toMatch(V1_FORMAT);
    }
    const read = (await V1.find().sort({ name: 1 })).map(plain);
    expect(read).toEqual([
      { name: 'n1', email: 'a1@example.com', ssn: 'ssn-1', city: 'Dhaka' },
      { name: 'n2', email: 'a2@example.com', ssn: 'ssn-2', city: 'Dhaka' },
      { name: 'n3', email: 'u3@example.com', ssn: 'many', city: 'Dhaka' },
      { name: 'n4', email: 'u4@example.com', ssn: 'many', city: 'Dhaka' },
      { name: 'n5', email: 'u5@example.com', ssn: 'ssn-5', city: 'Dhaka' },
    ]);
  });

  test('values written with writeFormat "v2" are not readable by 1.2.1 (documented one-way step)', async () => {
    const collection = `compat${++counter}`;
    const schema = new Schema(definition(), { versionKey: false });
    schema.plugin(mongooseEncryptionDecryption as any, { ...OPTIONS, writeFormat: 'v2' });
    const V2 = mongoose.model(`V2v2x${counter}`, schema, collection) as any;
    const v1Schema = new Schema(definition(), { versionKey: false });
    v1Schema.plugin(v1Plugin, { ...OPTIONS });
    const V1 = mongoose.model(`V1v2x${counter}`, v1Schema, collection) as any;
    await V2.create(sample(1));
    const read: any = await V1.findOne();
    expect(read.email).not.toBe('u1@example.com');
  });
});

suite('3. 1.x-style configs', () => {
  test('the exact 1.x option object is accepted by both versions', () => {
    expect(() => pair()).not.toThrow();
  });

  test('a config 1.x accepted with an empty field list still starts', () => {
    const schema = new Schema(definition());
    expect(() =>
      schema.plugin(mongooseEncryptionDecryption as any, { encodedFields: [], privateKey: 'x' }),
    ).not.toThrow();
  });

  test('a config 1.x accepted with an undeclared field still starts', () => {
    const schema = new Schema(definition());
    expect(() =>
      schema.plugin(mongooseEncryptionDecryption as any, {
        encodedFields: ['email', 'notDeclared'],
        privateKey: 'x',
      }),
    ).not.toThrow();
  });

  test('missing options fail in both versions', () => {
    expect(() => new Schema(definition()).plugin(v1Plugin, {} as any)).toThrow();
    expect(() =>
      new Schema(definition()).plugin(mongooseEncryptionDecryption as any, {} as any),
    ).toThrow();
  });
});

suite('4. the methods 1.2.1 supported return the same plain values', () => {
  async function scenario(Model: any) {
    const out: Record<string, unknown> = {};
    out.create = plain(await Model.create(sample(1)));
    out.insertMany = (await Model.insertMany([sample(2), sample(3)])).map(plain);
    out.find = (await Model.find().sort({ name: 1 })).map(plain);
    out.findLean = (await Model.find().sort({ name: 1 }).lean()).map(plain);
    out.findOne = plain(await Model.findOne({ name: 'n1' }));
    // Top-level update fields: the update shape 1.2.1 encrypted correctly.
    // ($set is covered under "known differences": 1.2.1 stored it in plaintext.)
    out.findOneAndUpdate = plain(
      await Model.findOneAndUpdate({ name: 'n1' }, { email: 'x@example.com' }, { new: true }),
    );
    await Model.updateOne({ name: 'n2' }, { email: 'y@example.com' });
    out.afterUpdateOne = plain(await Model.findOne({ name: 'n2' }));
    out.aggregate = (await Model.aggregate([{ $sort: { name: 1 } }])).map(plain);
    out.findOneAndDelete = plain(await Model.findOneAndDelete({ name: 'n3' }));
    out.count = await Model.countDocuments();
    return out;
  }

  test('create, insertMany, find, lean, findOne, findOneAndUpdate, updateOne, aggregate, findOneAndDelete', async () => {
    const v1 = pair();
    const v2 = pair();
    expect(await scenario(v2.V2)).toEqual(await scenario(v1.V1));
  });
});

suite('known, approved behavior differences', () => {
  // Documents a 1.2.1 data-loss bug (docs/MIGRATION.md): non-string values
  // of listed fields were never stored. v2 stores them encrypted, typed.
  test('a Number field: 1.2.1 drops it, v2 stores it encrypted and reads it back typed', async () => {
    const collection = `compat${++counter}`;
    const opts = { encodedFields: ['age'], privateKey: 'fake-compat-passphrase' };
    const s1 = new Schema({ age: Number }, { versionKey: false });
    s1.plugin(v1Plugin, { ...opts });
    const s2 = new Schema({ age: Number }, { versionKey: false });
    s2.plugin(mongooseEncryptionDecryption as any, { ...opts });
    const V1 = mongoose.model(`V1n${counter}`, s1, `${collection}a`) as any;
    const V2 = mongoose.model(`V2n${counter}`, s2, `${collection}b`) as any;
    const a = await V1.create({ age: 42 });
    const b = await V2.create({ age: 42 });
    expect((await driver(V1).findOne({ _id: a._id })).age).toBeUndefined();
    expect((await driver(V2).findOne({ _id: b._id })).age).toMatch(/^med2\./);
    expect((await V2.findById(b._id).lean()).age).toBe(42);
  });

  // Guards against a 1.2.1 bug found by this suite: its update hook looked
  // for encrypted fields at the top of the update only, so `$set` values
  // (and every updateMany) were stored in plaintext.
  test('$set in updateOne: 1.2.1 stores plaintext, v2 encrypts', async () => {
    const one = pair();
    const two = pair();
    const a = await one.V1.create(sample(1));
    const b = await two.V2.create(sample(1));
    await one.V1.updateOne({ _id: a._id }, { $set: { email: 'set@example.com' } });
    await two.V2.updateOne({ _id: b._id }, { $set: { email: 'set@example.com' } });
    expect((await one.raw().findOne({ _id: a._id })).email).toBe('set@example.com');
    expect((await two.raw().findOne({ _id: b._id })).email).toMatch(V1_FORMAT);
  });

  test('updateMany: 1.2.1 stores plaintext, v2 encrypts', async () => {
    const one = pair();
    const two = pair();
    await one.V1.create(sample(1));
    await two.V2.create(sample(1));
    await one.V1.updateMany({}, { $set: { email: 'many@example.com' } });
    await two.V2.updateMany({}, { $set: { email: 'many@example.com' } });
    expect((await one.raw().findOne()).email).toBe('many@example.com');
    expect((await two.raw().findOne()).email).toMatch(V1_FORMAT);
  });

  test('a plain (never encrypted) stored value: 1.2.1 returns undefined, v2 returns the value', async () => {
    const { V1, V2, raw } = pair();
    await raw().insertOne({ name: 'plain', email: 'not-encrypted' });
    expect((await V1.findOne({ name: 'plain' })).email).toBeUndefined();
    expect((await V2.findOne({ name: 'plain' })).email).toBe('not-encrypted');
  });
});
