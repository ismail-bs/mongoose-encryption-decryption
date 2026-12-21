/**
 * Bugs found by reviewing 2.1.0 before its release; most were in 2.0 too.
 * Each made a query or an update quietly wrong, so each has a test that
 * compares with what MongoDB does on plain data.
 */
import mongoose, { Schema } from 'mongoose';
import {
  createTenantKeyProvider,
  EncryptionStatics,
  mongooseEncryptionDecryption,
  UnsupportedOperationError,
} from '../src';
import { connect, disconnect, driver, KEY_1, SEARCH_KEY, stored } from './database';

type AnyModel = mongoose.Model<any> & EncryptionStatics;
const KEYS = [{ id: 'k1', key: KEY_1 }];
let counter = 0;
function model(definition: any, options: any): AnyModel {
  const schema = new Schema(definition);
  schema.plugin(mongooseEncryptionDecryption as any, {
    keys: KEYS,
    searchKey: SEARCH_KEY,
    ...options,
  });
  return mongoose.model(`Review${++counter}`, schema) as unknown as AnyModel;
}
const contacts = () =>
  model(
    { name: String, contacts: [{ kind: String, phone: String }] },
    { fields: ['contacts.phone'], searchable: ['contacts.phone'] },
  );
const PERSON = {
  name: 'a',
  contacts: [
    { kind: 'h', phone: '1' },
    { kind: 'w', phone: '2' },
  ],
};

beforeAll(connect);
afterAll(disconnect);

describe('an upsert that matches keeps the search hash of the document', () => {
  test('with a schema default of null, which Mongoose sends as $setOnInsert', async () => {
    const M = model(
      { name: String, email: { type: String, default: null } },
      { fields: ['email'], searchable: { email: { unique: true } } },
    );
    await M.init();
    await M.create({ name: 'b', email: 'y' });
    await M.updateOne({ name: 'b' }, { $set: { name: 'b' } }, { upsert: true });
    expect(await M.countDocuments({ email: 'y' })).toBe(1);
    await expect(M.create({ name: 'c', email: 'y' })).rejects.toMatchObject({ code: 11000 });
  });

  test('with $setOnInsert: null, through updateOne, findOneAndUpdate and bulkWrite', async () => {
    const M = model({ name: String, email: String }, { fields: ['email'], searchable: ['email'] });
    await M.create({ name: 'b', email: 'y' });
    const update = { $setOnInsert: { email: null } };
    await M.updateOne({ name: 'b' }, update, { upsert: true });
    await M.findOneAndUpdate({ name: 'b' }, update, { upsert: true });
    await M.bulkWrite([{ updateOne: { filter: { name: 'b' }, update, upsert: true } }] as any);
    expect(await M.countDocuments({ email: 'y' })).toBe(1);
    // Setting it to null for real still removes the hash.
    await M.updateOne({ name: 'b' }, { $set: { email: null } }, { upsert: true });
    expect(await M.countDocuments({ email: 'y' })).toBe(0);
    expect(await driver(M).countDocuments({ email__bidx: { $exists: true } })).toBe(0);
  });

  test('one that inserts null stores no hash; a filter that names another value leaves none either', async () => {
    const M = model({ name: String, email: String }, { fields: ['email'], searchable: ['email'] });
    await M.updateOne({ name: 'n' }, { $setOnInsert: { email: null } }, { upsert: true });
    const raw = await driver(M).findOne({ name: 'n' });
    expect(raw.email).toBeNull();
    expect('email__bidx' in raw).toBe(false);
    await M.updateOne(
      { email: 'x' },
      { $setOnInsert: { name: 'odd', email: null } },
      { upsert: true },
    );
    expect((await driver(M).findOne({ name: 'odd' })).email).toBeNull();
    expect(await M.countDocuments({ email: 'x' })).toBe(0);
  });
});

describe('$elemMatch in a projection', () => {
  test('returns the matching element, by a searchable or a readable field', async () => {
    const M = contacts();
    await M.create(PERSON);
    const pick = async (elemMatch: any) => {
      const found: any = await M.findOne({}, { contacts: { $elemMatch: elemMatch } } as any).lean();
      return found.contacts?.map((c: any) => [
        c.kind,
        c.phone,
        Object.keys(c).includes('phone__bidx'),
      ]);
    };
    expect(await pick({ phone: '2' })).toEqual([['w', '2', false]]);
    expect(await pick({ kind: 'h', phone: { $in: ['1', '9'] } })).toEqual([['h', '1', false]]);
    expect(await pick({ kind: 'w' })).toEqual([['w', '2', false]]);
    expect(await pick({ phone: '9' })).toBeUndefined();
    const all = await M.find({})
      .select({ contacts: { $elemMatch: { phone: '1' } } } as any)
      .lean();
    expect((all[0] as any).contacts).toHaveLength(1);
    const updated: any = await M.findOneAndUpdate({ name: 'a' }, { $set: { name: 'a' } }, {
      projection: { contacts: { $elemMatch: { phone: '2' } } },
      lean: true,
    } as any);
    expect(updated.contacts.map((c: any) => c.phone)).toEqual(['2']);
  });

  test('refuses a field that is not searchable instead of returning nothing', async () => {
    const M = model({ contacts: [{ phone: String }] }, { fields: ['contacts.phone'] });
    await M.create({ contacts: [{ phone: '1' }] });
    await expect(
      M.findOne({}, { contacts: { $elemMatch: { phone: '1' } } } as any).lean(),
    ).rejects.toThrow(UnsupportedOperationError);
  });

  test('uses the keys of the tenant the filter names', async () => {
    const provider = createTenantKeyProvider({
      load: (t) => ({
        keys: [{ id: 'k1', key: Buffer.alloc(32, t.length) }],
        searchKey: Buffer.alloc(32, t.length + 100),
      }),
    });
    const M = model(
      { tenantId: String, contacts: [{ phone: String }] },
      {
        keys: undefined,
        searchKey: undefined,
        fields: ['contacts.phone'],
        searchable: ['contacts.phone'],
        tenantKeys: { field: 'tenantId', provider },
      },
    );
    await M.create({ tenantId: 'acme', contacts: [{ phone: '1' }, { phone: '2' }] });
    const found: any = await M.findOne({ tenantId: 'acme' }, {
      tenantId: 1,
      contacts: { $elemMatch: { phone: '2' } },
    } as any).lean();
    expect(found.contacts.map((c: any) => c.phone)).toEqual(['2']);
  });
});

test('distinct with an array position shows no hash', async () => {
  const M = contacts();
  await M.create(PERSON);
  expect(JSON.stringify(await M.distinct('contacts.0'))).not.toContain('__bidx');
  expect(await M.distinct('contacts.0.phone')).toEqual(['1']);
});

test('conditions next to $elemMatch on an encrypted field are refused, readable ones work', async () => {
  const M = contacts();
  await M.create(PERSON);
  const elemMatch = { $elemMatch: { kind: 'h' } };
  for (const next of [
    { $not: { $elemMatch: { phone: '1' } } },
    { $all: [{ $elemMatch: { phone: '1' } }] },
  ]) {
    await expect(M.find({ contacts: { ...elemMatch, ...next } } as any)).rejects.toThrow(
      UnsupportedOperationError,
    );
  }
  expect(await M.countDocuments({ contacts: { ...elemMatch, $size: 2 } })).toBe(1);
  expect(
    await M.countDocuments({
      contacts: { ...elemMatch, $not: { $elemMatch: { kind: 'x' } } },
    } as any),
  ).toBe(1);
});

test('reencryptAll keeps the work done before a document it cannot read', async () => {
  const M = model({ n: Number, email: String }, { fields: ['email'], searchable: ['email'] });
  await M.create([1, 2, 3, 4].map((n) => ({ n, email: `e${n}` })));
  await driver(M).updateMany({}, { $unset: { email__bidx: '' } });
  await driver(M).updateOne({ n: 3 }, { $set: { email: 'med2.k1.AAAA' } });
  await expect(M.reencryptAll()).rejects.toMatchObject({ code: 'ERR_MED_DECRYPT' });
  expect(await driver(M).countDocuments({ email__bidx: { $exists: true } })).toBe(2);
});

test('reencryptAll repairs a hash that the upsert bug of 2.0 removed', async () => {
  const M = model({ email: String }, { fields: ['email'], searchable: ['email'] });
  const { _id } = await M.create({ email: 'y' });
  await driver(M).updateOne({ _id }, { $unset: { email__bidx: '' } });
  expect(await M.countDocuments({ email: 'y' })).toBe(0);
  expect(await M.reencryptAll()).toMatchObject({ updated: 1 });
  expect(await M.countDocuments({ email: 'y' })).toBe(1);
  expect((await stored(M, _id)).email).toMatch(/^med2\./);
});
