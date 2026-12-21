/**
 * Searchable fields of subdocuments in an array (`contacts.phone`): each
 * element keeps the hash next to its value. The property that matters: a
 * query gives what MongoDB gives on the plain data, after every kind of
 * write, and no result shows a hash.
 */
import mongoose, { Schema } from 'mongoose';
import {
  createFieldCipher,
  EncryptionStatics,
  mongooseEncryptionDecryption,
  UnsupportedOperationError,
} from '../src';
import { connect, disconnect, driver, KEY_1, KEY_2, SEARCH_KEY, stored } from './database';

type AnyModel = mongoose.Model<any> & EncryptionStatics;
const definition = () => ({
  name: String,
  contacts: [{ kind: String, phone: String }],
  groups: [{ title: String, members: [{ email: String }] }],
});
const OPTIONS = {
  fields: ['contacts.phone', 'groups.members.email'],
  keys: [{ id: 'k1', key: KEY_1 }],
  searchKey: SEARCH_KEY as any,
  searchable: {
    'contacts.phone': { normalize: (value: string) => value.replace(/\s/g, '') },
    'groups.members.email': true,
  },
};
let counter = 0;
function model(options: any = {}, collection = `searcharray${++counter}`): AnyModel {
  const schema = new Schema(definition());
  schema.plugin(mongooseEncryptionDecryption as any, { ...OPTIONS, ...options });
  return mongoose.model(`SearchArray${++counter}`, schema, collection) as unknown as AnyModel;
}
const PEOPLE = [
  {
    name: 'ada',
    contacts: [
      { kind: 'home', phone: '1' },
      { kind: 'work', phone: '2' },
    ],
    groups: [{ title: 'g', members: [{ email: 'a@x' }, { email: 'b@x' }] }],
  },
  { name: 'bob', contacts: [{ kind: 'home', phone: '2' }], groups: [] },
  { name: 'cyd', contacts: [{ kind: 'home' }, { kind: 'work', phone: null }] },
  { name: 'dan', contacts: [] },
];

beforeAll(connect);
afterAll(disconnect);

describe('gives the results MongoDB gives on plain data', () => {
  let Secret: AnyModel;
  let Plain: mongoose.Model<any>;
  beforeAll(async () => {
    Secret = model();
    Plain = mongoose.model(`SearchArrayPlain${++counter}`, new Schema(definition()));
    await Secret.create(PEOPLE);
    await Plain.create(PEOPLE);
  });

  test.each<[string, any]>([
    ['equality', { 'contacts.phone': '2' }],
    ['no match', { 'contacts.phone': '9' }],
    ['$in', { 'contacts.phone': { $in: ['1', '9'] } }],
    ['$ne', { 'contacts.phone': { $ne: '1' } }],
    ['$nin', { 'contacts.phone': { $nin: ['1', '9'] } }],
    ['$in with $ne', { 'contacts.phone': { $in: ['1', '2'], $ne: '1' } }],
    ['$eq and $in met by two elements', { 'contacts.phone': { $eq: '1', $in: ['2'] } }],
    ['two values with $and', { $and: [{ 'contacts.phone': '1' }, { 'contacts.phone': '2' }] }],
    ['$elemMatch on one element', { contacts: { $elemMatch: { kind: 'home', phone: '2' } } }],
    ['conditions met by two elements', { 'contacts.kind': 'home', 'contacts.phone': '2' }],
    ['a position', { 'contacts.0.phone': '2' }],
    ['null', { 'contacts.phone': null }],
    ['$exists', { 'contacts.phone': { $exists: true } }],
    ['an array in an array', { 'groups.members.email': 'b@x' }],
    [
      'nested $elemMatch',
      { groups: { $elemMatch: { members: { $elemMatch: { email: 'a@x' } } } } },
    ],
    ['$or', { $or: [{ 'contacts.phone': '1' }, { name: 'dan' }] }],
  ])('%s', async (_name, filter) => {
    const names = async (M: any) =>
      (await M.find(filter).sort({ name: 1 })).map((d: any) => d.name);
    expect(await names(Secret)).toEqual(await names(Plain));
    expect(await Secret.countDocuments(filter)).toBe(await Plain.countDocuments(filter));
  });

  test('$match before and after $unwind', async () => {
    const pipeline: any[] = [
      { $match: { 'contacts.phone': '2' } },
      { $unwind: '$contacts' },
      { $match: { 'contacts.phone': '2' } },
      { $sort: { name: 1 } },
      { $project: { _id: 0, name: 1, 'contacts.kind': 1, 'contacts.phone': 1 } },
    ];
    expect(await Secret.aggregate(pipeline)).toEqual(await Plain.aggregate(pipeline));
  });

  test('no result shows a hash', async () => {
    const results = [
      await Secret.find({}).lean(),
      await Secret.aggregate([{ $match: {} }]),
      await Secret.distinct('contacts'),
      await Secret.distinct('groups'),
      await Secret.find({}, { 'contacts.$': 1 } as any)
        .where({ 'contacts.phone': '2' })
        .lean(),
    ];
    expect(JSON.stringify(results)).not.toMatch(/__bidx|med2\./);
    expect(JSON.stringify(results[0])).toContain('"phone":"2"');
  });

  test('the query uses the index the plugin declares', async () => {
    await Secret.init();
    const plan = JSON.stringify(
      await driver(Secret).find({ 'contacts.phone__bidx': 'x' }).explain('queryPlanner'),
    );
    expect(plan).toContain('contacts.phone__bidx_1');
  });
});

test('the hash follows every kind of write', async () => {
  const M = model();
  const has = (phone: string) => M.countDocuments({ 'contacts.phone': phone });
  const doc: any = await M.create({ name: 'n', contacts: [{ kind: 'home', phone: '1' }] });
  expect(await has('1')).toBe(1);

  doc.contacts[0].phone = '2';
  doc.contacts.push({ kind: 'work', phone: '3' });
  await doc.save();
  expect([await has('1'), await has('2'), await has('3')]).toEqual([0, 1, 1]);

  await M.updateOne({ 'contacts.phone': '3' }, { $set: { 'contacts.$.phone': '4' } });
  expect([await has('3'), await has('4')]).toEqual([0, 1]);
  await M.updateOne(
    { _id: doc._id },
    { $set: { 'contacts.$[c].phone': '5' } },
    { arrayFilters: [{ 'c.kind': 'work' }] },
  );
  expect([await has('4'), await has('5')]).toEqual([0, 1]);
  await M.updateOne(
    { _id: doc._id },
    { $push: { contacts: { $each: [{ phone: '6' }, { phone: '7' }] } } },
  );
  expect([await has('6'), await has('7')]).toEqual([1, 1]);
  await M.updateOne({ _id: doc._id }, { $unset: { 'contacts.0.phone': '' } });
  expect(await has('2')).toBe(0);
  await M.updateOne({ _id: doc._id }, { $set: { 'contacts.1.phone': null } });
  expect(await has('5')).toBe(0);
  await M.bulkWrite([
    {
      updateOne: {
        filter: { 'contacts.phone': '6' },
        update: { $set: { 'contacts.$.phone': '8' } },
      },
    },
  ] as any);
  expect([await has('6'), await has('8')]).toEqual([0, 1]);

  // Values and hashes sit in the same element, and no hash is left behind.
  const raw = await stored(M, doc._id);
  for (const contact of raw.contacts) {
    expect(typeof contact.phone__bidx === 'string').toBe(typeof contact.phone === 'string');
  }
  await M.updateOne({ _id: doc._id }, { $set: { contacts: [{ phone: '9' }] } });
  expect([await has('7'), await has('9')]).toEqual([0, 1]);
});

test('normalize applies to elements and queries', async () => {
  const M = model();
  await M.create({ contacts: [{ phone: '+44 20 1' }] });
  expect(await M.countDocuments({ 'contacts.phone': '+44201' })).toBe(1);
});

test('refuses what would go wrong silently', async () => {
  const M = model();
  await expect(
    M.updateOne({ 'contacts.phone': '1' }, { $set: { name: 'x' } }, { upsert: true }),
  ).rejects.toThrow(/inside an array/);
  expect(await M.countDocuments({})).toBe(0);
  await expect(M.find({ 'contacts.phone': /1/ } as any)).rejects.toThrow(UnsupportedOperationError);
  const Both = model({ searchKey: [Buffer.alloc(32, 10), SEARCH_KEY] });
  await expect(Both.find({ 'contacts.phone': { $eq: '1', $in: ['2'] } })).rejects.toThrow(
    /\$eq and \$in together/,
  );
});

test('existing data, key rotation, a new search key and decryptAll', async () => {
  const collection = `searcharray${++counter}`;
  const NotYet = model({ searchable: undefined }, collection);
  const { _id } = await NotYet.create(PEOPLE[0]);
  const M = model(
    {
      keys: [{ id: 'k2', key: KEY_2 }, ...OPTIONS.keys],
      searchKey: [Buffer.alloc(32, 10), SEARCH_KEY],
    },
    collection,
  );
  expect(await M.countDocuments({ 'contacts.phone': '1' })).toBe(0);
  expect(await M.reencryptAll()).toMatchObject({ updated: 1 });
  expect(await M.countDocuments({ 'contacts.phone': '1', 'groups.members.email': 'b@x' })).toBe(1);
  expect(await M.reencryptAll()).toMatchObject({ updated: 0 });
  await M.decryptAll({ confirmPlaintext: true });
  const raw = await stored(M, _id);
  expect(raw.contacts.map((c: any) => c.phone)).toEqual(['1', '2']);
  expect(JSON.stringify(raw)).not.toMatch(/__bidx|med2\./);
});

test('the field cipher adds and hides the hashes too', () => {
  const cipher = createFieldCipher({ ...OPTIONS, schema: new Schema(definition()) } as any);
  const out: any = cipher.encrypt({ contacts: [{ phone: '1' }, { kind: 'x' }] });
  expect(out.contacts[0].phone__bidx).toBe(cipher.blindIndex('contacts.phone', '1'));
  expect('phone__bidx' in out.contacts[1]).toBe(false);
  expect(cipher.decrypt(out)).toEqual({ contacts: [{ phone: '1' }, { kind: 'x' }] });
});
