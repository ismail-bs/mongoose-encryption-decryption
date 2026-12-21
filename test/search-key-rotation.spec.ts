/**
 * Changing `searchKey` without missing results: `searchKey: [new, old]`. The
 * property that matters: whichever of the keys a stored hash was made with,
 * every query finds (or excludes) the document, before, during and after
 * `reencryptAll()`, and with one key nothing changes from 2.0.
 */
import mongoose, { Schema } from 'mongoose';
import {
  createFieldCipher,
  createKeyProvider,
  createTenantKeyProvider,
  EncryptionConfigError,
  EncryptionStatics,
  mongooseEncryptionDecryption,
} from '../src';
import { connect, disconnect, driver, KEY_1, KEY_2, SEARCH_KEY, stored } from './database';

type AnyModel = mongoose.Model<any> & EncryptionStatics;
const OLD = SEARCH_KEY;
const NEW = Buffer.alloc(32, 10).toString('base64');
const KEYS = [{ id: 'k1', key: KEY_1 }];

let counter = 0;
function model(searchKey: any, collection: string, options: Record<string, any> = {}): AnyModel {
  const schema = new Schema({ name: String, email: String, age: Number });
  schema.plugin(mongooseEncryptionDecryption as any, {
    fields: ['email', 'age'],
    keys: KEYS,
    searchKey,
    searchable: ['email', 'age'],
    ...options,
  });
  return mongoose.model(`Rotate${++counter}`, schema, collection) as unknown as AnyModel;
}
const place = () => `rotation${++counter}`;
const names = async (query: any) => (await query).map((doc: any) => doc.name).sort();

beforeAll(connect);
afterAll(disconnect);

describe('queries during a search key change', () => {
  let Both: AnyModel;
  beforeAll(async () => {
    const collection = place();
    await model(OLD, collection).create([
      { name: 'old-a', email: 'a@example.com', age: 1 },
      { name: 'old-b', email: 'b@example.com', age: 2 },
      { name: 'none' },
    ]);
    Both = model([NEW, OLD], collection);
    await Both.create([
      { name: 'new-a', email: 'a@example.com', age: 1 },
      { name: 'new-c', email: 'c@example.com', age: 3 },
    ]);
  });

  test.each<[string, any, string[]]>([
    ['equality', { email: 'a@example.com' }, ['new-a', 'old-a']],
    ['a typed value', { age: 1 }, ['new-a', 'old-a']],
    ['$eq', { email: { $eq: 'b@example.com' } }, ['old-b']],
    ['$in', { email: { $in: ['a@example.com', 'c@example.com'] } }, ['new-a', 'new-c', 'old-a']],
    ['$ne', { email: { $ne: 'a@example.com' } }, ['new-c', 'none', 'old-b']],
    ['$nin', { email: { $nin: ['a@example.com', 'b@example.com'] } }, ['new-c', 'none']],
    ['null', { email: null }, ['none']],
    ['no match', { email: 'x@example.com' }, []],
    [
      '$eq and $in together',
      { email: { $eq: 'a@example.com', $in: ['a@example.com', 'b@example.com'] } },
      ['new-a', 'old-a'],
    ],
    [
      '$eq and $in that exclude each other',
      { email: { $eq: 'a@example.com', $in: ['b@example.com'] } },
      [],
    ],
    [
      '$ne and $nin together',
      { email: { $ne: 'a@example.com', $nin: ['b@example.com'] } },
      ['new-c', 'none'],
    ],
    [
      '$in and $ne together',
      { email: { $in: ['a@example.com', 'b@example.com'], $ne: 'a@example.com' } },
      ['old-b'],
    ],
    [
      'inside $or and $nor',
      { $or: [{ email: 'a@example.com' }, { age: 2 }], $nor: [{ age: 1 }] },
      ['old-b'],
    ],
  ])('%s', async (_name, filter, expected) => {
    expect(await names(Both.find(filter).lean())).toEqual(expected);
    expect(await names(Both.aggregate([{ $match: filter }]))).toEqual(expected);
    expect(await Both.countDocuments(filter)).toBe(expected.length);
  });

  test('blindIndexes() returns every hash for custom queries, blindIndex() the new one', async () => {
    const hashes = Both.blindIndexes('email', 'a@example.com');
    expect(hashes).toHaveLength(2);
    expect(hashes[0]).toBe(Both.blindIndex('email', 'a@example.com'));
    expect(await driver(Both).countDocuments({ email__bidx: { $in: hashes } })).toBe(2);
    expect(() => Both.blindIndexes('name', 'x')).toThrow(EncryptionConfigError);
  });
});

test('updates, deletes and upserts reach documents of both keys', async () => {
  const collection = place();
  const Old = model(OLD, collection);
  const Both = model([NEW, OLD], collection);
  await Old.create({ name: 'one', email: 'one@example.com' });

  // An upsert must update the old document, not insert a second one.
  await Both.updateOne(
    { email: 'one@example.com' },
    { $set: { name: 'changed' } },
    { upsert: true },
  );
  expect(await Both.countDocuments({})).toBe(1);
  expect((await Both.findOne({ email: 'one@example.com' }))!.name).toBe('changed');

  // An upsert that inserts stores the value and the hash of the new key.
  const inserted = await Both.findOneAndUpdate(
    { email: 'two@example.com' },
    { $set: { name: 'two' } },
    { upsert: true, new: true },
  );
  const raw = await stored(Both, inserted._id);
  expect(raw.email).toMatch(/^med2\./);
  expect(raw.email__bidx).toBe(Both.blindIndex('email', 'two@example.com'));
  expect((await model(NEW, collection).findOne({ email: 'two@example.com' }))!.name).toBe('two');

  await Both.bulkWrite([{ deleteOne: { filter: { email: 'one@example.com' } } }] as any);
  expect(await names(Both.find({}))).toEqual(['two']);
});

test('a whole rotation in two deploys, with old and new instances side by side', async () => {
  const collection = place();
  const find = (M: AnyModel, email: string) => M.countDocuments({ email });
  const Before = model(OLD, collection);
  await Before.create({ email: 'first@example.com' });

  // Deploy 1: the new key is known but does not write yet.
  const Step1 = model([OLD, NEW], collection);
  await Step1.create({ email: 'second@example.com' });
  expect(await find(Before, 'second@example.com')).toBe(1); // instances not yet deployed

  // Deploy 2: the new key writes; instances of deploy 1 still find everything.
  const Step2 = model([NEW, OLD], collection);
  await Step2.create({ email: 'third@example.com' });
  for (const M of [Step1, Step2]) {
    for (const email of ['first', 'second', 'third']) {
      expect(await find(M, `${email}@example.com`)).toBe(1);
    }
  }

  expect(await Step2.reencryptAll({ dryRun: true })).toMatchObject({ scanned: 3, updated: 2 });
  expect(await Step2.reencryptAll()).toMatchObject({ updated: 2, skipped: 0 });
  expect(await Step2.reencryptAll()).toMatchObject({ updated: 0, skipped: 0 });

  // Deploy 3: the old key is gone.
  const After = model(NEW, collection);
  for (const email of ['first', 'second', 'third']) {
    expect(await find(After, `${email}@example.com`)).toBe(1);
  }
});

test('unique fields: a duplicate made during the change is reported, not hidden', async () => {
  const collection = place();
  const unique = { searchable: { email: { unique: true } } };
  const Old = model(OLD, collection, unique);
  await Old.init();
  await Old.create({ email: 'same@example.com' });
  const Both = model([NEW, OLD], collection, unique);
  await Both.init();
  await Both.create({ email: 'same@example.com' }); // the documented gap: another hash
  await expect(Both.create({ email: 'same@example.com' })).rejects.toMatchObject({ code: 11000 });
  await expect(Both.reencryptAll()).rejects.toMatchObject({ code: 11000 });
});

test('one key, alone or in a list, sends the same query as 2.0', async () => {
  for (const searchKey of [OLD, [OLD]]) {
    const M = model(searchKey, place());
    const hash = M.blindIndex('email', 'a');
    expect(M.blindIndexes('email', 'a')).toEqual([hash]);
    const spy = vi.spyOn(Object.getPrototypeOf(driver(M)), 'find');
    try {
      await M.find({ email: 'a' });
      await M.find({ email: { $eq: 'a' } });
      await M.find({ email: { $ne: 'a' } });
      await M.find({ email: { $in: ['a'] } });
      await M.find({ email: { $nin: ['a'] } });
      expect(spy.mock.calls.map(([filter]) => filter)).toEqual([
        { email__bidx: hash },
        { email__bidx: { $eq: hash } },
        { email__bidx: { $ne: hash } },
        { email__bidx: { $in: [hash] } },
        { email__bidx: { $nin: [hash] } },
      ]);
    } finally {
      spy.mockRestore();
    }
  }
});

test.each<[string, any, RegExp]>([
  ['an empty list', [], /empty list/],
  ['a key twice', [OLD, Buffer.alloc(32, 9)], /twice/],
  ['a bad key in the list', [NEW, 'short'], /searchKey\[1\]/],
  ['an encryption key in the list', [NEW, KEY_1], /different key/],
])('refuses %s', (_name, searchKey, message) => {
  const attempt = () => model(searchKey, place());
  expect(attempt).toThrow(EncryptionConfigError);
  expect(attempt).toThrow(message);
});

test('the caller can wipe the buffers of a list after setup', async () => {
  const keys = [Buffer.alloc(32, 10), Buffer.alloc(32, 9)];
  const M = model(keys, place());
  const before = M.blindIndexes('email', 'a');
  keys.forEach((key) => key.fill(0));
  expect(M.blindIndexes('email', 'a')).toEqual(before);
});

test('a key provider can change the search key while running, through a list', async () => {
  let searchKey: any = OLD;
  const keyProvider = createKeyProvider({
    load: () => ({ keys: KEYS, searchKey }),
    onError: () => undefined,
  });
  await keyProvider.ready();
  const M = model(undefined, place(), { keys: undefined, keyProvider });
  await M.create({ email: 'a@example.com' });

  searchKey = NEW; // would lose every stored hash
  await expect(keyProvider.refresh()).rejects.toThrow(/search key changed/);
  searchKey = [OLD, NEW];
  await keyProvider.refresh();
  searchKey = NEW; // the key that wrote until now is still missing
  await expect(keyProvider.refresh()).rejects.toThrow(/search key changed/);
  expect(await M.countDocuments({ email: 'a@example.com' })).toBe(1);

  searchKey = [NEW, OLD];
  await keyProvider.refresh();
  expect(await M.countDocuments({ email: 'a@example.com' })).toBe(1);
  await M.reencryptAll();
  searchKey = NEW;
  await keyProvider.refresh();
  expect(await M.countDocuments({ email: 'a@example.com' })).toBe(1);
});

test('tenantKeys: one tenant changes its search key, the others do not', async () => {
  const searchKeys: Record<string, any> = {
    acme: Buffer.alloc(32, 12),
    globex: Buffer.alloc(32, 23),
  };
  const provider = createTenantKeyProvider({
    load: (tenant) => ({
      keys: [{ id: 'k1', key: Buffer.alloc(32, tenant === 'acme' ? 11 : 22) }],
      searchKey: searchKeys[tenant],
    }),
  });
  const schema = new Schema({ tenantId: String, email: String });
  schema.plugin(mongooseEncryptionDecryption as any, {
    fields: ['email'],
    searchable: ['email'],
    tenantKeys: { field: 'tenantId', provider },
  });
  const M = mongoose.model(`Rotate${++counter}`, schema) as unknown as AnyModel;
  await M.create([
    { tenantId: 'acme', email: 'a' },
    { tenantId: 'globex', email: 'a' },
  ]);
  searchKeys.acme = [Buffer.alloc(32, 13), Buffer.alloc(32, 12)];
  provider.forget('acme');
  await provider.ready('acme');
  expect(M.blindIndexes('email', 'a', 'acme')).toHaveLength(2);
  expect(M.blindIndexes('email', 'a', 'globex')).toHaveLength(1);
  expect(await M.countDocuments({ tenantId: 'acme', email: 'a' })).toBe(1);
  expect(await M.reencryptAll()).toMatchObject({ updated: 1 });
  searchKeys.acme = Buffer.alloc(32, 13);
  provider.forget('acme');
  expect(await M.countDocuments({ tenantId: 'acme', email: 'a' })).toBe(1);
});

test('the field cipher takes a list too, and hides it when printed', () => {
  const cipher = createFieldCipher({
    fields: ['email'],
    schema: new Schema({ email: String }),
    keys: [{ id: 'k2', key: KEY_2 }],
    searchKey: [NEW, OLD],
    searchable: ['email'],
  });
  const hashes = cipher.blindIndexes('email', 'a');
  expect(hashes).toHaveLength(2);
  expect(cipher.blindIndex('email', 'a')).toBe(hashes[0]);
  expect((cipher.encrypt({ email: 'a' }) as any).email__bidx).toBe(hashes[0]);
  expect(JSON.stringify(cipher)).not.toContain(NEW);
});
