/**
 * Results of `$facet`: whole documents one level down, in a list per output.
 * Before 2.1.2 they came back encrypted, also through
 * mongoose-aggregate-paginate-v2, which reads every page with a `$facet`.
 */
import { subscribe, unsubscribe } from 'diagnostics_channel';
import mongoose, { Schema } from 'mongoose';
import {
  createTenantKeyProvider,
  DiagnosticChannels,
  mongooseEncryptionDecryption,
  UnsupportedOperationError,
} from '../src';
import { connect, disconnect, ENVELOPE, KEY_1, SEARCH_KEY } from './database';

let counter = 0;
const name = () => `Facet${++counter}`;

const DEFINITION = {
  name: String,
  phone: String,
  email: String,
  address: { city: String },
  contacts: [{ phone: String }],
  tags: [String],
};

function model(options: Record<string, any> = {}, definition: any = DEFINITION): any {
  const schema = new Schema(definition);
  schema.plugin(mongooseEncryptionDecryption as any, {
    fields: ['phone', 'email', 'address.city', 'contacts.phone', 'tags'],
    keys: [{ id: 'k1', key: KEY_1 }],
    searchable: ['email'],
    searchKey: SEARCH_KEY,
    ...options,
  });
  return mongoose.model(name(), schema);
}

const person = (label: string) => ({
  name: label,
  phone: `P-${label}`,
  email: `${label}@example.test`,
  address: { city: `C-${label}` },
  contacts: [{ phone: `CP-${label}` }],
  tags: [`T-${label}`],
});

const PAGE = {
  docs: [{ $sort: { name: 1 } }, { $skip: 0 }, { $limit: 2 }],
  count: [{ $count: 'count' }],
};

beforeAll(connect);
afterAll(disconnect);

test('documents inside $facet are decrypted, without their search hashes', async () => {
  const M = model();
  await M.create([person('a'), person('b'), person('c')]);
  const [page] = await M.aggregate([{ $match: { name: { $ne: 'x' } } }, { $facet: PAGE }]);
  expect(page.count).toEqual([{ count: 3 }]);
  expect(page.docs).toHaveLength(2);
  expect(page.docs[0]).toMatchObject(person('a'));
  expect(page.docs[1]).toMatchObject(person('b'));
  expect(JSON.stringify(page)).not.toMatch(/med2|__bidx/);
});

test('a $match on a searchable field before $facet works', async () => {
  const M = model();
  await M.create([person('a'), person('b')]);
  const [page] = await M.aggregate([{ $match: { email: 'b@example.test' } }, { $facet: PAGE }]);
  expect(page.docs.map((doc: any) => doc.phone)).toEqual(['P-b']);
});

test('several outputs, cursors, and stages after $facet', async () => {
  const M = model();
  await M.create([person('a'), person('b')]);
  const first = [{ $sort: { name: 1 } }, { $limit: 1 }];
  const last = [{ $sort: { name: -1 } }, { $limit: 1 }];
  const both = { $facet: { first, last } };

  const [result] = await M.aggregate([both]);
  expect([result.first[0].phone, result.last[0].phone]).toEqual(['P-a', 'P-b']);

  for await (const doc of M.aggregate([both]).cursor()) {
    expect([doc.first[0].phone, doc.last[0].phone]).toEqual(['P-a', 'P-b']);
  }

  const total = { $arrayElemAt: ['$count.count', 0] };
  const [projected] = await M.aggregate([{ $facet: PAGE }, { $project: { docs: 1, total } }]);
  expect(projected.docs.map((doc: any) => doc.phone)).toEqual(['P-a', 'P-b']);
  expect(projected.total).toBe(2);

  const unwound = await M.aggregate([{ $facet: PAGE }, { $unwind: '$docs' }]);
  expect(unwound.map((doc: any) => doc.docs.phone)).toEqual(['P-a', 'P-b']);

  const replaced = await M.aggregate([
    { $facet: PAGE },
    { $unwind: '$docs' },
    { $replaceRoot: { newRoot: '$docs' } },
  ]);
  expect(replaced.map((doc: any) => doc.phone)).toEqual(['P-a', 'P-b']);
});

test('an output may have the name of an encrypted field or of its parent', async () => {
  for (const bindToDocument of [false, true]) {
    const M = model({ bindToDocument });
    await M.create([person('a'), person('b')]);
    const sorted = [{ $sort: { name: 1 } }];
    // "contacts" also has an encrypted "phone", at another path.
    for (const output of ['contacts', 'phone', 'tags', 'address']) {
      const facet = { $facet: { [output]: sorted } };
      const [result] = await M.aggregate([facet]);
      expect(result[output][0]).toMatchObject(person('a'));
      expect(result[output][1]).toMatchObject(person('b'));
      for (const root of [
        { $replaceRoot: { newRoot: `$${output}` } },
        { $replaceWith: `$${output}` },
      ]) {
        const documents = await M.aggregate([facet, { $unwind: `$${output}` }, root]);
        expect(documents[0]).toMatchObject(person('a'));
        expect(documents[1]).toMatchObject(person('b'));
      }
    }
  }
});

test('outputs that hold no documents, or were dropped, are left alone', async () => {
  const M = model();
  await M.create([person('a')]);
  const [names] = await M.aggregate([{ $facet: PAGE }, { $project: { docs: '$docs.name' } }]);
  expect(names).toEqual({ docs: ['a'] });
  const [none] = await M.aggregate([{ $match: { name: 'nobody' } }, { $facet: PAGE }]);
  expect(none).toEqual({ docs: [], count: [] });
});

test('decrypt: false returns them as stored', async () => {
  const M = model();
  await M.create([person('a')]);
  const [page] = await M.aggregate([{ $facet: PAGE }]).option({ decrypt: false } as any);
  expect(page.docs[0].phone).toMatch(ENVELOPE);
  expect(page.docs[0].email__bidx).toBeDefined();
});

test('the pipeline of the caller is not changed', async () => {
  const M = model();
  await M.create([person('a')]);
  const pipeline = [{ $match: { email: 'a@example.test' } }, { $facet: PAGE }];
  const before = JSON.stringify(pipeline);
  await M.aggregate(pipeline);
  expect(JSON.stringify(pipeline)).toBe(before);
});

test('bindToDocument: each document is checked with its own _id', async () => {
  const M = model({ bindToDocument: true });
  await M.create([person('a'), person('b')]);
  const [page] = await M.aggregate([{ $facet: PAGE }]);
  expect(page.docs.map((doc: any) => doc.phone)).toEqual(['P-a', 'P-b']);
  // As outside $facet: without the _id, the value cannot be checked.
  await expect(
    M.aggregate([{ $facet: { docs: [{ $project: { _id: 0, phone: 1 } }] } }]),
  ).rejects.toThrow(/keep _id/);
});

test('tenantKeys: each document is read with the keys of its tenant', async () => {
  const seeds: Record<string, number> = { acme: 11, globex: 22 };
  const provider = createTenantKeyProvider({
    load: (tenantId) => ({
      keys: [{ id: 'k1', key: Buffer.alloc(32, seeds[tenantId]) }],
      searchKey: Buffer.alloc(32, seeds[tenantId] + 1),
    }),
  });
  const schema = new Schema({ tenantId: String, name: String, phone: String });
  schema.plugin(mongooseEncryptionDecryption as any, {
    fields: ['phone'],
    tenantKeys: { field: 'tenantId', provider },
  });
  const M: any = mongoose.model(name(), schema);
  await M.create({ tenantId: 'acme', name: 'a', phone: 'P-a' });
  await M.create({ tenantId: 'globex', name: 'b', phone: 'P-b' });
  const [page] = await M.aggregate([{ $facet: PAGE }]);
  expect(page.docs.map((doc: any) => doc.phone)).toEqual(['P-a', 'P-b']);
});

test('discriminators: the fields of each kind are decrypted through the base', async () => {
  const Base: any = mongoose.model(
    name(),
    new Schema({ name: String }, { discriminatorKey: 'kind' }),
  );
  const schema = new Schema({ phone: String });
  schema.plugin(mongooseEncryptionDecryption as any, {
    fields: ['phone'],
    keys: [{ id: 'k1', key: KEY_1 }],
  });
  const Child = Base.discriminator(name(), schema);
  await Child.create({ name: 'a', phone: 'P-a' });
  await Base.create({ name: 'b' });
  for (const M of [Base, Child]) {
    const [page] = await M.aggregate([{ $facet: PAGE }]);
    expect(page.docs[0].phone).toBe('P-a');
  }
});

test('encryptAllExcept, and the 1.x configuration', async () => {
  const All = model({ fields: undefined, searchable: undefined, encryptAllExcept: ['name'] });
  await All.create([person('a')]);
  expect((await All.aggregate([{ $facet: PAGE }]))[0].docs[0]).toMatchObject(person('a'));

  const schema = new Schema({ name: String, phone: String });
  schema.plugin(mongooseEncryptionDecryption as any, {
    encodedFields: ['phone'],
    privateKey: 'fake-private-key-for-tests-only-1',
  });
  const Old: any = mongoose.model(name(), schema);
  await Old.create({ name: 'a', phone: 'P-a' });
  expect((await Old.aggregate([{ $facet: PAGE }]))[0].docs[0].phone).toBe('P-a');
});

test('the read audit event names each document', async () => {
  const M = model();
  const [a, b] = await M.create([person('a'), person('b')]);
  const events: any[] = [];
  const listener = (event: unknown) => events.push(event);
  subscribe(DiagnosticChannels.DECRYPT, listener);
  try {
    await M.aggregate([{ $facet: PAGE }]);
  } finally {
    unsubscribe(DiagnosticChannels.DECRYPT, listener);
  }
  expect(events.map((event) => [event.operation, String(event.documentId)])).toEqual([
    ['aggregate', String(a._id)],
    ['aggregate', String(b._id)],
  ]);
});

test('a refused stage before $facet is still refused', async () => {
  const M = model();
  await expect(M.aggregate([{ $sort: { phone: 1 } }, { $facet: PAGE }])).rejects.toThrow(
    UnsupportedOperationError,
  );
});
