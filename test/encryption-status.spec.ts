/**
 * `Model.encryptionStatus()`: how stored values are written, without
 * decrypting them. People delete keys on the strength of these numbers, so a
 * value must never be missing from them or counted under the wrong key.
 */
import mongoose, { Schema } from 'mongoose';
import { createTenantKeyProvider, EncryptionStatics, mongooseEncryptionDecryption } from '../src';
import { connect, disconnect, driver, KEY_1, KEY_2 } from './database';

type AnyModel = mongoose.Model<any> & EncryptionStatics;
const K1 = { id: 'k1', key: KEY_1 };
const K2 = { id: 'k2', key: KEY_2 };
let counter = 0;
const place = () => `status${++counter}`;
function model(definition: any, options: any, collection = place()): AnyModel {
  const schema = new Schema(definition);
  schema.plugin(mongooseEncryptionDecryption as any, options);
  return mongoose.model(`Status${++counter}`, schema, collection) as unknown as AnyModel;
}
const none = { plain: 0, v1: 0, keys: {}, bound: 0 };

beforeAll(connect);
afterAll(disconnect);

test('follows a key rotation until the old key is not needed', async () => {
  const definition = { email: String, tags: [String], contacts: [{ phone: String }], note: String };
  const fields = ['email', 'tags', 'contacts.phone', 'note'];
  const collection = place();
  const Old = model(definition, { fields, keys: [K1] }, collection);
  await Old.create({
    email: 'a',
    tags: ['x', 'y'],
    contacts: [{ phone: '1' }, {}, { phone: '2' }],
  });
  await driver(Old).insertOne({ email: 'plain', tags: ['p'], note: null });
  const New = model(definition, { fields, keys: [K2, K1] }, collection);
  await New.create({ email: 'b' });

  expect(await New.encryptionStatus()).toEqual({
    scanned: 3,
    fields: {
      email: { ...none, plain: 1, keys: { k1: 1, k2: 1 } },
      tags: { ...none, plain: 1, keys: { k1: 2 } },
      'contacts.phone': { ...none, keys: { k1: 2 } },
      note: none,
    },
  });
  await New.reencryptAll();
  const { fields: after } = await New.encryptionStatus();
  expect(after.email).toEqual({ ...none, keys: { k2: 3 } });
  expect(after.tags).toEqual({ ...none, keys: { k2: 3 } });
  expect(after['contacts.phone']).toEqual({ ...none, keys: { k2: 2 } });
});

test('1.x values, bound values and plain values of any type', async () => {
  const collection = place();
  const definition = { a: String, m: Schema.Types.Mixed };
  const V1 = model(definition, { encodedFields: ['a'], privateKey: 'fake-pass' }, collection);
  await V1.create({ a: 'one' });
  const M = model(
    definition,
    { fields: ['a', 'm'], keys: [K1], privateKey: 'fake-pass', bindToDocument: true },
    collection,
  );
  await M.create({ a: 'two', m: { x: 1 } });
  await driver(M).insertMany([{ a: 5 }, { a: '', m: ['x', 'y'] }, { a: 'med2.not-really' }]);
  expect((await M.encryptionStatus()).fields).toEqual({
    a: { plain: 3, v1: 1, keys: { k1: 1 }, bound: 1 },
    m: { plain: 1, v1: 0, keys: { k1: 1 }, bound: 1 },
  });
  expect((await V1.encryptionStatus()).fields.a).toMatchObject({ v1: 1, keys: { k1: 1 } });
});

test('counts values whose key is gone, and a hostile key id is only a name', async () => {
  const M = model({ a: String }, { fields: ['a'], keys: [K1] });
  await driver(M).insertMany([{ a: 'med2.lost.AAAA' }, { a: 'med2.__proto__.AAAA' }]);
  const { keys } = (await M.encryptionStatus()).fields.a;
  expect(Object.entries(keys)).toEqual([
    ['lost', 1],
    ['__proto__', 1],
  ]);
  expect(Object.getPrototypeOf(keys)).toBe(Object.prototype);
});

test('shredded tenants, without asking for any key', async () => {
  let gone = false;
  let loads = 0;
  const provider = createTenantKeyProvider({
    load: () => {
      loads++;
      return gone ? null : [K1];
    },
  });
  const M = model(
    { tenantId: String, a: String },
    { fields: ['a'], tenantKeys: { field: 'tenantId', provider } },
  );
  await M.create({ tenantId: 't', a: '1' });
  gone = true;
  provider.forget('t');
  loads = 0;
  expect((await M.encryptionStatus()).fields.a).toEqual({ ...none, keys: { k1: 1 } });
  expect(loads).toBe(0);
});

test('filter, batchSize, an empty collection, discriminators', async () => {
  const M = model({ n: Number, a: String }, { fields: ['a'], keys: [K1] });
  expect(await M.encryptionStatus()).toEqual({ scanned: 0, fields: { a: none } });
  await M.create([1, 2, 3].map((n) => ({ n, a: 'x' })));
  expect(await M.encryptionStatus({ filter: { n: { $gt: 1 } }, batchSize: 1 })).toMatchObject({
    scanned: 2,
    fields: { a: { keys: { k1: 2 } } },
  });
  await expect(M.encryptionStatus({ batchSize: 0 })).rejects.toThrow(/batchSize/);

  const Base = mongoose.model(
    `Status${++counter}`,
    new Schema({ n: Number }, { discriminatorKey: 'kind' }),
  ) as unknown as AnyModel;
  const child = (kind: string, field: string) => {
    const schema = new Schema({ [field]: String });
    schema.plugin(mongooseEncryptionDecryption as any, { fields: [field], keys: [K1] });
    return Base.discriminator(kind, schema) as unknown as AnyModel;
  };
  const A = child(`SA${counter}`, 'secretA');
  const B = child(`SB${counter}`, 'secretB');
  await A.create({ secretA: '1' });
  await B.create([{ secretB: '1' }, { secretB: '2' }]);
  expect(await A.encryptionStatus()).toMatchObject({
    scanned: 1,
    fields: { secretA: { keys: { k1: 1 } } },
  });
  expect(await B.encryptionStatus()).toMatchObject({
    scanned: 2,
    fields: { secretB: { keys: { k1: 2 } } },
  });
});
