/**
 * `Model.decryptAll()`: turning stored values back into plain ones. It
 * weakens protection on purpose, so it must never run by accident, never
 * lose or change a value, and leave data that an application without this
 * package reads and queries normally.
 */
import { subscribe, unsubscribe } from 'diagnostics_channel';
import mongoose, { Schema } from 'mongoose';
import {
  createTenantKeyProvider,
  DecryptionError,
  DiagnosticChannels,
  EncryptionConfigError,
  EncryptionStatics,
  KeysUnavailableError,
  mongooseEncryptionDecryption,
} from '../src';
import { connect, disconnect, driver, KEY_1, KEY_2, SEARCH_KEY, stored } from './database';

type AnyModel = mongoose.Model<any> & EncryptionStatics;
const KEYS = [{ id: 'k1', key: KEY_1 }];
const YES = { confirmPlaintext: true };

let counter = 0;
const place = () => `decryptall${++counter}`;
function model(definition: any, options: any, collection = place()): AnyModel {
  const schema = new Schema(definition);
  schema.plugin(mongooseEncryptionDecryption as any, { keys: KEYS, ...options });
  return mongoose.model(`DecryptAll${++counter}`, schema, collection) as unknown as AnyModel;
}
/** The same collection, read by an application that does not have the plugin. */
const without = (M: AnyModel, definition: any): mongoose.Model<any> =>
  mongoose.model(`Plain${++counter}`, new Schema(definition), M.collection.name);

beforeAll(connect);
afterAll(disconnect);

describe('never by accident', () => {
  test.each<[string, any]>([
    ['no options', undefined],
    ['an empty object', {}],
    ['a truthy value that is not true', { confirmPlaintext: 'yes' }],
    ['only fields', { fields: ['ssn'] }],
  ])('refuses %s and writes nothing', async (_name, options) => {
    const M = model({ ssn: String }, { fields: ['ssn'] });
    const doc = await M.create({ ssn: '1' });
    await expect((M as any).decryptAll(options)).rejects.toThrow(/confirmPlaintext/);
    expect((await stored(M, doc._id)).ssn).toMatch(/^med2\./);
  });

  test('refuses fields that are not encrypted, and an empty list', async () => {
    const M = model({ name: String, ssn: String }, { fields: ['ssn'] });
    for (const fields of [['snn'], ['ssn', 'name'], [], 'ssn']) {
      await expect(M.decryptAll({ ...YES, fields } as any)).rejects.toThrow(EncryptionConfigError);
    }
  });

  test('refuses requireEncrypted, which could not read the result', async () => {
    const M = model({ ssn: String }, { fields: ['ssn'], requireEncrypted: true });
    const doc = await M.create({ ssn: '1' });
    await expect(M.decryptAll(YES)).rejects.toThrow(/requireEncrypted/);
    expect((await stored(M, doc._id)).ssn).toMatch(/^med2\./);
  });

  test('dryRun counts without writing', async () => {
    const M = model({ ssn: String }, { fields: ['ssn'] });
    const doc = await M.create({ ssn: '1' });
    await M.create({});
    expect(await M.decryptAll({ dryRun: true })).toMatchObject({ scanned: 2, updated: 1 });
    expect((await stored(M, doc._id)).ssn).toMatch(/^med2\./);
  });

  test('a static of the same name on the schema is kept', async () => {
    const schema = new Schema({ ssn: String });
    schema.static('decryptAll', () => 'mine');
    schema.plugin(mongooseEncryptionDecryption as any, { fields: ['ssn'], keys: KEYS });
    const M = mongoose.model(`DecryptAll${++counter}`, schema) as any;
    expect(M.decryptAll()).toBe('mine');
    expect(typeof M.blindIndexes).toBe('function');
  });
});

test('every type comes back as it was, for an application without the package', async () => {
  const definition = {
    text: String,
    number: Number,
    date: Date,
    flag: Boolean,
    id: Schema.Types.ObjectId,
    decimal: Schema.Types.Decimal128,
    bytes: Buffer,
    mixed: Schema.Types.Mixed,
    tags: [String],
    address: { street: String },
    contacts: [{ kind: String, phone: String }],
    empty: String,
    nothing: String,
  };
  const M = model(definition, { encryptAllExcept: [] });
  const value = {
    text: 'Grüße 👋',
    number: 42.5,
    date: new Date('2026-01-02T03:04:05.678Z'),
    flag: false,
    id: new mongoose.Types.ObjectId(),
    decimal: mongoose.Types.Decimal128.fromString('12345678901234567890.12'),
    bytes: Buffer.from([0, 1, 255]),
    mixed: { deep: [1, { at: new Date(5) }], text: 'x' },
    tags: ['a', 'b'],
    address: { street: 'Main' },
    contacts: [
      { kind: 'home', phone: '1' },
      { kind: 'work', phone: '2' },
    ],
    empty: '',
    nothing: null,
  };
  const { _id } = await M.create(value);
  expect(JSON.stringify(await stored(M, _id))).toContain('med2.');
  expect(await M.decryptAll(YES)).toMatchObject({ scanned: 1, updated: 1, skipped: 0, failed: 0 });

  const raw = await stored(M, _id);
  expect(JSON.stringify(raw)).not.toContain('med2.');
  expect(typeof raw.number).toBe('number');
  expect(raw.date).toBeInstanceOf(Date);
  expect(raw.flag).toBe(false);
  expect(raw.id._bsontype).toMatch(/^ObjectI[dD]$/);
  expect(raw.decimal._bsontype).toBe('Decimal128');
  expect(raw.mixed).toEqual(value.mixed);

  const plain = (await without(M, definition).findById(_id))!.toObject();
  expect(plain).toMatchObject({
    text: value.text,
    number: 42.5,
    date: value.date,
    flag: false,
    tags: ['a', 'b'],
    address: { street: 'Main' },
    empty: '',
    nothing: null,
  });
  expect(plain.contacts.map((c: any) => c.phone)).toEqual(['1', '2']);
  expect(Buffer.from(plain.bytes.buffer ?? plain.bytes)).toEqual(value.bytes);
  expect(plain.decimal.toString()).toBe('12345678901234567890.12');

  // The model that still has the plugin reads it too, and a second run has nothing to do.
  expect((await M.findById(_id))!.text).toBe(value.text);
  expect(await M.decryptAll(YES)).toMatchObject({ updated: 0, skipped: 0 });
});

test('search hashes go away, several documents of a unique field included', async () => {
  const M = model(
    { email: String },
    { fields: ['email'], searchKey: SEARCH_KEY, searchable: { email: { unique: true } } },
  );
  await M.init();
  await M.create([{ email: 'a@example.com' }, { email: 'b@example.com' }, {}]);
  expect(await M.decryptAll(YES)).toMatchObject({ scanned: 3, updated: 2 });
  expect(await driver(M).countDocuments({ email__bidx: { $exists: true } })).toBe(0);
  expect(await without(M, { email: String }).countDocuments({ email: /^a@/ })).toBe(1);
});

test('hashes of a field that is not searchable any more go away too', async () => {
  const collection = place();
  const definition = {
    email: String,
    phone: String,
    contacts: [{ phone: String }],
    tags: [String],
  };
  const fields = ['email', 'phone', 'contacts.phone', 'tags'];
  const Before = model(
    definition,
    { fields, searchKey: SEARCH_KEY, searchable: fields },
    collection,
  );
  const { _id } = await Before.create({
    email: 'a',
    phone: 'b',
    contacts: [{ phone: 'c' }],
    tags: ['x', null],
  });
  const Now = model(definition, { fields }, collection);
  await Now.decryptAll({ ...YES, fields: ['phone', 'contacts.phone'] });
  const raw = await stored(Now, _id);
  expect(raw).toMatchObject({ phone: 'b', contacts: [{ phone: 'c' }] });
  expect('phone__bidx' in raw || 'phone__bidx' in raw.contacts[0]).toBe(false);
  expect(raw.email__bidx).toBeDefined(); // not chosen
  expect(await Now.decryptAll(YES)).toMatchObject({ updated: 1 });
  expect(JSON.stringify(await stored(Now, _id))).not.toMatch(/__bidx|med2\./);
  expect(await Now.decryptAll(YES)).toMatchObject({ updated: 0 });
});

test('a field of the application that is only named like a hash is kept', async () => {
  const M = model({ phone: String, tags: [String] }, { fields: ['phone', 'tags'] });
  const { _id } = await M.create({ phone: 'b', tags: ['x'] });
  await driver(M).updateOne(
    { _id },
    { $set: { phone__bidx: 'my own', tags__bidx: ['mine', null] } },
  );
  await M.decryptAll(YES);
  expect(await stored(M, _id)).toMatchObject({
    phone: 'b',
    phone__bidx: 'my own',
    tags__bidx: ['mine', null],
  });
});

test('only the chosen fields', async () => {
  const M = model(
    { ssn: String, phone: String, contacts: [{ phone: String }] },
    { fields: ['ssn', 'phone', 'contacts.phone'] },
  );
  const { _id } = await M.create({ ssn: '1', phone: '2', contacts: [{ phone: '3' }] });
  await M.decryptAll({ ...YES, fields: ['phone'] });
  let raw = await stored(M, _id);
  expect(raw.phone).toBe('2');
  expect(raw.ssn).toMatch(/^med2\./);
  expect(raw.contacts[0].phone).toMatch(/^med2\./);
  await M.decryptAll({ ...YES, fields: ['contacts.phone'] });
  raw = await stored(M, _id);
  expect(raw.contacts[0].phone).toBe('3');
  expect(raw.ssn).toMatch(/^med2\./);
});

test('requireEncrypted is fine when it guards other fields only', async () => {
  const collection = place();
  const schema = new Schema({ ssn: String, phone: String });
  schema.plugin(mongooseEncryptionDecryption as any, {
    fields: ['ssn'],
    keys: KEYS,
    requireEncrypted: true,
  });
  schema.plugin(mongooseEncryptionDecryption as any, { fields: ['phone'], keys: KEYS });
  const M = mongoose.model(`DecryptAll${++counter}`, schema, collection) as unknown as AnyModel;
  const { _id } = await M.create({ ssn: '1', phone: '2' });
  await expect(M.decryptAll(YES)).rejects.toThrow(/requireEncrypted/);
  await M.decryptAll({ ...YES, fields: ['phone'] });
  expect((await M.findById(_id))!.toObject()).toMatchObject({ ssn: '1', phone: '2' });
});

test('1.x values, older keys and plain values in one collection', async () => {
  const collection = place();
  const definition = { a: String };
  const V1 = model(
    definition,
    { keys: undefined, encodedFields: ['a'], privateKey: 'fake-pass' },
    collection,
  );
  await V1.create({ a: 'from 1.x format' });
  await model(definition, { fields: ['a'], keys: [{ id: 'k0', key: KEY_2 }] }, collection).create({
    a: 'older key',
  });
  await driver(V1).insertOne({ a: 'plain' });
  const M = model(
    definition,
    { fields: ['a'], keys: [...KEYS, { id: 'k0', key: KEY_2 }], privateKey: 'fake-pass' },
    collection,
  );
  await M.create({ a: 'current key' });
  expect(await M.decryptAll(YES)).toMatchObject({ scanned: 4, updated: 3 });
  const raw = await driver(M).find({}).toArray();
  expect(raw.map((doc: any) => doc.a).sort()).toEqual([
    'current key',
    'from 1.x format',
    'older key',
    'plain',
  ]);
});

test('values bound to their document', async () => {
  const M = model({ ssn: String }, { fields: ['ssn'], bindToDocument: 'require' });
  const { _id } = await M.create({ ssn: '1' });
  expect((await stored(M, _id)).ssn).toMatch(/^med2d\./);
  await M.decryptAll(YES);
  expect((await stored(M, _id)).ssn).toBe('1');
});

test('a document changed during the run is skipped, not overwritten; the next run gets it', async () => {
  const M = model(
    { email: String },
    { fields: ['email'], searchKey: SEARCH_KEY, searchable: ['email'] },
  );
  const { _id } = await M.create({ email: 'before' });
  const raw = driver(M);
  const real = Object.getPrototypeOf(raw).bulkWrite;
  const spy = vi
    .spyOn(Object.getPrototypeOf(raw), 'bulkWrite')
    .mockImplementationOnce(async function (this: any, ...args: any[]) {
      const encrypted: any = M.encryptFields({ email: 'after' });
      await raw.updateOne(
        { _id },
        { $set: { email: encrypted.email, email__bidx: encrypted.email__bidx } },
      );
      return real.apply(this, args);
    });
  try {
    expect(await M.decryptAll(YES)).toMatchObject({ updated: 0, skipped: 1 });
  } finally {
    spy.mockRestore();
  }
  expect((await M.findOne({ email: 'after' }))!._id).toEqual(_id); // value and hash intact
  expect(await M.decryptAll(YES)).toMatchObject({ updated: 1, skipped: 0 });
  expect(await stored(M, _id)).toMatchObject({ email: 'after' });
});

test('an unreadable value stops the run, or is counted and left with continueOnError', async () => {
  const M = model({ ssn: String }, { fields: ['ssn'] });
  const bad = await M.create({ ssn: 'bad' });
  const good = await M.create({ ssn: 'good' });
  const text = (await stored(M, bad._id)).ssn;
  const tampered = text.slice(0, -4) + (text.endsWith('AAAA') ? 'BBBB' : 'AAAA');
  await driver(M).updateOne({ _id: bad._id }, { $set: { ssn: tampered } });
  await expect(M.decryptAll(YES)).rejects.toThrow(DecryptionError);
  const result = await M.decryptAll({ ...YES, continueOnError: true });
  expect(result).toMatchObject({ scanned: 2, updated: 1, failed: 1, failedIds: [bad._id] });
  expect((await stored(M, bad._id)).ssn).toBe(tampered);
  expect((await stored(M, good._id)).ssn).toBe('good');
});

test('writes in batches, and one changed document does not hold up the others', async () => {
  const M = model({ n: Number, ssn: String }, { fields: ['ssn'] });
  const docs = await M.create([1, 2, 3, 4, 5].map((n) => ({ n, ssn: `s${n}` })));
  const proto = Object.getPrototypeOf(driver(M));
  const real = proto.bulkWrite;
  const sizes: number[] = [];
  const spy = vi.spyOn(proto, 'bulkWrite').mockImplementation(async function (
    this: any,
    ...args: any[]
  ) {
    sizes.push(args[0].length);
    if (sizes.length === 1) {
      await driver(M).updateOne({ _id: docs[0]._id }, { $set: { ssn: 'changed meanwhile' } });
    }
    return real.apply(this, args);
  });
  try {
    expect(await M.decryptAll({ ...YES, batchSize: 2 })).toMatchObject({
      scanned: 5,
      updated: 4,
      skipped: 1,
    });
  } finally {
    spy.mockRestore();
  }
  expect(sizes).toEqual([2, 2, 1]);
  const raw = await driver(M).find({}).sort({ n: 1 }).toArray();
  expect(raw.map((doc: any) => doc.ssn)).toEqual(['changed meanwhile', 's2', 's3', 's4', 's5']);
});

test('filter, batchSize and resuming after lastId', async () => {
  const M = model({ n: Number, ssn: String }, { fields: ['ssn'] });
  await M.create([1, 2, 3, 4, 5].map((n) => ({ n, ssn: `s${n}` })));
  const first = await M.decryptAll({ ...YES, batchSize: 2, filter: { n: { $lte: 3 } } });
  expect(first).toMatchObject({ scanned: 3, updated: 3 });
  const rest = await M.decryptAll({ ...YES, filter: { _id: { $gt: first.lastId } } });
  expect(rest).toMatchObject({ scanned: 2, updated: 2 });
  await expect(M.decryptAll({ ...YES, batchSize: 0 })).rejects.toThrow(/batchSize/);
});

test('discriminators: from the base model all of them, from a child only its own', async () => {
  const base = new Schema({ name: String }, { discriminatorKey: 'kind' });
  const Base = mongoose.model(`DecryptAll${++counter}`, base) as unknown as AnyModel;
  const child = (kind: string, field: string) => {
    const schema = new Schema({ [field]: String });
    schema.plugin(mongooseEncryptionDecryption as any, { fields: [field], keys: KEYS });
    return Base.discriminator(kind, schema) as unknown as AnyModel;
  };
  const A = child(`A${counter}`, 'secretA');
  const B = child(`B${counter}`, 'secretB');
  const a = await A.create({ secretA: '1' });
  const b = await B.create({ secretB: '2' });
  expect(await A.decryptAll(YES)).toMatchObject({ scanned: 1, updated: 1 });
  expect((await stored(A, a._id)).secretA).toBe('1');
  expect((await stored(B, b._id)).secretB).toMatch(/^med2\./);
});

test('tenantKeys: a shredded tenant stays unreadable, the others are decrypted', async () => {
  const provider = createTenantKeyProvider({
    load: (tenant) =>
      tenant === 'gone' && shredded ? null : [{ id: 'k1', key: Buffer.alloc(32, tenant.length) }],
  });
  let shredded = false;
  const M = model(
    { tenantId: String, ssn: String },
    { fields: ['ssn'], keys: undefined, tenantKeys: { field: 'tenantId', provider } },
  );
  const [acme, gone] = await M.create([
    { tenantId: 'acme!', ssn: '1' },
    { tenantId: 'gone', ssn: '2' },
  ]);
  shredded = true;
  provider.forget('gone');
  await expect(M.decryptAll(YES)).rejects.toThrow(KeysUnavailableError);
  expect(await M.decryptAll({ ...YES, continueOnError: true })).toMatchObject({ failed: 1 });
  expect((await stored(M, acme._id)).ssn).toBe('1');
  expect((await stored(M, gone._id)).ssn).toMatch(/^med2\./);
});

test('publishes one audit event without values', async () => {
  const events: any[] = [];
  const listener = (message: unknown) => events.push(message);
  subscribe(DiagnosticChannels.DECRYPT_ALL, listener);
  try {
    const M = model({ ssn: String, pin: String }, { fields: ['ssn', 'pin'] });
    await M.create({ ssn: 'secret-value', pin: '1' });
    await M.decryptAll({ ...YES, fields: ['ssn'] });
    expect(events).toEqual([
      {
        model: M.modelName,
        scanned: 1,
        updated: 1,
        skipped: 0,
        failed: 0,
        dryRun: false,
        fields: ['ssn'],
      },
    ]);
  } finally {
    unsubscribe(DiagnosticChannels.DECRYPT_ALL, listener);
  }
});
