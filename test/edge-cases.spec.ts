/**
 * Rare and hostile inputs for the 2.0 features: each test guards one case
 * that once crashed, hung, leaked or behaved differently from the docs.
 */
import mongoose, { Schema } from 'mongoose';
import {
  createFieldCipher,
  createKeyProvider,
  DecryptionError,
  EncryptionConfigError,
  EncryptionError,
  EncryptionStatics,
  KeysUnavailableError,
  mongooseEncryptionDecryption,
  UnsupportedOperationError,
} from '../src';
import type { KeyProvider } from '../src';
import { connect, disconnect, driver, KEY_1, SEARCH_KEY, stored } from './database';

type AnyModel = mongoose.Model<any> & EncryptionStatics;
const KEYS = [{ id: 'k1', key: KEY_1 }];
const BOUND = /^med2d\.k1\./;
let counter = 0;
const name = () => `Edge${++counter}`;

function model(
  definition: Record<string, any>,
  options: Record<string, any>,
  schemaOptions: Record<string, any> = {},
): AnyModel {
  const schema = new Schema(definition, schemaOptions);
  schema.plugin(mongooseEncryptionDecryption as any, { keys: KEYS, ...options });
  return mongoose.model(name(), schema) as unknown as AnyModel;
}

const providers: KeyProvider[] = [];
const provider = (options: Parameters<typeof createKeyProvider>[0]): KeyProvider => {
  const made = createKeyProvider(options);
  providers.push(made);
  return made;
};

beforeAll(connect);
afterAll(async () => {
  providers.forEach((each) => each.close());
  await disconnect();
});

describe('key provider edge cases', () => {
  test('a load() that never answers times out, and a later refresh can succeed', async () => {
    let hang = true;
    const keyProvider = provider({
      load: () => (hang ? new Promise<never>(() => undefined) : [{ id: 'k1', key: KEY_1 }]),
      loadTimeout: 50,
      onError: () => undefined,
    });
    await expect(keyProvider.ready()).rejects.toThrow(KeysUnavailableError);
    await expect(keyProvider.ready()).rejects.toThrow(/did not finish within 50 ms/);
    hang = false;
    await keyProvider.ready();
    expect(keyProvider.loaded).toBe(true);
  });

  test('timer limits are validated (Node.js would otherwise fire every 1 ms)', () => {
    const load = () => KEYS;
    expect(() => createKeyProvider({ load, refreshInterval: 2 ** 31 })).toThrow(/24.8 days/);
    expect(() => createKeyProvider({ load, refreshInterval: Number.NaN })).toThrow(
      EncryptionConfigError,
    );
    expect(() => createKeyProvider({ load, loadTimeout: 0 })).toThrow(/loadTimeout/);
    expect(() => createKeyProvider({ load, loadTimeout: Infinity })).toThrow(/loadTimeout/);
    expect(() => createKeyProvider({ load, loadTimeout: '5' as any })).toThrow(/loadTimeout/);
  });

  test('changing the key buffer after load() does not change the key in use', async () => {
    const key = Buffer.alloc(32, 5);
    const keyProvider = provider({ load: () => [{ id: 'k1', key }] });
    await keyProvider.ready();
    key.fill(0); // the caller wipes or reuses its buffer
    const User = model({ ssn: String }, { keys: undefined, fields: ['ssn'], keyProvider });
    const doc = await User.create({ ssn: 'BUFFER' });
    const original = createFieldCipher({
      fields: ['ssn'],
      keys: [{ id: 'k1', key: Buffer.alloc(32, 5) }],
    });
    expect((original.decrypt(await stored(User, doc._id)) as any).ssn).toBe('BUFFER');
  });

  test('concurrent ready() calls load once; ready() after close() still works', async () => {
    let calls = 0;
    const keyProvider = provider({ load: async () => (calls++, KEYS) });
    await Promise.all([keyProvider.ready(), keyProvider.ready(), keyProvider.ready()]);
    expect(calls).toBe(1);
    keyProvider.close();
    keyProvider.close(); // twice is fine
    await keyProvider.ready();
    await keyProvider.refresh();
    expect(calls).toBe(2);
  });

  test('refresh() during a running load loads again after it (found by review)', async () => {
    let keys: Array<{ id: string; key: string | Buffer }> = [{ id: 'k1', key: KEY_1 }];
    let release: () => void = () => undefined;
    let calls = 0;
    const keyProvider = provider({
      load: async () => {
        calls++;
        const snapshot = keys;
        if (calls === 2) {
          await new Promise<void>((resolve) => (release = resolve));
        }
        return snapshot;
      },
    });
    await keyProvider.ready();
    const slow = keyProvider.refresh(); // load 2 reads k1, then waits
    await new Promise((resolve) => setImmediate(resolve));
    keys = [{ id: 'k9', key: Buffer.alloc(32, 9) }, ...keys]; // rotated meanwhile
    const again = keyProvider.refresh();
    const twice = keyProvider.refresh();
    expect(twice).toBe(again); // one follow-up, however many calls
    release();
    await slow;
    await again;
    expect(calls).toBe(3);
    const cipher = createFieldCipher({ fields: ['ssn'], keyProvider });
    expect((cipher.encrypt({ ssn: 'x' }) as any).ssn).toMatch(/^med2\.k9\./);
  });

  test('a user whose setup fails leaves no key check behind', async () => {
    const keyProvider = provider({ load: () => KEYS });
    await keyProvider.ready();
    const checks = () => (keyProvider as any).checks.size;
    const before = checks();
    expect(() => createFieldCipher({ fields: ['_id'], keyProvider })).toThrow(
      EncryptionConfigError,
    );
    expect(() =>
      createFieldCipher({
        fields: ['a'],
        keyProvider,
        searchable: ['a'],
        schema: new Schema({ a: String }),
      }),
    ).toThrow(/searchKey/);
    expect(checks()).toBe(before);
    createFieldCipher({ fields: ['a'], keyProvider });
    expect(checks()).toBe(before + 1);
  });

  test('a load() that throws synchronously or returns junk is a rejected load', async () => {
    const throwing = provider({
      load: () => {
        throw new TypeError('sync');
      },
      onError: () => undefined,
    });
    await expect(throwing.ready()).rejects.toThrow('sync');
    for (const junk of [null, undefined, 42, { keys: 'x' }, [null], [{ id: 'k1' }]]) {
      const bad = provider({ load: () => junk as any, onError: () => undefined });
      await expect(bad.ready()).rejects.toThrow(EncryptionConfigError);
    }
  });
});

describe('field cipher edge cases', () => {
  const cipher = createFieldCipher({ fields: ['email', 'contacts.phone'], keys: KEYS });

  test('an object that contains itself is decrypted without endless recursion', () => {
    const data: any = cipher.encrypt({ email: 'a@x', other: 1 });
    data.self = data;
    const plain: any = cipher.decrypt(data);
    expect(plain.email).toBe('a@x');
    expect(plain.self).toBe(plain);
    expect(data.email).toMatch(/^med2\./);
  });

  test('"__proto__" keys from parsed JSON stay data and never change prototypes', () => {
    const input = JSON.parse('{"__proto__": {"polluted": true}, "email": "a@x"}');
    const encrypted: any = cipher.encrypt(input);
    expect(Object.prototype.hasOwnProperty.call(encrypted, '__proto__')).toBe(true);
    expect(Object.getPrototypeOf(encrypted)).toBe(Object.prototype);
    const plain: any = cipher.decrypt(encrypted);
    expect(Object.prototype.hasOwnProperty.call(plain, '__proto__')).toBe(true);
    expect(Object.getPrototypeOf(plain)).toBe(Object.prototype);
    expect(plain.polluted).toBeUndefined();
    expect(({} as any).polluted).toBeUndefined();
    expect(plain.email).toBe('a@x');
  });

  test('null, undefined and primitives pass through', () => {
    for (const value of [null, undefined, 1, 'text', true]) {
      expect(cipher.encrypt(value)).toBe(value);
      expect(cipher.decrypt(value)).toBe(value);
    }
    expect(cipher.encrypt({ email: null })).toEqual({ email: null });
  });

  test('values BSON would silently change are refused (found by review)', () => {
    const mixed = createFieldCipher({ fields: ['data'], keys: KEYS });
    for (const bad of [
      new Set([1]),
      { nested: new Set([1]) },
      { when: new Date(Number.NaN) },
      { fn: () => 1 },
      { sym: Symbol('s') },
      [new WeakMap()],
    ]) {
      expect(() => mixed.encrypt({ data: bad })).toThrow(EncryptionError);
    }
    // Still fine: an invalid Date on its own, Maps, BSON types, cycles are reported by BSON.
    const invalid: any = mixed.decrypt(mixed.encrypt({ data: new Date(Number.NaN) }));
    expect(Number.isNaN(invalid.data.getTime())).toBe(true);
    const id = new mongoose.Types.ObjectId();
    const back: any = mixed.decrypt(mixed.encrypt({ data: { id, map: new Map([['a', 1]]) } }));
    expect(String(back.data.id)).toBe(String(id));
    expect(back.data.map).toEqual({ a: 1 });
    const cyclic: any = { a: 1 };
    cyclic.self = cyclic;
    expect(() => mixed.encrypt({ data: cyclic })).toThrow(EncryptionError);
  });

  test('bound values survive a queue as EJSON, not as plain JSON (found by review)', () => {
    const bound = createFieldCipher({ fields: ['ssn'], keys: KEYS, bindToDocument: true });
    const message = bound.encrypt({ _id: new mongoose.Types.ObjectId(), ssn: 'S' });
    const { EJSON } = mongoose.mongo.BSON as any;
    expect((bound.decrypt(EJSON.parse(EJSON.stringify(message))) as any).ssn).toBe('S');
    expect(() => bound.decrypt(JSON.parse(JSON.stringify(message)))).toThrow(DecryptionError);
  });

  test('schema: null is an invalid schema, not "no schema" (found by review)', () => {
    expect(() => createFieldCipher({ fields: ['a'], keys: KEYS, schema: null })).toThrow(
      /must be a Mongoose schema/,
    );
  });

  test('a search hash of null is refused: null values are stored without one (found by review)', async () => {
    const schema = new Schema({ email: String });
    const searching = createFieldCipher({
      fields: ['email'],
      keys: KEYS,
      schema,
      searchable: ['email'],
      searchKey: SEARCH_KEY,
    });
    expect(() => searching.blindIndex('email', null)).toThrow(UnsupportedOperationError);
    expect(() => searching.blindIndex('email', undefined)).toThrow(/query \{ email: null \}/);
  });

  test('without a schema, paths through arrays of objects work', () => {
    const data = { contacts: [{ phone: '1', label: 'a' }, { phone: '2' }, null, 'odd'] };
    const encrypted: any = cipher.encrypt(data);
    expect(encrypted.contacts[0].phone).toMatch(/^med2\./);
    expect(encrypted.contacts[0].label).toBe('a');
    expect(cipher.decrypt(encrypted)).toEqual(data);
  });
});

describe('encryptAllExcept edge cases', () => {
  test('a schema that contains itself is refused, unless that path is readable', () => {
    const tree = new Schema({ name: String, secret: String });
    tree.add({ children: [tree] });
    expect(() =>
      tree.plugin(mongooseEncryptionDecryption as any, { keys: KEYS, encryptAllExcept: ['name'] }),
    ).toThrow(/contains itself/);
    const ok = new Schema({ name: String, secret: String });
    ok.add({ children: [ok] });
    ok.plugin(mongooseEncryptionDecryption as any, {
      keys: KEYS,
      encryptAllExcept: ['name', 'children'],
    });
  });

  test('embedded discriminators are refused, also when added after the plugin', () => {
    const event = new Schema({ kind: String }, { discriminatorKey: 'kind', _id: false });
    const before = new Schema({ name: String, events: [event] });
    before.path<any>('events').discriminator('Clicked', new Schema({ element: String }));
    expect(() =>
      before.plugin(mongooseEncryptionDecryption as any, {
        keys: KEYS,
        encryptAllExcept: ['name'],
      }),
    ).toThrow(/embedded discriminators/);

    const after = new Schema({
      name: String,
      events: [new Schema({ kind: String }, { discriminatorKey: 'kind', _id: false })],
    });
    after.plugin(mongooseEncryptionDecryption as any, { keys: KEYS, encryptAllExcept: ['name'] });
    after.path<any>('events').discriminator('Shown', new Schema({ secret: String }));
    expect(() => mongoose.model(name(), after)).toThrow(/embedded discriminators/);

    const readable = new Schema({
      name: String,
      email: String,
      events: [new Schema({ kind: String }, { discriminatorKey: 'kind', _id: false })],
    });
    readable.path<any>('events').discriminator('Opened', new Schema({ page: String }));
    readable.plugin(mongooseEncryptionDecryption as any, {
      keys: KEYS,
      encryptAllExcept: ['name', 'events'],
    });
    mongoose.model(name(), readable);
  });

  test('a subdocument schema that is not strict is refused (found by review)', () => {
    expect(() =>
      model(
        { name: String, profile: new Schema({ bio: String }, { strict: false }) },
        { encryptAllExcept: ['name'] },
      ),
    ).toThrow(/not strict/);
    expect(() =>
      model(
        { name: String, items: [new Schema({ a: String }, { strict: false })] },
        { encryptAllExcept: ['name'] },
      ),
    ).toThrow(/not strict/);
    model(
      { name: String, email: String, profile: new Schema({ bio: String }, { strict: false }) },
      { encryptAllExcept: ['name', 'profile'] },
    );
  });

  test('undeclared fields are refused on every write path (found by review)', async () => {
    const M = model(
      { name: String, email: String, address: { street: String, city: String } },
      { encryptAllExcept: ['name', 'address.city'] },
      { timestamps: true },
    );
    const doc: any = await M.create({ name: 'n', email: 'e@x', address: { city: 'c' } });
    const refusals = [
      () => M.updateOne({ _id: doc._id }, { $set: { extra: 'LEAK-1' } }, { strict: false }),
      () => M.updateOne({ _id: doc._id }, { $set: { 'address.zip': 'LEAK-2' } }, { strict: false }),
      () => M.updateOne({ _id: doc._id }, { $inc: { counter: 1 } }, { strict: false }),
      () => new M({ name: 'x', extra: 'LEAK-3' }, undefined, { strict: false }).save(),
      () => M.collection.insertOne({ name: 'raw', extra: 'LEAK-4' } as any),
      () => M.collection.updateOne({ _id: doc._id }, [{ $set: { extra: 'LEAK-5' } }] as any),
      () => M.collection.updateOne({ _id: doc._id }, [{ $replaceWith: { name: 'r' } }] as any),
      () =>
        M.collection.bulkWrite([
          { insertOne: { document: { name: 'b', extra: 'LEAK-6' } } },
        ] as any),
    ];
    for (const write of refusals) {
      await expect(write()).rejects.toThrow(UnsupportedOperationError);
    }
    const all = JSON.stringify(await driver(M).find().toArray());
    // With the quote: encrypted text could contain the four letters by chance.
    expect(all).not.toContain('"LEAK');
    // Ordinary writes, including Mongoose's own fields, keep working.
    const loaded: any = await M.findById(doc._id);
    loaded.email = 'f@x';
    loaded.address.city = 'd';
    await loaded.save();
    await M.updateOne({ _id: doc._id }, { $set: { 'address.street': 's' }, $inc: { __v: 1 } });
    await M.updateOne({ _id: doc._id }, { $unset: { extra: 1 } }, { strict: false });
    expect(((await M.findById(doc._id).lean()) as any).address).toEqual({ street: 's', city: 'd' });
  });

  test('the field cipher refuses undeclared fields with encryptAllExcept', () => {
    const cipher = createFieldCipher({
      schema: new Schema({ name: String, ssn: String }),
      encryptAllExcept: ['name'],
      keys: KEYS,
    });
    expect((cipher.encrypt({ name: 'n', ssn: '1' }) as any).ssn).toMatch(/^med2\./);
    expect(() => cipher.encrypt({ name: 'n', unknown: 'LEAK' })).toThrow(UnsupportedOperationError);
  });

  test('a Map field says how to keep it readable', () => {
    expect(() =>
      model({ name: String, prefs: { type: Map, of: String } }, { encryptAllExcept: ['name'] }),
    ).toThrow(/list it there to keep it readable/);
    model(
      { name: String, other: String, prefs: { type: Map, of: String } },
      {
        encryptAllExcept: ['name', 'prefs'],
      },
    );
  });
});

describe('bindToDocument edge cases', () => {
  test('arrays: positional updates, $push and subdocument arrays, by _id', async () => {
    const M = model(
      { tags: [String], contacts: [{ phone: String, label: String }] },
      { fields: ['tags', 'contacts.phone'], bindToDocument: true },
    );
    const doc: any = await M.create({ tags: ['a'], contacts: [{ phone: '1', label: 'home' }] });
    await M.updateOne({ _id: doc._id }, { $push: { tags: 'b' } });
    await M.updateOne(
      { _id: doc._id, 'contacts.label': 'home' },
      { $set: { 'contacts.$.phone': '2' } },
    );
    await M.updateOne({ _id: doc._id }, { $push: { contacts: { phone: '3', label: 'work' } } });
    const loaded: any = await M.findById(doc._id);
    loaded.contacts[0].phone = '4';
    loaded.tags.push('c');
    await loaded.save();
    const raw = await stored(M, doc._id);
    expect(
      [...raw.tags, ...raw.contacts.map((c: any) => c.phone)].every((v: string) => BOUND.test(v)),
    ).toBe(true);
    const back: any = await M.findById(doc._id).lean();
    expect(back.tags).toEqual(['a', 'b', 'c']);
    expect(back.contacts.map((c: any) => c.phone)).toEqual(['4', '3']);
  });

  test('populate decrypts bound values of the populated model', async () => {
    const Person = model({ ssn: String }, { fields: ['ssn'], bindToDocument: true });
    const Order = mongoose.model(
      name(),
      new Schema({ person: { type: Schema.Types.ObjectId, ref: Person.modelName } }),
    );
    const person = await Person.create({ ssn: 'POP' });
    const order = await Order.create({ person: person._id });
    expect(((await Order.findById(order._id).populate('person')) as any).person.ssn).toBe('POP');
  });

  test('discriminators share the binding of the base', async () => {
    const base = new Schema({ name: String, ssn: String }, { discriminatorKey: 'kind' });
    base.plugin(mongooseEncryptionDecryption as any, {
      keys: KEYS,
      fields: ['ssn'],
      bindToDocument: true,
    });
    const Base = mongoose.model(name(), base);
    const Child: any = Base.discriminator(name(), new Schema({ level: Number }));
    const doc = await Child.create({ name: 'c', ssn: 'CHILD', level: 1 });
    expect((await stored(Base, doc._id)).ssn).toMatch(BOUND);
    expect(((await Base.findById(doc._id)) as any).ssn).toBe('CHILD');
    await Child.updateOne({ _id: doc._id }, { ssn: 'CHILD2' });
    expect(((await Child.findById(doc._id).lean()) as any).ssn).toBe('CHILD2');
  });

  test('a filter that names _id only inside $and is refused, as documented', async () => {
    const M = model({ ssn: String }, { fields: ['ssn'], bindToDocument: true });
    const doc = await M.create({ ssn: 'X' });
    await expect(M.updateOne({ $and: [{ _id: doc._id }] }, { ssn: 'Y' })).rejects.toThrow(
      UnsupportedOperationError,
    );
  });

  test("'require' rejects unbound encrypted values; requireEncrypted rejects plain ones", async () => {
    const collection = `edge_require_${counter}`;
    const Plain = mongoose.model(name(), new Schema({ ssn: String }), collection);
    const plain = await Plain.create({ ssn: 'PLAIN' });
    const mk = (extra: Record<string, unknown>) => {
      const schema = new Schema({ ssn: String });
      schema.plugin(mongooseEncryptionDecryption as any, {
        keys: KEYS,
        fields: ['ssn'],
        bindToDocument: 'require',
        ...extra,
      });
      return mongoose.model(name(), schema, collection);
    };
    expect(((await mk({}).findById(plain._id)) as any).ssn).toBe('PLAIN');
    await expect(mk({ requireEncrypted: true }).findById(plain._id)).rejects.toThrow(
      DecryptionError,
    );
  });

  test('UUID, Date and string _ids bind and read back', async () => {
    const definitions: Array<Record<string, any>> = [
      { _id: Date, ssn: String },
      { _id: String, ssn: String },
    ];
    if ((Schema.Types as any).UUID) {
      definitions.push({ _id: (Schema.Types as any).UUID, ssn: String });
    }
    for (const definition of definitions) {
      const M = model(definition, { fields: ['ssn'], bindToDocument: true });
      const id =
        definition._id === Date
          ? new Date('2026-01-01')
          : definition._id === String
            ? 'id-1'
            : '09190f70-3d30-11e5-8814-0f4df9a59c41';
      await M.create({ _id: id, ssn: 'ID-TYPE' });
      expect(((await M.findById(id).lean()) as any).ssn).toBe('ID-TYPE');
      await M.updateOne({ _id: id }, { ssn: 'ID-TYPE-2' });
      expect(((await M.findOne().lean()) as any).ssn).toBe('ID-TYPE-2');
      expect((await driver(M).findOne()).ssn).toMatch(BOUND);
    }
  });
});

describe('insertMany errors before the driver', () => {
  test('a value that cannot be encrypted rejects insertMany instead of hanging it', async () => {
    // Guards a past bug: Mongoose 6.7 to 7.0 read `error.writeErrors.length`
    // for every insertMany error and crashed on ours, so insertMany never
    // settled and the process got an uncaught exception.
    const schema = new Schema({ notes: Schema.Types.Mixed });
    schema.plugin(mongooseEncryptionDecryption as any, { fields: ['notes'], keys: KEYS });
    const M: any = mongoose.model(name(), schema);
    await expect(M.insertMany([{ notes: { tags: new Set(['a']) } }])).rejects.toThrow(
      EncryptionError,
    );
    expect(await driver(M).countDocuments()).toBe(0);
  });
});
