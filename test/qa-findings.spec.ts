/**
 * Findings of the QA review (2026-12-19). Each test guards one confirmed
 * issue; the name says what used to go wrong.
 */
import mongoose, { Schema } from 'mongoose';
import { KeyRing } from '../src/crypto';
import {
  createFieldCipher,
  createKeyProvider,
  DecryptionError,
  EncryptionConfigError,
  EncryptionError,
  ErrorCodes,
  mongooseEncryptionDecryption,
  UnsupportedOperationError,
  WarningCodes,
} from '../src';
import type { KeyProvider } from '../src';
import { resetWarningsForTests } from '../src/warnings';
import { connect, disconnect, driver, KEY_1, KEY_2, SEARCH_KEY } from './database';

const KEYS = [{ id: 'k1', key: KEY_1 }];
let counter = 0;
const name = () => `Qa${++counter}`;

function warningsDuring(fn: () => void): Array<{ code?: string; message: string }> {
  const seen: Array<{ code?: string; message: string }> = [];
  const spy = vi.spyOn(process, 'emitWarning').mockImplementation(((
    message: string,
    options: any,
  ) => {
    seen.push({ code: options?.code, message });
  }) as any);
  try {
    fn();
  } finally {
    spy.mockRestore();
  }
  return seen;
}

const providers: KeyProvider[] = [];

beforeAll(connect);
beforeEach(() => resetWarningsForTests());
afterAll(async () => {
  providers.forEach((each) => each.close());
  await disconnect();
});

describe('options', () => {
  test('a misspelled option throws instead of silently turning a protection off', () => {
    for (const typo of ['bindToDocumnet', 'requireEncrytped', 'serchable']) {
      expect(() =>
        new Schema({ email: String }).plugin(mongooseEncryptionDecryption as any, {
          fields: ['email'],
          keys: KEYS,
          [typo]: true,
        }),
      ).toThrow(new RegExp(`Unknown option "${typo}"`));
    }
  });

  test('a 1.x-style config keeps 1.x leniency: unknown options warn MED_CFG001', () => {
    const warnings = warningsDuring(() =>
      new Schema({ email: String }).plugin(mongooseEncryptionDecryption as any, {
        encodedFields: ['email'],
        privateKey: 'fake',
        saltRounds: 10,
      }),
    );
    expect(warnings.some((w) => w.code === WarningCodes.IGNORED_OPTION)).toBe(true);
  });

  test('the same field encrypted by two uses of the plugin is refused', () => {
    const schema = new Schema({ email: String, phone: String });
    schema.plugin(mongooseEncryptionDecryption as any, { fields: ['email'], keys: KEYS });
    expect(() =>
      schema.plugin(mongooseEncryptionDecryption as any, {
        fields: ['email'],
        keys: [{ id: 'j', key: KEY_2 }],
      }),
    ).toThrow(/already encrypted by another use of the plugin/);
    // Different fields are fine.
    schema.plugin(mongooseEncryptionDecryption as any, { fields: ['phone'], keys: KEYS });
  });

  test('a 1.x-style config drops the overlapping field with a warning, and data reads back', async () => {
    const schema = new Schema({ email: String });
    schema.plugin(mongooseEncryptionDecryption as any, { fields: ['email'], keys: KEYS });
    const warnings = warningsDuring(() =>
      schema.plugin(mongooseEncryptionDecryption as any, {
        encodedFields: ['email'],
        privateKey: 'fake',
        writeFormat: 'v1',
      }),
    );
    expect(warnings.some((w) => /not encrypted twice/.test(w.message))).toBe(true);
    const M = mongoose.model(name(), schema);
    const doc = await M.create({ email: 'once@x' });
    expect(((await M.findById(doc._id).lean()) as any).email).toBe('once@x');
  });

  test('a discriminator that encrypts a field its base already encrypts is refused', () => {
    const base = new Schema({ email: String }, { discriminatorKey: 'kind' });
    base.plugin(mongooseEncryptionDecryption as any, { fields: ['email'], keys: KEYS });
    const Base = mongoose.model(name(), base);
    const child = new Schema({ email: String, level: Number });
    child.plugin(mongooseEncryptionDecryption as any, { fields: ['email'], keys: KEYS });
    expect(() => Base.discriminator(name(), child)).toThrow(/encrypted by two uses/);
  });

  test('a searchKey equal to an encryption key is refused', () => {
    expect(() => new KeyRing({ keys: KEYS, searchKey: KEY_1 })).toThrow(/different key/);
    expect(() => new KeyRing({ keys: KEYS, searchKey: SEARCH_KEY })).not.toThrow();
  });
});

describe('crypto', () => {
  test('a searchKey buffer wiped after setup does not change the search hashes', () => {
    const searchKey = Buffer.from(SEARCH_KEY, 'base64');
    const ring = new KeyRing({ keys: KEYS, searchKey });
    const before = ring.blindIndex('email', 'a@x');
    searchKey.fill(0);
    expect(ring.blindIndex('email', 'a@x')).toBe(before);
  });

  test('field paths with a newline or NUL are refused (they separate the authenticated data)', () => {
    for (const path of ['a\ns', 'a\0s']) {
      expect(() =>
        new Schema({ [path]: String }).plugin(mongooseEncryptionDecryption as any, {
          fields: [path],
          keys: KEYS,
        }),
      ).toThrow(EncryptionConfigError);
    }
  });

  test('encryption errors do not quote object keys (they can be data)', () => {
    const cipher = createFieldCipher({ fields: ['data'], keys: KEYS });
    const error = (() => {
      try {
        cipher.encrypt({ data: { 'user@example.com\0x': 1 } });
      } catch (failure) {
        return failure as Error;
      }
      return undefined;
    })();
    expect(error).toBeInstanceOf(EncryptionError);
    expect(error!.message).not.toContain('user@example.com');
  });

  test('a new process gets a fresh nonce pool (fork, snapshot)', () => {
    const ring = new KeyRing({ keys: KEYS });
    const nonce = (value: string) => Buffer.from(value.split('.')[2], 'base64url').subarray(0, 12);
    const first = nonce(ring.encrypt('a') as string);
    const pid = vi.spyOn(process, 'pid', 'get').mockReturnValue(process.pid + 1);
    try {
      const afterFork = nonce(ring.encrypt('a') as string);
      expect(afterFork.equals(first)).toBe(false);
    } finally {
      pid.mockRestore();
    }
  });
});

describe('errors', () => {
  test('error subclasses narrow their code', () => {
    const error: unknown = new DecryptionError('x');
    if (error instanceof DecryptionError) {
      expectTypeOf(error.code).toEqualTypeOf<typeof ErrorCodes.DECRYPT>();
      expect(error.code).toBe('ERR_MED_DECRYPT');
    }
    expectTypeOf(new UnsupportedOperationError('x').code).toEqualTypeOf<'ERR_MED_UNSUPPORTED'>();
  });
});

describe('key provider', () => {
  test('MED_KEY001 is emitted once per run of failures, not on every retry', async () => {
    const seen: string[] = [];
    const spy = vi.spyOn(process, 'emitWarning').mockImplementation(((_: string, o: any) => {
      seen.push(o?.code);
    }) as any);
    try {
      let fail = true;
      const keyProvider = createKeyProvider({
        load: () => {
          if (fail) {
            throw new Error('down');
          }
          return KEYS;
        },
        refreshInterval: 1000,
      });
      providers.push(keyProvider);
      await keyProvider.ready().catch(() => undefined);
      await new Promise((resolve) => setImmediate(resolve));
      await (keyProvider as any)
        .refresh()
        .catch((error: unknown) => (keyProvider as any).report(error));
      expect(seen.filter((code) => code === WarningCodes.KEY_LOAD_FAILED)).toHaveLength(1);
      fail = false;
      await keyProvider.refresh();
      fail = true;
      await (keyProvider as any)
        .refresh()
        .catch((error: unknown) => (keyProvider as any).report(error));
      expect(seen.filter((code) => code === WarningCodes.KEY_LOAD_FAILED)).toHaveLength(2);
    } finally {
      spy.mockRestore();
    }
  });
});

describe('aggregation', () => {
  test('grouping by an encrypted field is refused; other groupings still work', async () => {
    const schema = new Schema({ email: String, status: String });
    schema.plugin(mongooseEncryptionDecryption as any, { fields: ['email'], keys: KEYS });
    const M = mongoose.model(name(), schema);
    await M.create([
      { email: 'same@x', status: 'a' },
      { email: 'same@x', status: 'a' },
    ]);
    for (const stage of [
      { $group: { _id: '$email' } },
      { $group: { _id: { e: '$email' } } },
      { $sortByCount: '$email' },
      { $bucketAuto: { groupBy: '$email', buckets: 2 } },
    ]) {
      await expect(M.aggregate([stage as any])).rejects.toThrow(UnsupportedOperationError);
    }
    const grouped = await M.aggregate([{ $group: { _id: '$status', n: { $sum: 1 } } }]);
    expect(grouped).toEqual([{ _id: 'a', n: 2 }]);
    expect(await driver(M).countDocuments()).toBe(2);
  });
});

test('wrong key still fails loudly after these changes', () => {
  const ring = new KeyRing({ keys: KEYS });
  const other = new KeyRing({ keys: [{ id: 'k1', key: KEY_2 }] });
  expect(() => other.decrypt(ring.encrypt('x', 'p'), false, 'p')).toThrow(DecryptionError);
});

describe('core flows (found by review)', () => {
  const build = (definition: Record<string, any>, options: Record<string, any>) => {
    const schema = new Schema(definition);
    schema.plugin(mongooseEncryptionDecryption as any, { keys: KEYS, ...options });
    return mongoose.model(name(), schema) as any;
  };

  test('reencryptAll does not give a document that changed meanwhile the hash of its old value', async () => {
    const M = build(
      { email: String },
      { fields: ['email'], searchable: ['email'], searchKey: SEARCH_KEY },
    );
    const doc = await M.create({ email: 'a@x' });
    await driver(M).updateOne({ _id: doc._id }, { $unset: { email__bidx: '' } });
    const proto = (mongoose.mongo as any).Collection.prototype;
    const original = proto.updateOne;
    const spy = vi.spyOn(proto, 'updateOne').mockImplementationOnce(async function (
      this: any,
      ...args: any[]
    ) {
      // The application changes the document between the read and the write.
      await original.call(this, { _id: doc._id }, { $set: M.encryptFields({ email: 'b@x' }) });
      return original.apply(this, args);
    });
    try {
      expect(await M.reencryptAll()).toMatchObject({ scanned: 1, updated: 0, skipped: 1 });
    } finally {
      spy.mockRestore();
    }
    expect(await M.countDocuments({ email: 'b@x' })).toBe(1);
    expect(await M.countDocuments({ email: 'a@x' })).toBe(0);
  });

  test('reencryptAll returns lastId (documents in _id order) and validates batchSize', async () => {
    const M = build({ email: String }, { fields: ['email'] });
    const docs = await M.create([{ email: '1' }, { email: '2' }, { email: '3' }]);
    const last = docs
      .map((d: any) => String(d._id))
      .sort()
      .pop();
    const first = await M.reencryptAll();
    expect(String(first.lastId)).toBe(last);
    expect(await M.reencryptAll({ filter: { _id: { $gt: first.lastId } } })).toMatchObject({
      scanned: 0,
    });
    await expect(M.reencryptAll({ batchSize: 0 })).rejects.toThrow(EncryptionConfigError);
    await expect(M.reencryptAll({ batchSize: 1.5 })).rejects.toThrow(/positive integer/);
  });

  test('arrayFilters on encrypted fields are refused instead of updating nothing', async () => {
    const M = build(
      { tags: [String], contacts: [{ phone: String, label: String }] },
      { fields: ['tags', 'contacts.phone'] },
    );
    const doc = await M.create({ tags: ['x'], contacts: [{ phone: '111', label: 'home' }] });
    await expect(
      M.updateOne(
        { _id: doc._id },
        { $set: { 'contacts.$[c].label': 'X' } },
        { arrayFilters: [{ 'c.phone': '111' }] },
      ),
    ).rejects.toThrow(/arrayFilters cannot test the encrypted field "contacts.phone"/);
    await expect(
      M.updateOne({ _id: doc._id }, { $set: { 'tags.$[t]': 'z' } }, { arrayFilters: [{ t: 'x' }] }),
    ).rejects.toThrow(UnsupportedOperationError);
    await expect(
      M.bulkWrite([
        {
          updateOne: {
            filter: { _id: doc._id },
            update: { $set: { 'contacts.$[c].label': 'Y' } },
            arrayFilters: [{ 'c.phone': '111' }],
          },
        },
      ]),
    ).rejects.toThrow(UnsupportedOperationError);
    // A filter on a readable field still works.
    await M.updateOne(
      { _id: doc._id },
      { $set: { 'contacts.$[c].phone': '222' } },
      { arrayFilters: [{ 'c.label': 'home' }] },
    );
    expect(((await M.findById(doc._id).lean()) as any).contacts[0].phone).toBe('222');
  });

  test('$push with $sort on encrypted values is refused', async () => {
    const M = build(
      { tags: [String], contacts: [{ phone: String, label: String }] },
      { fields: ['tags', 'contacts.phone'] },
    );
    const doc = await M.create({ tags: ['y'] });
    await expect(
      M.updateOne({ _id: doc._id }, { $push: { tags: { $each: ['a'], $sort: 1 } } }),
    ).rejects.toThrow(/\$push cannot \$sort/);
    await expect(
      M.updateOne(
        { _id: doc._id },
        { $push: { contacts: { $each: [{ phone: '1' }], $sort: { phone: 1 } } } },
      ),
    ).rejects.toThrow(UnsupportedOperationError);
    await M.updateOne(
      { _id: doc._id },
      { $push: { contacts: { $each: [{ phone: '1', label: 'b' }], $sort: { label: 1 } } } },
    );
  });

  test('the legacy bulk API and indexes on encrypted fields are refused on Model.collection', async () => {
    const M = build({ email: String, name: String }, { fields: ['email'] });
    expect(() => M.collection.initializeUnorderedBulkOp()).toThrow(/Use bulkWrite/);
    expect(() => M.collection.initializeOrderedBulkOp()).toThrow(UnsupportedOperationError);
    await expect(M.collection.createIndex({ email: 1 })).rejects.toThrow(/searchable/);
    await expect(M.collection.createIndexes([{ key: { email: 1 } }] as any)).rejects.toThrow(
      UnsupportedOperationError,
    );
    await M.collection.createIndex({ name: 1 });
  });

  test('sorts on Model.collection are checked in every form', async () => {
    const M = build({ email: String, name: String }, { fields: ['email'] });
    await M.create({ email: 'e', name: 'n' });
    expect(() => M.collection.find({}, { sort: 'email' })).toThrow(UnsupportedOperationError);
    expect(() => M.collection.find({}).sort({ email: 1 })).toThrow(UnsupportedOperationError);
    expect(await M.collection.find({}).sort({ name: 1 }).toArray()).toHaveLength(1);
  });

  test('$expr is checked structurally; $where matches whole field names', async () => {
    const M = build({ name: String, username: String, other: String }, { fields: ['name'] });
    for (const expr of [
      { $eq: ['$$ROOT.name', '$other'] },
      { $eq: [{ $getField: 'name' }, 'a'] },
      { $eq: [{ $getField: { field: 'name' } }, 'a'] },
      { $eq: ['$name', 'a'] },
    ]) {
      await expect(M.find({ $expr: expr })).rejects.toThrow(UnsupportedOperationError);
    }
    expect(await M.find({ $expr: { $eq: ['$username', 'x'] } })).toEqual([]);
    await expect(M.find({ $where: 'this.name === "x"' })).rejects.toThrow(
      UnsupportedOperationError,
    );
  });

  test('listing a nested object explains what to list instead', () => {
    expect(() => build({ profile: { a: String, b: String } }, { fields: ['profile'] })).toThrow(
      /nested object\. List the fields inside it, for example "profile\.a"/,
    );
  });
});

describe('QA round 2: red team', () => {
  const build = (
    definition: Record<string, any>,
    options: Record<string, any>,
    schemaOptions: Record<string, any> = {},
  ) => {
    const schema = new Schema(definition, schemaOptions);
    schema.plugin(mongooseEncryptionDecryption as any, { keys: KEYS, ...options });
    return mongoose.model(name(), schema) as any;
  };
  const leaks = async (M: any, text: string) =>
    JSON.stringify(await driver(M).find().toArray()).includes(text);

  test('the older bulkWrite form { insertOne: <document> } is encrypted', async () => {
    const M = build({ name: String, ssn: String }, { fields: ['ssn'] });
    await M.collection.bulkWrite([{ insertOne: { name: 'a', ssn: 'LEGACY-1' } }] as any);
    await M.collection.bulkWrite([
      { insertOne: { document: null, name: 'b', ssn: 'LEGACY-2' } },
    ] as any);
    expect(await leaks(M, 'LEGACY')).toBe(false);
    const docs = await M.find().sort('name').lean();
    expect(docs.map((d: any) => d.ssn)).toEqual(['LEGACY-1', 'LEGACY-2']);
    expect(docs.every((d: any) => !('document' in d))).toBe(true);
  });

  test('updates and documents given as Maps are encrypted and checked', async () => {
    const M = build({ name: String, ssn: String }, { fields: ['ssn'] });
    const doc = await M.create({ name: 'a' });
    await M.collection.updateOne({ _id: doc._id }, { $set: new Map([['ssn', 'MAP-1']]) } as any);
    await M.collection.insertOne(
      new Map<string, unknown>([
        ['name', 'm'],
        ['ssn', 'MAP-2'],
      ]) as any,
    );
    expect(await leaks(M, 'MAP-')).toBe(false);
    expect(((await M.findById(doc._id).lean()) as any).ssn).toBe('MAP-1');

    const E = build({ name: String, address: { street: String } }, { encryptAllExcept: ['name'] });
    await expect(
      E.collection.insertOne(
        new Map([
          ['name', 'm'],
          ['leak', 'MAP-3'],
        ]) as any,
      ),
    ).rejects.toThrow(UnsupportedOperationError);
    await expect(
      E.collection.updateOne({}, { $set: { address: new Map([['leak', 'MAP-4']]) } } as any),
    ).rejects.toThrow(UnsupportedOperationError);
    const cipher = createFieldCipher({
      schema: new Schema({ name: String, ssn: String }),
      encryptAllExcept: ['name'],
      keys: KEYS,
    });
    expect(() => cipher.encrypt(new Map([['leak', 'MAP-5']]))).toThrow(UnsupportedOperationError);
  });

  test('encryptAllExcept: _id under an undeclared parent is not a way to store data readable', async () => {
    const E = build(
      { name: String, contacts: [{ phone: String }] },
      { encryptAllExcept: ['name'] },
    );
    const doc = await E.create({ name: 'n', contacts: [{ phone: '1' }] });
    await expect(
      E.collection.updateOne({ _id: doc._id }, { $set: { 'leak._id': { deep: 'ID-LEAK' } } }),
    ).rejects.toThrow(UnsupportedOperationError);
    expect(await leaks(E, 'ID-LEAK')).toBe(false);
    // Declared subdocument ids keep working.
    await E.updateOne({ _id: doc._id }, { $push: { contacts: { phone: '2' } } });
  });

  test('bindToDocument: a RegExp or list _id filter is refused (values would be unreadable)', async () => {
    const M = build({ _id: String, ssn: String }, { fields: ['ssn'], bindToDocument: true });
    await M.create([
      { _id: 'u1', ssn: 'A' },
      { _id: 'u2', ssn: 'B' },
    ]);
    await expect(M.updateMany({ _id: /^u/ }, { ssn: 'NEW' })).rejects.toThrow(
      UnsupportedOperationError,
    );
    await expect(
      M.collection.updateMany({ _id: ['u1', 'u2'] as any }, { $set: { ssn: 'N' } }),
    ).rejects.toThrow(UnsupportedOperationError);
    expect((await M.find().sort('_id').lean()).map((d: any) => d.ssn)).toEqual(['A', 'B']);
  });

  test('typos and wrong values in options are refused everywhere', () => {
    expect(() =>
      createFieldCipher({ fields: ['a'], keys: KEYS, bindToDocumnet: true } as any),
    ).toThrow(/Unknown option "bindToDocumnet"/);
    expect(() =>
      new Schema({ a: String }).plugin(mongooseEncryptionDecryption as any, {
        fields: ['a'],
        keys: KEYS,
        requireEncrypted: 'yes',
      }),
    ).toThrow(/requireEncrypted/);
    for (const value of [false, null, 'x']) {
      expect(() =>
        new Schema({ a: String }).plugin(mongooseEncryptionDecryption as any, {
          fields: ['a'],
          keys: KEYS,
          searchKey: SEARCH_KEY,
          searchable: { a: value },
        }),
      ).toThrow(/searchable\.a/);
    }
  });

  test('a cloned cursor keeps decryption and the sort check', async () => {
    const M = build({ email: String, name: String }, { fields: ['email'] });
    await M.create({ email: 'e@x', name: 'n' });
    const docs = await M.collection.find({}).clone().toArray();
    expect(docs[0].email).toBe('e@x');
    expect(() => M.collection.find({}).clone().sort({ email: 1 })).toThrow(
      UnsupportedOperationError,
    );
  });

  test('more grouping, sorting and index forms are refused', async () => {
    const M = build(
      { email: String, status: String, address: { street: String, city: String } },
      { fields: ['email', 'address.street'] },
    );
    await M.create({ email: 'e', status: 's', address: { street: 'x', city: 'c' } });
    for (const stage of [
      { $group: { _id: '$$ROOT.email' } },
      { $group: { _id: '$address' } },
      { $sort: { address: 1 } },
      { $setWindowFields: { partitionBy: '$email', output: { n: { $count: {} } } } },
      { $setWindowFields: { sortBy: { email: 1 }, output: { n: { $documentNumber: {} } } } },
    ]) {
      await expect(M.aggregate([stage as any])).rejects.toThrow(UnsupportedOperationError);
    }
    await expect(M.find().sort({ address: 1 })).rejects.toThrow(UnsupportedOperationError);
    await expect(
      M.find({ $expr: { $eq: [{ $getField: { field: 'email', input: '$$ROOT' } }, 'e'] } }),
    ).rejects.toThrow(UnsupportedOperationError);
    await expect(M.collection.createIndex([['email', 1]] as any)).rejects.toThrow(
      UnsupportedOperationError,
    );
    await expect(M.collection.createIndex(new Map([['email', 1]]) as any)).rejects.toThrow(
      UnsupportedOperationError,
    );
    // Readable equivalents still work.
    expect(await M.aggregate([{ $group: { _id: '$address.city' } }])).toEqual([{ _id: 'c' }]);
    expect(await M.find().sort({ 'address.city': 1 })).toHaveLength(1);
    await M.collection.createIndex([['status', 1]] as any);
  });
});

describe('QA round 2: load test', () => {
  test('reencryptAll stops at an unreadable document, or skips it with continueOnError', async () => {
    const schema = new Schema({ ssn: String });
    schema.plugin(mongooseEncryptionDecryption as any, { fields: ['ssn'], keys: KEYS });
    const M: any = mongoose.model(name(), schema);
    const [good, bad] = await M.create([{ ssn: 'GOOD' }, { ssn: 'BAD' }]);
    await driver(M).insertOne({ ssn: 'plain-to-upgrade' });
    const value: string = (await driver(M).findOne({ _id: bad._id })).ssn;
    await driver(M).updateOne({ _id: bad._id }, { $set: { ssn: `${value.slice(0, -4)}AAAA` } });
    await expect(M.reencryptAll()).rejects.toThrow(DecryptionError);
    const result = await M.reencryptAll({ continueOnError: true });
    expect(result).toMatchObject({ scanned: 3, updated: 1, failed: 1 });
    expect(result.failedIds.map(String)).toEqual([String(bad._id)]);
    expect(((await M.findById(good._id).lean()) as any).ssn).toBe('GOOD');
  });
});

describe('QA round 2: parity review', () => {
  test('a damaged value of a known key fails; text that only looks similar is plain text', () => {
    const ring = new KeyRing({ keys: KEYS });
    for (const value of ['med2.k1.AAAA', 'med2.k1.!!!!', 'med2.k1.', 'med2d.k1.AAAA']) {
      expect(() => ring.decrypt(value, false, 'p')).toThrow(/damaged/);
    }
    for (const value of ['med2.other.AAAA', 'med2.', 'med2.k1', 'med2 is a car']) {
      expect(ring.decrypt(value, false, 'p')).toBe(value);
    }
  });

  test("objects with types of the model's own BSON library are stored and read back", async () => {
    const schema = new Schema({ data: Schema.Types.Mixed });
    schema.plugin(mongooseEncryptionDecryption as any, { fields: ['data'], keys: KEYS });
    const M: any = mongoose.model(name(), schema);
    const id = new mongoose.Types.ObjectId();
    const doc = await M.create({ data: { id, when: new Date(1) } });
    const back: any = await M.findById(doc._id).lean();
    expect(back.data.id).toBeInstanceOf(mongoose.Types.ObjectId);
    expect(String(back.data.id)).toBe(String(id));
  });
});
