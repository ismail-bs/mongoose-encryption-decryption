import mongoose, { Schema } from 'mongoose';
import {
  EncryptionConfigError,
  EncryptionStatics,
  mongooseEncryptionDecryption,
  UnsupportedOperationError,
} from '../src';
import {
  connect,
  disconnect,
  ENVELOPE,
  KEY_1,
  KEY_2,
  mongooseMajor,
  SEARCH_KEY,
  driver,
  stored,
} from './database';

// Cases found by reviewing the plugin: less common ways of writing and
// reading, each of which once stored or returned the wrong thing.

type AnyModel = mongoose.Model<any> & EncryptionStatics;

let counter = 0;
const name = () => `Hard${++counter}`;
const KEYS = [{ id: 'k1', key: KEY_1 }];
const PIPELINE_OPTIONS: any = mongooseMajor >= 9 ? { updatePipeline: true } : {};

function createModel(
  definition: Record<string, any>,
  options: Record<string, any>,
  schemaOptions: Record<string, any> = {},
): AnyModel {
  const schema = new Schema(definition, schemaOptions);
  schema.plugin(mongooseEncryptionDecryption as any, options);
  return mongoose.model(name(), schema) as unknown as AnyModel;
}

/** Fails if any stored document of the model contains one of the texts. */
async function expectNotStored(model: any, ...texts: string[]): Promise<void> {
  const all = JSON.stringify(await driver(model).find().toArray());
  for (const text of texts) {
    expect(all).not.toContain(text);
  }
}

class Dto {
  [key: string]: any;
  constructor(values: Record<string, any>) {
    Object.assign(this, values);
  }
}

beforeAll(connect);
afterAll(disconnect);

describe('schema defaults', () => {
  const build = () =>
    createModel(
      {
        name: String,
        status: { type: String, default: 'PLAIN-DEFAULT' },
        tags: { type: [String], default: () => ['PLAIN-TAG'] },
        profile: { level: { type: String, default: 'PLAIN-LEVEL' } },
        contacts: [new Schema({ label: String, phone: { type: String, default: 'PLAIN-PHONE' } })],
      },
      {
        fields: ['status', 'tags', 'profile.level', 'contacts.phone'],
        keys: KEYS,
        searchKey: SEARCH_KEY,
        searchable: ['status'],
      },
    );
  const PLAIN = ['PLAIN-DEFAULT', 'PLAIN-TAG', 'PLAIN-LEVEL', 'PLAIN-PHONE'];

  test('are encrypted in every way of inserting', async () => {
    const M = build();
    await M.create({ name: 'create', contacts: [{ label: 'a' }] });
    await M.insertMany([{ name: 'insertMany', contacts: [{ label: 'a' }] }]);
    await M.bulkWrite([{ insertOne: { document: { name: 'bulk', contacts: [{ label: 'a' }] } } }]);
    await M.updateOne({ name: 'upsert' }, { $set: { name: 'upsert' } }, { upsert: true });
    await M.findOneAndUpdate({ name: 'fau' }, { $set: { name: 'fau' } }, { upsert: true });
    await M.bulkWrite([
      {
        updateOne: {
          filter: { name: 'bulk-upsert' },
          update: { $set: { name: 'bulk-upsert' } },
          upsert: true,
        },
      },
    ]);
    const replaced = await M.create({ name: 'to-replace', status: 'x' });
    await M.replaceOne({ _id: replaced._id }, { name: 'replaced', contacts: [{ label: 'r' }] });

    await expectNotStored(M, ...PLAIN);
    const all: any[] = await M.find().sort('name').lean();
    expect(all).toHaveLength(7);
    for (const doc of all) {
      expect(doc.status).toBe('PLAIN-DEFAULT');
      expect(doc.tags).toEqual(['PLAIN-TAG']);
      expect(doc.profile.level).toBe('PLAIN-LEVEL');
      for (const contact of doc.contacts) {
        expect(contact.phone).toBe('PLAIN-PHONE');
      }
    }
    // The default of a searchable field can be searched for.
    expect(await M.countDocuments({ status: 'PLAIN-DEFAULT' })).toBe(7);
  });

  test('are encrypted in subdocuments added by an update', async () => {
    const M = build();
    const doc = await M.create({ name: 'u' });
    await M.updateOne({ _id: doc._id }, { $push: { contacts: { label: 'pushed' } } });
    await M.updateOne(
      { _id: doc._id },
      { $push: { contacts: { $each: [{ label: 'e1' }, { label: 'e2' }] } } },
    );
    await M.updateOne({ _id: doc._id }, { $addToSet: { contacts: { label: 'set' } } });
    await expectNotStored(M, ...PLAIN);
    let again: any = await M.findById(doc._id).lean();
    expect(again.contacts.map((c: any) => [c.label, c.phone])).toEqual([
      ['pushed', 'PLAIN-PHONE'],
      ['e1', 'PLAIN-PHONE'],
      ['e2', 'PLAIN-PHONE'],
      ['set', 'PLAIN-PHONE'],
    ]);

    await M.updateOne({ _id: doc._id }, { $set: { contacts: [{ label: 'whole' }] } });
    await M.updateOne({ _id: doc._id }, { $set: { 'contacts.0': { label: 'element' } } });
    await expectNotStored(M, ...PLAIN);
    again = await M.findById(doc._id).lean();
    expect(again.contacts.map((c: any) => [c.label, c.phone])).toEqual([
      ['element', 'PLAIN-PHONE'],
    ]);
  });

  test('are encrypted when a document that lacks the field is saved', async () => {
    const M = build();
    const _id = new mongoose.Types.ObjectId();
    await driver(M).insertOne({ _id, name: 'old' });
    const doc = await M.findById(_id);
    expect(doc.status).toBe('PLAIN-DEFAULT');
    doc.name = 'changed';
    await doc.save();
    await expectNotStored(M, ...PLAIN);
    expect(doc.status).toBe('PLAIN-DEFAULT');
    expect([...doc.tags]).toEqual(['PLAIN-TAG']);
    const again: any = await M.findById(_id).lean();
    expect(again.status).toBe('PLAIN-DEFAULT');
    expect(await M.countDocuments({ status: 'PLAIN-DEFAULT' })).toBe(1);
  });

  test('are left out when the upsert says so', async () => {
    const M = build();
    await M.updateOne(
      { name: 'no-defaults' },
      { $set: { name: 'no-defaults' } },
      { upsert: true, setDefaultsOnInsert: false },
    );
    const raw: any = await driver(M).findOne({ name: 'no-defaults' });
    expect(raw.status).toBeUndefined();
    await expectNotStored(M, ...PLAIN);
  });
});

describe('unusual inputs', () => {
  const build = () =>
    createModel(
      {
        name: String,
        email: String,
        address: { street: String, city: String },
        contacts: [new Schema({ label: String, phone: String })],
      },
      { fields: ['email', 'address.street', 'contacts.phone'], keys: KEYS },
    );

  test('class instances instead of plain objects', async () => {
    const M = build();
    const doc = await M.create({ name: 'dto' });
    await M.updateOne({ _id: doc._id }, { $set: new Dto({ email: 'PLAIN-1@x' }) } as any);
    await M.updateOne(
      { _id: doc._id },
      new Dto({ $set: { 'address.street': 'PLAIN-2 street' } }) as any,
    );
    await M.updateOne({ _id: doc._id }, {
      $push: { contacts: new Dto({ phone: 'PLAIN-3' }) },
    } as any);
    await M.updateOne({ _id: doc._id }, {
      $set: { address: new Dto({ street: 'PLAIN-4 street', city: 'c' }) },
    } as any);
    await M.insertMany([new Dto({ name: 'im', email: 'PLAIN-5@x' })]);
    await M.insertMany([{ name: 'nested', address: new Dto({ street: 'PLAIN-6 street' }) }]);
    await M.bulkWrite([
      { insertOne: { document: new Dto({ name: 'bw', email: 'PLAIN-7@x' }) } },
    ] as any);
    await M.replaceOne({ name: 'im' }, new Dto({ name: 'im', email: 'PLAIN-8@x' }) as any);
    await M.create(new Dto({ name: 'created', email: 'PLAIN-9@x' }));

    await expectNotStored(M, 'PLAIN-');
    const first: any = await M.findById(doc._id).lean();
    expect(first.email).toBe('PLAIN-1@x');
    expect(first.address).toEqual({ street: 'PLAIN-4 street', city: 'c' });
    expect(first.contacts[0].phone).toBe('PLAIN-3');
    expect(((await M.findOne({ name: 'im' }).lean()) as any).email).toBe('PLAIN-8@x');
    expect(((await M.findOne({ name: 'bw' }).lean()) as any).email).toBe('PLAIN-7@x');
  });

  test('dotted keys and aliases in whole documents', async () => {
    const M = build();
    await M.create({ name: 'c', 'address.street': 'PLAIN create' });
    await M.insertMany([{ name: 'im', 'address.street': 'PLAIN insertMany' }]);
    await M.bulkWrite([
      { insertOne: { document: { name: 'bw', 'address.street': 'PLAIN bulk' } } },
    ]);
    const target = await M.create({ name: 'target' });
    await M.replaceOne({ _id: target._id }, { name: 'rep', 'address.street': 'PLAIN replace' });
    await expectNotStored(M, 'PLAIN');
    const streets = ((await M.find().sort('name').lean()) as any[]).map((d) => d.address.street);
    expect(streets).toEqual(['PLAIN bulk', 'PLAIN create', 'PLAIN insertMany', 'PLAIN replace']);

    const Aliased = createModel(
      { name: String, e: { type: String, alias: 'email' } },
      { fields: ['e'], keys: KEYS },
    );
    await Aliased.insertMany([{ name: 'im', email: 'PLAIN alias 1' }]);
    await Aliased.bulkWrite([{ insertOne: { document: { name: 'bw', email: 'PLAIN alias 2' } } }]);
    await Aliased.create({ name: 'c', email: 'PLAIN alias 3' });
    await expectNotStored(Aliased, 'PLAIN');
    expect(((await Aliased.find().sort('name').lean()) as any[]).map((d) => d.e)).toEqual([
      'PLAIN alias 2',
      'PLAIN alias 3',
      'PLAIN alias 1',
    ]);
  });

  test('setters of other fields run once', async () => {
    const M = createModel(
      {
        name: { type: String, set: (value: string) => `x-${value}` },
        secret: String,
        items: [
          new Schema({
            label: { type: String, set: (value: string) => `y-${value}` },
            code: String,
          }),
        ],
      },
      { fields: ['secret', 'items.code'], keys: KEYS },
    );
    await M.insertMany([{ name: 'a', secret: 's', items: [{ label: 'l', code: 'c' }] }]);
    await M.bulkWrite([
      { insertOne: { document: { name: 'b', secret: 's', items: [{ label: 'l', code: 'c' }] } } },
    ]);
    const created = await M.create({ name: 'c', secret: 's' });
    await M.updateOne({ _id: created._id }, { $push: { items: { label: 'l', code: 'c' } } });
    const all: any[] = await M.find().sort('name').lean();
    expect(all.map((d) => d.name)).toEqual(['x-a', 'x-b', 'x-c']);
    for (const doc of all) {
      expect(doc.items.map((item: any) => [item.label, item.code])).toEqual([['y-l', 'c']]);
    }
  });

  test('a document given to bulkWrite keeps fields that a toObject transform removes', async () => {
    const M = createModel(
      { name: String, email: String },
      { fields: ['email'], keys: KEYS },
      {
        toObject: {
          transform: (_doc: any, ret: any) => {
            delete ret.email;
            return ret;
          },
        },
      },
    );
    const doc = new M({ name: 'bw', email: 'kept@x' });
    await M.bulkWrite([{ insertOne: { document: doc } }]);
    expect(doc.email).toBe('kept@x');
    const raw = await stored(M, doc._id);
    expect(raw.email).toMatch(ENVELOPE);
    expect(((await M.findById(doc._id).lean()) as any).email).toBe('kept@x');
  });

  test('undefined in an update writes nothing', async () => {
    const M = createModel(
      { name: String, email: String },
      { fields: ['email'], keys: KEYS, searchKey: SEARCH_KEY, searchable: ['email'] },
    );
    const doc = await M.create({ name: 'a', email: 'keep@x' });
    await M.updateOne({ _id: doc._id }, { $set: { email: undefined, name: 'b' } });
    const raw = await stored(M, doc._id);
    expect(raw.name).toBe('b');
    expect(raw.email).toMatch(ENVELOPE);
    expect(await M.countDocuments({ email: 'keep@x' })).toBe(1);
  });
});

describe('several uses of the plugin', () => {
  test('two plugins on one schema', async () => {
    const schema = new Schema({ a: String, b: String, c: String });
    schema.plugin(mongooseEncryptionDecryption as any, { fields: ['a'], keys: KEYS });
    schema.plugin(mongooseEncryptionDecryption as any, {
      fields: ['b'],
      keys: [{ id: 'k2', key: KEY_2 }],
    });
    const M: any = mongoose.model(name(), schema);

    const created = await M.create({ a: 'SECRETA-create', b: 'SECRETB-create', c: 'c' });
    await M.insertMany([{ a: 'SECRETA-insert', b: 'SECRETB-insert' }]);
    await M.bulkWrite([
      { insertOne: { document: { a: 'SECRETA-bulk', b: 'SECRETB-bulk' } } },
      {
        updateOne: {
          filter: { _id: created._id },
          update: { $set: { a: 'SECRETA-updated', b: 'SECRETB-updated' } },
        },
      },
    ]);
    await M.updateOne(
      { a: null },
      { $set: { a: 'SECRETA-upsert', b: 'SECRETB-upsert' } },
      { upsert: true },
    );

    await expectNotStored(M, 'SECRETA', 'SECRETB');
    const raw = await stored(M, created._id);
    expect(raw.a.startsWith('med2.k1.')).toBe(true);
    expect(raw.b.startsWith('med2.k2.')).toBe(true);
    const all: any[] = await M.find().lean();
    expect(all.map((d) => `${d.a}|${d.b}`).sort()).toEqual([
      'SECRETA-bulk|SECRETB-bulk',
      'SECRETA-insert|SECRETB-insert',
      'SECRETA-updated|SECRETB-updated',
      'SECRETA-upsert|SECRETB-upsert',
    ]);
    const doc = await M.findById(created._id);
    doc.a = 'SECRETA-saved';
    doc.b = 'SECRETB-saved';
    await doc.save();
    expect(doc.a).toBe('SECRETA-saved');
    expect(doc.isModified()).toBe(false);
    await expectNotStored(M, 'SECRETA', 'SECRETB');
  });

  test('a discriminator of an encrypted model', async () => {
    const Base = createModel(
      { name: String, email: String },
      { fields: ['email'], keys: KEYS },
      { discriminatorKey: 'kind' },
    );
    const Child: any = Base.discriminator(name(), new Schema({ extra: String }));

    await Child.bulkWrite([{ insertOne: { document: { name: 'bw', email: 'PLAIN-1' } } }]);
    const created = await Child.create({ name: 'c', email: 'PLAIN-2' });
    await Child.bulkWrite([
      { updateOne: { filter: { _id: created._id }, update: { $set: { email: 'PLAIN-3' } } } },
    ]);
    await Child.insertMany([{ name: 'im', email: 'PLAIN-4' }]);
    await Child.bulkSave([new Child({ name: 'bs', email: 'PLAIN-5' })]);
    await expectNotStored(Base, 'PLAIN-');
    expect(((await Child.find().sort('name').lean()) as any[]).map((d) => d.email)).toEqual([
      'PLAIN-5',
      'PLAIN-1',
      'PLAIN-3',
      'PLAIN-4',
    ]);
  });

  test('a discriminator with fields of its own', async () => {
    const Base = createModel(
      { name: String, email: String },
      { fields: ['email'], keys: KEYS },
      { discriminatorKey: 'kind' },
    );
    const childSchema = new Schema({ secret: String });
    childSchema.plugin(mongooseEncryptionDecryption as any, { fields: ['secret'], keys: KEYS });
    const kind = name();
    const Child: any = Base.discriminator(kind, childSchema);

    await Child.bulkWrite([
      { insertOne: { document: { name: 'bw', email: 'PLAIN-E1', secret: 'PLAIN-S1' } } },
    ]);
    const [viaBase] = await Base.insertMany([
      { kind, name: 'base-im', email: 'PLAIN-E2', secret: 'PLAIN-S2' },
    ]);
    await Base.bulkWrite([
      { insertOne: { document: { kind, name: 'base-bw', email: 'PLAIN-E3', secret: 'PLAIN-S3' } } },
    ] as any);
    const created = await Child.create({ name: 'c', email: 'PLAIN-E4', secret: 'PLAIN-S4' });
    await Base.updateOne(
      { _id: created._id, kind },
      { $set: { secret: 'PLAIN-S5', email: 'PLAIN-E5' } },
    );
    await Child.updateOne({ _id: viaBase._id }, { $set: { secret: 'PLAIN-S6' } });

    await expectNotStored(Base, 'PLAIN-');
    expect((viaBase as any).secret).toBe('PLAIN-S2');
    const viaChild: any[] = await Child.find().sort('name').lean();
    expect(viaChild.map((d) => `${d.email}|${d.secret}`)).toEqual([
      'PLAIN-E3|PLAIN-S3',
      'PLAIN-E2|PLAIN-S6',
      'PLAIN-E1|PLAIN-S1',
      'PLAIN-E5|PLAIN-S5',
    ]);
    const lean: any[] = await Base.find().sort('name').lean();
    expect(lean.map((d) => d.secret)).toEqual(['PLAIN-S3', 'PLAIN-S6', 'PLAIN-S1', 'PLAIN-S5']);
    const docs = await Base.find().sort('name');
    expect(docs.map((d: any) => d.secret)).toEqual([
      'PLAIN-S3',
      'PLAIN-S6',
      'PLAIN-S1',
      'PLAIN-S5',
    ]);

    const loaded = await Child.findById(created._id);
    loaded.secret = 'PLAIN-S7';
    await loaded.save();
    expect(loaded.secret).toBe('PLAIN-S7');
    expect(loaded.isModified()).toBe(false);
    await expectNotStored(Base, 'PLAIN-');
  });
});

describe('validation', () => {
  const build = () =>
    createModel(
      {
        name: { type: String, required: true },
        email: { type: String, maxlength: 5 },
        code: { type: String, validate: { validator: async (value: string) => value !== 'bad' } },
      },
      { fields: ['email', 'code'], keys: KEYS },
    );

  test('documents given to insertMany, bulkWrite and bulkSave are validated', async () => {
    const M = build();
    await expect(M.insertMany([new M({ name: 'n', email: 'way too long' })])).rejects.toThrow(
      /email/,
    );
    await expect(M.bulkSave([new M({ name: 'n', email: 'way too long' })])).rejects.toThrow(
      /email/,
    );
    await expect(
      M.bulkWrite([{ insertOne: { document: new M({ name: 'n', email: 'way too long' }) } }]),
    ).rejects.toThrow(/email/);
    await expect(
      M.bulkWrite([{ insertOne: { document: { name: 'n', email: 'way too long' } } }]),
    ).rejects.toThrow(/email/);
    expect(await M.countDocuments()).toBe(0);
  });

  test('validators that return a promise see the plain value', async () => {
    const M = build();
    await expect(M.create({ name: 'n', code: 'bad' })).rejects.toThrow(/code/);
    await expect(M.insertMany([{ name: 'n', code: 'bad' }])).rejects.toThrow(/code/);
    const doc = await M.create({ name: 'n', code: 'good' });
    await expect(
      M.updateOne({ _id: doc._id }, { $set: { code: 'bad' } }, { runValidators: true }),
    ).rejects.toThrow(/code/);
    await M.updateOne({ _id: doc._id }, { $set: { code: 'fine' } }, { runValidators: true });
    expect((await M.findById(doc._id)).code).toBe('fine');
    expect(await M.countDocuments()).toBe(1);
  });

  test('errors are validation errors, and name the field', async () => {
    const M = build();
    const doc = await M.create({ name: 'n' });
    const error: any = await M.updateOne(
      { _id: doc._id },
      { $set: { email: 'way too long' } },
      { runValidators: true },
    ).catch((caught) => caught);
    expect(error.name).toBe('ValidationError');
    expect(Object.keys(error.errors)).toEqual(['email']);

    const inserted: any = await M.insertMany([{ email: 'way too long' }]).catch((caught) => caught);
    expect(inserted.name).toBe('ValidationError');
  });

  test('an unordered insertMany stores the valid documents', async () => {
    const M = build();
    const result = await M.insertMany(
      [
        { name: 'ok-1', email: 'ok' },
        { name: 'bad', email: 'way too long' },
        { name: 'ok-2', email: 'fine' },
      ],
      { ordered: false },
    );
    expect(result.map((doc: any) => doc.name)).toEqual(['ok-1', 'ok-2']);
    expect(((await M.find().sort('name').lean()) as any[]).map((d) => d.email)).toEqual([
      'ok',
      'fine',
    ]);
    await expectNotStored(M, 'way too long');
  });
});

describe('searchable fields, less common cases', () => {
  test('must be declared in the schema', () => {
    // Mongoose drops unknown fields from a query, which would then match
    // every document.
    const schema = new Schema({ name: String }, { strict: false });
    expect(() =>
      schema.plugin(mongooseEncryptionDecryption as any, {
        fields: ['ssn'],
        keys: KEYS,
        searchKey: SEARCH_KEY,
        searchable: ['ssn'],
      }),
    ).toThrow(EncryptionConfigError);
  });

  const build = () =>
    createModel(
      {
        name: String,
        email: String,
        code: { type: String, set: (value: string) => `x-${value}` },
        address: new Schema({ street: String, city: String }),
      },
      {
        fields: ['email', 'code', 'address.street'],
        keys: KEYS,
        searchKey: SEARCH_KEY,
        searchable: ['email', 'code', 'address.street'],
      },
    );

  test('a setter that changes the value each time', async () => {
    const M = build();
    const doc = await M.create({ name: 's', code: 'a' });
    expect(doc.code).toBe('x-a');
    expect(await M.countDocuments({ code: 'a' })).toBe(1);
    await M.updateOne({ _id: doc._id }, { $set: { code: 'b' } });
    expect(await M.countDocuments({ code: 'b' })).toBe(1);
    expect(await M.countDocuments({ code: 'a' })).toBe(0);
    await M.insertMany([{ name: 'im', code: 'c' }]);
    expect(await M.countDocuments({ code: 'c' })).toBe(1);
  });

  test('update pipelines', async () => {
    const M = build();
    const doc = await M.create({ name: 'p', email: 'old@x' });
    await expect(
      M.updateOne({ _id: doc._id }, [{ $unset: ['email'] }] as any, PIPELINE_OPTIONS),
    ).rejects.toThrow(UnsupportedOperationError);
    await expect(
      M.updateOne({ _id: doc._id }, [{ $unset: 'address' }] as any, PIPELINE_OPTIONS),
    ).rejects.toThrow(UnsupportedOperationError);
    await expect(
      M.updateOne({ email: 'pipe@x' }, [{ $set: { name: 'pipe' } }] as any, {
        upsert: true,
        ...PIPELINE_OPTIONS,
      }),
    ).rejects.toThrow(UnsupportedOperationError);
    expect(await M.countDocuments({ email: 'old@x' })).toBe(1);
    expect(await M.countDocuments()).toBe(1);
  });

  test('an upsert with the value inside $and', async () => {
    const M = build();
    await M.bulkWrite([
      {
        updateOne: {
          filter: { $and: [{ email: 'and@x' }] },
          update: { $set: { name: 'and' } },
          upsert: true,
        },
      },
    ]);
    const found: any = await M.findOne({ email: 'and@x' }).lean();
    expect(found.name).toBe('and');
    expect(found.email).toBe('and@x');
  });

  test('removing a subdocument that holds a searchable field', async () => {
    const M = build();
    const doc = await M.create({ name: 'sub', address: { street: 'Main', city: 'c' } });
    expect(await M.countDocuments({ 'address.street': 'Main' })).toBe(1);
    const loaded = await M.findById(doc._id);
    loaded.address = undefined;
    await loaded.save();
    expect((await stored(M, doc._id)).address).toBeUndefined();
    expect(await M.countDocuments({ 'address.street': 'Main' })).toBe(0);

    loaded.address = { street: 'Back', city: 'c' };
    await loaded.save();
    expect(await M.countDocuments({ 'address.street': 'Back' })).toBe(1);
    loaded.address.street = undefined;
    await loaded.save();
    expect(await M.countDocuments({ 'address.street': 'Back' })).toBe(0);
  });

  test('sorting by an encrypted field is refused', async () => {
    const M = build();
    await expect(M.find().sort({ email: 1 })).rejects.toThrow(UnsupportedOperationError);
    await expect(M.find().sort('-address.street')).rejects.toThrow(UnsupportedOperationError);
    await expect(M.findOne().sort({ name: 1 })).resolves.toBeNull();
  });
});

describe('reading, less common cases', () => {
  test('distinct on a parent path, and repeated values', async () => {
    const M = createModel(
      { email: String, address: { street: String, city: String } },
      { fields: ['email', 'address.street'], keys: KEYS },
    );
    await M.create([
      { email: 'same@x', address: { street: 's1', city: 'c' } },
      { email: 'same@x', address: { street: 's2', city: 'c' } },
      { email: 'other@x' },
    ]);
    expect((await M.distinct('email')).sort()).toEqual(['other@x', 'same@x']);
    const addresses: any[] = await M.distinct('address');
    expect(addresses.map((address) => address.street).sort()).toEqual(['s1', 's2']);
  });

  test('pushing at a position leaves the document unmodified', async () => {
    const M = createModel({ tags: [String] }, { fields: ['tags'], keys: KEYS });
    const doc = await M.create({ tags: ['b'] });
    doc.tags.push({ $each: ['a'], $position: 0 } as any);
    await doc.save();
    expect(doc.modifiedPaths()).toEqual([]);
    expect([...doc.tags]).toEqual(['a', 'b']);
    const raw = await stored(M, doc._id);
    expect(raw.tags.every((tag: string) => ENVELOPE.test(tag))).toBe(true);
    expect(((await M.findById(doc._id).lean()) as any).tags).toEqual(['a', 'b']);
  });

  test('Mixed values keep the types inside them', async () => {
    const M = createModel({ data: Schema.Types.Mixed }, { fields: ['data'], keys: KEYS });
    const id = new mongoose.Types.ObjectId();
    const when = new Date('2026-02-03T04:05:06.007Z');
    const doc = await M.create({ data: { id, when, list: [id] } });
    const again = await M.findById(doc._id);
    expect(again.data.id).toBeInstanceOf(mongoose.Types.ObjectId);
    expect(String(again.data.id)).toBe(String(id));
    expect(again.data.when).toEqual(when);
    expect(again.data.list[0]).toBeInstanceOf(mongoose.Types.ObjectId);

    const top = await M.create({ data: id });
    expect((await M.findById(top._id)).data).toBeInstanceOf(mongoose.Types.ObjectId);
  });
});
