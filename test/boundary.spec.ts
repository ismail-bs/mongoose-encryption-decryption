import mongoose, { Schema } from 'mongoose';
import {
  DecryptionError,
  EncryptionStatics,
  mongooseEncryptionDecryption,
  UnsupportedOperationError,
} from '../src';
import { connect, disconnect, driver, ENVELOPE, KEY_1, SEARCH_KEY, stored, URI } from './database';

// The plugin encrypts where Mongoose hands data to the MongoDB driver, after
// Mongoose has done all of its own work. These tests check what follows from
// that: user hooks, validators, setters and defaults behave exactly as they
// do without the plugin, and nothing they do can leave a value unencrypted.

type AnyModel = mongoose.Model<any> & EncryptionStatics;

let counter = 0;
const name = () => `Bound${++counter}`;
const KEYS = [{ id: 'k1', key: KEY_1 }];

function plug(schema: Schema, options: Record<string, any>): Schema {
  schema.plugin(mongooseEncryptionDecryption as any, { keys: KEYS, ...options });
  return schema;
}

function modelOf(schema: Schema): AnyModel {
  return mongoose.model(name(), schema) as unknown as AnyModel;
}

async function expectNotStored(model: any, ...texts: string[]): Promise<void> {
  const all = JSON.stringify(await driver(model).find().toArray());
  for (const text of texts) {
    expect(all).not.toContain(text);
  }
}

beforeAll(connect);
afterAll(disconnect);

describe('hooks of the application', () => {
  test('values written by hooks that run after the plugin are encrypted', async () => {
    const schema = plug(new Schema({ name: String, token: String }), { fields: ['token'] });
    schema.pre('save', function (this: any) {
      if (!this.token) {
        this.token = 'SECRET-save';
      }
    });
    schema.pre('updateOne', function (this: any) {
      this.set({ token: 'SECRET-update' });
    });
    schema.pre('findOneAndUpdate', function (this: any) {
      this.getUpdate().$set.token = 'SECRET-findOneAndUpdate';
    });
    const M = modelOf(schema);

    const doc = await M.create({ name: 'a' });
    expect(doc.token).toBe('SECRET-save');
    await expectNotStored(M, 'SECRET');
    await M.updateOne({ _id: doc._id }, { $set: { name: 'b' } });
    await expectNotStored(M, 'SECRET');
    expect((await M.findById(doc._id)).token).toBe('SECRET-update');
    await M.findOneAndUpdate({ _id: doc._id }, { $set: { name: 'c' } });
    await expectNotStored(M, 'SECRET');
    expect((await M.findById(doc._id)).token).toBe('SECRET-findOneAndUpdate');
  });

  test('validate and insertMany hooks write plain values that are encrypted', async () => {
    // The same schema with and without the plugin must store the same data.
    const make = (withPlugin: boolean) => {
      const schema = new Schema({ first: String, last: String, full: String, token: String });
      if (withPlugin) {
        plug(schema, { fields: ['full', 'token'] });
      }
      schema.pre('validate', function (this: any) {
        this.full = `SECRET ${this.first} ${this.last}`;
      });
      schema.pre('insertMany', function (this: any, first: any, second: any) {
        const docs = typeof first === 'function' ? second : first;
        for (const doc of docs) {
          if (doc.token !== undefined) {
            // The hook gets the data as the caller gave it.
            expect(String(doc.token).startsWith('med2.')).toBe(false);
          }
          doc.token = 'SECRET-token';
        }
        if (typeof first === 'function') {
          first();
        }
      });
      return modelOf(schema);
    };
    const run = async (M: any) => {
      await M.insertMany([{ first: 'a', last: 'b', token: 'given' }]);
      await M.insertMany([new M({ first: 'c', last: 'd' })]);
      await M.bulkWrite([{ insertOne: { document: { first: 'e', last: 'f' } } }]);
      await M.bulkSave([new M({ first: 'g', last: 'h' })]);
      await M.create({ first: 'i', last: 'j' });
      const all: any[] = await M.find().sort('first').lean();
      return all.map((doc) => [doc.first, doc.full, doc.token]);
    };
    const Plain = make(false);
    const Encrypted = make(true);
    const expected = await run(Plain);
    expect(await run(Encrypted)).toEqual(expected);
    expect(
      expected.filter((entry) => String(entry[1]).startsWith('SECRET')).length,
    ).toBeGreaterThanOrEqual(3);
    await expectNotStored(Encrypted, 'SECRET');
  });

  test('hooks always see plain values', async () => {
    const seen: string[] = [];
    const schema = new Schema({ name: String, email: String });
    schema.post('save', function (this: any, doc: any) {
      seen.push(`post-save-before:${doc.email}`);
    });
    schema.post('find' as any, function (this: any, docs: any[]) {
      seen.push(`post-find-before:${docs[0]?.email}`);
    });
    plug(schema, { fields: ['email'] });
    schema.pre('save', function (this: any) {
      seen.push(`pre-save:${this.email}`);
    });
    schema.post('save', function (this: any, doc: any) {
      seen.push(`post-save:${doc.email}`);
    });
    schema.post('init', function (this: any) {
      seen.push(`post-init:${this.email}`);
    });
    schema.post('find' as any, function (this: any, docs: any[]) {
      seen.push(`post-find:${docs[0]?.email}`);
    });
    const M = modelOf(schema);

    await M.create({ name: 'a', email: 'plain@x' });
    await M.find();
    await M.find().lean();
    expect(seen.length).toBeGreaterThanOrEqual(8);
    for (const entry of seen) {
      expect(entry.endsWith(':plain@x')).toBe(true);
    }
  });

  test('a document shows plain values while it is being saved', async () => {
    const M = modelOf(
      plug(new Schema({ email: String, tags: [String] }), { fields: ['email', 'tags'] }),
    );
    const doc = new M({ email: 'inflight@x', tags: ['t'] });
    const saving = doc.save();
    for (let turn = 0; turn < 5; turn++) {
      await new Promise((resolve) => setImmediate(resolve));
      expect(doc.email).toBe('inflight@x');
      expect(JSON.stringify(doc)).not.toContain('med2.');
    }
    await saving;
    expect(doc.email).toBe('inflight@x');
    expect(doc.isModified()).toBe(false);
    expect((await stored(M, doc._id)).email).toMatch(ENVELOPE);
  });
});

describe('the same as Mongoose without the plugin', () => {
  // Builds the same schema twice, with and without the plugin, and counts
  // how often the code of the application runs.
  function pair(fields: string[]) {
    const make = (withPlugin: boolean) => {
      const counts = {
        defaults: 0,
        setters: 0,
        validators: 0,
        validateHooks: 0,
        saveHooks: 0,
        n: 0,
      };
      const child = new Schema({ label: String, phone: { type: String, default: 'none' } });
      const schema = new Schema({
        name: {
          type: String,
          set: (value: string) => {
            counts.setters++;
            return value;
          },
        },
        serial: {
          type: Number,
          default: () => {
            counts.defaults++;
            return ++counts.n;
          },
        },
        email: {
          type: String,
          validate: {
            validator: async () => {
              counts.validators++;
              return true;
            },
          },
        },
        contacts: [child],
      });
      schema.pre('validate', function () {
        counts.validateHooks++;
      });
      schema.pre('save', function () {
        counts.saveHooks++;
      });
      if (withPlugin) {
        plug(schema, { fields });
      }
      return { M: modelOf(schema), counts };
    };
    return { plain: make(false), encrypted: make(true) };
  }

  const operations: Array<[string, (M: any) => Promise<unknown>]> = [
    ['create', (M) => M.create({ name: 'n', email: 'e', contacts: [{ label: 'l' }] })],
    ['insertMany', (M) => M.insertMany([{ name: 'n', email: 'e', contacts: [{ label: 'l' }] }])],
    ['insertMany with a document', (M) => M.insertMany([new M({ name: 'n', email: 'e' })])],
    [
      'bulkWrite insertOne',
      (M) => M.bulkWrite([{ insertOne: { document: { name: 'n', email: 'e' } } }]),
    ],
    ['bulkSave', (M) => M.bulkSave([new M({ name: 'n', email: 'e' })])],
    [
      'replaceOne',
      (M) => M.replaceOne({ name: 'nobody' }, { name: 'n', email: 'e' }, { upsert: true }),
    ],
    ['upsert', (M) => M.updateOne({ name: 'u' }, { $set: { email: 'e' } }, { upsert: true })],
    [
      'updateOne',
      (M) =>
        M.updateOne({ name: 'n' }, { $set: { email: 'e2' }, $push: { contacts: { label: 'p' } } }),
    ],
    [
      'updateOne with runValidators',
      (M) => M.updateOne({ name: 'n' }, { $set: { email: 'e3' } }, { runValidators: true }),
    ],
  ];

  test.each(operations)(
    '%s runs setters, defaults, validators and hooks as often',
    async (_label, run) => {
      const { plain, encrypted } = pair(['email', 'contacts.phone']);
      await run(plain.M);
      await run(encrypted.M);
      expect(encrypted.counts).toEqual(plain.counts);
      const [plainDoc] = await driver(plain.M).find().toArray();
      const [encryptedDoc] = await driver(encrypted.M).find().toArray();
      expect(encryptedDoc?.serial).toEqual(plainDoc?.serial);
    },
  );

  test('validators can read other encrypted fields', async () => {
    const child = new Schema({ phone: String });
    const schema = plug(
      new Schema({
        email: String,
        confirm: {
          type: String,
          validate: function (this: any, value: string) {
            const email = typeof this.get === 'function' ? this.get('email') : this.email;
            return email === undefined || value === email;
          },
        },
        contacts: {
          type: [child],
          validate: (list: any[]) => list.every((contact) => /^\+/.test(contact.phone)),
        },
      }),
      { fields: ['email', 'confirm', 'contacts.phone'] },
    );
    const M = modelOf(schema);
    const data = () => ({ email: 'a@b', confirm: 'a@b', contacts: [{ phone: '+1' }] });

    await M.create(data());
    await M.insertMany([data()]);
    await M.insertMany([new M(data())]);
    await M.bulkWrite([{ insertOne: { document: data() } }]);
    await M.bulkSave([new M(data())]);
    const doc = await M.create(data());
    await M.replaceOne({ _id: doc._id }, data(), { runValidators: true });
    await M.updateOne(
      { _id: doc._id },
      { $set: { contacts: [{ phone: '+2' }] } },
      { runValidators: true },
    );
    expect(await M.countDocuments()).toBe(6);
    await expect(M.create({ ...data(), confirm: 'other' })).rejects.toThrow(/confirm/);
    await expect(M.insertMany([{ ...data(), contacts: [{ phone: '1' }] }])).rejects.toThrow(
      /contacts/,
    );
    await expectNotStored(M, 'a@b', '+1', '+2');
  });

  test('an update with validators and a validate hook that needs other fields', async () => {
    const schema = plug(new Schema({ title: String, slug: String, email: String }), {
      fields: ['email'],
    });
    schema.pre('validate', function (this: any) {
      this.slug = this.title.toLowerCase();
    });
    const M = modelOf(schema);
    const doc = await M.create({ title: 'Hello', email: 'a@x' });
    await M.updateOne({ _id: doc._id }, { $set: { email: 'b@x' } }, { runValidators: true });
    expect((await M.findById(doc._id)).email).toBe('b@x');
  });

  test('errors and results of insertMany and bulkWrite', async () => {
    const schema = plug(
      new Schema({ name: { type: String, required: true }, email: { type: String, minlength: 5 } }),
      { fields: ['email'], searchKey: SEARCH_KEY, searchable: { email: { unique: true } } },
    );
    const M = modelOf(schema);
    await M.init();

    const invalid: any = await M.insertMany([{ email: 'abc' }]).catch((error) => error);
    expect(invalid.name).toBe('ValidationError');
    expect(Object.keys(invalid.errors).sort()).toEqual(['email', 'name']);

    const raw: any = await M.insertMany(
      [
        { name: 'ok', email: 'first@x' },
        { name: 'bad', email: 'abc' },
      ],
      { ordered: false, rawResult: true },
    );
    expect(raw.insertedCount).toBe(1);
    expect(raw.mongoose.validationErrors).toHaveLength(1);
    for (const result of raw.mongoose.results ?? []) {
      if (result?.email) {
        expect(result.email).toBe('first@x');
      }
    }

    // A duplicate, found through the unique hash of the searchable field.
    const duplicate: any = await M.insertMany([{ name: 'again', email: 'first@x' }]).catch(
      (error) => error,
    );
    expect(String(duplicate.message)).toMatch(/duplicate key/);
    expect(JSON.stringify(duplicate.insertedDocs ?? [])).not.toContain('med2.');

    const bulk: any = await M.bulkWrite(
      [
        { insertOne: { document: { name: 'bulk-ok', email: 'second@x' } } },
        { insertOne: { document: { name: 'bulk-bad', email: 'abc' } } },
      ],
      { ordered: false },
    ).catch((error) => error);
    // Which of the two is written differs between Mongoose versions; what
    // matters here is that nothing is stored or reported in encrypted form.
    expect(bulk).toBeDefined();
    expect(JSON.stringify(bulk?.mongoose ?? {})).not.toContain('med2.');
    await expectNotStored(M, 'second@x', 'first@x');
  });
});

describe('inputs that Mongoose reshapes', () => {
  const contacts = () => new Schema({ label: String, phone: { type: String, alias: 'tel' } });

  test('one object for an array of subdocuments', async () => {
    const M = modelOf(
      plug(
        new Schema({
          name: String,
          contacts: [contacts()],
          teams: [new Schema({ members: [contacts()] })],
        }),
        { fields: ['contacts.phone', 'teams.members.phone'] },
      ),
    );
    const doc = await M.create({ name: 'a', teams: [{ members: [] }] });
    await M.updateOne({ _id: doc._id }, { $set: { contacts: { phone: 'SECRET-1' } } } as any);
    await M.updateOne({ _id: doc._id }, {
      $set: { 'teams.0.members': { phone: 'SECRET-2' } },
    } as any);
    await M.findOneAndUpdate({ name: 'up' }, { contacts: { phone: 'SECRET-3' } } as any, {
      upsert: true,
    });
    await M.bulkWrite([
      {
        updateOne: {
          filter: { name: 'bw' },
          update: { $set: { contacts: { phone: 'SECRET-4' } } },
          upsert: true,
        },
      },
    ] as any);
    await expectNotStored(M, 'SECRET');
    const again: any = await M.findById(doc._id).lean();
    expect(again.contacts[0].phone).toBe('SECRET-1');
    expect(again.teams[0].members[0].phone).toBe('SECRET-2');
  });

  test('aliases inside subdocuments, virtual setters and maps', async () => {
    const schema = plug(
      new Schema({
        name: String,
        email: String,
        address: { street: String },
        contacts: [contacts()],
      }),
      { fields: ['email', 'address.street', 'contacts.phone'] },
    );
    schema.virtual('contact').set(function (this: any, value: string) {
      this.email = value;
    });
    const M = modelOf(schema);

    await M.insertMany([{ name: 'alias', contacts: [{ tel: 'SECRET-1' }] }]);
    await M.insertMany([{ name: 'both', contacts: [{ phone: 'x', tel: 'SECRET-2' }] }]);
    const doc = await M.create({ name: 'doc' });
    await M.updateOne({ _id: doc._id }, {
      $set: { contacts: [{ phone: 'x', tel: 'SECRET-3' }] },
    } as any);
    await M.insertMany([{ name: 'virtual', contact: 'SECRET-4@x' }]);
    await M.insertMany([{ name: 'virtual-2', email: '', contact: 'SECRET-5@x' }]);
    await M.updateOne({ _id: doc._id }, {
      $set: { address: new Map([['street', 'SECRET-6']]) },
    } as any);

    await expectNotStored(M, 'SECRET');
    expect(((await M.findOne({ name: 'virtual' }).lean()) as any).email).toBe('SECRET-4@x');
    expect(((await M.findOne({ name: 'alias' }).lean()) as any).contacts[0].phone).toBe('SECRET-1');
  });

  test('$push of an array pushes every element', async () => {
    const M = modelOf(
      plug(new Schema({ tags: [String], contacts: [contacts()] }), {
        fields: ['tags', 'contacts.phone'],
      }),
    );
    const doc = await M.create({ tags: [] });
    await M.updateOne({ _id: doc._id }, { $push: { tags: ['SECRET-A', 'SECRET-B'] } } as any);
    await M.updateOne({ _id: doc._id }, {
      $push: { contacts: [{ phone: 'SECRET-C' }, { phone: 'SECRET-D' }] },
    } as any);
    const again: any = await M.findById(doc._id).lean();
    expect(again.tags).toEqual(['SECRET-A', 'SECRET-B']);
    expect(again.contacts.map((contact: any) => contact.phone)).toEqual(['SECRET-C', 'SECRET-D']);
    await expectNotStored(M, 'SECRET');
  });

  test('a nested object taken from another document', async () => {
    const M = modelOf(
      plug(new Schema({ name: String, address: { street: String, city: String } }), {
        fields: ['address.street'],
      }),
    );
    const first = await M.create({ name: 'a', address: { street: 'SECRET street', city: 'CITY' } });
    await M.insertMany([{ name: 'b', address: first.address }]);
    const copy: any = await M.findOne({ name: 'b' }).lean();
    expect(copy.address).toEqual({ street: 'SECRET street', city: 'CITY' });
    await expectNotStored(M, 'SECRET');
  });

  test('the objects of the caller are not changed', async () => {
    const M = modelOf(
      plug(
        new Schema({ name: String, meta: Schema.Types.Mixed, list: [String] }, { strict: false }),
        {
          fields: ['meta.secret', 'extra.secret', 'list'],
        },
      ),
    );
    const input = {
      name: 'a',
      meta: { secret: 'SECRET-1' },
      extra: { secret: 'SECRET-2' },
      list: ['SECRET-3'],
    };
    const snapshot = JSON.stringify(input);
    await M.insertMany([input]);
    await M.bulkWrite([{ insertOne: { document: input } }] as any);
    await M.create(input);
    const update = { $set: { meta: { secret: 'SECRET-4' } }, $push: { list: 'SECRET-5' } };
    await M.updateMany({}, update);
    expect(
      JSON.stringify({ name: input.name, meta: input.meta, extra: input.extra, list: input.list }),
    ).toBe(snapshot);
    expect(JSON.stringify(update)).not.toContain('med2.');
    await expectNotStored(M, 'SECRET');
    expect(await M.countDocuments()).toBe(3);
  });

  test('a document given to bulkWrite is left clean', async () => {
    const M = modelOf(
      plug(new Schema({ name: String, email: String }), {
        fields: ['email'],
        searchKey: SEARCH_KEY,
        searchable: ['email'],
      }),
    );
    const doc = new M({ name: 'a', email: 'clean@x' });
    const before = doc.modifiedPaths().sort();
    await M.bulkWrite([{ insertOne: { document: doc } }]);
    expect(doc.modifiedPaths().sort()).toEqual(before);
    expect(doc.email).toBe('clean@x');
    expect(doc.toObject().email__bidx).toBeUndefined();
    expect(await M.countDocuments({ email: 'clean@x' })).toBe(1);
  });
});

describe('where a schema comes from', () => {
  test('a schema added to another schema', async () => {
    const base = plug(new Schema({ email: String }), { fields: ['email'] });
    const schema = new Schema({ name: String });
    schema.add(base);
    const M = modelOf(schema);
    await M.insertMany([{ name: 'a', email: 'SECRET@1' }]);
    await M.bulkWrite([
      { insertOne: { document: { name: 'b', email: 'SECRET@2' } } },
      {
        updateOne: { filter: { name: 'c' }, update: { $set: { email: 'SECRET@3' } }, upsert: true },
      },
    ]);
    await M.create({ name: 'd', email: 'SECRET@4' });
    await M.updateOne({ name: 'd' }, { $set: { email: 'SECRET@5' } });
    await expectNotStored(M, 'SECRET');
    expect(((await M.find().sort('name').lean()) as any[]).map((doc) => doc.email)).toEqual([
      'SECRET@1',
      'SECRET@2',
      'SECRET@3',
      'SECRET@5',
    ]);
  });

  test('a cloned schema and a model on another connection', async () => {
    const original = plug(new Schema({ name: String, email: String }), { fields: ['email'] });
    const Cloned = modelOf(original.clone());
    await Cloned.insertMany([{ name: 'clone', email: 'SECRET@clone' }]);
    await expectNotStored(Cloned, 'SECRET');
    expect(((await Cloned.findOne().lean()) as any).email).toBe('SECRET@clone');

    const Original = modelOf(original);
    const other = mongoose.connection.useDb(mongoose.connection.name, { useCache: false });
    const Other: any = other.model(Original.modelName, Original.schema);
    await Other.insertMany([{ name: 'other', email: 'SECRET@other' }]);
    await Other.bulkWrite([
      { insertOne: { document: { name: 'other-2', email: 'SECRET@other2' } } },
    ]);
    await Other.updateOne({ name: 'other' }, { $set: { email: 'SECRET@updated' } });
    await expectNotStored(Original, 'SECRET');
    expect(((await Other.find().sort('name').lean()) as any[]).map((doc) => doc.email)).toEqual([
      'SECRET@updated',
      'SECRET@other2',
    ]);
    expect(((await Original.findOne({ name: 'other' })) as any).email).toBe('SECRET@updated');
  });

  test('a field of a discriminator written through the base model without naming it', async () => {
    const Base = modelOf(
      plug(new Schema({ name: String, email: String }, { discriminatorKey: 'kind' }), {
        fields: ['email'],
      }),
    );
    const Kid: any = Base.discriminator(
      name(),
      plug(new Schema({ toy: String }), { fields: ['toy'] }),
    );
    const kid = await Kid.create({ name: 'k', email: 'SECRET@kid', toy: 'SECRET-toy' });
    await Base.updateOne({ _id: kid._id }, { $set: { toy: 'SECRET-toy-2' } }, { strict: false });
    await expectNotStored(Base, 'SECRET');
    expect((await Kid.findById(kid._id)).toy).toBe('SECRET-toy-2');
    expect(((await Base.findById(kid._id).lean()) as any).toy).toBe('SECRET-toy-2');
  });
});

describe('reading', () => {
  const build = () =>
    modelOf(
      plug(new Schema({ name: String, email: String, phone: String }), {
        fields: ['email', 'phone'],
        searchKey: SEARCH_KEY,
        searchable: ['email'],
      }),
    );

  test('cursors of every kind are decrypted', async () => {
    const M = build();
    await M.create([
      { name: 'a', email: 'a@x' },
      { name: 'b', email: 'b@x' },
    ]);
    const lean: string[] = [];
    for await (const doc of M.find().sort('name').lean().cursor()) {
      lean.push((doc as any).email);
      expect((doc as any).email__bidx).toBeUndefined();
    }
    expect(lean).toEqual(['a@x', 'b@x']);
    const aggregated: string[] = [];
    for await (const doc of M.aggregate([{ $sort: { name: 1 } }]).cursor()) {
      aggregated.push(doc.email);
    }
    expect(aggregated).toEqual(['a@x', 'b@x']);
  });

  test('aggregate can match a searchable field and refuses what cannot work', async () => {
    const M = build();
    await M.create([
      { name: 'a', email: 'a@x', phone: '1' },
      { name: 'b', email: 'b@x', phone: '2' },
    ]);
    const matched = await M.aggregate([{ $match: { email: 'b@x' } }]);
    expect(matched.map((doc: any) => doc.name)).toEqual(['b']);
    expect(matched[0].email).toBe('b@x');
    expect(matched[0].email__bidx).toBeUndefined();
    await expect(M.aggregate([{ $match: { phone: '1' } }])).rejects.toThrow(
      UnsupportedOperationError,
    );
    await expect(M.aggregate([{ $sort: { email: 1 } }])).rejects.toThrow(UnsupportedOperationError);
    const grouped = await M.aggregate([{ $group: { _id: null, count: { $sum: 1 } } }]);
    expect(grouped[0].count).toBe(2);
  });

  test('an upsert by $in with one value stores the value', async () => {
    const M = build();
    await M.findOneAndUpdate({ email: { $in: ['in@x'] } }, { name: 'u' }, { upsert: true });
    const found = await M.findOne({ email: 'in@x' });
    expect(found.name).toBe('u');
    expect(found.email).toBe('in@x');
  });

  test('data made with encryptFields can be found', async () => {
    const M = modelOf(
      plug(new Schema({ name: String, email: { type: String, lowercase: true } }), {
        fields: ['email'],
        searchKey: SEARCH_KEY,
        searchable: ['email'],
      }),
    );
    await driver(M).insertOne(M.encryptFields({ name: 'manual', email: 'Manual@X.com' }));
    expect(await M.countDocuments({ email: 'Manual@X.com' })).toBe(1);
    expect((await M.findOne({ email: 'manual@x.com' })).email).toBe('manual@x.com');
  });

  test('the collection of the model encrypts too', async () => {
    const M = build();
    await M.collection.insertOne({ name: 'direct', email: 'SECRET@direct' });
    await M.collection.updateOne({ name: 'direct' }, { $set: { phone: 'SECRET-phone' } });
    await expectNotStored(M, 'SECRET');
    const direct: any = await M.collection.findOne({ email: 'SECRET@direct' });
    expect(direct.phone).toBe('SECRET-phone');
    expect((await M.findOne({ name: 'direct' })).email).toBe('SECRET@direct');
  });
});

describe('tampering', () => {
  test('a value copied to another field or changed is refused', async () => {
    const M = modelOf(
      plug(new Schema({ name: String, role: String, note: String }), { fields: ['role', 'note'] }),
    );
    const admin = await M.create({ name: 'admin', role: 'admin', note: 'n' });
    const user = await M.create({ name: 'user', role: 'user', note: 'n' });
    const adminRole = (await stored(M, admin._id)).role;

    // Someone who can write to the database copies the role into the note.
    await driver(M).updateOne({ _id: user._id }, { $set: { note: adminRole } });
    await expect(M.findById(user._id)).rejects.toThrow(DecryptionError);
    await driver(M).updateOne({ _id: user._id }, { $unset: { note: '' } });
    expect((await M.findById(user._id)).role).toBe('user');
  });

  test('encrypted text given as input is stored as text, not decrypted', async () => {
    const A = modelOf(plug(new Schema({ code: String }), { fields: ['code'] }));
    const B = modelOf(
      plug(new Schema({ code: { type: String, maxlength: 3 } }), { fields: ['code'] }),
    );
    const doc = await A.create({ code: 'THIS-IS-LONG' });
    const cipher = (await stored(A, doc._id)).code as string;

    await expect(B.create({ code: cipher })).rejects.toThrow(/code/);
    const Loose = modelOf(plug(new Schema({ code: String }), { fields: ['code'] }));
    const kept = await Loose.create({ code: cipher });
    expect((await Loose.findById(kept._id)).code).toBe(cipher);
    expect((await stored(Loose, kept._id)).code).not.toBe(cipher);
  });
});

describe('fields of any type', () => {
  test('numbers, dates, booleans, ObjectIds, buffers and decimals', async () => {
    const M = modelOf(
      plug(
        new Schema({
          name: String,
          salary: Number,
          born: Date,
          active: Boolean,
          owner: Schema.Types.ObjectId,
          photo: Buffer,
          balance: Schema.Types.Decimal128,
          scores: [Number],
          days: [Date],
        }),
        {
          fields: ['salary', 'born', 'active', 'owner', 'photo', 'balance', 'scores', 'days'],
          searchKey: SEARCH_KEY,
          searchable: ['salary', 'owner'],
        },
      ),
    );
    const owner = new mongoose.Types.ObjectId();
    const born = new Date('1990-05-06T00:00:00.000Z');
    const doc = await M.create({
      name: 'typed',
      salary: 5500.5,
      born,
      active: false,
      owner,
      photo: Buffer.from([1, 2, 3]),
      balance: '12.50',
      scores: [1, 2.5],
      days: [born],
    });

    const raw = await stored(M, doc._id);
    for (const field of ['salary', 'born', 'active', 'owner', 'photo', 'balance']) {
      expect(raw[field]).toMatch(ENVELOPE);
    }
    expect(raw.scores.every((value: string) => ENVELOPE.test(value))).toBe(true);
    expect(raw.days.every((value: string) => ENVELOPE.test(value))).toBe(true);

    const again = await M.findById(doc._id);
    expect(again.salary).toBe(5500.5);
    expect(again.born).toEqual(born);
    expect(again.active).toBe(false);
    expect(String(again.owner)).toBe(String(owner));
    expect(Buffer.from(again.photo).equals(Buffer.from([1, 2, 3]))).toBe(true);
    expect(again.balance.toString()).toBe('12.50');
    expect([...again.scores]).toEqual([1, 2.5]);
    expect(again.days[0]).toEqual(born);
    expect(again.isModified()).toBe(false);

    expect(await M.countDocuments({ salary: 5500.5 })).toBe(1);
    expect(await M.countDocuments({ salary: '5500.5' })).toBe(1);
    expect(await M.countDocuments({ owner: String(owner) })).toBe(1);
    expect(await M.countDocuments({ salary: 1 })).toBe(0);

    again.salary = 6000;
    again.scores.push(3);
    again.active = true;
    await again.save();
    await M.updateOne(
      { _id: doc._id },
      { $set: { born: '2000-01-01' }, $push: { days: '2001-01-01' } },
    );
    const lean: any = await M.findById(doc._id).lean();
    expect(lean.salary).toBe(6000);
    expect(lean.scores).toEqual([1, 2.5, 3]);
    expect(lean.active).toBe(true);
    expect(lean.born).toEqual(new Date('2000-01-01'));
    expect(lean.days).toHaveLength(2);
    expect(lean.days[1]).toEqual(new Date('2001-01-01'));
    await expect(M.updateOne({ _id: doc._id }, { $inc: { salary: 1 } })).rejects.toThrow(
      UnsupportedOperationError,
    );
  });
});

describe('less common set-ups', () => {
  test('a plugin only on a discriminator, used through the base model', async () => {
    const Base = modelOf(new Schema({ name: String }, { discriminatorKey: 'kind' }));
    const kind = name();
    const Child: any = Base.discriminator(
      kind,
      plug(new Schema({ secret: String }), { fields: ['secret'] }),
    );
    const child = await Child.create({ name: 'a', secret: 'SECRET-create' });

    expect(((await Base.find())[0] as any).secret).toBe('SECRET-create');
    expect(await Base.distinct('secret')).toEqual(['SECRET-create']);
    await Base.insertMany([{ kind, name: 'im', secret: 'SECRET-insertMany' }]);
    await Base.bulkWrite([
      { insertOne: { document: { kind, name: 'bw', secret: 'SECRET-bulk' } } },
    ] as any);
    await Base.updateOne({ _id: child._id, kind }, { $set: { secret: 'SECRET-update' } });
    await expectNotStored(Base, 'SECRET');
    expect(((await Base.find().sort('name').lean()) as any[]).map((doc) => doc.secret)).toEqual([
      'SECRET-update',
      'SECRET-bulk',
      'SECRET-insertMany',
    ]);
  });

  test('two discriminators that encrypt a field of the same name', async () => {
    const Base = modelOf(
      plug(new Schema({ name: String, email: String }, { discriminatorKey: 'kind' }), {
        fields: ['email'],
      }),
    );
    const kindA = name();
    const A: any = Base.discriminator(
      kindA,
      plug(new Schema({ secret: String }), { fields: ['secret'] }),
    );
    const B: any = Base.discriminator(
      name(),
      plug(new Schema({ secret: String }), { fields: ['secret'] }),
    );
    const a = await A.create({ name: 'a', secret: 'SECRET-a' });
    const b = await B.create({ name: 'b', secret: 'SECRET-b' });

    await expect(
      Base.updateOne({ _id: a._id }, { $set: { secret: 'NEW' } }, { strict: false }),
    ).rejects.toThrow(UnsupportedOperationError);
    await Base.updateOne({ _id: a._id, kind: kindA }, { $set: { secret: 'SECRET-a2' } });
    await Base.updateOne({ _id: b._id }, { $set: { name: 'b2' } });
    expect((await A.findById(a._id)).secret).toBe('SECRET-a2');
    expect((await B.findById(b._id)).secret).toBe('SECRET-b');
    expect(((await Base.find().sort('name').lean()) as any[]).map((doc) => doc.secret)).toEqual([
      'SECRET-a2',
      'SECRET-b',
    ]);
    await expectNotStored(Base, 'SECRET');
  });

  test('reencryptAll on a discriminator leaves the other documents alone', async () => {
    const Base = modelOf(new Schema({ name: String }, { discriminatorKey: 'kind' }));
    const A: any = Base.discriminator(
      name(),
      plug(new Schema({ secret: String }), { fields: ['secret'] }),
    );
    const B: any = Base.discriminator(name(), new Schema({ secret: String }));
    const b = await B.create({ name: 'b', secret: 'B-PLAIN' });
    const id = new mongoose.Types.ObjectId();
    await driver(Base).insertOne({ _id: id, kind: A.modelName, name: 'a', secret: 'A-PLAIN' });

    expect(await A.reencryptAll()).toMatchObject({ scanned: 1, updated: 1, skipped: 0 });
    expect((await stored(Base, id)).secret).toMatch(ENVELOPE);
    expect((await stored(Base, b._id)).secret).toBe('B-PLAIN');
    expect((await B.findById(b._id)).secret).toBe('B-PLAIN');
  });

  test('reads issued before the connection is open', async () => {
    const schema = plug(new Schema({ name: String, email: String }), {
      fields: ['email'],
      searchKey: SEARCH_KEY,
      searchable: ['email'],
    });
    const M = modelOf(schema);
    await M.create({ name: 'early', email: 'SECRET@early' });

    const connection = mongoose.createConnection(URI);
    try {
      const Early: any = connection.model(M.modelName, schema);
      // Not waiting for the connection: Mongoose holds the commands back.
      // Mongoose 7.0.0 to 7.0.4 fail an aggregate sent before the connection
      // is open ("cursor.toArray is not a function"), with or without this
      // plugin; fixed in 7.0.5.
      const [major, minor, patch] = mongoose.version.split('.').map(Number);
      const earlyAggregate = !(major === 7 && minor === 0 && patch < 5);
      const [docs, lean, aggregated] = await Promise.all([
        Early.find({ email: 'SECRET@early' }),
        Early.find().lean(),
        earlyAggregate ? Early.aggregate([{ $match: { email: 'SECRET@early' } }]) : null,
      ]);
      expect(docs[0].email).toBe('SECRET@early');
      expect(lean[0].email).toBe('SECRET@early');
      expect(lean[0].email__bidx).toBeUndefined();
      if (earlyAggregate) {
        expect(aggregated[0].email).toBe('SECRET@early');
      }
      await Early.create({ name: 'early-2', email: 'SECRET@early2' });
      await expectNotStored(M, 'SECRET');
    } finally {
      await connection.close();
    }
  });

  test('a collection that Mongoose replaces later is encrypted too', async () => {
    // Mongoose 6 assigns a new collection to Model.$__collection when it
    // creates the collection (autoCreate), after the plugin wrapped the model.
    const M: any = modelOf(
      plug(new Schema({ name: String, email: String }), { fields: ['email'] }),
    );
    await M.init();
    M.$__collection = M.db.collection(M.collection.collectionName);
    await M.bulkWrite([{ insertOne: { document: { name: 'bw', email: 'SECRET@bw' } } }]);
    await M.insertMany([{ name: 'im', email: 'SECRET@im' }]);
    await expectNotStored(M, 'SECRET');
    expect(((await M.find().sort('name').lean()) as any[]).map((doc) => doc.email)).toEqual([
      'SECRET@bw',
      'SECRET@im',
    ]);
  });

  test('a model moved to another connection', async () => {
    const M: any = modelOf(
      plug(new Schema({ name: String, email: String }), { fields: ['email'] }),
    );
    if (typeof M.useConnection !== 'function') {
      return;
    }
    await M.create({ name: 'before', email: 'SECRET@before' });
    const connection = await mongoose.createConnection(URI).asPromise();
    try {
      M.useConnection(connection);
      await M.collection.insertOne({ name: 'direct', email: 'SECRET@direct' });
      const all: any[] = await M.collection.find({}).toArray();
      expect(all.map((doc) => doc.email).sort()).toEqual(['SECRET@before', 'SECRET@direct']);
      await expectNotStored(M, 'SECRET');
    } finally {
      M.useConnection(mongoose.connection);
      await connection.close();
    }
  });

  test('schemas on which encryption would not work are refused', () => {
    expect(() =>
      modelOf(plug(new Schema({ email: { type: String, unique: true } }), { fields: ['email'] })),
    ).toThrow(/has an index/);
    const indexed = plug(new Schema({ name: String, email: String }), { fields: ['email'] });
    indexed.index({ name: 1, email: 1 });
    expect(() => modelOf(indexed)).toThrow(/has an index/);

    const child = plug(new Schema({ secret: String }), { fields: ['secret'] });
    const parent = plug(new Schema({ name: String, children: [child] }), { fields: ['name'] });
    expect(() => modelOf(parent)).toThrow(/used for subdocuments/);
  });

  test('UUID fields and binary subtypes', async () => {
    if (!(Schema.Types as any).UUID) {
      return;
    }
    const M = modelOf(
      plug(new Schema({ uuid: (Schema.Types as any).UUID, data: Schema.Types.Mixed }), {
        fields: ['uuid', 'data'],
        searchKey: SEARCH_KEY,
        searchable: ['uuid'],
      }),
    );
    const uuid = '0f9f0c2e-7a4b-4c1d-9e2f-3b5a6c7d8e9f';
    const doc = await M.create({ uuid, data: { n: 1 } });
    expect((await stored(M, doc._id)).uuid).toMatch(ENVELOPE);
    const again = await M.findById(doc._id);
    expect(String(again.uuid)).toBe(uuid);
    again.data = { n: 2 };
    await again.save();
    expect(String((await M.findOne({ uuid })).uuid)).toBe(uuid);
  });

  test('upsert through a single $or, and expressions on encrypted fields', async () => {
    const M = modelOf(
      plug(new Schema({ name: String, email: String, age: Number }), {
        fields: ['email'],
        searchKey: SEARCH_KEY,
        searchable: ['email'],
      }),
    );
    await M.updateOne({ $or: [{ email: 'or@x' }] }, { $set: { name: 'o' } }, { upsert: true });
    const found = await M.findOne({ email: 'or@x' });
    // Guards a bug found on MongoDB 6 with Mongoose 7: Mongoose 7 sends the
    // one-element $or twice and MongoDB did not copy the hash, so the
    // upserted document could not be found by its email.
    expect(found.name).toBe('o');
    expect(found.email).toBe('or@x');

    await expect(M.find({ $expr: { $eq: ['$email', 'or@x'] } })).rejects.toThrow(
      UnsupportedOperationError,
    );
    await expect(M.find({ $where: 'this.email === "or@x"' })).rejects.toThrow(
      UnsupportedOperationError,
    );
    expect(await M.countDocuments({ $expr: { $eq: ['$name', 'o'] } })).toBe(1);
  });

  test('distinct on a parent of a searchable field, and positions in other fields', async () => {
    const M = modelOf(
      plug(new Schema({ address: { street: String, city: String }, meta: Schema.Types.Mixed }), {
        fields: ['address.street', 'meta'],
        searchKey: SEARCH_KEY,
        searchable: ['address.street'],
      }),
    );
    const doc = await M.create({ address: { street: 'S1', city: 'C' }, meta: { a: 1 } });
    expect(await M.distinct('address')).toEqual([{ street: 'S1', city: 'C' }]);
    await expect(M.updateOne({ _id: doc._id }, { $set: { 'meta.0': 'Q' } })).rejects.toThrow(
      UnsupportedOperationError,
    );
    await expect(M.updateOne({ _id: doc._id }, { $set: { 'meta.a': 2 } })).rejects.toThrow(
      UnsupportedOperationError,
    );
  });

  test('a document inserted by bulkWrite is stored as without the plugin', async () => {
    const definition = () =>
      new Schema({ key: String, email: String, address: { street: String, city: String } });
    const Plain = modelOf(definition());
    const Encrypted = modelOf(plug(definition(), { fields: ['email', 'address.street'] }));
    for (const M of [Plain, Encrypted] as any[]) {
      await M.bulkWrite([{ insertOne: { document: { key: 'ins' } } }]);
      await M.bulkWrite([{ insertOne: { document: new M({ key: 'doc' }) } }]);
    }
    const shape = async (M: any) =>
      (await driver(M).find().sort({ key: 1 }).toArray()).map((doc: any) =>
        Object.keys(doc).sort(),
      );
    expect(await shape(Encrypted)).toEqual(await shape(Plain));
  });
});
