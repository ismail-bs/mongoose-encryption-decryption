/**
 * Other Mongoose plugins that put something of their own in front of a
 * model's collection. In 2.1.0 a getter there switched encryption off without
 * an error, when that plugin was registered first.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import mongoose, { Schema } from 'mongoose';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ErrorCodes, mongooseEncryptionDecryption } from '../src';
import {
  connect,
  disconnect,
  driver,
  ENVELOPE,
  KEY_1,
  mongooseMajor,
  SEARCH_KEY,
} from './database';

type AnyModel = any;
type Plugin = (schema: any) => void;

const PLAIN = 'other plugin plain text';
const CHANGED = 'other plugin changed text';

let counter = 0;
const name = (): string => `Other${++counter}`;

beforeAll(connect);
afterAll(disconnect);

const encryption: Plugin = (schema) =>
  schema.plugin(mongooseEncryptionDecryption, {
    keys: [{ id: 'k1', key: KEY_1 }],
    fields: ['phone'],
    searchable: ['phone'],
    searchKey: SEARCH_KEY,
  });

/** Every place where Mongoose keeps the collection of a model. */
function places(model: AnyModel): [any, string | symbol][] {
  const symbol = Object.getOwnPropertySymbols(model.prototype).find(
    (key) => key.description === 'mongoose#Model#collection',
  )!;
  return [
    [model, 'collection'],
    [model, '$__collection'],
    [model.prototype, 'collection'],
    [model.prototype, '$collection'],
    [model.prototype, symbol],
  ];
}

/** The smallest plugin that shows the problem: the same collection, behind a getter. */
const getter: Plugin = (schema) => {
  schema.on('init', (model: AnyModel) => {
    for (const [owner, key] of places(model)) {
      let current = owner[key];
      Object.defineProperty(owner, key, {
        configurable: true,
        get: () => current,
        set: (value) => {
          current = value;
        },
      });
    }
  });
};

/** What a tenant guard or a query logger does: a getter that returns a proxy of its own. */
const calls: string[] = [];
const watched = (collection: any): any =>
  new Proxy(collection, {
    get(target, key) {
      const value = Reflect.get(target, key, target);
      if (typeof value !== 'function') return value;
      return (...args: any[]) => {
        calls.push(String(key));
        return value.apply(target, args);
      };
    },
  });
const proxying: Plugin = (schema) => {
  schema.on('init', (model: AnyModel) => {
    let current = watched(model.$__collection);
    for (const [owner, key] of places(model)) {
      Object.defineProperty(owner, key, {
        configurable: true,
        get: () => current,
        set: (value) => {
          current = watched(value);
        },
      });
    }
  });
};

/** A getter that makes a new proxy every time it is read. */
const dynamic: Plugin = (schema) => {
  schema.on('init', (model: AnyModel) => {
    for (const [owner, key] of places(model)) {
      let current = owner[key];
      Object.defineProperty(owner, key, {
        configurable: true,
        get: () => watched(current),
        set: (value) => {
          current = value;
        },
      });
    }
  });
};

/** The collection as MongoDB's driver knows it, whatever the plugins did to the model. */
const rawOf = (model: AnyModel): any => model.db.collection(model.collection.name);

/** Hands out the real collection and cannot be undone: encryption is not possible. */
const locking: Plugin = (schema) => {
  schema.on('init', (model: AnyModel) => {
    const real = rawOf(model);
    for (const [owner, key] of places(model)) {
      Object.defineProperty(owner, key, { configurable: false, get: () => real, set() {} });
    }
  });
};

/** Reads the same collection with encryption only: finds values that were encrypted twice. */
function control(model: AnyModel): AnyModel {
  const schema = new Schema({ label: String, phone: String }, { strict: false });
  encryption(schema);
  return mongoose.model(name(), schema, model.collection.name);
}

async function expectStored(model: AnyModel, label: string, plain: string): Promise<void> {
  const [raw] = await driver(model).find({ label }).toArray();
  expect(raw.phone).toMatch(ENVELOPE);
  const read = await control(model).findOne({ label }).lean();
  expect(read.phone).toBe(plain); // encrypted once, not twice
}

const others: [string, Plugin][] = [
  ['a getter', getter],
  ['a getter that returns a proxy', proxying],
  ['a getter that returns a new proxy each time', dynamic],
];
const setups = others.flatMap(([label, other]): [string, Plugin[]][] => [
  [`${label}, registered before encryption`, [other, encryption]],
  [`${label}, registered after encryption`, [encryption, other]],
]);

describe.each(setups)('with another plugin: %s', (_label, plugins) => {
  const create = (): AnyModel => {
    const schema = new Schema({ label: String, phone: String });
    plugins.forEach((plugin) => plugin(schema));
    return mongoose.model(name(), schema);
  };

  it('encrypts in the same tick as the model is made, before anything else ran', async () => {
    const M = create();
    await Promise.all([
      M.insertMany([{ label: 'insertMany', phone: PLAIN }]),
      M.bulkWrite([{ insertOne: { document: { label: 'bulkWrite', phone: PLAIN } } }]),
      M.collection.insertOne({ label: 'collection', phone: PLAIN }),
      M.create({ label: 'create', phone: PLAIN }),
    ]);
    for (const label of ['insertMany', 'bulkWrite', 'collection', 'create']) {
      await expectStored(M, label, PLAIN);
    }
  });

  it('encrypts every write', async () => {
    const M = create();
    await M.init();

    await M.create({ label: 'create', phone: PLAIN });
    await expectStored(M, 'create', PLAIN);

    const doc = new M({ label: 'save', phone: PLAIN });
    await doc.save();
    await expectStored(M, 'save', PLAIN);
    doc.phone = CHANGED;
    await doc.save();
    await expectStored(M, 'save', CHANGED);

    await M.insertMany([{ label: 'insertMany', phone: PLAIN }]);
    await expectStored(M, 'insertMany', PLAIN);

    await M.updateOne({ label: 'create' }, { phone: CHANGED });
    await expectStored(M, 'create', CHANGED);

    await M.findOneAndUpdate({ label: 'create' }, { $set: { phone: PLAIN } });
    await expectStored(M, 'create', PLAIN);

    await M.bulkWrite([
      { insertOne: { document: { label: 'bulkWrite', phone: PLAIN } } },
      { updateOne: { filter: { label: 'insertMany' }, update: { $set: { phone: CHANGED } } } },
    ]);
    await expectStored(M, 'bulkWrite', PLAIN);
    await expectStored(M, 'insertMany', CHANGED);

    await M.bulkSave([new M({ label: 'bulkSave', phone: PLAIN })]);
    await expectStored(M, 'bulkSave', PLAIN);

    await M.collection.insertOne({ label: 'collection', phone: PLAIN });
    await expectStored(M, 'collection', PLAIN);
    await new M().collection.insertOne({ label: 'document.collection', phone: PLAIN });
    await expectStored(M, 'document.collection', PLAIN);
  });

  it('decrypts and searches in every read', async () => {
    const M = create();
    await control(M).create({ label: 'x', phone: PLAIN });

    expect((await M.find({ phone: PLAIN }))[0].phone).toBe(PLAIN);
    expect((await M.find({ phone: PLAIN }).lean())[0].phone).toBe(PLAIN);
    expect((await M.findOne({ label: 'x' })).phone).toBe(PLAIN);
    expect((await M.aggregate([{ $match: { label: 'x' } }]))[0].phone).toBe(PLAIN);
    expect(await M.distinct('phone')).toEqual([PLAIN]);
    expect(await M.countDocuments({ phone: PLAIN })).toBe(1);
    const seen: string[] = [];
    for await (const doc of M.find().cursor()) seen.push(doc.phone);
    for await (const doc of M.aggregate([{ $match: {} }]).cursor()) seen.push(doc.phone);
    expect(seen).toEqual([PLAIN, PLAIN]);
  });

  it('covers a base model and its discriminators', async () => {
    const schema = new Schema({ label: String, phone: String }, { discriminatorKey: 'kind' });
    plugins.forEach((plugin) => plugin(schema));
    const Base: AnyModel = mongoose.model(name(), schema);
    const Child: AnyModel = Base.discriminator(name(), new Schema({ level: Number }));

    await Child.create({ label: 'child', phone: PLAIN });
    await Child.insertMany([{ label: 'many', phone: PLAIN }]);
    await Child.bulkWrite([{ insertOne: { document: { label: 'bulk', phone: PLAIN } } }]);
    await Child.updateOne({ label: 'bulk' }, { phone: CHANGED });
    await Base.create({ label: 'base', phone: PLAIN });
    await expectStored(Base, 'child', PLAIN);
    await expectStored(Base, 'many', PLAIN);
    await expectStored(Base, 'bulk', CHANGED);
    await expectStored(Base, 'base', PLAIN);
    expect((await Base.findOne({ label: 'child' })).phone).toBe(PLAIN);
    expect((await Child.find({ phone: PLAIN })).map((doc: any) => doc.phone)).toEqual([
      PLAIN,
      PLAIN,
    ]);
    expect((await Child.aggregate([{ $match: { label: 'many' } }]))[0].phone).toBe(PLAIN);
  });

  it('covers a discriminator that has the plugins itself, also through its base', async () => {
    const Base: AnyModel = mongoose.model(
      name(),
      new Schema({ label: String }, { discriminatorKey: 'kind' }),
    );
    const schema = new Schema({ phone: String });
    plugins.forEach((plugin) => plugin(schema));
    const kind = name();
    const Child: AnyModel = Base.discriminator(kind, schema);

    await Child.create({ label: 'child', phone: PLAIN });
    await Base.insertMany([{ kind, label: 'through base', phone: PLAIN }]);
    await expectStored(Base, 'child', PLAIN);
    await expectStored(Base, 'through base', PLAIN);
    expect((await Base.findOne({ label: 'child' })).phone).toBe(PLAIN);
  });

  it('reencryptAll, encryptionStatus and decryptAll see the stored values', async () => {
    const M = create();
    await M.init();
    await M.create({ label: 'encrypted', phone: PLAIN });
    await driver(M).insertOne({ label: 'plain', phone: PLAIN });
    const status = await M.encryptionStatus();
    expect(status.fields.phone).toMatchObject({ plain: 1, keys: { k1: 1 } });

    await M.reencryptAll();
    await expectStored(M, 'encrypted', PLAIN);
    await expectStored(M, 'plain', PLAIN); // how values stored by the 2.1.0 bug are repaired

    await M.decryptAll({ confirmPlaintext: true });
    const raws = await driver(M).find().toArray();
    expect(raws.map((raw: any) => raw.phone)).toEqual([PLAIN, PLAIN]);
  });

  it('is put in place once, not again on every call', async () => {
    const M = create();
    await M.init();
    await M.create({ label: 'x', phone: PLAIN });
    const getters = (): unknown[] =>
      places(M).map(([owner, key]) => Object.getOwnPropertyDescriptor(owner, key)!.get);
    const before = getters();
    calls.length = 0;
    await M.updateOne({ label: 'x' }, { phone: CHANGED });
    const perCall = calls.length;
    for (let index = 0; index < 20; index++) {
      await M.findOne({ label: 'x' });
      await M.insertMany([{ label: 'y', phone: PLAIN }]);
      await M.updateOne({ label: 'x' }, { phone: CHANGED });
    }
    expect(getters()).toEqual(before);
    calls.length = 0;
    await M.updateOne({ label: 'x' }, { phone: CHANGED });
    expect(calls.length).toBe(perCall);
    await expectStored(M, 'x', CHANGED);
  });
});

describe('a plugin that puts its proxy back whenever it is not in front', () => {
  it.each([
    ['before', (other: Plugin) => [other, encryption]],
    ['after', (other: Plugin) => [encryption, other]],
  ])('settles when registered %s encryption', async (_label, order) => {
    let installed = 0;
    const mine = new WeakSet<object>();
    const install = (model: AnyModel): void => {
      if (mine.has(model.$__collection)) return;
      installed++;
      const proxy = watched(model.$__collection);
      mine.add(proxy);
      for (const [owner, key] of places(model)) {
        Object.defineProperty(owner, key, { configurable: true, get: () => proxy, set() {} });
      }
    };
    const stubborn: Plugin = (schema) => {
      schema.on('init', install);
      schema.pre('save', function (this: any) {
        install(this.constructor);
      });
    };
    const schema = new Schema({ label: String, phone: String });
    order(stubborn).forEach((plugin) => plugin(schema));
    const M: AnyModel = mongoose.model(name(), schema);
    for (let index = 0; index < 10; index++) {
      await M.create({ label: `x${index}`, phone: PLAIN });
    }
    expect(installed).toBeLessThanOrEqual(2);
    await expectStored(M, 'x0', PLAIN);
    await expectStored(M, 'x9', PLAIN);
  });
});

describe('a getter that only works inside a context', () => {
  it.each([
    ['before', (other: Plugin) => [other, encryption]],
    ['after', (other: Plugin) => [encryption, other]],
  ])('encrypts there, registered %s encryption', async (_label, order) => {
    const context = new AsyncLocalStorage<boolean>();
    const strict: Plugin = (schema) => {
      schema.on('init', (model: AnyModel) => {
        for (const [owner, key] of places(model)) {
          const real = owner[key];
          Object.defineProperty(owner, key, {
            configurable: true,
            get() {
              if (!context.getStore()) throw new Error('no context');
              return real;
            },
            set() {},
          });
        }
      });
    };
    const schema = new Schema(
      { label: String, phone: String },
      { autoCreate: false, autoIndex: false },
    );
    order(strict).forEach((plugin) => plugin(schema));
    const M: AnyModel = mongoose.model(name(), schema);
    await context.run(true, async () => {
      await M.create({ label: 'x', phone: PLAIN });
      await M.bulkWrite([{ insertOne: { document: { label: 'y', phone: PLAIN } } }]);
      await expectStored(M, 'x', PLAIN);
      await expectStored(M, 'y', PLAIN);
    });
    // Mongoose 6 to 8 crash on such an error, with or without encryption.
    if (mongooseMajor >= 9) {
      await expect(M.insertMany([{ phone: PLAIN }])).rejects.toThrow('no context');
    }
  });
});

describe('when another plugin takes the encrypting collection away', () => {
  /** Puts the real collection back, without encryption. */
  const strip = (model: AnyModel): void => {
    const real = rawOf(model);
    for (const [owner, key] of places(model)) {
      Object.defineProperty(owner, key, { configurable: true, get: () => real, set() {} });
    }
  };
  const writes: [string, (M: AnyModel) => Promise<unknown>][] = [
    ['create', (M) => M.create({ label: 'x', phone: PLAIN })],
    ['insertMany', (M) => M.insertMany([{ label: 'x', phone: PLAIN }])],
    ['updateOne', (M) => M.updateOne({ label: 'x' }, { phone: PLAIN }, { upsert: true })],
    [
      'findOneAndUpdate',
      (M) => M.findOneAndUpdate({ label: 'x' }, { phone: PLAIN }, { upsert: true }),
    ],
    ['bulkWrite', (M) => M.bulkWrite([{ insertOne: { document: { label: 'x', phone: PLAIN } } }])],
    ['bulkSave', (M) => M.bulkSave([new M({ label: 'x', phone: PLAIN })])],
  ];

  it.each(writes)('%s puts it back and encrypts', async (_label, write) => {
    const schema = new Schema({ label: String, phone: String });
    encryption(schema);
    const M: AnyModel = mongoose.model(name(), schema);
    await M.init();
    strip(M);
    await write(M);
    await expectStored(M, 'x', PLAIN);
  });

  // Older Mongoose versions pass the option on to a driver that refuses it, or ignore it.
  it.runIf(mongooseMajor >= 9).each<[string, (M: AnyModel) => Promise<unknown>]>([
    ['save', (M) => new M({ label: 'x', phone: PLAIN }).save({ middleware: false })],
    ['insertMany', (M) => M.insertMany([{ label: 'x', phone: PLAIN }], { middleware: false })],
    [
      'updateOne',
      (M) => M.updateOne({ label: 'x' }, { phone: PLAIN }, { upsert: true, middleware: false }),
    ],
    [
      'bulkWrite',
      (M) =>
        M.bulkWrite([{ insertOne: { document: { label: 'x', phone: PLAIN } } }], {
          middleware: false,
        }),
    ],
  ])('%s with "middleware: false" is checked too', async (_label, write) => {
    const schema = new Schema({ label: String, phone: String });
    encryption(schema);
    const M: AnyModel = mongoose.model(name(), schema);
    await M.init();
    strip(M);
    await write(M);
    await expectStored(M, 'x', PLAIN);
  });

  it.runIf(mongooseMajor === 6)('Model.update() of Mongoose 6 is checked too', async () => {
    const schema = new Schema({ label: String, phone: String });
    encryption(schema);
    const M: AnyModel = mongoose.model(name(), schema);
    await M.init();
    strip(M);
    await M.update({ label: 'x' }, { phone: PLAIN }, { upsert: true });
    await expectStored(M, 'x', PLAIN);
  });

  it('save is checked when the schema has a method named "save"', async () => {
    const schema: any = new Schema({ label: String, phone: String });
    encryption(schema);
    schema.method(
      'save',
      function (this: any) {
        return (mongoose.Model.prototype as any).save.call(this);
      },
      { suppressWarning: true },
    );
    const M: AnyModel = mongoose.model(name(), schema);
    await M.init();
    strip(M);
    await new M({ label: 'x', phone: PLAIN }).save();
    await expectStored(M, 'x', PLAIN);
  });

  it('Model.collection is repaired right after the model is made', async () => {
    const schema = new Schema({ label: String, phone: String });
    encryption(schema);
    schema.on('init', strip);
    const M: AnyModel = mongoose.model(name(), schema);
    await Promise.resolve();
    await M.collection.insertOne({ label: 'x', phone: PLAIN });
    await expectStored(M, 'x', PLAIN);
  });

  const refused = { name: 'EncryptionConfigError', code: ErrorCodes.CONFIG };

  it.each([
    ...writes,
    ['find', (M: AnyModel) => M.find()] as [string, (M: AnyModel) => Promise<unknown>],
    ['aggregate', (M: AnyModel) => M.aggregate([{ $match: {} }])] as (typeof writes)[number],
  ])('%s fails and stores nothing when it cannot be put back', async (_label, operation) => {
    const schema = new Schema({ label: String, phone: String });
    encryption(schema);
    locking(schema);
    const M: AnyModel = mongoose.model(name(), schema);
    const error: any = await operation(M).then(
      () => undefined,
      (reason: unknown) => reason,
    );
    expect(error).toMatchObject(refused);
    expect(error.message).toContain(M.modelName);
    expect(error.message).not.toContain(PLAIN);
    expect(await driver(M).countDocuments({})).toBe(0);
  });

  it.runIf(mongooseMajor === 6)('bulkWrite gives the error to a callback', async () => {
    const schema = new Schema({ label: String, phone: String });
    encryption(schema);
    locking(schema);
    const M: AnyModel = mongoose.model(name(), schema);
    const error = await new Promise((resolve) =>
      M.bulkWrite([{ insertOne: { document: { phone: PLAIN } } }], resolve),
    );
    expect(error).toMatchObject(refused);
  });

  it('mongoose.model() fails when it cannot be put in place at all', () => {
    const schema = new Schema({ label: String, phone: String });
    locking(schema);
    encryption(schema);
    expect(() => mongoose.model(name(), schema)).toThrow(expect.objectContaining(refused));
  });
});

describe('without such a plugin', () => {
  // Mongoose 6 and 7.0 cannot make such a model, with or without encryption.
  it.runIf(mongooseMajor > 7)('a field named "collection" keeps working', async () => {
    const schema = new Schema({ label: String, collection: String, phone: String }, {
      suppressReservedKeysWarning: true,
    } as object);
    encryption(schema);
    const M: AnyModel = mongoose.model(name(), schema);
    await M.create({ label: 'x', collection: 'stamps', phone: PLAIN });
    const doc = await M.findOne({ phone: PLAIN });
    expect([doc.get('collection'), doc.phone]).toEqual(['stamps', PLAIN]);
    const [raw] = await driver(M).find().toArray();
    expect(raw.phone).toMatch(ENVELOPE);
    expect(raw.collection).toBe('stamps');
  });

  it('every place of the model holds the same collection', () => {
    const schema = new Schema({ label: String, phone: String });
    encryption(schema);
    const M: AnyModel = mongoose.model(name(), schema);
    expect(new Set(places(M).map(([owner, key]) => owner[key])).size).toBe(1);
  });
});
