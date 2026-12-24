/**
 * Models that Mongoose derives from another model: the same model on another
 * collection (`mongoose.model(name, undefined, collection)`) or connection.
 * They inherit from the first model. Up to 2.1.0, giving them their collection
 * changed the collection of the first model, and of every other derived one.
 */
import mongoose, { Schema } from 'mongoose';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mongooseEncryptionDecryption } from '../src';
import { connect, disconnect, ENVELOPE, KEY_1, SEARCH_KEY, URI } from './database';

type AnyModel = any;

const PLAIN = 'derived model plain text';

let counter = 0;
const name = (): string => `Derived${++counter}`;

beforeAll(connect);
afterAll(disconnect);

function schemaOf(fields: object = {}, options: object = {}): any {
  const schema = new Schema({ label: String, phone: String, ...fields }, options);
  schema.plugin(mongooseEncryptionDecryption, {
    keys: [{ id: 'k1', key: KEY_1 }],
    fields: ['phone'],
    searchable: ['phone'],
    searchKey: SEARCH_KEY,
  });
  return schema;
}

/** The collection at every place where Mongoose keeps it. */
function collections(model: AnyModel): string[] {
  const symbol = Object.getOwnPropertySymbols(mongoose.Model.prototype)
    .concat(Object.getOwnPropertySymbols(model.prototype))
    .find((key) => key.description === 'mongoose#Model#collection')!;
  const document = model.prototype;
  const all = [
    model.collection,
    model.$__collection,
    document.collection,
    document.$collection,
    document[symbol],
  ].map((collection) => `${collection.conn.name}.${collection.name}`);
  return [...new Set(all)];
}

const at = (collection: string, connection = mongoose.connection): string[] => [
  `${connection.name}.${collection}`,
];

/** Writes in every way that takes its collection from a different place. */
async function write(model: AnyModel, label: string): Promise<void> {
  await model.create({ label, phone: PLAIN });
  await model.insertMany([{ label, phone: PLAIN }]);
  await model.bulkWrite([{ insertOne: { document: { label, phone: PLAIN } } }]);
  await model.collection.insertOne({ label, phone: PLAIN });
  await model.updateOne({ label: `${label} upsert` }, { phone: PLAIN }, { upsert: true });
}

/** The labels stored in a collection; checks that every value is encrypted. */
async function labels(collection: string, connection = mongoose.connection): Promise<string[]> {
  const stored = await connection.db!.collection(collection).find().toArray();
  for (const document of stored) {
    expect(document.phone).toMatch(ENVELOPE);
  }
  return stored.map((document) => document.label).sort();
}

const written = (label: string): string[] => [...Array(4).fill(label), `${label} upsert`];

describe('the same model on another collection', () => {
  it('each model keeps its own collection', async () => {
    const model = name();
    const [first, second, third] = [`${model}_1`, `${model}_2`, `${model}_3`];
    const First: AnyModel = mongoose.model(model, schemaOf(), first);
    const Second: AnyModel = mongoose.model(model, undefined, second);
    const Third: AnyModel = mongoose.connection.model(model, undefined, third);
    expect(collections(First)).toEqual(at(first));
    expect(collections(Second)).toEqual(at(second));
    expect(collections(Third)).toEqual(at(third));

    await First.init();
    await write(First, 'one');
    await write(Second, 'two');
    await write(Third, 'three');
    expect(await labels(first)).toEqual(written('one'));
    expect(await labels(second)).toEqual(written('two'));
    expect(await labels(third)).toEqual(written('three'));

    for (const [M, label] of [
      [First, 'one'],
      [Second, 'two'],
      [Third, 'three'],
    ] as const) {
      const found = await M.find({ phone: PLAIN });
      expect(found.map((doc: any) => doc.phone)).toEqual(Array(5).fill(PLAIN));
      expect(new Set(found.map((doc: any) => doc.label.split(' ')[0]))).toEqual(new Set([label]));
      expect((await M.aggregate([{ $match: { label } }]))[0].phone).toBe(PLAIN);
    }
  });

  it('documents and queries made before stay with their collection', async () => {
    const model = name();
    const First: AnyModel = mongoose.model(model, schemaOf(), `${model}_1`);
    const document = new First({ label: 'before', phone: PLAIN });
    mongoose.model(model, undefined, `${model}_2`);
    await document.save();
    expect(await labels(`${model}_1`)).toEqual(['before']);
    expect(await labels(`${model}_2`)).toEqual([]);
  });

  it('hooks of the application run once, on the model that was called', async () => {
    const model = name();
    const seen: AnyModel[] = [];
    const schema = schemaOf();
    schema.pre('insertMany', function (this: any, next: any) {
      seen.push(this);
      if (typeof next === 'function') next();
    });
    const First: AnyModel = mongoose.model(model, schema, `${model}_1`);
    const Second: AnyModel = mongoose.model(model, undefined, `${model}_2`);
    await Second.insertMany([{ label: 'two', phone: PLAIN }]);
    await First.insertMany([{ label: 'one', phone: PLAIN }]);
    expect(seen.map((each) => each.collection.name)).toEqual([`${model}_2`, `${model}_1`]);
    // A failing insertMany of a derived model settles too.
    const id = new mongoose.Types.ObjectId();
    await Second.insertMany([{ _id: id, phone: PLAIN }]);
    await expect(Second.insertMany([{ _id: id, phone: PLAIN }])).rejects.toThrow(/E11000/);
  });

  it('works for a model derived from a derived model', async () => {
    const model = name();
    const First: AnyModel = mongoose.model(model, schemaOf(), `${model}_1`);
    const Second: AnyModel = mongoose.model(model, undefined, `${model}_2`);
    const Third: AnyModel = Second.__subclass(mongoose.connection, null, `${model}_3`);
    await write(Third, 'three');
    expect([First, Second, Third].map(collections)).toEqual([
      at(`${model}_1`),
      at(`${model}_2`),
      at(`${model}_3`),
    ]);
    expect(await labels(`${model}_3`)).toEqual(written('three'));
  });

  it('reencryptAll and encryptionStatus go to the collection of the model', async () => {
    const model = name();
    const First: AnyModel = mongoose.model(model, schemaOf(), `${model}_1`);
    const Second: AnyModel = mongoose.model(model, undefined, `${model}_2`);
    await mongoose.connection
      .db!.collection(`${model}_1`)
      .insertOne({ label: 'plain', phone: PLAIN });
    expect((await First.encryptionStatus()).fields.phone.plain).toBe(1);
    expect((await Second.encryptionStatus()).fields.phone.plain).toBe(0);
    expect((await First.reencryptAll()).updated).toBe(1);
    expect(await labels(`${model}_1`)).toEqual(['plain']);
  });

  it.each(['before', 'after'])(
    'takes the discriminators along, added %s it was derived',
    async (when) => {
      const model = name();
      const kind = name();
      const First: AnyModel = mongoose.model(
        model,
        schemaOf({}, { discriminatorKey: 'kind' }),
        `${model}_1`,
      );
      const add = (): AnyModel => First.discriminator(kind, new Schema({ level: Number }));
      let Child: AnyModel = when === 'before' ? add() : undefined;
      const Second: AnyModel = mongoose.model(model, undefined, `${model}_2`);
      Child ??= add();
      const SecondChild = Second.discriminators[kind];
      expect([First, Child, Second, SecondChild].map(collections)).toEqual([
        at(`${model}_1`),
        at(`${model}_1`),
        at(`${model}_2`),
        at(`${model}_2`),
      ]);
      await write(Child, 'one');
      await write(SecondChild, 'two');
      expect(await labels(`${model}_1`)).toEqual(written('one'));
      expect(await labels(`${model}_2`)).toEqual(written('two'));
      expect((await Child.findOne({ phone: PLAIN })).phone).toBe(PLAIN);
      expect((await SecondChild.findOne({ phone: PLAIN })).phone).toBe(PLAIN);
    },
  );
});

describe('on another connection', () => {
  it('leaves the first model where it is', async () => {
    const other = await mongoose.createConnection(URI, { dbName: 'med_test_derived' }).asPromise();
    try {
      const model = name();
      const First: AnyModel = mongoose.model(model, schemaOf(), `${model}_1`);
      const Second: AnyModel = First.__subclass(other, null, `${model}_1`);
      expect(collections(First)).toEqual(at(`${model}_1`));
      expect(collections(Second)).toEqual(at(`${model}_1`, other));
      await write(First, 'one');
      await write(Second, 'two');
      expect(await labels(`${model}_1`)).toEqual(written('one'));
      expect(await labels(`${model}_1`, other)).toEqual(written('two'));
    } finally {
      await other.dropDatabase();
      await other.close();
    }
  });

  it.runIf(typeof (mongoose.Model as any).useConnection === 'function')(
    'a discriminator that moves leaves its base where it is',
    async () => {
      const other = await mongoose
        .createConnection(URI, { dbName: 'med_test_derived' })
        .asPromise();
      try {
        const collection = name();
        const Base: AnyModel = mongoose.model(
          name(),
          schemaOf({}, { discriminatorKey: 'kind' }),
          collection,
        );
        const Child: AnyModel = Base.discriminator(name(), new Schema({ level: Number }));
        Child.useConnection(other);
        expect(collections(Base)).toEqual(at(collection));
        expect(collections(Child)).toEqual(at(collection, other));
        await write(Base, 'base');
        await write(Child, 'child');
        expect(await labels(collection)).toEqual(written('base'));
        expect(await labels(collection, other)).toEqual(written('child'));
      } finally {
        await other.dropDatabase();
        await other.close();
      }
    },
  );
});

describe('a collection assigned by hand', () => {
  const raw = (collection: string): any => mongoose.connection.collection(collection);

  it('to a document stays with that document, and encrypts', async () => {
    const collection = name();
    const M: AnyModel = mongoose.model(name(), schemaOf(), collection);
    const document = new M({ label: 'x', phone: PLAIN });
    document.$collection = raw(`${collection}_other`);
    expect(collections(M)).toEqual(at(collection));
    await document.$collection.insertOne({ label: 'by hand', phone: PLAIN });
    expect(await labels(`${collection}_other`)).toEqual(['by hand']);
  });

  it('to the model itself still encrypts', async () => {
    const collection = name();
    const M: AnyModel = mongoose.model(name(), schemaOf(), collection);
    M.collection = raw(`${collection}_other`);
    await M.collection.insertOne({ label: 'by hand', phone: PLAIN });
    expect(await labels(`${collection}_other`)).toEqual(['by hand']);
  });
});

describe('with another plugin in front of the collection', () => {
  /** A getter that keeps one collection for each model that inherits it. */
  const other = (schema: any): void => {
    schema.on('init', (model: AnyModel) => {
      const symbol = Object.getOwnPropertySymbols(model.prototype).find(
        (key) => key.description === 'mongoose#Model#collection',
      )!;
      for (const [owner, key] of [
        [model, 'collection'],
        [model, '$__collection'],
        [model.prototype, 'collection'],
        [model.prototype, '$collection'],
        [model.prototype, symbol],
      ] as [any, string | symbol][]) {
        const own = new WeakMap<object, any>([[owner, owner[key]]]);
        Object.defineProperty(owner, key, {
          configurable: true,
          get(this: any) {
            const find = (holder: any): any =>
              own.has(holder) ? own.get(holder) : find(Object.getPrototypeOf(holder));
            return find(this);
          },
          set(this: any, value) {
            own.set(this, value);
          },
        });
      }
    });
  };

  it.each(['before', 'after'])(
    'keeps the collections apart and encrypts, registered %s encryption',
    async (order) => {
      const schema = new Schema({ label: String, phone: String });
      if (order === 'before') other(schema);
      schema.plugin(mongooseEncryptionDecryption, {
        keys: [{ id: 'k1', key: KEY_1 }],
        fields: ['phone'],
      });
      if (order === 'after') other(schema);
      const model = name();
      const First: AnyModel = mongoose.model(model, schema, `${model}_1`);
      const Second: AnyModel = mongoose.model(model, undefined, `${model}_2`);
      await write(First, 'one');
      await write(Second, 'two');
      expect(await labels(`${model}_1`)).toEqual(written('one'));
      expect(await labels(`${model}_2`)).toEqual(written('two'));
      expect((await Second.findOne({ label: 'two' })).phone).toBe(PLAIN);
    },
  );
});
