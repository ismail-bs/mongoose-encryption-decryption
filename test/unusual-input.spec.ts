/**
 * Input that looks like something else: data with the keys Mongoose and BSON
 * use for their own objects, and Maps or class instances where an update has
 * plain objects. Before 2.1.3 some of these reached MongoDB as plain text.
 * Also number types that MongoDB returns as another type than was written.
 */
import mongoose, { Schema } from 'mongoose';
import { createFieldCipher, createTenantKeyProvider, mongooseEncryptionDecryption } from '../src';
import { documentBinding, numericBindings } from '../src/crypto';
import {
  connect,
  disconnect,
  driver,
  ENVELOPE,
  KEY_1,
  KEY_2,
  mongooseMajor,
  SEARCH_KEY,
  stored,
} from './database';

let counter = 0;
const PLAIN = 'PLAIN-TEXT';
const KEYS = { keys: [{ id: 'k1', key: KEY_1 }], searchKey: SEARCH_KEY };

function model(definition: any, options: any, schemaOptions: any = {}): any {
  const schema = new Schema(definition, schemaOptions);
  schema.plugin(mongooseEncryptionDecryption as any, { ...KEYS, ...options });
  return mongoose.model(`Unusual${++counter}`, schema);
}

const people = (): any =>
  model(
    {
      name: String,
      email: String,
      tags: [String],
      address: { street: String },
      contacts: [{ phone: String }],
      data: Schema.Types.Mixed,
    },
    {
      fields: ['email', 'tags', 'address.street', 'contacts.phone', 'data.secret'],
      searchable: ['email'],
    },
  );

async function expectNoPlainText(M: any): Promise<void> {
  const all = JSON.stringify(await driver(M).find().toArray());
  expect(all).not.toContain(PLAIN);
}

beforeAll(connect);
afterAll(disconnect);

// As a request body holds them.
describe.each(['{"$__":1}', '{"$__":null}', '{"$__":{}}', '{"_bsontype":null}', '{"_bsontype":0}'])(
  'an object with the key %s',
  (json) => {
    const body = (fields: object): any => ({ ...JSON.parse(json), ...fields });

    // Some of these keys are refused by Mongoose, the driver or MongoDB. What
    // counts is that nothing readable is stored.
    // Async, since Mongoose 6 to 8 throw at once instead of rejecting.
    const attempt = async (write: () => Promise<unknown>): Promise<void> => {
      try {
        await write();
      } catch {
        // refused
      }
    };

    test('is encrypted in a Mixed field', async () => {
      const M = people();
      const doc = await M.create({ name: 'a' });
      await attempt(() => M.create({ name: 'b', data: body({ secret: PLAIN }) }));
      await attempt(() =>
        M.updateOne({ _id: doc._id }, { $set: { data: body({ secret: PLAIN }) } }),
      );
      await expectNoPlainText(M);
    });

    test('is encrypted through the collection', async () => {
      const M = people();
      const { _id } = await M.create({ name: 'a' });
      await attempt(() => M.collection.insertOne(body({ email: PLAIN })));
      await attempt(() => M.collection.insertMany([body({ email: PLAIN })]));
      await attempt(() =>
        M.collection.bulkWrite([{ insertOne: { document: body({ email: PLAIN }) } }]),
      );
      await attempt(() =>
        M.collection.updateOne({ _id }, { $set: { address: body({ street: PLAIN }) } }),
      );
      await attempt(() =>
        M.collection.updateOne({ _id }, { $push: { contacts: body({ phone: PLAIN }) } }),
      );
      await attempt(() =>
        M.collection.updateOne(
          { _id },
          { $push: { contacts: { $each: [body({ phone: PLAIN })] } } },
        ),
      );
      await expectNoPlainText(M);
    });
  },
);

test('such a value is encrypted, not dropped, and existing ones are repaired', async () => {
  const M = people();
  const data = { _bsontype: null, secret: 'S' };
  const doc = await M.create({ data });
  expect((await stored(M, doc._id)).data.secret).toMatch(ENVELOPE);
  expect((await M.findById(doc._id).lean()).data).toEqual(data);

  const _id = new mongoose.Types.ObjectId();
  await driver(M).insertOne({ _id, email: PLAIN, data: { ...data, secret: PLAIN } });
  const { fields } = await M.encryptionStatus();
  expect([fields.email.plain, fields['data.secret'].plain]).toEqual([1, 1]);
  await M.reencryptAll();
  await expectNoPlainText(M);
  expect((await M.findOne({ email: PLAIN }).lean()).data.secret).toBe(PLAIN);
});

test('the statics and the field cipher encrypt such an object', () => {
  const body = JSON.parse('{"$__":1,"_bsontype":null,"email":"PLAIN-TEXT"}');
  expect(people().encryptFields(body).email).toMatch(ENVELOPE);
  const cipher = createFieldCipher({ ...KEYS, fields: ['email'] });
  expect((cipher.encrypt(body) as any).email).toMatch(ENVELOPE);
});

test('a prototype from a parsed body does not make an object a BSON value', async () => {
  const M = people();
  const { _id } = await M.create({ name: 'a' });
  const body = JSON.parse('{"__proto__":{"_bsontype":"x"}}');
  const operation = { updateOne: { filter: { _id }, update: { $set: { email: PLAIN } } } };
  await M.collection.bulkWrite([Object.assign({}, body, operation)]);
  await expectNoPlainText(M);
  expect((await M.findById(_id)).email).toBe(PLAIN);
});

test('a strict: false model encrypts a document with such a key', async () => {
  const M = model({ email: String }, { fields: ['email'] }, { strict: false });
  await M.create({ _bsontype: null, email: PLAIN });
  await expectNoPlainText(M);
  expect((await M.findOne().lean()).email).toBe(PLAIN);
});

class Dto {
  constructor(fields: object) {
    Object.assign(this, fields);
  }
}

describe.each<[string, (fields: object) => any]>([
  ['Map', (fields) => new Map(Object.entries(fields))],
  ['class instance', (fields) => new Dto(fields)],
])('a %s in an update', (_name, wrap) => {
  test('as { $each } of $push is encrypted', async () => {
    const M = people();
    const { _id } = await M.create({ name: 'a' });
    await M.collection.updateOne(
      { _id },
      { $push: { contacts: wrap({ $each: [{ phone: PLAIN }] }), tags: wrap({ $each: [PLAIN] }) } },
    );
    await expectNoPlainText(M);
    const found = await M.findById(_id).lean();
    expect(found.contacts[0].phone).toBe(PLAIN);
    expect(found.tags).toEqual([PLAIN]);
  });

  test.each(['$set', '$addFields', '$project'])(
    'in a pipeline with %s is refused',
    async (stage) => {
      const M = people();
      const { _id } = await M.create({ name: 'a' });
      const unsupported = { code: 'ERR_MED_UNSUPPORTED' };
      await expect(
        M.collection.updateOne({ _id }, [{ [stage]: wrap({ email: PLAIN }) }]),
      ).rejects.toMatchObject(unsupported);
      await expect(
        M.collection.updateOne({ _id }, [
          { $set: { name: 'b' } },
          wrap({ [stage]: { email: PLAIN } }),
        ]),
      ).rejects.toMatchObject(unsupported);
      await expectNoPlainText(M);
    },
  );
});

test('$rename names the encrypted field in its error', async () => {
  const M = people();
  await expect(M.updateOne({}, { $rename: { name: 'email' } })).rejects.toThrow('"email"');
  await expect(M.updateOne({}, { $rename: { email: 'name' } })).rejects.toThrow('"email"');
});

test('document.updateOne() with tenantKeys names the tenant from Mongoose 9 on', async () => {
  const provider = createTenantKeyProvider({
    load: async () => ({ keys: [{ id: 'k1', key: KEY_1 }] }),
  });
  const schema = new Schema({ tenantId: String, email: String });
  schema.plugin(mongooseEncryptionDecryption as any, {
    fields: ['email'],
    tenantKeys: { field: 'tenantId', provider },
  });
  const M: any = mongoose.model(`Unusual${++counter}`, schema);
  const doc = await M.create({ tenantId: 'acme', email: 'a' });
  const update = doc.updateOne({ $set: { email: 'b' } });
  if (mongooseMajor >= 9) {
    await update;
    expect((await M.findById(doc._id).lean()).email).toBe('b');
  } else {
    await expect(update.exec()).rejects.toMatchObject({ code: 'ERR_MED_UNSUPPORTED' });
  }
});

test('fields named like properties of every object are ordinary fields', async () => {
  const M = model(
    { toLocaleString: String, email: String },
    { fields: ['toLocaleString', 'email'], searchable: ['email'] },
  );
  const { _id } = await M.create({ toLocaleString: 'a', email: 'b' });
  expect(Object.keys(await stored(M, _id)).filter((key) => key.endsWith('__bidx'))).toEqual([
    'email__bidx',
  ]);
  expect(() => model({ email: String }, { fields: ['constructor'] })).toThrow('constructor');
});

const Types: any = Schema.Types;

describe('numbers that MongoDB returns as another type', () => {
  // BigInt came with Mongoose 7.5, Double with 8.8.
  const ids: [string, any, any][] = [
    ['BigInt', Types.BigInt, () => BigInt(5)],
    ['BigInt (2^53)', Types.BigInt, () => BigInt('9007199254740992')],
    ['BigInt (large)', Types.BigInt, () => BigInt('9007199254740993')],
    ['Double', Types.Double, () => 5.5],
    ['Double (whole)', Types.Double, () => 5],
    ['Number', Number, () => 5],
  ];

  test.each(ids.filter(([, type]) => type))(
    'a value bound to a %s _id can be read, updated and re-encrypted',
    async (_name, type, make) => {
      const options = { fields: ['email'], bindToDocument: 'require' };
      const M = model({ _id: type, email: String }, options);
      const doc = await M.create({ _id: make(), email: 'a' });
      expect((await M.findOne()).email).toBe('a');
      expect((await M.findOne().lean()).email).toBe('a');
      await M.updateOne({ _id: make() }, { $set: { email: 'b' } });
      expect((await M.findById(make())).email).toBe('b');
      doc.email = 'c';
      await doc.save();

      const schema = new Schema({ _id: type, email: String }, { collection: M.collection.name });
      const keys = [{ id: 'k2', key: KEY_2 }, ...KEYS.keys];
      schema.plugin(mongooseEncryptionDecryption as any, { ...options, keys });
      const Rotated: any = mongoose.model(`Unusual${++counter}`, schema);
      await Rotated.reencryptAll();
      expect((await driver(M).findOne()).email).toMatch(/^med2d\.k2\./);
      expect((await Rotated.findOne().lean()).email).toBe('c');
    },
  );

  test('the binding still tells different documents apart', async () => {
    const M = model({ _id: Number, email: String }, { fields: ['email'], bindToDocument: true });
    await M.create({ _id: 5, email: 'a' });
    const { email } = await driver(M).findOne({ _id: 5 });
    for (const _id of [6, 5.5, '5', new mongoose.Types.Decimal128('5')]) {
      await driver(M).deleteMany({});
      await driver(M).insertOne({ _id, email });
      await expect(M.findOne().lean()).rejects.toMatchObject({ code: 'ERR_MED_DECRYPT' });
    }
  });

  test('only equal numbers share a binding', () => {
    const hex = (id: unknown): string[] => numericBindings(id).map((each) => each.toString('hex'));
    const large = BigInt('9007199254740993'); // a double would round it to ...992
    expect(hex(large)).toContain(documentBinding(large).toString('hex'));
    expect(hex(large)).not.toContain(documentBinding(9007199254740992).toString('hex'));
    expect(hex(large).some((each) => hex(large - BigInt(1)).includes(each))).toBe(false);
    expect(hex(5)).toContain(documentBinding(BigInt(5)).toString('hex'));
    expect(hex('5')).toEqual([]);
    expect(hex(BigInt(10) ** BigInt(400))).toEqual([]);
    expect(hex(new mongoose.Types.ObjectId())).toEqual([]);
  });

  test.runIf(Types.Double)('reencryptAll() keeps a Double field searchable', async () => {
    const M = model(
      { score: Types.Double, scores: [Types.Double] },
      { fields: ['score', 'scores'], searchable: ['score', 'scores'] },
    );
    await M.create({ score: 5.5, scores: [1.5, 2] });
    await driver(M).insertOne({ score: 7.5, scores: [3.5] }); // plain, from before the plugin
    const before = await driver(M).findOne({ score: { $type: 'string' } });
    await M.reencryptAll();
    expect(await driver(M).findOne({ _id: before._id })).toEqual(before);
    for (const filter of [{ score: 5.5 }, { scores: 1.5 }, { scores: 2 }, { score: 7.5 }]) {
      expect(await M.countDocuments(filter)).toBe(1);
    }
  });
});
