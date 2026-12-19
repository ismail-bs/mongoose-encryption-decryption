/**
 * `encryptAllExcept`: every field of the schema is encrypted except the
 * listed ones. The point of the option is that a mistake (a forgotten field,
 * a typo, a field added later) never leaves data readable: each test below
 * checks one such mistake.
 */
import mongoose, { Schema } from 'mongoose';
import {
  EncryptionConfigError,
  EncryptionStatics,
  mongooseEncryptionDecryption,
  UnsupportedOperationError,
} from '../src';
import { connect, disconnect, driver, ENVELOPE, KEY_1, SEARCH_KEY, stored } from './database';

type AnyModel = mongoose.Model<any> & EncryptionStatics;

let counter = 0;
const name = () => `AllExcept${++counter}`;
const KEYS = [{ id: 'k1', key: KEY_1 }];

function createModel(
  definition: Record<string, any>,
  options: Record<string, any>,
  schemaOptions: Record<string, any> = {},
): AnyModel {
  const schema = new Schema(definition, schemaOptions);
  schema.plugin(mongooseEncryptionDecryption as any, { keys: KEYS, ...options });
  return mongoose.model(name(), schema) as unknown as AnyModel;
}

beforeAll(connect);
afterAll(disconnect);

describe('encryptAllExcept', () => {
  test('encrypts every field but the listed ones, _id and __v', async () => {
    const User = createModel(
      {
        name: String,
        email: String,
        ssn: String,
        age: Number,
        tags: [String],
        status: String,
        address: { street: String, city: String },
        profile: new Schema({ bio: String, site: String }),
        contacts: [{ label: String, phone: String }],
        notes: Schema.Types.Mixed,
      },
      { encryptAllExcept: ['name', 'status', 'address.city', 'contacts.label'] },
    );
    const doc = await User.create({
      name: 'Alice',
      email: 'a@x.com',
      ssn: '123',
      age: 40,
      tags: ['t1'],
      status: 'active',
      address: { street: 'Main St', city: 'Oslo' },
      profile: { bio: 'hi', site: 'x.com' },
      contacts: [{ label: 'home', phone: '555' }],
      notes: { any: 'thing' },
    });
    const raw = await stored(User, doc._id);
    expect(raw.name).toBe('Alice');
    expect(raw.status).toBe('active');
    expect(raw.address.city).toBe('Oslo');
    expect(raw.contacts[0].label).toBe('home');
    expect(raw.__v).toBe(0);
    for (const value of [
      raw.email,
      raw.ssn,
      raw.age,
      raw.tags[0],
      raw.address.street,
      raw.profile.bio,
      raw.profile.site,
      raw.contacts[0].phone,
      raw.notes,
    ]) {
      expect(value).toMatch(ENVELOPE);
    }
    expect(typeof raw.profile._id === 'object').toBe(true); // subdocument ids stay readable
    const back: any = await User.findById(doc._id).lean();
    expect(back.email).toBe('a@x.com');
    expect(back.age).toBe(40);
    expect(back.contacts[0].phone).toBe('555');
    expect(back.notes).toEqual({ any: 'thing' });
    // A readable field can be queried and sorted as usual.
    expect(await User.countDocuments({ status: 'active' })).toBe(1);
  });

  test('a field added to the schema later is encrypted without listing it', async () => {
    const before = createModel({ name: String, email: String }, { encryptAllExcept: ['name'] });
    const after = createModel(
      { name: String, email: String, passportNumber: String },
      { encryptAllExcept: ['name'] },
    );
    const doc = await after.create({ name: 'n', email: 'e@x', passportNumber: 'X1234567' });
    expect((await stored(after, doc._id)).passportNumber).toMatch(ENVELOPE);
    expect(((await after.findById(doc._id)) as any).passportNumber).toBe('X1234567');
    expect(before.schema.path('passportNumber')).toBeUndefined();
  });

  test('a typo in the list is refused instead of encrypting the intended field silently', () => {
    expect(() =>
      createModel({ name: String, status: String }, { encryptAllExcept: ['stauts'] }),
    ).toThrow(/"stauts" in "encryptAllExcept" is not a field/);
  });

  test('a schema that is not strict is refused (undeclared fields would be readable)', () => {
    expect(() =>
      createModel({ name: String }, { encryptAllExcept: [] }, { strict: false }),
    ).toThrow(EncryptionConfigError);
  });

  test('cannot be combined with fields or encodedFields', () => {
    expect(() => createModel({ name: String }, { encryptAllExcept: [], fields: ['name'] })).toThrow(
      /only one of/,
    );
    expect(() => createModel({ _id: String }, { encryptAllExcept: [] })).toThrow(/leaves no field/);
    expect(() => createModel({ name: String }, { encryptAllExcept: 'name' })).toThrow(
      /list of field paths/,
    );
  });

  test('an index on a field that is not listed fails at startup, with a hint', () => {
    expect(() =>
      createModel(
        { name: String, email: { type: String, index: true } },
        {
          encryptAllExcept: ['name'],
        },
      ),
    ).toThrow(/encryptAllExcept/);
  });

  test('sorting or range queries on an encrypted field fail loudly', async () => {
    const M = createModel({ name: String, createdOn: Date }, { encryptAllExcept: ['name'] });
    await M.create({ name: 'a', createdOn: new Date() });
    await expect(M.find().sort({ createdOn: -1 })).rejects.toThrow(UnsupportedOperationError);
    await expect(M.find({ createdOn: { $gt: new Date(0) } })).rejects.toThrow(
      UnsupportedOperationError,
    );
  });

  test('timestamps stay readable (Mongoose writes them and they are sorted by)', async () => {
    const M = createModel(
      { name: String, email: String },
      { encryptAllExcept: ['name'] },
      { timestamps: { createdAt: 'created', updatedAt: true } },
    );
    const doc = await M.create({ name: 'a', email: 'SECRET@ts' });
    await M.updateOne({ _id: doc._id }, { $set: { email: 'SECRET@ts2' } });
    const raw = await stored(M, doc._id);
    expect(raw.created).toBeInstanceOf(Date);
    expect(raw.updatedAt).toBeInstanceOf(Date);
    expect(raw.email).toMatch(ENVELOPE);
    expect((await M.find().sort({ created: -1 })).length).toBe(1);
  });

  test('updates of any field are encrypted', async () => {
    const M = createModel(
      { name: String, email: String, address: { street: String } },
      { encryptAllExcept: ['name'] },
    );
    const doc = await M.create({ name: 'n', email: 'e@x' });
    await M.updateOne(
      { _id: doc._id },
      { $set: { email: 'SECRET@x', 'address.street': 'SECRET st' } },
    );
    await M.updateMany({}, { address: { street: 'SECRET 2' } });
    const all = JSON.stringify(await driver(M).find().toArray());
    expect(all).not.toContain('SECRET');
    expect(((await M.findById(doc._id).lean()) as any).address.street).toBe('SECRET 2');
  });

  test('searchable works with encryptAllExcept', async () => {
    const M = createModel(
      { name: String, email: String },
      { encryptAllExcept: ['name'], searchable: ['email'], searchKey: SEARCH_KEY },
    );
    await M.create({ name: 'n', email: 'find@me' });
    expect(((await M.findOne({ email: 'find@me' })) as any).name).toBe('n');
  });

  test('a discriminator that adds fields is refused, so they are not stored readable', () => {
    const base = new Schema({ name: String, email: String }, { discriminatorKey: 'kind' });
    base.plugin(mongooseEncryptionDecryption as any, { keys: KEYS, encryptAllExcept: ['name'] });
    const Base = mongoose.model(name(), base);
    expect(() => Base.discriminator(name(), new Schema({ salary: Number }))).toThrow(
      /"salary" are not covered by "encryptAllExcept"/,
    );
  });

  test('a discriminator with the plugin on its own schema is accepted', async () => {
    const base = new Schema({ name: String, email: String }, { discriminatorKey: 'kind' });
    base.plugin(mongooseEncryptionDecryption as any, { keys: KEYS, encryptAllExcept: ['name'] });
    const Base = mongoose.model(name(), base);
    const childSchema = new Schema({ level: Number, salary: Number });
    childSchema.plugin(mongooseEncryptionDecryption as any, {
      keys: KEYS,
      encryptAllExcept: ['level'],
    });
    const Child: any = Base.discriminator(name(), childSchema);
    const doc = await Child.create({ name: 'c', email: 'c@x', level: 3, salary: 100 });
    const raw = await stored(Child, doc._id);
    expect(raw.name).toBe('c');
    expect(raw.level).toBe(3);
    expect(raw.salary).toMatch(ENVELOPE);
    expect(raw.email).toMatch(ENVELOPE);
    expect(((await Base.findById(doc._id).lean()) as any).salary).toBe(100);
    expect(((await Child.findById(doc._id).lean()) as any).email).toBe('c@x');
  });
});
