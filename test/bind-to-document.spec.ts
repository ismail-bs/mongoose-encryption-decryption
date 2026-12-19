/**
 * `bindToDocument`: encrypted values are bound to the `_id` of their
 * document. The attack it stops: someone who can write to the database but
 * has no key copies the encrypted value of one record into another, and the
 * application then shows (or acts on) one user's data on another's record.
 */
import mongoose, { Schema } from 'mongoose';
import {
  DecryptionError,
  EncryptionConfigError,
  EncryptionStatics,
  mongooseEncryptionDecryption,
  UnsupportedOperationError,
} from '../src';
import { connect, disconnect, driver, KEY_1, KEY_2, SEARCH_KEY, stored } from './database';

type AnyModel = mongoose.Model<any> & EncryptionStatics;

const BOUND = /^med2d\.k1\.[A-Za-z0-9_-]+$/;
const KEYS = [{ id: 'k1', key: KEY_1 }];
let counter = 0;
const name = () => `Bind${++counter}`;

function model(
  options: Record<string, any>,
  collection?: string,
  definition: Record<string, any> = { name: String, ssn: String, email: String, status: String },
  schemaOptions: Record<string, any> = {},
): AnyModel {
  const schema = new Schema(definition, schemaOptions);
  schema.plugin(mongooseEncryptionDecryption as any, {
    fields: ['ssn', 'email'],
    keys: KEYS,
    ...options,
  });
  return mongoose.model(name(), schema, collection) as unknown as AnyModel;
}

async function expectNotStored(M: any, text: string): Promise<void> {
  expect(JSON.stringify(await driver(M).find().toArray())).not.toContain(text);
}

beforeAll(connect);
afterAll(disconnect);

describe('bindToDocument', () => {
  test('a value copied into another document fails to decrypt', async () => {
    const User = model({ bindToDocument: true });
    const alice = await User.create({ name: 'alice', ssn: 'ALICE-SSN' });
    const mallory = await User.create({ name: 'mallory', ssn: 'MALLORY-SSN' });
    const aliceSsn = (await stored(User, alice._id)).ssn;
    expect(aliceSsn).toMatch(BOUND);

    // The attacker has write access to the database, not the key.
    await driver(User).updateOne({ _id: mallory._id }, { $set: { ssn: aliceSsn } });
    await expect(User.findById(mallory._id)).rejects.toThrow(DecryptionError);
    await expect(User.findById(mallory._id)).rejects.toThrow(/another document/);
    expect(((await User.findById(alice._id)) as any).ssn).toBe('ALICE-SSN');

    // Renaming the bound value to look unbound does not help either.
    await driver(User).updateOne(
      { _id: mallory._id },
      { $set: { ssn: aliceSsn.replace(/^med2d\./, 'med2.') } },
    );
    await expect(User.findById(mallory._id)).rejects.toThrow(DecryptionError);
  });

  test("an _id of another type that casts to the victim's does not unlock its value", async () => {
    // Found by review: casting the stored _id through the schema let these bind alike.
    const User = model({ bindToDocument: true });
    const alice = await User.create({ name: 'alice', ssn: 'ALICE-SSN' });
    const value = (await stored(User, alice._id)).ssn;
    await driver(User).insertOne({ _id: alice._id.toHexString(), name: 'hex', ssn: value });
    await expect(User.find({ name: 'hex' }).lean()).rejects.toThrow(DecryptionError);

    const ByNumber = model({ bindToDocument: true }, undefined, {
      _id: Number,
      ssn: String,
      email: String,
    });
    await ByNumber.create({ _id: 5, ssn: 'FIVE' });
    const five = (await driver(ByNumber).findOne({ _id: 5 })).ssn;
    await driver(ByNumber).insertOne({ _id: '5', ssn: five });
    // (A filter on _id would be cast back to 5 by Mongoose: read everything.)
    await expect(ByNumber.find().lean()).rejects.toThrow(DecryptionError);
    expect(((await ByNumber.findById(5).lean()) as any).ssn).toBe('FIVE');

    const { Binary } = mongoose.mongo;
    const ByBinary = model({ bindToDocument: true }, undefined, {
      _id: Buffer,
      ssn: String,
      email: String,
    });
    const bytes = Buffer.alloc(16, 3);
    await ByBinary.create({ _id: bytes, ssn: 'BYTES' });
    const copied = (await driver(ByBinary).findOne({})).ssn;
    await driver(ByBinary).insertOne({ _id: new Binary(bytes, 4), ssn: copied });
    await expect(ByBinary.findOne({ _id: new Binary(bytes, 4) }).lean()).rejects.toThrow(
      DecryptionError,
    );
  });

  test('without the option, the same copy would succeed (why the option exists)', async () => {
    const User = model({});
    const alice = await User.create({ name: 'alice', ssn: 'ALICE-SSN' });
    const mallory = await User.create({ name: 'mallory', ssn: 'MALLORY-SSN' });
    const aliceSsn = (await stored(User, alice._id)).ssn;
    await driver(User).updateOne({ _id: mallory._id }, { $set: { ssn: aliceSsn } });
    expect(((await User.findById(mallory._id)) as any).ssn).toBe('ALICE-SSN');
  });

  test('every way of writing a document by _id works', async () => {
    const User = model({ bindToDocument: true });
    const created = await User.create({ name: 'a', ssn: 'SECRET-create' });
    const saved: any = new User({ name: 'b', ssn: 'SECRET-new' });
    await saved.save();
    saved.ssn = 'SECRET-saved';
    await saved.save();
    const [many] = await User.insertMany([{ name: 'c', ssn: 'SECRET-insertMany' }]);
    const bulkId = new mongoose.Types.ObjectId();
    await User.bulkWrite([
      { insertOne: { document: { _id: bulkId, name: 'd', ssn: 'SECRET-bulk' } } },
      { updateOne: { filter: { _id: created._id }, update: { $set: { email: 'SECRET@bulk' } } } },
    ] as any);
    await User.updateOne({ _id: many._id }, { $set: { ssn: 'SECRET-updateOne' } });
    await User.findOneAndUpdate({ _id: { $eq: bulkId } }, { ssn: 'SECRET-foau' });
    await User.findByIdAndUpdate(saved._id, { email: 'SECRET@byId' });
    await User.replaceOne({ _id: created._id }, { name: 'a2', ssn: 'SECRET-replace' });
    const upsertId = new mongoose.Types.ObjectId();
    await User.updateOne({ _id: upsertId }, { $set: { ssn: 'SECRET-upsert' } }, { upsert: true });
    await (await User.findById(many._id))!.updateOne({ email: 'SECRET@docUpdate' });
    // Through the collection of the model: a readable field, any filter.
    await User.collection.updateOne({ _id: String(saved._id) as any }, { $set: { name: 'b2' } });

    await expectNotStored(User, 'SECRET');
    for (const doc of await driver(User).find().toArray()) {
      expect(doc.ssn).toMatch(BOUND);
    }
    const read = async (id: unknown) => (await User.findById(id).lean()) as any;
    expect((await read(created._id)).ssn).toBe('SECRET-replace');
    expect((await read(saved._id)).ssn).toBe('SECRET-saved');
    expect((await read(saved._id)).email).toBe('SECRET@byId');
    expect((await read(many._id)).ssn).toBe('SECRET-updateOne');
    expect((await read(many._id)).email).toBe('SECRET@docUpdate');
    expect((await read(bulkId)).ssn).toBe('SECRET-foau');
    expect((await read(upsertId)).ssn).toBe('SECRET-upsert');
  });

  test('writes that do not name one _id are refused, and nothing is stored', async () => {
    const User = model({ bindToDocument: true });
    const a = await User.create({ name: 'a', status: 'x' });
    const b = await User.create({ name: 'b', status: 'x' });
    await expect(User.updateMany({ status: 'x' }, { ssn: 'SECRET-many' })).rejects.toThrow(
      UnsupportedOperationError,
    );
    await expect(User.updateOne({ name: 'a' }, { ssn: 'SECRET-byName' })).rejects.toThrow(
      /bound to its document/,
    );
    await expect(
      User.updateOne({ _id: { $in: [a._id, b._id] } }, { ssn: 'SECRET-in' }),
    ).rejects.toThrow(UnsupportedOperationError);
    await expect(
      User.updateOne({ name: 'new' }, { ssn: 'SECRET-upsert' }, { upsert: true }),
    ).rejects.toThrow(UnsupportedOperationError);
    // Fields that are not encrypted can still be updated in bulk.
    await User.updateMany({ status: 'x' }, { status: 'y' });
    expect(await User.countDocuments({ status: 'y' })).toBe(2);
    await expectNotStored(User, 'SECRET');
  });

  test('reads: find, lean, cursors, projections without _id, aggregate', async () => {
    const User = model({ bindToDocument: true });
    await User.create([
      { name: 'a', ssn: 'S-a' },
      { name: 'b', ssn: 'S-b' },
    ]);
    expect((await User.find().sort('name')).map((doc: any) => doc.ssn)).toEqual(['S-a', 'S-b']);
    const projected: any = await User.findOne({ name: 'a' }).select('-_id ssn').lean();
    expect(projected).toEqual({ ssn: 'S-a' });
    const excluded: any = await User.findOne({ name: 'b' }).select({ _id: 0, name: 0 }).lean();
    expect(excluded.ssn).toBe('S-b');
    expect(excluded._id).toBeUndefined();
    expect(excluded.name).toBeUndefined();
    // (The `projection` option form keeps _id in plain Mongoose 7.4 too;
    // `.select()` is what removes it.)
    const updated: any = await User.findOneAndUpdate(
      { name: 'a' },
      { $set: { status: 'seen' } },
      { new: true },
    )
      .select('-_id ssn')
      .lean();
    expect(updated).toEqual({ ssn: 'S-a' });
    const viaCursor: string[] = [];
    for await (const doc of User.find().sort('name').cursor()) {
      viaCursor.push((doc as any).ssn);
    }
    expect(viaCursor).toEqual(['S-a', 'S-b']);
    const aggregated = await User.aggregate([{ $match: { name: 'a' } }]);
    expect(aggregated[0].ssn).toBe('S-a');
    await expect(User.aggregate([{ $project: { _id: 0, ssn: 1 } }])).rejects.toThrow(/keep _id/);
    await expect(User.distinct('ssn')).rejects.toThrow(UnsupportedOperationError);
    expect(await User.distinct('name')).toEqual(['a', 'b']);
  });

  test('turning it on for existing data, then binding it and requiring it', async () => {
    const collection = `bind_migrate_${counter}`;
    const Before = model({}, collection);
    const old = await Before.create({ name: 'old', ssn: 'OLD-SSN' });
    expect((await stored(Before, old._id)).ssn).toMatch(/^med2\.k1\./);

    const During = model({ bindToDocument: true }, collection);
    expect(((await During.findById(old._id)) as any).ssn).toBe('OLD-SSN');
    const Strict = model({ bindToDocument: 'require' }, collection);
    await expect(Strict.findById(old._id)).rejects.toThrow(/not bound/);

    expect(await During.reencryptAll()).toMatchObject({ scanned: 1, updated: 1 });
    expect((await stored(During, old._id)).ssn).toMatch(BOUND);
    expect(((await Strict.findById(old._id)) as any).ssn).toBe('OLD-SSN');
    expect(await During.reencryptAll()).toMatchObject({ updated: 0 });
  });

  test('key rotation keeps values bound, also when the option is off', async () => {
    const collection = `bind_rotate_${counter}`;
    const Bound = model({ bindToDocument: true }, collection);
    const doc = await Bound.create({ name: 'r', ssn: 'ROTATE' });
    const rotated = [
      { id: 'k2', key: KEY_2 },
      { id: 'k1', key: KEY_1 },
    ];
    const Off = model({ keys: rotated }, collection);
    expect(((await Off.findById(doc._id)) as any).ssn).toBe('ROTATE');
    await Off.reencryptAll();
    expect((await stored(Off, doc._id)).ssn).toMatch(/^med2d\.k2\./);
    expect(((await Off.findById(doc._id)) as any).ssn).toBe('ROTATE');
  });

  test('works with searchable fields, string and number _ids', async () => {
    const Search = model({
      bindToDocument: true,
      searchable: ['email'],
      searchKey: SEARCH_KEY,
    });
    await Search.create({ name: 's', email: 'find@me' });
    expect(((await Search.findOne({ email: 'find@me' })) as any).name).toBe('s');

    const ByString = model({ bindToDocument: true }, undefined, {
      _id: String,
      ssn: String,
      email: String,
    });
    await ByString.create({ _id: 'user-1', ssn: 'STR' });
    await ByString.updateOne({ _id: 'user-1' }, { email: 'e@str' });
    expect(((await ByString.findById('user-1').lean()) as any).email).toBe('e@str');

    const ByNumber = model({ bindToDocument: true }, undefined, {
      _id: Number,
      ssn: String,
      email: String,
    });
    await ByNumber.create({ _id: 7, ssn: 'NUM' });
    expect(((await ByNumber.findById('7').lean()) as any).ssn).toBe('NUM');
  });

  test('statics: encryptFields needs _id, decryptFields uses it', async () => {
    const User = model({ bindToDocument: true });
    const id = new mongoose.Types.ObjectId();
    const encrypted: any = User.encryptFields({ _id: id, ssn: 'STATIC' });
    expect(encrypted.ssn).toMatch(BOUND);
    expect((User.decryptFields({ ...encrypted }) as any).ssn).toBe('STATIC');
    expect(() => User.decryptFields({ ...encrypted, _id: new mongoose.Types.ObjectId() })).toThrow(
      DecryptionError,
    );
    expect(() => User.encryptFields({ ssn: 'no id' })).toThrow(UnsupportedOperationError);
  });

  test('configuration errors', () => {
    expect(() => model({ bindToDocument: 'yes' })).toThrow(EncryptionConfigError);
    expect(() =>
      model({ keys: undefined, privateKey: 'fake', writeFormat: 'v1', bindToDocument: true }),
    ).toThrow(/needs the v2 format/);
  });
});
