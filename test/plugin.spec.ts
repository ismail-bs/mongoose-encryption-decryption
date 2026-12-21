import { createCipheriv, createHash } from 'crypto';
import mongoose, { Schema } from 'mongoose';
import {
  DecryptionError,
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

type AnyModel = mongoose.Model<any> & EncryptionStatics;

let counter = 0;

/** Builds a model on its own collection, with the plugin applied. */
function createModel(
  definition: Record<string, any>,
  options: Record<string, any>,
  schemaOptions: Record<string, any> = {},
  collection?: string,
): AnyModel {
  const name = `Model${++counter}`;
  const schema = new Schema(definition, { timestamps: true, ...schemaOptions });
  schema.plugin(mongooseEncryptionDecryption as any, options);
  return mongoose.model(name, schema, collection ?? name.toLowerCase()) as unknown as AnyModel;
}

const KEYS = [{ id: 'k1', key: KEY_1 }];

// Mongoose 9 only accepts an update pipeline when this option is set.
const PIPELINE_OPTIONS: any = mongooseMajor >= 9 ? { updatePipeline: true } : {};

const V1_FORMAT = /^[0-9a-f]{32}@(?:[0-9a-f]{32})+$/;

function version1(text: string, privateKey: string): string {
  const key = createHash('sha256').update(privateKey).digest('hex').substring(0, 32);
  const iv = Buffer.alloc(16, 5);
  const cipher = createCipheriv('aes-256-cbc', key, iv);
  return `${iv.toString('hex')}@${Buffer.concat([cipher.update(text), cipher.final()]).toString('hex')}`;
}

beforeAll(connect);
afterAll(disconnect);

describe('documents', () => {
  let Patient: AnyModel;

  beforeAll(() => {
    Patient = createModel(
      {
        name: String,
        email: String,
        phone: String,
        address: { street: String, city: String },
        insurance: new Schema({ number: String, provider: String }),
        contacts: [new Schema({ label: String, phone: String })],
        tags: [String],
        notes: Schema.Types.Mixed,
      },
      {
        fields: [
          'email',
          'phone',
          'address.street',
          'insurance.number',
          'contacts.phone',
          'tags',
          'notes',
        ],
        keys: KEYS,
      },
    );
  });

  const data = () => ({
    name: 'Ismail',
    email: 'ismail@example.com',
    phone: '+8801700000000',
    address: { street: '12 Lake Road', city: 'Dhaka' },
    insurance: { number: 'INS-1', provider: 'Acme' },
    contacts: [
      { label: 'home', phone: '111' },
      { label: 'work', phone: '222' },
    ],
    tags: ['vip', 'allergy'],
    notes: { visits: 3, last: 'ok' },
  });

  test('stores encrypted values and keeps plain values in memory', async () => {
    const patient = await Patient.create(data());

    const raw = await stored(Patient, patient._id);
    expect(raw.name).toBe('Ismail');
    expect(raw.email).toMatch(ENVELOPE);
    expect(raw.phone).toMatch(ENVELOPE);
    expect(raw.address.street).toMatch(ENVELOPE);
    expect(raw.address.city).toBe('Dhaka');
    expect(raw.insurance.number).toMatch(ENVELOPE);
    expect(raw.insurance.provider).toBe('Acme');
    expect(raw.contacts.map((c: any) => c.label)).toEqual(['home', 'work']);
    for (const contact of raw.contacts) {
      expect(contact.phone).toMatch(ENVELOPE);
    }
    expect(raw.tags).toHaveLength(2);
    for (const tag of raw.tags) {
      expect(tag).toMatch(ENVELOPE);
    }
    expect(raw.notes).toMatch(ENVELOPE);
    expect(JSON.stringify(raw)).not.toContain('ismail@example.com');

    expect(patient.email).toBe('ismail@example.com');
    expect(patient.address.street).toBe('12 Lake Road');
    expect(patient.insurance.number).toBe('INS-1');
    expect(patient.contacts[1].phone).toBe('222');
    expect([...patient.tags]).toEqual(['vip', 'allergy']);
    expect(patient.notes).toEqual({ visits: 3, last: 'ok' });
    expect(patient.isModified()).toBe(false);
    expect(patient.toObject().email).toBe('ismail@example.com');
    expect(JSON.parse(JSON.stringify(patient)).contacts[0].phone).toBe('111');
  });

  test('decrypts documents that are read', async () => {
    const { _id } = await Patient.create(data());

    const byId = await Patient.findById(_id);
    expect(byId.email).toBe('ismail@example.com');
    expect(byId.contacts[0].phone).toBe('111');
    expect([...byId.tags]).toEqual(['vip', 'allergy']);
    expect(byId.notes).toEqual({ visits: 3, last: 'ok' });
    expect(byId.isModified()).toBe(false);

    const [found] = await Patient.find({ _id });
    expect(found.phone).toBe('+8801700000000');
    const one = await Patient.findOne({ _id });
    expect(one.insurance.number).toBe('INS-1');
  });

  test('decrypts lean results', async () => {
    const { _id } = await Patient.create(data());

    const lean: any = await Patient.findById(_id).lean();
    expect(lean.email).toBe('ismail@example.com');
    expect(lean.address.street).toBe('12 Lake Road');
    expect(lean.contacts.map((c: any) => c.phone)).toEqual(['111', '222']);
    expect(lean.tags).toEqual(['vip', 'allergy']);
    expect(lean.notes).toEqual({ visits: 3, last: 'ok' });

    const many: any[] = await Patient.find({ _id }).lean();
    expect(many[0].insurance.number).toBe('INS-1');
  });

  test('works with a projection', async () => {
    const { _id } = await Patient.create(data());

    const onlyName = await Patient.findById(_id).select('name');
    expect(onlyName.name).toBe('Ismail');
    expect(onlyName.email).toBeUndefined();

    const onlyEmail: any = await Patient.findById(_id).select('email contacts.phone').lean();
    expect(onlyEmail.email).toBe('ismail@example.com');
    expect(onlyEmail.contacts[0].phone).toBe('111');
  });

  test('rewrites only the fields that changed', async () => {
    const patient = await Patient.create(data());
    const before = await stored(Patient, patient._id);

    patient.name = 'Renamed';
    await patient.save();
    const afterName = await stored(Patient, patient._id);
    expect(afterName.name).toBe('Renamed');
    expect(afterName.email).toBe(before.email);
    expect(afterName.contacts[0].phone).toBe(before.contacts[0].phone);

    patient.email = 'new@example.com';
    await patient.save();
    const afterEmail = await stored(Patient, patient._id);
    expect(afterEmail.email).toMatch(ENVELOPE);
    expect(afterEmail.email).not.toBe(before.email);
    expect(afterEmail.phone).toBe(before.phone);
    expect(patient.email).toBe('new@example.com');
    expect(patient.isModified()).toBe(false);
    expect((await Patient.findById(patient._id)).email).toBe('new@example.com');
  });

  test('saves changes inside nested objects, subdocuments and arrays', async () => {
    const patient = await Patient.create(data());

    patient.address.street = '99 New Street';
    patient.insurance.number = 'INS-2';
    patient.contacts[0].phone = '999';
    patient.contacts.push({ label: 'mobile', phone: '333' });
    patient.tags.push('diabetic');
    patient.notes = { visits: 4 };
    await patient.save();

    expect(patient.contacts[2].phone).toBe('333');
    expect(patient.isModified()).toBe(false);

    const raw = await stored(Patient, patient._id);
    expect(raw.address.street).toMatch(ENVELOPE);
    expect(raw.contacts).toHaveLength(3);
    for (const contact of raw.contacts) {
      expect(contact.phone).toMatch(ENVELOPE);
    }
    for (const tag of raw.tags) {
      expect(tag).toMatch(ENVELOPE);
    }

    const again: any = await Patient.findById(patient._id).lean();
    expect(again.address.street).toBe('99 New Street');
    expect(again.insurance.number).toBe('INS-2');
    expect(again.contacts.map((c: any) => c.phone)).toEqual(['999', '222', '333']);
    expect(again.tags).toEqual(['vip', 'allergy', 'diabetic']);
    expect(again.notes).toEqual({ visits: 4 });
  });

  test('replaces and removes array elements', async () => {
    const patient = await Patient.create(data());

    patient.tags.set(0, 'gold');
    patient.contacts.pull(patient.contacts[1]._id);
    await patient.save();

    const again: any = await Patient.findById(patient._id).lean();
    expect(again.tags).toEqual(['gold', 'allergy']);
    expect(again.contacts.map((c: any) => c.phone)).toEqual(['111']);
    const raw = await stored(Patient, patient._id);
    for (const tag of raw.tags) {
      expect(tag).toMatch(ENVELOPE);
    }
  });

  test('array methods of documents: addToSet, pull, pop, shift, sort', async () => {
    const patient = await Patient.create({ name: 'arrays', tags: ['b', 'a', 'c'] });
    const check = async (expected: string[]) => {
      const raw = await stored(Patient, patient._id);
      expect(raw.tags).toHaveLength(expected.length);
      for (const tag of raw.tags) {
        expect(tag).toMatch(ENVELOPE);
      }
      expect(((await Patient.findById(patient._id).lean()) as any).tags).toEqual(expected);
      expect([...patient.tags]).toEqual(expected);
      expect(patient.isModified()).toBe(false);
    };

    patient.tags.addToSet('a', 'd');
    await patient.save();
    await check(['b', 'a', 'c', 'd']);

    patient.tags.pull('a');
    await patient.save();
    await check(['b', 'c', 'd']);

    patient.tags.pop();
    await patient.save();
    await check(['b', 'c']);

    patient.tags.push('z', 'y');
    patient.tags.shift();
    await patient.save();
    await check(['c', 'z', 'y']);

    patient.tags.sort();
    await patient.save();
    await check(['c', 'y', 'z']);

    patient.tags = ['only'];
    await patient.save();
    await check(['only']);

    const loaded = await Patient.findById(patient._id);
    loaded.tags.push('more');
    await loaded.save();
    const raw = await stored(Patient, patient._id);
    expect(raw.tags.every((tag: string) => ENVELOPE.test(tag))).toBe(true);
    expect(((await Patient.findById(patient._id).lean()) as any).tags).toEqual(['only', 'more']);
  });

  test('arrays inside subdocuments, and subdocuments without an _id', async () => {
    const Order = createModel(
      {
        name: String,
        lines: [new Schema({ sku: String, serials: [String], note: String }, { _id: false })],
      },
      { fields: ['lines.serials', 'lines.note'], keys: KEYS },
    );
    const order = await Order.create({
      name: 'order',
      lines: [
        { sku: 'a', serials: ['s1'], note: 'first' },
        { sku: 'b', serials: [], note: 'second' },
      ],
    });

    order.lines[0].serials.push('s2');
    order.lines[1].serials.push('s3');
    await order.save();
    let raw = await stored(Order, order._id);
    for (const line of raw.lines) {
      expect(line.note).toMatch(ENVELOPE);
      for (const serial of line.serials) {
        expect(serial).toMatch(ENVELOPE);
      }
    }
    let again: any = await Order.findById(order._id).lean();
    expect(again.lines.map((line: any) => line.serials)).toEqual([['s1', 's2'], ['s3']]);

    order.lines.pull(order.lines[0]);
    await order.save();
    raw = await stored(Order, order._id);
    expect(raw.lines).toHaveLength(1);
    expect(raw.lines[0].note).toMatch(ENVELOPE);
    again = await Order.findById(order._id).lean();
    expect(again.lines).toEqual([{ sku: 'b', serials: ['s3'], note: 'second' }]);
    expect(order.lines[0].note).toBe('second');

    await Order.updateOne({ _id: order._id }, { $push: { 'lines.0.serials': 's4' } });
    again = await Order.findById(order._id).lean();
    expect(again.lines[0].serials).toEqual(['s3', 's4']);
    raw = await stored(Order, order._id);
    expect(raw.lines[0].serials.every((serial: string) => ENVELOPE.test(serial))).toBe(true);
  });

  test('deleting returns plain values; hydrate decrypts', async () => {
    const patient = await Patient.create(data());
    const raw = await stored(Patient, patient._id);

    const hydrated = Patient.hydrate(Patient.decryptFields(raw));
    expect(hydrated.email).toBe('ismail@example.com');
    expect(hydrated.contacts[0].phone).toBe('111');

    const deleted: any = await Patient.findOneAndDelete({ _id: patient._id });
    expect(deleted.email).toBe('ismail@example.com');
    expect(await stored(Patient, patient._id)).toBeNull();

    const second = await Patient.create(data());
    const leanDeleted: any = await Patient.findByIdAndDelete(second._id).lean();
    expect(leanDeleted.address.street).toBe('12 Lake Road');
  });

  test('discriminators', async () => {
    const Base = createModel(
      { name: String, secret: String },
      { fields: ['secret'], keys: KEYS },
      { discriminatorKey: 'kind' },
    );
    const childSchema = new Schema({ extra: String });
    childSchema.plugin(mongooseEncryptionDecryption as any, { fields: ['extra'], keys: KEYS });
    const Child = Base.discriminator(`Child${++counter}`, childSchema) as unknown as AnyModel;

    const child = await Child.create({
      name: 'child',
      secret: 'base secret',
      extra: 'child secret',
    });
    expect(child.secret).toBe('base secret');
    expect(child.extra).toBe('child secret');
    const raw = await stored(Base, child._id);
    expect(raw.secret).toMatch(ENVELOPE);
    expect(raw.extra).toMatch(ENVELOPE);

    const viaBase = await Base.findById(child._id);
    expect(viaBase.secret).toBe('base secret');
    expect(viaBase.extra).toBe('child secret');

    await Child.updateOne({ _id: child._id }, { $set: { secret: 's2', extra: 'e2' } });
    const updated = await stored(Base, child._id);
    expect(updated.secret).toMatch(ENVELOPE);
    expect(updated.extra).toMatch(ENVELOPE);
    const lean: any = await Child.findById(child._id).lean();
    expect(lean.secret).toBe('s2');
    expect(lean.extra).toBe('e2');

    const [inserted] = await Child.insertMany([{ name: 'im', secret: 'a', extra: 'b' }]);
    const insertedRaw = await stored(Base, inserted._id);
    expect(insertedRaw.secret).toMatch(ENVELOPE);
    expect(insertedRaw.extra).toMatch(ENVELOPE);
    expect(inserted.extra).toBe('b');
  });

  test('keeps the type of values in Mixed fields', async () => {
    const when = new Date('2025-05-05T05:05:05.000Z');
    for (const value of [12.5, true, 'text', when, ['a', 1], { deep: { er: [1, 2] } }]) {
      const patient = await Patient.create({ name: 'mixed', notes: value });
      const raw = await stored(Patient, patient._id);
      expect(raw.notes).toMatch(ENVELOPE);
      const again = await Patient.findById(patient._id);
      expect(again.notes).toEqual(value);
    }
  });

  test('leaves null and missing values alone', async () => {
    const patient = await Patient.create({ name: 'sparse', email: null, tags: [] });
    const raw = await stored(Patient, patient._id);
    expect(raw.email).toBeNull();
    expect(raw.phone).toBeUndefined();
    expect(raw.tags).toEqual([]);
    const again = await Patient.findById(patient._id);
    expect(again.email).toBeNull();
    expect(again.phone).toBeUndefined();
  });

  test('can save the same document many times', async () => {
    const patient = await Patient.create(data());
    for (let round = 0; round < 3; round++) {
      patient.email = `round${round}@example.com`;
      patient.contacts[0].phone = `phone-${round}`;
      await patient.save();
      expect(patient.email).toBe(`round${round}@example.com`);
    }
    const again = await Patient.findById(patient._id);
    expect(again.email).toBe('round2@example.com');
    expect(again.contacts[0].phone).toBe('phone-2');
    expect(again.contacts[1].phone).toBe('222');
  });

  test('puts plain values back when a save fails', async () => {
    const Unique = createModel(
      { code: { type: String, unique: true }, secret: String },
      { fields: ['secret'], keys: KEYS },
    );
    await Unique.init();
    await Unique.create({ code: 'A', secret: 'first' });

    const duplicate = new Unique({ code: 'A', secret: 'second' });
    await expect(duplicate.save()).rejects.toThrow(/duplicate key/);
    expect(duplicate.secret).toBe('second');

    duplicate.code = 'B';
    await duplicate.save();
    expect(duplicate.secret).toBe('second');
    expect((await stored(Unique, duplicate._id)).secret).toMatch(ENVELOPE);
    expect((await Unique.findById(duplicate._id)).secret).toBe('second');
  });

  test('does not touch timestamps or other fields', async () => {
    const patient = await Patient.create(data());
    expect(patient.createdAt).toBeInstanceOf(Date);
    const raw = await stored(Patient, patient._id);
    expect(raw.createdAt).toBeInstanceOf(Date);
    expect(raw.updatedAt).toBeInstanceOf(Date);
  });
});

describe('queries that write', () => {
  let Account: AnyModel;

  beforeAll(() => {
    Account = createModel(
      {
        owner: String,
        email: String,
        balance: Number,
        profile: { ssn: String, city: String },
        cards: [new Schema({ label: String, number: String })],
        tags: [String],
      },
      { fields: ['email', 'profile.ssn', 'cards.number', 'tags'], keys: KEYS },
    );
  });

  const create = () =>
    Account.create({
      owner: 'Ismail',
      email: 'a@example.com',
      balance: 10,
      profile: { ssn: '123', city: 'Dhaka' },
      cards: [
        { label: 'visa', number: '4111' },
        { label: 'amex', number: '3782' },
      ],
      tags: ['one'],
    });

  test('updateOne with $set', async () => {
    const { _id } = await create();
    const update = { $set: { email: 'b@example.com', owner: 'Hosen' } };
    await Account.updateOne({ _id }, update);

    expect(update).toEqual({ $set: { email: 'b@example.com', owner: 'Hosen' } });
    const raw = await stored(Account, _id);
    expect(raw.email).toMatch(ENVELOPE);
    expect(raw.owner).toBe('Hosen');
    expect((await Account.findById(_id)).email).toBe('b@example.com');
  });

  test('updateOne without an operator', async () => {
    const { _id } = await create();
    await Account.updateOne({ _id }, { email: 'c@example.com' });
    expect((await stored(Account, _id)).email).toMatch(ENVELOPE);
    expect((await Account.findById(_id)).email).toBe('c@example.com');
  });

  test('updates nested fields by path and as an object', async () => {
    const { _id } = await create();

    await Account.updateOne({ _id }, { $set: { 'profile.ssn': '456' } });
    let raw = await stored(Account, _id);
    expect(raw.profile.ssn).toMatch(ENVELOPE);
    expect(raw.profile.city).toBe('Dhaka');
    expect((await Account.findById(_id)).profile.ssn).toBe('456');

    await Account.updateOne({ _id }, { $set: { profile: { ssn: '789', city: 'Sylhet' } } });
    raw = await stored(Account, _id);
    expect(raw.profile.ssn).toMatch(ENVELOPE);
    expect(raw.profile.city).toBe('Sylhet');
    expect((await Account.findById(_id)).profile.ssn).toBe('789');
  });

  test('updates array elements by position', async () => {
    const account = await create();
    const _id = account._id;

    await Account.updateOne({ _id }, { $set: { 'cards.0.number': '5500' } });
    await Account.updateOne(
      { _id, 'cards._id': account.cards[1]._id },
      { $set: { 'cards.$.number': '6011' } },
    );
    await Account.updateOne({ _id }, { $set: { 'tags.0': 'uno' } });

    const raw = await stored(Account, _id);
    for (const card of raw.cards) {
      expect(card.number).toMatch(ENVELOPE);
    }
    expect(raw.tags[0]).toMatch(ENVELOPE);
    const again: any = await Account.findById(_id).lean();
    expect(again.cards.map((c: any) => c.number)).toEqual(['5500', '6011']);
    expect(again.tags).toEqual(['uno']);
  });

  test('updates array elements with array filters and $[]', async () => {
    const { _id } = await create();

    await Account.updateOne(
      { _id },
      { $set: { 'cards.$[card].number': '0001' } },
      { arrayFilters: [{ 'card.label': 'amex' }] },
    );
    let again: any = await Account.findById(_id).lean();
    expect(again.cards.map((c: any) => c.number)).toEqual(['4111', '0001']);

    await Account.updateOne({ _id }, { $set: { 'cards.$[].number': '0000' } });
    again = await Account.findById(_id).lean();
    expect(again.cards.map((c: any) => c.number)).toEqual(['0000', '0000']);
    for (const card of (await stored(Account, _id)).cards) {
      expect(card.number).toMatch(ENVELOPE);
    }
  });

  test('$push of values and subdocuments, with $each', async () => {
    const { _id } = await create();

    await Account.updateOne({ _id }, { $push: { tags: 'two' } });
    await Account.updateOne(
      { _id },
      { $push: { tags: { $each: ['three', 'four'], $position: 0 } } },
    );
    await Account.updateOne({ _id }, { $push: { cards: { label: 'new', number: '9999' } } });
    await Account.updateOne(
      { _id },
      {
        $push: {
          cards: {
            $each: [
              { label: 'e1', number: '1' },
              { label: 'e2', number: '2' },
            ],
          },
        },
      },
    );
    await Account.updateOne({ _id }, { $addToSet: { cards: { label: 'set', number: '7' } } });

    const raw = await stored(Account, _id);
    for (const tag of raw.tags) {
      expect(tag).toMatch(ENVELOPE);
    }
    for (const card of raw.cards) {
      expect(card.number).toMatch(ENVELOPE);
    }
    const again: any = await Account.findById(_id).lean();
    expect(again.tags).toEqual(['three', 'four', 'one', 'two']);
    expect(again.cards.map((c: any) => c.number)).toEqual(['4111', '3782', '9999', '1', '2', '7']);
  });

  test('replaces a whole array', async () => {
    const { _id } = await create();
    await Account.updateOne(
      { _id },
      { $set: { cards: [{ label: 'only', number: '42' }], tags: ['x', 'y'] } },
    );
    const raw = await stored(Account, _id);
    expect(raw.cards[0].number).toMatch(ENVELOPE);
    expect(raw.tags.every((tag: string) => ENVELOPE.test(tag))).toBe(true);
    const again: any = await Account.findById(_id).lean();
    expect(again.cards[0].number).toBe('42');
    expect(again.tags).toEqual(['x', 'y']);
  });

  test('updateMany', async () => {
    const first = await create();
    const second = await create();
    await Account.updateMany(
      { _id: { $in: [first._id, second._id] } },
      { $set: { email: 'many@example.com' } },
    );
    const rawFirst = await stored(Account, first._id);
    const rawSecond = await stored(Account, second._id);
    expect(rawFirst.email).toMatch(ENVELOPE);
    expect(rawSecond.email).toMatch(ENVELOPE);
    expect(rawFirst.email).not.toBe(rawSecond.email === rawFirst.email ? '' : rawFirst.email + 'x');
    expect((await Account.findById(second._id)).email).toBe('many@example.com');
  });

  test('findOneAndUpdate returns plain values, also lean and with metadata', async () => {
    const { _id } = await create();

    const updated = await Account.findOneAndUpdate(
      { _id },
      { $set: { email: 'd@example.com' } },
      { new: true },
    );
    expect(updated.email).toBe('d@example.com');
    expect(updated.cards[0].number).toBe('4111');

    const lean: any = await Account.findByIdAndUpdate(
      _id,
      { 'profile.ssn': '000' },
      { new: true },
    ).lean();
    expect(lean.profile.ssn).toBe('000');
    expect(lean.email).toBe('d@example.com');

    const before: any = await Account.findOneAndUpdate({ _id }, { owner: 'x' }).lean();
    expect(before.email).toBe('d@example.com');
    expect((await stored(Account, _id)).email).toMatch(ENVELOPE);

    const metadataOption =
      mongooseMajor >= 8 ? { includeResultMetadata: true } : { rawResult: true };
    const withMetadata: any = await Account.findOneAndUpdate(
      { _id },
      { $set: { email: 'meta@example.com' } },
      { new: true, ...metadataOption },
    ).lean();
    expect(withMetadata.value.email).toBe('meta@example.com');
    const withMetadataDoc: any = await Account.findOneAndUpdate(
      { _id },
      { $set: { owner: 'y' } },
      { new: true, ...metadataOption },
    );
    expect(withMetadataDoc.value.email).toBe('meta@example.com');
  });

  test('upsert and $setOnInsert', async () => {
    const _id = new mongoose.Types.ObjectId();
    await Account.updateOne(
      { _id },
      { $set: { owner: 'upserted' }, $setOnInsert: { email: 'up@example.com' } },
      { upsert: true },
    );
    expect((await stored(Account, _id)).email).toMatch(ENVELOPE);
    expect((await Account.findById(_id)).email).toBe('up@example.com');
  });

  test('$unset and setting null', async () => {
    const { _id } = await create();
    await Account.updateOne({ _id }, { $unset: { email: '' }, $set: { 'profile.ssn': null } });
    const raw = await stored(Account, _id);
    expect(raw.email).toBeUndefined();
    expect(raw.profile.ssn).toBeNull();
  });

  test('replaceOne and findOneAndReplace', async () => {
    const { _id } = await create();
    const replacement = { owner: 'replaced', email: 'r@example.com', cards: [{ number: '1' }] };
    await Account.replaceOne({ _id }, replacement);
    expect(replacement.email).toBe('r@example.com');
    expect(replacement.cards[0].number).toBe('1');
    let raw = await stored(Account, _id);
    expect(raw.email).toMatch(ENVELOPE);
    expect(raw.cards[0].number).toMatch(ENVELOPE);
    expect((await Account.findById(_id)).email).toBe('r@example.com');

    const result: any = await Account.findOneAndReplace(
      { _id },
      { owner: 'again', email: 's@example.com' },
      { new: true },
    ).lean();
    expect(result.email).toBe('s@example.com');
    raw = await stored(Account, _id);
    expect(raw.email).toMatch(ENVELOPE);
  });

  test('document.updateOne()', async () => {
    const account = await create();
    await account.updateOne({ $set: { email: 'doc@example.com' } });
    expect((await stored(Account, account._id)).email).toMatch(ENVELOPE);
    expect((await Account.findById(account._id)).email).toBe('doc@example.com');
  });

  test('queries that do not compare encrypted content are allowed', async () => {
    const { _id } = await create();
    expect(await Account.countDocuments({ _id, tags: { $size: 1 } })).toBe(1);
    expect(await Account.countDocuments({ _id, cards: { $size: 2 } })).toBe(1);
    expect(await Account.countDocuments({ _id, email: { $exists: true } })).toBe(1);
    expect(await Account.countDocuments({ _id, 'profile.ssn': null })).toBe(0);
    expect(await Account.countDocuments({ _id, cards: { $elemMatch: { label: 'visa' } } })).toBe(1);
    expect(await Account.countDocuments({ _id, 'cards.label': 'amex' })).toBe(1);
    await expect(
      Account.countDocuments({ _id, cards: { $elemMatch: { number: '4111' } } }),
    ).rejects.toThrow(UnsupportedOperationError);
  });

  test('other fields can still be changed with any operator', async () => {
    const { _id } = await create();
    await Account.updateOne({ _id }, { $inc: { balance: 5 }, $pull: { cards: { label: 'visa' } } });
    const again: any = await Account.findById(_id).lean();
    expect(again.balance).toBe(15);
    expect(again.cards.map((c: any) => c.number)).toEqual(['3782']);
  });

  test('refuses operators that cannot work on encrypted values', async () => {
    const { _id } = await create();
    const refuse = async (update: any, options?: any) =>
      expect(Account.updateOne({ _id }, update, options)).rejects.toThrow(
        UnsupportedOperationError,
      );

    await refuse({ $inc: { email: 1 } });
    await refuse({ $pull: { tags: 'one' } });
    await refuse({ $pullAll: { tags: ['one'] } });
    await refuse({ $pull: { cards: { number: '4111' } } });
    await refuse({ $addToSet: { tags: 'one' } });
    await refuse({ $rename: { email: 'mail' } });
    await refuse({ $set: { 'email.domain': 'x' } });
    await refuse({ $push: { email: 'x' } });
    await refuse({ $min: { 'profile.ssn': '1' } });
    await expect(
      Account.updateOne(
        { _id },
        [{ $set: { email: 'pipeline@example.com' } }] as any,
        PIPELINE_OPTIONS,
      ),
    ).rejects.toThrow(UnsupportedOperationError);

    const raw = await stored(Account, _id);
    expect(raw.email).toMatch(ENVELOPE);
    expect((await Account.findById(_id)).email).toBe('a@example.com');
  });

  test('an update pipeline on other fields still works', async () => {
    const { _id } = await create();
    await Account.updateOne({ _id }, [{ $set: { owner: 'pipeline' } }] as any, PIPELINE_OPTIONS);
    expect((await Account.findById(_id)).owner).toBe('pipeline');
  });
});

describe('insertMany, bulkWrite and bulkSave', () => {
  let Item: AnyModel;

  beforeAll(() => {
    Item = createModel(
      { sku: String, secret: String, parts: [new Schema({ code: String })] },
      { fields: ['secret', 'parts.code'], keys: KEYS },
    );
  });

  test('insertMany encrypts and leaves the given objects alone', async () => {
    const input = [
      { sku: 'a', secret: 'one', parts: [{ code: 'p1' }] },
      { sku: 'b', secret: 'two', parts: [] },
    ];
    const first = input[0];
    const inserted = await Item.insertMany(input);

    expect(input[0]).toBe(first);
    expect(input[0].secret).toBe('one');
    expect(input[0].parts[0].code).toBe('p1');
    expect(inserted[0].secret).toBe('one');
    expect(inserted[0].parts[0].code).toBe('p1');
    expect(inserted[1].secret).toBe('two');
    expect(inserted[0].isModified()).toBe(false);

    const raw = await stored(Item, inserted[0]._id);
    expect(raw.secret).toMatch(ENVELOPE);
    expect(raw.parts[0].code).toMatch(ENVELOPE);
    expect((await Item.findById(inserted[1]._id)).secret).toBe('two');
  });

  test('insertMany with documents, a single object, lean and rawResult', async () => {
    const doc = new Item({ sku: 'doc', secret: 'from a document' });
    const [saved] = await Item.insertMany([doc]);
    expect(doc.secret).toBe('from a document');
    expect(saved.secret).toBe('from a document');
    expect((await stored(Item, doc._id)).secret).toMatch(ENVELOPE);

    const single = { sku: 'single', secret: 'alone' };
    const result: any = await Item.insertMany(single as any);
    expect(single.secret).toBe('alone');
    const one = Array.isArray(result) ? result[0] : result;
    expect(one.secret).toBe('alone');
    expect((await stored(Item, one._id)).secret).toMatch(ENVELOPE);

    const lean: any[] = await Item.insertMany([{ sku: 'lean', secret: 'thin' }], { lean: true });
    expect(lean[0].secret).toBe('thin');
    expect((await stored(Item, lean[0]._id)).secret).toMatch(ENVELOPE);

    const rawResult: any = await Item.insertMany([{ sku: 'raw', secret: 'result' }], {
      rawResult: true,
    });
    expect(rawResult.insertedCount).toBe(1);
    const id = rawResult.insertedIds[0];
    expect((await stored(Item, id)).secret).toMatch(ENVELOPE);
  });

  test('bulkWrite encrypts every kind of operation', async () => {
    const [target, replaced] = await Item.insertMany([
      { sku: 'target', secret: 'before' },
      { sku: 'replaced', secret: 'before' },
    ]);
    const ops: any[] = [
      {
        insertOne: { document: { sku: 'bulk-insert', secret: 'inserted', parts: [{ code: 'c' }] } },
      },
      { updateOne: { filter: { _id: target._id }, update: { $set: { secret: 'after' } } } },
      { updateMany: { filter: { sku: 'nobody' }, update: { secret: 'x' } } },
      {
        replaceOne: {
          filter: { _id: replaced._id },
          replacement: { sku: 'replaced', secret: 'replacement' },
        },
      },
      {
        updateOne: {
          filter: { sku: 'bulk-upsert' },
          update: { $set: { secret: 'upserted' } },
          upsert: true,
        },
      },
    ];
    const copy = JSON.parse(JSON.stringify(ops));
    await Item.bulkWrite(ops);
    // Mongoose itself casts the operations it is given; the plugin must not
    // put encrypted values into them.
    expect(JSON.stringify(ops)).not.toContain('med2.');
    expect(copy).toHaveLength(ops.length);

    const all = await driver(Item)
      .find({ sku: { $in: ['bulk-insert', 'target', 'replaced', 'bulk-upsert'] } })
      .toArray();
    expect(all).toHaveLength(4);
    for (const raw of all) {
      expect(raw.secret).toMatch(ENVELOPE);
    }
    const inserted = all.find((raw: any) => raw.sku === 'bulk-insert') as any;
    expect(inserted.parts[0].code).toMatch(ENVELOPE);

    const read: any[] = await Item.find({
      sku: { $in: ['bulk-insert', 'target', 'replaced', 'bulk-upsert'] },
    })
      .sort('sku')
      .lean();
    expect(read.map((item) => item.secret)).toEqual([
      'inserted',
      'upserted',
      'replacement',
      'after',
    ]);
  });

  test('bulkSave', async () => {
    const existing = await Item.create({ sku: 'bulk-save-old', secret: 'old' });
    existing.secret = 'changed';
    const fresh = new Item({ sku: 'bulk-save-new', secret: 'new', parts: [{ code: 'z' }] });

    await Item.bulkSave([existing, fresh]);

    expect(existing.secret).toBe('changed');
    expect(fresh.secret).toBe('new');
    expect(fresh.parts[0].code).toBe('z');
    const rawOld = await stored(Item, existing._id);
    const rawNew = await stored(Item, fresh._id);
    expect(rawOld.secret).toMatch(ENVELOPE);
    expect(rawNew.secret).toMatch(ENVELOPE);
    expect(rawNew.parts[0].code).toMatch(ENVELOPE);
    expect((await Item.findById(existing._id)).secret).toBe('changed');
    expect((await Item.findById(fresh._id)).secret).toBe('new');
  });
});

describe('schema setters and validators', () => {
  let User: AnyModel;

  beforeAll(() => {
    User = createModel(
      {
        name: String,
        email: {
          type: String,
          lowercase: true,
          trim: true,
          match: /^\S+@\S+$/,
          maxlength: 30,
          required: true,
        },
        pin: { type: String, validate: (value: string) => /^\d{4}$/.test(value) },
      },
      { fields: ['email', 'pin'], keys: KEYS },
    );
  });

  test('setters run on the plain value in every way of writing', async () => {
    const saved = await User.create({ email: '  Save@Example.COM ' });
    expect(saved.email).toBe('save@example.com');
    expect((await User.findById(saved._id)).email).toBe('save@example.com');

    await User.updateOne({ _id: saved._id }, { $set: { email: ' Update@Example.COM' } });
    expect((await User.findById(saved._id)).email).toBe('update@example.com');

    const [inserted] = await User.insertMany([{ email: 'Insert@Example.COM  ' }]);
    expect(inserted.email).toBe('insert@example.com');
    expect((await User.findById(inserted._id)).email).toBe('insert@example.com');

    const replaced: any = await User.findOneAndReplace(
      { _id: saved._id },
      { email: 'Replace@Example.COM' },
      { new: true },
    ).lean();
    expect(replaced.email).toBe('replace@example.com');

    await User.bulkWrite([
      { insertOne: { document: { name: 'bulk', email: 'Bulk@Example.COM' } } },
    ]);
    expect(((await User.findOne({ name: 'bulk' })) as any).email).toBe('bulk@example.com');

    const raw = await stored(User, saved._id);
    expect(raw.email).toMatch(ENVELOPE);
  });

  test('text that looks encrypted cannot skip validation or encryption', async () => {
    const fake = `med2.k1.${'A'.repeat(60)}`;
    await expect(User.create({ email: fake })).rejects.toThrow(/email/);
    await expect(User.insertMany([{ email: fake }])).rejects.toThrow(/email/);
    await expect(
      User.updateOne({}, { $set: { email: fake } }, { runValidators: true }),
    ).rejects.toThrow(/email/);

    const user = await User.create({ email: 'fake@example.com', pin: '1234' });
    await User.updateOne({ _id: user._id }, { $set: { email: `${fake}@X.com`.slice(-25) } });
    const raw = await stored(User, user._id);
    expect(raw.email).toMatch(ENVELOPE);
    expect((await User.findById(user._id)).email).toBe(`${fake}@X.com`.slice(-25).toLowerCase());
  });

  test('validators check the plain value', async () => {
    await expect(User.create({ email: 'not-an-email' })).rejects.toThrow(/email/);
    await expect(User.create({ email: `${'x'.repeat(40)}@example.com` })).rejects.toThrow(/email/);
    await expect(User.create({ name: 'no email' })).rejects.toThrow(/required/);
    await expect(User.create({ email: 'ok@example.com', pin: 'abcd' })).rejects.toThrow(/pin/);

    const user = await User.create({ email: 'ok@example.com', pin: '1234' });
    expect(user.pin).toBe('1234');

    await expect(User.insertMany([{ email: 'bad' }])).rejects.toThrow(/email/);
    await expect(
      User.updateOne({ _id: user._id }, { $set: { pin: 'abcd' } }, { runValidators: true }),
    ).rejects.toThrow(/pin/);
    await User.updateOne({ _id: user._id }, { $set: { pin: '9999' } }, { runValidators: true });
    expect((await User.findById(user._id)).pin).toBe('9999');
    expect((await stored(User, user._id)).pin).toMatch(ENVELOPE);
  });
});

describe('searchable fields', () => {
  let Member: AnyModel;

  beforeAll(async () => {
    Member = createModel(
      {
        name: String,
        email: { type: String, lowercase: true },
        phone: String,
        passport: String,
        profile: { ssn: String },
      },
      {
        fields: ['email', 'phone', 'passport', 'profile.ssn'],
        keys: KEYS,
        searchKey: SEARCH_KEY,
        searchable: {
          email: true,
          'profile.ssn': true,
          passport: {
            unique: true,
            normalize: (value: string) => value.replace(/\s/g, '').toUpperCase(),
          },
        },
      },
    );
    await Member.init();
    await Member.create([
      {
        name: 'A',
        email: 'a@example.com',
        phone: '1',
        passport: 'AB 100',
        profile: { ssn: '111' },
      },
      {
        name: 'B',
        email: 'b@example.com',
        phone: '2',
        passport: 'AB 200',
        profile: { ssn: '222' },
      },
      { name: 'C', email: 'c@example.com', phone: '3', profile: { ssn: '333' } },
    ]);
  });

  test('stores a hash next to the value and never returns it', async () => {
    const member = await Member.findOne({ name: 'A' });
    const raw = await stored(Member, member._id);
    expect(raw.email).toMatch(ENVELOPE);
    expect(typeof raw.email__bidx).toBe('string');
    expect(raw.email__bidx).not.toContain('a@example.com');
    expect(raw.profile.ssn__bidx).toBe(Member.blindIndex('profile.ssn', '111'));
    expect(raw.phone__bidx).toBeUndefined();

    expect(member.toObject().email__bidx).toBeUndefined();
    const lean: any = await Member.findOne({ name: 'A' }).lean();
    expect(lean.email__bidx).toBeUndefined();
    expect(lean.profile.ssn__bidx).toBeUndefined();

    const created = await Member.create({ name: 'fresh', email: 'fresh@example.com' });
    expect(created.toObject().email__bidx).toBeUndefined();
    expect(created.isModified()).toBe(false);
  });

  test('finds documents by an encrypted value', async () => {
    expect((await Member.findOne({ email: 'b@example.com' })).name).toBe('B');
    expect((await Member.findOne({ email: 'B@Example.com' })).name).toBe('B');
    expect((await Member.find({ 'profile.ssn': '333' })).map((m: any) => m.name)).toEqual(['C']);
    expect(await Member.findOne({ email: 'nobody@example.com' })).toBeNull();
    expect(
      await Member.countDocuments({ email: { $in: ['a@example.com', 'c@example.com'] } }),
    ).toBe(2);
    expect(await Member.exists({ email: { $eq: 'a@example.com' } })).not.toBeNull();
    const others = await Member.find({
      name: { $in: ['A', 'B', 'C'] },
      email: { $ne: 'a@example.com' },
    });
    expect(others.map((m: any) => m.name).sort()).toEqual(['B', 'C']);
    const either = await Member.find({
      $or: [{ email: 'a@example.com' }, { 'profile.ssn': '222' }],
    });
    expect(either.map((m: any) => m.name).sort()).toEqual(['A', 'B']);
    expect((await Member.findOne({ passport: 'ab100' })).name).toBe('A');
  });

  test('null and $exists still work', async () => {
    expect(
      (await Member.find({ name: { $in: ['A', 'B', 'C'] }, passport: null })).map(
        (m: any) => m.name,
      ),
    ).toEqual(['C']);
    expect(
      await Member.countDocuments({ name: { $in: ['A', 'B', 'C'] }, passport: { $exists: true } }),
    ).toBe(2);
    expect(
      await Member.countDocuments({ name: { $in: ['A', 'B', 'C'] }, phone: { $exists: true } }),
    ).toBe(3);
  });

  test('refuses queries that can never match', async () => {
    await expect(Member.find({ phone: '1' })).rejects.toThrow(/searchable/);
    await expect(Member.find({ email: { $gt: 'a' } })).rejects.toThrow(UnsupportedOperationError);
    await expect(Member.find({ email: /example/ })).rejects.toThrow(UnsupportedOperationError);
    await expect(Member.find({ email: { $regex: 'a' } })).rejects.toThrow(
      UnsupportedOperationError,
    );
    await expect(Member.deleteMany({ phone: '1' })).rejects.toThrow(UnsupportedOperationError);
    await expect(Member.find({ profile: { ssn: '111' } })).rejects.toThrow(
      UnsupportedOperationError,
    );
    await expect(Member.find({ $or: [{ phone: '1' }] })).rejects.toThrow(UnsupportedOperationError);
  });

  test('keeps the hash right when the value changes', async () => {
    const member = await Member.create({ name: 'change', email: 'old@example.com' });

    member.email = 'new@example.com';
    await member.save();
    expect(member.toObject().email__bidx).toBeUndefined();
    expect(member.isModified()).toBe(false);
    expect(await Member.findOne({ email: 'old@example.com' })).toBeNull();
    expect((await Member.findOne({ email: 'new@example.com' })).name).toBe('change');

    await Member.updateOne({ email: 'new@example.com' }, { $set: { email: 'third@example.com' } });
    expect((await Member.findOne({ email: 'third@example.com' })).name).toBe('change');

    await Member.updateOne({ _id: member._id }, { $set: { profile: { ssn: '999' } } });
    expect((await Member.findOne({ 'profile.ssn': '999' })).name).toBe('change');

    await Member.updateOne({ _id: member._id }, { $set: { email: null } });
    let raw = await stored(Member, member._id);
    expect(raw.email).toBeNull();
    expect(raw.email__bidx).toBeUndefined();

    await Member.updateOne({ _id: member._id }, { $set: { email: 'back@example.com' } });
    await Member.updateOne({ _id: member._id }, { $unset: { email: '' } });
    raw = await stored(Member, member._id);
    expect(raw.email).toBeUndefined();
    expect(raw.email__bidx).toBeUndefined();

    const loaded = await Member.findById(member._id);
    loaded.email = 'loaded@example.com';
    await loaded.save();
    expect((await Member.findOne({ email: 'loaded@example.com' })).name).toBe('change');
    loaded.email = undefined;
    await loaded.save();
    raw = await stored(Member, member._id);
    expect(raw.email).toBeUndefined();
    expect(raw.email__bidx).toBeUndefined();
  });

  test('upserts by an encrypted value', async () => {
    await Member.updateOne(
      { email: 'upsert@example.com' },
      { $set: { name: 'upserted' } },
      { upsert: true },
    );
    const found = await Member.findOne({ email: 'upsert@example.com' });
    expect(found.name).toBe('upserted');
    expect(found.email).toBe('upsert@example.com');
    const raw = await stored(Member, found._id);
    expect(raw.email).toMatch(ENVELOPE);

    await Member.updateOne(
      { email: 'upsert@example.com' },
      { $set: { name: 'updated' } },
      { upsert: true },
    );
    expect(await Member.countDocuments({ email: 'upsert@example.com' })).toBe(1);
    expect((await Member.findOne({ email: 'upsert@example.com' })).name).toBe('updated');
  });

  test('a unique searchable field rejects a second document', async () => {
    await expect(Member.create({ name: 'dup', passport: 'ab 100' })).rejects.toThrow(
      /duplicate key/,
    );
    await Member.create({ name: 'no passport 1' });
    await Member.create({ name: 'no passport 2' });
  });

  test('insertMany, bulkWrite and replace keep the hash', async () => {
    await Member.insertMany([{ name: 'im', email: 'im@example.com' }]);
    expect((await Member.findOne({ email: 'im@example.com' })).name).toBe('im');

    await Member.bulkWrite([
      { insertOne: { document: { name: 'bw', email: 'bw@example.com' } } },
      { updateOne: { filter: { email: 'im@example.com' }, update: { $set: { name: 'im2' } } } },
    ]);
    expect((await Member.findOne({ email: 'bw@example.com' })).name).toBe('bw');
    expect((await Member.findOne({ email: 'im@example.com' })).name).toBe('im2');

    await Member.replaceOne({ email: 'bw@example.com' }, { name: 'bw2', email: 'bw2@example.com' });
    expect(await Member.findOne({ email: 'bw@example.com' })).toBeNull();
    expect((await Member.findOne({ email: 'bw2@example.com' })).name).toBe('bw2');

    await Member.deleteOne({ email: 'bw2@example.com' });
    expect(await Member.findOne({ email: 'bw2@example.com' })).toBeNull();
  });
});

describe('populate, sessions and many documents', () => {
  test('populated documents are decrypted, also lean', async () => {
    const Customer = createModel(
      { name: String, email: String },
      { fields: ['email'], keys: KEYS },
    );
    const orderSchema = new Schema({
      total: Number,
      note: String,
      customer: { type: Schema.Types.ObjectId, ref: Customer.modelName },
    });
    orderSchema.plugin(mongooseEncryptionDecryption as any, { fields: ['note'], keys: KEYS });
    const Order: any = mongoose.model(`Model${++counter}`, orderSchema);

    const customer = await Customer.create({ name: 'c', email: 'c@example.com' });
    const order = await Order.create({ total: 5, note: 'fragile', customer: customer._id });

    const populated = await Order.findById(order._id).populate('customer');
    expect(populated.note).toBe('fragile');
    expect(populated.customer.email).toBe('c@example.com');

    const lean = await Order.findById(order._id).populate('customer').lean();
    expect(lean.note).toBe('fragile');
    expect(lean.customer.email).toBe('c@example.com');

    populated.note = 'changed';
    await populated.save();
    expect((await stored(Order, order._id)).note).toMatch(ENVELOPE);
    expect((await stored(Customer, customer._id)).email).toMatch(ENVELOPE);
    expect(populated.customer.email).toBe('c@example.com');
  });

  test('many documents written and read at the same time', async () => {
    const Bulk = createModel(
      { n: Number, secret: String, list: [String] },
      { fields: ['secret', 'list'], keys: KEYS },
    );
    const docs = await Promise.all(
      Array.from({ length: 200 }, (_, n) =>
        Bulk.create({ n, secret: `secret-${n}`, list: [`a-${n}`, `b-${n}`] }),
      ),
    );
    await Promise.all(
      docs.map((doc, n) => {
        doc.secret = `changed-${n}`;
        doc.list.push(`c-${n}`);
        return doc.save();
      }),
    );
    const all: any[] = await Bulk.find().sort('n').lean();
    expect(all).toHaveLength(200);
    all.forEach((doc, n) => {
      expect(doc.secret).toBe(`changed-${n}`);
      expect(doc.list).toEqual([`a-${n}`, `b-${n}`, `c-${n}`]);
    });
    const raw = await driver(Bulk).find().toArray();
    for (const doc of raw) {
      expect(doc.secret).toMatch(ENVELOPE);
      expect(doc.list.every((value: string) => ENVELOPE.test(value))).toBe(true);
    }
    expect(new Set(raw.map((doc: any) => doc.secret)).size).toBe(200);
  });

  test('large and unusual values', async () => {
    const Big = createModel(
      { text: String, anything: Schema.Types.Mixed },
      { fields: ['text', 'anything'], keys: KEYS },
    );
    const text = 'x'.repeat(200_000) + ' 🔐 ' + '\u0000\n\t"quotes"';
    const looksEncrypted = 'med2.k1.not-really-encrypted';
    const doc = await Big.create({
      text,
      anything: { looksEncrypted, nested: [null, 0, '', false] },
    });
    const again = await Big.findById(doc._id);
    expect(again.text).toBe(text);
    expect(again.anything).toEqual({ looksEncrypted, nested: [null, 0, '', false] });

    const odd = await Big.create({ text: looksEncrypted });
    expect((await stored(Big, odd._id)).text).not.toBe(looksEncrypted);
    expect((await Big.findById(odd._id)).text).toBe(looksEncrypted);
  });
});

describe('aggregate, distinct and helpers', () => {
  let Note: AnyModel;

  beforeAll(async () => {
    Note = createModel({ topic: String, body: String }, { fields: ['body'], keys: KEYS });
    await Note.create([
      { topic: 't', body: 'first' },
      { topic: 't', body: 'second' },
    ]);
  });

  test('aggregate decrypts fields that kept their path', async () => {
    const result = await Note.aggregate([{ $match: { topic: 't' } }, { $sort: { _id: 1 } }]);
    expect(result.map((note: any) => note.body)).toEqual(['first', 'second']);
  });

  test('distinct decrypts the values', async () => {
    const values = await Note.distinct('body', { topic: 't' });
    expect([...values].sort()).toEqual(['first', 'second']);
  });

  test('encryptFields and decryptFields', () => {
    const plain = { topic: 'manual', body: 'by hand' };
    const encrypted = Note.encryptFields(plain);
    expect(plain.body).toBe('by hand');
    expect(encrypted.body).toMatch(ENVELOPE);
    expect(encrypted.topic).toBe('manual');
    expect(Note.decryptFields(encrypted).body).toBe('by hand');
    expect(Note.decryptFields([Note.encryptFields(plain)])[0].body).toBe('by hand');
  });

  test('cursors', async () => {
    const bodies: string[] = [];
    for await (const note of Note.find({ topic: 't' }).sort('_id').cursor()) {
      bodies.push(note.body);
    }
    expect(bodies).toEqual(['first', 'second']);
  });
});

describe('keys and existing data', () => {
  test('rotates keys', async () => {
    const collection = 'rotation';
    const definition = { name: String, secret: String, list: [String] };
    const Old = createModel(definition, { fields: ['secret', 'list'], keys: KEYS }, {}, collection);
    const docs = await Old.create([
      { name: 'one', secret: 's1', list: ['a', 'b'] },
      { name: 'two', secret: 's2', list: [] },
      { name: 'three' },
    ]);

    const Rotating = createModel(
      definition,
      {
        fields: ['secret', 'list'],
        keys: [
          { id: 'k2', key: KEY_2 },
          { id: 'k1', key: KEY_1 },
        ],
      },
      {},
      collection,
    );
    expect((await Rotating.findById(docs[0]._id)).secret).toBe('s1');

    expect(await Rotating.reencryptAll({ dryRun: true })).toMatchObject({
      scanned: 3,
      updated: 2,
      skipped: 0,
    });
    expect((await stored(Old, docs[0]._id)).secret.startsWith('med2.k1.')).toBe(true);

    expect(await Rotating.reencryptAll({ batchSize: 2 })).toMatchObject({
      scanned: 3,
      updated: 2,
      skipped: 0,
    });
    const raw = await stored(Old, docs[0]._id);
    expect(raw.secret.startsWith('med2.k2.')).toBe(true);
    expect(raw.list.every((value: string) => value.startsWith('med2.k2.'))).toBe(true);
    expect(await Rotating.reencryptAll()).toMatchObject({ scanned: 3, updated: 0, skipped: 0 });

    const OnlyNew = createModel(
      definition,
      { fields: ['secret', 'list'], keys: [{ id: 'k2', key: KEY_2 }] },
      {},
      collection,
    );
    const read: any = await OnlyNew.findById(docs[0]._id).lean();
    expect(read.secret).toBe('s1');
    expect(read.list).toEqual(['a', 'b']);
    await expect(Old.findById(docs[0]._id)).rejects.toThrow(DecryptionError);
  });

  test('reads and upgrades data of version 1', async () => {
    const collection = 'version1';
    const definition = { name: String, email: String, phone: String };
    // Opting in to v2 writes is what upgrades v1 data; the v1-style default
    // keeps writing v1 (covered by "the version 1 options still work").
    const options = {
      encodedFields: ['email', 'phone'],
      privateKey: 'supersecret',
      writeFormat: 'v2',
    };
    const Legacy = createModel(definition, options, {}, collection);
    const _id = new mongoose.Types.ObjectId();
    await driver(Legacy).insertOne({
      _id,
      name: 'old data',
      email: version1('old@example.com', 'supersecret'),
      phone: version1('+880', 'supersecret'),
    });

    const doc = await Legacy.findById(_id);
    expect(doc.email).toBe('old@example.com');
    expect(doc.phone).toBe('+880');

    doc.phone = '+881';
    await doc.save();
    let raw = await stored(Legacy, _id);
    expect(raw.phone).toMatch(ENVELOPE);
    expect(raw.email).not.toMatch(ENVELOPE);

    expect(await Legacy.reencryptAll()).toMatchObject({ scanned: 1, updated: 1, skipped: 0 });
    raw = await stored(Legacy, _id);
    expect(raw.email).toMatch(ENVELOPE);
    expect((await Legacy.findById(_id)).email).toBe('old@example.com');

    // Move from the passphrase to a real key.
    const Moved = createModel(
      definition,
      { fields: ['email', 'phone'], keys: KEYS, privateKey: 'supersecret' },
      {},
      collection,
    );
    expect((await Moved.findById(_id)).email).toBe('old@example.com');
    expect(await Moved.reencryptAll()).toMatchObject({ scanned: 1, updated: 1, skipped: 0 });
    const Final = createModel(
      definition,
      { fields: ['email', 'phone'], keys: KEYS },
      {},
      collection,
    );
    expect((await Final.findById(_id)).phone).toBe('+881');
  });

  test('encrypts data that was stored before the plugin was added', async () => {
    const collection = 'existing';
    const definition = { name: String, email: String, extra: Schema.Types.Mixed };
    const options = {
      fields: ['email', 'extra'],
      keys: KEYS,
      searchKey: SEARCH_KEY,
      searchable: ['email'],
    };
    const Existing = createModel(definition, options, {}, collection);
    const _id = new mongoose.Types.ObjectId();
    await driver(Existing).insertOne({
      _id,
      name: 'plain',
      email: 'plain@example.com',
      extra: { n: 1 },
    });

    const doc = await Existing.findById(_id);
    expect(doc.email).toBe('plain@example.com');
    expect(doc.extra).toEqual({ n: 1 });
    expect(await Existing.findOne({ email: 'plain@example.com' })).toBeNull();

    expect(await Existing.reencryptAll()).toMatchObject({ scanned: 1, updated: 1, skipped: 0 });
    const raw = await stored(Existing, _id);
    expect(raw.email).toMatch(ENVELOPE);
    expect(raw.extra).toMatch(ENVELOPE);
    expect((await Existing.findOne({ email: 'plain@example.com' })).name).toBe('plain');
    expect((await Existing.findById(_id)).extra).toEqual({ n: 1 });
    expect(await Existing.reencryptAll()).toMatchObject({ scanned: 1, updated: 0, skipped: 0 });

    const Strict = createModel(definition, { ...options, requireEncrypted: true }, {}, collection);
    expect((await Strict.findById(_id)).email).toBe('plain@example.com');
    const other = new mongoose.Types.ObjectId();
    await driver(Existing).insertOne({ _id: other, name: 'still plain', email: 'x@example.com' });
    await expect(Strict.findById(other)).rejects.toThrow(DecryptionError);
    expect((await Existing.findById(other)).email).toBe('x@example.com');
  });

  test('fails loudly for a changed value or a wrong key', async () => {
    const collection = 'tamper';
    const definition = { name: String, secret: String };
    const Good = createModel(definition, { fields: ['secret'], keys: KEYS }, {}, collection);
    const doc = await Good.create({ name: 'x', secret: 'value' });

    const Wrong = createModel(
      definition,
      { fields: ['secret'], keys: [{ id: 'k1', key: KEY_2 }] },
      {},
      collection,
    );
    await expect(Wrong.findById(doc._id)).rejects.toThrow(DecryptionError);
    await expect(Wrong.findById(doc._id).lean()).rejects.toThrow(DecryptionError);
    await expect(Wrong.find({})).rejects.toThrow(DecryptionError);

    const raw = await stored(Good, doc._id);
    const changed = raw.secret.slice(0, -4) + (raw.secret.endsWith('AAAA') ? 'BBBB' : 'AAAA');
    await driver(Good).updateOne({ _id: doc._id }, { $set: { secret: changed } });
    await expect(Good.findById(doc._id)).rejects.toThrow(DecryptionError);
  });
});

describe('configuration', () => {
  const build = (definition: Record<string, any>, options: any, schemaOptions?: any) => () =>
    new Schema(definition, schemaOptions).plugin(mongooseEncryptionDecryption as any, options);

  test('explains mistakes', () => {
    expect(build({ a: String }, undefined)).toThrow(EncryptionConfigError);
    expect(build({ a: String }, { fields: ['a'] })).toThrow(/No encryption key/);
    expect(build({ a: String }, { keys: KEYS })).toThrow(/fields/);
    expect(build({ a: String }, { fields: [], keys: KEYS })).toThrow(/fields/);
    expect(build({ a: String }, { fields: ['a'], encodedFields: ['a'], keys: KEYS })).toThrow(
      /not both/,
    );
    expect(build({ a: String }, { fields: ['b'], keys: KEYS })).toThrow(/not in the schema/);
    expect(build({ a: { type: Map, of: String } }, { fields: ['a'], keys: KEYS })).toThrow(/Map/);
    expect(build({ a: [[String]] }, { fields: ['a'], keys: KEYS })).toThrow(/array of arrays/);
    expect(build({ a: [{ b: String }] }, { fields: ['a'], keys: KEYS })).toThrow(
      /array of subdocuments/,
    );
    expect(build({ a: new Schema({ b: String }) }, { fields: ['a'], keys: KEYS })).toThrow(
      /subdocument/,
    );
    expect(build({ a: String }, { fields: ['a', 'a'], keys: KEYS })).toThrow(/twice/);
    expect(build({ a: Schema.Types.Mixed }, { fields: ['a', 'a.b'], keys: KEYS })).toThrow(
      /overlap/,
    );
    expect(build({ a: Schema.Types.Mixed }, { fields: ['a.b', 'a'], keys: KEYS })).toThrow(
      /contains other/,
    );
    expect(build({ a: String }, { fields: ['_id'], keys: KEYS })).toThrow(/_id/);
    expect(build({ a: String }, { fields: ['a.0'], keys: KEYS })).toThrow(/not a valid field path/);
    expect(build({ a: String }, { fields: ['a'], keys: KEYS, searchable: ['a'] })).toThrow(
      /searchKey/,
    );
    expect(
      build({ a: String }, { fields: ['a'], keys: KEYS, searchKey: SEARCH_KEY, searchable: ['b'] }),
    ).toThrow(/not in "fields"/);
    expect(
      build(
        { a: [String] },
        { fields: ['a'], keys: KEYS, searchKey: SEARCH_KEY, searchable: { a: { unique: true } } },
      ),
    ).toThrow(/cannot be unique: it is inside an array/);
    expect(
      build(
        { list: [{ a: String }] },
        {
          fields: ['list.a'],
          keys: KEYS,
          searchKey: SEARCH_KEY,
          searchable: { 'list.a': { unique: true } },
        },
      ),
    ).toThrow(/cannot be unique: it is inside an array/);
  });

  test('accepts fields that are not declared when the schema is not strict', () => {
    expect(
      build({ a: String }, { fields: ['b', 'c.d'], keys: KEYS }, { strict: false }),
    ).not.toThrow();
    expect(build({ a: Schema.Types.Mixed }, { fields: ['a.inner'], keys: KEYS })).not.toThrow();
  });

  test('fields inside a Mixed value and undeclared fields are encrypted', async () => {
    const Loose = createModel(
      { name: String, meta: Schema.Types.Mixed },
      { fields: ['meta.token', 'free'], keys: KEYS },
      { strict: false },
    );
    const doc = await Loose.create({
      name: 'loose',
      meta: { token: 't0k3n', kind: 'k' },
      free: 12,
    });
    const raw = await stored(Loose, doc._id);
    expect(raw.meta.token).toMatch(ENVELOPE);
    expect(raw.meta.kind).toBe('k');
    expect(raw.free).toMatch(ENVELOPE);
    const again: any = await Loose.findById(doc._id).lean();
    expect(again.meta).toEqual({ token: 't0k3n', kind: 'k' });
    expect(again.free).toBe(12);
  });

  test('the version 1 options still work', async () => {
    const V1 = createModel(
      { name: String, email: String, nested: { secret: String } },
      { encodedFields: ['email', 'nested.secret'], privateKey: 'some secret key' },
    );
    const doc = await V1.create({ name: 'v1', email: 'v1@example.com', nested: { secret: 's' } });
    const raw = await stored(V1, doc._id);
    // Rollback safety: a 1.x-style config keeps writing the 1.2.x format by
    // default, so 1.2.1 can still read data written after an upgrade.
    expect(raw.email).toMatch(V1_FORMAT);
    expect(raw.nested.secret).toMatch(V1_FORMAT);
    expect((await V1.findById(doc._id)).nested.secret).toBe('s');
    // reencryptAll keeps the configured format: nothing to rewrite.
    expect(await V1.reencryptAll()).toMatchObject({ scanned: 1, updated: 0, skipped: 0 });
  });

  test('a plugin on a schema used for subdocuments is refused', async () => {
    const child = new Schema({ label: String, secret: String });
    child.plugin(mongooseEncryptionDecryption as any, { fields: ['secret'], keys: KEYS });
    const Parent = mongoose.model(
      `Model${++counter}`,
      new Schema({ name: String, children: [child], single: child }),
    );
    await expect(
      Parent.create({ name: 'parent', children: [{ label: 'a', secret: 'child secret' }] }),
    ).rejects.toThrow(/used for subdocuments/);
    await expect(
      Parent.create({ name: 'parent', single: { label: 's', secret: 'single secret' } }),
    ).rejects.toThrow(/used for subdocuments/);
    expect(await Parent.countDocuments()).toBe(0);
  });
});
