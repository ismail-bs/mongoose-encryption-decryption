/**
 * Searching by the start or end of a value (`prefix`, `suffix`). Patterns
 * that the hashes can answer must give what MongoDB gives on plain data, and
 * every other pattern must be refused, never answered wrongly.
 */
import mongoose, { Schema } from 'mongoose';
import {
  createFieldCipher,
  EncryptionConfigError,
  EncryptionStatics,
  mongooseEncryptionDecryption,
  UnsupportedOperationError,
} from '../src';
import { connect, disconnect, driver, ENVELOPE, KEY_1, SEARCH_KEY, stored } from './database';
import { random } from './random';

type AnyModel = mongoose.Model<any> & EncryptionStatics;
let counter = 0;
function model(phone: any, options: any = {}, collection = `parts${++counter}`): AnyModel {
  const schema = new Schema({ name: String, phone: String });
  schema.plugin(mongooseEncryptionDecryption as any, {
    fields: ['phone'],
    keys: [{ id: 'k1', key: KEY_1 }],
    searchKey: SEARCH_KEY,
    searchable: { phone },
    ...options,
  });
  return mongoose.model(`Parts${++counter}`, schema, collection) as unknown as AnyModel;
}

beforeAll(connect);
afterAll(disconnect);

test('random values and patterns give what they give on plain data', async () => {
  for (const searchKey of [SEARCH_KEY, [Buffer.alloc(32, 10), SEARCH_KEY]]) {
    const r = random(7);
    const M = model({ prefix: 3, suffix: [3, 4] }, { searchKey });
    const P = mongoose.model(`PartsPlain${++counter}`, new Schema({ name: String, phone: String }));
    const text = (n: number) =>
      Array.from({ length: n }, () => r.pick(['a', 'b', '.', '👋'])).join('');
    const docs = Array.from({ length: 150 }, (_, i) => ({
      name: `n${i}`,
      phone: r.chance(0.1) ? null : text(r.int(7)),
    }));
    await M.create(docs);
    await P.create(docs);
    const escape = (s: string) => s.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&');
    const condition = (): any => {
      const start = `^${escape(text(3))}`;
      const end = `${escape(text(r.pick([3, 4])))}$`;
      return r.pick([
        new RegExp(start, 'u'),
        new RegExp(end, 'u'),
        { $regex: end },
        { $regex: new RegExp(start, 'u') },
        { $regex: end, $ne: r.pick(docs).phone ?? 'x' },
        { $regex: start, $nin: [text(3), text(4)] },
        { $regex: end, $in: [r.pick(docs).phone ?? 'x', text(4)] },
        r.pick(docs).phone,
      ]);
    };
    for (let i = 0; i < 250; i++) {
      const filter = r.chance(0.2)
        ? { $nor: [{ phone: condition() }] }
        : r.chance(0.2)
          ? { $and: [{ phone: condition() }, { phone: condition() }] }
          : { phone: condition() };
      const names = async (X: any) => (await X.find(filter).lean()).map((d: any) => d.name).sort();
      expect([i, filter, await names(M)]).toEqual([i, filter, await names(P)]);
    }
  }
}, 60_000);

test('the hashes follow updates, and reencryptAll adds them to existing data', async () => {
  const collection = `parts${++counter}`;
  const Before = model(true, {}, collection);
  await Before.create({ name: 'old', phone: '01712345678' });
  const M = model({ suffix: 4 }, {}, collection);
  expect(await M.countDocuments({ phone: '01712345678' })).toBe(1); // whole values keep working
  expect(await M.countDocuments({ phone: /5678$/ })).toBe(0);
  expect(await M.reencryptAll()).toMatchObject({ updated: 1 });
  expect(await M.countDocuments({ phone: /5678$/ })).toBe(1);
  expect(await M.reencryptAll()).toMatchObject({ updated: 0 });

  await M.updateOne({ phone: /5678$/ }, { $set: { phone: '01700000000' } });
  expect(await M.countDocuments({ phone: /5678$/ })).toBe(0);
  const doc: any = await M.findOne({ phone: { $regex: '0000$' } });
  doc.phone = '12';
  await doc.save();
  expect(await M.countDocuments({ phone: '12' })).toBe(1);
  await M.updateOne({ _id: doc._id }, { $set: { phone: null } });
  expect('phone__bidx' in (await stored(M, doc._id))).toBe(false);

  // Turning it off again: the extra hashes go away.
  await M.updateOne({ _id: doc._id }, { $set: { phone: '01712345678' } });
  await model(true, {}, collection).reencryptAll();
  expect(typeof (await stored(M, doc._id)).phone__bidx).toBe('string');
});

test('normalize applies to patterns; ignoring case only through it', async () => {
  const M = model({ prefix: 3, normalize: (v: string) => v.trim().toLowerCase() });
  await M.create({ phone: ' Smith' });
  expect(await M.countDocuments({ phone: /^SMI/ })).toBe(1);
  expect(await M.countDocuments({ phone: /^smi/i })).toBe(1);
  const Plain = model({ prefix: 3 });
  await expect(Plain.find({ phone: /^smi/i })).rejects.toThrow(/normalize/);
  expect(await Plain.countDocuments({ phone: /^017/i })).toBe(0); // digits have no case
});

test('every other pattern is refused with what is possible', async () => {
  const M = model({ prefix: 3, suffix: 4 });
  await M.create({ phone: '01712345678' });
  const patterns: any[] = [
    /567/,
    /^01712345678$/,
    /^01/,
    /^0171/,
    /678$/,
    /^01./,
    /^(017)/,
    /^01[7]/,
    /^01\d/,
    /^017|5678$/,
    /^017/m,
    { $regex: '5678$', $options: 'x' },
    { $regex: '' },
    { $not: /5678$/ },
    { $in: [/5678$/] },
    { $options: 'i' },
  ];
  for (const phone of patterns) {
    await expect(M.find({ phone } as any)).rejects.toThrow(UnsupportedOperationError);
  }
  await expect(M.find({ phone: /678$/ })).rejects.toThrow(/\/xxxx\$\/ \(4 characters\)/);
  await expect(
    M.updateOne({ phone: /5678$/ }, { $set: { name: 'x' } }, { upsert: true }),
  ).rejects.toThrow(/part of the value/);
  // The message never contains the text that was searched for.
  await expect(M.find({ phone: /secret99$/ })).rejects.not.toThrow(/secret99/);
});

test('uses the index, and stores nothing readable', async () => {
  const M = model({ prefix: 3, suffix: 4 });
  await M.init();
  // An _id with "017" in it: random ids and encrypted text can contain a short
  // part of the number by chance, so the form of each value is checked instead.
  const _id = new mongoose.Types.ObjectId('6b2e7d1bc43e828290178393');
  await M.create({ _id, phone: '01712345678' });
  const raw = await stored(M, _id);
  expect(Object.keys(raw).sort()).toEqual(['__v', '_id', 'phone', 'phone__bidx']);
  expect(raw.phone).toMatch(ENVELOPE);
  expect(raw.phone__bidx).toHaveLength(3);
  expect(new Set(raw.phone__bidx).size).toBe(3);
  for (const hash of raw.phone__bidx) {
    expect(hash).toMatch(/^[A-Za-z0-9_-]{43}$/);
  }
  const plan = await driver(M)
    .find({ phone__bidx: { $elemMatch: { $in: [raw.phone__bidx[1]] } } })
    .explain('queryPlanner');
  expect(JSON.stringify(plan.queryPlanner.winningPlan)).toContain('IXSCAN');
  // The start of one value and the end of another never share a hash.
  const other = await M.create({ phone: '5678017' });
  const hashes = [...raw.phone__bidx, ...(await stored(M, other._id)).phone__bidx];
  expect(new Set(hashes).size).toBe(6);
});

test('checks the options', () => {
  for (const bad of [2, 65, 0, 3.5, '4', [4, 1], null]) {
    expect(() => model({ suffix: bad })).toThrow(EncryptionConfigError);
  }
  expect(() => model({ suffix: 4, unique: true })).toThrow(/unique/);
  expect(() => model({ sufix: 4 })).toThrow(/Unknown option/);
  const build = (definition: any, path: string) => () => {
    new Schema(definition).plugin(mongooseEncryptionDecryption as any, {
      fields: [path],
      keys: [{ id: 'k1', key: KEY_1 }],
      searchKey: SEARCH_KEY,
      searchable: { [path]: { suffix: 4 } },
    });
  };
  expect(build({ n: Number }, 'n')).toThrow(/String field/);
  expect(build({ list: [{ a: String }] }, 'list.a')).toThrow(/inside an array/);
});

test('the field cipher writes the same hashes', () => {
  const cipher = createFieldCipher({
    fields: ['phone'],
    schema: new Schema({ phone: String }),
    keys: [{ id: 'k1', key: KEY_1 }],
    searchKey: SEARCH_KEY,
    searchable: { phone: { suffix: 4 } },
  });
  const out: any = cipher.encrypt({ phone: '01712345678' });
  expect(out.phone__bidx[0]).toBe(cipher.blindIndex('phone', '01712345678'));
  expect(cipher.decrypt(out)).toEqual({ phone: '01712345678' });
});
