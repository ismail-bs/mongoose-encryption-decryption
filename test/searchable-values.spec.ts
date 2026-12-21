/**
 * Searchable arrays of values (`tags: [String]`). The hashes are an array of
 * their own that must stay in step with the values through every update, so
 * besides fixed cases, random updates and queries run on an encrypted and a
 * plain model and must give the same.
 */
import mongoose, { Schema } from 'mongoose';
import { EncryptionStatics, mongooseEncryptionDecryption, UnsupportedOperationError } from '../src';
import { connect, disconnect, driver, KEY_1, KEY_2, SEARCH_KEY, stored } from './database';
import { random } from './random';

type AnyModel = mongoose.Model<any> & EncryptionStatics;
const definition = () => ({ name: String, tags: [String], groups: [{ codes: [Number] }] });
let counter = 0;
function model(options: any = {}, collection = `values${++counter}`): AnyModel {
  const schema = new Schema(definition());
  schema.plugin(mongooseEncryptionDecryption as any, {
    fields: ['tags', 'groups.codes'],
    keys: [{ id: 'k1', key: KEY_1 }],
    searchKey: SEARCH_KEY,
    searchable: ['tags', 'groups.codes'],
    ...options,
  });
  return mongoose.model(`Values${++counter}`, schema, collection) as unknown as AnyModel;
}
const plain = (): mongoose.Model<any> =>
  mongoose.model(`ValuesPlain${++counter}`, new Schema(definition()));

/** Each hash is that of the value at the same position. */
async function expectInStep(M: AnyModel): Promise<void> {
  const documents = await driver(M).find({}).toArray();
  const read = await M.find({}).lean();
  for (const raw of documents) {
    const doc: any = read.find((each: any) => String(each._id) === String(raw._id));
    if (Array.isArray(raw.tags)) {
      expect(raw.tags__bidx).toEqual(
        doc.tags.map((tag: any) => (tag === null ? null : M.blindIndex('tags', tag))),
      );
    } else {
      expect(raw.tags__bidx).toBeUndefined();
    }
  }
}

beforeAll(connect);
afterAll(disconnect);

test('finds by element, and shows no hash', async () => {
  const M = model();
  await M.create([
    { name: 'a', tags: ['x', 'y'], groups: [{ codes: [1, 2] }, { codes: [3] }] },
    { name: 'b', tags: ['y'], groups: [] },
  ]);
  expect(await M.countDocuments({ tags: 'y' })).toBe(2);
  expect((await M.findOne({ tags: { $all: ['x', 'y'] } }))!.name).toBe('a');
  expect((await M.findOne({ 'groups.codes': 3 }))!.name).toBe('a');
  expect((await M.findOne({ 'tags.0': 'y' }))!.name).toBe('b');
  const results = [
    await M.find().lean(),
    await M.aggregate([{ $match: { tags: 'x' } }]),
    await M.distinct('groups'),
  ];
  expect(JSON.stringify(results)).not.toMatch(/__bidx|med2\./);
  expect((await M.distinct('tags')).sort()).toEqual(['x', 'y']);
});

test('random updates and queries give what they give on plain data', async () => {
  const VALUES = ['a', 'b', 'c', 'd', 'e'];
  for (const [seed, rotating] of [
    [1, false],
    [2, true],
  ] as const) {
    const r = random(seed);
    const M = model(rotating ? { searchKey: [Buffer.alloc(32, 10), SEARCH_KEY] } : {});
    const P = plain();
    const values = (n: number) => Array.from({ length: n }, () => r.pick(VALUES));
    const start = Array.from({ length: 12 }, (_, i) => ({
      _id: new mongoose.Types.ObjectId(),
      name: `n${i}`,
      tags: values(r.int(5)),
    }));
    await M.create(start);
    await P.create(start);

    const change = (): any => {
      switch (r.int(8)) {
        case 0:
          return { $set: { tags: values(r.int(4)) } };
        case 1:
          return { $push: { tags: r.pick(VALUES) } };
        case 2:
          return { $push: { tags: { $each: values(r.int(3)), $position: r.int(3) } } };
        case 3:
          return { $push: { tags: { $each: values(2), $slice: r.pick([-3, 3, 0, -1]) } } };
        case 4:
          return { $pop: { tags: r.pick([1, -1]) } };
        case 5:
          // Also past the end, which makes MongoDB fill the gap with null.
          return { $set: { [`tags.${r.int(6)}`]: r.pick([...VALUES, null]) } };
        case 6:
          return { $unset: { [`tags.${r.int(6)}`]: '' } };
        default:
          return { $set: { 'tags.$[]': r.pick(VALUES) } };
      }
    };
    const condition = (): any => {
      const some = () => values(1 + r.int(2));
      const operators: any[] = [
        r.pick(VALUES),
        { $ne: r.pick(VALUES) },
        { $nin: some() },
        { $in: some() },
        { $all: some() },
        { $in: some(), $ne: r.pick(VALUES) },
        { $all: some(), $nin: some() },
        { $size: r.int(4) },
        null,
      ];
      return r.pick(operators);
    };
    const outcome = async (run: () => Promise<any>): Promise<any> => {
      try {
        return await run();
      } catch {
        return 'refused';
      }
    };
    for (let step = 0; step < 150; step++) {
      const { _id } = r.pick(start);
      if (r.chance(0.3)) {
        // Through a document: Mongoose decides what to send.
        const position = r.int(4);
        const value = r.pick(VALUES);
        const how = r.int(4);
        for (const X of [M, P] as any[]) {
          const doc = await X.findById(_id);
          if (how === 0) doc.tags.push(value);
          else if (how === 1) doc.tags.splice(position, 1);
          else if (how === 2) doc.tags.pull(value);
          else doc.tags.set(position, value === 'e' ? null : value);
          await doc.save();
        }
      } else {
        const update = change();
        const byValue = r.chance(0.3) ? { _id, tags: r.pick(VALUES) } : { _id };
        const a = await outcome(() => M.updateOne(byValue, update));
        const b = await outcome(() => P.updateOne(byValue, update));
        expect([seed, step, update, a.matchedCount ?? a]).toEqual([
          seed,
          step,
          update,
          b.matchedCount ?? b,
        ]);
      }
      const read = async (X: any) => (await X.findById(_id).lean()).tags;
      expect([seed, step, await read(M)]).toEqual([seed, step, await read(P)]);
      for (let q = 0; q < 3; q++) {
        const filter = r.chance(0.2)
          ? { $or: [{ tags: condition() }, { name: 'n1' }] }
          : r.chance(0.2)
            ? { 'tags.0': r.pick(VALUES) }
            : { tags: condition() };
        const names = async (X: any) =>
          (await X.find(filter).lean()).map((d: any) => d.name).sort();
        expect([seed, step, filter, await names(M)]).toEqual([seed, step, filter, await names(P)]);
      }
    }
    await expectInStep(M);
  }
}, 60_000);

test('refuses what could go wrong silently', async () => {
  const M = model();
  await M.create({ tags: ['x', 'y'] });
  const refused: Array<() => Promise<unknown>> = [
    () => M.updateOne({ tags: 'q' }, { $set: { name: 'n' } }, { upsert: true }),
    () => M.updateOne({ tags: { $all: ['q'] } } as any, { $set: { name: 'n' } }, { upsert: true }),
    () => M.find({ tags: ['x', 'y'] }),
    () => M.find({ tags: /x/ } as any),
    () => M.find({}, { tags: { $elemMatch: { $eq: 'x' } } } as any),
    () => M.aggregate([{ $unwind: '$tags' }, { $match: { tags: 'x' } }]),
    () => M.aggregate([{ $unwind: { path: '$tags' } }, { $match: { $or: [{ tags: 'x' }] } }]),
    () => M.updateOne({}, { $pull: { tags: 'x' } }),
    () => M.updateOne({}, { $addToSet: { tags: 'x' } }),
  ];
  for (const run of refused) {
    await expect(run()).rejects.toThrow(UnsupportedOperationError);
  }
  expect(await M.countDocuments({})).toBe(1);
  const split = await M.aggregate([{ $match: { tags: 'x' } }, { $unwind: '$tags' }]);
  expect(split.map((each: any) => each.tags)).toEqual(['x', 'y']);
  for (const option of [{ unique: true }, { suffix: 4 }]) {
    expect(() => model({ searchable: { tags: option } })).toThrow(/inside an array/);
  }
});

test('never changes or returns the wrong element by "$", which would count in the hash array', async () => {
  const collection = `values${++counter}`;
  const { _id } = await model({ searchable: undefined }, collection).create({
    name: 'n',
    tags: ['x', 'y', 'z'],
  });
  const M = model({}, collection);
  await M.updateOne({ _id }, { $push: { tags: 'w' } }); // one hash for four values
  const refused: Array<() => Promise<unknown>> = [
    () => M.updateOne({ tags: 'w' }, { $set: { 'tags.$': 'W' } }),
    () => M.updateMany({ $and: [{ _id }, { tags: { $in: ['w'] } }] }, { $unset: { 'tags.$': '' } }),
    () => M.findOneAndUpdate({ $or: [{ tags: 'w' }] }, { $set: { 'tags.$': 'W' } }),
    () => M.updateOne({ tags: 'w' }, { $set: { 'groups.$.codes': [1] } }),
    () =>
      M.bulkWrite([
        { updateOne: { filter: { tags: 'w' }, update: { $set: { 'tags.$': 'W' } } } },
      ] as any),
    () => M.findOne({ tags: 'w' }, { 'tags.$': 1 }),
    () => M.find({ groups: { $elemMatch: { codes: 1 } } }, { 'groups.$': 1 }),
  ];
  for (const run of refused) {
    await expect(run()).rejects.toThrow(/position/);
  }
  expect(((await M.findById(_id).lean()) as any).tags).toEqual(['x', 'y', 'z', 'w']);
  await M.reencryptAll();
  await M.updateOne({ tags: 'w' }, { $set: { 'tags.3': 'W' } }); // by number it is safe
  expect(await M.countDocuments({ tags: 'W' })).toBe(1);
});

test('$all on one position, with one search key and with a list', async () => {
  for (const searchKey of [SEARCH_KEY, [Buffer.alloc(32, 10), SEARCH_KEY]]) {
    const M = model({ searchKey });
    await M.create({ tags: ['a', 'b'] });
    expect(await M.countDocuments({ 'tags.0': { $all: ['a'] } } as any)).toBe(1);
    expect(await M.countDocuments({ 'tags.1': { $all: ['a'] } } as any)).toBe(0);
  }
});

test('existing data becomes searchable with reencryptAll; rotation, decryptAll', async () => {
  const collection = `values${++counter}`;
  const { _id } = await model({ searchable: undefined }, collection).create({
    tags: ['x', null, 'y'],
    groups: [{ codes: [1] }],
  });
  const M = model({}, collection);
  expect(await M.countDocuments({ tags: 'x' })).toBe(0);
  expect(await M.reencryptAll()).toMatchObject({ updated: 1 });
  expect(await M.countDocuments({ tags: 'x', 'groups.codes': 1 })).toBe(1);
  expect(await M.reencryptAll()).toMatchObject({ updated: 0 });
  await expectInStep(M);

  const Rotated = model(
    {
      keys: [
        { id: 'k2', key: KEY_2 },
        { id: 'k1', key: KEY_1 },
      ],
      searchKey: [Buffer.alloc(32, 10), SEARCH_KEY],
    },
    collection,
  );
  expect(await Rotated.countDocuments({ tags: { $all: ['x', 'y'] } })).toBe(1);
  expect(await Rotated.reencryptAll()).toMatchObject({ updated: 1 });
  await expectInStep(Rotated);
  await Rotated.decryptAll({ confirmPlaintext: true });
  const raw = await stored(M, _id);
  expect(raw.tags).toEqual(['x', null, 'y']);
  expect(JSON.stringify(raw)).not.toMatch(/__bidx|med2\./);
});

test('writes made before the hashes existed are put right by reencryptAll', async () => {
  const collection = `values${++counter}`;
  const { _id } = await model({ searchable: undefined }, collection).create({ tags: ['a', 'b'] });
  const M = model({}, collection);
  await M.updateOne({ _id }, { $push: { tags: 'c' } }); // a hash array of one, for three values
  await M.reencryptAll();
  await expectInStep(M);
  expect(await M.countDocuments({ tags: 'a' })).toBe(1);
});
