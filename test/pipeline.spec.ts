/**
 * Aggregation pipelines beyond their first stages (2.2.0): searches after
 * stages that keep an encrypted field, warnings where MongoDB would compute
 * with encrypted text, and `$merge` / `$out` that would store plain text.
 */
import mongoose, { Schema } from 'mongoose';
import {
  createTenantKeyProvider,
  DecryptionError,
  mongooseEncryptionDecryption,
  UnsupportedOperationError,
} from '../src';
import { resetWarningsForTests } from '../src/warnings';
import { connect, disconnect, ENVELOPE, KEY_1, SEARCH_KEY } from './database';
import { random } from './random';

let counter = 0;
const name = () => `Pipeline${++counter}`;

const DEFINITION = {
  name: String,
  team: String,
  age: Number,
  email: String,
  phone: String,
  salary: Number,
  profile: Schema.Types.Mixed,
  address: { city: String, zip: String },
  contacts: [{ label: String, phone: String }],
  tags: [String],
};
const FIELDS = ['email', 'phone', 'salary', 'profile', 'address.city', 'contacts.phone', 'tags'];
const SEARCHABLE = ['email', 'address.city', 'contacts.phone', 'tags'];

function model(options: Record<string, any> = {}, definition: any = DEFINITION): any {
  const schema = new Schema(definition);
  schema.plugin(mongooseEncryptionDecryption as any, {
    fields: FIELDS,
    keys: [{ id: 'k1', key: KEY_1 }],
    searchable: SEARCHABLE,
    searchKey: SEARCH_KEY,
    ...options,
  });
  return mongoose.model(name(), schema);
}

const person = (label: string, age: number, team = 'red') => ({
  name: label,
  team,
  age,
  email: `${label}@example.test`,
  phone: `P-${label}`,
  salary: age * 100,
  profile: { nick: label },
  address: { city: `C-${label}`, zip: `Z-${label}` },
  contacts: [{ label: 'home', phone: `H-${label}` }],
  tags: [`T-${label}`, 'all'],
});
const PEOPLE = [person('a', 20), person('b', 30), person('c', 40, 'blue')];
const A = { email: 'a@example.test' };

/** The warnings of this package while `run` is at work. */
async function warningsOf(run: () => unknown): Promise<string[]> {
  resetWarningsForTests();
  const seen: string[] = [];
  const spy = vi.spyOn(process, 'emitWarning').mockImplementation(((text: any, options: any) => {
    if (options?.code === 'MED_AGG001') {
      seen.push(String(text));
    }
  }) as any);
  try {
    await run();
  } finally {
    spy.mockRestore();
  }
  return seen;
}

/** Runs a pipeline that must not warn. */
async function quietly(M: any, pipeline: any[]): Promise<any[]> {
  let out: any[] = [];
  const warnings = await warningsOf(async () => {
    out = await M.aggregate(pipeline);
  });
  expect(warnings).toEqual([]);
  return out;
}

const names = (docs: any[]) => docs.map((doc) => doc.name).sort();

let M: any;
beforeAll(async () => {
  await connect();
  M = model();
  await M.create(PEOPLE);
});
afterAll(disconnect);

describe('searches after other stages', () => {
  test.each<[string, any[], string[]]>([
    ['$addFields', [{ $addFields: { double: { $multiply: ['$age', 2] } } }, { $match: A }], ['a']],
    ['$set', [{ $set: { x: 1 } }, { $match: { email: { $ne: A.email } } }], ['b', 'c']],
    [
      '$set in a nested object',
      [{ $set: { address: { zip: 'x' } } }, { $match: { 'address.city': 'C-b' } }],
      ['b'],
    ],
    ['$unset', [{ $unset: ['phone', 'age'] }, { $match: A }], ['a']],
    ['$project that leaves fields out', [{ $project: { phone: 0 } }, { $match: A }], ['a']],
    [
      '$project with the hash',
      [{ $project: { name: 1, email: 1, email__bidx: 1 } }, { $match: A }],
      ['a'],
    ],
    [
      '$project of the parent',
      [{ $project: { name: 1, address: 1 } }, { $match: { 'address.city': 'C-c' } }],
      ['c'],
    ],
    [
      '$setWindowFields',
      [
        { $setWindowFields: { sortBy: { age: 1 }, output: { rank: { $rank: {} } } } },
        { $match: A },
      ],
      ['a'],
    ],
    [
      '$replaceRoot of the document',
      [{ $replaceRoot: { newRoot: { $mergeObjects: ['$$ROOT', { extra: 1 }] } } }, { $match: A }],
      ['a'],
    ],
    [
      'the newest document of each group',
      [
        { $sort: { age: -1 } },
        { $group: { _id: '$team', doc: { $first: '$$ROOT' } } },
        { $replaceRoot: { newRoot: '$doc' } },
        { $match: { email: 'b@example.test' } },
      ],
      ['b'],
    ],
    [
      'an array field, with $elemMatch',
      [
        { $set: { x: 1 } },
        { $match: { contacts: { $elemMatch: { label: 'home', phone: 'H-c' } } } },
      ],
      ['c'],
    ],
    ['an array of values', [{ $set: { x: 1 } }, { $match: { tags: 'T-b' } }], ['b']],
    [
      'a filtered array',
      [
        {
          $set: {
            contacts: { $filter: { input: '$contacts', cond: { $eq: ['$$this.label', 'home'] } } },
          },
        },
        { $match: { 'contacts.phone': 'H-a' } },
      ],
      ['a'],
    ],
    [
      '$graphLookup',
      [
        {
          $graphLookup: {
            from: 'none',
            startWith: '$name',
            connectFromField: 'x',
            connectToField: 'x',
            as: 'g',
          },
        },
        { $match: A },
      ],
      ['a'],
    ],
    ['a $match on other fields', [{ $set: { x: '$age' } }, { $match: { x: 20 } }], ['a']],
    [
      'null checks without the hash',
      [{ $project: { name: 1, email: 1 } }, { $match: { email: { $ne: null, $exists: true } } }],
      ['a', 'b', 'c'],
    ],
  ])('%s', async (_, pipeline, expected) => {
    const before = JSON.stringify(pipeline);
    expect(names(await quietly(M, pipeline))).toEqual(expected);
    expect(JSON.stringify(pipeline)).toBe(before);
  });

  test('inside $facet, each output on its own', async () => {
    const [page] = await quietly(M, [
      { $match: { age: { $gt: 10 } } },
      {
        $facet: {
          one: [{ $match: A }],
          rest: [
            { $set: { x: 1 } },
            { $match: { email: { $ne: A.email } } },
            { $sort: { age: 1 } },
          ],
          count: [{ $match: { 'address.city': 'C-b' } }, { $count: 'n' }],
        },
      },
    ]);
    expect(page.one[0].email).toBe(A.email);
    expect(names(page.rest)).toEqual(['b', 'c']);
    expect(page.count).toEqual([{ n: 1 }]);
    const back = await quietly(M, [
      { $facet: { all: [{ $skip: 0 }] } },
      { $unwind: '$all' },
      { $replaceRoot: { newRoot: '$all' } },
      { $match: A },
    ]);
    expect(names(back)).toEqual(['a']);
  });

  test('in the query of $geoNear', async () => {
    const G = model({}, { ...DEFINITION, place: { type: [Number], index: '2dsphere' } });
    await G.init();
    await G.create(PEOPLE.map((it, index) => ({ ...it, place: [index, 0] })));
    const near = { near: { type: 'Point', coordinates: [0, 0] }, distanceField: 'far' };
    const stages = [{ $geoNear: { ...near, query: { ...A, age: 20 } } }];
    expect(names(await quietly(G, stages))).toEqual(['a']);
    expect(names(await quietly(G, [{ $geoNear: near }, { $match: A }]))).toEqual(['a']);
  });

  test('a field that a stage replaced is searched as it is', async () => {
    const plain = [{ $set: { email: '$name' } }, { $match: { email: 'a' } }];
    expect(names(await quietly(M, plain))).toEqual(['a']);
    const sorted = [{ $set: { email: '$name' } }, { $sort: { email: -1 } }];
    expect((await quietly(M, sorted)).map((doc) => doc.name)).toEqual(['c', 'b', 'a']);
    const grouped = [{ $set: { phone: '$team' } }, { $group: { _id: '$phone' } }];
    expect((await quietly(M, grouped)).map((doc) => doc._id).sort()).toEqual(['blue', 'red']);
  });

  test('documents of another collection are not searched by hash', async () => {
    const other = mongoose.connection.collection(name().toLowerCase());
    await other.insertOne({ name: 'plain', email: A.email });
    const pipeline = [{ $unionWith: other.collectionName }, { $match: A }];
    expect(names(await quietly(M, pipeline))).toEqual(['plain']);
  });

  test('with tenantKeys, the keys of every named tenant are loaded', async () => {
    const keysOf: Record<string, number> = { acme: 1, globex: 2 };
    const provider = createTenantKeyProvider({
      load: async (tenant: string) => {
        return {
          keys: [{ id: 'k1', key: Buffer.alloc(32, keysOf[tenant]) }],
          searchKey: Buffer.alloc(32, keysOf[tenant] + 100),
        };
      },
    });
    const schema = new Schema({ tenantId: String, email: String });
    schema.plugin(mongooseEncryptionDecryption as any, {
      fields: ['email'],
      searchable: ['email'],
      tenantKeys: { field: 'tenantId', provider },
    });
    const T: any = mongoose.model(name(), schema);
    await T.create([
      { tenantId: 'acme', ...A },
      { tenantId: 'globex', ...A },
    ]);
    const [out] = await quietly(T, [
      { $set: { x: 1 } },
      {
        $facet: {
          one: [{ $match: { tenantId: 'acme', ...A } }],
          two: [{ $match: { tenantId: 'globex', ...A } }],
        },
      },
    ]);
    expect([out.one[0].email, out.two[0].email]).toEqual([A.email, A.email]);
    const unnamed = await warningsOf(() => T.aggregate([{ $set: { x: 1 } }, { $match: A }]));
    expect(unnamed).toHaveLength(1);
  });
});

describe('warnings', () => {
  test.each<[string, any[], RegExp]>([
    ['$sum', [{ $group: { _id: '$team', n: { $sum: '$salary' } } }], /\$sum in \$group .*"salary"/],
    [
      '$sum of a condition',
      [{ $group: { _id: null, n: { $sum: { $cond: [{ $gt: ['$age', 1] }, '$salary', 0] } } } }],
      /"salary"/,
    ],
    ['$max', [{ $group: { _id: null, n: { $max: '$salary' } } }], /\$max/],
    ['a comparison', [{ $project: { rich: { $gt: ['$salary', 5] } } }], /\$gt in \$project/],
    [
      '$concat',
      [{ $addFields: { x: { $concat: ['$name', '$phone'] } } }],
      /\$concat in \$addFields/,
    ],
    [
      '$toLower through $ifNull',
      [{ $set: { x: { $toLower: { $ifNull: ['$phone', ''] } } } }],
      /\$toLower/,
    ],
    [
      '$setWindowFields',
      [{ $setWindowFields: { output: { n: { $avg: '$salary' } } } }],
      /\$avg in \$setWindowFields/,
    ],
    [
      'a part of a field in an expression',
      [{ $set: { x: '$profile.nick' } }],
      /a part of the encrypted field "profile"/,
    ],
    [
      'a part of a field in $project',
      [{ $project: { 'profile.nick': 1 } }],
      /a part of the encrypted field "profile"/,
    ],
    [
      'a part of a field in $unset',
      [{ $unset: 'profile.nick' }],
      /a part of the encrypted field "profile"/,
    ],
    [
      'a late $sort',
      [{ $set: { x: 1 } }, { $sort: { phone: 1 } }],
      /cannot be sorted by the encrypted field "phone"/,
    ],
    [
      'a late $group',
      [{ $set: { x: 1 } }, { $group: { _id: '$phone' } }],
      /cannot group by the encrypted field "phone"/,
    ],
    [
      'a late search of a field that is not searchable',
      [{ $set: { x: 1 } }, { $match: { phone: 'P-a' } }],
      /"phone" cannot be used in a query/,
    ],
    [
      'a late range',
      [{ $set: { x: 1 } }, { $match: { email: { $gt: 'a' } } }],
      /can only be queried for equality/,
    ],
    [
      'a late $expr',
      [{ $set: { x: 1 } }, { $match: { $expr: { $eq: ['$phone', 'P-a'] } } }],
      /\$eq in \$match \$expr/,
    ],
    [
      'a search in a new object without the hash',
      [{ $replaceRoot: { newRoot: { email: '$email' } } }, { $match: A }],
      /keep "email__bidx" too/,
    ],
    [
      'a search without the hash',
      [{ $project: { email: 1 } }, { $match: A }],
      /keep "email__bidx" too/,
    ],
    [
      '$lookup by the field',
      [{ $lookup: { from: 'none', localField: 'phone', foreignField: 'x', as: 'y' } }],
      /joins by the encrypted field "phone"/,
    ],
  ])('%s', async (_, pipeline, expected) => {
    const warnings = await warningsOf(() => M.aggregate(pipeline));
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toMatch(expected);
    // Never a value.
    expect(warnings[0]).not.toMatch(/P-a|@example/);
  });

  test.each<[string, any[]]>([
    [
      'passing values on',
      [{ $group: { _id: '$team', all: { $push: '$email' }, one: { $first: '$phone' } } }],
    ],
    [
      'asking for null',
      [
        {
          $project: {
            has: { $gt: ['$phone', null] },
            no: { $eq: [{ $type: '$phone' }, 'missing'] },
          },
        },
      ],
    ],
    [
      'choosing by a readable field',
      [{ $project: { p: { $cond: [{ $eq: ['$team', 'red'] }, '$phone', null] } } }],
    ],
    ['literal text', [{ $project: { p: { $eq: ['$name', { $literal: '$phone' }] } } }]],
    ['counting', [{ $project: { n: { $size: '$tags' } } }]],
    [
      'computing with readable fields',
      [{ $group: { _id: null, n: { $sum: '$age' } } }, { $sort: { n: 1 } }],
    ],
    [
      'a computed field of that name',
      [{ $set: { salary: 5 } }, { $group: { _id: null, n: { $sum: '$salary' } } }],
    ],
  ])('none for %s', async (_, pipeline) => {
    await quietly(M, pipeline);
  });

  test('for a projection of a part of an encrypted field, once', async () => {
    const twice = await warningsOf(async () => {
      await M.find({}, { 'profile.nick': 1 }).lean();
      await M.find({}, { 'profile.nick': 1 }).lean();
    });
    expect(twice).toHaveLength(1);
    expect(await warningsOf(() => M.find({}, { profile: 1, 'address.zip': 1 }).lean())).toEqual([]);
  });

  test('MED_NO_WARNINGS turns them off', async () => {
    process.env.MED_NO_WARNINGS = 'MED_AGG001';
    try {
      await quietly(M, [{ $group: { _id: null, n: { $sum: '$salary' } } }]);
    } finally {
      delete process.env.MED_NO_WARNINGS;
    }
  });
});

describe('$merge and $out', () => {
  let W: any;
  const into = (extra: Record<string, any> = {}) => ({
    $merge: { into: W.collection.collectionName, ...extra },
  });
  const stored = () => W.collection.find({}, { decrypt: false }).toArray();
  beforeEach(async () => {
    W = model();
    await W.create(PEOPLE);
  });

  test.each<[string, () => any[]]>([
    ['a constant', () => [{ $set: { phone: 'x' } }, into()]],
    ['a readable field', () => [{ $set: { phone: '$name' } }, into()]],
    ['a computed value', () => [{ $set: { email: { $toLower: '$email' } } }, into()]],
    [
      'one branch of a condition',
      () => [{ $set: { phone: { $cond: [true, '$phone', '$name'] } } }, into()],
    ],
    ['a field in an object', () => [{ $set: { address: { city: 'x' } } }, into()]],
    ['a part of a Mixed field', () => [{ $set: { 'profile.nick': 'x' } }, into()]],
    ['$project', () => [{ $project: { phone: { $concat: ['a', '$name'] } } }, into()]],
    ['$group', () => [{ $group: { _id: '$_id', phone: { $first: '$name' } } }, into()]],
    ['$replaceWith', () => [{ $replaceWith: { _id: '$_id', phone: '$name' } }, into()]],
    [
      'a renamed stage field',
      () => [{ $set: { x: { $toUpper: '$name' } } }, { $set: { phone: '$x' } }, into()],
    ],
    ['whenMatched', () => [{ $set: { x: 1 } }, into({ whenMatched: [{ $set: { phone: 'x' } }] })]],
    [
      'whenMatched with $$new',
      () => [{ $set: { x: '$name' } }, into({ whenMatched: [{ $set: { phone: '$$new.name' } }] })],
    ],
    ['the short form', () => [{ $set: { phone: 'x' } }, { $merge: W.collection.collectionName }]],
    [
      'the name of the database',
      () => [
        { $set: { phone: 'x' } },
        { $merge: { into: { db: W.db.name, coll: W.collection.collectionName } } },
      ],
    ],
    [
      'whenMatched that takes the new document',
      () => [
        { $set: { phone: 'x' } },
        into({ whenMatched: [{ $replaceWith: '$$new' }], whenNotMatched: 'discard' }),
      ],
    ],
    [
      '$$REMOVE in $mergeObjects, which keeps the value',
      () => [
        { $set: { phone: 'x' } },
        { $replaceWith: { $mergeObjects: ['$$ROOT', { phone: '$$REMOVE' }] } },
        into(),
      ],
    ],
    [
      'a changed copy of the document',
      () => [
        { $set: { doc: '$$ROOT' } },
        { $set: { 'doc.phone': '$name' } },
        { $replaceRoot: { newRoot: '$doc' } },
        into(),
      ],
    ],
    ['$out', () => [{ $set: { phone: 'x' } }, { $out: W.collection.collectionName }]],
  ])('refused: %s', async (_, pipeline) => {
    const before = await stored();
    await expect((async () => W.aggregate(pipeline()))()).rejects.toThrow(
      /would store plain text in the encrypted field/,
    );
    expect(await stored()).toEqual(before);
  });

  test.each<[string, () => any[]]>([
    ['other fields', () => [{ $set: { age: { $add: ['$age', 1] }, name: 'n' } }, into()]],
    ['the field as it is', () => [{ $project: { phone: 1, email: '$email' } }, into()]],
    [
      'the field through a group',
      () => [{ $group: { _id: '$_id', phone: { $first: '$phone' } } }, into()],
    ],
    ['removing the field', () => [{ $set: { phone: null } }, { $unset: 'email' }, into()]],
    ['counts', () => [{ $group: { _id: '$_id', visits: { $sum: 1 } } }, into()]],
    [
      'a value that is not written',
      () => [
        { $set: { phone: 'x' } },
        into({ whenMatched: [{ $set: { age: 1 } }], whenNotMatched: 'discard' }),
      ],
    ],
    [
      'whenMatched that merges the documents',
      () => [
        { $set: { x: 1 } },
        into({ whenMatched: [{ $replaceWith: { $mergeObjects: ['$$ROOT', '$$new'] } }] }),
      ],
    ],
    ['after $redact', () => [{ $redact: '$$KEEP' }, into()]],
    [
      'whenMatched for other fields',
      () => [{ $set: { x: 1 } }, into({ whenMatched: [{ $set: { age: '$$new.age' } }] })],
    ],
    [
      'whenMatched with the encrypted value',
      () => [{ $set: { x: 1 } }, into({ whenMatched: [{ $set: { phone: '$$new.phone' } }] })],
    ],
    ['a filtered array', () => [{ $set: { contacts: { $slice: ['$contacts', 1] } } }, into()]],
  ])('allowed: %s', async (_, pipeline) => {
    await quietly(W, pipeline());
    for (const doc of await stored()) {
      for (const value of [doc.email, doc.phone]) {
        if (value !== null && value !== undefined) {
          expect(value).toMatch(ENVELOPE);
        }
      }
    }
    expect(await W.find().lean()).toHaveLength(3);
  });

  test('text that the application encrypted is allowed', async () => {
    const { phone } = (await stored()).find((doc: any) => doc.name === 'a');
    await quietly(W, [{ $match: { name: 'a' } }, { $set: { phone } }, into()]);
    expect((await W.findOne({ name: 'a' }).lean()).phone).toBe('P-a');
  });

  test('a value of unknown origin gives a warning', async () => {
    const pipeline = [{ $set: { phone: '$undeclared' } }, into()];
    const warnings = await warningsOf(() => W.aggregate(pipeline));
    expect(warnings).toEqual([expect.stringMatching(/not known whether the value is encrypted/)]);
  });

  test('documents from a stage that cannot be followed give a warning', async () => {
    const pipeline = [{ $unionWith: 'none' }, into()];
    const warnings = await warningsOf(() => W.aggregate(pipeline));
    expect(warnings).toHaveLength(FIELDS.length);
    expect(warnings[0]).toMatch(/not known whether/);
  });

  test('another model: refused where its field is encrypted and ours is not', async () => {
    const Source = model({ fields: ['email'], searchable: [] });
    await Source.create(PEOPLE);
    const target = W.collection.collectionName;
    await expect((async () => Source.aggregate([{ $merge: target }]))()).rejects.toThrow(
      UnsupportedOperationError,
    );
    await quietly(Source, [{ $project: { name: 1, email: 1 } }, { $merge: target }]);
    await quietly(Source, [{ $set: { email: 'x' } }, { $out: name().toLowerCase() }]);
  });

  test('discriminators: a field that only one of them encrypts', async () => {
    const base = new Schema({ name: String }, { discriminatorKey: 'kind' });
    const Base: any = mongoose.model(name(), base);
    const secret = new Schema({ note: String });
    secret.plugin(mongooseEncryptionDecryption as any, {
      fields: ['note'],
      keys: [{ id: 'k1', key: KEY_1 }],
    });
    const open = new Schema({ note: String });
    const Secret = Base.discriminator(name(), secret);
    const Open = Base.discriminator(name(), open);
    await Secret.create({ name: 's', note: 'n' });
    await Open.create({ name: 'o', note: 'n' });
    const own = Base.collection.collectionName;
    for (const each of [Base, Secret, Open]) {
      await quietly(each, [{ $set: { x: 1 } }, { $merge: own }]);
    }
    const plain = [{ $set: { note: 'x' } }, { $merge: own }];
    await expect((async () => Secret.aggregate(plain))()).rejects.toThrow(/plain text/);
  });
});

/**
 * The same pipelines on an encrypted and on a readable collection. Without a
 * warning or an error, encryption must not change any result.
 */
test('random pipelines give the results of plain data, or a warning', async () => {
  const Plain: any = mongoose.model(name(), new Schema(DEFINITION));
  const docs = PEOPLE.map((doc) => ({
    ...doc,
    _id: new mongoose.Types.ObjectId(),
    contacts: doc.contacts.map((it) => ({ ...it, _id: new mongoose.Types.ObjectId() })),
  }));
  const E = model();
  await E.create(docs);
  await Plain.create(docs);

  const ROUNDS = Number(process.env.MED_TEST_ROUNDS ?? 400);
  const { int, pick } = random(Number(process.env.MED_TEST_SEED ?? 20261225));
  const filters: (() => any)[] = [
    () => ({ email: pick(['a@example.test', 'b@example.test', 'zz']) }),
    () => ({ email: { $ne: 'a@example.test' } }),
    () => ({ email: { $in: ['a@example.test', 'c@example.test'] } }),
    () => ({ 'address.city': pick(['C-a', 'C-b']) }),
    () => ({ 'contacts.phone': 'H-b' }),
    () => ({ contacts: { $elemMatch: { phone: 'H-a' } } }),
    () => ({ tags: pick(['T-a', 'all']) }),
    () => ({ phone: null }),
    () => ({ email: { $exists: true } }),
    () => ({ $or: [{ email: 'b@example.test' }, { age: 20 }] }),
    () => ({ $expr: { $eq: [pick(['$email', '$name', '$phone']), pick(['a', 'P-a'])] } }),
    () => ({ phone: 'P-a' }),
  ];
  const match = () => ({ $match: pick(filters)() });
  const reshaping: (() => any)[] = [
    () => ({ $addFields: { x: 1, address: { zip: 'n' } } }),
    () => ({
      $set: {
        [pick(['email', 'phone', 'tags', 'address', 'y'])]: pick<any>([
          '$name',
          '$email',
          '$phone',
          'a',
          null,
          '$address',
          '$tags',
          { $concat: ['$name', '$phone'] },
        ]),
      },
    }),
    () => ({
      $unset: pick<any>(['email', 'phone', ['address'], 'address.city', 'x', 'profile.nick']),
    }),
    () => ({
      $project: pick<any>([
        { email: 1, name: 1 },
        { phone: 0 },
        { address: 1 },
        { contacts: 1, tags: 1 },
        { email: '$phone' },
        { address: { city: 1 } },
        { 'profile.nick': 1 },
      ]),
    }),
    () => ({
      $replaceRoot: {
        newRoot: pick<any>([
          '$$ROOT',
          { $mergeObjects: ['$$ROOT', { email: '$name' }] },
          { email: '$email', name: '$name' },
        ]),
      },
    }),
    () => ({
      $setWindowFields: { sortBy: { age: 1 }, output: { n: { $sum: pick(['$age', '$salary']) } } },
    }),
    () => ({ $unwind: pick(['$contacts', '$tags']) }),
    () => ({ $replaceWith: { $mergeObjects: ['$$ROOT', { address: { city: '$address.city' } }] } }),
    () => ({ $project: { name: 1, email: '$email', email__bidx: '$email__bidx' } }),
    () => [
      { $facet: { f: [{ $unwind: pick(['$tags', '$contacts']) }] } },
      { $unwind: '$f' },
      { $replaceRoot: { newRoot: '$f' } },
    ],
    () => ({ $sort: { [pick(['age', 'email', 'name'])]: 1, _id: 1 } }),
  ];
  const clean = (value: any): any =>
    JSON.parse(JSON.stringify(value), (key, it) => (key.endsWith('__bidx') ? undefined : it));

  let compared = 0;
  let warned = 0;
  let refused = 0;
  for (let round = 0; round < ROUNDS; round++) {
    const inner = () =>
      Array.from({ length: 1 + int(4) }, () => (int(2) ? match() : pick(reshaping)())).flat();
    const facet = int(4) === 0;
    // $sort last, by a field that is there: the order of equals is not defined.
    const pipeline = facet
      ? [{ $sort: { _id: 1 } }, { $facet: { one: inner(), two: inner() } }]
      : [{ $sort: { _id: 1 } }, ...inner()];
    let expected: any;
    try {
      expected = await Plain.aggregate(pipeline);
    } catch {
      continue; // not a valid pipeline
    }
    let got: any;
    let error: any;
    const warnings = await warningsOf(async () => {
      try {
        got = await E.aggregate(pipeline);
      } catch (thrown) {
        error = thrown;
      }
    });
    if (error) {
      refused += 1;
      // A value copied from one encrypted field to another does not decrypt.
      const swapped = /"(email|phone|tags|address)":"\$(?!\1)(email|phone|tags|address)"/.test(
        JSON.stringify(pipeline),
      );
      const allowed = swapped
        ? [UnsupportedOperationError, DecryptionError]
        : [UnsupportedOperationError];
      expect(
        allowed.some((type) => error instanceof type),
        `${JSON.stringify(pipeline)}: ${error}`,
      ).toBe(true);
    } else if (warnings.length > 0) {
      warned += 1;
    } else {
      compared += 1;
      const readable = (list: any[]) =>
        list.filter((doc) => !JSON.stringify(doc).includes('med2.'));
      // A value moved to another path stays encrypted: documented.
      if (
        readable(facet ? [...got[0].one, ...got[0].two] : got).length ===
        (facet ? got[0].one.length + got[0].two.length : got.length)
      ) {
        expect(clean(got), JSON.stringify(pipeline)).toEqual(clean(expected));
      } else {
        const count = (list: any[]) =>
          facet ? [list[0].one.length, list[0].two.length] : list.length;
        expect(count(got), JSON.stringify(pipeline)).toEqual(count(expected));
      }
    }
  }
  expect(compared).toBeGreaterThan(ROUNDS / 5);
  expect(warned).toBeGreaterThan(50);
  expect(refused).toBeGreaterThan(20);
}, 600_000);

/** Whatever is merged without an error or a warning, no encrypted field holds plain text. */
test('random pipelines with $merge never store plain text silently', async () => {
  const ROUNDS = Number(process.env.MED_TEST_ROUNDS ?? 250);
  const { int, pick } = random(Number(process.env.MED_TEST_SEED ?? 20261225));
  const E = model();
  const own = E.collection.collectionName;
  const path = () =>
    pick(['x.phone', 'email', 'phone', 'address', 'address.city', 'age', 'x', 'contacts']);
  const value = (): any =>
    pick<any>([
      '$email',
      '$phone',
      '$name',
      '$age',
      '$x',
      '$address',
      '$address.city',
      'text',
      7,
      null,
      '$$REMOVE',
      { $ifNull: ['$phone', '$name'] },
      { $cond: [{ $gt: ['$age', 25] }, '$email', null] },
      { $concat: ['$name', '!'] },
      { $toString: '$phone' },
      { $first: '$tags' },
      { $slice: ['$contacts', 1] },
      { $literal: '$name' },
      { city: '$address.city' },
      { city: '$name' },
      '$$ROOT',
      '$x.phone',
      '$_id',
      '$_id.n',
      '$_id.min',
      '$count',
    ]);
  const stage = () =>
    pick<() => any>([
      () => ({ $set: { [path()]: value() } }),
      () => ({ $addFields: { [path()]: value(), y: 1 } }),
      () => ({ $unset: path() }),
      () => ({ $project: { [path()]: pick([1, value()]), age: 1 } }),
      () => ({ $group: { _id: '$_id', [pick(['email', 'phone', 'x'])]: { $first: value() } } }),
      () => ({ $replaceWith: { $mergeObjects: ['$$ROOT', { [pick(['email', 'x'])]: value() }] } }),
      () => ({ $replaceWith: { _id: '$_id', [pick(['email', 'address'])]: value() } }),
      () => ({ $group: { _id: pick<any>(['$name', { n: '$name' }, '$age']) } }),
      () => ({ $bucket: { groupBy: '$age', boundaries: [0, 25, 100] } }),
      () => ({ $bucketAuto: { groupBy: '$age', buckets: 2 } }),
      () => ({ $match: { age: { $gt: 25 } } }),
      () => ({ $replaceWith: { $ifNull: ['$x', '$$ROOT'] } }),
      () => ({ $replaceWith: '$x' }),
      () => ({ $replaceWith: { $mergeObjects: ['$x', '$$ROOT', { phone: value() }] } }),
    ])();
  const merge = () =>
    pick<any>([
      { $merge: own },
      { $merge: { into: own, whenMatched: 'replace' } },
      {
        $merge: {
          into: own,
          whenMatched: [
            {
              $set: {
                [pick(['email', 'phone', 'x'])]: pick([
                  '$$new.email',
                  '$$new.phone',
                  '$$new.x',
                  '$$new._id',
                  '$name',
                  '$phone',
                ]),
              },
            },
          ],
        },
      },
    ]);
  const isStored = (it: any): boolean =>
    it === null || it === undefined || (Array.isArray(it) ? it.every(isStored) : ENVELOPE.test(it));

  let written = 0;
  let refused = 0;
  for (let round = 0; round < ROUNDS; round++) {
    await E.deleteMany({});
    await E.create(PEOPLE);
    const pipeline = [...Array.from({ length: 1 + int(3) }, stage), merge()];
    let error: any;
    const warnings = await warningsOf(async () => {
      try {
        await E.aggregate(pipeline);
      } catch (thrown) {
        error = thrown;
      }
    });
    if (error) {
      refused += Number(error instanceof UnsupportedOperationError);
    } else if (!warnings.some((text) => text.includes('not known whether'))) {
      written += 1;
      for (const doc of await E.collection.find({}, { decrypt: false }).toArray()) {
        const contacts = Array.isArray(doc.contacts) ? doc.contacts : [];
        const values = [
          doc.email,
          doc.phone,
          doc.address?.city,
          ...contacts.map((it: any) => it?.phone),
        ];
        expect(values.every(isStored), JSON.stringify(pipeline)).toBe(true);
      }
    }
  }
  expect(written).toBeGreaterThan(ROUNDS / 10);
  expect(refused).toBeGreaterThan(ROUNDS / 10);
}, 600_000);

describe('found in review', () => {
  const setup = async () => {
    const W = model();
    await W.create(PEOPLE);
    return { W, own: W.collection.collectionName };
  };
  const refused = async (M: any, pipeline: any[]) =>
    expect((async () => M.aggregate(pipeline))()).rejects.toThrow(/would store plain text/);
  const plugged = (definition: any, fields: string[], collection?: string): any => {
    const schema = new Schema(definition, collection ? { collection } : {});
    schema.plugin(mongooseEncryptionDecryption as any, {
      fields,
      keys: [{ id: 'k1', key: KEY_1 }],
    });
    return mongoose.model(name(), schema);
  };

  test('the _id of a group is a value like any other', async () => {
    const { W, own } = await setup();
    const merge = { $merge: own };
    await refused(W, [{ $group: { _id: '$name' } }, { $project: { email: '$_id' } }, merge]);
    await refused(W, [{ $group: { _id: { n: '$name' } } }, { $set: { email: '$_id.n' } }, merge]);
    await refused(W, [
      { $group: { _id: '$name' } },
      { $replaceWith: { _id: '$_id', email: '$_id' } },
      merge,
    ]);
    await refused(W, [{ $project: { name: 1 } }, { $set: { email: '$_id' } }, merge]);
    await refused(W, [
      { $bucket: { groupBy: '$age', boundaries: [0, 99] } },
      { $set: { email: '$count' } },
      merge,
    ]);
    const auto = [
      { $bucketAuto: { groupBy: '$name', buckets: 1 } },
      { $set: { email: '$_id.min' } },
      merge,
    ];
    expect(await warningsOf(() => W.aggregate(auto))).toHaveLength(1);
  });

  test('the _id of $bucketAuto is an object, also without values', async () => {
    const { W, own } = await setup();
    const auto = { $bucketAuto: { groupBy: '$missing', buckets: 1 } };
    await refused(W, [auto, auto, { $set: { phone: '$_id' } }, { $merge: own }]);
  });

  test('whenMatched with the whole new document of another model', async () => {
    const A = plugged({ name: String, other: String }, ['other']);
    const B = plugged({ name: String }, ['name']);
    const doc = await A.create({ name: 'n', other: 'o' });
    await B.create({ _id: doc._id, name: 'old' });
    for (const root of ['$$new', { $mergeObjects: ['$$ROOT', '$$new'] }]) {
      const whenMatched = [{ $replaceWith: root }];
      const into = B.collection.collectionName;
      await refused(A, [{ $merge: { into, whenMatched, whenNotMatched: 'discard' } }]);
      await refused(A, [{ $merge: { into: new Map([['coll', into]]), whenMatched } }]);
    }
  });

  test('objects of another model give a warning', async () => {
    const A = plugged({ notes: {}, info: { a: String }, other: String }, ['other']);
    const B = plugged({ notes: {}, info: {} }, ['notes', 'info']);
    await A.create({ notes: { x: 1 }, info: { a: 'a' }, other: 'o' });
    const pipeline = [{ $merge: B.collection.collectionName }];
    expect(await warningsOf(() => A.aggregate(pipeline))).toHaveLength(2);
  });

  test('two models on one collection', async () => {
    const collection = name().toLowerCase();
    const First = plugged({ name: String, email: String }, ['name'], collection);
    const Second = plugged({ name: String, email: String }, ['email'], collection);
    mongoose.model(name(), new Schema({ name: String }, { collection }));
    await First.create({ name: 'n' });
    await refused(Second, [{ $set: { name: 'x' } }, { $merge: collection }]);
    await quietly(Second, [{ $set: { x: 1 } }, { $merge: collection }]);
    const Other = plugged({ name: String, y: String }, ['y']);
    await Other.create({ name: 'o', y: 'y' });
    await refused(Other, [{ $merge: collection }]);
  });

  test('several uses of the plugin on one schema', async () => {
    const schema = new Schema({ email: String, name: String });
    for (const field of ['email', 'name']) {
      schema.plugin(mongooseEncryptionDecryption as any, {
        fields: [field],
        keys: [{ id: 'k1', key: KEY_1 }],
      });
    }
    const S: any = mongoose.model(name(), schema);
    await S.create({ email: 'e', name: 'n' });
    const merge = { $merge: S.collection.collectionName };
    await quietly(S, [{ $set: { x: 1 } }, merge]);
    await refused(S, [{ $set: { name: 'x' } }, merge]);
  });

  test('text encrypted in the 1.x format is allowed', async () => {
    process.env.MED_NO_WARNINGS = 'MED_SEC001';
    const schema = new Schema({ email: String });
    schema.plugin(mongooseEncryptionDecryption as any, {
      encodedFields: ['email'],
      privateKey: 'test-private-key',
    });
    const L: any = mongoose.model(name(), schema);
    delete process.env.MED_NO_WARNINGS;
    await L.create({ email: 'a' });
    const { email } = L.encryptFields({ email: 'z' });
    await quietly(L, [{ $set: { email } }, { $merge: L.collection.collectionName }]);
    expect((await L.findOne().lean()).email).toBe('z');
    await refused(L, [{ $set: { email: 'z' } }, { $merge: L.collection.collectionName }]);
  });

  test('numbers of BSON in $project', async () => {
    const { W, own } = await setup();
    const { Int32, Long } = mongoose.mongo;
    await quietly(W, [
      { $project: { email: new Int32(1), name: Long.fromNumber(1) } },
      { $merge: own },
    ]);
    expect(names(await quietly(W, [{ $project: { phone: new Int32(0) } }, { $match: A }]))).toEqual(
      ['a'],
    );
  });

  test('a late search without keys or with a failing normalize is a warning', async () => {
    const provider = createTenantKeyProvider({
      load: async () => {
        throw new Error('no such tenant');
      },
    });
    const schema = new Schema({ tenantId: String, email: String });
    schema.plugin(mongooseEncryptionDecryption as any, {
      fields: ['email'],
      searchable: ['email'],
      tenantKeys: { field: 'tenantId', provider },
    });
    const T: any = mongoose.model(name(), schema);
    const search = [{ $set: { x: 1 } }, { $match: { tenantId: 'gone', ...A } }];
    expect(
      await warningsOf(async () => expect(await T.aggregate(search)).toEqual([])),
    ).toHaveLength(1);
    const N = model({
      searchable: { email: { normalize: (it: any) => it.missing.toLowerCase() } },
    });
    const seen = await warningsOf(() => N.aggregate([{ $set: { x: 1 } }, { $match: A }]));
    expect(seen).toEqual([expect.stringMatching(/could not be prepared/)]);
  });

  test('an array of values split inside $facet', async () => {
    const split = [
      { $facet: { a: [{ $unwind: '$tags' }] } },
      { $unwind: '$a' },
      { $replaceRoot: { newRoot: '$a' } },
      { $match: { tags: 'T-a' } },
    ];
    expect(await warningsOf(() => M.aggregate(split))).toHaveLength(1);
  });

  test('$mergeObjects replaces an object, with its hashes', async () => {
    const nested = { $mergeObjects: ['$$ROOT', { address: { city: '$address.city' } }] };
    const pipeline = [{ $replaceWith: nested }, { $match: { 'address.city': 'C-a' } }];
    expect(await warningsOf(() => M.aggregate(pipeline))).toHaveLength(1);
  });

  test.each<[string, any]>([
    [
      '$group',
      {
        $group: {
          _id: '$name',
          email: { $first: '$email' },
          email__bidx: { $first: '$email__bidx' },
        },
      },
    ],
    ['$project', { $project: { email: '$email', email__bidx: '$email__bidx' } }],
    ['$replaceWith', { $replaceWith: { email__bidx: '$email__bidx', email: '$email' } }],
  ])('a hash that %s brings along is found', async (_, stage) => {
    expect(await quietly(M, [stage, { $match: A }])).toHaveLength(1);
  });

  test('questions about whether there is a value', async () => {
    await quietly(M, [{ $project: { has: { $ne: [{ $ifNull: ['$phone', ''] }, ''] } } }]);
    for (const email of [{ $not: { $exists: false } }, { $not: { $eq: null } }]) {
      expect(await quietly(M, [{ $set: { x: 1 } }, { $match: { email } }])).toHaveLength(3);
    }
    const top = { $top: { sortBy: { phone: 1 }, output: '$name' } };
    expect(await warningsOf(() => M.aggregate([{ $group: { _id: null, top } }]))).toHaveLength(1);
  });

  test('warnings are limited and do not repeat paths from input', async () => {
    const seen = await warningsOf(async () => {
      for (let index = 0; index < 5; index++) {
        const path = `profile.user-${index}`;
        await M.find({}, { [path]: 1 }).lean();
        await M.aggregate([{ $set: { x: 1 } }, { $match: { [path]: 1 } }]);
      }
      for (let index = 0; index < 150; index++) {
        await M.aggregate([
          { $set: { x: 1 } },
          { $match: { email: { [`$op${index}`]: 1 } } },
        ]).catch(() => {});
      }
    });
    // 100 for impossible stages, and one for the projection.
    expect(seen).toHaveLength(101);
    const { W, own } = await setup();
    expect(
      await warningsOf(() => W.aggregate([{ $set: { phone: '$unknown' } }, { $merge: own }])),
    ).toHaveLength(1);
    expect(seen.join()).not.toContain('user-');
  });

  test('a part of an object is not nothing', async () => {
    const A = plugged({ notes: {}, email: String }, ['email']);
    const B = plugged({ notes: {} }, ['notes']);
    await A.create({ notes: { x: 'X' }, email: 'e' });
    const part = { $project: { 'notes.x': 1 } };
    const own = [part, { $set: { email: '$notes' } }, { $merge: A.collection.collectionName }];
    expect(await warningsOf(() => A.aggregate(own))).toHaveLength(1);
    const other = [part, { $merge: B.collection.collectionName }];
    expect(await warningsOf(() => A.aggregate(other))).toHaveLength(1);
  });

  test('whenMatched reads the documents of the target by its own schema', async () => {
    const A = plugged({ email: String, note: String, name: String }, ['email']);
    const B = plugged({ email: String, secret: String, name: String }, ['secret', 'name']);
    const { _id } = await A.create({ email: 'e', note: 'n', name: 'a' });
    await B.create({ _id, email: 'readable', secret: 's', name: 'b' });
    const run = (whenMatched: any[]) => [
      { $project: { note: 1 } },
      { $merge: { into: B.collection.collectionName, whenMatched, whenNotMatched: 'discard' } },
    ];
    const copied = run([{ $set: { secret: '$email' } }]);
    expect(await warningsOf(() => A.aggregate(copied))).toHaveLength(1);
    await B.updateOne({ _id }, { secret: 's' });
    // The encrypted value of the target stays: nothing to refuse.
    for (const whenMatched of [
      [{ $replaceWith: { $mergeObjects: ['$$ROOT', '$$new'] } }],
      [{ $replaceWith: { $mergeObjects: ['$$new', '$$ROOT'] } }],
      [{ $replaceWith: { $mergeObjects: ['$$new', { name: '$name' }] } }],
      [{ $set: { name: { $ifNull: ['$name', null] } } }],
      [{ $replaceWith: { _id: '$_id', name: '$name' } }],
    ]) {
      await quietly(A, run(whenMatched));
      expect((await B.findById(_id).lean()).name).toBe('b');
    }
  });

  test('a field that another model of the collection encrypts is not refused when copied', async () => {
    const collection = name().toLowerCase();
    const First = plugged({ name: String, email: String }, ['name'], collection);
    const Second = plugged({ name: String, email: String }, ['email'], collection);
    await First.create({ name: 'n' });
    const copy = [{ $project: { name: '$name' } }, { $merge: collection }];
    expect(await warningsOf(() => Second.aggregate(copy))).toHaveLength(1);
    expect((await First.findOne().lean()).name).toBe('n');
  });

  test('setting a part of an encrypted field would replace all of it', async () => {
    const { W, own } = await setup();
    for (const value of [null, '$missing', '$$REMOVE']) {
      await refused(W, [{ $set: { 'profile.nick': value } }, { $merge: own }]);
    }
    const removed = [{ $unset: 'profile.nick' }, { $merge: own }];
    expect(await warningsOf(() => W.aggregate(removed))).toHaveLength(1);
    expect((await W.findOne({ name: 'a' }).lean()).profile).toEqual({ nick: 'a' });
  });

  test('a split array stays split when its hashes are brought along', async () => {
    const brought = { tags: '$tags', tags__bidx: '$tags__bidx' };
    const grouped = { tags: { $first: '$tags' }, tags__bidx: { $first: '$tags__bidx' } };
    for (const stage of [{ $replaceWith: brought }, { $group: { _id: '$name', ...grouped } }]) {
      const pipeline = [{ $unwind: '$tags' }, stage, { $match: { tags: 'T-a' } }];
      expect(await warningsOf(() => M.aggregate(pipeline))).toHaveLength(1);
    }
  });

  test('a value and a hash of two documents do not belong together', async () => {
    const pick = { email: { $first: '$email' }, email__bidx: { $last: '$email__bidx' } };
    const pipeline = [{ $sort: { age: 1 } }, { $group: { _id: '$team', ...pick } }, { $match: A }];
    expect(await warningsOf(() => M.aggregate(pipeline))).toHaveLength(1);
  });

  test('a hash that a stage overwrites is not used', async () => {
    const pipeline = [{ $set: { email__bidx: { a: 1 } } }, { $match: A }];
    expect(await warningsOf(() => M.aggregate(pipeline))).toHaveLength(1);
  });

  test('comparing with a default other than an empty text is a warning', async () => {
    const rich = { $gt: [{ $ifNull: ['$salary', 0] }, 0] };
    expect(await warningsOf(() => M.aggregate([{ $project: { rich } }]))).toHaveLength(1);
    const none = { $eq: [{ $ifNull: ['$salary', 0] }, 0] };
    expect(await warningsOf(() => M.aggregate([{ $project: { none } }]))).toHaveLength(1);
  });

  test('random merges into another model never store plain text silently', async () => {
    const ROUNDS = Number(process.env.MED_TEST_ROUNDS ?? 250);
    const { int, pick } = random(Number(process.env.MED_TEST_SEED ?? 20261225));
    const definition = { name: String, email: String, notes: {}, info: { a: String, b: String } };
    const A = plugged({ ...definition, age: Number }, ['email']);
    const B = plugged({ ...definition, info: {}, age: Number }, ['name', 'notes', 'info']);
    const people = [1, 2].map((age) => ({
      _id: new mongoose.Types.ObjectId(),
      name: `n${age}`,
      email: `e${age}`,
      notes: { x: `x${age}` },
      info: { a: 'a', b: 'b' },
      age,
    }));
    await A.create(people);
    const to = ['name', 'notes', 'info', 'email', 'z', 'notes.x', 'info.a'];
    const from = [...to, '_id', 'age', 'z.a'];
    const value = (prefix = '$'): any =>
      pick<any>([
        ...from.map((path) => prefix + path),
        'text',
        null,
        '$$REMOVE',
        { a: '$name' },
        { $ifNull: [`${prefix}name`, '$email'] },
        { $concat: ['$name', '!'] },
      ]);
    const stage = (prefix = '$') =>
      pick<() => any>([
        () => ({ $set: { [pick(to)]: value(prefix) } }),
        () => ({ $unset: pick(to) }),
        () => ({ $project: { [pick(to)]: 1, age: 1 } }),
        () => ({ $project: { [pick(to)]: value(prefix) } }),
        () => ({ $replaceWith: { $mergeObjects: ['$$ROOT', { [pick(to)]: value(prefix) }] } }),
        () => ({ $replaceWith: { _id: '$_id', [pick(['name', 'notes'])]: value(prefix) } }),
      ])();
    const matched = () =>
      pick<any>([
        'merge',
        'replace',
        [stage(pick(['$', '$$new.']))],
        [{ $replaceWith: { $mergeObjects: ['$$ROOT', '$$new'] } }],
        [{ $replaceWith: { $mergeObjects: ['$$new', '$$ROOT'] } }, stage()],
        [{ $replaceWith: '$$new' }],
      ]);
    let quiet = 0;
    for (let round = 0; round < ROUNDS; round++) {
      await B.deleteMany({});
      await B.create(people[0]);
      const pipeline = [
        ...Array.from({ length: int(4) }, () => stage()),
        {
          $merge: {
            into: B.collection.collectionName,
            whenMatched: matched(),
            whenNotMatched: pick(['insert', 'discard']),
          },
        },
      ];
      let failed = false;
      const warnings = await warningsOf(async () => {
        await A.aggregate(pipeline).catch(() => (failed = true));
      });
      if (failed || warnings.some((text) => text.includes('not known whether'))) {
        continue;
      }
      quiet += 1;
      for (const doc of await B.collection.find({}, { decrypt: false }).toArray()) {
        const fine = [doc.name, doc.notes, doc.info].every(
          (it) => it === null || it === undefined || ENVELOPE.test(it),
        );
        expect(fine, `${JSON.stringify(pipeline)} ${JSON.stringify(doc)}`).toBe(true);
      }
    }
    expect(quiet).toBeGreaterThan(ROUNDS / 10);
  }, 600_000);
});
