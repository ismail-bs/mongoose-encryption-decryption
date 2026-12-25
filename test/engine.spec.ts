/**
 * The query and update rewriting of the engine, without a database: what
 * is rewritten, what is refused, and what is passed through untouched.
 */
import { Schema } from 'mongoose';
import { KeyRing } from '../src/crypto';
import { Engine } from '../src/engine';
import { UnsupportedOperationError } from '../src/errors';
import { compilePaths } from '../src/paths';
import { KEY_1, SEARCH_KEY } from './database';

function engineFor(
  definition: Record<string, any>,
  fields: string[],
  searchable: string[] = [],
): Engine {
  const schema = new Schema(definition);
  const ring = new KeyRing({ keys: [{ id: 'k1', key: KEY_1 }], searchKey: SEARCH_KEY });
  const paths = compilePaths(
    schema,
    fields,
    Object.fromEntries(searchable.map((path) => [path, {}])),
  );
  return new Engine(ring, paths, false);
}

const engine = engineFor(
  {
    name: String,
    email: String,
    tags: [String],
    address: { street: String, city: String },
    contacts: [{ label: String, phone: String }],
  },
  ['email', 'tags', 'address.street', 'contacts.phone'],
  ['email'],
);

describe('updates', () => {
  test('throws UnsupportedOperationError for a path inside an encrypted field', () => {
    expect(() => engine.transformUpdate({ $set: { 'email.x': 1 } })).toThrow(
      UnsupportedOperationError,
    );
    expect(() => engine.encryptDocument(engine.paths.root, { 'email.x': 1 })).toThrow(
      UnsupportedOperationError,
    );
  });

  test('throws for $rename to or from an encrypted field', () => {
    expect(() => engine.transformUpdate({ $rename: { email: 'mail' } })).toThrow(/\$rename/);
    expect(() => engine.transformUpdate({ $rename: { name: 'email' } })).toThrow(/\$rename/);
    expect(engine.transformUpdate({ $rename: { name: 'title' } })).toEqual({
      $rename: { name: 'title' },
    });
  });

  test('throws for $addToSet on an encrypted array and $push on a non-array', () => {
    expect(() => engine.transformUpdate({ $addToSet: { tags: 'a' } })).toThrow(/\$addToSet/);
    expect(() => engine.transformUpdate({ $push: { email: 'a' } })).toThrow(/not an array/);
  });

  test('throws for calculating operators on encrypted fields, allows them elsewhere', () => {
    expect(() => engine.transformUpdate({ $inc: { email: 1 } })).toThrow(UnsupportedOperationError);
    expect(() => engine.transformUpdate({ $pull: { contacts: { phone: '1' } } })).toThrow(
      UnsupportedOperationError,
    );
    expect(engine.transformUpdate({ $pull: { contacts: { label: 'home' } } })).toEqual({
      $pull: { contacts: { label: 'home' } },
    });
    expect(
      engine.transformUpdate({ $pull: { contacts: { $or: [{ label: 'a' }, { label: 'b' }] } } }),
    ).toBeDefined();
    expect(() => engine.transformUpdate({ $pull: { contacts: [{ phone: 'x' }] } })).toThrow(
      UnsupportedOperationError,
    );
  });

  test('passes through unknown operators, non-object arguments and non-objects', () => {
    expect(engine.transformUpdate({ $currentDate: 5 })).toEqual({ $currentDate: 5 });
    expect(engine.transformUpdate({ $custom: { a: 1 } })).toEqual({ $custom: { a: 1 } });
    expect(engine.transformUpdate('x' as any)).toBe('x');
    // undefined is stored as null: the old hash goes too (found by the final pass).
    expect(engine.transformUpdate({ $set: { email: undefined } })).toEqual({
      $set: { email: undefined },
      $unset: { email__bidx: '' },
    });
  });

  test('a top-level field without operator is encrypted like $set', () => {
    const out = engine.transformUpdate({ email: 'a@x' });
    expect(out.email).toMatch(/^med2\.k1\./);
    expect(out.email__bidx).toBeDefined();
  });

  test('$unset of a searchable field also removes its hash', () => {
    expect(engine.transformUpdate({ $unset: { email: '' } })).toEqual({
      $unset: { email: '', email__bidx: '' },
    });
  });

  test('update pipelines: refuses writes of encrypted fields and removing searchable ones', () => {
    expect(() => engine.transformUpdate([{ $set: { email: 'x' } }])).toThrow(/pipeline/);
    expect(() => engine.transformUpdate([{ $replaceRoot: { newRoot: '$address' } }])).toThrow(
      /pipeline/,
    );
    expect(() => engine.transformUpdate([{ $unset: 'email' }])).toThrow(/searchable/);
    expect(() => engine.transformUpdate([{ $unset: ['email'] }])).toThrow(/searchable/);
    expect(
      engine.transformUpdate([
        { $set: { name: 'n' } },
        'odd' as any,
        { $unset: [1 as any, 'name'] },
      ]),
    ).toHaveLength(3);
    expect(() =>
      engine.transformUpdate([{ $set: { name: 'n' } }], {
        upsert: true,
        found: [{ path: 'email', leaf: engine.paths.leaves[0], value: 'a' }],
      }),
    ).toThrow(/upsert/);
  });
});

describe('filters', () => {
  test('errors say what can work: equality via "searchable", never patterns or ranges', () => {
    const message = (filter: Record<string, unknown>): string => {
      try {
        engine.transformFilter(filter);
      } catch (error) {
        expect(error).toBeInstanceOf(UnsupportedOperationError);
        return (error as Error).message;
      }
      throw new Error('expected an error');
    };
    // An exact value on a field that is not searchable: "searchable" would help.
    for (const filter of [
      { 'address.street': 'x' },
      { 'address.street': { $eq: 'x' } },
      { 'address.street': { $in: ['x'] } },
    ]) {
      expect(message(filter)).toMatch(/Add it to "searchable"/);
    }
    // Patterns and ranges: "searchable" would not help, so it is not suggested.
    for (const filter of [
      { 'address.street': /x/ },
      { 'address.street': { $regex: 'x' } },
      { 'address.street': { $gt: 'a' } },
      { 'address.street': { $in: [/x/] } },
    ]) {
      const text = message(filter);
      expect(text).toMatch(/cannot be matched by pattern or range/);
      expect(text).not.toMatch(/Add it to/);
    }
    // A searchable field keeps its own message.
    expect(message({ email: /x/ })).toMatch(/can only be queried for equality/);
  });

  test('equality on a searchable field becomes a hash condition', () => {
    const out = engine.transformFilter({ email: 'a@x' });
    expect(Object.keys(out)).toEqual(['email__bidx']);
  });

  test('$ne / $eq null stay on the field; $in / $nin hash every value', () => {
    expect(engine.transformFilter({ email: { $eq: null } })).toEqual({ email: { $eq: null } });
    expect(engine.transformFilter({ email: { $in: [null] } })).toEqual({ email: { $in: [null] } });
    expect(engine.transformFilter({ email: { $nin: ['a', 'b'] } }).email__bidx.$nin).toHaveLength(
      2,
    );
  });

  test('throws for $in without an array, mixing null and values, regexes and ranges', () => {
    expect(() => engine.transformFilter({ email: { $in: 'a' } })).toThrow(/without an array/);
    expect(() => engine.transformFilter({ email: { $in: [null, 'a'] } })).toThrow(/mixes null/);
    expect(() => engine.transformFilter({ email: /a/ })).toThrow(/regular expression/);
    expect(() => engine.transformFilter({ email: { $gt: 'a' } })).toThrow(
      UnsupportedOperationError,
    );
  });

  test('throws for a non-searchable encrypted field and for paths inside one', () => {
    expect(() => engine.transformFilter({ 'address.street': 'x' })).toThrow(/searchable/);
    expect(() => engine.transformFilter({ 'email.part': 'x' })).toThrow(/inside/);
    expect(() => engine.transformFilter({ address: { street: 'x' } })).toThrow(/full path/);
  });

  test('$elemMatch inside an array of subdocuments is rewritten per element', () => {
    expect(engine.transformFilter({ contacts: { $elemMatch: { label: 'home' } } })).toEqual({
      contacts: { $elemMatch: { label: 'home' } },
    });
    expect(() => engine.transformFilter({ contacts: { $elemMatch: { phone: '1' } } })).toThrow(
      UnsupportedOperationError,
    );
  });

  test('$expr, $where and $jsonSchema that mention an encrypted field are refused', () => {
    expect(() => engine.transformFilter({ $expr: { $eq: ['$email', 'x'] } })).toThrow(/\$expr/);
    expect(() => engine.transformFilter({ $where: 'this.email' })).toThrow(/\$where/);
    expect(() => engine.transformFilter({ $jsonSchema: { properties: { email: {} } } })).toThrow(
      /\$jsonSchema/,
    );
    expect(engine.transformFilter({ $expr: { $eq: ['$name', 'x'] } })).toEqual({
      $expr: { $eq: ['$name', 'x'] },
    });
    const cyclic: any = {};
    cyclic.self = cyclic;
    expect(() => engine.transformFilter({ $expr: cyclic })).not.toThrow();
  });

  test('other top-level operators and non-objects pass through', () => {
    expect(engine.transformFilter({ $comment: 'x', name: 'n' })).toEqual({
      $comment: 'x',
      name: 'n',
    });
    expect(engine.transformFilter(null)).toBeNull();
  });

  test('two identical $or branches count as a required equality (Mongoose 7)', () => {
    const found: any[] = [];
    engine.transformFilter({ $or: [{ email: 'a' }, { email: 'a' }] }, found);
    expect(found.length).toBeGreaterThan(0);
    const none: any[] = [];
    engine.transformFilter({ $or: [{ email: 'a' }, { email: 'b' }] }, none);
    expect(none).toEqual([]);
  });
});

describe('sorts and aggregation pipelines', () => {
  test('throws for a sort by an encrypted field in every sort shape', () => {
    expect(() => engine.checkSort({ email: 1 })).toThrow(UnsupportedOperationError);
    expect(() => engine.checkSort(new Map([['email', 1]]))).toThrow(UnsupportedOperationError);
    expect(() => engine.checkSort([['email', 1]])).toThrow(UnsupportedOperationError);
    expect(() => engine.checkSort(['name'])).not.toThrow();
  });

  test('rewrites leading $match stages and stops at the first reshaping stage', () => {
    const pipeline = [
      { $limit: 5 },
      { $match: { email: 'a' } },
      { $group: { _id: null } },
      { $match: { email: 'b' } },
    ];
    const out = engine.transformPipeline(pipeline).pipeline;
    expect(out[1].$match.email__bidx).toBeDefined();
    expect(out[3]).toBe(pipeline[3]);
    expect(engine.transformPipeline('x').pipeline).toBe('x');
    expect(engine.transformPipeline(['odd', { $match: { email: 'a' } }]).pipeline[1]).toEqual({
      $match: { email: 'a' },
    });
    expect(() => engine.transformPipeline([{ $sort: { email: 1 } }])).toThrow(
      UnsupportedOperationError,
    );
  });
});

describe('documents', () => {
  test('encryptDocument passes non-objects through and applies setters on request', () => {
    expect(engine.encryptDocument(engine.paths.root, 'x')).toBe('x');
    const out = engine.encryptDocument(engine.paths.root, { tags: ['a'], email: 'e' }, true);
    expect(out.tags[0]).toMatch(/^med2\./);
    expect(engine.encryptDocument(engine.paths.root, new Map([['name', 'n']]))).toEqual({
      name: 'n',
    });
  });

  test('planReencryption rewrites v1 arrays stored element by element', () => {
    const legacyRing = new KeyRing({ keys: [{ id: 'k1', key: KEY_1 }], privateKey: 'fake' });
    const schema = new Schema({ list: Schema.Types.Mixed });
    const legacyEngine = new Engine(legacyRing, compilePaths(schema, ['list'], {}), false);
    const v1 = new KeyRing({ privateKey: 'fake', writeFormat: 'v1' });
    const plan = legacyEngine.planReencryption({
      list: [v1.encrypt('a'), v1.encrypt('b')],
      other: null,
    });
    expect(plan?.set.list).toMatch(/^med2\.k1\./);
    expect(legacyEngine.planReencryption({ list: null })).toBeUndefined();
  });
});
