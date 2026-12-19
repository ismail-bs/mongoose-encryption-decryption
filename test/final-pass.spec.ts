/**
 * Findings of the final checklist pass (code frozen, 2026-12-19). Each test
 * guards one confirmed issue; the name says what used to go wrong. These go
 * through Mongoose, not only the engine: Mongoose casts filter values into
 * documents, which is how the first one slipped past engine-level tests.
 */
import { AsyncLocalStorage } from 'async_hooks';
import { subscribe, unsubscribe } from 'diagnostics_channel';
import mongoose, { Schema } from 'mongoose';
import {
  createTenantKeyProvider,
  DiagnosticChannels,
  EncryptionConfigError,
  ErrorCodes,
  KeysUnavailableError,
  mongooseEncryptionDecryption,
  UnsupportedOperationError,
} from '../src';
import { connect, disconnect, driver, KEY_1 } from './database';

const KEYS = [{ id: 'k1', key: KEY_1 }];
let counter = 0;
const name = () => `Final${++counter}`;

beforeAll(connect);
afterAll(disconnect);

describe('whole-subdocument filters', () => {
  const build = () => {
    const sub = new Schema({ secret: String, open: String }, { _id: false });
    const schema = new Schema({ name: String, one: sub, items: [sub] });
    schema.plugin(mongooseEncryptionDecryption as any, {
      fields: ['one.secret', 'items.secret'],
      keys: KEYS,
    });
    return mongoose.model(name(), schema) as any;
  };

  test('an equality on a whole subdocument with an encrypted field is refused, never stored or sent', async () => {
    const M = build();
    const filters = [
      { one: { secret: 'PLAIN-1', open: 'o' } },
      { one: { $ne: { secret: 'PLAIN-2', open: 'o' } } },
      { items: { $in: [{ secret: 'PLAIN-3', open: 'o' }] } },
      { items: { secret: 'PLAIN-4', open: 'o' } },
    ];
    for (const filter of filters) {
      await expect(M.updateOne(filter, { $set: { name: 'x' } }, { upsert: true })).rejects.toThrow(
        UnsupportedOperationError,
      );
      await expect(
        M.findOneAndUpdate(filter, { $set: { name: 'x' } }, { upsert: true }),
      ).rejects.toThrow(UnsupportedOperationError);
      await expect(M.find(filter)).rejects.toThrow(UnsupportedOperationError);
      await expect(M.countDocuments(filter)).rejects.toThrow(UnsupportedOperationError);
      await expect(M.deleteMany(filter)).rejects.toThrow(UnsupportedOperationError);
    }
    await expect(
      M.replaceOne({ one: { secret: 'PLAIN-5', open: 'o' } }, { name: 'r' }, { upsert: true }),
    ).rejects.toThrow(UnsupportedOperationError);
    expect(JSON.stringify(await driver(M).find().toArray())).not.toContain('PLAIN');
  });

  test('filters on readable parts of the same subdocuments still work', async () => {
    const M = build();
    await M.create({
      name: 'a',
      one: { secret: 's', open: 'o' },
      items: [{ secret: 't', open: 'p' }],
    });
    expect(await M.countDocuments({ 'one.open': 'o' })).toBe(1);
    expect(await M.countDocuments({ items: { $elemMatch: { open: 'p' } } })).toBe(1);
    expect(await M.countDocuments({ one: { $exists: true } })).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// tenantKeys
// ---------------------------------------------------------------------------

function vault(options: Record<string, any> = {}) {
  const keys = new Map<string, number>([
    ['acme', 11],
    ['ACME', 33],
    ['globex', 22],
  ]);
  let loads = 0;
  let delay = 0;
  const provider = createTenantKeyProvider({
    async load(tenantId) {
      loads++;
      const seed = keys.get(tenantId);
      if (delay) {
        await new Promise((resolve) => setTimeout(resolve, delay));
      }
      return seed === undefined
        ? null
        : {
            keys: [{ id: 'k1', key: Buffer.alloc(32, seed) }],
            searchKey: Buffer.alloc(32, seed + 1),
          };
    },
    ...options,
  });
  return {
    keys,
    provider,
    loads: () => loads,
    slow: (ms: number) => (delay = ms),
  };
}

function tenantModel(provider: any, schemaOptions: Record<string, any> = {}, extra = {}) {
  const schema = new Schema(
    { tenantId: { type: String, lowercase: true }, name: String, email: String },
    schemaOptions,
  );
  schema.plugin(mongooseEncryptionDecryption as any, {
    fields: ['email'],
    tenantKeys: { field: 'tenantId', provider },
    ...extra,
  });
  return mongoose.model(name(), schema) as any;
}

describe('tenantKeys (final pass)', () => {
  test("under a collation, an update cannot encrypt with another tenant's keys", async () => {
    const { provider } = vault();
    const schema = new Schema({ tenantId: String, name: String, email: String });
    schema.plugin(mongooseEncryptionDecryption as any, {
      fields: ['email'],
      tenantKeys: { field: 'tenantId', provider },
    });
    const M: any = mongoose.model(name(), schema);
    await provider.ready(['acme', 'ACME']);
    const doc = await M.create({ tenantId: 'acme', email: 'victim@x' });
    const collation = { locale: 'en', strength: 2 };
    await expect(
      M.updateOne({ tenantId: 'ACME' }, { $set: { email: 'planted@x' } }, { collation }),
    ).rejects.toThrow(/collation/);
    // Readable fields can still be updated with a collation.
    await M.updateOne({ tenantId: 'ACME' }, { $set: { name: 'n' } }, { collation });
    expect(((await M.findById(doc._id).lean()) as any).email).toBe('victim@x');
  });

  test('forget() during a running load does not bring deleted keys back', async () => {
    const v = vault();
    v.slow(50);
    const running = v.provider.ready('acme');
    v.keys.delete('acme');
    v.provider.forget('acme');
    await running.catch(() => undefined);
    expect(v.provider.isLoaded('acme')).toBe(false);
    v.slow(0);
    await expect(v.provider.ready('acme')).rejects.toThrow(KeysUnavailableError);
  });

  test("a shredded tenant's documents can still be counted and deleted through the model", async () => {
    const v = vault();
    const M = tenantModel(v.provider);
    await v.provider.ready('acme');
    await M.create([
      { tenantId: 'acme', name: 'a', email: 'a@x' },
      { tenantId: 'acme', name: 'b' },
    ]);
    v.keys.delete('acme');
    v.provider.forget('acme');
    await expect(M.find({ tenantId: 'acme' })).rejects.toThrow(KeysUnavailableError);
    expect(await M.countDocuments({ tenantId: 'acme' })).toBe(2);
    await M.updateMany({ tenantId: 'acme' }, { $set: { name: 'gone' } });
    expect((await M.deleteMany({ tenantId: 'acme' })).deletedCount).toBe(2);
  });

  test('a failed load is remembered briefly, wrapped with a stable code', async () => {
    let calls = 0;
    const provider = createTenantKeyProvider({
      load() {
        calls++;
        throw new Error('KMS down for tenant acme');
      },
    });
    const error: any = await provider.ready('acme').catch((failure) => failure);
    expect(error).toBeInstanceOf(KeysUnavailableError);
    expect(error.code).toBe(ErrorCodes.KEYS);
    expect(error.message).not.toContain('acme');
    expect(error.cause?.message).toBe('KMS down for tenant acme');
    await provider.ready('acme').catch(() => undefined);
    expect(calls).toBe(1);
    provider.forget('acme');
    await provider.ready('acme').catch(() => undefined);
    expect(calls).toBe(2);
  });

  test('hooks cast the tenant id as the schema does (lowercase)', async () => {
    const v = vault();
    const M = tenantModel(v.provider);
    await v.provider.ready('acme');
    await M.create({ tenantId: 'acme', email: 'a@x' });
    v.provider.forget();
    // 'ACME' is stored as 'acme' by the schema: the hook must load acme's keys.
    expect(((await M.findOne({ tenantId: 'ACME' }).lean()) as any).email).toBe('a@x');
  });

  test('tenantKeys without fields is a configuration error, not a TypeError', () => {
    const schema = new Schema({ tenantId: String, email: String });
    expect(() =>
      schema.plugin(mongooseEncryptionDecryption as any, {
        tenantKeys: { field: 'tenantId', provider: vault().provider },
      }),
    ).toThrow(EncryptionConfigError);
  });
});

// ---------------------------------------------------------------------------
// decrypt: false and read events
// ---------------------------------------------------------------------------

describe('decrypt: false and read events (final pass)', () => {
  const build = (extra: Record<string, unknown> = {}) => {
    const schema = new Schema({ name: String, ssn: String });
    schema.plugin(mongooseEncryptionDecryption as any, { fields: ['ssn'], keys: KEYS, ...extra });
    return mongoose.model(name(), schema) as any;
  };

  test('only find, findOne and aggregate accept decrypt: false', async () => {
    const M = build();
    await M.create({ name: 'a', ssn: 'SSN-A' });
    const stored = { decrypt: false };
    await expect(M.distinct('ssn').setOptions(stored).lean()).rejects.toThrow(/only for reads/);
    await expect(M.countDocuments().setOptions(stored).lean()).rejects.toThrow(/only for reads/);
    await expect(M.updateOne({}, { name: 'b' }).setOptions(stored).lean()).rejects.toThrow(
      /only for reads/,
    );
    await expect(M.deleteMany({}).setOptions(stored)).rejects.toThrow(/only for reads/);
    expect(((await M.findOne().setOptions(stored).lean()) as any).ssn).toMatch(/^med2\./);
  });

  test('decrypt: false keeps _id out when the projection says so (bindToDocument)', async () => {
    const M = build({ bindToDocument: true });
    await M.create({ name: 'a', ssn: 'S' });
    const [doc] = await M.find({ name: 'a' }, { _id: 0, ssn: 1 })
      .setOptions({ decrypt: false })
      .lean();
    expect(Object.keys(doc)).toEqual(['ssn']);
  });

  test("read events of populated documents carry the caller's context", async () => {
    const P = build();
    // The parent uses the plugin too: on Mongoose 6.6.x a parent without it
    // may lose the context (documented driver 4.9 limitation).
    const parent = new Schema({
      note: String,
      ref: { type: Schema.Types.ObjectId, ref: P.modelName },
    });
    parent.plugin(mongooseEncryptionDecryption as any, { fields: ['note'], keys: KEYS });
    const R: any = mongoose.model(name(), parent);
    const p = await P.create({ name: 'p', ssn: 'S' });
    await R.create({ ref: p._id });
    const context = new AsyncLocalStorage<{ user: string }>();
    const seen: Array<string | undefined> = [];
    const listener = () => seen.push(context.getStore()?.user);
    subscribe(DiagnosticChannels.DECRYPT, listener);
    try {
      await context.run({ user: 'reader' }, async () => {
        await R.find().populate('ref');
      });
    } finally {
      unsubscribe(DiagnosticChannels.DECRYPT, listener);
    }
    expect(seen).toEqual(['reader']);
  });
});

// ---------------------------------------------------------------------------
// options and writes
// ---------------------------------------------------------------------------

describe('options and writes (final pass)', () => {
  const plug = (options: Record<string, unknown>) => () =>
    new Schema({ email: String, ssn: String }).plugin(mongooseEncryptionDecryption as any, options);

  test('options inside searchable and legacy are validated', () => {
    const base = { fields: ['email'], keys: KEYS, searchKey: Buffer.alloc(32, 9) };
    expect(plug({ ...base, searchable: { email: { uniqe: true } } })).toThrow(
      /Unknown option "uniqe"/,
    );
    expect(plug({ ...base, searchable: { email: { normalize: 'lower' } } })).toThrow(/function/);
    expect(plug({ ...base, searchable: { email: { unique: 'yes' } } })).toThrow(/true or false/);
    const v1 = { encodedFields: ['email'], privateKey: 'fake' };
    expect(plug({ ...v1, legacy: null })).toThrow(EncryptionConfigError);
    expect(plug({ ...v1, legacy: true })).toThrow(EncryptionConfigError);
    expect(plug({ ...v1, legacy: { algorythm: 'aes-256-cbc' } })).toThrow(
      /Unknown "legacy" setting/,
    );
    expect(plug({ ...v1, legacy: { typedValues: 'yes' } })).toThrow(/typedValues/);
  });

  test('an empty 1.x field list still checks the other options', () => {
    const v1 = { encodedFields: [], privateKey: 'fake' };
    for (const extra of [
      { writeFormat: 'v3' },
      { bindToDocument: 'yes' },
      { requireEncrypted: 'yes' },
      { searchable: ['nope'] },
      { keyProvider: { x: 1 } },
    ]) {
      expect(plug({ ...v1, ...extra })).toThrow(EncryptionConfigError);
    }
  });

  test('$set of undefined on a searchable field removes its old hash', async () => {
    const schema = new Schema({ email: String });
    schema.plugin(mongooseEncryptionDecryption as any, {
      fields: ['email'],
      keys: KEYS,
      searchable: ['email'],
      searchKey: Buffer.alloc(32, 9),
    });
    const M: any = mongoose.model(name(), schema);
    const doc = await M.create({ email: 'old@x' });
    await M.collection.updateOne({ _id: doc._id }, { $set: { email: undefined } });
    expect(await M.countDocuments({ email: 'old@x' })).toBe(0);
  });
});
