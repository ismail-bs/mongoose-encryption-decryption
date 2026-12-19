/**
 * `tenantKeys`: each tenant's values are encrypted with that tenant's own
 * keys. What it is for: deleting one tenant's keys (crypto-shredding) makes
 * that tenant's data unreadable everywhere, backups included, while other
 * tenants keep working. It also stops a value of one tenant from being read
 * as another tenant's, since the other tenant's keys cannot decrypt it.
 */
import mongoose, { Schema } from 'mongoose';
import {
  createTenantKeyProvider,
  DecryptionError,
  EncryptionConfigError,
  EncryptionStatics,
  KeysUnavailableError,
  mongooseEncryptionDecryption,
  UnsupportedOperationError,
} from '../src';
import { connect, disconnect, driver, ENVELOPE, stored } from './database';

type AnyModel = mongoose.Model<any> & EncryptionStatics;

let counter = 0;
const name = () => `Tenant${++counter}`;

/** A fake vault: one key and one search key per tenant, deletable. */
function vault() {
  const keys = new Map<string, number>([
    ['acme', 11],
    ['globex', 22],
  ]);
  const loads: string[] = [];
  const provider = createTenantKeyProvider({
    load(tenantId) {
      loads.push(tenantId);
      const seed = keys.get(tenantId);
      return seed === undefined
        ? null
        : {
            keys: [{ id: 'k1', key: Buffer.alloc(32, seed) }],
            searchKey: Buffer.alloc(32, seed + 1),
          };
    },
  });
  return { keys, loads, provider };
}

function model(
  provider: any,
  options: Record<string, any> = {},
  definition: Record<string, any> = { tenantId: String, name: String, email: String },
): AnyModel {
  const schema = new Schema(definition);
  schema.plugin(mongooseEncryptionDecryption as any, {
    fields: ['email'],
    tenantKeys: { field: 'tenantId', provider },
    ...options,
  });
  return mongoose.model(name(), schema) as unknown as AnyModel;
}

beforeAll(connect);
afterAll(disconnect);

describe('tenantKeys', () => {
  test('encrypts each tenant with its own keys and reads them back', async () => {
    const { provider } = vault();
    const User = model(provider);
    const a = await User.create({ tenantId: 'acme', name: 'a', email: 'a@acme.test' });
    const g = await User.create({ tenantId: 'globex', name: 'g', email: 'g@globex.test' });
    const storedA = (await stored(User, a._id)).email;
    const storedG = (await stored(User, g._id)).email;
    expect(storedA).toMatch(ENVELOPE);
    expect(storedG).toMatch(ENVELOPE);
    expect(JSON.stringify(await driver(User).find().toArray())).not.toContain('@acme.test');

    const found = await User.find().sort({ name: 1 }).lean();
    expect(found.map((doc: any) => doc.email)).toEqual(['a@acme.test', 'g@globex.test']);
  });

  test('a value copied into a document of another tenant fails to decrypt', async () => {
    const { provider } = vault();
    const User = model(provider);
    const a = await User.create({ tenantId: 'acme', name: 'a', email: 'secret@acme.test' });
    const g = await User.create({ tenantId: 'globex', name: 'g', email: 'g@globex.test' });
    // Someone with write access to the database, but no keys, copies a value.
    await driver(User).updateOne(
      { _id: g._id },
      { $set: { email: (await stored(User, a._id)).email } },
    );
    await expect(User.findById(g._id)).rejects.toThrow(DecryptionError);
  });

  test('deleting a tenant key makes only that tenant unreadable (crypto-shredding)', async () => {
    const { keys, provider } = vault();
    const User = model(provider);
    const a = await User.create({ tenantId: 'acme', email: 'a@acme.test' });
    const g = await User.create({ tenantId: 'globex', email: 'g@globex.test' });

    keys.delete('acme');
    provider.forget('acme');

    await expect(User.findById(a._id)).rejects.toThrow(KeysUnavailableError);
    await expect(User.find({ tenantId: 'acme' })).rejects.toThrow(KeysUnavailableError);
    expect(((await User.findById(g._id)) as any).email).toBe('g@globex.test');
    // The stored value is still there, but no key in the world can read it.
    expect((await stored(User, a._id)).email).toMatch(ENVELOPE);
  });

  test('save() of a loaded document names its tenant and updates in place', async () => {
    const { provider } = vault();
    const User = model(provider);
    const created = await User.create({ tenantId: 'acme', name: 'a', email: 'old@acme.test' });
    const doc: any = await User.findById(created._id);
    doc.email = 'new@acme.test';
    await doc.save();
    expect(((await User.findById(created._id)) as any).email).toBe('new@acme.test');

    // A projection without the tenant field still gets it, so save() works.
    const partial: any = await User.findById(created._id).select('email');
    expect(partial.tenantId).toBe('acme');
    partial.email = 'third@acme.test';
    await partial.save();
    expect(((await User.findById(created._id)) as any).email).toBe('third@acme.test');
  });

  test('updates take the tenant from the filter', async () => {
    const { provider } = vault();
    const User = model(provider);
    await User.create({ tenantId: 'acme', name: 'a', email: 'a@acme.test' });
    await User.create({ tenantId: 'acme', name: 'b', email: 'b@acme.test' });
    await User.updateMany({ tenantId: 'acme' }, { $set: { email: 'same@acme.test' } });
    const docs = await User.find({ tenantId: 'acme' }).lean();
    expect(docs.map((doc: any) => doc.email)).toEqual(['same@acme.test', 'same@acme.test']);
    await expect(
      User.updateMany({ name: 'a' }, { $set: { email: 'x@acme.test' } }),
    ).rejects.toThrow(UnsupportedOperationError);
  });

  test('the tenant field cannot be changed by an update', async () => {
    const { provider } = vault();
    const User = model(provider);
    const doc: any = await User.create({ tenantId: 'acme', email: 'a@acme.test' });
    await expect(
      User.updateOne({ _id: doc._id, tenantId: 'acme' }, { $set: { tenantId: 'globex' } }),
    ).rejects.toThrow(/cannot be changed by an update/);
    await expect(User.updateOne({ _id: doc._id }, { $unset: { tenantId: 1 } })).rejects.toThrow(
      UnsupportedOperationError,
    );
    // Found in review: an upsert could insert a document of another tenant
    // whose values were encrypted with the filter tenant's keys.
    await expect(
      User.updateOne(
        { tenantId: 'acme', name: 'n' },
        { $setOnInsert: { tenantId: 'globex' }, $set: { email: 'x@acme.test' } },
        { upsert: true },
      ),
    ).rejects.toThrow(UnsupportedOperationError);
    await User.updateOne(
      { tenantId: 'acme', name: 'n' },
      { $setOnInsert: { tenantId: 'acme' }, $set: { email: 'x@acme.test' } },
      { upsert: true },
    );
    expect(((await User.findOne({ tenantId: 'acme', name: 'n' })) as any).email).toBe(
      'x@acme.test',
    );
    const loaded: any = await User.findById(doc._id);
    loaded.tenantId = 'globex';
    await expect(loaded.save()).rejects.toThrow(UnsupportedOperationError);
    expect((await stored(User, doc._id)).tenantId).toBe('acme');
  });

  test('replacing a document moves it to another tenant with that tenant’s keys', async () => {
    const { provider } = vault();
    const User = model(provider);
    const doc: any = await User.create({ tenantId: 'acme', email: 'a@acme.test' });
    await User.replaceOne(
      { _id: doc._id, tenantId: 'acme' },
      { tenantId: 'globex', email: 'moved@globex.test' },
    );
    expect(((await User.findById(doc._id)) as any).email).toBe('moved@globex.test');
  });

  test('searchable fields have hashes per tenant', async () => {
    const { provider } = vault();
    const User = model(provider, { searchable: ['email'] });
    await User.create({ tenantId: 'acme', email: 'same@example.test' });
    await User.create({ tenantId: 'globex', email: 'same@example.test' });
    const [a, g] = await driver(User).find().sort({ tenantId: 1 }).toArray();
    // The same address hashes differently per tenant, so shredding a tenant
    // also removes the means to match its hashes.
    expect(a.email__bidx).not.toBe(g.email__bidx);
    expect(await User.countDocuments({ tenantId: 'acme', email: 'same@example.test' })).toBe(1);
    await expect(User.find({ email: 'same@example.test' })).rejects.toThrow(
      UnsupportedOperationError,
    );
    expect(User.blindIndex('email', 'same@example.test', 'acme')).toBe(a.email__bidx);
  });

  test('loads keys on demand once per tenant, and ready() for operations hooks do not see', async () => {
    const { loads, provider } = vault();
    const User = model(provider);
    await User.create({ tenantId: 'acme', email: 'a@acme.test' });
    await User.find({ tenantId: 'acme' });
    expect(loads).toEqual(['acme']);

    // insertMany has no hook that sees the tenant: it needs ready() first.
    await expect(User.insertMany([{ tenantId: 'globex', email: 'g@globex.test' }])).rejects.toThrow(
      KeysUnavailableError,
    );
    await provider.ready('globex');
    await User.insertMany([{ tenantId: 'globex', email: 'g@globex.test' }]);
    expect(await User.countDocuments({ tenantId: 'globex' })).toBe(1);
  });

  test('expired keys are not used until they are loaded again', async () => {
    let now = 1_000_000;
    const spy = vi.spyOn(Date, 'now').mockImplementation(() => now);
    try {
      const provider = createTenantKeyProvider({
        load: () => [{ id: 'k1', key: Buffer.alloc(32, 5) }],
        maxAge: 1000,
      });
      await provider.ready('acme');
      expect(provider.isLoaded('acme')).toBe(true);
      now += 1000;
      expect(provider.isLoaded('acme')).toBe(false);
    } finally {
      spy.mockRestore();
    }
  });

  test('keeps at most maxTenants tenants in memory', async () => {
    const provider = createTenantKeyProvider({
      load: () => [{ id: 'k1', key: Buffer.alloc(32, 5) }],
      maxTenants: 2,
    });
    await provider.ready(['a', 'b']);
    await provider.ready('c');
    expect(['a', 'b', 'c'].map((id) => provider.isLoaded(id))).toEqual([false, true, true]);
  });

  test('rejects configurations that cannot work', () => {
    const { provider } = vault();
    expect(() => model(provider, { keys: [{ id: 'k1', key: Buffer.alloc(32, 1) }] })).toThrow(
      EncryptionConfigError,
    );
    expect(() => model(provider, { fields: ['email', 'tenantId'] })).toThrow(/cannot be encrypted/);
    expect(() => model(provider, { tenantKeys: { field: 'missing', provider } })).toThrow(
      /not a field/,
    );
    expect(() => model(provider, { tenantKeys: { field: 'tenantId', provider: {} } })).toThrow(
      EncryptionConfigError,
    );
    expect(() => createTenantKeyProvider({ load: () => null, maxTenants: 0 })).toThrow(
      EncryptionConfigError,
    );
  });

  test('aggregate, distinct, cursors and upserts with the tenant in the filter', async () => {
    const { provider } = vault();
    const User = model(provider);
    await User.create({ tenantId: 'acme', name: 'a', email: 'a@acme.test' });
    await User.create({ tenantId: 'globex', name: 'g', email: 'g@globex.test' });

    const aggregated = await User.aggregate([{ $match: { tenantId: 'acme' } }]);
    expect(aggregated.map((doc: any) => doc.email)).toEqual(['a@acme.test']);
    expect(await User.distinct('email', { tenantId: 'acme' })).toEqual(['a@acme.test']);
    // distinct returns bare values: without the tenant there is no key.
    await expect(User.distinct('email')).rejects.toThrow(UnsupportedOperationError);

    const seen: string[] = [];
    for await (const doc of User.find({ tenantId: 'globex' }).cursor()) {
      seen.push((doc as any).email);
    }
    expect(seen).toEqual(['g@globex.test']);

    await User.findOneAndUpdate(
      { tenantId: 'acme', name: 'new' },
      { $set: { email: 'upserted@acme.test' } },
      { upsert: true },
    );
    const upserted: any = await User.findOne({ tenantId: 'acme', name: 'new' }).lean();
    expect(upserted.email).toBe('upserted@acme.test');
    expect(upserted.tenantId).toBe('acme');
  });

  test('populate and bulkWrite need ready() for the tenants they touch', async () => {
    const { provider } = vault();
    const User = model(provider);
    const orderSchema = new Schema({
      tenantId: String,
      user: { type: Schema.Types.ObjectId, ref: User.modelName },
    });
    const Order = mongoose.model(name(), orderSchema);
    await provider.ready('acme');
    const user = await User.create({ tenantId: 'acme', email: 'a@acme.test' });
    await Order.create({ tenantId: 'acme', user: user._id });
    provider.forget();
    // The populate query filters by _id only: no hook can see the tenant.
    await expect(Order.findOne().populate('user')).rejects.toThrow(KeysUnavailableError);
    await provider.ready('acme');
    expect(((await Order.findOne().populate('user')) as any).user.email).toBe('a@acme.test');

    await User.bulkWrite([
      { insertOne: { document: { tenantId: 'acme', email: 'bulk@acme.test' } } },
      {
        updateOne: {
          filter: { tenantId: 'acme', _id: user._id },
          update: { $set: { email: 'b2@acme.test' } },
        },
      },
    ]);
    expect(((await User.findById(user._id)) as any).email).toBe('b2@acme.test');
  });

  test('reencryptAll rotates each tenant to its own new key', async () => {
    const seeds = new Map<string, number[]>([
      ['acme', [11]],
      ['globex', [22]],
    ]);
    const provider = createTenantKeyProvider({
      load: (tenantId) =>
        (seeds.get(tenantId) ?? []).map((seed, index, all) => ({
          id: `k${all.length - index}`,
          key: Buffer.alloc(32, seed),
        })),
    });
    const User = model(provider);
    const a = await User.create({ tenantId: 'acme', email: 'a@acme.test' });
    const g = await User.create({ tenantId: 'globex', email: 'g@globex.test' });
    // acme gets a new primary key (first in the list); globex keeps its own.
    seeds.set('acme', [33, 11]);
    provider.forget();
    const result = await User.reencryptAll();
    expect(result).toMatchObject({ scanned: 2, updated: 1, failed: 0 });
    expect((await stored(User, a._id)).email).toMatch(/^med2\.k2\./);
    expect((await stored(User, g._id)).email).toMatch(/^med2\.k1\./);
    expect(((await User.findById(a._id)) as any).email).toBe('a@acme.test');
  });

  test('reencryptAll reports a shredded tenant with continueOnError', async () => {
    const { keys, provider } = vault();
    const User = model(provider);
    await User.create({ tenantId: 'acme', email: 'a@acme.test' });
    await User.create({ tenantId: 'globex', email: 'g@globex.test' });
    keys.delete('acme');
    provider.forget();
    const result = await User.reencryptAll({ continueOnError: true });
    expect(result).toMatchObject({ scanned: 2, failed: 1 });
    await expect(User.reencryptAll()).rejects.toThrow(KeysUnavailableError);
  });

  test('ObjectId tenant fields, and bindToDocument together with tenantKeys', async () => {
    const tenant = new mongoose.Types.ObjectId();
    const loads: string[] = [];
    const provider = createTenantKeyProvider({
      load: (tenantId) => {
        loads.push(tenantId);
        return [{ id: 'k1', key: Buffer.alloc(32, 7) }];
      },
    });
    const User = model(
      provider,
      { bindToDocument: true },
      {
        tenantId: Schema.Types.ObjectId,
        email: String,
      },
    );
    const a = await User.create({ tenantId: tenant, email: 'a@acme.test' });
    const b = await User.create({ tenantId: tenant, email: 'b@acme.test' });
    expect(loads).toEqual([tenant.toHexString()]);
    expect((await stored(User, a._id)).email).toMatch(/^med2d\./);
    // Same tenant, but the value is bound to its own document.
    await driver(User).updateOne(
      { _id: b._id },
      { $set: { email: (await stored(User, a._id)).email } },
    );
    await expect(User.findById(b._id)).rejects.toThrow(DecryptionError);
    expect(((await User.findById(a._id)) as any).email).toBe('a@acme.test');
  });

  test('a tenant without keys fails loudly, and errors never contain the tenant id', async () => {
    const { provider } = vault();
    const error = await provider.ready('unknown-tenant').catch((caught) => caught);
    expect(error).toBeInstanceOf(KeysUnavailableError);
    expect(String(error.message)).not.toContain('unknown-tenant');
  });
});
