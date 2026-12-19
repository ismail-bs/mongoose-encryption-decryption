/**
 * Findings of the second review of tenantKeys, the read audit event and
 * `decrypt: false` (2026-12-19). Each test guards one confirmed issue.
 */
import mongoose, { Schema } from 'mongoose';
import { createTenantKeyProvider, mongooseEncryptionDecryption } from '../src';
import { connect, disconnect } from './database';

let counter = 0;
const name = () => `Second${++counter}`;
const keysOf = (tenantId: string) => ({
  keys: [{ id: 'k1', key: Buffer.alloc(32, tenantId === 'acme' ? 1 : 2) }],
});

beforeAll(connect);
afterAll(disconnect);

test("a collection's default collation cannot make an update use another tenant's keys", async () => {
  const db = mongoose.connection.db!;
  const collection = `second_collated_${Date.now()}`;
  await db.createCollection(collection, { collation: { locale: 'en', strength: 2 } });
  const provider = createTenantKeyProvider({ load: keysOf });
  const schema = new Schema(
    { tenantId: String, name: String, email: String },
    { autoCreate: false },
  );
  schema.plugin(mongooseEncryptionDecryption as any, {
    fields: ['email'],
    tenantKeys: { field: 'tenantId', provider },
  });
  const M: any = mongoose.model(name(), schema, collection);
  await M.create({ tenantId: 'ACME', name: 'big', email: 'owner@acme.test' });
  // 'acme' equals 'ACME' under the collection's collation, but not here.
  const result = await M.updateOne(
    { tenantId: 'acme', name: 'big' },
    { $set: { email: 'planted@x' } },
  );
  expect(result.modifiedCount).toBe(0);
  const bulk = await M.bulkWrite([
    {
      updateOne: { filter: { tenantId: 'acme', name: 'big' }, update: { $set: { email: 'b@x' } } },
    },
  ]);
  expect(bulk.modifiedCount).toBe(0);
  expect(((await M.findOne({ tenantId: 'ACME' }).lean()) as any).email).toBe('owner@acme.test');
  // Readable fields keep the collection's collation.
  expect((await M.updateOne({ tenantId: 'acme' }, { $set: { name: 'n' } })).modifiedCount).toBe(1);
});

test('failed tenant loads are capped in memory and expire', async () => {
  const provider: any = createTenantKeyProvider({ load: () => null as any, maxTenants: 10 });
  for (let i = 0; i < 50; i++) {
    await provider.ready(`nobody-${i}`).catch(() => undefined);
  }
  expect(provider.failures.size).toBeLessThanOrEqual(10);
  // forget() without a running load leaves nothing behind.
  for (let i = 0; i < 50; i++) provider.forget(`gone-${i}`);
  expect(provider.running.size).toBe(0);
});

test('Model.collection.distinct refuses decrypt: false', async () => {
  const schema = new Schema({ ssn: String });
  schema.plugin(mongooseEncryptionDecryption as any, {
    fields: ['ssn'],
    keys: [{ id: 'k1', key: Buffer.alloc(32, 1) }],
  });
  const M: any = mongoose.model(name(), schema);
  await M.create({ ssn: 'PLAIN' });
  await expect(M.collection.distinct('ssn', {}, { decrypt: false })).rejects.toMatchObject({
    code: 'ERR_MED_UNSUPPORTED',
  });
  expect(await M.collection.distinct('ssn', {})).toEqual(['PLAIN']);
});

describe('final review round', () => {
  const deferred = () => {
    let resolve!: (value: unknown) => void;
    const promise = new Promise((r) => (resolve = r));
    return { promise, resolve };
  };

  test('a load that started before forget() never brings the keys back, even after a later load', async () => {
    const calls: ReturnType<typeof deferred>[] = [];
    const provider = createTenantKeyProvider({
      load: () => {
        const call = deferred();
        calls.push(call);
        return call.promise as any;
      },
    });
    const first = provider.ready('t1'); // reads the key before it is deleted, slowly
    await new Promise((r) => setImmediate(r));
    provider.forget('t1'); // key deleted in the vault
    const second = provider.ready('t1').catch((error: any) => error);
    await new Promise((r) => setImmediate(r));
    calls[1]!.resolve(null);
    expect((await second).code).toBe('ERR_MED_KEYS');
    calls[0]!.resolve({ keys: [{ id: 'k1', key: Buffer.alloc(32, 9) }] });
    await first.catch(() => undefined);
    expect(provider.isLoaded('t1')).toBe(false);
  });

  test.each([null, false])(
    "collation: %s cannot let a collection's default collation pick another tenant's document",
    async (collation) => {
      const db = mongoose.connection.db!;
      const collection = `second_null_${String(collation)}_${Date.now()}`;
      await db.createCollection(collection, { collation: { locale: 'en', strength: 2 } });
      const provider = createTenantKeyProvider({ load: keysOf });
      const schema = new Schema({ tenantId: String, email: String }, { autoCreate: false });
      schema.plugin(mongooseEncryptionDecryption as any, {
        fields: ['email'],
        tenantKeys: { field: 'tenantId', provider },
      });
      const M: any = mongoose.model(name(), schema, collection);
      await M.create({ tenantId: 'ACME', email: 'owner@acme.test' });
      const update = { $set: { email: 'planted@x' } };
      expect((await M.updateOne({ tenantId: 'acme' }, update, { collation })).modifiedCount).toBe(
        0,
      );
      const bulk = await M.bulkWrite([
        { updateOne: { filter: { tenantId: 'acme' }, update, collation } },
      ]);
      expect(bulk.modifiedCount).toBe(0);
      expect(await M.findOneAndUpdate({ tenantId: 'acme' }, update, { collation })).toBeNull();
      expect(((await M.findOne({ tenantId: 'ACME' }).lean()) as any).email).toBe('owner@acme.test');
    },
  );
});

test('logging providers, ciphers and key rings never prints key bytes', async () => {
  const { inspect } = await import('util');
  const { createFieldCipher, createKeyProvider } = await import('../src');
  const { KeyRing } = await import('../src/crypto');
  const key = Buffer.alloc(32, 7);
  const searchKey = Buffer.alloc(32, 9);
  const keyProvider = createKeyProvider({
    load: () => ({ keys: [{ id: 'k1', key: key.toString('base64') }] }),
  });
  await keyProvider.ready();
  const tenants = createTenantKeyProvider({ load: () => ({ keys: [{ id: 'k1', key }] }) });
  await tenants.ready('a');
  const objects = [
    createFieldCipher({ fields: ['a'], keys: [{ id: 'k1', key }], searchKey }),
    createFieldCipher({ fields: ['a'], privateKey: 'a-1.x-style-passphrase' }),
    keyProvider,
    tenants,
    new KeyRing({ keys: [{ id: 'k1', key }], searchKey }),
  ];
  for (const object of objects) {
    const text = inspect(object, { depth: 10, showHidden: true }) + JSON.stringify(object);
    expect(text).toContain('[keys hidden]');
    for (const secret of [key, searchKey]) {
      expect(text).not.toContain(secret.toString('base64').slice(0, 12));
      expect(text).not.toContain('07 07 07');
      expect(text).not.toContain('09 09 09');
    }
    expect(text).not.toMatch(/<Buffer/);
    // Spread or merged into a log entry (winston merges the meta object).
    const merged = inspect({ ...object }, { depth: 10, showHidden: true });
    const assigned = JSON.stringify(Object.assign({ level: 'info' }, object));
    for (const copy of [merged, assigned]) {
      expect(copy).not.toMatch(/<Buffer|"type":"Buffer"|07 07 07|09 09 09/);
      expect(copy).not.toContain(key.toString('base64').slice(0, 12));
    }
  }
});

test('a stored value changed only in its unused base64 bits is refused, not read as the original', async () => {
  const { KeyRing } = await import('../src/crypto');
  const ring = new KeyRing({ keys: [{ id: 'k1', key: Buffer.alloc(32, 1) }] });
  const stored = ring.encrypt('secret') as string;
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const last = alphabet.indexOf(stored.slice(-1));
  const unused = (6 - ((Buffer.from(stored.split('.')[2]!, 'base64url').length * 8) % 6)) % 6;
  expect(unused).toBeGreaterThan(0);
  const changed = stored.slice(0, -1) + alphabet[last ^ 1];
  expect(changed).not.toBe(stored);
  expect(() => ring.decrypt(changed)).toThrow(expect.objectContaining({ code: 'ERR_MED_DECRYPT' }));
  expect(ring.decrypt(stored)).toBe('secret');
});

test('keys must be the exact base64 of 32 bytes, so a 43-character passphrase is refused', async () => {
  const { parseKey } = await import('../src/crypto');
  const key = Buffer.alloc(32, 5);
  for (const text of [
    key.toString('base64'),
    key.toString('base64').replace(/=$/, ''),
    key.toString('base64url'),
    key.toString('hex'),
  ]) {
    expect(parseKey(text, 'key').equals(key)).toBe(true);
  }
  expect(() => parseKey('my-company-name-mongo-secret-passphrase-123', 'key')).toThrow(
    expect.objectContaining({ code: 'ERR_MED_CONFIG' }),
  );
  // Mixed alphabets are not text any encoder writes.
  const url = Buffer.alloc(32, 0xff).toString('base64url'); // only '_' and 'w'
  const mixed = '+' + url.slice(1);
  expect(() => parseKey(mixed, 'key')).toThrow(expect.objectContaining({ code: 'ERR_MED_CONFIG' }));
});
