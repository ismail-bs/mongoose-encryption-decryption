/**
 * Sharded clusters: runs only when MED_TEST_MONGODB_URI points at a mongos
 * (skipped otherwise). Checks that tenant keys work on a collection sharded
 * by the tenant field, where Mongoose adds the shard key to save() filters.
 */
import mongoose, { Schema } from 'mongoose';
import { createTenantKeyProvider, mongooseEncryptionDecryption } from '../src';
import { connect, disconnect } from './database';

beforeAll(connect);
afterAll(disconnect);

test('tenantKeys on a collection sharded by the tenant field', async (context) => {
  const db = mongoose.connection.db!;
  const hello: any = await db.admin().command({ hello: 1 });
  if (hello.msg !== 'isdbgrid') return context.skip();
  const admin = db.admin();
  await admin.command({ enableSharding: db.databaseName }).catch(() => undefined);
  const name = `sharded_${Date.now()}`;
  await db.createCollection(name);
  await admin.command({ shardCollection: `${db.databaseName}.${name}`, key: { tenantId: 1 } });
  const provider = createTenantKeyProvider({
    load: (tenantId) => ({
      keys: [{ id: 'k1', key: Buffer.alloc(32, tenantId === 'acme' ? 1 : 2) }],
      searchKey: Buffer.alloc(32, tenantId === 'acme' ? 3 : 4),
    }),
  });
  const schema = new Schema({ tenantId: String, name: String, email: String, ssn: String });
  schema.plugin(mongooseEncryptionDecryption as any, {
    fields: ['email', 'ssn'],
    searchable: ['email'],
    tenantKeys: { field: 'tenantId', provider },
  });
  const M: any = mongoose.model(`Sharded${Date.now()}`, schema, name);
  await provider.ready(['acme', 'globex']);
  const a = await M.create({ tenantId: 'acme', name: 'a', email: 'a@acme.test', ssn: 'SSN-ACME' });
  await M.create({ tenantId: 'globex', name: 'g', email: 'g@globex.test', ssn: 'SSN-GLOBEX' });
  const loaded = await M.findById(a._id);
  loaded.ssn = 'SSN-ACME-2';
  await loaded.save();
  await M.updateOne({ tenantId: 'acme', _id: a._id }, { $set: { email: 'a2@acme.test' } });
  await M.insertMany([{ tenantId: 'globex', name: 'g2', email: 'g2@globex.test' }]);
  const found: any = await M.findOne({ tenantId: 'acme', email: 'a2@acme.test' }).lean();
  expect(found.ssn).toBe('SSN-ACME-2');
  expect(await M.countDocuments({ tenantId: 'globex', email: 'g@globex.test' })).toBe(1);
  const raw = JSON.stringify(await db.collection(name).find().toArray());
  for (const plain of ['SSN-ACME', 'SSN-GLOBEX', 'a2@acme.test', 'g2@globex.test']) {
    expect(raw).not.toContain(plain);
  }
  expect((await M.deleteMany({ tenantId: 'acme' })).deletedCount).toBe(1);
});
