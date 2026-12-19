// Keys per customer (tenant) and crypto-shredding: each tenant's fields are
// encrypted with that tenant's own key; deleting the key makes all of that
// tenant's encrypted data unreadable, while other tenants keep working.
// The "vault" here is a Map with fake keys; use your KMS or secret store.
// Run: MED_TEST_MONGODB_URI=mongodb://127.0.0.1:27017/med_examples node examples/tenant-keys.mjs
import mongoose from 'mongoose';
import {
  createTenantKeyProvider,
  generateKey,
  mongooseEncryptionDecryption,
} from 'mongoose-encryption-decryption';

const vault = new Map([
  ['acme', generateKey()],
  ['globex', generateKey()],
]);

const tenantKeys = createTenantKeyProvider({
  // Called once per tenant, then cached. null means "this tenant has no keys".
  load: (tenantId) => (vault.has(tenantId) ? [{ id: 'k1', key: vault.get(tenantId) }] : null),
});

const schema = new mongoose.Schema({ tenantId: String, name: String, email: String });
schema.plugin(mongooseEncryptionDecryption, {
  fields: ['email'],
  tenantKeys: { field: 'tenantId', provider: tenantKeys },
});
const Customer = mongoose.model('TenantCustomer', schema);

await mongoose.connect(
  process.env.MED_TEST_MONGODB_URI ?? 'mongodb://127.0.0.1:27017/med_examples',
);
try {
  await Customer.create({ tenantId: 'acme', name: 'Ada', email: 'ada@acme.example' });
  await Customer.create({ tenantId: 'globex', name: 'Grace', email: 'grace@globex.example' });
  const acme = await Customer.findOne({ tenantId: 'acme' }).lean();
  console.log('acme reads its email:', acme.email === 'ada@acme.example');

  // acme leaves: delete its key in the vault, and drop it from this process.
  vault.delete('acme');
  tenantKeys.forget('acme');

  const error = await Customer.findOne({ tenantId: 'acme' }).catch((caught) => caught);
  console.log('acme after shredding:', error.code); // ERR_MED_KEYS
  const globex = await Customer.findOne({ tenantId: 'globex' }).lean();
  console.log('globex still works:', globex.email === 'grace@globex.example');
} finally {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
}
