// Loading keys from your own key store (a KMS, Vault, a secrets file) once,
// before the schema is built. To load them at run time and refresh them
// without a restart, use createKeyProvider (examples/key-provider-kms.mjs).
// Run: MED_TEST_MONGODB_URI=mongodb://127.0.0.1:27017/med_examples node examples/custom-key-provider.mjs
import mongoose from 'mongoose';
import { mongooseEncryptionDecryption, generateKey } from 'mongoose-encryption-decryption';

/** Stand-in for a KMS call that returns data keys by id. Replace with yours. */
async function fetchDataKeys() {
  return [
    { id: 'kms-2026-12', key: generateKey() }, // primary: encrypts
    { id: 'kms-2026-06', key: generateKey() }, // older: decrypts only
  ];
}

const keys = await fetchDataKeys();
const schema = new mongoose.Schema({ secret: String });
schema.plugin(mongooseEncryptionDecryption, { fields: ['secret'], keys });
const Vault = mongoose.model('ProviderVault', schema);

await mongoose.connect(
  process.env.MED_TEST_MONGODB_URI ?? 'mongodb://127.0.0.1:27017/med_examples',
);
try {
  const doc = await Vault.create({ secret: 'launch codes' });
  const stored = await mongoose.connection.db
    .collection(Vault.collection.name)
    .findOne({ _id: doc._id });
  console.log('written with key id:', stored.secret.split('.')[1]);
} finally {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
}
