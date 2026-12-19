// Key rotation: write with a new key, keep reading the old one, then
// re-encrypt the stored data and retire the old key.
// Run: MED_TEST_MONGODB_URI=mongodb://127.0.0.1:27017/med_examples node examples/key-rotation.mjs
import mongoose from 'mongoose';
import { mongooseEncryptionDecryption, generateKey } from 'mongoose-encryption-decryption';

const OLD_KEY = generateKey();
const NEW_KEY = generateKey();

function model(name, keys) {
  const schema = new mongoose.Schema({ email: String });
  schema.plugin(mongooseEncryptionDecryption, { fields: ['email'], keys });
  return mongoose.model(name, schema, 'rotation_users');
}

await mongoose.connect(
  process.env.MED_TEST_MONGODB_URI ?? 'mongodb://127.0.0.1:27017/med_examples',
);
try {
  const Before = model('RotationBefore', [{ id: '2026-01', key: OLD_KEY }]);
  await Before.create([{ email: 'a@example.com' }, { email: 'b@example.com' }]);

  // Step 1: deploy with the new key first; the old key stays for reading.
  const During = model('RotationDuring', [
    { id: '2026-12', key: NEW_KEY },
    { id: '2026-01', key: OLD_KEY },
  ]);
  // Step 2: rewrite stored values with the new key. Dry-run first.
  console.log('dry run:', await During.reencryptAll({ dryRun: true }));
  console.log('rewrite:', await During.reencryptAll({ batchSize: 100 }));

  // Step 3: the old key can now be removed.
  const After = model('RotationAfter', [{ id: '2026-12', key: NEW_KEY }]);
  console.log('emails:', (await After.find().lean()).map((u) => u.email).join(','));
} finally {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
}
