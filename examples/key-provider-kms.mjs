// Keys from a KMS with envelope encryption, refreshed without a restart.
// The "KMS" here is simulated with a local master key so the example runs
// anywhere; with AWS KMS, Google Cloud KMS, Azure Key Vault or Vault, the
// load() function calls their decrypt API instead.
// Run: MED_TEST_MONGODB_URI=mongodb://127.0.0.1:27017/med_examples node examples/key-provider-kms.mjs
import { createCipheriv, createDecipheriv, randomBytes } from 'crypto';
import mongoose from 'mongoose';
import { createKeyProvider, mongooseEncryptionDecryption } from 'mongoose-encryption-decryption';

// --- simulated KMS: holds a master key that never leaves it -----------------
const masterKey = randomBytes(32);
const kms = {
  encrypt(plaintext) {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', masterKey, iv);
    const data = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), data]);
  },
  async decrypt(wrapped) {
    const decipher = createDecipheriv('aes-256-gcm', masterKey, wrapped.subarray(0, 12));
    decipher.setAuthTag(wrapped.subarray(12, 28));
    return Buffer.concat([decipher.update(wrapped.subarray(28)), decipher.final()]);
  },
};
// What your configuration stores: data keys encrypted by the KMS, never the keys.
const config = { wrappedKeys: [{ id: 'k2026-01', wrapped: kms.encrypt(randomBytes(32)) }] };
// -----------------------------------------------------------------------------

const keyProvider = createKeyProvider({
  async load() {
    return Promise.all(
      config.wrappedKeys.map(async ({ id, wrapped }) => ({ id, key: await kms.decrypt(wrapped) })),
    );
  },
  onError: (error) => console.error('key refresh failed, previous keys stay in use:', error),
});

const schema = new mongoose.Schema({ name: String, ssn: String });
schema.plugin(mongooseEncryptionDecryption, { fields: ['ssn'], keyProvider });
const Patient = mongoose.model('KmsPatient', schema);

await mongoose.connect(
  process.env.MED_TEST_MONGODB_URI ?? 'mongodb://127.0.0.1:27017/med_examples',
);
try {
  await keyProvider.ready();
  const before = await Patient.create({ name: 'a', ssn: '123-45-6789' });

  // Rotate: a new data key goes first; the old one stays to decrypt.
  config.wrappedKeys.unshift({ id: 'k2026-07', wrapped: kms.encrypt(randomBytes(32)) });
  await keyProvider.refresh();
  const after = await Patient.create({ name: 'b', ssn: '987-65-4321' });

  const raw = mongoose.connection.db.collection(Patient.collection.name);
  const keyId = async (id) => (await raw.findOne({ _id: id })).ssn.split('.')[1];
  console.log(
    'old value key:',
    await keyId(before._id),
    '| new value key:',
    await keyId(after._id),
  );
  console.log('re-encrypted:', (await Patient.reencryptAll()).updated);
  console.log('old value key now:', await keyId(before._id));
  console.log('still reads:', (await Patient.findById(before._id)).ssn);
} finally {
  keyProvider.close();
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
}
