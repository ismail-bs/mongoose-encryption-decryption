// Lock encrypted values to their document (bindToDocument): a value copied
// into another document fails to decrypt instead of showing one user's data
// on another user's record.
// Run: MED_TEST_MONGODB_URI=mongodb://127.0.0.1:27017/med_examples node examples/bind-to-document.mjs
import mongoose from 'mongoose';
import {
  DecryptionError,
  mongooseEncryptionDecryption,
  generateKey,
} from 'mongoose-encryption-decryption';

const schema = new mongoose.Schema({ name: String, ssn: String });
schema.plugin(mongooseEncryptionDecryption, {
  fields: ['ssn'],
  keys: [{ id: 'k1', key: process.env.FIELD_KEY ?? generateKey() }],
  bindToDocument: true,
});
const Person = mongoose.model('BoundPerson', schema);

await mongoose.connect(
  process.env.MED_TEST_MONGODB_URI ?? 'mongodb://127.0.0.1:27017/med_examples',
);
try {
  const alice = await Person.create({ name: 'Alice', ssn: '111-11-1111' });
  const mallory = await Person.create({ name: 'Mallory', ssn: '999-99-9999' });

  // An attacker with write access to the database, but not the key, copies
  // Alice's encrypted value into Mallory's document.
  const raw = mongoose.connection.db.collection(Person.collection.name);
  const { ssn } = await raw.findOne({ _id: alice._id });
  console.log('stored as:', ssn.slice(0, 9) + '…');
  await raw.updateOne({ _id: mallory._id }, { $set: { ssn } });

  try {
    await Person.findById(mallory._id);
  } catch (error) {
    console.log('copy detected:', error instanceof DecryptionError, error.code);
  }
  console.log('alice still reads:', (await Person.findById(alice._id)).ssn);
} finally {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
}
