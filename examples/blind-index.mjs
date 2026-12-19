// Searchable fields: equality queries on an encrypted field via a blind index
// (HMAC-SHA-256 stored next to the field). See docs/QUERYING.md for the
// trade-offs: equal values have equal hashes.
// Run: MED_TEST_MONGODB_URI=mongodb://127.0.0.1:27017/med_examples node examples/blind-index.mjs
import mongoose from 'mongoose';
import { mongooseEncryptionDecryption, generateKey } from 'mongoose-encryption-decryption';

const schema = new mongoose.Schema({ email: String, ssn: String });
schema.plugin(mongooseEncryptionDecryption, {
  fields: ['email', 'ssn'],
  keys: [{ id: 'k1', key: generateKey() }],
  searchKey: generateKey(), // a separate key, used only for the hashes
  searchable: { email: { normalize: (value) => value.trim().toLowerCase(), unique: true } },
});
const Customer = mongoose.model('SearchCustomer', schema);

await mongoose.connect(
  process.env.MED_TEST_MONGODB_URI ?? 'mongodb://127.0.0.1:27017/med_examples',
);
try {
  await Customer.init(); // builds the unique index on the hash
  await Customer.create({ email: 'Lin@Example.com', ssn: '000-00-0000' });
  const found = await Customer.findOne({ email: 'lin@example.com' });
  console.log('found by encrypted email:', found !== null);
  try {
    await Customer.find({ ssn: '000-00-0000' }); // ssn is not searchable
  } catch (error) {
    console.log('not searchable ->', error.code); // ERR_MED_UNSUPPORTED
  }
} finally {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
}
