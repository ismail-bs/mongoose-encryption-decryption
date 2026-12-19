// Basic usage: encrypt two fields of a model.
// Run: MED_TEST_MONGODB_URI=mongodb://127.0.0.1:27017/med_examples node examples/basic.mjs
import mongoose from 'mongoose';
import { mongooseEncryptionDecryption, generateKey } from 'mongoose-encryption-decryption';

// In production, load the key from a secret manager. A random key here keeps
// the example self-contained (data written by one run is unreadable by the next).
const FIELD_KEY = process.env.FIELD_KEY ?? generateKey();

const userSchema = new mongoose.Schema({ name: String, email: String, phone: String });
userSchema.plugin(mongooseEncryptionDecryption, {
  fields: ['email', 'phone'],
  keys: [{ id: 'k1', key: FIELD_KEY }],
});
const User = mongoose.model('BasicUser', userSchema);

await mongoose.connect(
  process.env.MED_TEST_MONGODB_URI ?? 'mongodb://127.0.0.1:27017/med_examples',
);
try {
  const user = await User.create({
    name: 'Ada',
    email: 'ada@example.com',
    phone: '+44 20 0000 0000',
  });
  // The raw driver collection bypasses the plugin (Model.collection does not).
  const stored = await mongoose.connection.db
    .collection(User.collection.name)
    .findOne({ _id: user._id });
  console.log('stored email starts with:', stored.email.slice(0, 8)); // med2.k1.
  const read = await User.findById(user._id).lean();
  console.log('read back:', read.email === 'ada@example.com');
} finally {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
}
