// Encrypt every field except a few (encryptAllExcept): a field added to the
// schema later is encrypted without anyone remembering to list it.
// Run: MED_TEST_MONGODB_URI=mongodb://127.0.0.1:27017/med_examples node examples/encrypt-all-except.mjs
import mongoose from 'mongoose';
import { mongooseEncryptionDecryption, generateKey } from 'mongoose-encryption-decryption';

const schema = new mongoose.Schema(
  {
    name: String,
    status: String,
    email: String,
    address: { street: String, city: String },
    passportNumber: String, // "added later": encrypted without being listed
  },
  { timestamps: true },
);
schema.plugin(mongooseEncryptionDecryption, {
  encryptAllExcept: ['name', 'status', 'address.city'],
  keys: [{ id: 'k1', key: process.env.FIELD_KEY ?? generateKey() }],
});
const Member = mongoose.model('AllExceptMember', schema);

await mongoose.connect(
  process.env.MED_TEST_MONGODB_URI ?? 'mongodb://127.0.0.1:27017/med_examples',
);
try {
  const doc = await Member.create({
    name: 'Ada',
    status: 'active',
    email: 'ada@example.com',
    address: { street: '1 Main St', city: 'London' },
    passportNumber: 'X1234567',
  });
  const stored = await mongoose.connection.db
    .collection(Member.collection.name)
    .findOne({ _id: doc._id });
  const show = (value) =>
    typeof value === 'string' && value.startsWith('med2.') ? 'encrypted' : value;
  console.log({
    name: show(stored.name),
    status: show(stored.status),
    email: show(stored.email),
    street: show(stored.address.street),
    city: show(stored.address.city),
    passportNumber: show(stored.passportNumber),
    createdAt: stored.createdAt instanceof Date ? 'readable date' : show(stored.createdAt),
  });
  console.log(
    'readable fields still query and sort:',
    await Member.countDocuments({ status: 'active' }),
  );
  console.log('app reads:', (await Member.findById(doc._id)).passportNumber);
} finally {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
}
