// Nested objects, arrays of values and arrays of subdocuments (CommonJS).
// Run: MED_TEST_MONGODB_URI=mongodb://127.0.0.1:27017/med_examples node examples/nested-and-arrays.cjs
const mongoose = require('mongoose');
const { mongooseEncryptionDecryption, generateKey } = require('mongoose-encryption-decryption');

const schema = new mongoose.Schema({
  name: String,
  address: { street: String, city: String },
  tags: [String],
  contacts: [{ label: String, phone: String }],
});
schema.plugin(mongooseEncryptionDecryption, {
  // Full paths: every element of `tags` and the phone of every contact.
  fields: ['address.street', 'tags', 'contacts.phone'],
  keys: [{ id: 'k1', key: process.env.FIELD_KEY ?? generateKey() }],
});
const Person = mongoose.model('NestedPerson', schema);

(async () => {
  await mongoose.connect(
    process.env.MED_TEST_MONGODB_URI ?? 'mongodb://127.0.0.1:27017/med_examples',
  );
  try {
    const doc = await Person.create({
      name: 'Grace',
      address: { street: '1 Main St', city: 'Arlington' },
      tags: ['vip', 'beta'],
      contacts: [{ label: 'home', phone: '555-0100' }],
    });
    await Person.updateOne(
      { _id: doc._id },
      { $push: { contacts: { label: 'work', phone: '555-0199' } } },
    );
    const read = await Person.findById(doc._id);
    console.log(
      read.address.street,
      read.tags.join(','),
      read.contacts.map((c) => c.phone).join(','),
    );
  } finally {
    await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
  }
})();
