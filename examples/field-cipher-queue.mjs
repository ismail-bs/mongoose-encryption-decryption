// Encrypt data outside Mongoose: a message for a queue, read by a consumer,
// and the same data read by a Mongoose model. No database is needed for the
// cipher itself; the model part shows that both read each other's values.
// Run: MED_TEST_MONGODB_URI=mongodb://127.0.0.1:27017/med_examples node examples/field-cipher-queue.mjs
import mongoose from 'mongoose';
import {
  createFieldCipher,
  generateKey,
  mongooseEncryptionDecryption,
} from 'mongoose-encryption-decryption';

const keys = [{ id: 'k1', key: process.env.FIELD_KEY ?? generateKey() }];

// Producer: encrypt before the data leaves the service.
const cipher = createFieldCipher({ fields: ['email', 'ssn'], keys });
const body = JSON.stringify(
  cipher.encrypt({ name: 'Ada', email: 'ada@example.com', ssn: '123-45-6789' }),
);
console.log('on the queue:', body.replace(/med2\.k1\.[\w-]+/g, 'med2.k1.…'));

// Consumer (another service, same keys): decrypt what it received.
console.log('consumer reads:', cipher.decrypt(JSON.parse(body)).email);

// The same format as the plugin: a model reads what the cipher wrote.
const schema = new mongoose.Schema({ name: String, email: String, ssn: String });
schema.plugin(mongooseEncryptionDecryption, { fields: ['email', 'ssn'], keys });
const Customer = mongoose.model('CipherCustomer', schema);

await mongoose.connect(
  process.env.MED_TEST_MONGODB_URI ?? 'mongodb://127.0.0.1:27017/med_examples',
);
try {
  const raw = mongoose.connection.db.collection(Customer.collection.name);
  const { insertedId } = await raw.insertOne(JSON.parse(body));
  console.log('model reads:', (await Customer.findById(insertedId)).ssn);
} finally {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
}
