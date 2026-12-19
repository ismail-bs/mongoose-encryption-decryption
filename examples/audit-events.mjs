// Audit and metrics events: subscribe to decryption failures (tampering, a
// wrong key) and to re-encryption runs. Events carry model, field, key id and
// error code, never values or keys.
// Run: MED_TEST_MONGODB_URI=mongodb://127.0.0.1:27017/med_examples node examples/audit-events.mjs
import { subscribe } from 'node:diagnostics_channel';
import mongoose from 'mongoose';
import {
  DiagnosticChannels,
  generateKey,
  mongooseEncryptionDecryption,
} from 'mongoose-encryption-decryption';

subscribe(DiagnosticChannels.DECRYPT_ERROR, (event) => console.log('decrypt error event:', event));
subscribe(DiagnosticChannels.REENCRYPT, (event) => console.log('reencrypt event:', event));

const schema = new mongoose.Schema({ name: String, ssn: String });
schema.plugin(mongooseEncryptionDecryption, {
  fields: ['ssn'],
  keys: [{ id: 'k1', key: process.env.FIELD_KEY ?? generateKey() }],
});
const Patient = mongoose.model('AuditPatient', schema);

await mongoose.connect(
  process.env.MED_TEST_MONGODB_URI ?? 'mongodb://127.0.0.1:27017/med_examples',
);
try {
  const doc = await Patient.create({ name: 'a', ssn: '123-45-6789' });
  await Patient.reencryptAll({ dryRun: true });
  // Someone changes the stored value directly in the database.
  const raw = mongoose.connection.db.collection(Patient.collection.name);
  const { ssn } = await raw.findOne({ _id: doc._id });
  await raw.updateOne({ _id: doc._id }, { $set: { ssn: `${ssn.slice(0, -4)}AAAA` } });
  await Patient.findById(doc._id).catch((error) => console.log('read failed:', error.code));
} finally {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
}
