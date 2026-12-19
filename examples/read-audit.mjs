// A read audit log: one event per document whose encrypted fields were read,
// with the user from the request context (AsyncLocalStorage). Events carry
// the model, operation, document _id and field paths, never the values.
// Also shows `decrypt: false`, which reads values as stored and logs nothing.
// Run: MED_TEST_MONGODB_URI=mongodb://127.0.0.1:27017/med_examples node examples/read-audit.mjs
import { AsyncLocalStorage } from 'node:async_hooks';
import { subscribe } from 'node:diagnostics_channel';
import mongoose from 'mongoose';
import {
  DiagnosticChannels,
  generateKey,
  mongooseEncryptionDecryption,
} from 'mongoose-encryption-decryption';

const request = new AsyncLocalStorage();
const auditLog = [];
subscribe(DiagnosticChannels.DECRYPT, (event) => {
  auditLog.push({ user: request.getStore()?.user, ...event, documentId: String(event.documentId) });
});

const schema = new mongoose.Schema({ name: String, diagnosis: String });
schema.plugin(mongooseEncryptionDecryption, {
  fields: ['diagnosis'],
  keys: [{ id: 'k1', key: process.env.FIELD_KEY ?? generateKey() }],
});
const Patient = mongoose.model('ReadAuditPatient', schema);

await mongoose.connect(
  process.env.MED_TEST_MONGODB_URI ?? 'mongodb://127.0.0.1:27017/med_examples',
);
try {
  const patient = await Patient.create({ name: 'p1', diagnosis: 'example diagnosis' });
  // exec() inside run(): a Mongoose query only runs when executed, and the
  // event sees the request context the query runs in.
  await request.run({ user: 'dr.khan' }, () => Patient.findById(patient._id).exec());

  const exported = await Patient.find().setOptions({ decrypt: false }).lean();
  console.log('export holds encrypted values:', exported[0].diagnosis.startsWith('med2.'));

  console.log(
    'audit log:',
    auditLog.map((entry) => `${entry.user} ${entry.operation} ${entry.model} ${entry.paths}`),
  );
} finally {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
}
