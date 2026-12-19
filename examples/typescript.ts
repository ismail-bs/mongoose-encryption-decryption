// TypeScript usage: typed options, typed statics, typed errors.
// Checked by `npm run test:examples` (compiled with tsc, then run).
import mongoose, { Model, Schema } from 'mongoose';
import {
  DecryptionError,
  EncryptionOptions,
  EncryptionStatics,
  ErrorCodes,
  generateKey,
  mongooseEncryptionDecryption,
} from 'mongoose-encryption-decryption';

interface Patient {
  name: string;
  diagnosis: string;
}
type PatientModel = Model<Patient> & EncryptionStatics;

const options: EncryptionOptions = {
  fields: ['diagnosis'],
  keys: [{ id: 'k1', key: process.env.FIELD_KEY ?? generateKey() }],
};
const schema = new Schema<Patient, PatientModel>({ name: String, diagnosis: String });
schema.plugin(mongooseEncryptionDecryption, options);
const PatientM = mongoose.model<Patient, PatientModel>('TsPatient', schema);

async function main(): Promise<void> {
  await mongoose.connect(
    process.env.MED_TEST_MONGODB_URI ?? 'mongodb://127.0.0.1:27017/med_examples',
  );
  try {
    await PatientM.create({ name: 'Sam', diagnosis: 'healthy' });
    const result = await PatientM.reencryptAll({ dryRun: true });
    console.log('scanned', result.scanned);
    // Written with the raw driver, around the plugin, to simulate tampering.
    await mongoose.connection.db!.collection(PatientM.collection.name).insertOne({
      name: 'tampered',
      diagnosis: 'med2.k1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    });
    try {
      await PatientM.findOne({ name: 'tampered' });
    } catch (error) {
      if (error instanceof DecryptionError)
        console.log('tamper detected:', error.code === ErrorCodes.DECRYPT);
    }
  } finally {
    await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
  }
}
void main();
