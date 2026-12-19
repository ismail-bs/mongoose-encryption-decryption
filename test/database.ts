import mongoose from 'mongoose';

/**
 * The tests need a MongoDB server. They use their own database and drop it
 * before and after, so point MED_TEST_MONGODB_URI at a server you can write
 * to, never at a database that holds real data.
 */
export const URI =
  process.env.MED_TEST_MONGODB_URI ??
  'mongodb://127.0.0.1:27017/mongoose_encryption_decryption_test';

export async function connect(): Promise<void> {
  try {
    mongoose.set('strictQuery', true);
  } catch {
    // Mongoose 6.0.0 to 6.0.9 have no strictQuery option (strict by default).
  }
  await mongoose.connect(URI, { serverSelectionTimeoutMS: 5000 });
  await mongoose.connection.dropDatabase();
}

export async function disconnect(): Promise<void> {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
}

/** The collection of a model in the MongoDB driver, below the plugin. */
export function driver(model: any): any {
  return mongoose.connection.db!.collection(model.collection.name);
}

/** Reads a document with the driver, as it is stored. */
export async function stored(model: any, id: unknown): Promise<any> {
  return driver(model).findOne({ _id: id });
}

export const ENVELOPE = /^med2\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

export const KEY_1 = Buffer.alloc(32, 1).toString('base64');
export const KEY_2 = Buffer.alloc(32, 2).toString('base64');
export const SEARCH_KEY = Buffer.alloc(32, 9).toString('base64');

export const mongooseMajor = Number(mongoose.version.split('.')[0]);
