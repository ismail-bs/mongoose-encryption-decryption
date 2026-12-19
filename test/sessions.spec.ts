/**
 * Sessions, transactions and `select: false`. Transactions need a replica
 * set: the Docker setup (docker-compose.yml) and CI run MongoDB as one.
 */
import mongoose, { Schema } from 'mongoose';
import { mongooseEncryptionDecryption } from '../src';
import { connect, disconnect, ENVELOPE, KEY_1, stored } from './database';

let counter = 0;
function model(definition: Record<string, any>, fields: string[]): any {
  const schema = new Schema(definition);
  schema.plugin(mongooseEncryptionDecryption as any, { fields, keys: [{ id: 'k1', key: KEY_1 }] });
  return mongoose.model(`Session${++counter}`, schema);
}

beforeAll(connect);
afterAll(disconnect);

describe('sessions and transactions', () => {
  test('writes in a committed transaction are encrypted and read back decrypted', async () => {
    const M = model({ email: String }, ['email']);
    await M.createCollection();
    const session = await mongoose.startSession();
    let id: unknown;
    try {
      await session.withTransaction(async () => {
        const [doc] = await M.create([{ email: 'tx@example.com' }], { session });
        id = doc._id;
        await M.updateOne({ _id: id }, { $set: { email: 'tx2@example.com' } }, { session });
        expect((await M.findById(id).session(session)).email).toBe('tx2@example.com');
      });
    } finally {
      await session.endSession();
    }
    expect((await stored(M, id)).email).toMatch(ENVELOPE);
    expect((await M.findById(id)).email).toBe('tx2@example.com');
  });

  test('an aborted transaction leaves nothing behind', async () => {
    const M = model({ email: String }, ['email']);
    await M.createCollection();
    const session = await mongoose.startSession();
    session.startTransaction();
    await M.create([{ email: 'gone@example.com' }], { session });
    await session.abortTransaction();
    await session.endSession();
    expect(await M.countDocuments()).toBe(0);
  });
});

describe('select: false', () => {
  test('a hidden encrypted field is stored encrypted, hidden by default and decrypted with +field', async () => {
    const M = model({ name: String, secret: { type: String, select: false } }, ['secret']);
    const doc = await M.create({ name: 'n', secret: 's3cr3t' });
    expect((await stored(M, doc._id)).secret).toMatch(ENVELOPE);
    expect((await M.findById(doc._id)).secret).toBeUndefined();
    expect((await M.findById(doc._id).select('+secret')).secret).toBe('s3cr3t');
    expect((await M.findById(doc._id).select('+secret').lean()).secret).toBe('s3cr3t');
  });
});
