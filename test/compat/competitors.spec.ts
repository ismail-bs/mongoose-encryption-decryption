/**
 * Evidence for the comparison table in the README: how mongoose-encryption
 * 3.0.0 and mongoose-field-encryption 7.0.1 (installed in compat/ with
 * install scripts disabled) handle the cases the table names. If a new
 * release of either changes one of these, the test fails, so the table is
 * corrected instead of going stale. Fake keys only.
 */
import { createRequire } from 'module';
import { join } from 'path';
import mongoose, { Schema } from 'mongoose';
import { connect, disconnect, mongooseMajor } from '../database';

const requireHere = createRequire(__filename);
const compat = (name: string) => requireHere(join(__dirname, '../../compat/node_modules', name));
const raw = (collection: string) => mongoose.connection.db!.collection(collection);
let counter = 0;

const suite = mongooseMajor >= 7 && mongooseMajor <= 8 ? describe : describe.skip;

beforeAll(connect);
afterAll(disconnect);

suite('mongoose-encryption 3.0.0, as measured', () => {
  const plugin = compat('mongoose-encryption');
  const model = () => {
    const schema = new Schema({ name: String, ssn: String });
    schema.plugin(plugin, {
      encryptionKey: Buffer.alloc(32, 1).toString('base64'),
      signingKey: Buffer.alloc(64, 2).toString('base64'),
      encryptedFields: ['ssn'],
    });
    const collection = `cmp_me_${++counter}`;
    return { M: mongoose.model(`CmpMe${counter}`, schema, collection) as any, collection };
  };

  test('insertMany is stored unencrypted', async () => {
    const { M, collection } = model();
    await M.insertMany([{ name: 'a', ssn: 'ME-INSERT-MANY' }]);
    expect(JSON.stringify(await raw(collection).find().toArray())).toContain('ME-INSERT-MANY');
  });

  test('updateOne with $set on an encrypted field is stored unencrypted', async () => {
    const { M, collection } = model();
    const doc = await M.create({ name: 'a', ssn: 'first' });
    await M.updateOne({ _id: doc._id }, { $set: { ssn: 'ME-SET' } });
    expect(JSON.stringify(await raw(collection).find().toArray())).toContain('ME-SET');
  });

  test('a query on an encrypted field finds nothing', async () => {
    const { M } = model();
    await M.create({ name: 'a', ssn: 'findme' });
    expect(await M.countDocuments({ ssn: 'findme' })).toBe(0);
  });
});

suite('mongoose-field-encryption 7.0.1, as measured', () => {
  const { fieldEncryption } = compat('mongoose-field-encryption');
  const model = (fields: string[]) => {
    const schema = new Schema({ name: String, ssn: String, nested: { ssn: String } });
    schema.plugin(fieldEncryption, { fields, secret: 'fake-secret-for-tests' });
    const collection = `cmp_mfe_${++counter}`;
    return { M: mongoose.model(`CmpMfe${counter}`, schema, collection) as any, collection };
  };

  test('insertMany is encrypted', async () => {
    const { M, collection } = model(['ssn']);
    await M.insertMany([{ name: 'a', ssn: 'MFE-INSERT-MANY' }]);
    expect(JSON.stringify(await raw(collection).find().toArray())).not.toContain('MFE-INSERT-MANY');
  });

  test('updateMany and bulkWrite are stored unencrypted', async () => {
    const { M, collection } = model(['ssn']);
    await M.create({ name: 'a', ssn: 'first' });
    await M.updateMany({}, { $set: { ssn: 'MFE-UPDATE-MANY' } });
    await M.bulkWrite([{ updateOne: { filter: {}, update: { $set: { name: 'MFE-BULK' } } } }]);
    await M.bulkWrite([{ insertOne: { document: { name: 'b', ssn: 'MFE-BULK-INSERT' } } }]);
    const stored = JSON.stringify(await raw(collection).find().toArray());
    expect(stored).toContain('MFE-UPDATE-MANY');
    expect(stored).toContain('MFE-BULK-INSERT');
  });

  test('a nested path is stored unencrypted', async () => {
    const { M, collection } = model(['nested.ssn']);
    await M.create({ name: 'a', nested: { ssn: 'MFE-NESTED' } });
    expect(JSON.stringify(await raw(collection).find().toArray())).toContain('MFE-NESTED');
  });

  test('a changed ciphertext is not detected (no integrity check)', async () => {
    const { M, collection } = model(['ssn']);
    const doc = await M.create({ name: 'a', ssn: 'original-value' });
    const stored = (await raw(collection).findOne({ _id: doc._id }))!.ssn as string;
    // Flip one bit of the IV: CBC then changes the first plaintext block.
    const flipped = (parseInt(stored[0], 16) ^ 1).toString(16) + stored.slice(1);
    await raw(collection).updateOne({ _id: doc._id }, { $set: { ssn: flipped } });
    const read: any = await M.findById(doc._id);
    expect(read.ssn).not.toBe('original-value'); // a different value, and no error
  });
});
