/**
 * The migration scripts in examples/migrations, run against data written by
 * the real mongoose-encryption 3.0.0 and mongoose-field-encryption 7.0.1
 * (installed in compat/ with install scripts disabled). Needs `npm run build`
 * (the scripts load the package by name) and `npm run compat:install`.
 *
 * What is checked for each: nothing readable that the old plugin encrypted,
 * every document reads back as the old plugin returned it, documents the old
 * plugin left in plaintext are encrypted too, and a second run changes nothing.
 */
import { createRequire } from 'module';
import { join } from 'path';
import mongoose, { Schema } from 'mongoose';
import { mongooseEncryptionDecryption } from '../../src';
import { connect, disconnect, driver, KEY_1, mongooseMajor } from '../database';

const requireHere = createRequire(__filename);
const compat = (name: string) => requireHere(join(__dirname, '../../compat/node_modules', name));
const script = (name: string) => requireHere(join(__dirname, '../../examples/migrations', name));

const KEYS = [{ id: 'k1', key: KEY_1 }];
const ME_ENCRYPTION_KEY = Buffer.alloc(32, 11).toString('base64');
const ME_SIGNING_KEY = Buffer.alloc(64, 12).toString('base64');
const MFE_SECRET = 'fake-mfe-secret-for-tests';
const quiet = () => undefined;
const args = { dryRun: false, batchSize: 7, after: undefined, maxBatches: Infinity };
let counter = 0;

const userSchema = () =>
  new Schema({ name: String, email: String, ssn: String, status: String, tags: [String] });
const person = (i: number) => ({
  name: `user${i}`,
  email: `user${i}@example.com`,
  ssn: `SSN-${1000 + i}`,
  status: i % 2 ? 'active' : 'idle',
  tags: [`t${i}`],
});

/** Whether any stored document contains one of the plain values. */
async function plaintextStored(collection: string, count: number): Promise<boolean> {
  const all = JSON.stringify(await mongoose.connection.db!.collection(collection).find().toArray());
  return Array.from({ length: count }, (_, i) => `SSN-${1000 + i}`).some((v) => all.includes(v));
}

// mongoose-encryption 3 and mongoose-field-encryption 7 run on Mongoose 7 and 8.
const suite = mongooseMajor >= 7 && mongooseMajor <= 8 ? describe : describe.skip;

beforeAll(connect);
afterAll(disconnect);

suite('migration from mongoose-encryption 3.0.0', () => {
  const plugin = compat('mongoose-encryption');
  const { migrate } = script('migrate-from-mongoose-encryption.cjs');

  async function seed(source: Record<string, unknown>, count: number) {
    const collection = `mig_me_${++counter}`;
    const schema = userSchema();
    schema.plugin(plugin, { ...source, collectionId: 'User' });
    const Old: any = mongoose.model(`MigOld${counter}`, schema, collection);
    for (let i = 0; i < count; i++) {
      await Old.create(person(i));
    }
    // mongoose-encryption stores insertMany in plaintext: these must be encrypted too.
    await mongoose.connection
      .db!.collection(collection)
      .insertMany([person(count), person(count + 1)]);
    return collection;
  }

  const target = (collection: string, extra: Record<string, unknown>) => {
    const schema = userSchema();
    schema.plugin(mongooseEncryptionDecryption as any, { keys: KEYS, ...extra });
    return mongoose.model(`MigNew${++counter}`, schema, collection) as any;
  };

  test('encryptedFields mode, with authenticated readable fields', async () => {
    const source = {
      encryptionKey: ME_ENCRYPTION_KEY,
      signingKey: ME_SIGNING_KEY,
      encryptedFields: ['email', 'ssn'],
      additionalAuthenticatedFields: ['status'],
    };
    const collection = await seed(source, 15);
    const config = {
      connection: mongoose.connection,
      collection,
      modelName: 'User',
      schema: userSchema,
      source,
      target: { fields: ['email', 'ssn'], keys: KEYS },
      sourcePlugin: plugin,
    };
    const summary = await migrate(config, args, quiet);
    expect(summary).toMatchObject({ migrated: 15, failed: [], remainingLegacy: 0 });
    expect(summary.plainDocuments).toMatchObject({ updated: 2 });
    expect(await plaintextStored(collection, 17)).toBe(false);
    const New = target(collection, { fields: ['email', 'ssn'] });
    const docs = await New.find().sort('name').lean();
    expect(docs).toHaveLength(17);
    for (const doc of docs) {
      const i = Number(doc.name.slice(4));
      expect(doc).toMatchObject(person(i));
      expect(doc._ct).toBeUndefined();
    }
    expect((await migrate(config, args, quiet)).migrated).toBe(0);
  });

  test('whole-document mode: refuses to make encrypted fields readable unless acknowledged', async () => {
    const source = { encryptionKey: ME_ENCRYPTION_KEY, signingKey: ME_SIGNING_KEY };
    const collection = await seed(source, 8);
    const base = {
      connection: mongoose.connection,
      collection,
      modelName: 'User',
      schema: userSchema,
      source,
      target: { encryptAllExcept: ['name'], keys: KEYS },
      sourcePlugin: plugin,
    };
    const before = JSON.stringify(
      await driver({ collection: { name: collection } })
        .find()
        .toArray(),
    );
    await expect(migrate(base, args, quiet)).rejects.toThrow(/would be stored readable/);
    expect(
      JSON.stringify(
        await driver({ collection: { name: collection } })
          .find()
          .toArray(),
      ),
    ).toBe(before);
    const summary = await migrate({ ...base, acknowledgeReadable: ['name'] }, args, quiet);
    expect(summary).toMatchObject({ migrated: 8, remainingLegacy: 0 });
    expect(await plaintextStored(collection, 10)).toBe(false);
    const New = target(collection, { encryptAllExcept: ['name'] });
    expect((await New.findOne({ name: 'user3' }).lean()).ssn).toBe('SSN-1003');
  });
});

suite('migration from mongoose-field-encryption 7.0.1', () => {
  const { fieldEncryption } = compat('mongoose-field-encryption');
  const { migrate } = script('migrate-from-mongoose-field-encryption.cjs');

  test('removes the __enc_ markers; values it stored in plaintext are reported, then taken', async () => {
    const collection = `mig_mfe_${++counter}`;
    const source = { fields: ['email', 'ssn'], secret: MFE_SECRET };
    const schema = userSchema();
    schema.plugin(fieldEncryption, source);
    const Old: any = mongoose.model(`MigOld${counter}`, schema, collection);
    for (let i = 0; i < 12; i++) {
      await Old.create(person(i));
    }
    // mongoose-field-encryption does not encrypt updateMany: a marked field holds plaintext.
    await Old.updateMany({ name: 'user0' }, { $set: { ssn: 'SSN-1000' } });
    const config = {
      connection: mongoose.connection,
      collection,
      schema: userSchema,
      source,
      target: { fields: ['email', 'ssn'], keys: KEYS },
      sourcePlugin: fieldEncryption,
    };
    const first = await migrate(config, args, quiet);
    expect(first).toMatchObject({ migrated: 11, failed: [] });
    expect(first.inconsistent).toHaveLength(1);
    const second = await migrate({ ...config, onInconsistent: 'use-stored-value' }, args, quiet);
    expect(second).toMatchObject({ migrated: 1, remainingLegacy: 0 });
    expect(await plaintextStored(collection, 12)).toBe(false);
    const raw = await mongoose.connection.db!.collection(collection).find().toArray();
    expect(raw.every((doc) => !Object.keys(doc).some((key) => key.startsWith('__enc_')))).toBe(
      true,
    );
    const New = (() => {
      const plugged = userSchema();
      plugged.plugin(mongooseEncryptionDecryption as any, { fields: ['email', 'ssn'], keys: KEYS });
      return mongoose.model(`MigNew${++counter}`, plugged, collection) as any;
    })();
    for (const doc of await New.find().lean()) {
      expect(doc).toMatchObject(person(Number(doc.name.slice(4))));
    }
    expect((await migrate(config, args, quiet)).migrated).toBe(0);
  });
});
