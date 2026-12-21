/**
 * `Model.watch()` with `decrypt: true`. Events are encrypted unless asked
 * for: they are often copied to other systems.
 */
import { subscribe, unsubscribe } from 'diagnostics_channel';
import mongoose, { Schema } from 'mongoose';
import {
  createTenantKeyProvider,
  DiagnosticChannels,
  EncryptionStatics,
  mongooseEncryptionDecryption,
} from '../src';
import { connect, disconnect, driver, KEY_1, SEARCH_KEY } from './database';

type AnyModel = mongoose.Model<any> & EncryptionStatics;
let counter = 0;
const definition = () => ({
  name: String,
  email: String,
  tags: [String],
  address: { street: String },
  contacts: [{ kind: String, phone: String }],
});
function model(options: any = {}): AnyModel {
  const schema = new Schema(definition());
  schema.plugin(mongooseEncryptionDecryption as any, {
    fields: ['email', 'tags', 'address.street', 'contacts.phone'],
    keys: [{ id: 'k1', key: KEY_1 }],
    searchKey: SEARCH_KEY,
    searchable: ['email', 'tags', 'contacts.phone'],
    ...options,
  });
  return mongoose.model(`Watch${++counter}`, schema) as unknown as AnyModel;
}
const PERSON = {
  name: 'n',
  email: 'a@x',
  tags: ['t'],
  address: { street: 's' },
  contacts: [{ kind: 'h', phone: '1' }],
};

/** The driver's stream opens when it is first read; a pending next() does that. */
async function eventsOf(M: AnyModel, options: any, write: () => Promise<void>, count: number) {
  const stream: any = M.watch([], options);
  // Not once('ready'): that makes Mongoose listen, and the driver then
  // refuses next().
  while (!stream.driverChangeStream) {
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  const events: any[] = [];
  const reading = (async () => {
    while (events.length < count) {
      events.push(await stream.next());
    }
  })();
  // It can fail before it is awaited below; without a handler until then,
  // Node.js would report the expected error as unhandled.
  reading.catch(() => undefined);
  await new Promise((resolve) => setTimeout(resolve, 200));
  await write();
  try {
    await reading;
  } finally {
    await stream.close();
  }
  return events;
}
const changeStreams = async (): Promise<boolean> =>
  Boolean((await mongoose.connection.db!.admin().command({ hello: 1 })).setName);

beforeAll(connect);
afterAll(disconnect);

test('documents and changed fields are decrypted, hashes removed', async ({ skip }) => {
  if (!(await changeStreams())) return skip();
  const M = model();
  await M.createCollection();
  const [insert, set, push, unset, whole] = await eventsOf(
    M,
    { fullDocument: 'updateLookup', decrypt: true },
    async () => {
      const { _id } = await M.create(PERSON);
      await M.updateOne({ _id }, { $set: { email: 'b@x', 'contacts.0.phone': '2', name: 'm' } });
      await M.updateOne({ _id }, { $push: { tags: 'u', contacts: { kind: 'w', phone: '3' } } });
      await M.updateOne({ _id }, { $unset: { email: '' } });
      await M.updateOne({ _id }, { $set: { contacts: [{ kind: 'x', phone: '9' }] } });
    },
    5,
  );
  expect(insert.fullDocument).toMatchObject(PERSON);
  expect(set.updateDescription.updatedFields).toEqual({
    email: 'b@x',
    'contacts.0.phone': '2',
    name: 'm',
  });
  expect(push.updateDescription.updatedFields).toMatchObject({
    'tags.1': 'u',
    'contacts.1': { kind: 'w', phone: '3' },
  });
  expect(push.fullDocument.tags).toEqual(['t', 'u']);
  expect(unset.updateDescription.removedFields).toEqual(['email']);
  expect(whole.fullDocument.contacts[0]).toMatchObject({ kind: 'x', phone: '9' });
  expect(JSON.stringify([insert, set, push, unset, whole])).not.toMatch(/__bidx|med2\./);
});

test('without the option, events stay as stored', async ({ skip }) => {
  if (!(await changeStreams())) return skip();
  const M = model();
  await M.createCollection();
  for (const options of [{}, { decrypt: false }]) {
    const [event] = await eventsOf(M, options, async () => void (await M.create(PERSON)), 1);
    expect(event.fullDocument.email).toMatch(/^med2\./);
    expect(M.decryptFields(event.fullDocument).email).toBe('a@x');
  }
});

test('on("change"), hydrate, bound values and the audit event', async ({ skip }) => {
  if (!(await changeStreams())) return skip();
  const M = model({ bindToDocument: 'require' });
  await M.createCollection();
  const audit: any[] = [];
  const listener = (message: unknown) => audit.push(message);
  const stream: any = M.watch([], { fullDocument: 'updateLookup', hydrate: true, decrypt: true });
  subscribe(DiagnosticChannels.DECRYPT, listener);
  try {
    const event: any = await new Promise((resolve, reject) => {
      stream.on('change', resolve);
      stream.on('error', reject);
      setTimeout(() => M.create(PERSON).catch(reject), 300);
    });
    // Mongoose 6.6 and 7.0 do not hydrate events of a stream that is open
    // before a listener is added, with or without this package.
    if (!/^(6\.6|7\.0)\./.test(mongoose.version)) {
      expect(event.fullDocument).toBeInstanceOf(M);
    }
    expect(event.fullDocument.email).toBe('a@x');
    expect(audit.filter((each) => each.operation === 'watch')).toMatchObject([
      { model: M.modelName, documentId: event.documentKey._id },
    ]);
  } finally {
    unsubscribe(DiagnosticChannels.DECRYPT, listener);
    await stream.close();
  }
});

test('an event that cannot be decrypted is an error, not a lost event', async ({ skip }) => {
  if (!(await changeStreams())) return skip();
  const M = model();
  await M.createCollection();
  const bad = () => driver(M).insertOne({ email: 'med2.k1.AAAA' });
  await expect(
    eventsOf(M, { decrypt: true }, async () => void (await bad()), 1),
  ).rejects.toMatchObject({
    code: 'ERR_MED_DECRYPT',
  });
  const stream: any = M.watch([], { decrypt: true });
  const changes: any[] = [];
  const error: any = await new Promise((resolve) => {
    stream.on('change', (change: any) => changes.push(change));
    stream.on('error', resolve);
    setTimeout(bad, 300);
  });
  expect(error.code).toBe('ERR_MED_DECRYPT');
  expect(changes).toEqual([]);
  await stream.close();
});

test('one field encrypted differently by two discriminators', async ({ skip }) => {
  if (!(await changeStreams())) return skip();
  const Base = mongoose.model(
    `Watch${++counter}`,
    new Schema({ name: String }, { discriminatorKey: 'kind' }),
  ) as unknown as AnyModel;
  const child = (seed: number): AnyModel => {
    const schema = new Schema({ secret: String });
    schema.plugin(mongooseEncryptionDecryption as any, {
      fields: ['secret'],
      keys: [{ id: 'k1', key: Buffer.alloc(32, seed) }],
    });
    return Base.discriminator(`Kind${seed}x${counter}`, schema) as unknown as AnyModel;
  };
  child(1);
  const Second = child(2);
  await Base.createCollection();
  const { _id } = await Second.create({ secret: 'a' });
  const write = async (value: string) =>
    void (await Second.updateOne({ _id }, { $set: { secret: value } }));
  await expect(eventsOf(Base, { decrypt: true }, () => write('b'), 1)).rejects.toThrow(
    /updateLookup/,
  );
  const [event] = await eventsOf(
    Base,
    { decrypt: true, fullDocument: 'updateLookup' },
    () => write('c'),
    1,
  );
  expect(event.updateDescription.updatedFields).toEqual({ secret: 'c' });
});

test('tenantKeys and a wrong option value are refused', () => {
  const provider = createTenantKeyProvider({ load: () => [{ id: 'k1', key: KEY_1 }] });
  const schema = new Schema({ tenantId: String, email: String });
  schema.plugin(mongooseEncryptionDecryption as any, {
    fields: ['email'],
    tenantKeys: { field: 'tenantId', provider },
  });
  const M = mongoose.model(`Watch${++counter}`, schema);
  expect(() => (M.collection as any).watch([], { decrypt: true })).toThrow(/tenant/);
  expect(() => (model().collection as any).watch([], { decrypt: 'yes' })).toThrow(/true or false/);
});
