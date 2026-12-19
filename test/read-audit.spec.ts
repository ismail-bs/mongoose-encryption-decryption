/**
 * The read audit event (`DiagnosticChannels.DECRYPT`) and the `decrypt:
 * false` read option.
 *
 * The event is what an access log needs ("who read which record's
 * encrypted fields"): model, operation, document `_id` and field paths,
 * never the values. `decrypt: false` returns documents exactly as stored,
 * for exports and lists that must not hold plaintext.
 */
import { AsyncLocalStorage } from 'async_hooks';
import { subscribe, unsubscribe } from 'diagnostics_channel';
import mongoose, { Schema } from 'mongoose';
import {
  DiagnosticChannels,
  mongooseEncryptionDecryption,
  UnsupportedOperationError,
} from '../src';
import { connect, disconnect, ENVELOPE, KEY_1, SEARCH_KEY } from './database';

let counter = 0;
const name = () => `Audit${++counter}`;

function model(): any {
  const schema = new Schema({ name: String, ssn: String, notes: [String], email: String });
  schema.plugin(mongooseEncryptionDecryption as any, {
    fields: ['ssn', 'notes', 'email'],
    keys: [{ id: 'k1', key: KEY_1 }],
    searchable: ['email'],
    searchKey: SEARCH_KEY,
  });
  return mongoose.model(name(), schema);
}

async function collect(fn: () => Promise<unknown>): Promise<any[]> {
  const seen: any[] = [];
  const listener = (message: unknown) => seen.push(message);
  subscribe(DiagnosticChannels.DECRYPT, listener);
  try {
    await fn();
  } finally {
    unsubscribe(DiagnosticChannels.DECRYPT, listener);
  }
  return seen;
}

beforeAll(connect);
afterAll(disconnect);

describe('read audit event', () => {
  test('one event per document read, with the decrypted fields and never their values', async () => {
    const Patient = model();
    const a = await Patient.create({ name: 'a', ssn: 'SSN-A', notes: ['n1'] });
    const b = await Patient.create({ name: 'b', ssn: 'SSN-B' });
    const events = await collect(() => Patient.find().sort({ name: 1 }));
    expect(events).toEqual([
      { model: Patient.modelName, operation: 'find', documentId: a._id, paths: ['ssn', 'notes'] },
      { model: Patient.modelName, operation: 'find', documentId: b._id, paths: ['ssn'] },
    ]);
    expect(JSON.stringify(events)).not.toContain('SSN-');
  });

  test('names the operation, and is not sent when nothing encrypted was read', async () => {
    const Patient = model();
    const doc = await Patient.create({ name: 'a', ssn: 'SSN-A', email: 'a@example.test' });
    const events = await collect(async () => {
      await Patient.findById(doc._id);
      await Patient.findOneAndUpdate({ _id: doc._id }, { name: 'b' }, { new: true });
      await Patient.aggregate([{ $match: { _id: doc._id } }]);
      await Patient.distinct('email');
      await Patient.findById(doc._id).select('name'); // no encrypted field read
    });
    expect(events.map((event) => event.operation)).toEqual([
      'findOne',
      'findOneAndUpdate',
      'aggregate',
      'distinct',
    ]);
    expect(events[3]).toEqual({
      model: Patient.modelName,
      operation: 'distinct',
      paths: ['email'],
    });
  });

  test('the listener sees the AsyncLocalStorage context the query runs in', async () => {
    const Patient = model();
    const doc = await Patient.create({ ssn: 'SSN-A' });
    const context = new AsyncLocalStorage<{ user: string }>();
    const users: unknown[] = [];
    const listener = () => users.push(context.getStore()?.user);
    subscribe(DiagnosticChannels.DECRYPT, listener);
    try {
      await context.run({ user: 'dr.khan' }, () => Patient.findById(doc._id).exec());
      await context.run({ user: 'nurse' }, async () => {
        for await (const each of Patient.find().cursor()) {
          void each;
        }
      });
    } finally {
      unsubscribe(DiagnosticChannels.DECRYPT, listener);
    }
    expect(users).toEqual(['dr.khan', 'nurse']);
  });

  test('a listener that throws does not break the read', async () => {
    const Patient = model();
    await Patient.create({ ssn: 'SSN-A' });
    const listener = () => {
      throw new Error('listener failed');
    };
    subscribe(DiagnosticChannels.DECRYPT, listener);
    try {
      // diagnostics_channel reports a throwing listener on the next tick
      // (uncaughtException); the read itself still succeeds.
      const swallow = () => undefined;
      process.on('uncaughtException', swallow);
      try {
        expect((await Patient.findOne()).ssn).toBe('SSN-A');
        await new Promise((resolve) => setImmediate(resolve));
      } finally {
        process.off('uncaughtException', swallow);
      }
    } finally {
      unsubscribe(DiagnosticChannels.DECRYPT, listener);
    }
  });
});

describe('decrypt: false', () => {
  test('lean reads return values exactly as stored, and send no audit event', async () => {
    const Patient = model();
    await Patient.create({ name: 'a', ssn: 'SSN-A', notes: ['n1'], email: 'a@example.test' });
    const events = await collect(async () => {
      const [doc] = await Patient.find().setOptions({ decrypt: false }).lean();
      expect(doc.ssn).toMatch(ENVELOPE);
      expect(doc.notes[0]).toMatch(ENVELOPE);
      expect(doc.email__bidx).toBeDefined();
      const one = await Patient.findOne({ name: 'a' }).setOptions({ decrypt: false }).lean();
      expect(one.ssn).toMatch(ENVELOPE);
      const [aggregated] = await Patient.aggregate([{ $match: {} }]).option({
        decrypt: false,
      } as any);
      expect(aggregated.ssn).toMatch(ENVELOPE);
    });
    expect(events).toEqual([]);
    // Without the option, the same reads decrypt.
    expect((await Patient.findOne({ name: 'a' }).lean()).ssn).toBe('SSN-A');
  });

  test('still rewrites queries on searchable fields', async () => {
    const Patient = model();
    await Patient.create({ name: 'a', email: 'a@example.test' });
    const found = await Patient.find({ email: 'a@example.test' })
      .setOptions({ decrypt: false })
      .lean();
    expect(found).toHaveLength(1);
    expect(found[0].email).toMatch(ENVELOPE);
  });

  test('refuses Mongoose documents, which could be saved back encrypted twice', async () => {
    const Patient = model();
    await Patient.create({ ssn: 'SSN-A' });
    await expect(Patient.find().setOptions({ decrypt: false })).rejects.toThrow(
      UnsupportedOperationError,
    );
    await expect(Patient.findOne().setOptions({ decrypt: false })).rejects.toThrow(/lean\(\)/);
  });

  test('refuses writes, which always return decrypted documents', async () => {
    const Patient = model();
    const doc = await Patient.create({ ssn: 'SSN-A' });
    await expect(
      Patient.findOneAndUpdate({ _id: doc._id }, { name: 'x' })
        .setOptions({ decrypt: false })
        .lean(),
    ).rejects.toThrow(/only for reads/);
  });
});
