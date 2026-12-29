/**
 * Audit and metrics events (`diagnostics_channel`). They must report what
 * happened and never contain values or keys.
 */
import { subscribe, unsubscribe } from 'diagnostics_channel';
import { setFlagsFromString } from 'v8';
import { runInNewContext } from 'vm';
import mongoose, { Schema } from 'mongoose';
import {
  createFieldCipher,
  createKeyProvider,
  DiagnosticChannels,
  ErrorCodes,
  mongooseEncryptionDecryption,
} from '../src';
import type { KeyProvider } from '../src';
import { connect, disconnect, driver, KEY_1, KEY_2, stored } from './database';

const KEYS = [{ id: 'k1', key: KEY_1 }];
let counter = 0;
const name = () => `Diag${++counter}`;
const providers: KeyProvider[] = [];

/** Collects the messages of a channel while `fn` runs. */
async function collect(channel: string, fn: () => Promise<unknown> | unknown): Promise<any[]> {
  const seen: any[] = [];
  const listener = (message: unknown) => seen.push(message);
  subscribe(channel, listener);
  try {
    await fn();
  } finally {
    unsubscribe(channel, listener);
  }
  return seen;
}

beforeAll(connect);
afterAll(async () => {
  providers.forEach((each) => each.close());
  await disconnect();
});

describe('diagnostics events', () => {
  test('a tampered value read through a model: model, path, key id and code, never the value', async () => {
    const schema = new Schema({ ssn: String });
    schema.plugin(mongooseEncryptionDecryption as any, { fields: ['ssn'], keys: KEYS });
    const M: any = mongoose.model(name(), schema);
    const doc = await M.create({ ssn: 'SECRET-SSN' });
    const value: string = (await stored(M, doc._id)).ssn;
    await driver(M).updateOne({ _id: doc._id }, { $set: { ssn: `${value.slice(0, -4)}AAAA` } });
    const events = await collect(DiagnosticChannels.DECRYPT_ERROR, () =>
      M.findById(doc._id).catch(() => undefined),
    );
    expect(events).toEqual([
      { model: M.modelName, path: 'ssn', keyId: 'k1', code: ErrorCodes.DECRYPT },
    ]);
    expect(JSON.stringify(events)).not.toContain('SECRET');
    expect(JSON.stringify(events)).not.toContain(value.slice(10, 30));
  });

  test('the field cipher reports decryption errors too', async () => {
    const cipher = createFieldCipher({ fields: ['a'], keys: KEYS });
    const other = createFieldCipher({ fields: ['a'], keys: [{ id: 'k1', key: KEY_2 }] });
    const encrypted = cipher.encrypt({ a: 'x' });
    const events = await collect(DiagnosticChannels.DECRYPT_ERROR, () => {
      expect(() => other.decrypt(encrypted)).toThrow();
      expect(() => other.decryptValue('a', (encrypted as any).a)).toThrow();
    });
    expect(events).toEqual([
      { model: undefined, path: 'a', keyId: 'k1', code: ErrorCodes.DECRYPT },
      { model: undefined, path: 'a', keyId: 'k1', code: ErrorCodes.DECRYPT },
    ]);
  });

  test('key loads: ids and version on success; code and state on failure; never keys', async () => {
    let fail = false;
    const loaded = await collect(DiagnosticChannels.KEYS_LOADED, async () => {
      const keyProvider = createKeyProvider({
        load: () => {
          if (fail) {
            throw new Error('KMS down: secret-detail');
          }
          return [
            { id: 'k2', key: KEY_2 },
            { id: 'k1', key: KEY_1 },
          ];
        },
        onError: () => undefined,
      });
      providers.push(keyProvider);
      await keyProvider.ready();
      const failed = await collect(DiagnosticChannels.KEYS_LOAD_FAILED, async () => {
        fail = true;
        await keyProvider.refresh().catch(() => undefined);
      });
      expect(failed).toEqual([{ code: undefined, keysInUse: true }]);
    });
    expect(loaded).toEqual([{ keyIds: ['k2', 'k1'], version: 1 }]);
    expect(JSON.stringify(loaded)).not.toContain(KEY_1);

    const timedOut = await collect(DiagnosticChannels.KEYS_LOAD_FAILED, async () => {
      const keyProvider = createKeyProvider({
        load: () => new Promise<never>(() => undefined),
        loadTimeout: 20,
        onError: () => undefined,
      });
      providers.push(keyProvider);
      await keyProvider.ready().catch(() => undefined);
    });
    expect(timedOut).toEqual([{ code: ErrorCodes.KEYS, keysInUse: false }]);
  });

  test('reencryptAll publishes a summary', async () => {
    const schema = new Schema({ ssn: String });
    schema.plugin(mongooseEncryptionDecryption as any, { fields: ['ssn'], keys: KEYS });
    const M: any = mongoose.model(name(), schema);
    await driver(M).insertMany([{ ssn: 'plain-1' }, { ssn: 'plain-2' }]);
    const events = await collect(DiagnosticChannels.REENCRYPT, async () => {
      await M.reencryptAll({ dryRun: true });
      await M.reencryptAll();
    });
    expect(events).toEqual([
      { model: M.modelName, scanned: 2, updated: 2, skipped: 0, failed: 0, dryRun: true },
      { model: M.modelName, scanned: 2, updated: 2, skipped: 0, failed: 0, dryRun: false },
    ]);
  });

  test('without subscribers nothing is published and nothing breaks', async () => {
    const cipher = createFieldCipher({ fields: ['a'], keys: KEYS });
    expect(() =>
      cipher.decrypt({ a: 'med2.k1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }),
    ).toThrow();
  });

  // Node.js before 22.21 and 24.9 (nodejs/node#59910): an event without a
  // subscriber, garbage collection, then a subscriber, and events were lost.
  test('a subscriber added after garbage collection gets every event', async () => {
    setFlagsFromString('--expose-gc');
    const collectGarbage: () => void = runInNewContext('gc');
    const cipher = createFieldCipher({ fields: ['a'], keys: KEYS });
    const fail = () => {
      expect(() => cipher.decrypt({ a: `med2.k9.${'A'.repeat(48)}` })).toThrow();
    };
    for (let round = 0; round < 20; round++) {
      fail();
      await new Promise((resolve) => setImmediate(resolve));
      collectGarbage();
      const events = await collect(DiagnosticChannels.DECRYPT_ERROR, async () => {
        await new Promise((resolve) => setTimeout(resolve, 2));
        fail();
      });
      expect(events).toHaveLength(1);
    }
  });
});
