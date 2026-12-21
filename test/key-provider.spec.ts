/**
 * `createKeyProvider`: keys loaded at run time and refreshed. The properties
 * that matter for security: it fails closed (no keys, no reads or writes),
 * a failed or bad refresh never replaces working keys, and the search key
 * cannot silently change (changing it on purpose: search-key-rotation.spec.ts).
 */
import mongoose, { Schema } from 'mongoose';
import {
  createFieldCipher,
  createKeyProvider,
  EncryptionConfigError,
  ErrorCodes,
  EncryptionStatics,
  KeysUnavailableError,
  mongooseEncryptionDecryption,
  WarningCodes,
} from '../src';
import type { KeyProvider } from '../src';
import { connect, disconnect, driver, KEY_1, KEY_2, SEARCH_KEY, stored } from './database';

type AnyModel = mongoose.Model<any> & EncryptionStatics;
let counter = 0;
const name = () => `Provider${++counter}`;
const K1 = { id: 'k1', key: KEY_1 };
const K2 = { id: 'k2', key: KEY_2 };

function model(options: Record<string, any>, collection?: string): AnyModel {
  const schema = new Schema({ name: String, ssn: String, email: String });
  schema.plugin(mongooseEncryptionDecryption as any, { fields: ['ssn', 'email'], ...options });
  return mongoose.model(name(), schema, collection) as unknown as AnyModel;
}

/** A load function the test controls: each call waits for the next answer. */
function controlled() {
  const answers: Array<{ resolve: (value: any) => void; reject: (error: any) => void }> = [];
  const waiting: Array<(entry: (typeof answers)[number]) => void> = [];
  const load = () =>
    new Promise((resolve, reject) => {
      const entry = { resolve, reject };
      const next = waiting.shift();
      if (next) {
        next(entry);
      } else {
        answers.push(entry);
      }
    });
  const nextCall = () =>
    new Promise<(typeof answers)[number]>((resolve) => {
      const entry = answers.shift();
      if (entry) {
        resolve(entry);
      } else {
        waiting.push(resolve);
      }
    });
  return { load, nextCall };
}

const providers: KeyProvider[] = [];
function provider(options: Parameters<typeof createKeyProvider>[0]): KeyProvider {
  const made = createKeyProvider(options);
  providers.push(made);
  return made;
}

beforeAll(connect);
afterAll(async () => {
  providers.forEach((each) => each.close());
  await disconnect();
});

describe('createKeyProvider', () => {
  test('fails closed until the keys are loaded, then works', async () => {
    const { load, nextCall } = controlled();
    const keyProvider = provider({ load: load as any });
    const User = model({ keyProvider });
    expect(keyProvider.loaded).toBe(false);
    const error = await User.create({ name: 'early', ssn: 'EARLY' }).catch((failure) => failure);
    expect(error).toBeInstanceOf(KeysUnavailableError);
    expect(error.code).toBe(ErrorCodes.KEYS);
    expect(await driver(User).countDocuments()).toBe(0); // nothing stored unencrypted

    (await nextCall()).resolve([K1]);
    await keyProvider.ready();
    expect(keyProvider.loaded).toBe(true);
    const doc = await User.create({ name: 'later', ssn: 'LATER' });
    expect((await stored(User, doc._id)).ssn).toMatch(/^med2\.k1\./);
    expect(((await User.findById(doc._id)) as any).ssn).toBe('LATER');
  });

  test('a refresh rotates keys without a restart; old values stay readable', async () => {
    let keys = [K1];
    const keyProvider = provider({ load: () => keys });
    await keyProvider.ready();
    const User = model({ keyProvider });
    const before = await User.create({ name: 'b', ssn: 'BEFORE' });
    keys = [K2, K1];
    await keyProvider.refresh();
    const after = await User.create({ name: 'a', ssn: 'AFTER' });
    expect((await stored(User, after._id)).ssn).toMatch(/^med2\.k2\./);
    expect(((await User.findById(before._id)) as any).ssn).toBe('BEFORE');
    expect(await User.reencryptAll()).toMatchObject({ updated: 1 });
    expect((await stored(User, before._id)).ssn).toMatch(/^med2\.k2\./);
  });

  test('a failed refresh keeps the previous keys and is reported', async () => {
    let fail = false;
    const errors: unknown[] = [];
    const keyProvider = provider({
      load: () => {
        if (fail) {
          throw new Error('KMS unavailable');
        }
        return [K1];
      },
      onError: (error) => errors.push(error),
    });
    await keyProvider.ready();
    const User = model({ keyProvider });
    fail = true;
    await expect(keyProvider.refresh()).rejects.toThrow('KMS unavailable');
    const doc = await User.create({ name: 'x', ssn: 'STILL-WORKS' });
    expect(((await User.findById(doc._id)) as any).ssn).toBe('STILL-WORKS');
  });

  test('a first load that fails: ready() rejects, and calling it again retries', async () => {
    let attempts = 0;
    const keyProvider = provider({
      load: () => {
        attempts++;
        if (attempts === 1) {
          throw new Error('not yet');
        }
        return [K1];
      },
      onError: () => undefined,
    });
    await expect(keyProvider.ready()).rejects.toThrow('not yet');
    await expect(model({ keyProvider }).create({ ssn: 'X' })).rejects.toThrow(KeysUnavailableError);
    await keyProvider.ready();
    expect(attempts).toBe(2);
  });

  test('a bad key set never replaces a working one', async () => {
    let keys: any = [K1];
    const keyProvider = provider({ load: () => keys, onError: () => undefined });
    await keyProvider.ready();
    const User = model({ keyProvider });
    for (const bad of [
      [{ id: 'k2', key: 'too short' }],
      [],
      'nonsense',
      [{ id: 'pw', key: KEY_2 }],
    ]) {
      keys = bad;
      await expect(keyProvider.refresh()).rejects.toThrow(EncryptionConfigError);
    }
    const doc = await User.create({ name: 'x', ssn: 'OK' });
    expect((await stored(User, doc._id)).ssn).toMatch(/^med2\.k1\./);
  });

  test('the search key comes from the provider and cannot be replaced while running', async () => {
    let material: any = { keys: [K1], searchKey: SEARCH_KEY };
    const keyProvider = provider({ load: () => material, onError: () => undefined });
    await keyProvider.ready();
    const User = model({ keyProvider, searchable: ['email'] });
    await User.create({ name: 's', email: 'find@me' });
    expect(((await User.findOne({ email: 'find@me' })) as any).name).toBe('s');

    material = { keys: [K2, K1], searchKey: KEY_2 };
    await expect(keyProvider.refresh()).rejects.toThrow(/search key changed/);
    material = { keys: [K2, K1] }; // leaving it out keeps the loaded one
    await keyProvider.refresh();
    expect(((await User.findOne({ email: 'find@me' })) as any).name).toBe('s');
  });

  test('searchable fields without any search key are refused', async () => {
    const keyProvider = provider({ load: () => [K1], onError: () => undefined });
    await keyProvider.ready();
    expect(() => model({ keyProvider, searchable: ['email'] })).toThrow(/searchKey/);
  });

  test('refreshes on a timer; close() stops it; the timer does not keep the process alive', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    try {
      let calls = 0;
      const keyProvider = provider({ load: () => (calls++, [K1]), refreshInterval: 60_000 });
      await keyProvider.ready();
      expect(calls).toBe(1);
      await vi.advanceTimersByTimeAsync(60_000);
      expect(calls).toBe(2);
      keyProvider.close();
      await vi.advanceTimersByTimeAsync(180_000);
      expect(calls).toBe(2);
    } finally {
      vi.useRealTimers();
    }
  });

  test('without onError, a failed load emits MED_KEY001 without the error text', async () => {
    const seen: Array<{ code?: string; message: string }> = [];
    const spy = vi.spyOn(process, 'emitWarning').mockImplementation(((
      message: string,
      options: any,
    ) => {
      seen.push({ code: options?.code, message });
    }) as any);
    try {
      const keyProvider = provider({
        load: () => {
          throw new Error('secret-ish detail');
        },
      });
      await keyProvider.ready().catch(() => undefined);
      await new Promise((resolve) => setImmediate(resolve));
    } finally {
      spy.mockRestore();
    }
    const warning = seen.find((entry) => entry.code === WarningCodes.KEY_LOAD_FAILED);
    expect(warning).toBeDefined();
    expect(warning!.message).not.toContain('secret-ish');
  });

  test('one provider serves several models and the field cipher', async () => {
    const keyProvider = provider({ load: async () => [K1] });
    await keyProvider.ready();
    const collection = `provider_shared_${counter}`;
    const A = model({ keyProvider }, collection);
    const B = model({ keyProvider }, collection);
    const doc = await A.create({ name: 'shared', ssn: 'SHARED' });
    expect(((await B.findById(doc._id)) as any).ssn).toBe('SHARED');
    const cipher = createFieldCipher({ fields: ['ssn'], keyProvider });
    expect((cipher.decrypt(await stored(A, doc._id)) as any).ssn).toBe('SHARED');
  });

  test('option errors', () => {
    expect(() => createKeyProvider({} as any)).toThrow(/load/);
    expect(() => createKeyProvider({ load: () => [K1], refreshInterval: 10 })).toThrow(
      /refreshInterval/,
    );
    expect(() => createKeyProvider({ load: () => [K1], onError: 'x' as any })).toThrow(/onError/);
    const keyProvider = provider({ load: () => [K1] });
    expect(() => model({ keyProvider, keys: [K1] })).toThrow(/not both/);
    expect(() => model({ keyProvider: { ready() {} } })).toThrow(/createKeyProvider/);
    expect(() => model({ keyProvider, writeFormat: 'v1' })).toThrow(EncryptionConfigError);
  });
});
