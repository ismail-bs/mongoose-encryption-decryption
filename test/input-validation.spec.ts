/**
 * Input validation and small edge paths that had no test of their own:
 * invalid options, tenant ids that cannot name a tenant, the failure cache of
 * the tenant key provider, a load() that returns invalid keys, lists given to
 * the field cipher, silenced warnings, and diagnostics given foreign errors.
 * No database needed.
 */
import { channel } from 'diagnostics_channel';
import {
  createFieldCipher,
  createTenantKeyProvider,
  DiagnosticChannels,
  EncryptionConfigError,
  KeysUnavailableError,
} from '../src';
import { KeyRing } from '../src/crypto';
import { noteDecryptError, publishDecryptError } from '../src/diagnostics';
import { tenantText } from '../src/keys';
import { warn } from '../src/warnings';

const KEY = Buffer.alloc(32, 1);

describe('option validation', () => {
  test('createTenantKeyProvider needs a load function', () => {
    expect(() => createTenantKeyProvider(undefined as any)).toThrow(EncryptionConfigError);
    expect(() => createTenantKeyProvider({} as any)).toThrow(/needs a "load" function/);
  });

  test('"keys" must be an array', () => {
    expect(() => new KeyRing({ keys: { id: 'k1', key: KEY } as any })).toThrow(
      /"keys" must be an array/,
    );
  });

  test('legacy settings must be strings', () => {
    expect(() =>
      createFieldCipher({
        fields: ['a'],
        privateKey: 'a-test-passphrase-not-real',
        legacy: { algorithm: 5 as any },
      }),
    ).toThrow(/"legacy.algorithm" must be a string/);
  });

  test('every field must be a non-empty string', () => {
    for (const fields of [[''], [5]]) {
      expect(() =>
        createFieldCipher({ fields: fields as any, keys: [{ id: 'k1', key: KEY }] }),
      ).toThrow(/non-empty string/);
    }
  });
});

describe('tenant ids', () => {
  test('only non-empty strings and finite numbers name a tenant', () => {
    expect(tenantText('acme')).toBe('acme');
    expect(tenantText('')).toBeUndefined();
    expect(tenantText(42)).toBe('42');
    expect(tenantText(Number.NaN)).toBeUndefined();
    expect(tenantText(Number.POSITIVE_INFINITY)).toBeUndefined();
  });

  test('ready() and forget() refuse a tenant id that cannot name a tenant', async () => {
    const provider = createTenantKeyProvider({ load: () => [{ id: 'k1', key: KEY }] });
    await expect(provider.ready('')).rejects.toThrow(/non-empty string, a number or an ObjectId/);
    expect(() => provider.forget(Number.NaN)).toThrow(EncryptionConfigError);
  });

  test('concurrent ready() calls for one tenant share a single load', async () => {
    let calls = 0;
    const provider = createTenantKeyProvider({
      load: async () => {
        calls++;
        await new Promise((resolve) => setTimeout(resolve, 10));
        return [{ id: 'k1', key: KEY }];
      },
    });
    await Promise.all([provider.ready('acme'), provider.ready('acme'), provider.ready(['acme'])]);
    expect(calls).toBe(1);
  });

  test('a failed load is remembered for 5 seconds, then tried again', async () => {
    vi.useFakeTimers();
    try {
      let calls = 0;
      let available = false;
      const provider = createTenantKeyProvider({
        load: () => {
          calls++;
          return available ? [{ id: 'k1', key: KEY }] : null;
        },
      });
      await expect(provider.ready('acme')).rejects.toBeInstanceOf(KeysUnavailableError);
      available = true;
      // Within 5 seconds the remembered failure answers; the vault is not asked again.
      await expect(provider.ready('acme')).rejects.toBeInstanceOf(KeysUnavailableError);
      expect(calls).toBe(1);
      vi.setSystemTime(Date.now() + 5_001);
      await provider.ready('acme');
      expect(calls).toBe(2);
      expect(provider.isLoaded('acme')).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });

  test('a load() that returns invalid keys fails with a clear cause', async () => {
    const provider = createTenantKeyProvider({ load: () => [{ id: 'k1', key: 'too-short' }] });
    const error = await provider.ready('acme').catch((e: unknown) => e);
    expect(error).toBeInstanceOf(KeysUnavailableError);
    expect((error as Error).message).toMatch(/returned invalid keys/);
    expect((error as Error & { cause?: unknown }).cause).toBeInstanceOf(EncryptionConfigError);
  });
});

describe('field cipher', () => {
  test('a list of objects is encrypted item by item', () => {
    const cipher = createFieldCipher({ fields: ['email'], keys: [{ id: 'k1', key: KEY }] });
    const list = cipher.encrypt([{ email: 'a@x.example' }, { email: 'b@x.example' }]);
    expect(list.every((item) => item.email.startsWith('med2.k1.'))).toBe(true);
    expect(list.map((item) => cipher.decrypt(item).email)).toEqual(['a@x.example', 'b@x.example']);
  });
});

describe('warnings and diagnostics', () => {
  test('a silenced code emits nothing', () => {
    const spy = vi.spyOn(process, 'emitWarning').mockImplementation(() => undefined);
    const previous = process.env.MED_NO_WARNINGS;
    process.env.MED_NO_WARNINGS = 'MED_TEST001';
    try {
      warn('MED_TEST001', 'should not appear');
      expect(spy).not.toHaveBeenCalled();
    } finally {
      if (previous === undefined) delete process.env.MED_NO_WARNINGS;
      else process.env.MED_NO_WARNINGS = previous;
      spy.mockRestore();
    }
  });

  test('a decryption error keeps the first place it was noted and is published once', () => {
    const events: any[] = [];
    const listener = (event: unknown): void => {
      events.push(event);
    };
    channel(DiagnosticChannels.DECRYPT_ERROR).subscribe(listener);
    try {
      const error = Object.assign(new Error('bad'), { code: 'ERR_MED_DECRYPT' });
      noteDecryptError(error, 'ssn', 'med2.k1.abc');
      noteDecryptError(error, 'other', 'med2.k9.abc'); // ignored: already noted
      publishDecryptError(error, 'Patient');
      publishDecryptError(error, 'Patient'); // ignored: already published
      expect(events).toHaveLength(1);
      expect(events[0]).toMatchObject({ path: 'ssn', keyId: 'k1', code: 'ERR_MED_DECRYPT' });
    } finally {
      channel(DiagnosticChannels.DECRYPT_ERROR).unsubscribe(listener);
    }
  });

  test('errors that are not this package’s are ignored by the decrypt-error event', () => {
    const events: unknown[] = [];
    const listener = (event: unknown): void => {
      events.push(event);
    };
    channel(DiagnosticChannels.DECRYPT_ERROR).subscribe(listener);
    try {
      expect(() => noteDecryptError(null, 'a', 'med2.k1.x')).not.toThrow();
      expect(() => noteDecryptError('text', 'a', 'med2.k1.x')).not.toThrow();
      publishDecryptError(null);
      publishDecryptError('text');
      publishDecryptError(new Error('not ours'));
      publishDecryptError(Object.assign(new Error('other'), { code: 'ERR_OTHER' }));
      expect(events).toEqual([]);
    } finally {
      channel(DiagnosticChannels.DECRYPT_ERROR).unsubscribe(listener);
    }
  });
});
