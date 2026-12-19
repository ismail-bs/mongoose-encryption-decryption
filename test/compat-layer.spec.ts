/**
 * The 1.x compatibility layer: the v1 write format, the v1 environment
 * variables, the leniency of `encodedFields`, warning codes and error codes.
 * No database needed.
 */
import { createCipheriv, createHash, randomBytes } from 'crypto';
import mongoose, { Schema } from 'mongoose';
import { KeyRing } from '../src/crypto';
import {
  DecryptionError,
  EncryptionConfigError,
  ErrorCodes,
  UnsupportedOperationError,
  WarningCodes,
  mongooseEncryptionDecryption,
} from '../src';
import { resetWarningsForTests, warnOnce } from '../src/warnings';

const V1 = /^[0-9a-f]{32}@(?:[0-9a-f]{32})+$/;

/** Collects the warnings emitted while `fn` runs. */
function warningsDuring(fn: () => void): Array<{ code?: string; name: string }> {
  const seen: Array<{ code?: string; name: string }> = [];
  const spy = vi.spyOn(process, 'emitWarning').mockImplementation(((
    _message: string,
    options: any,
  ) => {
    seen.push({ code: options?.code, name: options?.type });
  }) as any);
  try {
    fn();
  } finally {
    spy.mockRestore();
  }
  return seen;
}

function v1Value(
  text: string,
  passphrase: string,
  algorithm = 'aes-256-cbc',
  divider = '@',
): string {
  const key = createHash('sha256').update(passphrase).digest('hex').substring(0, 32);
  const iv = randomBytes(16);
  const cipher = createCipheriv(algorithm, key, iv);
  return (
    iv.toString('hex') +
    divider +
    Buffer.concat([cipher.update(text), cipher.final()]).toString('hex')
  );
}

beforeEach(() => resetWarningsForTests());
afterEach(() => {
  delete process.env.ALGORITHM;
  delete process.env.HASH_ALGORITHM;
  delete process.env.IV_DIVIDER_SIGN;
  delete process.env.MED_NO_WARNINGS;
});

describe('writeFormat', () => {
  test('a 1.x-style config writes the 1.2.x format by default and warns MED_SEC001 once', () => {
    const schema = new Schema({ email: String });
    const warnings = warningsDuring(() => {
      schema.plugin(mongooseEncryptionDecryption as any, {
        encodedFields: ['email'],
        privateKey: 'fake',
      });
      new Schema({ email: String }).plugin(mongooseEncryptionDecryption as any, {
        encodedFields: ['email'],
        privateKey: 'fake',
      });
    });
    expect(warnings.filter((w) => w.code === WarningCodes.LEGACY_WRITE)).toHaveLength(1);
  });

  test('an explicit writeFormat "v1" does not warn', () => {
    const warnings = warningsDuring(() =>
      new Schema({ email: String }).plugin(mongooseEncryptionDecryption as any, {
        encodedFields: ['email'],
        privateKey: 'fake',
        writeFormat: 'v1',
      }),
    );
    expect(warnings).toEqual([]);
  });

  test('non-string values are written as v2 even in v1 mode (1.x could not store them)', () => {
    const ring = new KeyRing({ privateKey: 'fake', writeFormat: 'v1' });
    expect(ring.encrypt('text', 'p')).toMatch(V1);
    expect(ring.encrypt(42, 'p')).toMatch(/^med2\.pw\./);
    expect(ring.decrypt(ring.encrypt(42, 'p'), false, 'p')).toBe(42);
  });

  test('v1 mode treats v1 values and v2 values of the primary key as current (never downgrades)', () => {
    const ring = new KeyRing({ privateKey: 'fake', writeFormat: 'v1' });
    expect(ring.isCurrent(v1Value('a', 'fake'))).toBe(true);
    expect(ring.isCurrent(new KeyRing({ privateKey: 'fake' }).encrypt('a', 'p'))).toBe(true);
    expect(ring.isCurrent('plain')).toBe(false);
  });

  test('re-encryption in v1 mode keeps v2 values in v2 and writes plain strings as v1', () => {
    const old = new KeyRing({ keys: [{ id: 'k0', key: Buffer.alloc(32, 3) }] });
    const ring = new KeyRing({
      privateKey: 'fake',
      keys: [
        { id: 'k1', key: Buffer.alloc(32, 4) },
        { id: 'k0', key: Buffer.alloc(32, 3) },
      ],
      writeFormat: 'v1',
    });
    const stored = old.encrypt('a', 'p');
    expect(ring.isCurrent(stored)).toBe(false);
    const again = ring.reencrypt(stored, ring.decrypt(stored, false, 'p'), 'p');
    expect(again).toMatch(/^med2\.k1\./);
    expect(ring.reencrypt('plain', 'plain', 'p')).toMatch(V1);
    expect(ring.reencrypt(null, null, 'p')).toBeNull();
  });

  test('throws EncryptionConfigError for writeFormat "v1" without a passphrase or with legacy: false', () => {
    expect(
      () => new KeyRing({ keys: [{ id: 'k1', key: randomBytes(32) }], writeFormat: 'v1' }),
    ).toThrow(EncryptionConfigError);
    expect(() => new KeyRing({ privateKey: 'fake', legacy: false, writeFormat: 'v1' })).toThrow(
      EncryptionConfigError,
    );
    expect(() => new KeyRing({ privateKey: 'fake', writeFormat: 'v3' as any })).toThrow(
      /"v1" or "v2"/,
    );
  });

  test('configs with keys, fields or legacy: false write v2 by default', () => {
    for (const options of [
      { fields: ['email'], privateKey: 'fake' },
      { encodedFields: ['email'], privateKey: 'fake', legacy: false },
      { encodedFields: ['email'], keys: [{ id: 'k1', key: randomBytes(32) }] },
    ]) {
      const warnings = warningsDuring(() =>
        new Schema({ email: String }).plugin(mongooseEncryptionDecryption as any, options),
      );
      expect(warnings.map((w) => w.code)).not.toContain(WarningCodes.LEGACY_WRITE);
    }
  });
});

describe('the v1 environment variables', () => {
  test('ALGORITHM / HASH_ALGORITHM / IV_DIVIDER_SIGN are honoured with a MED_DEP001 deprecation', () => {
    process.env.ALGORITHM = 'aes-256-ctr';
    process.env.HASH_ALGORITHM = 'sha512';
    process.env.IV_DIVIDER_SIGN = '#';
    let ring!: KeyRing;
    const warnings = warningsDuring(() => {
      ring = new KeyRing({ privateKey: 'fake' });
    });
    expect(warnings).toEqual([{ code: WarningCodes.LEGACY_ENV, name: 'DeprecationWarning' }]);
    const key = createHash('sha512').update('fake').digest('hex').substring(0, 32);
    const iv = randomBytes(16);
    const cipher = createCipheriv('aes-256-ctr', key, iv);
    const stored =
      iv.toString('hex') +
      '#' +
      Buffer.concat([cipher.update('ctr text'), cipher.final()]).toString('hex');
    expect(ring.decrypt(stored)).toBe('ctr text');
  });

  test('an unrelated ALGORITHM value (e.g. a JWT algorithm) is ignored', () => {
    process.env.ALGORITHM = 'HS256';
    const warnings = warningsDuring(() => {
      const ring = new KeyRing({ privateKey: 'fake' });
      expect(ring.decrypt(v1Value('still cbc', 'fake'))).toBe('still cbc');
    });
    expect(warnings).toEqual([]);
  });

  test('the explicit legacy option wins over the environment', () => {
    process.env.ALGORITHM = 'aes-256-ctr';
    const ring = new KeyRing({ privateKey: 'fake', legacy: { algorithm: 'aes-256-cbc' } });
    expect(ring.decrypt(v1Value('cbc', 'fake'))).toBe('cbc');
  });

  test('throws EncryptionConfigError for an unusable legacy option', () => {
    expect(() => new KeyRing({ privateKey: 'f', legacy: { algorithm: 'aes-256-gcm' } })).toThrow(
      EncryptionConfigError,
    );
    expect(() => new KeyRing({ privateKey: 'f', legacy: { hashAlgorithm: 'nope' } })).toThrow(
      EncryptionConfigError,
    );
    expect(() => new KeyRing({ privateKey: 'f', legacy: { ivDivider: 'a' } })).toThrow(
      EncryptionConfigError,
    );
    expect(() => new KeyRing({ privateKey: 'f', legacy: { ivDivider: '' } })).toThrow(
      EncryptionConfigError,
    );
  });

  test('the v1 writer honours a custom divider and stream cipher', () => {
    const ring = new KeyRing({
      privateKey: 'f',
      legacy: { algorithm: 'aes-256-ctr', ivDivider: '|' },
      writeFormat: 'v1',
    });
    const stored = ring.encrypt('', 'p') as string;
    expect(stored).toMatch(/^[0-9a-f]{32}\|$/);
    expect(ring.decrypt(stored)).toBe('');
  });
});

describe('encodedFields leniency (as 1.x accepted)', () => {
  test('drops duplicates and undeclared paths with MED_CFG001 warnings', () => {
    const warnings = warningsDuring(() =>
      new Schema({ email: String }).plugin(mongooseEncryptionDecryption as any, {
        encodedFields: ['email', 'email', 'missing'],
        privateKey: 'fake',
        writeFormat: 'v2',
      }),
    );
    expect(warnings.map((w) => w.code)).toEqual([
      WarningCodes.IGNORED_OPTION,
      WarningCodes.IGNORED_OPTION,
    ]);
  });

  test('an empty list starts, encrypts nothing, but still validates the key', () => {
    expect(() =>
      new Schema({ email: String }).plugin(mongooseEncryptionDecryption as any, {
        encodedFields: [],
        privateKey: 'x',
      }),
    ).not.toThrow();
    expect(() =>
      new Schema({ email: String }).plugin(mongooseEncryptionDecryption as any, {
        encodedFields: [],
      }),
    ).toThrow(EncryptionConfigError);
  });

  test('the new "fields" option stays strict', () => {
    expect(() =>
      new Schema({ email: String }).plugin(mongooseEncryptionDecryption as any, {
        fields: ['missing'],
        privateKey: 'x',
      }),
    ).toThrow(/not in the schema/);
    expect(() =>
      new Schema({ email: String }).plugin(mongooseEncryptionDecryption as any, {
        fields: ['email', 'email'],
        privateKey: 'x',
      }),
    ).toThrow(/listed twice/);
  });

  test('a subdocument path is still refused (1.x silently stored it in plaintext)', () => {
    expect(() =>
      new Schema({ address: new Schema({ street: String }) }).plugin(
        mongooseEncryptionDecryption as any,
        {
          encodedFields: ['address'],
          privateKey: 'x',
        },
      ),
    ).toThrow(EncryptionConfigError);
  });
});

describe('warnings', () => {
  test('MED_NO_WARNINGS=1 silences every code; a list silences only those', () => {
    process.env.MED_NO_WARNINGS = '1';
    expect(warningsDuring(() => warnOnce('MED_X1', 'm'))).toEqual([]);
    process.env.MED_NO_WARNINGS = 'MED_X2, MED_X3';
    expect(warningsDuring(() => warnOnce('MED_X2', 'm'))).toEqual([]);
    expect(warningsDuring(() => warnOnce('MED_X4', 'm'))).toHaveLength(1);
  });

  test('never throws, even if emitWarning does', () => {
    const spy = vi.spyOn(process, 'emitWarning').mockImplementation(() => {
      throw new Error('boom');
    });
    try {
      expect(() => warnOnce('MED_X5', 'm')).not.toThrow();
    } finally {
      spy.mockRestore();
    }
  });
});

describe('error codes', () => {
  test('every error class carries its stable code and is an Error', () => {
    expect(new EncryptionConfigError('x').code).toBe(ErrorCodes.CONFIG);
    expect(new DecryptionError('x').code).toBe(ErrorCodes.DECRYPT);
    expect(new UnsupportedOperationError('x').code).toBe(ErrorCodes.UNSUPPORTED);
    expect(new DecryptionError('x')).toBeInstanceOf(Error);
    expect(new DecryptionError('x').name).toBe('DecryptionError');
  });

  test('a decryption error message never contains the value or the passphrase', () => {
    const ring = new KeyRing({ privateKey: 'very-secret-fake-passphrase' });
    const stored = ring.encrypt('SENSITIVE-VALUE', 'p') as string;
    const other = new KeyRing({ privateKey: 'another-fake' });
    try {
      other.decrypt(stored, false, 'p');
      throw new Error('expected a failure');
    } catch (error) {
      const text = String((error as Error).message);
      expect(text).not.toContain('SENSITIVE-VALUE');
      expect(text).not.toContain('very-secret-fake-passphrase');
    }
  });
});

afterAll(() => mongoose.deleteModel(/.*/));
