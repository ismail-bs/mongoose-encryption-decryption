import { createCipheriv, createHash, randomBytes } from 'crypto';
import { generateKey, KeyRing, parseKey } from '../src/crypto';
import { DecryptionError, EncryptionConfigError, EncryptionError } from '../src/errors';
import { ENVELOPE, KEY_1, KEY_2, SEARCH_KEY } from './database';

/** Writes a value the way version 1.2.1 of this package did. */
function version1(text: string, privateKey: string, iv = randomBytes(16)): string {
  const key = createHash('sha256').update(privateKey).digest('hex').substring(0, 32);
  const cipher = createCipheriv('aes-256-cbc', key, iv);
  const data = Buffer.concat([cipher.update(text), cipher.final()]);
  return `${iv.toString('hex')}@${data.toString('hex')}`;
}

describe('KeyRing', () => {
  const ring = new KeyRing({ keys: [{ id: 'k1', key: KEY_1 }], searchKey: SEARCH_KEY });

  test.each([
    ['a string', 'hello'],
    ['an empty string', ''],
    ['unicode', 'নমস্কার 👋 ñ'],
    ['a number', 42.5],
    ['zero', 0],
    ['a negative number', -7],
    ['true', true],
    ['false', false],
    ['an object', { a: 1, b: ['x', { c: null }] }],
    ['an array', [1, 'two', false]],
    ['a bigint', BigInt('123456789012345678901234567890')],
  ])('encrypts and decrypts %s', (_name, value) => {
    const encrypted = ring.encrypt(value);
    expect(encrypted).toMatch(ENVELOPE);
    expect(ring.decrypt(encrypted)).toEqual(value);
  });

  test('keeps the types inside objects', () => {
    const { Types } = require('mongoose');
    const id = new Types.ObjectId();
    const when = new Date('2025-01-02T03:04:05.006Z');
    const value = { id, when, list: [id, when, 1, 'a', null], deep: { bytes: Buffer.from('hi') } };
    const back: any = ring.decrypt(ring.encrypt(value));
    expect(back.id).toBeInstanceOf(Types.ObjectId);
    expect(String(back.id)).toBe(String(id));
    expect(back.when).toEqual(when);
    expect(back.list[0]).toBeInstanceOf(Types.ObjectId);
    expect(back.list[1]).toEqual(when);
    expect(back.list.slice(2)).toEqual([1, 'a', null]);
    // Inside an object, binary data comes back as MongoDB returns it.
    expect(Buffer.from(back.deep.bytes.buffer).toString('utf8')).toBe('hi');

    const top: any = ring.decrypt(ring.encrypt(id));
    expect(top).toBeInstanceOf(Types.ObjectId);
    expect(String(top)).toBe(String(id));
    expect(ring.decrypt(ring.encrypt(new Map([['a', 1]])))).toEqual({ a: 1 });
  });

  test('keeps the type of dates and buffers', () => {
    const date = new Date('2024-02-29T12:34:56.789Z');
    const decryptedDate = ring.decrypt(ring.encrypt(date));
    expect(decryptedDate).toBeInstanceOf(Date);
    expect(decryptedDate).toEqual(date);

    const buffer = Buffer.from([0, 255, 1, 2, 3]);
    const decryptedBuffer = ring.decrypt(ring.encrypt(buffer));
    expect(Buffer.isBuffer(decryptedBuffer)).toBe(true);
    expect(decryptedBuffer).toEqual(buffer);
  });

  test('leaves null and undefined alone', () => {
    expect(ring.encrypt(null)).toBeNull();
    expect(ring.encrypt(undefined)).toBeUndefined();
    expect(ring.decrypt(null)).toBeNull();
    expect(ring.decrypt(undefined)).toBeUndefined();
  });

  test('gives a different result every time', () => {
    expect(ring.encrypt('same')).not.toBe(ring.encrypt('same'));
  });

  test('never repeats a nonce', () => {
    const nonces = new Set<string>();
    for (let index = 0; index < 20000; index++) {
      const payload = (ring.encrypt('x') as string).split('.')[2];
      nonces.add(Buffer.from(payload, 'base64url').subarray(0, 12).toString('hex'));
    }
    expect(nonces.size).toBe(20000);
    expect(nonces.has('0'.repeat(24))).toBe(false);
  });

  test('encrypts whatever it is given, also text that is or looks encrypted', () => {
    const once = ring.encrypt('value') as string;
    const twice = ring.encrypt(once);
    expect(twice).not.toBe(once);
    expect(ring.decrypt(twice)).toBe(once);

    const fake = `med2.k1.${'A'.repeat(60)}`;
    const encrypted = ring.encrypt(fake);
    expect(encrypted).not.toBe(fake);
    expect(ring.decrypt(encrypted)).toBe(fake);
  });

  test('ties a value to the path of its field', () => {
    const email = ring.encrypt('secret', 'email') as string;
    expect(ring.decrypt(email, false, 'email')).toBe('secret');
    expect(() => ring.decrypt(email, false, 'phone')).toThrow(DecryptionError);
    expect(() => ring.decrypt(email, false, 'contacts.email')).toThrow(DecryptionError);
    expect(() => ring.decrypt(email)).toThrow(DecryptionError);
  });

  test('returns a value it did not write unchanged', () => {
    expect(ring.decrypt('plain text')).toBe('plain text');
    expect(ring.decrypt('user@example.com')).toBe('user@example.com');
    expect(ring.decrypt('med2.not-an-envelope')).toBe('med2.not-an-envelope');
    expect(ring.decrypt(12)).toBe(12);
  });

  test('rejects a value that is not encrypted when asked to', () => {
    expect(() => ring.decrypt('plain text', true)).toThrow(DecryptionError);
    expect(() => ring.decrypt(12, true)).toThrow(DecryptionError);
    expect(ring.decrypt(null, true)).toBeNull();
  });

  test('detects a changed value', () => {
    const encrypted = ring.encrypt('secret') as string;
    const at = encrypted.length - 5;
    const changed =
      encrypted.slice(0, at) + (encrypted[at] === 'A' ? 'B' : 'A') + encrypted.slice(at + 1);
    expect(() => ring.decrypt(changed)).toThrow(DecryptionError);
  });

  test('detects a value moved to another key id', () => {
    const two = new KeyRing({
      keys: [
        { id: 'k1', key: KEY_1 },
        { id: 'k2', key: KEY_1 },
      ],
    });
    const encrypted = two.encrypt('secret') as string;
    expect(() => two.decrypt(encrypted.replace('med2.k1.', 'med2.k2.'))).toThrow(DecryptionError);
  });

  test('fails with the wrong key', () => {
    const other = new KeyRing({ keys: [{ id: 'k1', key: KEY_2 }] });
    expect(() => other.decrypt(ring.encrypt('secret'))).toThrow(DecryptionError);
  });

  test('fails for a key id that is not in the ring', () => {
    const other = new KeyRing({ keys: [{ id: 'other', key: KEY_1 }] });
    expect(() => other.decrypt(ring.encrypt('secret'))).toThrow(/"k1"/);
  });

  test('encrypts with the first key and decrypts with every key', () => {
    const rotated = new KeyRing({
      keys: [
        { id: 'k2', key: KEY_2 },
        { id: 'k1', key: KEY_1 },
      ],
    });
    const old = ring.encrypt('secret');
    expect(rotated.decrypt(old)).toBe('secret');
    expect(rotated.isCurrent(old)).toBe(false);
    const fresh = rotated.encrypt('secret') as string;
    expect(fresh.startsWith('med2.k2.')).toBe(true);
    expect(rotated.isCurrent(fresh)).toBe(true);
  });

  test('rejects values that cannot be stored', () => {
    const circular: any = {};
    circular.self = circular;
    expect(() => ring.encrypt(circular)).toThrow(EncryptionError);
    expect(() => ring.encrypt(() => 1)).toThrow(EncryptionError);
    expect(() => ring.encrypt(Symbol('x'))).toThrow(EncryptionError);
  });

  test('accepts keys as a buffer, hex and base64', () => {
    const bytes = Buffer.alloc(32, 7);
    expect(parseKey(bytes, 'key')).toEqual(bytes);
    expect(parseKey(bytes.toString('hex'), 'key')).toEqual(bytes);
    expect(parseKey(bytes.toString('base64'), 'key')).toEqual(bytes);
    expect(parseKey(bytes.toString('base64url'), 'key')).toEqual(bytes);
    expect(parseKey(generateKey(), 'key')).toHaveLength(32);
  });

  test('explains a bad configuration', () => {
    expect(() => new KeyRing({})).toThrow(EncryptionConfigError);
    expect(() => new KeyRing({ keys: [{ id: 'k1', key: 'too short' }] })).toThrow(
      /32 random bytes/,
    );
    expect(() => new KeyRing({ keys: [{ id: 'bad id!', key: KEY_1 }] })).toThrow(
      EncryptionConfigError,
    );
    expect(
      () =>
        new KeyRing({
          keys: [
            { id: 'k1', key: KEY_1 },
            { id: 'k1', key: KEY_2 },
          ],
        }),
    ).toThrow(/twice/);
    expect(() => new KeyRing({ keys: [{ id: 'pw', key: KEY_1 }] })).toThrow(/reserved/);
    expect(() => new KeyRing({ privateKey: '' })).toThrow(EncryptionConfigError);
  });

  describe('with a passphrase', () => {
    const passphrase = new KeyRing({ privateKey: 'supersecret' });

    test('encrypts in the current format', () => {
      const encrypted = passphrase.encrypt('value') as string;
      expect(encrypted.startsWith('med2.pw.')).toBe(true);
      expect(passphrase.decrypt(encrypted)).toBe('value');
    });

    test('derives the same key again', () => {
      const again = new KeyRing({ privateKey: 'supersecret' });
      expect(again.decrypt(passphrase.encrypt('value'))).toBe('value');
    });

    test('reads values of version 1', () => {
      const old = version1('ismail@example.com', 'supersecret');
      expect(passphrase.isLegacy(old)).toBe(true);
      expect(passphrase.isCurrent(old)).toBe(false);
      expect(passphrase.decrypt(old)).toBe('ismail@example.com');
    });

    test('reads values of unreleased 1.3 builds, with their type, when asked to', () => {
      const wrap = (type: string, value: string) =>
        version1(JSON.stringify({ type, value }), 'supersecret');
      // By default the text is returned as version 1.2.1 wrote it.
      expect(passphrase.decrypt(wrap('number', '42'))).toBe('{"type":"number","value":"42"}');

      const typed = new KeyRing({ privateKey: 'supersecret', legacy: { typedValues: true } });
      expect(typed.decrypt(wrap('string', 'text'))).toBe('text');
      expect(typed.decrypt(wrap('number', '42'))).toBe(42);
      expect(typed.decrypt(wrap('boolean', 'true'))).toBe(true);
      expect(typed.decrypt(wrap('date', '2024-01-02T03:04:05.000Z'))).toEqual(
        new Date('2024-01-02T03:04:05.000Z'),
      );
      expect(typed.decrypt(wrap('object', '{"a":1}'))).toEqual({ a: 1 });
    });

    test('text shaped like a version 1 value is plain text when it is written', () => {
      const lookalike = `${'0'.repeat(32)}@${'8f85517967795eeef66c225f7883bdcb'}`;
      const encrypted = passphrase.encrypt(lookalike) as string;
      expect(encrypted.startsWith('med2.pw.')).toBe(true);
      expect(passphrase.decrypt(encrypted)).toBe(lookalike);
    });

    test('fails for a version 1 value of another passphrase', () => {
      // Version 1 had no integrity check, so a wrong key is only noticed when
      // the padding comes out wrong. A fixed IV keeps this test repeatable.
      const old = version1('x', 'another', Buffer.alloc(16, 3));
      expect(() => passphrase.decrypt(old)).toThrow(DecryptionError);
    });

    test('reads version 1 next to real keys', () => {
      const both = new KeyRing({ keys: [{ id: 'k1', key: KEY_1 }], privateKey: 'supersecret' });
      expect(both.decrypt(version1('old', 'supersecret'))).toBe('old');
      expect(both.decrypt(passphrase.encrypt('newer'))).toBe('newer');
      expect((both.encrypt('newest') as string).startsWith('med2.k1.')).toBe(true);
    });

    test('does not read version 1 when told not to', () => {
      const strict = new KeyRing({ privateKey: 'supersecret', legacy: false });
      const old = version1('value', 'supersecret');
      expect(strict.decrypt(old)).toBe(old);
    });
  });

  describe('blind index', () => {
    test('is the same for equal values and differs otherwise', () => {
      expect(ring.blindIndex('email', 'a@b.c')).toBe(ring.blindIndex('email', 'a@b.c'));
      expect(ring.blindIndex('email', 'a@b.c')).not.toBe(ring.blindIndex('email', 'a@b.d'));
      expect(ring.blindIndex('email', 'a@b.c')).not.toBe(ring.blindIndex('phone', 'a@b.c'));
      expect(ring.blindIndex('code', 1)).not.toBe(ring.blindIndex('code', '1'));
    });

    test('depends on the search key only', () => {
      const rotated = new KeyRing({ keys: [{ id: 'k2', key: KEY_2 }], searchKey: SEARCH_KEY });
      expect(rotated.blindIndex('email', 'a@b.c')).toBe(ring.blindIndex('email', 'a@b.c'));
      const other = new KeyRing({ keys: [{ id: 'k1', key: KEY_1 }], searchKey: KEY_2 });
      expect(other.blindIndex('email', 'a@b.c')).not.toBe(ring.blindIndex('email', 'a@b.c'));
    });

    test('needs a search key', () => {
      const none = new KeyRing({ keys: [{ id: 'k1', key: KEY_1 }] });
      expect(none.canSearch).toBe(false);
      expect(() => none.blindIndex('email', 'x')).toThrow(EncryptionConfigError);
    });
  });
});
