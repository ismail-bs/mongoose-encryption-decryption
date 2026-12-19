/**
 * Property-based tests of the value round trip and of tamper detection,
 * across every type the v2 format stores.
 */
import fc from 'fast-check';
import { KeyRing } from '../src/crypto';
import { DecryptionError } from '../src/errors';
import { KEY_1, KEY_2 } from './database';

const ring = new KeyRing({ keys: [{ id: 'k1', key: KEY_1 }] });
const other = new KeyRing({ keys: [{ id: 'k1', key: KEY_2 }] });
const v1Writer = new KeyRing({ privateKey: 'fake-test-passphrase', writeFormat: 'v1' });

const scalar = fc.oneof(
  fc.string(),
  fc.fullUnicodeString(),
  fc.double({ noNaN: true }),
  fc.integer(),
  fc.boolean(),
  fc.bigInt(),
  fc.date({ noInvalidDate: true }),
  fc.uint8Array().map((bytes) => Buffer.from(bytes)),
);
const json = fc.dictionary(
  fc.string({ minLength: 1 }).filter((k) => !k.startsWith('$') && !k.includes('.')),
  fc.oneof(fc.string(), fc.integer(), fc.boolean()),
);

describe('round trip (property-based)', () => {
  test('decrypt(encrypt(v)) equals v for every scalar type', () => {
    fc.assert(
      fc.property(scalar, fc.string(), (value, path) => {
        expect(ring.decrypt(ring.encrypt(value, path), false, path)).toEqual(value);
      }),
      { numRuns: 500 },
    );
  });

  test('objects round-trip through BSON', () => {
    fc.assert(
      fc.property(json, (value) => {
        expect(ring.decrypt(ring.encrypt(value, 'p'), false, 'p')).toEqual(value);
      }),
      { numRuns: 300 },
    );
  });

  test('every string round-trips through the v1 writer', () => {
    fc.assert(
      fc.property(fc.fullUnicodeString(), (value) => {
        expect(v1Writer.decrypt(v1Writer.encrypt(value, 'p'))).toBe(value);
      }),
      { numRuns: 300 },
    );
  });

  test('two encryptions of one value differ (random nonce)', () => {
    fc.assert(
      fc.property(fc.string(), (value) => {
        expect(ring.encrypt(value, 'p')).not.toBe(ring.encrypt(value, 'p'));
      }),
    );
  });
});

describe('tamper detection (property-based)', () => {
  test('throws DecryptionError when any character of the payload changes', () => {
    fc.assert(
      fc.property(fc.string(), fc.nat(), (value, position) => {
        const stored = ring.encrypt(value, 'p') as string;
        const start = stored.lastIndexOf('.') + 1;
        const at = start + (position % (stored.length - start));
        const replacement = stored[at] === 'A' ? 'B' : 'A';
        const tampered = stored.slice(0, at) + replacement + stored.slice(at + 1);
        // A base64url change in the last character can leave the bytes
        // unchanged (unused low bits); only real byte changes must fail.
        if (
          Buffer.from(tampered.slice(start), 'base64url').equals(
            Buffer.from(stored.slice(start), 'base64url'),
          )
        ) {
          return;
        }
        expect(() => ring.decrypt(tampered, false, 'p')).toThrow(DecryptionError);
      }),
      { numRuns: 500 },
    );
  });

  test('throws DecryptionError with the wrong key under the same key id', () => {
    fc.assert(
      fc.property(fc.string(), (value) => {
        expect(() => other.decrypt(ring.encrypt(value, 'p'), false, 'p')).toThrow(DecryptionError);
      }),
    );
  });
});

describe('edge values', () => {
  // Guards a bug found by the property test above: -0 came back as 0.
  test('keeps the sign of -0', () => {
    expect(Object.is(ring.decrypt(ring.encrypt(-0, 'p'), false, 'p'), -0)).toBe(true);
  });
});
