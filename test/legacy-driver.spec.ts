/**
 * The cursor guard for MongoDB driver 4.x and 5.0 to 5.6 (Mongoose 6 and
 * 7.0 to 7.3), which lose errors thrown in a cursor transform. A fake cursor
 * that behaves like those drivers is used so that this runs with any
 * installed Mongoose version; the real drivers are covered by the version
 * matrix (scripts/test-matrix.sh). No database needed.
 */
import { Readable } from 'stream';
import { DecryptionError, EncryptionConfigError } from '../src';
import { checkVersion, decryptingCursor, hasLegacyCursors } from '../src/plugin';

/** Applies its transform lazily, like the 4.x driver. */
class FakeCursor {
  private transform: (doc: any) => any = (doc) => doc;
  constructor(private readonly docs: any[]) {}

  map(fn: (doc: any) => any): this {
    const previous = this.transform;
    this.transform = (doc) => fn(previous(doc));
    return this;
  }

  private take(): any {
    return this.docs.length > 0 ? this.transform(this.docs.shift()) : null;
  }

  next(callback?: (error: any, doc?: any) => void): any {
    const doc = this.take();
    if (callback) {
      callback(null, doc);
      return undefined;
    }
    return Promise.resolve(doc);
  }

  tryNext(callback?: (error: any, doc?: any) => void): any {
    return this.next(callback);
  }

  toArray(callback?: (error: any, docs?: any[]) => void): any {
    const docs = this.docs.splice(0).map((doc) => this.transform(doc));
    if (callback) {
      callback(null, docs);
      return undefined;
    }
    return Promise.resolve(docs);
  }

  forEach(): never {
    throw new Error('the guard must not call the driver forEach');
  }

  stream(options?: { transform?: (doc: any) => any }): Readable {
    const read = function* (cursor: FakeCursor): Generator<any> {
      while (cursor.docs.length > 0) {
        const doc = cursor.take();
        yield options?.transform ? options.transform(doc) : doc;
      }
    };
    return Readable.from(read(this));
  }
}

const decrypt = (doc: any): any => {
  if (doc.bad) {
    throw new DecryptionError('cannot decrypt');
  }
  return { ...doc, plain: true };
};

function guarded(docs: any[]): any {
  return decryptingCursor(new FakeCursor(docs), decrypt, true);
}

describe('cursors of old drivers', () => {
  test('toArray returns decrypted documents and rejects on a failure', async () => {
    expect(await guarded([{ a: 1 }]).toArray()).toEqual([{ a: 1, plain: true }]);
    await expect(guarded([{ a: 1 }, { bad: true }]).toArray()).rejects.toThrow(DecryptionError);
    const error = await new Promise((resolve) =>
      guarded([{ bad: true }]).toArray((failure: unknown) => resolve(failure)),
    );
    expect(error).toBeInstanceOf(DecryptionError);
    const docs = await new Promise((resolve) =>
      guarded([{ a: 2 }]).toArray((_: unknown, result: unknown) => resolve(result)),
    );
    expect(docs).toEqual([{ a: 2, plain: true }]);
  });

  test('next and tryNext, with promises and callbacks', async () => {
    const cursor = guarded([{ a: 1 }, { bad: true }]);
    expect(await cursor.next()).toEqual({ a: 1, plain: true });
    await expect(cursor.tryNext()).rejects.toThrow(DecryptionError);
    const error = await new Promise((resolve) =>
      guarded([{ bad: true }]).next((failure: unknown) => resolve(failure)),
    );
    expect(error).toBeInstanceOf(DecryptionError);
    const doc = await new Promise((resolve) =>
      guarded([{ a: 3 }]).next((_: unknown, result: unknown) => resolve(result)),
    );
    expect(doc).toEqual({ a: 3, plain: true });
  });

  test('forEach and for await', async () => {
    const seen: any[] = [];
    await guarded([{ a: 1 }, { a: 2 }, { a: 3 }]).forEach((doc: any) => {
      seen.push(doc.a);
      return doc.a < 2;
    });
    expect(seen).toEqual([1, 2]);
    await expect(guarded([{ bad: true }]).forEach(() => undefined)).rejects.toThrow(
      DecryptionError,
    );
    const error = await new Promise((resolve) =>
      guarded([{ bad: true }]).forEach(
        () => undefined,
        (failure: unknown) => resolve(failure),
      ),
    );
    expect(error).toBeInstanceOf(DecryptionError);
    const loop = async (): Promise<void> => {
      const seen: any[] = [];
      for await (const doc of guarded([{ a: 1 }, { bad: true }])) {
        seen.push(doc);
      }
    };
    await expect(loop()).rejects.toThrow(DecryptionError);
  });

  test('a transform added later never sees the failure', async () => {
    const later = vi.fn((doc: any) => ({ ...doc, later: true }));
    const cursor = guarded([{ a: 1 }, { bad: true }]).map(later);
    await expect(cursor.toArray()).rejects.toThrow(DecryptionError);
    expect(later).toHaveBeenCalledTimes(1);
  });

  test('streams emit the error', async () => {
    const read = async (stream: Readable): Promise<any[]> => {
      const out: any[] = [];
      for await (const doc of stream) {
        out.push(doc);
      }
      return out;
    };
    expect(await read(guarded([{ a: 1 }]).stream())).toEqual([{ a: 1, plain: true }]);
    expect(await read(guarded([{ a: 1 }]).stream({ transform: (doc: any) => doc.a }))).toEqual([1]);
    await expect(read(guarded([{ bad: true }]).stream())).rejects.toThrow(DecryptionError);
  });

  test('newer drivers keep the plain transform', async () => {
    const cursor = decryptingCursor(new FakeCursor([{ a: 1 }]), decrypt, false);
    expect(cursor.forEach).toBe(FakeCursor.prototype.forEach);
    expect(await cursor.toArray()).toEqual([{ a: 1, plain: true }]);
  });

  test('which Mongoose versions get the guard, and which are refused', () => {
    const model = (version?: string): any => ({ base: { version } });
    expect(hasLegacyCursors(model('6.13.15'))).toBe(true);
    expect(hasLegacyCursors(model('7.3.4'))).toBe(true);
    expect(hasLegacyCursors(model('7.4.0'))).toBe(false);
    expect(hasLegacyCursors(model('9.13.6'))).toBe(false);
    expect(hasLegacyCursors(model())).toBe(false);
    expect(() => checkVersion('5.13.22')).toThrow(/Mongoose 6.6 or newer/);
    expect(() => checkVersion('6.5.4')).toThrow(EncryptionConfigError);
    expect(() => checkVersion('6.6.0')).not.toThrow();
    expect(() => checkVersion(undefined)).not.toThrow();
  });
});
