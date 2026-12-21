/**
 * The field cipher: the plugin's encryption without a model.
 *
 * Responsibility: encrypt and decrypt plain objects (messages on a queue,
 * exports, data read with the plain MongoDB driver, other services) in
 * exactly the format the plugin stores, so either side can read what the
 * other wrote.
 * Depends on: `plugin.ts` (the shared engine builder), `engine.ts`,
 * `paths.ts`. Used by: `index.ts`.
 *
 * Without a schema, each listed path is encrypted as one value (an array is
 * encrypted whole). With the schema of a model, the result is identical to
 * what the plugin writes for that model, including arrays of values
 * (encrypted element by element), setters and search hashes.
 */
import { hideKeys, WriteFormat } from './crypto';
import { publishDecryptError } from './diagnostics';
import { Engine } from './engine';
import { EncryptionConfigError } from './errors';
import { allFieldsExcept, isPlainObject, Leaf, put, raw, readableUnder } from './paths';
import { buildEngine, checkDeclared, DeclaredCheck, EngineOptions } from './plugin';

const CIPHER_OPTIONS = new Set([
  'fields',
  'encryptAllExcept',
  'schema',
  'keys',
  'keyProvider',
  'privateKey',
  'writeFormat',
  'searchable',
  'searchKey',
  'requireEncrypted',
  'legacy',
  'bindToDocument',
]);

/**
 * Options of {@link createFieldCipher}. The key, search and binding options
 * mean the same as for the plugin.
 *
 * @since 2.0.0
 */
export interface FieldCipherOptions extends EngineOptions {
  /** Paths of the fields to encrypt, e.g. `['email', 'address.street']`. */
  fields?: string[];
  /** Encrypt every field of `schema` except these (needs `schema`). */
  encryptAllExcept?: string[];
  /**
   * The Mongoose schema of the model that reads or writes the same data.
   * Needed for `searchable`, `encryptAllExcept`, and to encrypt arrays of
   * values element by element as the plugin does. The schema is not changed.
   */
  schema?: unknown;
  /** Format of new values; default `'v2'`. `'v1'` needs `privateKey`. */
  writeFormat?: WriteFormat;
}

/**
 * Encrypts and decrypts plain data in the plugin's format. Made with
 * {@link createFieldCipher}.
 *
 * @since 2.0.0
 */
export interface FieldCipher {
  /**
   * Returns a copy of `data` with its fields encrypted (and search hashes
   * added). The return type is the input type for convenience; at run time
   * the encrypted fields hold strings (`med2.…`) until decrypted.
   */
  encrypt<T>(data: T): T;
  /** Returns a copy of `data` with its fields decrypted and search hashes removed. */
  decrypt<T>(data: T): T;
  /**
   * Encrypts one value of the field `path`. With `bindToDocument`, pass the
   * `_id` of the document it belongs to, with its stored type (an ObjectId,
   * not its hex string: JSON turns one into the other, use EJSON).
   */
  encryptValue(path: string, value: unknown, documentId?: unknown): unknown;
  /** Decrypts one stored value of the field `path`. */
  decryptValue(path: string, value: unknown, documentId?: unknown): unknown;
  /** The search hash of a value of a searchable field, for queries with the plain driver. */
  blindIndex(path: string, value: unknown): string;
  /**
   * Every hash a stored value can have, that of new values first: query with
   * `$in` while `searchKey` is a list.
   *
   * @since 2.1.0
   */
  blindIndexes(path: string, value: unknown): string[];
}

/** A schema that declares nothing and is not strict: every path is free. */
const NO_SCHEMA = { paths: {}, options: { strict: false } };

/**
 * Copies plain objects and arrays, so decrypting never changes the input.
 * An object that contains itself is copied once and keeps that shape (no
 * endless recursion); `__proto__` keys stay data.
 */
function copy(value: unknown, seen = new Map<object, unknown>()): unknown {
  const data = raw(value);
  if (data === null || typeof data !== 'object') {
    return data;
  }
  const known = seen.get(data);
  if (known !== undefined) {
    return known;
  }
  if (Array.isArray(data)) {
    const out: unknown[] = [];
    seen.set(data, out);
    for (const item of data) {
      out.push(copy(item, seen));
    }
    return out;
  }
  if (isPlainObject(data)) {
    const out: Record<string, unknown> = {};
    seen.set(data, out);
    for (const [key, item] of Object.entries(data)) {
      put(out, key, copy(item, seen));
    }
    return out;
  }
  return data;
}

class Cipher implements FieldCipher {
  private readonly uses: DeclaredCheck[];

  constructor(
    private readonly engine: Engine,
    readable?: (path: string) => boolean,
  ) {
    this.uses = [{ engine, readable }];
  }

  private leaf(path: string): Leaf {
    const leaf = this.engine.paths.leaves.find((candidate) => candidate.path === path);
    if (!leaf) {
      throw new EncryptionConfigError(`The field "${path}" is not encrypted by this cipher.`);
    }
    return leaf;
  }

  encrypt<T>(data: T): T {
    if (Array.isArray(data)) {
      return data.map((item) => this.encrypt(item)) as T;
    }
    checkDeclared(this.uses, data);
    return this.engine.encryptDocument(this.engine.paths.root, data, true);
  }

  decrypt<T>(data: T): T {
    if (Array.isArray(data)) {
      return data.map((item) => this.decrypt(item)) as T;
    }
    const out = copy(data);
    try {
      this.engine.decryptInPlace(this.engine.paths.root, out);
    } catch (error) {
      publishDecryptError(error);
      throw error;
    }
    this.engine.hideIndexes(out);
    return out as T;
  }

  encryptValue(path: string, value: unknown, documentId?: unknown): unknown {
    return this.engine.encryptField(this.leaf(path), value, documentId);
  }

  decryptValue(path: string, value: unknown, documentId?: unknown): unknown {
    try {
      return this.engine.decryptField(this.leaf(path), value, documentId);
    } catch (error) {
      publishDecryptError(error);
      throw error;
    }
  }

  blindIndex(path: string, value: unknown): string {
    return this.blindIndexes(path, value)[0];
  }

  blindIndexes(path: string, value: unknown): string[] {
    const leaf = this.leaf(path);
    if (!leaf.searchable) {
      throw new EncryptionConfigError(`The field "${path}" is not searchable.`);
    }
    return this.engine.blindIndexes(leaf, value);
  }
}

/**
 * Creates a cipher that encrypts and decrypts plain data in the plugin's
 * format, without a model or a database: for messages on a queue, exports,
 * backups, or services that use the plain MongoDB driver.
 *
 * @param options - See {@link FieldCipherOptions}.
 * @returns The cipher.
 * @throws {@link EncryptionConfigError} (`ERR_MED_CONFIG`) for invalid options.
 * @example
 * ```ts
 * import { createFieldCipher } from 'mongoose-encryption-decryption';
 *
 * const cipher = createFieldCipher({
 *   fields: ['email', 'ssn'],
 *   keys: [{ id: 'k1', key: process.env.FIELD_KEY! }],
 * });
 * const message = cipher.encrypt({ name: 'Alice', email: 'a@example.com', ssn: '123-45-6789' });
 * // ... send `message`; in the consumer, with the same keys:
 * const plain = cipher.decrypt(message);
 * ```
 * @since 2.0.0
 */
export function createFieldCipher(options: FieldCipherOptions): FieldCipher {
  if (!options || typeof options !== 'object') {
    throw new EncryptionConfigError('Pass the options: at least "fields" and "keys".');
  }
  for (const name of Object.keys(options)) {
    if (!CIPHER_OPTIONS.has(name)) {
      // A misspelled protection (bindToDocumnet) must not be silently off.
      throw new EncryptionConfigError(
        `Unknown option "${name}". Check the spelling; the options are: ${[...CIPHER_OPTIONS].join(', ')}.`,
      );
    }
  }
  if ((options.fields === undefined) === (options.encryptAllExcept === undefined)) {
    throw new EncryptionConfigError('Pass either "fields" or "encryptAllExcept".');
  }
  const schema: any = options.schema === undefined ? NO_SCHEMA : options.schema;
  if (options.schema === undefined) {
    if (options.encryptAllExcept !== undefined) {
      throw new EncryptionConfigError('"encryptAllExcept" needs the "schema" option.');
    }
    if (options.searchable !== undefined) {
      throw new EncryptionConfigError('Searchable fields need the "schema" option.');
    }
  } else if (!schema || typeof schema !== 'object' || typeof schema.paths !== 'object') {
    throw new EncryptionConfigError('"schema" must be a Mongoose schema.');
  }
  const fields =
    options.encryptAllExcept !== undefined
      ? allFieldsExcept(schema, options.encryptAllExcept)
      : (options.fields as string[]);
  const { engine } = buildEngine(
    schema,
    fields,
    options,
    options.writeFormat ?? 'v2',
    false,
    options.encryptAllExcept !== undefined,
  );
  return new Cipher(
    engine,
    options.encryptAllExcept !== undefined
      ? readableUnder(schema, options.encryptAllExcept)
      : undefined,
  );
}

hideKeys(Cipher, 'FieldCipher', ['engine', 'uses']);
