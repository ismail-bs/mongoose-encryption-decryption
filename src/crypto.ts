/**
 * Cryptography: the stored formats, the key ring and value encoding.
 *
 * Responsibility: turn one plain value into one stored string and back,
 * pick the key, and compute blind indexes. Knows nothing about Mongoose
 * documents or queries (that is `engine.ts`).
 * Depends on: Node.js `crypto` only, plus the BSON codec that Mongoose
 * already loads (looked up lazily, optional). Used by: `engine.ts`,
 * `plugin.ts`.
 *
 * Security summary (details in docs/SECURITY-MODEL.md and docs/ARCHITECTURE.md):
 * - v2 values: AES-256-GCM (authenticated), 96-bit random nonce per value,
 *   key id and field path bound as additional authenticated data (AAD).
 * - v1 values (read always, written only for rollback safety): AES-256-CBC
 *   with a random IV and no integrity check, exactly as 1.2.x wrote them.
 * - Keys: 32 random bytes, or a passphrase stretched with scrypt (v2) /
 *   shortened with SHA-256 (v1, kept only to read and write v1 data).
 */
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  createSecretKey,
  getCipherInfo,
  KeyObject,
  randomBytes,
  randomFillSync,
  scryptSync,
  timingSafeEqual,
} from 'crypto';
import { DecryptionError, EncryptionConfigError, EncryptionError } from './errors';
import { warnOnce, WarningCodes } from './warnings';

// ---------------------------------------------------------------------------
// Stored format (version 2)
//
//   med2.<keyId>.<base64url( nonce[12] | ciphertext | tag[16] )>
//
// AES-256-GCM. The text before the last dot ("med2.<keyId>") and the path of
// the field are authenticated as additional data, so a value cannot be
// relabelled with another key id or moved to another field.
// The plaintext is one type byte followed by the encoded value.
//
// Bound to a document (option `bindToDocument`):
//
//   med2d.<keyId>.<base64url( nonce[12] | ciphertext | tag[16] )>
//
// Same cipher; the additional data also holds the encoded `_id` of the
// document. A value copied into another document (by someone with write
// access to the database but not the key) then fails to decrypt instead of
// showing one user's data on another user's record. The prefix is part of
// the additional data too, so a bound value cannot be passed off as an
// unbound one by renaming it.
// ---------------------------------------------------------------------------

const PREFIX = 'med2.';
const NONCE_LENGTH = 12;
const TAG_LENGTH = 16;
const KEY_LENGTH = 32;
const KEY_ID_PATTERN = /^[A-Za-z0-9_-]{1,32}$/;
const ENVELOPE_PATTERN = /^med2\.([A-Za-z0-9_-]{1,32})\.([A-Za-z0-9_-]+)$/;
const BOUND_PREFIX = 'med2d.';
const BOUND_PATTERN = /^med2d\.([A-Za-z0-9_-]{1,32})\.([A-Za-z0-9_-]+)$/;
// Shortest payload: nonce + tag + the type byte, in base64url.
const MIN_PAYLOAD_LENGTH = Math.ceil(((NONCE_LENGTH + TAG_LENGTH + 1) * 4) / 3);

const TYPE_STRING = 0x73; // s
const TYPE_NUMBER = 0x6e; // n
const TYPE_BOOLEAN = 0x62; // b
const TYPE_DATE = 0x64; // d
const TYPE_JSON = 0x6a; // j
const TYPE_BUFFER = 0x42; // B
const TYPE_BIGINT = 0x69; // i
const TYPE_BSON = 0x78; // x
// Only in document bindings (never inside a ciphertext): binary _id with subtype.
const TYPE_BINARY_ID = 0x75; // u

interface BsonCodec {
  serialize(value: object): Uint8Array;
  deserialize(bytes: Uint8Array, options?: object): any;
}

let fallbackCodec: BsonCodec | null | undefined;
/** BSON libraries of the Mongoose instances the models use, newest first. */
const modelCodecs: BsonCodec[] = [];

function isCodec(candidate: any): candidate is BsonCodec {
  return typeof candidate?.serialize === 'function' && typeof candidate?.deserialize === 'function';
}

/**
 * Registers the BSON library of a Mongoose instance a model uses. With two
 * copies of Mongoose installed (pnpm, `npm link`, monorepos), the copy next
 * to this package may have another BSON version than the application's,
 * whose ObjectIds and other types it refuses: the application's own library
 * is used first.
 */
export function registerBson(candidate: unknown): void {
  if (isCodec(candidate) && !modelCodecs.includes(candidate)) {
    modelCodecs.unshift(candidate);
  }
}

/**
 * The BSON libraries to try, the application's first; the one of the
 * Mongoose next to this package last. Objects are stored as BSON, as MongoDB
 * itself would store them, so ObjectIds, dates and other types inside an
 * object come back as they went in. Without any (this module used on its
 * own), objects are stored as JSON.
 */
function bsonCodecs(): BsonCodec[] {
  if (fallbackCodec === undefined) {
    try {
      // eslint-disable-next-line @typescript-eslint/no-require-imports
      const candidate = require('mongoose')?.mongo?.BSON;
      fallbackCodec = isCodec(candidate) ? candidate : null;
    } catch {
      fallbackCodec = null;
    }
  }
  return fallbackCodec && !modelCodecs.includes(fallbackCodec)
    ? [...modelCodecs, fallbackCodec]
    : modelCodecs;
}

function bson(): BsonCodec | null {
  return bsonCodecs()[0] ?? null;
}

// Random bytes are fetched in blocks: asking the operating system for 12
// bytes at a time costs more than the encryption itself. Every nonce is
// copied out and used once.
//
// A GCM nonce must never repeat under one key. The pool belongs to one
// process: it is refilled when the process id changes, and emptied when a V8
// startup snapshot is built (`node --build-snapshot`), because every process
// started from the snapshot would otherwise begin with the same pool.
const NONCE_POOL_SIZE = NONCE_LENGTH * 512;
const noncePool = Buffer.allocUnsafeSlow(NONCE_POOL_SIZE);
let noncePoolOffset = NONCE_POOL_SIZE;
let noncePoolPid = -1;

function emptyNoncePool(): void {
  noncePool.fill(0);
  noncePoolOffset = NONCE_POOL_SIZE;
  noncePoolPid = -1;
}

try {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const snapshot = require('v8').startupSnapshot;
  if (snapshot?.isBuildingSnapshot?.()) {
    snapshot.addSerializeCallback(emptyNoncePool);
  }
} catch {
  // No startup snapshot support (older Node.js): nothing to do.
}

function writeNonce(target: Buffer): void {
  if (noncePoolOffset >= NONCE_POOL_SIZE || noncePoolPid !== process.pid) {
    randomFillSync(noncePool);
    noncePoolOffset = 0;
    noncePoolPid = process.pid;
  }
  noncePool.copy(target, 0, noncePoolOffset, noncePoolOffset + NONCE_LENGTH);
  // The used bytes are wiped, so that a nonce cannot be read from the pool.
  noncePool.fill(0, noncePoolOffset, noncePoolOffset + NONCE_LENGTH);
  noncePoolOffset += NONCE_LENGTH;
}

/** Key id of the key derived from a passphrase (`privateKey`). */
export const PASSPHRASE_KEY_ID = 'pw';

const SCRYPT_SALT_ENCRYPTION = 'mongoose-encryption-decryption/v2/encryption';
const SCRYPT_SALT_SEARCH = 'mongoose-encryption-decryption/v2/search';

/**
 * How version 1.x of this package wrote values. Only needed when the v1
 * defaults were changed, which 1.x allowed through the `ALGORITHM`,
 * `HASH_ALGORITHM` and `IV_DIVIDER_SIGN` environment variables.
 *
 * When this option is not given, those environment variables are still
 * honoured (with a one-time `MED_DEP001` deprecation warning), so existing
 * deployments keep reading their data without a code change.
 *
 * @example
 * ```ts
 * schema.plugin(mongooseEncryptionDecryption, {
 *   encodedFields: ['email'],
 *   privateKey: process.env.ENCRYPTION_PASSPHRASE!,
 *   legacy: { algorithm: 'aes-256-cbc', ivDivider: '@' },
 * });
 * ```
 * @since 2.0.0
 */
export interface LegacyOptions {
  /**
   * Cipher of version 1. Default: `aes-256-cbc`. Must take a 32-byte key
   * and a 16-byte IV (for example `aes-256-cbc`, `aes-256-ctr`,
   * `aes-256-cfb`); authenticated modes never worked in 1.x and are rejected.
   */
  algorithm?: string;
  /** Hash that version 1 used to shorten the private key. Default: `sha256`. */
  hashAlgorithm?: string;
  /** Text between the IV and the data in version 1 values. Default: `@`. */
  ivDivider?: string;
  /**
   * Also read the `{"type","value"}` wrapper that unreleased 1.3 builds
   * wrote. Leave it off unless you ran such a build.
   */
  typedValues?: boolean;
}

interface LegacyReader {
  key: Buffer;
  algorithm: string;
  pattern: RegExp;
  divider: string;
  typedValues: boolean;
}

/**
 * The stored format of newly written values.
 *
 * - `'v2'`: AES-256-GCM envelope `med2.<keyId>.<data>`. Authenticated, bound
 *   to the field, supports key rotation and every value type. Version 1.x of
 *   this package cannot read it (one-way).
 * - `'v1'`: the 1.2.x format, AES-256-CBC `iv@ciphertext` in hex, for string
 *   values. Not authenticated. Exists so an upgrade can be rolled back;
 *   values of other types are still written as `'v2'`, since 1.x could not
 *   store them at all.
 *
 * @since 2.0.0
 */
export type WriteFormat = 'v1' | 'v2';

/**
 * One encryption key of the key ring.
 *
 * @since 2.0.0
 */
export interface KeyInput {
  /**
   * Short name stored with every value, e.g. `k1` or `2026-12`: 1 to 32
   * letters, digits, `_` or `-`. It tells the reader which key to use, so
   * never reuse an id for a different key. `pw` is reserved.
   */
  id: string;
  /**
   * 32 random bytes: a Buffer, 64 hex characters, or base64 (as
   * {@link generateKey} returns). Not a passphrase: use `privateKey` for that.
   */
  key: Buffer | string;
}

/**
 * The key of the search hashes, or a list of them while it is being changed:
 * the first one makes new hashes, queries look for the hashes of all of them.
 *
 * @since 2.1.0
 */
export type SearchKeyInput = Buffer | string | (Buffer | string)[];

/** Options of {@link KeyRing}. Internal; the plugin options map onto these. */
export interface KeyRingOptions {
  keys?: KeyInput[];
  /** Passphrase. Kept for version 1 compatibility; prefer `keys`. */
  privateKey?: string;
  /** Key of the blind indexes of searchable fields; several during a rotation. */
  searchKey?: SearchKeyInput;
  legacy?: LegacyOptions | false;
  /** Format of new values. Default `'v2'`. */
  writeFormat?: WriteFormat;
}

/**
 * The v1 settings in effect: the explicit option, else the environment
 * variables that 1.x read at import time, else the 1.x defaults.
 */
const LEGACY_OPTION_NAMES = new Set(['algorithm', 'hashAlgorithm', 'ivDivider', 'typedValues']);

function legacySettings(option: LegacyOptions | undefined): LegacyOptions {
  if (option !== undefined) {
    // A misspelled setting would silently use the default and then fail to
    // read the 1.x data; refuse it here instead.
    if (option === null || typeof option !== 'object' || Array.isArray(option)) {
      throw new EncryptionConfigError(
        '"legacy" must be false or { algorithm, hashAlgorithm, ivDivider }.',
      );
    }
    for (const name of Object.keys(option)) {
      if (!LEGACY_OPTION_NAMES.has(name)) {
        throw new EncryptionConfigError(
          `Unknown "legacy" setting "${name}"; the settings are: ${[...LEGACY_OPTION_NAMES].join(', ')}.`,
        );
      }
    }
    for (const name of ['algorithm', 'hashAlgorithm', 'ivDivider'] as const) {
      if (option[name] !== undefined && typeof option[name] !== 'string') {
        throw new EncryptionConfigError(`"legacy.${name}" must be a string.`);
      }
    }
    if (option.typedValues !== undefined && typeof option.typedValues !== 'boolean') {
      throw new EncryptionConfigError('"legacy.typedValues" must be true or false.');
    }
    return option;
  }
  const { ALGORITHM, HASH_ALGORITHM, IV_DIVIDER_SIGN } = process.env;
  if (!ALGORITHM && !HASH_ALGORITHM && !IV_DIVIDER_SIGN) {
    return {};
  }
  // 1.x read these generic names, so an unrelated setting (a JWT algorithm
  // in ALGORITHM, say) may be present. Only a value 1.x could have used
  // successfully is taken; anything else would have failed in 1.x too.
  const settings: LegacyOptions = {};
  if (ALGORITHM && isUsableLegacyCipher(ALGORITHM)) {
    settings.algorithm = ALGORITHM;
  }
  if (HASH_ALGORITHM && isUsableHash(HASH_ALGORITHM)) {
    settings.hashAlgorithm = HASH_ALGORITHM;
  }
  if (IV_DIVIDER_SIGN) {
    settings.ivDivider = IV_DIVIDER_SIGN;
  }
  if (Object.keys(settings).length > 0) {
    warnOnce(
      WarningCodes.LEGACY_ENV,
      'mongoose-encryption-decryption: the v1 environment variables ALGORITHM, HASH_ALGORITHM ' +
        'or IV_DIVIDER_SIGN are in use. Pass the same settings as the "legacy" plugin option ' +
        'instead; the environment variables will be ignored from version 3.0.0.',
      true,
    );
  }
  return settings;
}

/** A cipher 1.x could have used: 32-byte key, 16-byte IV, not AEAD. */
function isUsableLegacyCipher(algorithm: string): boolean {
  const info = getCipherInfo(algorithm);
  return (
    info !== undefined &&
    info.keyLength === 32 &&
    info.ivLength === 16 &&
    !['gcm', 'ccm', 'ocb', 'wrap'].includes(String(info.mode))
  );
}

function isUsableHash(algorithm: string): boolean {
  try {
    createHash(algorithm);
    return true;
  } catch {
    return false;
  }
}

/**
 * Turns a key given in the options into 32 bytes, or explains what is wrong.
 */
export function parseKey(key: Buffer | string, label: string): Buffer {
  let bytes: Buffer | undefined;
  if (Buffer.isBuffer(key)) {
    bytes = key;
  } else if (typeof key === 'string') {
    if (/^[0-9a-fA-F]{64}$/.test(key)) {
      bytes = Buffer.from(key, 'hex');
    } else if (/^[A-Za-z0-9+/]{43}=?$/.test(key) || /^[A-Za-z0-9_-]{43}$/.test(key)) {
      const decoded = Buffer.from(key.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
      // Only the exact text of 32 bytes: a 43-character passphrase that
      // happens to use base64 letters must not become a weak raw key.
      const canonical = [
        decoded.toString('base64'),
        decoded.toString('base64').replace(/=$/, ''),
        decoded.toString('base64url'),
      ];
      if (canonical.includes(key)) bytes = decoded;
    }
  }
  if (!bytes || bytes.length !== KEY_LENGTH) {
    throw new EncryptionConfigError(
      `${label} must be 32 random bytes: a Buffer, 64 hex characters, or base64. ` +
        'Create one with generateKey(). To use a passphrase, pass it as "privateKey".',
    );
  }
  return bytes;
}

/**
 * Returns a new random 32-byte key as base64, ready for the `keys` or
 * `searchKey` option. Uses the operating system's CSPRNG
 * (`crypto.randomBytes`). Store it in a secret manager, never in code.
 *
 * @returns 44 characters of base64.
 * @example
 * ```ts
 * import { generateKey } from 'mongoose-encryption-decryption';
 * const key = generateKey(); // put it in FIELD_KEY, do not log it
 * ```
 * @since 2.0.0
 */
export function generateKey(): string {
  return randomBytes(KEY_LENGTH).toString('base64');
}

// scrypt is slow on purpose. A passphrase is usually shared by many schemas,
// so each derived key is computed once per process.
const derivedKeys = new Map<string, Buffer>();

function deriveKey(passphrase: string, salt: string): Buffer {
  const cacheKey = createHash('sha256').update(salt).update('\0').update(passphrase).digest('hex');
  let key = derivedKeys.get(cacheKey);
  if (!key) {
    key = scryptSync(passphrase, salt, KEY_LENGTH);
    derivedKeys.set(cacheKey, key);
  }
  return key;
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Makes objects that hold key material print without it: `util.inspect`,
 * `console.log`, loggers and `JSON.stringify` show `Name { [keys hidden] }`.
 * TypeScript `private` fields are ordinary properties at run time, so logging
 * a provider or a cipher, or spreading one into a log entry (`{ ...provider }`,
 * `Object.assign`, as winston does), would otherwise write the raw keys into
 * the logs. The fields that hold keys are kept out of the object: accessors on
 * the prototype store them in a WeakMap (the class fields are set by
 * assignment, so they go through the accessors; tested). No change to the
 * objects' types.
 *
 * @param target - The class whose instances hold keys.
 * @param name - The name to print.
 * @param fields - The fields that hold key material.
 * @internal
 */
export function hideKeys(target: { prototype: object }, name: string, fields: string[] = []): void {
  const text = `${name} { [keys hidden] }`;
  Object.defineProperty(target.prototype, Symbol.for('nodejs.util.inspect.custom'), {
    value: () => text,
  });
  Object.defineProperty(target.prototype, 'toJSON', { value: () => text });
  for (const field of fields) {
    const values = new WeakMap<object, unknown>();
    Object.defineProperty(target.prototype, field, {
      configurable: true,
      get(this: object) {
        return values.get(this);
      },
      set(this: object, value: unknown) {
        values.set(this, value);
      },
    });
  }
}

/**
 * The keys of one plugin instance: one key encrypts, every key decrypts.
 */
export class KeyRing {
  readonly primaryId: string;
  private readonly primaryKey: KeyObject;
  private readonly primaryHeader: string;
  private readonly keys = new Map<string, KeyObject>();
  // Additional authenticated data per key id and field path, built once.
  private readonly aads = new Map<string, Buffer>();
  /** The first one makes new hashes; the others only find older ones. */
  private readonly searchKeys: Buffer[] = [];
  private readonly legacy?: LegacyReader;
  /** New string values are written in the v1 format (rollback-safe mode). */
  readonly writeLegacy: boolean = false;

  constructor(options: KeyRingOptions) {
    const inputs = options.keys ?? [];
    if (!Array.isArray(inputs)) {
      throw new EncryptionConfigError('"keys" must be an array of { id, key }.');
    }
    for (const input of inputs) {
      if (!input || typeof input.id !== 'string' || !KEY_ID_PATTERN.test(input.id)) {
        throw new EncryptionConfigError(
          'Every key needs an "id" of 1 to 32 letters, digits, "_" or "-".',
        );
      }
      if (this.keys.has(input.id) || input.id === PASSPHRASE_KEY_ID) {
        throw new EncryptionConfigError(
          input.id === PASSPHRASE_KEY_ID
            ? `The key id "${PASSPHRASE_KEY_ID}" is reserved for "privateKey".`
            : `The key id "${input.id}" is used twice.`,
        );
      }
      this.keys.set(input.id, createSecretKey(parseKey(input.key, `The key "${input.id}"`)));
    }

    const passphrase = options.privateKey;
    if (passphrase !== undefined) {
      if (typeof passphrase !== 'string' || passphrase.length === 0) {
        throw new EncryptionConfigError('"privateKey" must be a non-empty string.');
      }
      this.keys.set(
        PASSPHRASE_KEY_ID,
        createSecretKey(deriveKey(passphrase, SCRYPT_SALT_ENCRYPTION)),
      );
      if (options.legacy !== false) {
        const legacy = legacySettings(options.legacy);
        const divider = legacy.ivDivider ?? '@';
        const algorithm = legacy.algorithm ?? 'aes-256-cbc';
        const hashAlgorithm = legacy.hashAlgorithm ?? 'sha256';
        if (!isUsableLegacyCipher(algorithm)) {
          throw new EncryptionConfigError(
            `"legacy.algorithm" must be a cipher with a 32-byte key and a 16-byte IV, such as aes-256-cbc.`,
          );
        }
        if (!isUsableHash(hashAlgorithm)) {
          throw new EncryptionConfigError(
            `"legacy.hashAlgorithm" is not a hash this Node.js supports.`,
          );
        }
        if (divider.length === 0 || /[0-9a-f]/.test(divider)) {
          throw new EncryptionConfigError(
            '"legacy.ivDivider" must be a non-empty text without hex digits.',
          );
        }
        // Block modes (CBC) always produce whole 16-byte blocks; stream-like
        // modes (CTR, CFB, OFB) any length. The pattern only decides whether
        // a string is treated as a v1 value; decryption still checks it.
        const block = String(getCipherInfo(algorithm)?.mode) === 'cbc';
        this.legacy = {
          // Version 1 used the first 32 hex characters of the hash, as ASCII
          // bytes, as the AES-256 key: only 128 bits of key strength. Kept
          // exactly so v1 data stays readable; see docs/SECURITY-MODEL.md.
          key: Buffer.from(
            createHash(hashAlgorithm).update(passphrase).digest('hex').substring(0, 32),
          ),
          algorithm,
          divider,
          typedValues: legacy.typedValues === true,
          pattern: new RegExp(
            `^[0-9a-f]{32}${escapeRegExp(divider)}${block ? '(?:[0-9a-f]{32})+' : '(?:[0-9a-f]{2})*'}$`,
          ),
        };
      }
    }

    if (this.keys.size === 0) {
      throw new EncryptionConfigError(
        'No encryption key. Pass "keys: [{ id, key }]" (recommended) or "privateKey".',
      );
    }

    if (options.writeFormat === 'v1') {
      if (!this.legacy) {
        throw new EncryptionConfigError(
          'writeFormat "v1" needs "privateKey" and v1 reading enabled (do not set "legacy: false").',
        );
      }
      this.writeLegacy = true;
    } else if (options.writeFormat !== undefined && options.writeFormat !== 'v2') {
      throw new EncryptionConfigError('"writeFormat" must be "v1" or "v2".');
    }

    this.primaryId = inputs.length > 0 ? inputs[0].id : PASSPHRASE_KEY_ID;
    this.primaryKey = this.keys.get(this.primaryId) as KeyObject;
    this.primaryHeader = PREFIX + this.primaryId;

    if (options.searchKey !== undefined) {
      this.searchKeys = parseSearchKeys(options.searchKey);
      // One key for two purposes would tie the search hashes to the
      // encryption: a leak of one would be a leak of both.
      for (const key of this.keys.values()) {
        const bytes = key.export();
        if (this.searchKeys.some((searchKey) => sameKey(bytes, searchKey))) {
          throw new EncryptionConfigError(
            '"searchKey" must be a different key from the encryption keys. Create one with generateKey().',
          );
        }
      }
    } else if (passphrase !== undefined) {
      this.searchKeys = [deriveKey(passphrase, SCRYPT_SALT_SEARCH)];
    }
  }

  get canSearch(): boolean {
    return this.searchKeys.length > 0;
  }

  /**
   * Whether a stored value needs no rewrite by `reencryptAll`: it is in the
   * format this ring writes, with its primary key. In v1 write mode, v1
   * values and v2 values of the primary key both count as current, so a
   * re-encryption never downgrades v2 data to the weaker v1 format.
   */
  isCurrent(value: unknown, bound = false): boolean {
    if (typeof value !== 'string') {
      return false;
    }
    const boundMatch = BOUND_PATTERN.exec(value);
    if (boundMatch !== null) {
      // A bound value is never rewritten unbound: that would lose its
      // protection. It only needs a rewrite for a new primary key.
      return boundMatch[1] === this.primaryId;
    }
    if (bound) {
      return false;
    }
    if (this.writeLegacy && this.isLegacy(value)) {
      return true;
    }
    const match = ENVELOPE_PATTERN.exec(value);
    return match !== null && match[1] === this.primaryId;
  }

  /** Whether a stored value is bound to its document (`med2d.`). */
  isBound(value: unknown): boolean {
    return typeof value === 'string' && BOUND_PATTERN.test(value);
  }

  private aad(keyId: string, path: string, binding?: Buffer): Buffer {
    if (binding !== undefined) {
      return Buffer.concat([Buffer.from(`${BOUND_PREFIX}${keyId}\n${path}\n`), binding]);
    }
    const cacheKey = `${keyId}\n${path}`;
    let aad = this.aads.get(cacheKey);
    if (!aad) {
      aad = Buffer.from(`${PREFIX}${keyId}\n${path}`);
      this.aads.set(cacheKey, aad);
    }
    return aad;
  }

  /** Whether a stored value is in the version 1 format. */
  isLegacy(value: unknown): boolean {
    return (
      typeof value === 'string' && this.legacy !== undefined && this.legacy.pattern.test(value)
    );
  }

  /**
   * Encrypts one value of the field at `path`. `null` and `undefined` are
   * returned unchanged. Every other value is encrypted, also one that looks
   * encrypted already: what arrives here is always plain.
   */
  encrypt(value: unknown, path = '', binding?: Buffer): unknown {
    if (value === null || value === undefined) {
      return value;
    }
    if (binding !== undefined) {
      return this.encryptV2(value, path, binding);
    }
    if (this.writeLegacy && typeof value === 'string') {
      return this.encryptLegacy(value, this.legacy as LegacyReader);
    }
    return this.encryptV2(value, path);
  }

  /**
   * Encrypts again a value read as `stored`, for key rotation. A value that
   * is already in the version 2 format stays in it, even when version 1 is
   * written (`writeFormat: 'v1'`): version 1.2.x cannot read it either way,
   * so writing it in the weaker format would only lose its tamper detection.
   */
  reencrypt(stored: unknown, value: unknown, path = '', binding?: Buffer): unknown {
    if (value === null || value === undefined) {
      return value;
    }
    if (binding !== undefined) {
      return this.encryptV2(value, path, binding);
    }
    if (this.isBound(stored)) {
      throw new EncryptionError(
        'A value bound to its document cannot be encrypted again without the document _id.',
      );
    }
    return typeof stored === 'string' && ENVELOPE_PATTERN.test(stored)
      ? this.encryptV2(value, path)
      : this.encrypt(value, path);
  }

  private encryptV2(value: unknown, path: string, binding?: Buffer): string {
    const plaintext = encodeValue(value);
    // GCM does not pad, so the size is known: nonce | ciphertext | tag.
    const payload = Buffer.allocUnsafe(NONCE_LENGTH + plaintext.length + TAG_LENGTH);
    writeNonce(payload);
    const cipher = createCipheriv(
      'aes-256-gcm',
      this.primaryKey,
      payload.subarray(0, NONCE_LENGTH),
    );
    cipher.setAAD(this.aad(this.primaryId, path, binding));
    cipher.update(plaintext).copy(payload, NONCE_LENGTH);
    cipher.final();
    cipher.getAuthTag().copy(payload, NONCE_LENGTH + plaintext.length);
    const header = binding !== undefined ? BOUND_PREFIX + this.primaryId : this.primaryHeader;
    return `${header}.${payload.toString('base64url')}`;
  }

  /**
   * Decrypts one value of the field at `path`. A value that this package did
   * not write is returned unchanged, unless `requireEncrypted` is set.
   * `binding` gives the encoded `_id` of the document the value was read
   * from; it is asked for only when the value is bound. With `requireBound`,
   * encrypted values that are not bound are rejected.
   */
  decrypt(
    value: unknown,
    requireEncrypted = false,
    path = '',
    binding?: () => Buffer | undefined,
    requireBound = false,
  ): unknown {
    if (typeof value !== 'string') {
      if (requireEncrypted && value !== null && value !== undefined) {
        throw new DecryptionError('Found a value that is not encrypted.');
      }
      return value;
    }
    if (value.startsWith(BOUND_PREFIX)) {
      const match = BOUND_PATTERN.exec(value);
      if (match !== null && match[2].length >= MIN_PAYLOAD_LENGTH) {
        const bytes = binding?.();
        if (bytes === undefined) {
          throw new DecryptionError(
            'A value is bound to its document (bindToDocument) and can only be read together with ' +
              'the _id of the document: keep _id in the projection or the aggregation.',
          );
        }
        return this.decryptCurrent(match[1], match[2], path, bytes);
      }
    } else if (value.startsWith(PREFIX)) {
      const match = ENVELOPE_PATTERN.exec(value);
      if (match !== null && match[2].length >= MIN_PAYLOAD_LENGTH) {
        this.checkUnbound(requireBound);
        return this.decryptCurrent(match[1], match[2], path);
      }
    } else if (this.legacy !== undefined && this.legacy.pattern.test(value)) {
      this.checkUnbound(requireBound);
      return this.decryptLegacy(value, this.legacy);
    }
    // Our prefix and one of our key ids, but no valid payload: a damaged or
    // truncated value, not plain text. Returning it as text would hide that.
    const damaged = /^med2d?\.([A-Za-z0-9_-]{1,32})\./.exec(value);
    if (damaged !== null && this.keys.has(damaged[1])) {
      throw new DecryptionError(
        `A value encrypted with the key "${damaged[1]}" is damaged (its data is cut off or not valid).`,
      );
    }
    if (requireEncrypted) {
      throw new DecryptionError('Found a value that is not encrypted.');
    }
    return value;
  }

  private checkUnbound(requireBound: boolean): void {
    if (requireBound) {
      throw new DecryptionError(
        'A value is not bound to its document, but "bindToDocument" is "require". ' +
          'Run reencryptAll() with bindToDocument: true first to bind the existing values.',
      );
    }
  }

  private decryptCurrent(keyId: string, encoded: string, path: string, binding?: Buffer): unknown {
    const key = this.keys.get(keyId);
    if (!key) {
      throw new DecryptionError(
        `A value was encrypted with the key "${keyId}", which is not in "keys".`,
      );
    }
    const payload = Buffer.from(encoded, 'base64url');
    if (payload.toString('base64url') !== encoded) {
      // Node's decoder ignores stray characters and unused bits: refuse any
      // text this package would not have written, so a changed stored value
      // never reads as the original.
      throw new DecryptionError(
        `A value with the key "${keyId}" is damaged: it is not the text this package writes.`,
      );
    }
    const nonce = payload.subarray(0, NONCE_LENGTH);
    const tag = payload.subarray(payload.length - TAG_LENGTH);
    const data = payload.subarray(NONCE_LENGTH, payload.length - TAG_LENGTH);
    let plaintext: Buffer;
    try {
      const decipher = createDecipheriv('aes-256-gcm', key, nonce);
      decipher.setAAD(this.aad(keyId, path, binding));
      decipher.setAuthTag(tag);
      plaintext = Buffer.concat([decipher.update(data), decipher.final()]);
    } catch {
      throw new DecryptionError(
        `A value could not be decrypted with the key "${keyId}": the key is wrong, or the value was changed or moved from another field` +
          (binding !== undefined ? ' or another document.' : '.'),
      );
    }
    return decodeValue(plaintext);
  }

  /**
   * Writes a string exactly as 1.2.x did, so 1.2.x can read it after a
   * rollback: hex(iv) + divider + hex(ciphertext). A fresh random 16-byte IV
   * per value (CBC needs an unpredictable IV). No integrity check: this is
   * the reason the format is only written on request or for v1-style
   * configs, with the `MED_SEC001` warning.
   */
  private encryptLegacy(value: string, legacy: LegacyReader): string {
    const iv = randomBytes(16);
    const cipher = createCipheriv(legacy.algorithm, legacy.key, iv);
    const data = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
    return iv.toString('hex') + legacy.divider + data.toString('hex');
  }

  private decryptLegacy(value: string, legacy: LegacyReader): unknown {
    const dividerAt = value.indexOf(legacy.divider);
    let text: string;
    try {
      const decipher = createDecipheriv(
        legacy.algorithm,
        legacy.key,
        Buffer.from(value.slice(0, dividerAt), 'hex'),
      );
      text = Buffer.concat([
        decipher.update(Buffer.from(value.slice(dividerAt + legacy.divider.length), 'hex')),
        decipher.final(),
      ]).toString();
    } catch {
      throw new DecryptionError(
        'A version 1 value could not be decrypted: "privateKey" is wrong or the value was changed.',
      );
    }
    // Unreleased 1.3 builds wrapped the value as {"type","value"}.
    if (legacy.typedValues && text.startsWith('{"type":"')) {
      try {
        const parsed = JSON.parse(text);
        const keys = Object.keys(parsed);
        if (keys.length === 2 && typeof parsed.type === 'string' && 'value' in parsed) {
          return reviveLegacy(parsed.type, parsed.value);
        }
      } catch {
        // Not that wrapper: the text itself is the value.
      }
    }
    return text;
  }

  /**
   * Keyed hash of a value, the same for equal values, used to find documents
   * by an encrypted field. The field path is part of the hash, so equal
   * values in different fields do not share a hash.
   */
  blindIndex(path: string, value: unknown): string {
    return this.hashes(this.searchKeys.slice(0, 1), path, value)[0];
  }

  /**
   * The hashes a stored value can have: one per search key, that of new
   * values first. More than one only while the search key is being changed.
   */
  blindIndexes(path: string, value: unknown): string[] {
    return this.hashes(this.searchKeys, path, value);
  }

  /**
   * The hashes of the start or end of a text (`part` is e.g. `suffix:4`), one
   * per search key. The hash of a whole value continues with a type byte,
   * never 0, so a part and a whole value cannot have the same hash input.
   */
  partIndexes(path: string, part: string, text: string): string[] {
    return this.searchKeys.map((key) =>
      createHmac('sha256', key).update(`${path}\0\0${part}\0${text}`).digest('base64url'),
    );
  }

  private hashes(searchKeys: Buffer[], path: string, value: unknown): string[] {
    if (searchKeys.length === 0) {
      throw new EncryptionConfigError('Searchable fields need "searchKey" (or "privateKey").');
    }
    const encoded = encodeValue(canonicalBinary(value));
    return searchKeys.map((key) =>
      createHmac('sha256', key).update(path).update('\0').update(encoded).digest('base64url'),
    );
  }
}

/** What the text of a stored value tells without decrypting it. */
export interface ValueForm {
  /** Id of the key, for values in the version 2 format. */
  keyId?: string;
  /** Bound to its document (`bindToDocument`). */
  bound?: boolean;
  /** In the version 1 format. */
  v1?: boolean;
}

/** The form of a version 2 value, or `undefined` for anything else. */
export function valueForm(value: unknown): ValueForm | undefined {
  if (typeof value !== 'string') {
    return undefined;
  }
  const bound = BOUND_PATTERN.exec(value);
  const match = bound ?? ENVELOPE_PATTERN.exec(value);
  return match ? { keyId: match[1], bound: bound !== null } : undefined;
}

function sameKey(a: Buffer, b: Buffer): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}

/**
 * The search keys as bytes, that of new hashes first. They are copies: the
 * caller may wipe or reuse its buffer after setup, which would otherwise
 * change every search hash written afterwards.
 */
export function parseSearchKeys(input: SearchKeyInput): Buffer[] {
  if (!Array.isArray(input)) {
    return [Buffer.from(parseKey(input, '"searchKey"'))];
  }
  if (input.length === 0) {
    throw new EncryptionConfigError('"searchKey" must not be an empty list.');
  }
  const keys = input.map((key, index) => Buffer.from(parseKey(key, `"searchKey[${index}]"`)));
  if (keys.some((key, index) => keys.slice(0, index).some((other) => sameKey(key, other)))) {
    throw new EncryptionConfigError('"searchKey" lists the same key twice.');
  }
  return keys;
}

function reviveLegacy(type: string, value: unknown): unknown {
  switch (type) {
    case 'date':
      return new Date(value as string);
    case 'number':
      return Number(value);
    case 'boolean':
      return value === 'true';
    case 'object':
      try {
        return JSON.parse(value as string);
      } catch {
        return value;
      }
    default:
      return value;
  }
}

function tagged(type: number, body: Buffer | string): Buffer {
  const bytes = typeof body === 'string' ? Buffer.from(body, 'utf8') : body;
  const out = Buffer.allocUnsafe(bytes.length + 1);
  out[0] = type;
  bytes.copy(out, 1);
  return out;
}

/** One type byte and the value, so the type comes back on decryption. */
export function encodeValue(value: unknown): Buffer {
  switch (typeof value) {
    case 'string':
      return tagged(TYPE_STRING, value);
    case 'number':
      // String(-0) is "0"; keep the sign so -0 round-trips (found by the
      // property tests). Older values written as "0" still read as 0.
      return tagged(TYPE_NUMBER, Object.is(value, -0) ? '-0' : String(value));
    case 'boolean':
      return tagged(TYPE_BOOLEAN, value ? '1' : '0');
    case 'bigint':
      return tagged(TYPE_BIGINT, value.toString());
    case 'object': {
      if (value instanceof Date) {
        return tagged(TYPE_DATE, String(value.getTime()));
      }
      if (Buffer.isBuffer(value)) {
        return tagged(TYPE_BUFFER, value);
      }
      if (value instanceof Uint8Array) {
        return tagged(TYPE_BUFFER, Buffer.from(value));
      }
      assertStorable(value);
      const codecs = bsonCodecs();
      if (codecs.length > 0) {
        // A BSON library refuses types of another major version: the next
        // one (another copy of Mongoose) may be the right one.
        for (const codec of codecs) {
          try {
            return tagged(TYPE_BSON, Buffer.from(codec.serialize({ v: value })));
          } catch {
            // Try the next library.
          }
        }
        throw new EncryptionError(
          // The BSON error is not included: it can quote object keys, which
          // may be data (emails or ids used as keys of a Mixed value).
          'A value could not be encrypted because it cannot be stored as BSON (for example a key ' +
            'with a NUL character, an object that contains itself, or types from another copy of ' +
            'Mongoose than the one the model uses).',
        );
      }
      let json: string | undefined;
      try {
        json = JSON.stringify(value);
      } catch {
        throw new EncryptionError(
          'A value could not be encrypted because it cannot be written as JSON (for example an ' +
            'object that contains itself).',
        );
      }
      if (json === undefined) {
        throw new EncryptionError(
          'A value could not be encrypted because it cannot be written as JSON.',
        );
      }
      return tagged(TYPE_JSON, json);
    }
    default:
      throw new EncryptionError(`A value of type "${typeof value}" cannot be encrypted.`);
  }
}

function decodeValue(plaintext: Buffer): unknown {
  if (plaintext.length === 0) {
    throw new DecryptionError('A decrypted value is empty.');
  }
  const body = plaintext.subarray(1);
  switch (plaintext[0]) {
    case TYPE_STRING:
      return body.toString('utf8');
    case TYPE_NUMBER:
      return Number(body.toString('utf8'));
    case TYPE_BOOLEAN:
      return body[0] === 0x31;
    case TYPE_DATE:
      return new Date(Number(body.toString('utf8')));
    case TYPE_JSON:
      return JSON.parse(body.toString('utf8'));
    case TYPE_BSON: {
      const codec = bson();
      if (!codec) {
        throw new DecryptionError('A value was stored as BSON, but Mongoose is not available.');
      }
      // Binary values keep their subtype (a UUID stays a UUID), as they do
      // when MongoDB returns them.
      return codec.deserialize(body).v;
    }
    case TYPE_BUFFER:
      return Buffer.from(body);
    case TYPE_BIGINT:
      return BigInt(body.toString('utf8'));
    default:
      throw new DecryptionError('A decrypted value has an unknown type.');
  }
}

/**
 * The bytes that bind a value to its document: the `_id` exactly as stored,
 * with its BSON type, so an ObjectId and a string with the same characters,
 * or a number and its text, bind differently. Binary data keeps its subtype
 * (a Buffer is subtype 0), so a UUID does not bind like the same bytes of
 * another subtype.
 */
export function documentBinding(id: unknown): Buffer {
  if (id === null || id === undefined) {
    throw new EncryptionError('A document without _id cannot have values bound to it.');
  }
  const binary = id as any;
  if (Buffer.isBuffer(binary) || binary instanceof Uint8Array) {
    // A Mongoose buffer carries the subtype the driver stores it with
    // (`_subtype`, e.g. 4 for a UUID cast in a filter); a plain Buffer is 0.
    const subtype = typeof (id as any)._subtype === 'number' ? (id as any)._subtype : 0;
    return Buffer.concat([Buffer.from([TYPE_BINARY_ID, subtype]), Buffer.from(binary)]);
  }
  if (binary !== null && typeof binary === 'object' && binary._bsontype === 'Binary') {
    const bytes = binary.buffer.subarray(0, binary.position ?? binary.buffer.length);
    return Buffer.concat([Buffer.from([TYPE_BINARY_ID, binary.sub_type ?? 0]), Buffer.from(bytes)]);
  }
  return encodeValue(id);
}

/**
 * The bindings a numeric `_id` can have had when it was written: MongoDB
 * returns a 64-bit integer or a double as a plain number (or as a Long, when
 * it is too large), while {@link documentBinding} keeps the type. Empty for
 * any other `_id`: text and numbers never stand for each other.
 */
export function numericBindings(id: unknown): Buffer[] {
  const type = (id as any)?._bsontype;
  const number =
    typeof id === 'number' || typeof id === 'bigint'
      ? id
      : type === 'Long'
        ? BigInt(String(id))
        : type === 'Double' || type === 'Int32'
          ? Number(id)
          : undefined;
  if (number === undefined) {
    return [];
  }
  // { v: <number> } in BSON, as encodeValue() writes a Double or a Long.
  const wrapped = (bsonType: number, write: (into: Buffer) => void): Buffer => {
    const bytes = Buffer.from([16, 0, 0, 0, bsonType, 0x76, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    write(bytes);
    return tagged(TYPE_BSON, bytes);
  };
  const out: Buffer[] = [];
  const double = Number(number);
  // Only where the types hold the same number: a double cannot hold every
  // 64-bit integer, and a rounded one can be the _id of another document.
  if (typeof number === 'number' || (Number.isFinite(double) && BigInt(double) === number)) {
    out.push(
      encodeValue(double),
      wrapped(0x01, (into) => into.writeDoubleLE(double, 7)),
    );
  }
  // The driver returns 64-bit integers up to 2^53 (included) as numbers.
  if (typeof number === 'bigint' || (Number.isInteger(number) && Math.abs(number) <= 2 ** 53)) {
    const integer = BigInt(number);
    if (BigInt.asIntN(64, integer) === integer) {
      out.push(
        encodeValue(integer),
        wrapped(0x12, (into) => into.writeBigInt64LE(integer, 7)),
      );
    }
  }
  return out;
}

/**
 * Binary data reaches the plugin as a Buffer or as a BSON Binary (a UUID,
 * for one), depending on where it comes from: the bytes are what counts.
 */
function canonicalBinary(value: unknown): unknown {
  const binary = value as any;
  return binary !== null && typeof binary === 'object' && binary._bsontype === 'Binary'
    ? Buffer.from(binary.buffer.subarray(0, binary.position ?? binary.buffer.length))
    : value;
}

/**
 * Refuses values inside an object that BSON (and JSON) would silently change
 * or drop: a `Set` (stored as `{}`), an invalid `Date` (read back as 1970),
 * functions and symbols (left out). Encrypted data must come back as it went
 * in, so these fail with `EncryptionError` instead. (A `Map` comes back as a
 * plain object, as it does from MongoDB without encryption; it is allowed.)
 */
function assertStorable(value: unknown, seen = new Set<object>()): void {
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'function' || typeof value === 'symbol') {
      throw new EncryptionError(
        `A value could not be encrypted: it contains a ${typeof value}, which cannot be stored.`,
      );
    }
    return;
  }
  if (seen.has(value)) {
    return; // a cycle; BSON reports it
  }
  seen.add(value);
  if (value instanceof Date) {
    if (Number.isNaN(value.getTime())) {
      throw new EncryptionError('A value could not be encrypted: it contains an invalid Date.');
    }
    return;
  }
  if (value instanceof Set || value instanceof WeakSet || value instanceof WeakMap) {
    throw new EncryptionError(
      `A value could not be encrypted: it contains a ${value.constructor.name}, which BSON cannot store. ` +
        'Use an array.',
    );
  }
  if ((value as any)._bsontype !== undefined || ArrayBuffer.isView(value)) {
    return;
  }
  const items = value instanceof Map ? [...value.values()] : Object.values(value);
  for (const item of items) {
    assertStorable(item, seen);
  }
}

hideKeys(KeyRing, 'KeyRing', ['primaryKey', 'keys', 'searchKeys', 'legacy']);
