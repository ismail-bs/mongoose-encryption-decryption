/**
 * The Mongoose plugin: options, registration, statics and hooks.
 *
 * Responsibility: validate the options once at `schema.plugin()` time,
 * compile the field paths, and put an encrypting proxy in front of the
 * model's MongoDB collection, so values are encrypted where Mongoose hands
 * data to the driver and decrypted where results come back.
 * Depends on: `crypto.ts` (KeyRing), `engine.ts` (document/query rewriting),
 * `paths.ts` (path compiler), `errors.ts`, `warnings.ts`.
 * Used by: `index.ts` (public entry point).
 *
 * Why the driver boundary and not document hooks (what 1.x did): hooks see
 * different objects per operation (documents, queries, aggregates, raw
 * results) and differ between Mongoose versions. 1.x missed updateMany,
 * bulkWrite and lean paths and could leave plaintext in the database when a
 * hook threw. At the driver boundary every write and read passes one place,
 * after Mongoose has cast, validated and run user hooks on plain values.
 * See docs/ARCHITECTURE.md (ADR 0002).
 */
import { AsyncResource } from 'async_hooks';
import type { Model } from 'mongoose';
import {
  KeyInput,
  KeyRing,
  LegacyOptions,
  registerBson,
  SearchKeyInput,
  WriteFormat,
} from './crypto';
import {
  DecryptAllEvent,
  DecryptEvent,
  DiagnosticChannels,
  listening,
  publish,
  publishDecryptError,
  ReencryptEvent,
} from './diagnostics';
import {
  addKeyCheck,
  addTenantKeyCheck,
  currentKeys,
  isKeyProvider,
  isTenantKeyProvider,
  KeyProvider,
  TenantId,
  TenantKeyProvider,
  tenantMaterial,
  TenantMaterial,
  tenantText,
} from './keys';
import {
  BindingMode,
  Engine,
  SearchEquality,
  StoredChange,
  TenantSource,
  tenantInFilter,
} from './engine';
import {
  EncryptionConfigError,
  EncryptionError,
  KeysUnavailableError,
  UnsupportedOperationError,
} from './errors';
import {
  allFieldsExcept,
  compilePaths,
  isDocument,
  isPlainObject,
  isPositional,
  fromMap,
  isRecord,
  isUnknownPathError,
  plainUpdate,
  raw,
  readableUnder,
  relate,
  removeIndex,
  SearchableOptions,
} from './paths';
import { Content, PipelineOutput } from './pipeline';
import { warnOnce, WarningCodes } from './warnings';

/**
 * Options of {@link mongooseEncryptionDecryption}.
 *
 * Every 1.2.x configuration (`encodedFields` + `privateKey`) is still valid
 * and behaves compatibly; see docs/MIGRATION.md.
 *
 * @since 1.0.0 (`encodedFields`, `privateKey`); 2.0.0 (all others)
 */
export interface EncryptionOptions {
  /**
   * Paths of the fields to encrypt, e.g.
   * `['email', 'address.street', 'contacts.phone']`. Paths are checked against the schema once, when the
   * plugin is added: later changes to the schema are not picked up.
   *
   * @since 2.0.0
   */
  fields?: string[];
  /**
   * The 1.x name of `fields`. Kept as a permanent alias. With this name, the
   * 1.x leniency also applies: an empty list or a path that the (strict)
   * schema does not declare is ignored with a `MED_CFG001` warning instead of
   * an error, and duplicates are dropped.
   *
   * @since 1.0.0
   */
  encodedFields?: string[];
  /**
   * Encrypt every field of the schema except these, instead of listing the
   * fields to encrypt. Fail-safe: a field added to the schema later is
   * encrypted unless it is added here. `_id` (at every level), the version
   * key, the discriminator key and the timestamps (`createdAt`, `updatedAt`)
   * are never encrypted; use `fields` to encrypt timestamps. Everything below a
   * listed path stays readable too, e.g. `'address'` keeps `address.city`.
   *
   * Keep readable the fields you filter, sort, index or populate by: those
   * operations cannot work on encrypted values (they fail with
   * `ERR_MED_UNSUPPORTED` or `ERR_MED_CONFIG`, never silently). The schema
   * must be strict, and every listed path must be a field of the schema.
   * Use either this, `fields` or `encodedFields`.
   *
   * @example
   * ```ts
   * schema.plugin(mongooseEncryptionDecryption, {
   *   encryptAllExcept: ['name', 'status'], // timestamps stay readable anyway
   *   keys: [{ id: 'k1', key: process.env.FIELD_KEY! }],
   * });
   * ```
   * @since 2.0.0
   */
  encryptAllExcept?: string[];
  /**
   * Encryption keys. The first one encrypts; all of them decrypt. To rotate,
   * put a new key first and keep the old ones until `reencryptAll()` has run.
   * With `keys`, new values are always written in the v2 format.
   *
   * @since 2.0.0
   */
  keys?: KeyInput[];
  /**
   * Keys loaded at run time instead of `keys`: from a KMS, a vault or a
   * secrets manager, optionally refreshed without a restart. Made with
   * {@link createKeyProvider}. Until the first load succeeds, encrypted
   * fields cannot be read or written (`ERR_MED_KEYS`).
   *
   * @since 2.0.0
   */
  keyProvider?: KeyProvider;
  /**
   * Passphrase, as in 1.x. It reads 1.x data and, when `keys` is not given,
   * also encrypts. Prefer `keys` (32 random bytes) for new projects: a
   * passphrase is only as strong as its entropy.
   *
   * @since 1.0.0
   */
  privateKey?: string;
  /**
   * Format of newly written values. Default: `'v1'` for a 1.x-style config
   * (`encodedFields` + `privateKey`, no `keys`), so you can roll back to
   * 1.2.x; `'v2'` otherwise.
   *
   * Set `'v2'` to get authenticated encryption for a `privateKey` config.
   * This is one-way: 1.2.x cannot read v2 values. Existing v1 values stay
   * readable either way; `reencryptAll()` upgrades them.
   *
   * @defaultValue `'v1'` for `encodedFields` + `privateKey` without `keys`, else `'v2'`
   * @since 2.0.0
   */
  writeFormat?: WriteFormat;
  /**
   * Fields that can be queried for equality. A keyed hash (HMAC-SHA-256) of
   * the value is stored next to the field and used by queries. It reveals
   * which documents share a value: only use it where that is acceptable.
   * See docs/QUERYING.md.
   *
   * @since 2.0.0
   */
  searchable?: string[] | Record<string, SearchableOptions | true>;
  /**
   * Key of the hashes of searchable fields: 32 random bytes, separate from
   * the encryption keys. Required with `keys` when `searchable` is used;
   * derived from `privateKey` otherwise.
   *
   * To change it without missing results, pass a list (since 2.1.0): the
   * first key makes new hashes, and queries find the hashes of all of them.
   * Remove the old key once `reencryptAll()` has rebuilt every hash. See
   * docs/QUERYING.md.
   *
   * @since 2.0.0
   */
  searchKey?: SearchKeyInput;
  /**
   * Reject stored values that are not encrypted (throw `DecryptionError`)
   * instead of returning them. Turn it on once all existing data is
   * encrypted, so a value written around the plugin is noticed.
   *
   * @defaultValue `false`
   * @since 2.0.0
   */
  requireEncrypted?: boolean;
  /**
   * Bind every encrypted value to the `_id` of its document, so a value
   * copied into another document (by someone who can write to the database
   * but does not have the key) fails to decrypt instead of showing one
   * record's data on another.
   *
   * - `true`: new values are bound; values written before stay readable, so
   *   this can be turned on for existing data. `reencryptAll()` binds them.
   * - `'require'`: also reject encrypted values that are not bound. Use it
   *   once `reencryptAll()` has run with `true`.
   *
   * A bound field can only be written where the `_id` is known: creating
   * and saving documents, `insertMany`, `bulkWrite` inserts, and updates or
   * replaces whose filter is `{ _id: value }`. `updateMany` with another
   * filter, and upserts without `_id`, fail with `ERR_MED_UNSUPPORTED`.
   * Reads need `_id`: a projection without it gets it added and removed
   * again; `distinct` on a bound field and aggregations that drop `_id` fail.
   * Needs the v2 format (not `writeFormat: 'v1'`).
   *
   * @defaultValue `false`
   * @since 2.0.0
   */
  bindToDocument?: boolean | 'require';
  /**
   * How 1.x values were written, or `false` to stop reading them. Only needed
   * if 1.x ran with non-default `ALGORITHM`, `HASH_ALGORITHM` or
   * `IV_DIVIDER_SIGN` environment variables.
   *
   * @since 2.0.0
   */
  legacy?: LegacyOptions | false;
  /**
   * Keys per tenant (customer) instead of `keys`: each document's encrypted
   * values use the keys of the tenant its `field` names, loaded by
   * `provider` ({@link createTenantKeyProvider}). Deleting a tenant's keys
   * in your KMS then makes all of that tenant's encrypted data unreadable,
   * backups included (crypto-shredding), while other tenants are unaffected.
   *
   * - `field`: a top-level field of the schema that is not encrypted
   *   (String, Number or ObjectId), for example `tenantId`. It cannot be
   *   changed by an update (replace the document to move it to another
   *   tenant), and it is always returned by queries, even when a projection
   *   leaves it out, because reading needs it. The plugin adds it to the
   *   schema's `shardKey` option, so `save()` names the tenant.
   * - Updates and queries on searchable fields need the tenant as an
   *   equality in the filter (`{ tenantId: 'acme', ... }`).
   * - Keys are loaded by the plugin's hooks for the tenant a document or a
   *   query filter names. For populate, `bulkWrite`, `insertMany` and reads
   *   across tenants, call `await provider.ready(tenantId)` first, otherwise
   *   these fail with `ERR_MED_KEYS`.
   *
   * Cannot be combined with `keys`, `keyProvider` or `privateKey`; writes the
   * v2 format only.
   *
   * @example
   * ```ts
   * schema.plugin(mongooseEncryptionDecryption, {
   *   fields: ['email'],
   *   tenantKeys: { field: 'tenantId', provider: tenantKeys },
   * });
   * ```
   * @since 2.0.0
   */
  tenantKeys?: TenantKeysOption;
}

/**
 * The `tenantKeys` option of the plugin.
 *
 * @since 2.0.0
 */
export interface TenantKeysOption {
  /** Top-level field that holds the tenant id of each document. */
  field: string;
  /** Loads each tenant's keys; made by {@link createTenantKeyProvider}. */
  provider: TenantKeyProvider;
}

/**
 * Options of `Model.reencryptAll()`.
 *
 * @since 2.0.0
 */
export interface ReencryptOptions {
  /**
   * Only look at documents matching this MongoDB filter. It is sent to
   * MongoDB as given: not cast by the schema and not rewritten for
   * searchable fields (filter on readable fields or `_id`). To resume a run,
   * pass `{ _id: { $gt: lastId } }` with the `lastId` of the previous result.
   */
  filter?: Record<string, unknown>;
  /** Documents fetched and written per round trip: a positive integer. Default: 500. */
  batchSize?: number;
  /** Count what would change without writing. */
  dryRun?: boolean;
  /**
   * Go on when a document cannot be read (tampered, or written with a key
   * that is no longer in the key ring): count it in `failed`, list its `_id`
   * in `failedIds`, and continue with the others. Default: `false`, the run
   * stops with the error, so a key rotation never silently leaves documents
   * behind.
   */
  continueOnError?: boolean;
}

/**
 * Options of `Model.decryptAll()`.
 *
 * @since 2.1.0
 */
export interface DecryptAllOptions extends ReencryptOptions {
  /**
   * Must be `true`: the run writes readable values to the database, where
   * backups and the oplog keep them too. Not needed with `dryRun`.
   */
  confirmPlaintext?: boolean;
  /** Decrypt only these encrypted fields. Default: all of them. */
  fields?: string[];
}

/**
 * Result of `Model.reencryptAll()` and `Model.decryptAll()`.
 *
 * @since 2.0.0
 */
export interface ReencryptResult {
  /** Documents read. */
  scanned: number;
  /** Documents rewritten (or that would be, with `dryRun`). */
  updated: number;
  /** Documents that changed while they were being rewritten; run again. */
  skipped: number;
  /**
   * `_id` of the last document read (documents are read in `_id` order), or
   * `undefined` if none: resume with `filter: { _id: { $gt: lastId } }`.
   */
  lastId?: unknown;
  /** Documents that could not be read, with `continueOnError` (else the run throws). */
  failed: number;
  /** `_id`s of the first 100 documents counted in `failed`. */
  failedIds: unknown[];
}

/**
 * Options of `Model.encryptionStatus()`.
 *
 * @since 2.1.0
 */
export type EncryptionStatusOptions = Pick<ReencryptOptions, 'filter' | 'batchSize'>;

/**
 * How the stored values of one encrypted field are written.
 *
 * @since 2.1.0
 */
export interface FieldStatus {
  /** Values that are not encrypted (`null` and missing values do not count). */
  plain: number;
  /** Values in the 1.x format. Only told apart when `privateKey` is set; else `plain`. */
  v1: number;
  /** Values in the v2 format, per key id: `{ k2: 1200, k1: 3 }`. */
  keys: Record<string, number>;
  /** How many of the v2 values are bound to their document (`bindToDocument`). */
  bound: number;
}

/**
 * Result of `Model.encryptionStatus()`.
 *
 * @since 2.1.0
 */
export interface EncryptionStatus {
  /** Documents read. */
  scanned: number;
  /** One entry per encrypted field, by its path. */
  fields: Record<string, FieldStatus>;
}

/**
 * Statics that the plugin adds to the model. Type your model with them:
 * `model<IUser, Model<IUser> & EncryptionStatics>('User', schema)`.
 *
 * @since 2.0.0
 */
export interface EncryptionStatics {
  /**
   * Returns a copy of plain data as it would be stored: the schema setters
   * are applied to the encrypted fields, the fields are encrypted and the
   * search hashes are added.
   */
  encryptFields<T>(data: T): T;
  /** Decrypts the fields of stored data, where it is. */
  decryptFields<T>(data: T): T;
  /**
   * The stored hash of a value of a searchable field, for custom queries.
   * With `tenantKeys`, pass the tenant id: each tenant has its own hashes.
   */
  blindIndex(path: string, value: unknown, tenantId?: TenantId): string;
  /**
   * Every hash a stored value can have, that of new values first. Use it
   * (with `$in`) instead of `blindIndex` in custom queries while `searchKey`
   * is a list; with one search key it has one element.
   *
   * @since 2.1.0
   */
  blindIndexes(path: string, value: unknown, tenantId?: TenantId): string[];
  /**
   * Rewrites stored documents so that every field is encrypted with the
   * current key: plain values, version 1 values and values of older keys.
   */
  reencryptAll(options?: ReencryptOptions): Promise<ReencryptResult>;
  /**
   * Turns stored values back into plain ones and removes their search
   * hashes, for all encrypted fields or for `fields`: to stop encrypting a
   * field, or to stop using the plugin. Stop writes first (the plugin
   * encrypts what it writes), run it until `updated` and `skipped` are 0,
   * then deploy the schema without the encryption.
   *
   * @throws {@link EncryptionConfigError} (`ERR_MED_CONFIG`) without
   *   `confirmPlaintext: true`, for a field that is not encrypted, or with
   *   `requireEncrypted` (it would refuse to read the result).
   * @throws {@link DecryptionError} (`ERR_MED_DECRYPT`) for a value that
   *   cannot be read, unless `continueOnError` is set.
   * @example
   * ```ts
   * await User.decryptAll({ dryRun: true }); // counts, writes nothing
   * await User.decryptAll({ confirmPlaintext: true, fields: ['phone'] });
   * ```
   * @since 2.1.0
   */
  decryptAll(options: DecryptAllOptions): Promise<ReencryptResult>;
  /**
   * Counts how the stored values are written, per field: plain, in the 1.x
   * format, or encrypted with which key. Use it to see that no value needs a
   * key any more before you delete that key, or that nothing is readable. It
   * only reads, and decrypts nothing: it does not check that the values can
   * be decrypted, nor the search hashes (`reencryptAll({ dryRun: true })`
   * does both).
   *
   * @example
   * ```ts
   * const { fields } = await User.encryptionStatus();
   * console.log(fields.email); // { plain: 0, v1: 0, keys: { k2: 1200, k1: 3 }, bound: 0 }
   * ```
   * @since 2.1.0
   */
  encryptionStatus(options?: EncryptionStatusOptions): Promise<EncryptionStatus>;
  /**
   * Mongoose's `Model.watch()` with `decrypt: true`: the documents and
   * changed fields of the events are decrypted. Without it, events stay as
   * stored, since they are often copied to other systems. Not with
   * `tenantKeys`. An event that cannot be decrypted is an `error` event, or
   * rejects `next()`.
   *
   * @example
   * ```ts
   * const stream = User.watch([], { fullDocument: 'updateLookup', decrypt: true });
   * stream.on('change', (change) => console.log(change.operationType));
   * ```
   * @since 2.1.0
   */
  watch(
    pipeline: Record<string, unknown>[] | undefined,
    options: { decrypt: boolean; [option: string]: unknown },
  ): ReturnType<Model<any>['watch']>;
}

/** One use of the plugin on a schema. */
interface Instance {
  engine: Engine;
  /** The `encryptAllExcept` list, when the fields were derived from the schema. */
  except?: string[];
  /** With `encryptAllExcept`: whether a path is listed as readable. */
  readable?: (path: string) => boolean;
}

/** What {@link checkDeclared} needs of a plugin use (also used by the cipher). */
export interface DeclaredCheck {
  engine: Engine;
  readable?: (path: string) => boolean;
}

function undeclared(path: string): UnsupportedOperationError {
  return new UnsupportedOperationError(
    `"${path}" is not a field of the schema. With "encryptAllExcept", a field the schema does not ` +
      'declare cannot be written (for example with { strict: false } or through Model.collection), ' +
      'because it would be stored readable. Declare the field, or list it in "encryptAllExcept".',
  );
}

/** How the uses of the plugin on a model see a path. */
function classify(
  uses: DeclaredCheck[],
  path: string,
): 'encrypted' | 'readable' | 'ancestor' | 'unknown' {
  let ancestor = false;
  for (const use of uses) {
    const relation = relate(use.engine.paths.root, path);
    if (relation.kind === 'leaf' || relation.kind === 'inside') {
      return 'encrypted';
    }
    ancestor ||= relation.kind === 'ancestor';
  }
  if (uses.some((use) => use.readable?.(path))) {
    return 'readable';
  }
  const clean = path
    .split('.')
    .filter((segment) => !/^(?:\d+|\$|\$\[.*\])$/.test(segment))
    .join('.');
  if (
    uses.some((use) => use.engine.paths.leaves.some((leaf) => leaf.searchable?.indexPath === clean))
  ) {
    return 'readable';
  }
  return ancestor ? 'ancestor' : 'unknown';
}

/**
 * With `encryptAllExcept`, every field written must be encrypted or listed
 * as readable. Mongoose drops undeclared fields of a strict schema, but not
 * with `{ strict: false }`, through `Model.collection` or in the field
 * cipher; such a field would be stored readable, so it is refused.
 */
export function checkDeclared(uses: DeclaredCheck[], value: any, prefix = ''): void {
  if (!uses.some((use) => use.readable)) {
    return;
  }
  const data = fromMap(
    value !== null &&
      typeof value === 'object' &&
      isDocument(value) &&
      typeof value.toBSON === 'function'
      ? value.toBSON()
      : raw(value),
  );
  if (Array.isArray(data)) {
    for (const item of data) {
      checkDeclared(uses, item, prefix);
    }
    return;
  }
  if (!isRecord(data)) {
    return;
  }
  for (const key of Object.keys(data)) {
    const item = data[key];
    if (item === undefined) {
      continue;
    }
    const path = prefix + key;
    const kind = classify(uses, path);
    if (kind === 'unknown') {
      throw undeclared(path);
    }
    if (kind === 'ancestor') {
      checkDeclared(uses, item, `${path}.`);
    }
  }
}

const VALUE_OPERATORS = new Set([
  '$set',
  '$setOnInsert',
  '$push',
  '$addToSet',
  '$inc',
  '$mul',
  '$min',
  '$max',
  '$currentDate',
  '$bit',
]);

/** {@link checkDeclared} for an update: operators, or a pipeline. */
function checkDeclaredUpdate(uses: DeclaredCheck[], update: any): void {
  if (!uses.some((use) => use.readable)) {
    return;
  }
  const entry = (path: string, value: any): void => {
    const kind = classify(uses, path);
    if (kind === 'unknown') {
      throw undeclared(path);
    }
    if (kind === 'ancestor') {
      value = fromMap(value);
      const each = isRecord(value) && Array.isArray(value.$each) ? value.$each : [value];
      for (const item of each) {
        checkDeclared(uses, item, `${path}.`);
      }
    }
  };
  if (Array.isArray(update)) {
    for (const stage of update) {
      if (!isRecord(stage)) {
        continue;
      }
      for (const [operator, argument] of Object.entries(stage)) {
        if (operator === '$set' || operator === '$addFields') {
          for (const [path, value] of Object.entries(isRecord(argument) ? argument : {})) {
            entry(path, value);
          }
        } else if (['$project', '$replaceRoot', '$replaceWith'].includes(operator)) {
          throw new UnsupportedOperationError(
            `With "encryptAllExcept", an update pipeline cannot use ${operator}: the fields it ` +
              'writes cannot be checked. Use $set or $unset stages.',
          );
        }
      }
    }
    return;
  }
  const data = raw(update);
  if (!isRecord(data)) {
    return;
  }
  for (const [operator, argument] of Object.entries(data)) {
    if (!operator.startsWith('$')) {
      entry(operator, argument);
    } else if (VALUE_OPERATORS.has(operator) && isRecord(argument)) {
      for (const [path, value] of Object.entries(argument)) {
        entry(path, value);
      }
    } else if (operator === '$rename' && isRecord(argument)) {
      for (const to of Object.values(argument)) {
        if (typeof to === 'string') {
          entry(to, undefined);
        }
      }
    }
  }
}

/**
 * Marks a hook as one of Mongoose's own, so `{ middleware: false }` (Mongoose
 * 9), which skips the hooks of applications, does not skip the check that the
 * collection encrypts. In a Mongoose without this mark, it is an ordinary hook.
 */
function alwaysRun<F extends (...args: any[]) => void>(hook: F): F {
  return Object.assign(hook, { [Symbol.for('mongoose:built-in-middleware')]: true });
}

const QUERY_ONLY = { query: true, document: false } as const;
const QUERY_HOOKS = [
  'find',
  'findOne',
  'count',
  'countDocuments',
  'estimatedDocumentCount',
  'distinct',
  'deleteOne',
  'deleteMany',
  'findOneAndDelete',
  'findOneAndRemove',
  'findOneAndUpdate',
  'findOneAndReplace',
  'updateOne',
  'updateMany',
  'replaceOne',
];

// A schema can be cloned, added to another schema, or merged into the schema
// of a discriminator. Statics survive all of that, so every use of the
// plugin is recorded as a static: that is how the fields of the schema that
// a model really has are found.
const REGISTRY_PREFIX = '$__encryptionInstance';
const HOOKS_FLAG = '$__encryptionHooks';
const TENANT_HOOKS_FLAG = '$__encryptionTenantHooks';
let sequence = 0;
const registryCache = new WeakMap<object, Instance[]>();
/** The collections this plugin has put in front of the real ones. */
const proxied = new WeakMap<object, object>();

/**
 * An encrypting collection answers this property with itself. Another plugin
 * can put its own proxy in front of ours; the question passes through it, so
 * values are not encrypted a second time.
 */
const ENCRYPTING = Symbol('mongoose-encryption-decryption#collection');

/** The encrypting collection that `value` is, or leads to; else `undefined`. */
function encryptingCollection(value: any): object | undefined {
  if (value === null || typeof value !== 'object') {
    return undefined;
  }
  if (proxied.has(value)) {
    return value;
  }
  try {
    // Checked, because a proxy can answer every name with something.
    const found = value[ENCRYPTING];
    return found !== null && typeof found === 'object' && proxied.has(found) ? found : undefined;
  } catch {
    return undefined; // it refuses names it does not know: not known to encrypt
  }
}

function instancesOf(schema: any): Instance[] {
  if (!schema?.statics) {
    return [];
  }
  let list = registryCache.get(schema);
  if (!list) {
    list = Object.keys(schema.statics)
      .filter((key) => key.startsWith(REGISTRY_PREFIX))
      .sort()
      .map((key) => schema.statics[key]() as Instance);
    registryCache.set(schema, list);
  }
  return list;
}

/** The discriminator model that the data names, or `undefined`. */
function namedDiscriminator(model: any, sources: any[]): any {
  const key = model?.schema?.options?.discriminatorKey;
  const discriminators = model?.discriminators;
  if (!key || !discriminators) {
    return undefined;
  }
  for (const source of sources) {
    const data = raw(source);
    if (!isRecord(data)) {
      continue;
    }
    const kind = data[key] ?? (isRecord(data.$set) ? data.$set[key] : undefined);
    if (typeof kind !== 'string') {
      continue;
    }
    const found =
      discriminators[kind] ??
      Object.values(discriminators).find(
        (candidate: any) => candidate?.schema?.discriminatorMapping?.value === kind,
      );
    if (found) {
      return found;
    }
  }
  return undefined;
}

/**
 * The uses of the plugin that apply to data going through a model. A base
 * model also handles the documents of its discriminators: those of the one
 * that the data names, or of all of them when it names none.
 */
function instancesFor(model: any, ...sources: any[]): Instance[] {
  const own = instancesOf(model.schema);
  const discriminators = model.discriminators;
  if (!discriminators || Object.keys(discriminators).length === 0) {
    return own;
  }
  const named = namedDiscriminator(model, sources);
  if (named) {
    return instancesOf(named.schema);
  }
  const all = new Set(own);
  const owners = new Map<string, Instance>();
  for (const child of Object.values(discriminators) as any[]) {
    for (const instance of instancesOf(child.schema)) {
      if (all.has(instance)) {
        continue;
      }
      for (const leaf of instance.engine.paths.leaves) {
        const other = owners.get(leaf.path);
        if (other && other !== instance && sources.some((source) => mentions(source, leaf.path))) {
          // Two discriminators encrypt a field of this name, each in its own
          // way, and the data does not say which one is meant.
          throw new UnsupportedOperationError(
            `The field "${leaf.path}" is encrypted by more than one discriminator. Name the discriminator in the data or the filter.`,
          );
        }
        owners.set(leaf.path, instance);
      }
      all.add(instance);
    }
  }
  return [...all];
}

/** Whether a filter, update or document has a key at or below a path. */
function mentions(source: any, path: string): boolean {
  const data = raw(source);
  if (Array.isArray(data)) {
    return data.some((item) => mentions(item, path));
  }
  if (!isRecord(data)) {
    return false;
  }
  return Object.entries(data).some(
    ([key, value]) =>
      key === path ||
      key.startsWith(`${path}.`) ||
      path.startsWith(`${key}.`) ||
      (key.startsWith('$') && mentions(value, path)),
  );
}

const SEARCH_OPTION_NAMES = ['normalize', 'unique', 'prefix', 'suffix'];

function normalizeSearchable(
  searchable: EncryptionOptions['searchable'],
): Record<string, SearchableOptions> {
  if (!searchable) {
    return {};
  }
  const out: Record<string, SearchableOptions> = {};
  if (Array.isArray(searchable)) {
    for (const path of searchable) {
      out[path] = {};
    }
    return out;
  }
  for (const [path, value] of Object.entries(searchable)) {
    if (value !== true && (value === null || typeof value !== 'object' || Array.isArray(value))) {
      // `false` or `null` would otherwise mean "searchable" or be ignored.
      throw new EncryptionConfigError(
        `"searchable.${path}" must be true or an options object; leave the field out to make it not searchable.`,
      );
    }
    if (value !== true) {
      // A misspelled option (uniqe, normalise) would silently turn it off.
      for (const name of Object.keys(value)) {
        if (!SEARCH_OPTION_NAMES.includes(name)) {
          throw new EncryptionConfigError(
            `Unknown option "${name}" in "searchable.${path}"; the options are: ${SEARCH_OPTION_NAMES.join(', ')}.`,
          );
        }
      }
      if (value.normalize !== undefined && typeof value.normalize !== 'function') {
        throw new EncryptionConfigError(`"searchable.${path}.normalize" must be a function.`);
      }
      if (value.unique !== undefined && typeof value.unique !== 'boolean') {
        throw new EncryptionConfigError(`"searchable.${path}.unique" must be true or false.`);
      }
    }
    out[path] = value === true ? {} : value;
  }
  return out;
}

// ---------------------------------------------------------------------------
// The collection in front of the real one.
//
// Mongoose sends every read and write of a model through the model's
// collection object, after it has run hooks, cast values, applied setters and
// defaults and validated. Encrypting there, and decrypting what comes back,
// means that Mongoose and the application only ever see plain values, and
// that nothing can change a value after it was encrypted.
// ---------------------------------------------------------------------------

/**
 * The `_id` that a filter names, when it names exactly one document:
 * `{ _id: x }` or `{ _id: { $eq: x } }`. Bound values of an update are bound
 * to it.
 */
function idOf(filter: any): unknown {
  const data = raw(filter);
  if (!isRecord(data) || data._id === undefined) {
    return undefined;
  }
  const id = data._id;
  // A pattern or a list matches many documents: no single _id to bind to.
  if (id instanceof RegExp || Array.isArray(id) || (id as any)?._bsontype === 'BSONRegExp') {
    return undefined;
  }
  if (isPlainObject(id) && Object.keys(id).some((key) => key.startsWith('$'))) {
    const keys = Object.keys(id);
    return keys.length === 1 && keys[0] === '$eq' ? id.$eq : undefined;
  }
  return id;
}

/** Whether a find-like call projects `_id` away (`{ _id: 0 }`). */
function dropsId(options: any): boolean {
  const projection = isRecord(options) ? options.projection : undefined;
  return isRecord(projection) && (projection._id === 0 || projection._id === false);
}

/**
 * Bound values can only be decrypted with the `_id` of their document: a
 * projection that leaves `_id` out gets it back, and it is removed from the
 * results after decryption (see `withoutId`).
 */
function keepId(model: any, options: any): any {
  if (!dropsId(options) || !instancesFor(model).some((each) => each.engine.bind)) {
    return options;
  }
  const projection = { ...options.projection };
  delete projection._id;
  return { ...options, projection };
}

function withoutId(model: any, doc: any, options: any): any {
  if (isRecord(doc) && dropsId(options) && instancesFor(model).some((each) => each.engine.bind)) {
    delete doc._id;
  }
  return doc;
}

/**
 * With `tenantKeys`, reading needs the tenant field of every document: a
 * projection that leaves it out gets it added. It stays in the results, since
 * a document saved later names its tenant through it (see the `shardKey`).
 */
function keepTenant(model: any, options: any): any {
  const projection = isRecord(options) ? options.projection : undefined;
  if (!isRecord(projection)) {
    return options;
  }
  let out: Record<string, any> | undefined;
  for (const instance of instancesFor(model)) {
    const field = instance.engine.tenant?.path;
    if (field === undefined) {
      continue;
    }
    const current = (out ?? projection)[field];
    if (current === 0 || current === false) {
      out ??= { ...projection };
      delete out[field];
    } else if (
      current === undefined &&
      Object.entries(out ?? projection).some(
        ([key, value]) => key !== '_id' && (value === 1 || value === true),
      )
    ) {
      // An inclusion projection: add the field.
      out ??= { ...projection };
      out[field] = 1;
    }
  }
  return out ? { ...options, projection: out } : options;
}

/**
 * Hooks that load the keys of the tenant a document or a query names before
 * Mongoose sends it to the driver, where encryption runs synchronously.
 * Async hooks, so they run in every Mongoose version from 6.6 on. They only
 * load keys; an operation they cannot see (populate, bulkWrite, insertMany)
 * needs `provider.ready()` first and fails with `ERR_MED_KEYS` otherwise.
 */
function installTenantHooks(schema: any): void {
  const loadFor = async (instances: Instance[], ...sources: unknown[]): Promise<void> => {
    for (const instance of instances) {
      const tenant = instance.engine.tenant;
      if (!tenant) {
        continue;
      }
      // Hooks see the filter before Mongoose casts it: cast the tenant id the
      // way the schema will ('ACME' on a lowercase field is tenant "acme").
      const cast = tenant.cast ? tenant.cast.bind(tenant) : (value: unknown) => value;
      const casting: TenantSource = { ...tenant, name: (value) => tenant.name(cast(value)) };
      for (const source of sources) {
        const name =
          tenantInFilter(source, casting) ??
          (isRecord(raw(source)) ? casting.name(raw(source).$set?.[tenant.path]) : undefined);
        if (name === undefined) {
          continue;
        }
        try {
          await tenant.ready(name);
        } catch (error) {
          // Not fatal here: the operation may need no keys at all (deleting a
          // shredded tenant's documents, counting, updating readable fields).
          // Where it needs them, the engine fails with this error (fail closed).
          if (!(error instanceof EncryptionError)) {
            throw error;
          }
        }
      }
    }
  };
  schema.pre('save', async function (this: any) {
    await loadFor(instancesOf(this.$__schema ?? this.schema), this);
  });
  schema.pre(QUERY_HOOKS as any, QUERY_ONLY, async function (this: any) {
    const update = typeof this.getUpdate === 'function' ? this.getUpdate() : undefined;
    await loadFor(instancesFor(this.model), this.getFilter(), update);
  });
  schema.pre('aggregate', async function (this: any) {
    const pipeline = typeof this.pipeline === 'function' ? this.pipeline() : [];
    // The tenant named first comes last: with a small cache of tenants, it is
    // the one whose documents are most likely read.
    await loadFor(instancesOf(this._model?.schema ?? schema), ...filtersOf(pipeline).reverse());
  });
}

/** The filters of a pipeline: `$match`, `$geoNear`, also inside `$facet`. */
function filtersOf(pipeline: any): unknown[] {
  return (Array.isArray(pipeline) ? pipeline : []).flatMap((stage) => {
    if (!isRecord(stage)) {
      return [];
    }
    const inner = isRecord(stage.$facet) ? Object.values(stage.$facet).flatMap(filtersOf) : [];
    return [stage.$match, stage.$geoNear?.query, ...inner].filter(isRecord);
  });
}

/** Loads the tenant keys a stored or new document needs (`tenantKeys`). */
async function loadTenantKeys(instances: Instance[], doc: any): Promise<void> {
  for (const instance of instances) {
    const tenant = instance.engine.tenant;
    const name = tenant && isRecord(doc) ? tenant.name(raw(doc)[tenant.path]) : undefined;
    if (tenant && name !== undefined) {
      await tenant.ready(name);
    }
  }
}

function encryptDocument(model: any, doc: any, assignId = false, documentId?: unknown): any {
  doc = fromMap(doc);
  if (assignId && isRecord(doc) && doc._id === undefined) {
    // The driver gives a document without _id one, on the object it is
    // given. That object is a copy here, so do the same for the original.
    const ObjectId = model.base?.Types?.ObjectId;
    if (ObjectId) {
      doc._id = new ObjectId();
    }
  }
  const instances = instancesFor(model, doc);
  checkDeclared(instances, doc);
  let out = doc;
  for (const instance of instances) {
    out = instance.engine.encryptDocument(instance.engine.paths.root, out, false, documentId);
  }
  return out;
}

function transformFilter(instances: Instance[], filter: any): any {
  let out = filter;
  for (const instance of instances) {
    out = instance.engine.transformFilter(out);
  }
  return out;
}

function transformWrite(
  model: any,
  filter: any,
  update: any,
  upsert: boolean,
  arrayFilters?: unknown,
  collation?: unknown,
): { filter: any; update: any; exactMatch: boolean } {
  // Maps are stored as documents: take them as objects before any check.
  update = plainUpdate(update);
  filter = fromMap(filter);
  let outFilter = filter;
  let outUpdate = update;
  let exactMatch = false;
  const instances = instancesFor(model, filter, update);
  checkDeclaredUpdate(instances, update);
  const paths = isRecord(update)
    ? Object.values(update).flatMap((part) => (isRecord(part) ? Object.keys(part) : []))
    : [];
  for (const instance of instances) {
    instance.engine.checkArrayFilters(update, arrayFilters);
    instance.engine.checkPosition(filter, paths);
    const found: SearchEquality[] = [];
    outFilter = instance.engine.transformFilter(outFilter, found);
    const tenant = instance.engine.tenant;
    // Under a collation that is not exact ('ACME' equals 'acme', '05' equals
    // '5'), the tenant the filter names may not be the tenant of the matched
    // documents: their values would be encrypted with another tenant's keys.
    // null and false mean "none" to the driver (the collection's default then
    // applies, and the pin below replaces them); any other non-object value is
    // not known to be exact.
    const exact =
      collation === undefined ||
      collation === null ||
      collation === false ||
      (isRecord(collation) && collation.locale === 'simple');
    const named = tenant && exact ? tenantInFilter(filter, tenant) : undefined;
    const uses = instance.engine.tenantRingUses;
    try {
      outUpdate = instance.engine.transformUpdate(outUpdate, {
        upsert,
        found,
        documentId: idOf(filter),
        tenant: named,
      });
    } catch (error) {
      if (tenant && !exact && error instanceof UnsupportedOperationError) {
        throw new UnsupportedOperationError(
          `With a collation, an update cannot write encrypted fields (tenantKeys): the collation may ` +
            `match documents of another tenant than "${tenant.path}" names. Update without the ` +
            'collation, or by _id.',
        );
      }
      throw error;
    }
    // The filter's tenant chose the keys: the collection's default collation
    // (set outside Mongoose, unknown here) must not widen the match either.
    if (named !== undefined && instance.engine.tenantRingUses !== uses) exactMatch = true;
  }
  return { filter: outFilter, update: outUpdate, exactMatch };
}

/** Options with an exact collation when the update needs one (see transformWrite). */
function pinCollation(options: unknown, exactMatch: boolean): unknown {
  if (!exactMatch || (isRecord(options) && isRecord(options.collation))) return options;
  return { ...(isRecord(options) ? options : {}), collation: { locale: 'simple' } };
}

function checkSort(instances: Instance[], options: any): void {
  if (isRecord(options) && options.sort) {
    for (const instance of instances) {
      instance.engine.checkSort(options.sort);
    }
  }
}

/**
 * Decrypts one stored document where it is. `operation` names the collection
 * function for the read audit event ({@link DiagnosticChannels}.DECRYPT).
 */
function reveal(model: any, doc: any, strict?: boolean, operation = 'read'): any {
  if (doc !== null && typeof doc === 'object' && !Array.isArray(doc)) {
    // Collected only when someone listens: auditing costs nothing otherwise.
    const decrypted = listening(DiagnosticChannels.DECRYPT) ? new Set<string>() : undefined;
    try {
      for (const instance of instancesFor(model, doc)) {
        instance.engine.decryptInPlace(instance.engine.paths.root, doc, strict, decrypted);
        instance.engine.hideIndexes(doc);
      }
    } catch (error) {
      publishDecryptError(error, model?.modelName);
      throw error;
    }
    if (decrypted && decrypted.size > 0) {
      publish(DiagnosticChannels.DECRYPT, {
        model: model?.modelName,
        operation,
        documentId: doc._id,
        paths: [...decrypted],
      } satisfies DecryptEvent);
    }
  }
  return doc;
}

function prepareBulkOperation(model: any, op: any): any {
  op = plainUpdate(op);
  if (!isRecord(op)) {
    return op;
  }
  if (isRecord(op.insertOne)) {
    if (op.insertOne.document === undefined || op.insertOne.document === null) {
      // The driver also takes the older form { insertOne: <document> }: then
      // the operation itself is the document, and is encrypted as one.
      const { document: _unused, ...legacy } = op.insertOne;
      void _unused;
      return { ...op, insertOne: { document: encryptDocument(model, legacy, true) } };
    }
    return {
      ...op,
      insertOne: {
        ...op.insertOne,
        document: encryptDocument(model, op.insertOne.document, true),
      },
    };
  }
  for (const name of ['updateOne', 'updateMany']) {
    const spec = op[name];
    if (isRecord(spec)) {
      const { filter, update, exactMatch } = transformWrite(
        model,
        spec.filter,
        spec.update,
        spec.upsert === true,
        spec.arrayFilters,
        spec.collation,
      );
      return { ...op, [name]: { ...(pinCollation(spec, exactMatch) as any), filter, update } };
    }
  }
  if (isRecord(op.replaceOne)) {
    const spec = op.replaceOne;
    return {
      ...op,
      replaceOne: {
        ...spec,
        filter: transformFilter(instancesFor(model, spec.filter, spec.replacement), spec.filter),
        replacement: encryptDocument(model, spec.replacement, false, idOf(spec.filter)),
      },
    };
  }
  for (const name of ['deleteOne', 'deleteMany']) {
    const spec = op[name];
    if (isRecord(spec)) {
      return {
        ...op,
        [name]: { ...spec, filter: transformFilter(instancesFor(model, spec.filter), spec.filter) },
      };
    }
  }
  return op;
}

/**
 * The `decrypt: false` read option (`Query#setOptions({ decrypt: false })`,
 * `Aggregate#option(...)`): results come back exactly as stored, encrypted.
 * For exports, backups and admin lists that must not hold plaintext. Not a
 * driver option, so it is removed before the driver sees it.
 */
function withoutDecryptOption(options: any): { options: any; decrypt: boolean } {
  if (!isRecord(options) || !('decrypt' in options)) {
    return { options, decrypt: true };
  }
  const { decrypt, ...rest } = options;
  if (decrypt !== false && decrypt !== true) {
    throw new UnsupportedOperationError('The "decrypt" option must be true or false.');
  }
  return { options: rest, decrypt };
}

/**
 * While someone listens for read events, runs `fn` in the async context of
 * the caller, so a subscriber can read its `AsyncLocalStorage` (the user of
 * the request). The MongoDB drivers of Mongoose 6 and 7.0 to 7.3 call
 * callbacks and cursor transforms from the connection pool's context, which
 * loses it (found by the version matrix). Without a listener, `fn` is
 * returned as is, so nothing changes.
 */
function inCallerContext<F extends (...args: any[]) => any>(fn: F): F {
  return listening(DiagnosticChannels.DECRYPT) ? (AsyncResource.bind(fn) as F) : fn;
}

/**
 * The outputs of the last `$facet` of a pipeline. It puts whole documents one
 * level down, in a list per output (`{ docs: [...], count: [...] }`), so each
 * is decrypted as a document of its own: with its own `_id` (bindToDocument),
 * tenant and discriminator. mongoose-aggregate-paginate-v2 reads its pages so.
 */
function facetNames(pipeline: any): string[] {
  let names: string[] = [];
  for (const stage of Array.isArray(pipeline) ? pipeline : []) {
    if (stage?.$facet) {
      names = Object.keys(stage.$facet);
    } else if (stage?.$replaceRoot || stage?.$replaceWith) {
      // The results are documents again, and may have a field of that name.
      names = [];
    }
  }
  return names;
}

/**
 * What a path that is not encrypted holds, by the schema: a plain value, or
 * something not known for objects and parts of them. `undefined`: not declared.
 */
function declaredContent(model: any, path: string): Content | undefined {
  const { schema } = model;
  const instance = schema?.path?.(path)?.instance;
  if (instance !== undefined) {
    return instance === 'Mixed' ? 'unknown' : 'plain';
  }
  const parents = path.split('.').map((_, index, parts) => parts.slice(0, index).join('.'));
  return schema?.nested?.[path] || parents.some((parent) => parent && schema?.path?.(parent))
    ? 'unknown'
    : undefined;
}

/** The models of a connection that use a collection. */
function modelsOf(connection: any, collection: string): any[] {
  return Object.values(connection?.models ?? {}).filter(
    (other: any) => other?.collection?.collectionName === collection,
  );
}

/**
 * Refuses a `$merge` or `$out` that would store plain text in an encrypted
 * field. MongoDB runs these stages itself, so nothing can encrypt the values
 * on the way. `outputs` has what each use of the plugin knows about the same
 * stage; a field is fine if one of them knows it to be encrypted.
 */
function checkPipelineTarget(model: any, outputs: PipelineOutput[]): void {
  const [output] = outputs;
  const connection = model.db;
  if (!output || (output.db !== undefined && output.db !== connection?.name)) {
    return;
  }
  const own = model.collection?.collectionName === output.collection;
  const pathsOf = (instances: Instance[]): string[] =>
    instances.flatMap((instance) => instance.engine.paths.leaves.map((leaf) => leaf.path));
  const targets = modelsOf(connection, output.collection).map((other) => ({
    model: other,
    encrypted: pathsOf(instancesOf(other.schema)),
  }));
  const mine = own ? pathsOf(instancesFor(model)) : [];
  // Discriminators share a collection and can disagree on a field: the
  // documents that arrive may be those that keep it plain.
  const contested = (path: string): boolean =>
    !mine.includes(path) &&
    targets.some(
      (target) =>
        (target.model.baseModelName || target.model.discriminators) &&
        !target.encrypted.includes(path) &&
        declaredContent(target.model, path) !== undefined,
    );
  for (const path of new Set([...mine, ...targets.flatMap((target) => target.encrypted)])) {
    const views = outputs.map((each) => each.content(path, own));
    views[0].forEach((_, index) => {
      const contents = views.map((view) => view[index]);
      if (contents.includes('encrypted')) {
        return;
      }
      if (contents.includes('plain') && !contested(path)) {
        throw new UnsupportedOperationError(
          `${output.operator} would store plain text in the encrypted field "${path}" of the collection ` +
            `"${output.collection}": MongoDB writes the results itself, without encryption. Leave the ` +
            'field out, or read the results and save them through the model.',
        );
      }
      if (contents.includes('plain') || contents.includes('unknown')) {
        warnOnce(
          WarningCodes.PIPELINE,
          `${output.operator} writes to the encrypted field "${path}" of the collection "${output.collection}", ` +
            'and it is not known whether the value is encrypted. A plain value would be stored as it is.',
          false,
          `${output.operator} ${output.collection} ${path}`,
        );
      }
    });
  }
}

/** Whether the options of a read ask for stored (encrypted) results. */
function skipsDecryption(options: any): boolean {
  return isRecord(options) && options.decrypt === false;
}

/**
 * The uses of the plugin for the changed fields of an event. Without the full
 * document, a base model cannot tell which discriminator the document has.
 */
function changedBy(model: any, change: any): Instance[] {
  if (isRecord(change.fullDocument)) {
    return instancesFor(model, change.fullDocument);
  }
  const changed = Object.keys(change.updateDescription.updatedFields ?? {});
  const uses = instancesFor(model);
  for (const path of changed) {
    const owners = uses.filter(
      (use) => !['none', 'ancestor'].includes(relate(use.engine.paths.root, path).kind),
    );
    if (owners.length > 1) {
      throw new UnsupportedOperationError(
        `The changed field "${path}" is encrypted by more than one discriminator. Pass ` +
          'fullDocument: "updateLookup" to watch(), or watch the model of the discriminator.',
      );
    }
  }
  return uses;
}

/** Decrypts the documents and changed fields of a change stream event, where they are. */
function revealChange(model: any, change: any): any {
  if (!isRecord(change)) {
    return change;
  }
  for (const document of [change.fullDocument, change.fullDocumentBeforeChange]) {
    reveal(model, document, undefined, 'watch');
  }
  if (isRecord(change.updateDescription)) {
    const documentId = change.documentKey?._id;
    const decrypted = listening(DiagnosticChannels.DECRYPT) ? new Set<string>() : undefined;
    try {
      for (const instance of changedBy(model, change)) {
        instance.engine.decryptChange(change.updateDescription, documentId, decrypted);
      }
    } catch (error) {
      publishDecryptError(error, model?.modelName);
      throw error;
    }
    // One event per document: with fullDocument it was published above.
    if (decrypted && decrypted.size > 0 && !isRecord(change.fullDocument)) {
      publish(DiagnosticChannels.DECRYPT, {
        model: model?.modelName,
        operation: 'watch',
        documentId,
        paths: [...decrypted],
      } satisfies DecryptEvent);
    }
  }
  return change;
}

/**
 * Makes a change stream of the driver return decrypted events, however they
 * are read: `on('change')`, `next()` or `tryNext()`. Mongoose wraps this
 * stream in its own.
 */
function decryptingChangeStream(stream: any, model: any): any {
  const open = (change: any): any => revealChange(model, change);
  const emit = stream.emit;
  stream.emit = function (this: any, event: string, ...args: any[]) {
    if (event === 'change') {
      try {
        args[0] = open(args[0]);
      } catch (error) {
        // Not thrown: it would surface inside the driver. An event that
        // cannot be read must not be dropped silently either.
        return emit.call(this, 'error', error);
      }
    }
    return emit.call(this, event, ...args);
  };
  for (const name of ['next', 'tryNext']) {
    const read = stream[name];
    if (typeof read !== 'function') {
      continue;
    }
    stream[name] = function (this: any, callback?: any) {
      if (typeof callback !== 'function') {
        return Promise.resolve(read.call(this)).then(open);
      }
      return read.call(this, (error: any, change: any) => {
        if (error) {
          return callback(error);
        }
        let opened: any;
        try {
          opened = open(change);
        } catch (failure) {
          return callback(failure);
        }
        return callback(null, opened);
      });
    };
  }
  stream.stream = (): never => {
    throw new UnsupportedOperationError(
      'stream() of a change stream with "decrypt: true" would return encrypted events. Use on("change") or next().',
    );
  };
  return stream;
}

type Prepare = (args: any[]) => any[];
type Finish = (result: any, args: any[]) => any;

/**
 * What to do for each function of a collection: `prepare` returns the
 * arguments to call the real function with, `finish` handles its result.
 */
function handlersFor(
  model: any,
): Record<string, { prepare?: Prepare; finish?: Finish; cursor?: boolean; direct?: boolean }> {
  // Functions that return their result directly: an error is thrown, not
  // returned as a rejected promise.
  const refuse = (message: string): { prepare: Prepare; cursor: true } => ({
    cursor: true,
    prepare: () => {
      throw new UnsupportedOperationError(message);
    },
  });
  const checkIndexKeys = (keys: unknown): void => {
    // Every form the driver accepts: "field", { field: 1 }, [["field", 1]],
    // ["field"], [{ field: 1 }] and a Map.
    const names: string[] =
      typeof keys === 'string'
        ? [keys]
        : keys instanceof Map
          ? [...keys.keys()].map(String)
          : Array.isArray(keys)
            ? keys.flatMap((entry) =>
                Array.isArray(entry)
                  ? [String(entry[0])]
                  : isRecord(entry)
                    ? Object.keys(entry)
                    : [String(entry)],
              )
            : isRecord(keys)
              ? Object.keys(keys)
              : [];
    for (const instance of instancesFor(model)) {
      for (const name of names) {
        const kind = relate(instance.engine.paths.root, name).kind;
        if (kind === 'leaf' || kind === 'inside') {
          throw new UnsupportedOperationError(
            `An index on the encrypted field "${name}" would index the encrypted text. ` +
              'To search it or keep it unique, list it in "searchable".',
          );
        }
      }
    }
  };
  const filterOnly: Prepare = (args) => {
    const instances = instancesFor(model, args[0]);
    checkSort(instances, args[1]);
    return [transformFilter(instances, args[0]), ...args.slice(1)];
  };
  // A projection can hold conditions of its own: { contacts: { $elemMatch } }.
  const projected = (options: any, filter: any): any => {
    const projection = isRecord(options) ? options.projection : undefined;
    if (!isRecord(projection)) {
      return options;
    }
    let out = projection;
    for (const instance of instancesFor(model, filter)) {
      instance.engine.checkPosition(filter, Object.keys(out));
      out = instance.engine.transformProjection(out, filter);
    }
    return out === projection ? options : { ...options, projection: out };
  };
  // find, findOne, findOneAndDelete: the options (with the projection) come second.
  const read: Prepare = (args) => {
    const [filter, ...rest] = filterOnly(args);
    if (rest.length === 0) {
      return [filter];
    }
    const { options } = withoutDecryptOption(rest[0]);
    return [
      filter,
      keepTenant(model, keepId(model, projected(options, args[0]))),
      ...rest.slice(1),
    ];
  };
  // findOneAndDelete and the other writes always decrypt what they return.
  const refuseNoDecrypt =
    (prepare: Prepare, optionsAt: number): Prepare =>
    (args) => {
      if (!withoutDecryptOption(args[optionsAt]).decrypt) {
        throw new UnsupportedOperationError(
          '"decrypt: false" is only for reads: find, findOne and aggregate.',
        );
      }
      return prepare(args);
    };
  const update: Prepare = (args) => {
    const options = args[2];
    checkSort(instancesFor(model, args[0], args[1]), options);
    const written = transformWrite(
      model,
      args[0],
      args[1],
      isRecord(options) && options.upsert === true,
      isRecord(options) ? options.arrayFilters : undefined,
      isRecord(options) ? options.collation : undefined,
    );
    const pinned = pinCollation(options, written.exactMatch);
    return args.length > 2 || pinned !== undefined
      ? [written.filter, written.update, pinned, ...args.slice(3)]
      : [written.filter, written.update];
  };
  // findOneAndUpdate, findOneAndReplace: the options come third.
  const withOptions =
    (prepare: Prepare): Prepare =>
    (args) => {
      const out = prepare(args);
      return out.length > 2
        ? [
            out[0],
            out[1],
            keepTenant(model, keepId(model, projected(out[2], args[0]))),
            ...out.slice(3),
          ]
        : out;
    };
  const replace: Prepare = (args) => {
    const instances = instancesFor(model, args[0], args[1]);
    checkSort(instances, args[2]);
    return [
      transformFilter(instances, args[0]),
      encryptDocument(model, args[1], false, idOf(args[0])),
      ...args.slice(2),
    ];
  };
  // findOneAnd* return the document, or an object that holds it in `value`.
  const oneWith =
    (optionsAt: number, operation: string): Finish =>
    (result, args) => {
      const options = args[optionsAt];
      if (skipsDecryption(options)) {
        return withoutId(model, result, options);
      }
      if (isRecord(result) && 'lastErrorObject' in result && 'value' in result) {
        withoutId(model, reveal(model, result.value, undefined, operation), options);
        return result;
      }
      return withoutId(model, reveal(model, result, undefined, operation), options);
    };

  // Opt-in, unlike other reads: an application may copy the events of a
  // change stream to another store, which must not start to hold plain values
  // after an update of this package.
  const wantsPlainEvents = (args: any[]): boolean => isRecord(args[1]) && args[1].decrypt === true;

  return {
    watch: {
      direct: true,
      prepare: (args) => {
        if (args.length < 2) {
          return args;
        }
        const { options } = withoutDecryptOption(args[1]);
        if (wantsPlainEvents(args) && instancesFor(model).some((each) => each.engine.tenant)) {
          throw new UnsupportedOperationError(
            'watch() with "decrypt: true" cannot load the keys of a tenant for each event (tenantKeys). ' +
              'Await tenantKeys.ready(tenantId) and call Model.decryptFields(change.fullDocument).',
          );
        }
        return [args[0], options, ...args.slice(2)];
      },
      finish: (stream, args) =>
        wantsPlainEvents(args) ? decryptingChangeStream(stream, model) : stream,
    },
    insertOne: { prepare: (args) => [encryptDocument(model, args[0], true), ...args.slice(1)] },
    insertMany: {
      prepare: (args) => [
        Array.isArray(args[0]) ? args[0].map((doc) => encryptDocument(model, doc, true)) : args[0],
        ...args.slice(1),
      ],
    },
    updateOne: { prepare: update },
    updateMany: { prepare: update },
    replaceOne: { prepare: replace },
    bulkWrite: {
      prepare: (args) => [
        Array.isArray(args[0]) ? args[0].map((op) => prepareBulkOperation(model, op)) : args[0],
        ...args.slice(1),
      ],
    },
    deleteOne: { prepare: filterOnly },
    deleteMany: { prepare: filterOnly },
    count: { prepare: filterOnly },
    countDocuments: { prepare: filterOnly },
    findOne: { prepare: read, finish: oneWith(1, 'findOne') },
    findOneAndUpdate: {
      prepare: refuseNoDecrypt(withOptions(update), 2),
      finish: oneWith(2, 'findOneAndUpdate'),
    },
    findOneAndReplace: {
      prepare: refuseNoDecrypt(withOptions(replace), 2),
      finish: oneWith(2, 'findOneAndReplace'),
    },
    findOneAndDelete: {
      prepare: refuseNoDecrypt(read, 1),
      finish: oneWith(1, 'findOneAndDelete'),
    },
    findOneAndRemove: {
      prepare: refuseNoDecrypt(read, 1),
      finish: oneWith(1, 'findOneAndRemove'),
    },
    find: {
      prepare: read,
      cursor: true,
      finish: (cursor, args) => {
        if (skipsDecryption(args[1])) {
          // Still as stored, but without an _id the projection left out (it
          // was added for binding).
          return typeof cursor?.map === 'function'
            ? cursor.map((doc: any) => withoutId(model, doc, args[1]))
            : cursor;
        }
        const prepare = (target: any): any => {
          // A sort can also be set on the cursor itself: check it there too.
          if (typeof target?.sort === 'function') {
            const sort = target.sort;
            target.sort = function (this: any, ...sortArgs: any[]) {
              checkSort(instancesFor(model), { sort: sortArgs[0] });
              return sort.apply(this, sortArgs);
            };
          }
          // A clone starts without the transform: give it the same handling.
          if (typeof target?.clone === 'function') {
            const clone = target.clone;
            target.clone = function (this: any, ...cloneArgs: any[]) {
              return prepare(clone.apply(this, cloneArgs));
            };
          }
          return decryptingCursor(
            target,
            inCallerContext((doc: any) =>
              withoutId(model, reveal(model, doc, undefined, 'find'), args[1]),
            ),
            hasLegacyCursors(model),
          );
        };
        return prepare(cursor);
      },
    },
    // Driver 4 (Mongoose 6): Model.update(), Query#update(), Document#update(),
    // Model.remove() and Model.collection.insert/update/remove call these.
    // Without them the calls went past the plugin and stored plain text.
    insert: {
      prepare: (args) => [
        Array.isArray(args[0])
          ? args[0].map((doc) => encryptDocument(model, doc, true))
          : encryptDocument(model, args[0], true),
        ...args.slice(1),
      ],
    },
    // (Driver 4 refuses an update without operators before sending it.)
    update: { prepare: update },
    remove: { prepare: filterOnly },
    // Older driver methods that write or return documents in their own ways:
    // refused, so none of them can store or return values past the plugin.
    findAndModify: refuse(
      'findAndModify() is not supported with encrypted fields. Use findOneAndUpdate() instead.',
    ),
    findAndRemove: refuse(
      'findAndRemove() is not supported with encrypted fields. Use findOneAndDelete() instead.',
    ),
    save: refuse(
      'collection.save() is not supported with encrypted fields. Use insertOne() or replaceOne().',
    ),
    mapReduce: refuse(
      'mapReduce() is not supported with encrypted fields. Use aggregate() instead.',
    ),
    // The legacy bulk API builds its operations outside these functions, so
    // they could not be encrypted: refused, with the replacement named.
    initializeOrderedBulkOp: refuse(
      'initializeOrderedBulkOp() cannot encrypt the operations it builds. Use bulkWrite() instead.',
    ),
    initializeUnorderedBulkOp: refuse(
      'initializeUnorderedBulkOp() cannot encrypt the operations it builds. Use bulkWrite() instead.',
    ),
    createIndex: {
      prepare: (args) => {
        checkIndexKeys(args[0]);
        return args;
      },
    },
    createIndexes: {
      prepare: (args) => {
        if (Array.isArray(args[0])) {
          for (const spec of args[0]) {
            checkIndexKeys(isRecord(spec) ? spec.key : undefined);
          }
        }
        return args;
      },
    },
    aggregate: {
      prepare: (args) => {
        let pipeline = args[0];
        const outputs: PipelineOutput[] = [];
        const instances = instancesFor(model);
        // One use of the plugin cannot follow the fields of another one, on
        // this model or on another model of the same collection.
        let uses: Instance[] | undefined;
        const declared = (path: string) => {
          uses ??= [
            ...instances,
            ...modelsOf(model.db, model.collection?.collectionName).flatMap((other) =>
              instancesOf(other.schema),
            ),
          ];
          return uses.some(({ engine }) => relate(engine.paths.root, path).kind !== 'none')
            ? 'unknown'
            : declaredContent(model, path);
        };
        for (const instance of instances) {
          const result = instance.engine.transformPipeline(pipeline, declared);
          pipeline = result.pipeline;
          if (result.output) {
            outputs.push(result.output);
          }
        }
        checkPipelineTarget(model, outputs);
        return args.length > 1
          ? [pipeline, withoutDecryptOption(args[1]).options, ...args.slice(2)]
          : [pipeline];
      },
      cursor: true,
      // An aggregation can rename and reshape fields, so only values that
      // are still at their path and still encrypted are decrypted.
      finish: (cursor, args) => {
        if (skipsDecryption(args[1])) {
          return cursor;
        }
        const facets = facetNames(args[0]);
        return decryptingCursor(
          cursor,
          inCallerContext((doc: any) => {
            // Before the result itself: an output can have the name of a field
            // ("docs"), and its documents would be read as parts of that field.
            for (const name of facets) {
              // One object instead of a list after a later $unwind.
              for (const inner of [doc?.[name]].flat()) {
                reveal(model, inner, false, 'aggregate');
              }
            }
            return reveal(model, doc, false, 'aggregate');
          }),
          hasLegacyCursors(model),
        );
      },
    },
    distinct: {
      prepare: refuseNoDecrypt((args) => {
        const field = args[0];
        for (const instance of instancesFor(model)) {
          if (
            instance.engine.bind &&
            typeof field === 'string' &&
            relate(instance.engine.paths.root, field).kind !== 'none'
          ) {
            // distinct returns bare values, without the _id they are bound to.
            throw new UnsupportedOperationError(
              `distinct cannot read "${field}": its values are bound to their documents (bindToDocument). ` +
                'Use find() with a projection instead.',
            );
          }
        }
        return [field, transformFilter(instancesFor(model, args[1]), args[1]), ...args.slice(2)];
      }, 2),
      finish: (result, args) => {
        const field = args[0];
        if (!Array.isArray(result) || typeof field !== 'string') {
          return result;
        }
        let values = result;
        let decrypted = false;
        for (const instance of instancesFor(model)) {
          const engine = instance.engine;
          const relation = relate(engine.paths.root, field);
          if (relation.kind === 'leaf') {
            // Equal values are encrypted differently: remove the repeats now.
            const seen = new Set<unknown>();
            const unique: unknown[] = [];
            for (const value of values) {
              // With tenantKeys, the filter must name the tenant.
              const plain = engine.inTenantOf(args[1], () =>
                engine.ring.decrypt(value, false, relation.leaf.path),
              );
              const key =
                plain !== null && typeof plain === 'object' ? JSON.stringify(plain) : plain;
              if (!seen.has(key)) {
                seen.add(key);
                unique.push(plain);
              }
            }
            values = unique;
            decrypted = true;
          } else if (relation.kind === 'ancestor') {
            decrypted = true;
            engine.inTenantOf(args[1], () => engine.decryptInPlace(relation.node, values, false));
            // The values are parts of documents: remove the hashes in them.
            const parent = `${field
              .split('.')
              .filter((segment: string) => !isPositional(segment))
              .join('.')}.`;
            for (const leaf of engine.paths.leaves) {
              if (leaf.searchable && leaf.path.startsWith(parent)) {
                const inner = leaf.path.slice(parent.length).split('.');
                removeIndex(values, inner, leaf.searchable.indexKey);
              }
            }
          }
        }
        if (decrypted && values.length > 0 && listening(DiagnosticChannels.DECRYPT)) {
          publish(DiagnosticChannels.DECRYPT, {
            model: model?.modelName,
            operation: 'distinct',
            paths: [field],
          } satisfies DecryptEvent);
        }
        return values;
      },
    },
  };
}

/**
 * Gives a driver cursor a transform that decrypts each document.
 *
 * MongoDB driver 4.x (Mongoose 6) and 5.0 to 5.6 (Mongoose 7.0 to 7.3) call
 * the transform of a cursor inside a network callback. An error thrown there
 * is lost: the read never finishes and the process gets an unhandled
 * rejection. On those drivers (`legacy`) the error is kept in a marker object
 * and thrown again from `next`, `tryNext` and `stream`, which every other way
 * of reading (toArray, forEach, for await, Mongoose's own cursors) goes
 * through. Without this, a wrong key or a tampered value would hang the
 * application instead of failing with `ERR_MED_DECRYPT`.
 *
 * @internal Exported for tests only.
 */
export function decryptingCursor(cursor: any, decrypt: (doc: any) => any, legacy: boolean): any {
  if (!legacy) {
    return cursor.map(decrypt);
  }
  cursor.map((doc: any) => {
    try {
      return decrypt(doc);
    } catch (error) {
      return new CursorFailure(error);
    }
  });
  const check = (doc: any): any => {
    if (doc instanceof CursorFailure) {
      throw doc.error;
    }
    return doc;
  };
  const map = cursor.map;
  const next = cursor.next;
  const tryNext = cursor.tryNext;
  const stream = cursor.stream;
  // A transform added later must not see the marker, or the error is lost.
  cursor.map = function (transform: (doc: any) => any) {
    return map.call(this, (doc: any) => (doc instanceof CursorFailure ? doc : transform(doc)));
  };
  for (const [name, original] of [
    ['next', next],
    ['tryNext', tryNext],
  ] as const) {
    if (typeof original !== 'function') {
      continue;
    }
    cursor[name] = function (given?: (error: any, doc?: any) => void) {
      // The 4.9 driver (Mongoose 6.6) runs callbacks in the socket's async
      // context; work started from them (populate) would lose the caller's.
      const callback = typeof given === 'function' ? inCallerContext(given) : given;
      if (typeof callback === 'function') {
        return original.call(this, (error: any, doc: any) => {
          if (error) {
            return callback(error);
          }
          let checked: any;
          try {
            checked = check(doc);
          } catch (failure) {
            return callback(failure);
          }
          return callback(null, checked);
        });
      }
      return original.call(this).then(check);
    };
  }
  // Older 4.x drivers read for toArray, forEach and `for await` without
  // calling `next`, so those are covered here too. The markers never throw
  // inside the driver, so its own reads always finish; the check runs after.
  const toArray = cursor.toArray;
  if (typeof toArray === 'function') {
    cursor.toArray = function (given?: (error: any, docs?: any[]) => void) {
      const callback = typeof given === 'function' ? inCallerContext(given) : given;
      if (typeof callback === 'function') {
        return toArray.call(this, (error: any, docs: any[]) => {
          if (error) {
            return callback(error);
          }
          let checked: any[];
          try {
            checked = docs.map(check);
          } catch (failure) {
            return callback(failure);
          }
          return callback(null, checked);
        });
      }
      return toArray.call(this).then((docs: any[]) => docs.map(check));
    };
  }
  const iterate = async function* (this: any) {
    while (true) {
      const doc = await this.next();
      if (doc === null) {
        return;
      }
      yield doc;
    }
  };
  cursor[Symbol.asyncIterator] = iterate;
  if (typeof cursor.forEach === 'function') {
    cursor.forEach = function (
      iterator: (doc: any) => boolean | void,
      callback?: (error?: any) => void,
    ) {
      const run = async (): Promise<void> => {
        for await (const doc of iterate.call(this)) {
          if (iterator(doc) === false) {
            return;
          }
        }
      };
      if (typeof callback === 'function') {
        run().then(() => callback(), callback);
        return undefined;
      }
      return run();
    };
  }
  if (typeof stream === 'function') {
    cursor.stream = function (options?: { transform?: (doc: any) => any }) {
      const transform = options?.transform;
      return stream.call(this, {
        ...options,
        transform: (doc: any) => (transform ? transform(check(doc)) : check(doc)),
      });
    };
  }
  return cursor;
}

class CursorFailure {
  constructor(readonly error: unknown) {}
}

/**
 * Whether the MongoDB driver that comes with this Mongoose version loses
 * errors thrown in a cursor transform (see {@link decryptingCursor}).
 *
 * @internal Exported for tests only.
 */
export function hasLegacyCursors(model: any): boolean {
  const version = model.base?.version;
  if (typeof version !== 'string') {
    return false;
  }
  const [major, minor] = version.split('.').map(Number);
  return major < 7 || (major === 7 && minor < 4);
}

function isCursor(value: any): boolean {
  return (
    value !== null &&
    typeof value === 'object' &&
    typeof value.map === 'function' &&
    typeof value.toArray === 'function'
  );
}

function createProxy(target: any, model: any): any {
  const handlers = handlersFor(model);
  const methods = new Map<string | symbol, any>();

  const intercept = (name: string, handler: (typeof handlers)[string]) =>
    function (...args: any[]) {
      const last = args[args.length - 1];
      const callback = typeof last === 'function' ? last : undefined;
      let prepared: any[];
      try {
        const given = callback ? args.slice(0, -1) : args;
        prepared = handler.prepare ? handler.prepare(given) : given;
      } catch (error) {
        if (
          name === 'insertMany' &&
          error !== null &&
          typeof error === 'object' &&
          !('writeErrors' in error)
        ) {
          // Mongoose 6.7 to 7.0 (checked: 6.13.15 with a callback, 7.0.0
          // with a promise) read `error.writeErrors.length` for every error
          // of insertMany; without it they crash there and insertMany never
          // settles. An empty list: nothing was written.
          Object.defineProperty(error, 'writeErrors', {
            value: [],
            configurable: true,
            writable: true,
          });
        }
        if (callback) {
          process.nextTick(callback, error);
          return undefined;
        }
        if (handler.cursor || handler.direct) {
          throw error;
        }
        return Promise.reject(error);
      }
      const finish = handler.finish;
      if (!finish) {
        return target[name](...prepared, ...(callback ? [callback] : []));
      }
      const given = callback ? args.slice(0, -1) : args;
      if (callback) {
        return target[name](
          ...prepared,
          inCallerContext((error: any, result: any) => {
            if (error) {
              return callback(error, result);
            }
            let finished: any;
            try {
              finished = finish(result, given);
            } catch (failure) {
              return callback(failure);
            }
            return callback(null, finished);
          }),
        );
      }
      const result = target[name](...prepared);
      if (handler.cursor) {
        if (isCursor(result)) {
          return finish(result, given);
        }
        // Before the connection is open, Mongoose returns a promise of the
        // cursor.
        return result !== null && typeof result?.then === 'function'
          ? result.then((cursor: any) => (isCursor(cursor) ? finish(cursor, given) : cursor))
          : result;
      }
      return result !== null && typeof result?.then === 'function'
        ? result.then((value: any) => finish(value, given))
        : finish(result, given);
    };

  const proxy = new Proxy(target, {
    get(_target, property) {
      if (property === ENCRYPTING) {
        return proxy;
      }
      let method = methods.get(property);
      if (method) {
        return method;
      }
      const value = Reflect.get(target, property, target);
      if (typeof value !== 'function') {
        return value;
      }
      const handler =
        typeof property === 'string' && Object.prototype.hasOwnProperty.call(handlers, property)
          ? handlers[property]
          : undefined;
      method = handler ? intercept(property as string, handler) : value.bind(target);
      methods.set(property, method);
      return method;
    },
    set(_target, property, value) {
      methods.delete(property);
      return Reflect.set(target, property, value, target);
    },
  });
  proxied.set(proxy, target);
  return proxy;
}

/**
 * Refuses Mongoose versions this plugin does not work correctly with:
 * 5 and older, and 6.0 to 6.5. In 6.0 to 6.5 the MongoDB driver and Mongoose
 * use different copies of the BSON library, so ObjectIds and other BSON
 * values inside encrypted fields come back as instances of the wrong class,
 * and on 6.0.x some reads of a value that cannot be decrypted never finish.
 * Moving to 6.6 or newer is a minor upgrade within Mongoose 6.
 *
 * @internal Exported for tests only.
 */
export function checkVersion(version: unknown): void {
  if (typeof version !== 'string') {
    return;
  }
  const [major, minor] = version.split('.').map(Number);
  if (major < 6 || (major === 6 && minor < 6)) {
    throw new EncryptionConfigError(
      `mongoose-encryption-decryption needs Mongoose 6.6 or newer; this is Mongoose ${version}.`,
    );
  }
}

/** The symbol under which the prototype of a model keeps the collection for `save()`. */
const COLLECTION_SYMBOL = 'mongoose#Model#collection';

/** The getters this plugin has defined: what they return always encrypts. */
const encryptingGetters = new WeakSet<object>();

type Place = readonly [owner: any, key: string | symbol];
const placesCache = new WeakMap<object, Place[]>();

/** The property as it is found on the object or on what it inherits from. */
function inheritedDescriptor(owner: any, key: string | symbol): PropertyDescriptor | undefined {
  for (let holder = owner; holder; holder = Object.getPrototypeOf(holder)) {
    const descriptor = Object.getOwnPropertyDescriptor(holder, key);
    if (descriptor) {
      return descriptor;
    }
  }
  return undefined;
}

/**
 * The places where Mongoose 6 to 9 read the collection of a model: on the
 * model and on its prototype. Only these are ever read through a getter:
 * other getters of the prototype belong to the fields of the schema and fail
 * without a document. Inherited places count too: a model derived from
 * another one can get its collection from a getter of the first.
 */
function placesOf(model: any): Place[] {
  let places = placesCache.get(model);
  if (!places) {
    places = [
      [model, 'collection'],
      [model, '$__collection'],
    ];
    const { prototype } = model;
    const fields = model.schema?.tree ?? {};
    for (const key of ['collection', '$collection']) {
      if (!Object.prototype.hasOwnProperty.call(fields, key)) {
        places.push([prototype, key]);
      }
    }
    for (let holder = prototype; holder; holder = Object.getPrototypeOf(holder)) {
      const symbol = Object.getOwnPropertySymbols(holder).find(
        (key) => key.description === COLLECTION_SYMBOL,
      );
      if (symbol) {
        places.push([prototype, symbol]);
        break;
      }
    }
    placesCache.set(model, places);
  }
  return places;
}

/** Whether what Mongoose reads at this place encrypts (or is no collection). */
function isEncrypting([owner, key]: Place): boolean {
  const getter = Object.getOwnPropertyDescriptor(owner, key)?.get;
  if (getter && encryptingGetters.has(getter)) {
    return true;
  }
  try {
    const value = owner[key];
    return value === null || typeof value !== 'object' || encryptingCollection(value) !== undefined;
  } catch {
    return false; // a getter that needs more context: checked when it is used
  }
}

/** The encrypting collections made for each model, by the collection they are in front of. */
const collectionsOf = new WeakMap<object, WeakMap<object, any>>();

/** `value` with encryption in front, or as it is when it encrypts already. */
function withEncryption(value: any, model: any): any {
  if (value === null || typeof value !== 'object' || encryptingCollection(value)) {
    return value;
  }
  let made = collectionsOf.get(model);
  if (!made) {
    made = new WeakMap();
    collectionsOf.set(model, made);
  }
  let proxy = made.get(value);
  if (!proxy) {
    proxy = createProxy(value, model);
    made.set(value, proxy);
  }
  return proxy;
}

/** The model that an object belongs to: itself, or that of the prototype or document. */
function modelOf(receiver: any, fallback: any): any {
  const found = typeof receiver === 'function' ? receiver : receiver?.constructor;
  return typeof found === 'function' && instancesFor(found).length > 0 ? found : fallback;
}

/** Makes one place give an encrypting collection, whatever it holds or is assigned. */
function encryptPlace([owner, key]: Place, model: any): void {
  const descriptor = inheritedDescriptor(owner, key);
  const inner = descriptor?.get || descriptor?.set ? descriptor : undefined;
  let get: (this: any) => any;
  let set: ((this: any, value: any) => void) | undefined;
  if (inner) {
    // Another plugin has put a getter here. Its value is checked on every
    // read, because it can be a different collection each time. Taking the
    // value once, or leaving the getter alone (as 2.1.0 did), would let plain
    // text through.
    get = function () {
      return withEncryption(inner.get?.call(this), model);
    };
    set =
      inner.set &&
      function (value) {
        inner.set!.call(this, value);
      };
  } else {
    // An accessor, not a plain value: Mongoose 6 assigns a new, unwrapped
    // collection to `$__collection` when it creates the collection
    // (Model.createCollection, run by autoCreate). Without this, writes after
    // that assignment (bulkWrite, insertMany) would go to the database
    // unencrypted.
    let current = withEncryption(owner[key], model);
    get = () => current;
    set = function (value) {
      if (this === owner) {
        current = withEncryption(value, model);
        return;
      }
      // An object that inherits this property, such as the same model on
      // another collection (`mongoose.model(name, undefined, collection)`).
      // It gets a property of its own, as it would without this accessor.
      // Up to 2.1.0 this changed the collection of the first model, and of
      // every other model derived from it.
      Object.defineProperty(this, key, {
        configurable: true,
        enumerable: true,
        writable: true,
        value,
      });
      encryptPlace([this, key], modelOf(this, model));
    };
  }
  // Not possible on a property that is not configurable: the caller checks.
  if (
    Reflect.defineProperty(owner, key, {
      configurable: true,
      enumerable: descriptor?.enumerable ?? true,
      get,
      set,
    })
  ) {
    encryptingGetters.add(get);
  }
}

/**
 * Puts the encrypting collection in every place of the model that does not
 * have it. Returns whether all of them have it now.
 */
function encryptPlaces(model: any): boolean {
  const places = placesOf(model);
  if (places.every(isEncrypting)) {
    return true;
  }
  // Something else may have kept the same collection under another name.
  const holders = ['$__collection', 'collection'].map((key) => {
    try {
      return model[key];
    } catch {
      return undefined; // a getter that needs more context
    }
  });
  for (const owner of [model, model.prototype]) {
    for (const key of owner ? Reflect.ownKeys(owner) : []) {
      const value = Object.getOwnPropertyDescriptor(owner, key)?.value;
      if (
        value !== null &&
        typeof value === 'object' &&
        holders.includes(value) &&
        !encryptingCollection(value) &&
        !places.some((place) => place[0] === owner && place[1] === key)
      ) {
        encryptPlace([owner, key], model);
      }
    }
  }
  for (const place of places) {
    if (!isEncrypting(place)) {
      encryptPlace(place, model);
    }
  }
  return places.every(isEncrypting);
}

/**
 * Puts the encrypting collection in front of the collection of a model, in
 * every place where Mongoose keeps a reference to it. Runs when a model is
 * made and before each operation, because another plugin can replace the
 * collection at any time.
 *
 * Fails closed: when a place cannot be changed, the operation is refused, so
 * nothing is stored unencrypted.
 */
function wrapModel(model: any): void {
  if (typeof model !== 'function') {
    return;
  }
  checkVersion(model.base?.version);
  registerBson(model.base?.mongo?.BSON);
  if (!encryptPlaces(model)) {
    throw new EncryptionConfigError(
      `The collection of the model "${model.modelName}" does not encrypt: another Mongoose plugin has ` +
        'replaced it with a property that cannot be changed. The operation was stopped, so nothing ' +
        'is stored unencrypted. Remove that plugin, or make it define the property with ' +
        '"configurable: true".',
    );
  }

  // The base model of a discriminator reads and writes the same documents.
  // Mongoose names the base only after the model was created, so this is
  // looked at again right after, and on every later call.
  const wrapBase = (): void => {
    const base = model.baseModelName ? model.db?.models?.[model.baseModelName] : undefined;
    if (base && base !== model && !placesOf(base).every(isEncrypting)) {
      wrapModel(base);
    }
  };
  wrapBase();
  if (visited.has(model)) {
    return;
  }
  visited.add(model);
  queueMicrotask(() => {
    wrapBase();
    // A plugin registered after this one runs after this one. What it put in
    // front is looked at here, for `Model.collection`, which has no hooks. A
    // place that cannot be changed is reported by the first operation.
    encryptPlaces(model);
  });
  checkSchema(model.schema);

  wrapConnectionBulkWrite(model.db);

  // Models made from this one, and this one after it moved to another
  // connection, get a new collection: do the same there.
  for (const name of ['discriminator', '__subclass', 'useConnection']) {
    const create = model[name];
    if (typeof create === 'function' && !create.$__encryptionWrapped) {
      const wrapped: any = function (this: any, ...args: any[]) {
        const result = create.apply(this, args);
        wrapModel(typeof result === 'function' ? result : this);
        return result;
      };
      wrapped.$__encryptionWrapped = true;
      model[name] = wrapped;
    }
  }
  checkBeforeBulkWrite(model);
  bindInsertMany(model);
  if (model.discriminators) {
    for (const child of Object.values(model.discriminators)) {
      wrapModel(child);
    }
  }
}

/**
 * Mongoose 6 to 8 tie `insertMany()` to the model it was compiled for as soon
 * as the schema has a hook for it, which this plugin adds. A model derived
 * from that one (`mongoose.model(name, undefined, collection)`) inherits the
 * function, and its documents went to the collection of the first model. It
 * gets a function of its own, made the way Mongoose makes it.
 */
function bindInsertMany(model: any): void {
  const plain = model.base?.Model?.$__insertMany; // gone in Mongoose 9
  if (
    typeof plain === 'function' &&
    typeof model.hooks?.createWrapper === 'function' &&
    !Object.prototype.hasOwnProperty.call(model, '$__insertMany')
  ) {
    model.$__insertMany = model.hooks.createWrapper('insertMany', plain, model, {
      useErrorHandlers: true,
      numCallbackParams: 1,
    });
  }
}

/**
 * Mongoose runs hooks for `Model.bulkWrite()` since 8.2 (checked: 8.1.0 does
 * not). Before that nothing would look at the collection first, so the
 * function of the model does it.
 */
function checkBeforeBulkWrite(model: any): void {
  const [major, minor] = String(model.base?.version).split('.').map(Number);
  if (!(major < 8 || (major === 8 && minor < 2))) {
    return;
  }
  const own = Object.getOwnPropertyDescriptor(model, 'bulkWrite')?.value;
  Object.defineProperty(model, 'bulkWrite', {
    configurable: true,
    enumerable: own !== undefined,
    writable: true,
    value: function bulkWrite(this: any, ...args: any[]) {
      try {
        wrapModel(this);
      } catch (error) {
        const callback = args[args.length - 1]; // Mongoose 6
        if (typeof callback === 'function') {
          process.nextTick(callback, error);
          return undefined;
        }
        return Promise.reject(error);
      }
      return (own ?? Object.getPrototypeOf(model).bulkWrite).apply(this, args);
    },
  });
}

/**
 * `connection.bulkWrite()` (Mongoose 8.9+) casts operations of any model and
 * sends them through the MongoDB client, never through the model's
 * collection, so they would be stored unencrypted. Operations of models that
 * use the plugin are refused, with the replacement named. Wrapped where the
 * method is defined (the Connection prototype), so every connection is
 * covered: `createConnection()`, `useDb()`, and models of other connections.
 */
function wrapConnectionBulkWrite(connection: any): void {
  let owner = connection;
  while (owner && !Object.prototype.hasOwnProperty.call(owner, 'bulkWrite')) {
    owner = Object.getPrototypeOf(owner);
  }
  const original = owner?.bulkWrite;
  if (typeof original !== 'function' || original.$__encryptionWrapped) {
    return;
  }
  const wrapped: any = function (this: any, given: unknown, ...rest: unknown[]) {
    try {
      // Mongoose reads the operations again after this check, so it gets
      // copies made here, each with its model read once and resolved the way
      // Mongoose resolves it: what was checked is what is sent. Any iterable
      // or array-like is read once (a generator is not used up before).
      if (given === null || given === undefined) {
        return original.call(this, given, ...rest); // Mongoose's own error
      }
      const container = typeof given === 'object' || typeof given === 'function';
      const listed =
        container && Symbol.iterator in (given as object)
          ? Array.from(given as Iterable<unknown>)
          : container && typeof (given as any).length === 'number'
            ? Array.from(given as ArrayLike<unknown>)
            : undefined;
      if (!listed) {
        // Nothing unchecked reaches Mongoose, whatever shape it accepts.
        throw new UnsupportedOperationError(
          'connection.bulkWrite() takes an array of operations here (with encrypted models in use).',
        );
      }
      const ops = listed.map((op) => {
        if (op === null || (typeof op !== 'object' && typeof op !== 'function')) {
          return op;
        }
        const named = (op as any).model;
        let target = named;
        if (typeof named === 'string') {
          try {
            target = this.model(named);
          } catch {
            target = undefined; // Mongoose fails on it too
          }
        }
        if (typeof target === 'function' && instancesFor(target).length > 0) {
          throw new UnsupportedOperationError(
            `connection.bulkWrite() sends the operations of "${target.modelName}" past the encryption. ` +
              `Use ${target.modelName}.bulkWrite() instead.`,
          );
        }
        return { ...(op as object), model: typeof target === 'function' ? target : named };
      });
      return original.call(this, ops, ...rest);
    } catch (error) {
      // The original is async: errors arrive as a rejection either way.
      return Promise.reject(error);
    }
  };
  wrapped.$__encryptionWrapped = true;
  owner.bulkWrite = wrapped;
}

/** Models that were looked at, so that related models do not loop. */
const visited = new WeakSet<object>();

/** Refuses schemas on which encryption would silently not work. */
function checkSchema(schema: any): void {
  const instances = instancesOf(schema);
  // A discriminator gets the uses of the plugin of its base when it is
  // created: one field encrypted by two of them would be encrypted twice.
  for (let index = 0; index < instances.length; index++) {
    for (const leaf of instances[index].engine.paths.leaves) {
      for (const other of instances.slice(index + 1)) {
        if (relate(other.engine.paths.root, leaf.path).kind !== 'none') {
          throw new EncryptionConfigError(
            `The field "${leaf.path}" is encrypted by two uses of the plugin (for example on a ` +
              'discriminator and its base). Encrypt each field with one use of the plugin.',
          );
        }
      }
    }
  }
  // With encryptAllExcept, the fields were read from the schema the plugin
  // was added to. A discriminator adds fields of its own, which would be
  // stored readable: refuse that instead of leaking them.
  for (const instance of instances) {
    if (!instance.except) {
      continue;
    }
    // A field is fine when some use of the plugin encrypts it or lists it
    // as readable (a discriminator lists its own fields on its own schema).
    const missing = allFieldsExcept(schema, instance.except).filter(
      (path) =>
        instances.every((each) => relate(each.engine.paths.root, path).kind !== 'leaf') &&
        !instances.some((each) =>
          each.except?.some((item) => path === item || path.startsWith(`${item}.`)),
        ),
    );
    if (missing.length > 0) {
      throw new EncryptionConfigError(
        `The fields ${missing.map((path) => `"${path}"`).join(', ')} are not covered by "encryptAllExcept": ` +
          'they were added after the plugin (for example by a discriminator). Add the plugin to that ' +
          'schema too, or list them in "encryptAllExcept" to keep them readable.',
      );
    }
  }
  // An index on an encrypted field would index the encrypted text, which is
  // different every time: a unique index, for one, would never reject.
  const indexes: any[] = typeof schema.indexes === 'function' ? schema.indexes() : [];
  for (const [fields] of indexes) {
    for (const path of Object.keys(fields ?? {})) {
      for (const instance of instances) {
        const kind = relate(instance.engine.paths.root, path).kind;
        if (kind === 'leaf' || kind === 'inside') {
          throw new EncryptionConfigError(
            `The encrypted field "${path}" has an index, which cannot work on encrypted values. ` +
              'Remove "index" and "unique" from the field; to search it or keep it unique, list it in "searchable"' +
              (instance.except ? '; or keep it readable by adding it to "encryptAllExcept".' : '.'),
          );
        }
      }
    }
  }
  const lookInside = (parent: any, seen: Set<any>): void => {
    for (const child of parent.childSchemas ?? []) {
      if (!child?.schema || seen.has(child.schema)) {
        continue;
      }
      seen.add(child.schema);
      if (instancesOf(child.schema).length > 0) {
        throw new EncryptionConfigError(SUBDOCUMENT_MESSAGE);
      }
      lookInside(child.schema, seen);
    }
  };
  lookInside(schema, new Set());
}

const SUBDOCUMENT_MESSAGE =
  'The encryption plugin was added to a schema that is used for subdocuments. ' +
  'Add it to the schema of the model instead, and list the fields with their full path, ' +
  'for example "contacts.phone".';

/**
 * The collection of a model below the encryption, for reading and writing
 * stored values. Something another plugin put in front of the encrypting
 * collection is skipped too: through it, `reencryptAll()` would encrypt
 * values that are encrypted already.
 */
function realCollection(model: any): any {
  const collection = model.$__collection ?? model.collection;
  const encrypting = encryptingCollection(collection);
  return encrypting ? proxied.get(encrypting) : collection;
}

/**
 * Applies the 1.x leniency to `encodedFields`: 1.x accepted an empty list,
 * duplicates and paths the schema does not declare (a strict schema drops
 * such fields, so 1.x encrypted nothing there). Those are dropped with a
 * warning instead of rejecting a configuration that used to start.
 * Returns `undefined` when nothing is left to encrypt.
 */
function lenientV1Fields(schema: any, fields: unknown): string[] | undefined {
  if (!Array.isArray(fields)) {
    return fields as string[];
  }
  const kept: string[] = [];
  for (const path of fields) {
    if (kept.includes(path)) {
      warnOnce(
        WarningCodes.IGNORED_OPTION,
        `mongoose-encryption-decryption: "${path}" is listed twice in "encodedFields"; the duplicate is ignored.`,
        false,
        `dup:${path}`,
      );
      continue;
    }
    let declared = true;
    try {
      // Pure check of this one path: compiling has no side effects without
      // searchable fields.
      compilePaths(schema, [path], {});
    } catch (error) {
      declared = !isUnknownPathError(error);
    }
    if (!declared) {
      warnOnce(
        WarningCodes.IGNORED_OPTION,
        `mongoose-encryption-decryption: "${path}" in "encodedFields" is not in the schema and is ignored. ` +
          'Declare the field, or remove it from the list.',
        false,
        `unknown:${path}`,
      );
      continue;
    }
    kept.push(path);
  }
  if (kept.length === 0) {
    warnOnce(
      WarningCodes.IGNORED_OPTION,
      'mongoose-encryption-decryption: "encodedFields" lists no field of the schema; nothing is encrypted.',
      false,
      'empty',
    );
    return undefined;
  }
  return kept;
}

/** The options that decide how values are encrypted, shared with the standalone cipher. */
export type EngineOptions = Pick<
  EncryptionOptions,
  | 'keys'
  | 'keyProvider'
  | 'privateKey'
  | 'searchable'
  | 'searchKey'
  | 'requireEncrypted'
  | 'legacy'
  | 'bindToDocument'
>;

/**
 * Builds the engine of one schema: checks the key options, compiles the
 * paths and decides where the key ring comes from (fixed keys, or the
 * current keys of a key provider).
 *
 * @param registerIndexes - Declare the indexes of searchable fields on the
 *   schema (the plugin); the standalone cipher must not change a schema.
 * @param derived - The field list came from `encryptAllExcept`.
 */
export function buildEngine(
  schema: any,
  fieldList: string[],
  options: EngineOptions,
  writeFormat: WriteFormat,
  registerIndexes = true,
  derived = false,
  tenantKeys?: TenantKeysOption,
): { engine: Engine; writesLegacy: boolean } {
  if (options.requireEncrypted !== undefined && typeof options.requireEncrypted !== 'boolean') {
    throw new EncryptionConfigError('"requireEncrypted" must be true or false.');
  }
  const searchable = normalizeSearchable(options.searchable);
  const searching = Object.keys(searchable).length > 0;
  const ringOptions = {
    privateKey: options.privateKey,
    searchKey: options.searchKey,
    legacy: options.legacy,
    writeFormat,
  };
  const noSearchKey = (): EncryptionConfigError =>
    new EncryptionConfigError(
      'Searchable fields need "searchKey": a second key, used only for searching.',
    );

  let keys: KeyRing | (() => KeyRing);
  let writesLegacy: boolean;
  // Registered once the engine exists, so a config error later in this
  // function leaves no check behind.
  let checkKeys: ((owner: object) => void) | undefined;
  let tenant: TenantSource | undefined;
  const provider = options.keyProvider;
  if (tenantKeys !== undefined) {
    if (
      options.keys !== undefined ||
      options.keyProvider !== undefined ||
      options.privateKey !== undefined ||
      options.searchKey !== undefined
    ) {
      throw new EncryptionConfigError(
        '"tenantKeys" replaces "keys", "keyProvider", "privateKey" and "searchKey": pass only ' +
          '"tenantKeys" (each tenant\'s load() returns its keys and search key).',
      );
    }
    if (!isRecord(tenantKeys) || !isTenantKeyProvider(tenantKeys.provider)) {
      throw new EncryptionConfigError(
        '"tenantKeys" must be { field, provider } with a provider made by createTenantKeyProvider().',
      );
    }
    const tenantProvider = tenantKeys.provider;
    checkTenantField(schema, tenantKeys.field, fieldList, derived);
    // Checked now with a stand-in key, so a broken config fails at startup.
    writesLegacy = new KeyRing({ ...ringOptions, keys: [{ id: 'probe', key: Buffer.alloc(32) }] })
      .writeLegacy;
    const ringFor = (material: { keys: KeyInput[]; searchKey?: SearchKeyInput }): KeyRing => {
      const ring = new KeyRing({
        ...ringOptions,
        keys: material.keys,
        searchKey: material.searchKey,
      });
      if (searching && !ring.canSearch) {
        throw new EncryptionConfigError(
          'Searchable fields need a search key per tenant: return { keys, searchKey } from load().',
        );
      }
      return ring;
    };
    checkKeys = (owner) =>
      addTenantKeyCheck(tenantProvider, owner, (material) => {
        ringFor(material);
      });
    // One ring per loaded key set; a new load is a new object, so a reload
    // builds a new ring and an evicted tenant's ring can be collected.
    const rings = new WeakMap<TenantMaterial, KeyRing>();
    const tenantType = schema.path(tenantKeys.field);
    tenant = {
      path: tenantKeys.field,
      name: tenantText,
      ready: (name) => tenantProvider.ready(name),
      cast: (value) => {
        try {
          return typeof tenantType?.applySetters === 'function'
            ? tenantType.applySetters(value, undefined)
            : value;
        } catch {
          return value;
        }
      },
      ring: (name) => {
        const material = tenantMaterial(tenantProvider, name);
        let ring = rings.get(material);
        if (!ring) {
          ring = ringFor(material);
          rings.set(material, ring);
        }
        return ring;
      },
    };
    keys = () => {
      throw new KeysUnavailableError('With "tenantKeys", the keys depend on the tenant.');
    };
  } else if (provider !== undefined) {
    if (!isKeyProvider(provider)) {
      throw new EncryptionConfigError('"keyProvider" must be made with createKeyProvider().');
    }
    if (options.keys !== undefined) {
      throw new EncryptionConfigError('Pass "keys" or "keyProvider", not both.');
    }
    // Everything but the keys themselves is checked now, with a stand-in
    // key, so a broken config fails at startup and not at the first load.
    const probe = new KeyRing({
      ...ringOptions,
      keys: [{ id: 'probe', key: Buffer.alloc(32) }],
    });
    writesLegacy = probe.writeLegacy;
    const ringFor = (material: { keys: KeyInput[]; searchKey?: SearchKeyInput }): KeyRing => {
      const ring = new KeyRing({
        ...ringOptions,
        keys: material.keys,
        searchKey: options.searchKey ?? material.searchKey,
      });
      if (searching && !ring.canSearch) {
        throw noSearchKey();
      }
      return ring;
    };
    checkKeys = (owner) =>
      addKeyCheck(provider, owner, (material) => {
        ringFor(material);
      });
    let cached: { version: number; ring: KeyRing } | undefined;
    keys = () => {
      const material = currentKeys(provider);
      if (cached?.version !== material.version) {
        cached = { version: material.version, ring: ringFor(material) };
      }
      return cached.ring;
    };
  } else {
    const ring = new KeyRing({ ...ringOptions, keys: options.keys });
    if (searching && !ring.canSearch) {
      throw noSearchKey();
    }
    keys = ring;
    writesLegacy = ring.writeLegacy;
  }

  const bind: BindingMode = options.bindToDocument ?? false;
  if (bind !== true && bind !== false && bind !== 'require') {
    throw new EncryptionConfigError('"bindToDocument" must be true, false or "require".');
  }
  if (bind && writesLegacy) {
    throw new EncryptionConfigError(
      '"bindToDocument" needs the v2 format: the 1.x format cannot bind values to a document. ' +
        "Set writeFormat: 'v2' (1.2.x then cannot read new values).",
    );
  }
  let paths;
  try {
    paths = compilePaths(schema, fieldList, searchable, registerIndexes);
  } catch (error) {
    if (derived && error instanceof EncryptionConfigError) {
      // The user did not list this field: say how to keep it readable.
      throw new EncryptionConfigError(
        `${error.message} With "encryptAllExcept", list it there to keep it readable.`,
      );
    }
    throw error;
  }
  const engine = new Engine(keys, paths, options.requireEncrypted === true, bind, tenant);
  checkKeys?.(engine);
  return { engine, writesLegacy };
}

/**
 * The tenant field must exist, be at the top level, hold a value that names
 * a tenant, and stay readable: an encrypted tenant id could not choose the
 * keys that decrypt it.
 */
function checkTenantField(
  schema: any,
  field: unknown,
  fieldList: string[],
  derived: boolean,
): void {
  if (
    typeof field !== 'string' ||
    field.length === 0 ||
    field.includes('.') ||
    field.startsWith('$')
  ) {
    throw new EncryptionConfigError(
      '"tenantKeys.field" must be the name of a top-level field, for example "tenantId".',
    );
  }
  const type = typeof schema.path === 'function' ? schema.path(field) : undefined;
  if (!type) {
    throw new EncryptionConfigError(
      `"tenantKeys.field" ("${field}") is not a field of the schema.`,
    );
  }
  if (!['String', 'Number', 'ObjectId', 'ObjectID'].includes(type.instance)) {
    throw new EncryptionConfigError(
      `"tenantKeys.field" ("${field}") must be a String, Number or ObjectId field.`,
    );
  }
  if ((fieldList ?? []).includes(field)) {
    throw new EncryptionConfigError(
      `"${field}" holds the tenant id (tenantKeys) and cannot be encrypted` +
        (derived ? ': list it in "encryptAllExcept".' : '.'),
    );
  }
}

const OPTION_NAMES = new Set([
  'fields',
  'encodedFields',
  'encryptAllExcept',
  'keys',
  'keyProvider',
  'privateKey',
  'writeFormat',
  'searchable',
  'searchKey',
  'requireEncrypted',
  'legacy',
  'bindToDocument',
  'tenantKeys',
]);

/**
 * Refuses option names the plugin does not know. A misspelled protection
 * (`bindToDocumnet: true`, `requireEncrytped: true`) would otherwise be
 * silently off. 1.x ignored unknown options, so a 1.x-style config
 * (`encodedFields`) only gets a `MED_CFG001` warning.
 */
function checkOptionNames(options: object): void {
  for (const name of Object.keys(options)) {
    if (OPTION_NAMES.has(name)) {
      continue;
    }
    if ((options as EncryptionOptions).encodedFields !== undefined) {
      warnOnce(
        WarningCodes.IGNORED_OPTION,
        `mongoose-encryption-decryption: the option "${name}" is unknown and ignored.`,
        false,
        `option:${name}`,
      );
      continue;
    }
    throw new EncryptionConfigError(
      `Unknown option "${name}". Check the spelling; the options are: ${[...OPTION_NAMES].join(', ')}.`,
    );
  }
}

const ownStatics = new WeakSet<object>();

/**
 * Adds a static that did not exist in 2.0: a schema that has its own static
 * of this name keeps it, or a minor update would silently replace it.
 */
function addStatic(schema: any, name: string, fn: (this: any, ...args: any[]) => unknown): void {
  const existing = schema.statics[name];
  if (existing === undefined || ownStatics.has(existing)) {
    ownStatics.add(fn);
    schema.static(name, fn);
  }
}

/** Checks the options of `decryptAll`; returns the chosen fields, if not all. */
function checkDecryptAll(model: any, options: DecryptAllOptions): Set<string> | undefined {
  if (options.confirmPlaintext !== true && options.dryRun !== true) {
    throw new EncryptionConfigError(
      'decryptAll() writes readable values to the database. Pass "confirmPlaintext: true" to do ' +
        'that, or "dryRun: true" to only count.',
    );
  }
  const uses = instancesFor(model);
  let only: Set<string> | undefined;
  if (options.fields !== undefined) {
    if (!Array.isArray(options.fields) || options.fields.length === 0) {
      throw new EncryptionConfigError('"fields" must be a list of encrypted fields.');
    }
    const encrypted = new Set(uses.flatMap((use) => use.engine.paths.leaves.map((l) => l.path)));
    for (const field of options.fields) {
      if (!encrypted.has(field)) {
        // A misspelled field would stay encrypted without anyone noticing.
        throw new EncryptionConfigError(`"${String(field)}" is not an encrypted field.`);
      }
    }
    only = new Set(options.fields);
  }
  const strict = uses.find(
    (use) =>
      use.engine.requireEncrypted &&
      use.engine.paths.leaves.some((leaf) => only === undefined || only.has(leaf.path)),
  );
  if (strict && options.dryRun !== true) {
    throw new EncryptionConfigError(
      'decryptAll() with "requireEncrypted: true" would leave values the model refuses to read. ' +
        'Remove "requireEncrypted" first.',
    );
  }
  return only;
}

/** Documents read and written per round trip by the statics that go through all of them. */
const DEFAULT_BATCH = 500;

/** The documents of a model as they are stored, for the statics that go through all of them. */
function storedDocuments(model: any, options: EncryptionStatusOptions): AsyncIterable<any> {
  const batchSize = options.batchSize ?? DEFAULT_BATCH;
  if (!Number.isInteger(batchSize) || batchSize < 1) {
    throw new EncryptionConfigError('"batchSize" must be a positive integer.');
  }
  const filter: Record<string, unknown> = { ...(options.filter ?? {}) };
  // A discriminator shares its collection: only its own documents.
  const mapping = model.schema.discriminatorMapping;
  if (mapping && !mapping.isRoot && mapping.key) {
    filter[mapping.key] = mapping.value;
  }
  // In _id order, so that a run can be resumed after lastId.
  return realCollection(model).find(filter, { batchSize, sort: { _id: 1 } });
}

/**
 * Goes through the stored documents of a model and writes what `plan` says
 * for each: the loop of `reencryptAll` and `decryptAll`.
 */
async function rewriteAll(
  model: any,
  options: ReencryptOptions,
  plan: (use: Instance, stored: any) => StoredChange | undefined,
): Promise<ReencryptResult> {
  const collection = realCollection(model);
  const result: ReencryptResult = {
    scanned: 0,
    updated: 0,
    skipped: 0,
    failed: 0,
    failedIds: [],
  };
  // Written in batches: one round trip (and one wait for the journal) for
  // many documents instead of one each. In order, so a write that MongoDB
  // refuses, such as a duplicate, stops the run at that document.
  const batchSize = options.batchSize ?? DEFAULT_BATCH;
  let writes: object[] = [];
  const flush = async (): Promise<void> => {
    if (writes.length === 0) {
      return;
    }
    const sent = writes;
    writes = [];
    const outcome = await collection.bulkWrite(sent, { ordered: true });
    result.updated += outcome.modifiedCount;
    result.skipped += sent.length - outcome.modifiedCount;
  };
  for await (const stored of storedDocuments(model, options)) {
    result.scanned++;
    result.lastId = stored._id;
    const set: Record<string, unknown> = {};
    const unset: Record<string, ''> = {};
    const expected: Record<string, unknown> = {};
    try {
      const uses = instancesFor(model, stored);
      await loadTenantKeys(uses, stored);
      for (const use of uses) {
        const change = plan(use, stored);
        if (change) {
          Object.assign(set, change.set);
          Object.assign(unset, change.unset);
          Object.assign(expected, change.expected);
        }
      }
    } catch (error) {
      publishDecryptError(error, model.modelName);
      if (!options.continueOnError || !(error instanceof EncryptionError)) {
        await flush(); // what was done before this document stays done
        throw error;
      }
      result.failed++;
      if (result.failedIds.length < 100) {
        result.failedIds.push(stored._id);
      }
      continue;
    }
    const update: Record<string, unknown> = {};
    if (Object.keys(set).length > 0) {
      update.$set = set;
    }
    if (Object.keys(unset).length > 0) {
      update.$unset = unset;
    }
    if (Object.keys(update).length === 0) {
      continue;
    }
    if (options.dryRun) {
      result.updated++;
      continue;
    }
    // The old values are part of the filter: a document that was changed
    // in the meantime is left alone and counted as skipped.
    writes.push({ updateOne: { filter: { _id: stored._id, ...expected }, update } });
    if (writes.length >= batchSize) {
      await flush();
    }
  }
  await flush();
  return result;
}

function summary(model: any, options: ReencryptOptions, result: ReencryptResult): ReencryptEvent {
  return {
    model: model.modelName,
    scanned: result.scanned,
    updated: result.updated,
    skipped: result.skipped,
    failed: result.failed,
    dryRun: options.dryRun === true,
  };
}

/**
 * Fields that another use of the plugin on this schema already encrypts
 * would be encrypted twice (for example by a global `mongoose.plugin()` and
 * the schema's own), and with different keys never read back. Refused, or
 * for a 1.x-style config dropped with a `MED_CFG001` warning.
 */
function withoutOverlaps(schema: any, fields: string[], lenient: boolean): string[] {
  const existing = instancesOf(schema);
  if (existing.length === 0) {
    return fields;
  }
  const kept: string[] = [];
  for (const path of fields) {
    const owner = existing.find(
      (each) =>
        relate(each.engine.paths.root, path).kind !== 'none' ||
        each.engine.paths.leaves.some((leaf) => leaf.path.startsWith(`${path}.`)),
    );
    if (!owner) {
      kept.push(path);
      continue;
    }
    if (!lenient) {
      throw new EncryptionConfigError(
        `The field "${path}" is already encrypted by another use of the plugin on this schema ` +
          '(for example a global mongoose.plugin()). Encrypt each field with one use of the plugin.',
      );
    }
    warnOnce(
      WarningCodes.IGNORED_OPTION,
      `mongoose-encryption-decryption: "${path}" is already encrypted by another use of the plugin on this schema; it is not encrypted twice.`,
      false,
      `overlap:${path}`,
    );
  }
  return kept;
}

/**
 * Mongoose plugin that encrypts the listed fields before they are stored and
 * decrypts them when they are read. Works with `save`, `create`,
 * `insertMany`, `bulkWrite`, `bulkSave`, every `find*`/`update*`/`replace*`
 * query, `lean()`, `populate`, cursors, `distinct` and `aggregate`.
 *
 * @param schema - The schema of a model (not of a subdocument).
 * @param options - See {@link EncryptionOptions}.
 * @throws {@link EncryptionConfigError} (`ERR_MED_CONFIG`) when the options
 *   are invalid: no key, a malformed key, an unknown field (with `fields`),
 *   overlapping fields, or a searchable field without a search key.
 * @example
 * ```ts
 * import { Schema, model } from 'mongoose';
 * import { mongooseEncryptionDecryption } from 'mongoose-encryption-decryption';
 *
 * const schema = new Schema({ name: String, email: String });
 * schema.plugin(mongooseEncryptionDecryption, {
 *   fields: ['email'],
 *   // A fixed key from your secret store: a key generated at startup would
 *   // make data written before a restart unreadable.
 *   keys: [{ id: 'k1', key: process.env.FIELD_KEY! }],
 * });
 * const User = model('User', schema);
 * ```
 * @since 1.0.0
 */
export function mongooseEncryptionDecryption(schema: any, options: EncryptionOptions): void {
  if (!options || typeof options !== 'object') {
    throw new EncryptionConfigError(
      'Pass the options: at least "fields" and "keys" (or "privateKey").',
    );
  }
  checkOptionNames(options);
  const lists = [options.fields, options.encodedFields, options.encryptAllExcept].filter(
    (list) => list !== undefined,
  );
  if (lists.length > 1) {
    throw new EncryptionConfigError(
      'Pass only one of "fields", "encodedFields" or "encryptAllExcept", not both.',
    );
  }
  let fieldList = options.fields;
  if (options.encryptAllExcept !== undefined) {
    fieldList = allFieldsExcept(schema, options.encryptAllExcept);
  }
  if (fieldList === undefined && options.encodedFields !== undefined) {
    fieldList = lenientV1Fields(schema, options.encodedFields);
    if (fieldList !== undefined) {
      fieldList = withoutOverlaps(schema, fieldList, true);
      if (fieldList.length === 0) {
        fieldList = undefined;
      }
    }
    if (fieldList === undefined) {
      // 1.x started with an empty list and encrypted nothing. Keep that, but
      // still check the other options, so a broken config is not hidden until
      // a field is added.
      if (options.keyProvider === undefined && options.tenantKeys === undefined) {
        new KeyRing({
          keys: options.keys,
          privateKey: options.privateKey,
          legacy: options.legacy,
          writeFormat: options.writeFormat,
        });
      } else if (options.keyProvider !== undefined && !isKeyProvider(options.keyProvider)) {
        throw new EncryptionConfigError('"keyProvider" must be made with createKeyProvider().');
      }
      if (
        options.bindToDocument !== undefined &&
        ![true, false, 'require'].includes(options.bindToDocument as never)
      ) {
        throw new EncryptionConfigError('"bindToDocument" must be true, false or "require".');
      }
      if (options.requireEncrypted !== undefined && typeof options.requireEncrypted !== 'boolean') {
        throw new EncryptionConfigError('"requireEncrypted" must be true or false.');
      }
      if (Object.keys(normalizeSearchable(options.searchable)).length > 0) {
        throw new EncryptionConfigError(
          '"searchable" lists fields, but "encodedFields" encrypts none of this schema.',
        );
      }
      return;
    }
  }
  // Rollback safety only matters for a config that 1.2.x itself can run:
  // `encodedFields` + `privateKey`, no `keys`. Everything else is new in v2.
  const usesKeys =
    (Array.isArray(options.keys) && options.keys.length > 0) ||
    options.keyProvider !== undefined ||
    options.tenantKeys !== undefined;
  const v1Config =
    options.encodedFields !== undefined &&
    options.privateKey !== undefined &&
    !usesKeys &&
    options.legacy !== false;
  const writeFormat: WriteFormat = options.writeFormat ?? (v1Config ? 'v1' : 'v2');
  if (options.encodedFields === undefined) {
    withoutOverlaps(schema, fieldList ?? [], false);
  }
  const { engine, writesLegacy } = buildEngine(
    schema,
    fieldList as string[],
    options,
    writeFormat,
    true,
    options.encryptAllExcept !== undefined,
    options.tenantKeys,
  );
  if (writesLegacy && options.writeFormat === undefined) {
    warnOnce(
      WarningCodes.LEGACY_WRITE,
      'mongoose-encryption-decryption: new values are written in the 1.x format (AES-256-CBC, ' +
        'no integrity check) so that you can roll back to 1.2.x. Once you no longer need to, set ' +
        '"writeFormat: \'v2\'" (authenticated AES-256-GCM) and run Model.reencryptAll(). ' +
        'Set "writeFormat: \'v1\'" to keep the current format and silence this warning. ' +
        // A full link: the installed package ships the README, not docs/.
        'See https://github.com/ismail-bs/mongoose-encryption-decryption/blob/HEAD/docs/MIGRATION.md',
    );
  }
  const instance: Instance = {
    engine,
    except: options.encryptAllExcept ? [...options.encryptAllExcept] : undefined,
    readable: options.encryptAllExcept
      ? readableUnder(schema, options.encryptAllExcept)
      : undefined,
  };
  schema.static(`${REGISTRY_PREFIX}${String(++sequence).padStart(8, '0')}`, () => instance);
  registryCache.delete(schema);
  if (engine.tenant) {
    // Mongoose adds the fields of `shardKey` to the filter of save() and of
    // deleting a document, with the values the document was loaded with. That
    // is how a save() names its tenant, so its values get the tenant's keys.
    const shardKey = schema.get('shardKey');
    schema.set('shardKey', {
      ...(isPlainObject(shardKey) ? shardKey : {}),
      [engine.tenant.path]: 1,
    });
  }

  // -------------------------------------------------------------------------
  // Statics. They look up the instances when they are called, so they cover
  // every use of the plugin on the schema of the model.
  // -------------------------------------------------------------------------

  schema.static('encryptFields', function (this: any, data: any) {
    const encrypt = (item: any): any => {
      let copy = item;
      for (const each of instancesFor(this, item)) {
        copy = each.engine.encryptDocument(each.engine.paths.root, copy, true);
      }
      return copy;
    };
    return Array.isArray(data) ? data.map(encrypt) : encrypt(data);
  });

  schema.static('decryptFields', function (this: any, data: any) {
    for (const item of Array.isArray(data) ? data : [data]) {
      reveal(this, item, false, 'decryptFields');
    }
    return data;
  });

  const hashesOf = (model: any, path: string, value: unknown, tenantId?: unknown): string[] => {
    for (const each of instancesFor(model)) {
      const leaf = each.engine.paths.leaves.find((candidate) => candidate.path === path);
      if (leaf?.searchable) {
        const engine = each.engine;
        // With tenantKeys, each tenant has its own search hashes.
        return engine.tenant && tenantId !== undefined
          ? engine.inTenantOf({ [engine.tenant.path]: tenantId }, () =>
              engine.blindIndexes(leaf, value),
            )
          : engine.blindIndexes(leaf, value);
      }
    }
    throw new EncryptionConfigError(`The field "${path}" is not searchable.`);
  };

  schema.static(
    'blindIndex',
    function (this: any, path: string, value: unknown, tenantId?: unknown) {
      return hashesOf(this, path, value, tenantId)[0];
    },
  );

  addStatic(
    schema,
    'blindIndexes',
    function (this: any, path: string, value: unknown, tenantId?: unknown) {
      return hashesOf(this, path, value, tenantId);
    },
  );

  schema.static(
    'reencryptAll',
    async function (this: any, options: ReencryptOptions = {}): Promise<ReencryptResult> {
      const result = await rewriteAll(this, options, (each, stored) =>
        each.engine.planReencryption(stored),
      );
      publish(DiagnosticChannels.REENCRYPT, summary(this, options, result));
      return result;
    },
  );

  addStatic(
    schema,
    'decryptAll',
    async function (this: any, options: DecryptAllOptions = {}): Promise<ReencryptResult> {
      const only = checkDecryptAll(this, options);
      const result = await rewriteAll(this, options, (each, stored) =>
        each.engine.planDecryption(stored, only),
      );
      publish(DiagnosticChannels.DECRYPT_ALL, {
        ...summary(this, options, result),
        fields: only && [...only],
      } satisfies DecryptAllEvent);
      return result;
    },
  );

  addStatic(
    schema,
    'encryptionStatus',
    async function (this: any, options: EncryptionStatusOptions = {}): Promise<EncryptionStatus> {
      const counts = new Map<string, { status: FieldStatus; keys: Map<string, number> }>();
      const of = (path: string) => {
        let entry = counts.get(path);
        if (!entry) {
          entry = { status: { plain: 0, v1: 0, keys: {}, bound: 0 }, keys: new Map() };
          counts.set(path, entry);
        }
        return entry;
      };
      for (const each of instancesFor(this)) {
        each.engine.paths.leaves.forEach((leaf) => of(leaf.path));
      }
      let scanned = 0;
      for await (const stored of storedDocuments(this, options)) {
        scanned++;
        for (const each of instancesFor(this, stored)) {
          each.engine.inspect(stored, (path, form) => {
            const { status, keys } = of(path);
            if (form.keyId !== undefined) {
              keys.set(form.keyId, (keys.get(form.keyId) ?? 0) + 1);
              status.bound += form.bound ? 1 : 0;
            } else {
              status[form.v1 ? 'v1' : 'plain']++;
            }
          });
        }
      }
      // Key ids come from stored data: a Map and fromEntries keep one named
      // "__proto__" an ordinary entry.
      const fields = Object.fromEntries(
        [...counts].map(([path, { status, keys }]) => [
          path,
          { ...status, keys: Object.fromEntries(keys) },
        ]),
      );
      return { scanned, fields };
    },
  );

  if (engine.tenant && typeof schema.statics[TENANT_HOOKS_FLAG] !== 'function') {
    schema.static(TENANT_HOOKS_FLAG, () => true);
    installTenantHooks(schema);
  }

  if (typeof schema.statics[HOOKS_FLAG] === 'function') {
    // Another use of the plugin on this schema has installed the hooks.
    return;
  }
  schema.static(HOOKS_FLAG, () => true);

  // -------------------------------------------------------------------------
  // Hooks. They do not encrypt. They make sure that the model in use has the
  // encrypting collection, however its schema got to it and whatever another
  // plugin did to it (or refuse the operation), and prepare arrays.
  // -------------------------------------------------------------------------

  function refuseSubdocument(doc: any): void {
    if (doc.$isSubdocument) {
      throw new EncryptionConfigError(
        'The encryption plugin was added to a schema that is used for subdocuments. ' +
          'Add it to the schema of the model instead, and list the fields with their full path, ' +
          'for example "contacts.phone".',
      );
    }
  }

  schema.on('init', wrapModel);

  // The check of the collection comes first, in hooks of its own.
  const checkQuery = alwaysRun(function (this: any) {
    wrapModel(this.model);
    // A query keeps the collection it was created with.
    const collection = this.model.$__collection;
    if (this.mongooseCollection && !encryptingCollection(this.mongooseCollection)) {
      this.mongooseCollection = collection;
    }
    if (this._collection?.collection && !encryptingCollection(this._collection.collection)) {
      this._collection.collection = collection;
    }
  });
  schema.pre(QUERY_HOOKS as any, QUERY_ONLY, checkQuery);
  schema.pre(['update', 'remove'] as any, QUERY_ONLY, checkQuery); // Mongoose 6
  const checkModel = alwaysRun(function (this: any, first: any) {
    wrapModel(this);
    if (typeof first === 'function') {
      first();
    }
  });
  schema.pre('insertMany', checkModel);
  schema.pre('bulkWrite', checkModel); // before Mongoose 8.2: checkBeforeBulkWrite
  schema.pre(
    'aggregate',
    alwaysRun(function (this: any) {
      wrapModel(typeof this.model === 'function' ? this.model() : this._model);
    }),
  );
  schema.pre(
    'save',
    alwaysRun(function (this: any) {
      refuseSubdocument(this);
      wrapModel(this.constructor);
    }),
  );

  schema.pre('validate', function (this: any) {
    refuseSubdocument(this);
  });

  schema.post('init', function (this: any) {
    refuseSubdocument(this);
  });

  schema.pre('save', function (this: any) {
    refuseSubdocument(this);
    // Again: with a method named "save" on the schema, Mongoose leaves out
    // the hook above, as it does with its own.
    wrapModel(this.constructor);
    for (const each of instancesOf(this.$__schema ?? this.schema)) {
      each.engine.normalizeArrays(this);
    }
  });

  schema.pre(QUERY_HOOKS as any, QUERY_ONLY, function (this: any) {
    // Encrypted results must stay plain objects: a Mongoose document of
    // them could be saved, and its encrypted text would then be encrypted
    // again as if it were the value (data that no key reads back).
    const options = typeof this.getOptions === 'function' ? this.getOptions() : this.options;
    if (skipsDecryption(options)) {
      // Only reads that return documents can return them as stored; for
      // distinct, counts, updates and deletes the option would be ignored
      // (distinct would return plain text to an export that must not).
      if (this.op !== 'find' && this.op !== 'findOne') {
        throw new UnsupportedOperationError(
          `"decrypt: false" is only for reads: find, findOne and aggregate (not ${String(this.op)}).`,
        );
      }
      const lean =
        typeof this.mongooseOptions === 'function'
          ? this.mongooseOptions().lean
          : this._mongooseOptions?.lean;
      if (!lean) {
        throw new UnsupportedOperationError(
          '"decrypt: false" returns values as stored (encrypted): use it with lean(), so the ' +
            'results cannot be saved back by mistake.',
        );
      }
    }
  });
}
