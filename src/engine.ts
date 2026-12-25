/**
 * The engine: rewrites the plain data Mongoose exchanges with the driver.
 *
 * Responsibility: encrypt documents, transform filters, updates and
 * aggregation pipelines, decrypt results, and plan the rewriting of
 * stored documents, for one use of the plugin on one schema. Synchronous and pure: it never changes
 * what it is given and returns copies where something changes.
 * Depends on: `crypto.ts` (KeyRing), `paths.ts` (compiled field tree),
 * `diagnostics.ts`, `errors.ts`. Used by: `plugin.ts` (the collection
 * proxy and statics) and `cipher.ts`.
 *
 * Context: while one document is handled, the engine remembers its `_id`
 * (to bind values, `bindToDocument`) and its tenant (to pick the tenant's
 * key ring, `tenantKeys`). The tenant comes from the document's tenant
 * field, or from an equality in the filter of a query or update.
 */
import {
  documentBinding,
  hideKeys,
  KeyRing,
  numericBindings,
  ValueForm,
  valueForm,
} from './crypto';
import { noteDecryptError } from './diagnostics';
import { DecryptionError, UnsupportedOperationError } from './errors';
import {
  BLIND_INDEX_SUFFIX,
  CompiledPaths,
  fromMap,
  isDocument,
  isPlainObject,
  isPositional,
  isRecord,
  Leaf,
  PathNode,
  put,
  raw,
  relate,
  removeIndex,
  Relation,
  walk,
} from './paths';

/** An equality condition on a searchable field, found in a query filter. */
export interface SearchEquality {
  path: string;
  leaf: Leaf;
  value: unknown;
  /** The condition is on the start or end of the value only. */
  part?: boolean;
}

export interface UpdateContext {
  /** The update may insert a new document. */
  upsert?: boolean;
  /** Equalities on searchable fields in the filter of the update. */
  found?: SearchEquality[];
  /** The `_id` the filter names, if it names exactly one. */
  documentId?: unknown;
  /** The tenant the filter names (`tenantKeys`), if it names one. */
  tenant?: string;
}

/**
 * Where the keys come from with the `tenantKeys` option: the key ring of the
 * tenant named by a top-level field of each document.
 */
export interface TenantSource {
  /** The tenant field, a top-level path that is not encrypted. */
  path: string;
  /** The key ring of a tenant; throws `KeysUnavailableError` if not loaded. */
  ring(tenant: string): KeyRing;
  /** The text of a tenant id, or `undefined` if the value names none. */
  name(value: unknown): string | undefined;
  /** Loads the keys of a tenant (no-op when cached). */
  ready(tenant: string): Promise<void>;
  /**
   * Casts a tenant id the way the schema does (setters such as `lowercase`,
   * and the field's type), for filters Mongoose has not cast yet (hooks).
   */
  cast?(value: unknown): unknown;
}

/**
 * The tenant an equality in a filter names: `{ field: value }`,
 * `{ field: { $eq: value } }`, or one of those inside `$and`. Every document
 * the filter matches belongs to that tenant.
 */
export function tenantInFilter(filter: unknown, source: TenantSource): string | undefined {
  const data = raw(filter);
  if (!isRecord(data)) {
    return undefined;
  }
  let condition = data[source.path];
  if (isPlainObject(condition)) {
    const keys = Object.keys(condition);
    condition = keys.length === 1 && keys[0] === '$eq' ? condition.$eq : undefined;
  }
  const direct = source.name(condition);
  if (direct !== undefined) {
    return direct;
  }
  if (Array.isArray(data.$and)) {
    for (const part of data.$and) {
      const found = tenantInFilter(part, source);
      if (found !== undefined) {
        return found;
      }
    }
  }
  return undefined;
}

/**
 * How values are bound to their document: `true` writes bound values and
 * still reads unbound ones (to migrate); `'require'` also rejects unbound
 * encrypted values.
 */
export type BindingMode = boolean | 'require';

/** No document is known for the values being handled. */
const NO_ID = Symbol('no document id');

type Mode = 'set' | 'push' | 'addToSet';

const SET_OPERATORS = new Set(['$set', '$setOnInsert']);
const PUSH_OPERATORS = new Set(['$push', '$addToSet']);
const FORBIDDEN_OPERATORS = new Set([
  '$inc',
  '$mul',
  '$min',
  '$max',
  '$bit',
  '$currentDate',
  '$pull',
  '$pullAll',
]);
const PIPELINE_WRITE_STAGES = ['$set', '$addFields', '$project', '$replaceRoot', '$replaceWith'];
// Aggregation stages that keep every field at its path.
const SHAPE_KEEPING_STAGES = new Set(['$limit', '$skip', '$sample', '$unwind', '$lookup']);
// Stages that group documents by the value of an expression.
const GROUPING_STAGES = new Set(['$group', '$bucket', '$bucketAuto', '$sortByCount']);

function isOperatorObject(value: unknown): value is Record<string, any> {
  if (!isPlainObject(value)) {
    return false;
  }
  const keys = Object.keys(value);
  return keys.length > 0 && keys.every((key) => key.startsWith('$'));
}

/**
 * The changes Mongoose has recorded for an array of a document ($push,
 * $pull, ...) and not saved yet, or `undefined` for a plain array.
 */
function pendingArrayChanges(array: any): Record<string, any> | undefined {
  if (
    array === null ||
    typeof array !== 'object' ||
    typeof array.$atomics !== 'function' ||
    typeof array._registerAtomic !== 'function'
  ) {
    return undefined;
  }
  const pending = array.$atomics();
  return pending !== null && typeof pending === 'object' && Object.keys(pending).length > 0
    ? pending
    : undefined;
}

/** Whether two filter parts are the same condition (conservative). */
function sameFilter(a: unknown, b: unknown): boolean {
  if (a === b) {
    return true;
  }
  try {
    return JSON.stringify(a) === JSON.stringify(b);
  } catch {
    return false;
  }
}

function siblingPath(path: string, key: string): string {
  const at = path.lastIndexOf('.');
  return at === -1 ? key : path.slice(0, at + 1) + key;
}

/**
 * Where the hash of the value at `path` is: next to it, and for one element
 * of an array of values ("tags.0") at the same position of the hash array.
 */
function indexPathOf(path: string, leaf: Leaf): string {
  const indexKey = leaf.searchable!.indexKey;
  const last = lastSegment(path);
  return leaf.elements && isPositional(last)
    ? `${siblingPath(path.slice(0, -last.length - 1), indexKey)}.${last}`
    : siblingPath(path, indexKey);
}

/** What is stored for a searchable value: its hash, or several in an array. */
type StoredHash = string | (string | null)[];

/** Whether a value has the form of a stored hash: HMAC-SHA-256 as base64url, or an array of them. */
function isHash(value: unknown): boolean {
  return Array.isArray(value)
    ? value.some(isHash) && value.every((item) => item === null || isHash(item))
    : typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value);
}

function sameHash(a: unknown, b: StoredHash): boolean {
  return Array.isArray(b)
    ? Array.isArray(a) && a.length === b.length && b.every((hash, index) => hash === a[index])
    : a === b;
}

/**
 * A pattern for exactly the start (`^text`) or the end (`text$`) of a value,
 * or `undefined` for any other pattern.
 */
function anchored(source: string): { kind: 'prefix' | 'suffix'; text: string } | undefined {
  const match = /^(\^?)((?:[^\\^$.*+?()[\]{}|]|\\[^A-Za-z0-9])+)(\$?)$/su.exec(source);
  if (!match || (match[1] === '') === (match[3] === '')) {
    return undefined;
  }
  return {
    kind: match[1] ? 'prefix' : 'suffix',
    text: match[2].replace(/\\(.)/gsu, '$1'),
  };
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * A decrypted value with the type it had when its hash was made. MongoDB's
 * BSON returns a Double as a plain number, which has another hash: searches
 * (cast to Double by Mongoose) would no longer find a re-encrypted document.
 */
function asWritten(leaf: Leaf, value: unknown): unknown {
  if (leaf.type?.instance !== 'Double') {
    return value;
  }
  const cast = (item: unknown): unknown => (typeof item === 'number' ? leaf.type.cast(item) : item);
  return Array.isArray(value) ? value.map(cast) : cast(value);
}

/** The first encrypted field below a node, if any. */
function firstLeaf(node: PathNode): Leaf | undefined {
  for (const child of node.children.values()) {
    const found = child.leaf ?? firstLeaf(child);
    if (found) {
      return found;
    }
  }
  return undefined;
}

function lastSegment(path: string): string {
  return path.slice(path.lastIndexOf('.') + 1);
}

/** What a run over stored documents writes to one of them. */
export interface StoredChange {
  set: Record<string, unknown>;
  unset?: Record<string, ''>;
  /** The values the change is based on: written only while they are still there. */
  expected: Record<string, unknown>;
}

/**
 * Encrypts and decrypts the fields of one schema in the data that Mongoose
 * exchanges with the MongoDB driver: documents, filters, updates and
 * results, all as plain objects. It never changes what it is given; where
 * something has to change, it returns a copy.
 */
export class Engine {
  private documentId: unknown = NO_ID;
  private binding: Buffer | undefined;
  /** The tenant of the values being handled (`tenantKeys`), if known. */
  private tenantName: string | undefined;
  /** Arrays of values that an earlier `$unwind` stage split. */
  private unwound: Leaf[] = [];

  /**
   * @param keys - The key ring, or a function that returns the current one
   *   (keys loaded by a key provider can change while the process runs).
   * @param bind - Bind values to the `_id` of their document. The `_id` is
   *   used exactly as stored, never cast: casting would let an attacker bind
   *   a copied value to a document whose `_id` has another type but casts to
   *   the victim's (an ObjectId and its hex string).
   * @param tenant - With `tenantKeys`: each document's values use the key
   *   ring of the tenant its tenant field names, and `keys` is not used. A
   *   value copied into a document of another tenant fails to decrypt, since
   *   that tenant's ring does not have the key.
   */
  constructor(
    private readonly keys: KeyRing | (() => KeyRing),
    readonly paths: CompiledPaths,
    /** The `requireEncrypted` option: stored plain values are refused. */
    readonly requireEncrypted: boolean,
    readonly bind: BindingMode = false,
    readonly tenant?: TenantSource,
  ) {}

  /**
   * How often a tenant's key ring was used. The plugin compares it around an
   * update to know whether the tenant named in the filter chose the keys.
   */
  tenantRingUses = 0;

  /** The key ring in use now. */
  get ring(): KeyRing {
    if (this.tenant) {
      this.tenantRingUses += 1;
      if (this.tenantName === undefined) {
        throw new UnsupportedOperationError(
          `The encrypted fields use the keys of their tenant (tenantKeys), so they can only be read or ` +
            `written where "${this.tenant.path}" is known: in the document itself, or as an equality ` +
            `in the filter ({ ${this.tenant.path}: <tenant id> }). Keep "${this.tenant.path}" in ` +
            'projections and aggregation results.',
        );
      }
      return this.tenant.ring(this.tenantName);
    }
    return typeof this.keys === 'function' ? this.keys() : this.keys;
  }

  /**
   * Runs `fn` with the values bound to the document `id` (or to none). The
   * engine is synchronous, so a field is enough; the previous document is
   * restored after, for nested calls. `tenant` (the stored tenant id) sets
   * the tenant for `tenantKeys`; without it, the current one stays.
   */
  private withDocument<T>(id: unknown, fn: () => T, tenant?: unknown): T {
    const previous = this.documentId;
    const previousBinding = this.binding;
    const previousTenant = this.tenantName;
    this.documentId = id === undefined || id === null ? NO_ID : id;
    this.binding = undefined;
    if (this.tenant && tenant !== undefined) {
      this.tenantName = this.tenant.name(tenant);
    }
    try {
      return fn();
    } finally {
      this.documentId = previous;
      this.binding = previousBinding;
      this.tenantName = previousTenant;
    }
  }

  /** The stored tenant id of a document (`tenantKeys`), if it has one. */
  private tenantOf(data: unknown): unknown {
    return this.tenant && isRecord(data) ? data[this.tenant.path] : undefined;
  }

  /**
   * Runs `fn` for the tenant a filter names (`tenantKeys`); the current
   * tenant stays when the filter names none. Used where values are handled
   * without their documents: blind indexes of a query, `distinct` results.
   */
  inTenantOf<T>(filter: unknown, fn: () => T): T {
    const named = this.tenant ? tenantInFilter(filter, this.tenant) : undefined;
    if (named === undefined) {
      return fn();
    }
    const previous = this.tenantName;
    this.tenantName = named;
    try {
      return fn();
    } finally {
      this.tenantName = previous;
    }
  }

  /** The encoded `_id` of the current document, or `undefined` if none. */
  private currentBinding(): Buffer | undefined {
    if (this.documentId === NO_ID) {
      return undefined;
    }
    if (this.binding === undefined) {
      this.binding = documentBinding(this.documentId);
    }
    return this.binding;
  }

  /** The binding a new value of `path` gets: none unless `bind` is on. */
  private writeBinding(path: string): Buffer | undefined {
    if (!this.bind) {
      return undefined;
    }
    const binding = this.currentBinding();
    if (binding === undefined) {
      throw new UnsupportedOperationError(
        `The field "${path}" is bound to its document (bindToDocument), so it can only be written ` +
          'where the _id of the document is known: when documents are created or saved, or in an ' +
          'update whose filter is { _id: <value> }. updateMany, and upserts without _id, cannot write it.',
      );
    }
    return binding;
  }

  private encrypt(value: unknown, path: string): unknown {
    return this.ring.encrypt(value, path, this.writeBinding(path));
  }

  private decrypt(value: unknown, strict: boolean, path: string): unknown {
    if (this.tenant && this.tenantName === undefined) {
      // Without a tenant there is no key ring. Only a value that is
      // encrypted needs one: anything else is handled as a ring would.
      if (typeof value === 'string' && /^med2d?\./.test(value)) {
        void this.ring; // throws, naming the tenant field
      }
      if (strict && value !== null && value !== undefined) {
        throw new DecryptionError('Found a value that is not encrypted.');
      }
      return value;
    }
    try {
      return this.open(value, strict, path, this.bind === 'require');
    } catch (error) {
      noteDecryptError(error, path, value);
      throw error;
    }
  }

  /**
   * Decrypts one value of the current document. MongoDB returns a BigInt or
   * Double `_id` as a plain number, so a value bound to it when it was written
   * is tried with the other number types too. That does not weaken the
   * binding: to MongoDB, equal numbers are the same `_id` whatever their type,
   * so no other document of the collection can have it.
   */
  private open(value: unknown, strict: boolean, path: string, requireBound = false): unknown {
    const ring = this.ring;
    try {
      return ring.decrypt(value, strict, path, () => this.currentBinding(), requireBound);
    } catch (error) {
      if (this.documentId !== NO_ID && ring.isBound(value)) {
        for (const binding of numericBindings(this.documentId)) {
          try {
            return ring.decrypt(value, strict, path, () => binding, requireBound);
          } catch {
            // Not this type; the first error is the one to report.
          }
        }
      }
      throw error;
    }
  }

  private searchValue(leaf: Leaf, value: unknown): string {
    const normalize = leaf.searchable?.normalize;
    return this.ring.blindIndex(leaf.path, normalize ? normalize(value) : value);
  }

  /** What to store next to a value that is not null. */
  private storedHash(leaf: Leaf, value: unknown): StoredHash {
    if (leaf.elements && Array.isArray(value)) {
      // One hash per element, at its position, so that updates by position
      // and $push with $position or $slice keep both arrays in step.
      return value.map((element) => this.elementHash(leaf, element));
    }
    const { normalize, prefix, suffix } = leaf.searchable!;
    const whole = this.searchValue(leaf, value);
    if (prefix.length + suffix.length === 0) {
      return whole;
    }
    const hashes = [whole];
    const text = normalize ? normalize(value) : value;
    if (typeof text === 'string') {
      const characters = Array.from(text);
      const add = (kind: string, length: number, part: string[]): void => {
        if (characters.length >= length) {
          hashes.push(this.ring.partIndexes(leaf.path, `${kind}:${length}`, part.join(''))[0]);
        }
      };
      prefix.forEach((length) => add('prefix', length, characters.slice(0, length)));
      suffix.forEach((length) => add('suffix', length, characters.slice(-length)));
    }
    return hashes;
  }

  private elementHash(leaf: Leaf, element: unknown): string | null {
    return element === null || element === undefined ? null : this.searchValue(leaf, element);
  }

  /** Every hash a stored value can have (several while the search key changes). */
  private searchValues(leaf: Leaf, value: unknown): string[] {
    const normalize = leaf.searchable?.normalize;
    return this.ring.blindIndexes(leaf.path, normalize ? normalize(value) : value);
  }

  /** What the schema makes of a value: its setters and its cast. */
  private throughSchema(leaf: Leaf, value: unknown): unknown {
    return leaf.type && value !== null && value !== undefined
      ? leaf.type.applySetters(value, undefined)
      : value;
  }

  /**
   * The blind index of a value that did not come through Mongoose. The
   * schema setters and the cast run first, as they did on the value that
   * was stored. (Mongoose has done that already for the values of a query.)
   */
  blindIndex(leaf: Leaf, value: unknown): string {
    return this.blindIndexes(leaf, value)[0];
  }

  /** Like {@link blindIndex}: every hash the stored value can have, that of new values first. */
  blindIndexes(leaf: Leaf, value: unknown): string[] {
    if (value === null || value === undefined) {
      // A null value is stored without a hash, so no hash could match it.
      throw new UnsupportedOperationError(
        `"${leaf.path}" has no search hash for ${value}: query { ${leaf.path}: null } instead.`,
      );
    }
    return this.searchValues(leaf, this.throughSchema(leaf, value));
  }

  /** Encrypts the value of a field: one value, or every element of an array. */
  private encryptValue(leaf: Leaf, value: any): any {
    if (leaf.elements && Array.isArray(value)) {
      return value.map((element) => this.encrypt(element, leaf.path));
    }
    return this.encrypt(value, leaf.path);
  }

  /**
   * Encrypts one value of a field (each element, for an array of values),
   * bound to `documentId` when values are bound.
   */
  encryptField(leaf: Leaf, value: unknown, documentId?: unknown): unknown {
    return this.withDocument(documentId, () => this.encryptValue(leaf, value));
  }

  /** Decrypts one stored value of a field; the reverse of {@link encryptField}. */
  decryptField(leaf: Leaf, value: unknown, documentId?: unknown): unknown {
    return this.withDocument(documentId, () =>
      Array.isArray(value) &&
      // Version 1 stored some arrays one encrypted element at a time.
      (leaf.elements || value.some((element) => this.ring.isLegacy(element)))
        ? value.map((element) => this.decrypt(element, this.requireEncrypted, leaf.path))
        : this.decrypt(value, this.requireEncrypted, leaf.path),
    );
  }

  // -------------------------------------------------------------------------
  // Documents
  // -------------------------------------------------------------------------

  /**
   * Returns a copy of a document (or of a part of one, below `node`) with
   * its fields encrypted and the blind indexes added. Keys may be dotted
   * paths. With `setters`, values pass the schema setters first: for data
   * that did not come through Mongoose.
   */
  encryptDocument(node: PathNode, value: any, setters = false, documentId?: unknown): any {
    if (this.documentId !== NO_ID || (node !== this.paths.root && documentId === undefined)) {
      return this.encryptPart(node, value, setters);
    }
    // A whole document: its values are bound to its own _id (or, for a
    // replacement without _id, to the one the filter names).
    const data = raw(value);
    const own = isRecord(data) ? data._id : undefined;
    return this.withDocument(
      own ?? documentId,
      () => this.encryptPart(node, value, setters),
      this.tenantOf(data),
    );
  }

  private encryptPart(node: PathNode, value: any, setters: boolean): any {
    // A Mongoose document is taken as the driver would store it.
    let source =
      value !== null &&
      typeof value === 'object' &&
      isDocument(value) &&
      typeof value.toBSON === 'function'
        ? value.toBSON()
        : raw(value);
    if (source instanceof Map) {
      // The driver stores a Map as an object.
      source = Object.fromEntries(source);
    }
    if (Array.isArray(source)) {
      return source.map((element) =>
        node === this.paths.root && this.documentId === NO_ID
          ? this.encryptDocument(node, element, setters)
          : this.encryptPart(node, element, setters),
      );
    }
    if (!isRecord(source)) {
      return source;
    }
    const copy: Record<string, any> = {};
    for (const key of Object.keys(source)) {
      let current = source[key];
      const relation = relate(node, key);
      if (current === null || current === undefined || relation.kind === 'none') {
        put(copy, key, current);
      } else if (relation.kind === 'inside') {
        throw new UnsupportedOperationError(
          `"${key}" is inside the encrypted field "${relation.leaf.path}". An encrypted field can only be written as a whole.`,
        );
      } else if (relation.kind === 'ancestor') {
        put(copy, key, this.encryptPart(relation.node, current, setters));
      } else {
        const leaf = relation.leaf;
        if (setters) {
          current =
            leaf.elements && Array.isArray(current)
              ? current.map((element) => this.throughSchema(leaf, element))
              : this.throughSchema(leaf, current);
        }
        put(copy, key, this.encryptValue(leaf, current));
        if (leaf.searchable) {
          copy[indexPathOf(key, leaf)] = this.storedHash(leaf, current);
        }
      }
    }
    return copy;
  }

  /**
   * Decrypts the fields of a plain document where it is. `strict` rejects
   * values that are not encrypted; it defaults to the `requireEncrypted`
   * option.
   */
  decryptInPlace(
    node: PathNode,
    target: any,
    strict = this.requireEncrypted,
    decrypted?: Set<string>,
  ): void {
    if (node === this.paths.root && this.documentId === NO_ID) {
      const data = raw(target);
      this.withDocument(
        isRecord(data) ? data._id : undefined,
        () => this.decryptWalk(node, target, strict, decrypted),
        this.tenantOf(data),
      );
      return;
    }
    this.decryptWalk(node, target, strict, decrypted);
  }

  /**
   * `decrypted`, when given, receives the path of every field that held an
   * encrypted value (for the read audit event). A decrypted value is never
   * the same string as its stored form, so a change means it was encrypted.
   */
  private decryptWalk(node: PathNode, target: any, strict: boolean, decrypted?: Set<string>): void {
    walk(node, target, (leaf, container, key, value) => {
      const current = raw(value);
      if (Array.isArray(current)) {
        for (let index = 0; index < current.length; index++) {
          const element = current[index];
          if (typeof element === 'string' || strict) {
            current[index] = this.decrypt(element, strict, leaf.path);
            if (decrypted && current[index] !== element) {
              decrypted.add(leaf.path);
            }
          }
        }
        return;
      }
      if (typeof current === 'string' || strict) {
        container[key] = this.decrypt(current, strict, leaf.path);
        if (decrypted && container[key] !== current) {
          decrypted.add(leaf.path);
        }
      }
    });
  }

  /** Removes the blind index fields from a plain document. */
  hideIndexes(target: any): void {
    for (const leaf of this.paths.leaves) {
      if (leaf.searchable) {
        removeIndex(target, leaf.path.split('.'), leaf.searchable.indexKey);
      }
    }
  }

  /**
   * Decrypts the changed fields of a change stream event where they are
   * (`updateDescription`), and removes the search hashes among them.
   */
  decryptChange(description: any, documentId: unknown, decrypted?: Set<string>): void {
    const isHashPath = (path: unknown): boolean => {
      const clean = String(path)
        .split('.')
        .filter((segment) => !isPositional(segment))
        .join('.');
      return this.paths.leaves.some((leaf) => leaf.searchable?.indexPath === clean);
    };
    const updated = description.updatedFields;
    if (isRecord(updated)) {
      for (const [path, value] of Object.entries(updated)) {
        if (isHashPath(path)) {
          delete updated[path];
          continue;
        }
        const relation = relate(this.paths.root, path);
        if (relation.kind === 'leaf') {
          updated[path] = this.decryptField(relation.leaf, value, documentId);
          if (updated[path] !== value) {
            decrypted?.add(relation.leaf.path);
          }
        } else if (relation.kind === 'ancestor') {
          this.withDocument(documentId, () =>
            this.decryptInPlace(relation.node, value, undefined, decrypted),
          );
          for (const leaf of this.paths.leaves) {
            const parent = `${path
              .split('.')
              .filter((segment) => !isPositional(segment))
              .join('.')}.`;
            if (leaf.searchable && leaf.path.startsWith(parent)) {
              const inner = leaf.path.slice(parent.length).split('.');
              removeIndex(value, inner, leaf.searchable.indexKey);
            }
          }
        }
      }
    }
    if (Array.isArray(description.removedFields)) {
      description.removedFields = description.removedFields.filter(
        (path: unknown) => !isHashPath(path),
      );
    }
    if (Array.isArray(description.truncatedArrays)) {
      description.truncatedArrays = description.truncatedArrays.filter(
        (entry: any) => !isHashPath(entry?.field),
      );
    }
  }

  /**
   * Arrays of a Mongoose document record how they were changed ($addToSet,
   * $pull by value) and Mongoose sends that. Such changes compare values,
   * which cannot work on encrypted ones, so the whole array is sent instead.
   * Called before a document is saved.
   */
  normalizeArrays(doc: any): void {
    walk(
      this.paths.root,
      doc,
      (leaf, _container, _key, value) => {
        if (!leaf.elements) {
          return;
        }
        const pending = pendingArrayChanges(value);
        if (
          pending &&
          !Object.keys(pending).every(
            (operator) => operator === '$push' || operator === '$pop' || operator === '$set',
          )
        ) {
          value._registerAtomic('$set', value);
        }
      },
      (array) => {
        // Removing subdocuments that have no _id compares whole subdocuments.
        const pending = pendingArrayChanges(array);
        if (pending?.$pull && !('_id' in pending.$pull)) {
          array._registerAtomic('$set', array);
        }
      },
    );
  }

  // -------------------------------------------------------------------------
  // Updates
  // -------------------------------------------------------------------------

  /**
   * Returns the update with the values of encrypted fields encrypted. Throws
   * for operators that cannot work on encrypted data.
   */
  transformUpdate(update: any, context: UpdateContext = {}): any {
    const needsDocument = this.documentId === NO_ID && context.documentId !== undefined;
    const needsTenant =
      this.tenant !== undefined && this.tenantName === undefined && context.tenant !== undefined;
    if (needsDocument || needsTenant) {
      return this.withDocument(
        needsDocument
          ? context.documentId
          : this.documentId === NO_ID
            ? undefined
            : this.documentId,
        () =>
          this.transformUpdate(update, { ...context, documentId: undefined, tenant: undefined }),
        context.tenant,
      );
    }
    const found = context.found ?? [];
    if (Array.isArray(update)) {
      this.checkTenantPipeline(update);
      this.checkPipeline(update);
      if (context.upsert && found.length > 0) {
        throw new UnsupportedOperationError(
          `An upsert with an update pipeline cannot use the searchable field "${found[0].leaf.path}" in its filter.`,
        );
      }
      return update;
    }
    if (!isRecord(update)) {
      return update;
    }
    const unusable = context.upsert
      ? found.find((each) => each.part || each.leaf.inArray || each.leaf.elements)
      : undefined;
    if (unusable) {
      // MongoDB makes a new document from the filter: from "contacts.phone" an
      // object, not an array with one element, and from the hash of a part a
      // hash without its value.
      throw new UnsupportedOperationError(
        `An upsert cannot use "${unusable.leaf.path}" in its filter: ` +
          (unusable.part
            ? 'the condition is only on a part of the value.'
            : 'it is inside an array.'),
      );
    }
    const root = this.paths.root;
    const out: Record<string, any> = {};
    const unsetIndexes: string[] = [];

    for (const [operator, argument] of Object.entries(update)) {
      if (!operator.startsWith('$')) {
        // A field at the top level of an update means $set.
        this.checkTenantWrite('$set', operator, argument);
        this.assign(out, operator, argument, 'set', unsetIndexes);
        continue;
      }
      if (isRecord(argument)) {
        for (const [path, value] of Object.entries(argument)) {
          this.checkTenantWrite(operator, path, value);
          if (operator === '$rename' && typeof value === 'string') {
            this.checkTenantWrite(operator, value, undefined);
          }
        }
      }
      if (!isRecord(argument)) {
        out[operator] = argument;
        continue;
      }
      if (SET_OPERATORS.has(operator) || PUSH_OPERATORS.has(operator)) {
        const mode: Mode = SET_OPERATORS.has(operator)
          ? 'set'
          : operator === '$push'
            ? 'push'
            : 'addToSet';
        const target: Record<string, any> = {};
        // $setOnInsert does nothing when the upsert matches a document, but
        // an $unset for it would: it would take the hash of a value that
        // stays, and searches (and a unique index) would miss the document.
        // Mongoose sends $setOnInsert itself for a schema default of null.
        const onInsertOnly: string[] = [];
        for (const [path, value] of Object.entries(argument)) {
          this.assign(
            target,
            path,
            value,
            mode,
            operator === '$setOnInsert' ? onInsertOnly : unsetIndexes,
          );
        }
        for (const path of onInsertOnly) {
          // A new document gets the hash the filter asks for. Its value is
          // null here, so that hash must not stay.
          if (found.some((each) => indexPathOf(each.path, each.leaf) === path)) {
            target[path] = null;
          }
        }
        out[operator] = target;
      } else if (FORBIDDEN_OPERATORS.has(operator)) {
        for (const [path, value] of Object.entries(argument)) {
          this.checkUntouched(operator, path, value);
        }
        out[operator] = argument;
      } else if (operator === '$rename') {
        for (const [from, to] of Object.entries(argument)) {
          const field = [from, to].find(
            (path) => typeof path === 'string' && relate(root, path).kind !== 'none',
          );
          if (field !== undefined) {
            throw new UnsupportedOperationError(
              `$rename cannot be used with the encrypted field "${field}".`,
            );
          }
        }
        out[operator] = argument;
      } else if (operator === '$unset') {
        const target: Record<string, any> = { ...argument };
        for (const path of Object.keys(argument)) {
          const relation = relate(root, path);
          if (relation.kind === 'leaf' && relation.leaf.searchable) {
            target[indexPathOf(path, relation.leaf)] = '';
          }
        }
        out[operator] = target;
      } else if (operator === '$pop') {
        const target: Record<string, any> = { ...argument };
        for (const [path, end] of Object.entries(argument)) {
          const relation = relate(root, path);
          if (relation.kind === 'leaf' && relation.leaf.searchable) {
            target[indexPathOf(path, relation.leaf)] = end;
          }
        }
        out[operator] = target;
      } else {
        out[operator] = argument;
      }
    }

    if (unsetIndexes.length > 0) {
      const unset: Record<string, any> = isRecord(out.$unset) ? { ...out.$unset } : {};
      for (const path of unsetIndexes) {
        unset[path] = '';
      }
      out.$unset = unset;
    }

    if (context.upsert && found.length > 0) {
      // MongoDB builds a new document from the equality conditions of the
      // filter. The condition is now on the hash, so the value itself is
      // added here, encrypted.
      const written = (path: string): boolean =>
        Object.entries(out).some(([operator, argument]) => {
          const keys = operator.startsWith('$')
            ? isRecord(argument)
              ? Object.keys(argument)
              : []
            : [operator];
          return keys.some(
            (key) => key === path || key.startsWith(`${path}.`) || path.startsWith(`${key}.`),
          );
        });
      const onInsert: Record<string, any> = {};
      for (const { path, leaf, value } of found) {
        if (!written(path) && !(path in onInsert)) {
          onInsert[path] = this.encrypt(value, leaf.path);
          // MongoDB copies the hash from the filter into the new document
          // only for plain equalities. With Mongoose 7 on MongoDB 6, a
          // condition inside a one-element $or is sent twice and not copied,
          // which left an upserted document without its hash and unfindable.
          // Writing it explicitly is harmless when MongoDB copies it too.
          if (leaf.searchable) {
            const indexPath = indexPathOf(path, leaf);
            if (!written(indexPath)) {
              onInsert[indexPath] = this.storedHash(leaf, value);
            }
          }
        }
      }
      if (Object.keys(onInsert).length > 0) {
        out.$setOnInsert = { ...(out.$setOnInsert ?? {}), ...onInsert };
      }
    }
    return out;
  }

  private assign(
    target: Record<string, any>,
    path: string,
    value: any,
    mode: Mode,
    unsetIndexes: string[],
  ): void {
    const relation = relate(this.paths.root, path);
    if (relation.kind === 'none') {
      put(target, path, value);
      return;
    }
    if (relation.kind === 'inside') {
      throw new UnsupportedOperationError(
        `"${path}" is inside the encrypted field "${relation.leaf.path}". An encrypted field can only be replaced as a whole.`,
      );
    }
    if (mode !== 'set') {
      value = fromMap(value);
    }
    const each =
      mode !== 'set' && isRecord(value) && Array.isArray(value.$each) ? value.$each : undefined;
    if (each && value.$sort !== undefined) {
      this.checkPushSort(relation, path, value.$sort);
    }

    if (relation.kind === 'ancestor') {
      // The path is above encrypted fields: the value contains them.
      target[path] = each
        ? {
            ...value,
            $each: each.map((element: any) => this.encryptDocument(relation.node, element)),
          }
        : this.encryptDocument(relation.node, value);
      return;
    }

    const leaf = relation.leaf;
    if (mode !== 'set') {
      if (!leaf.elements) {
        throw new UnsupportedOperationError(
          `$${mode} cannot be used with the encrypted field "${leaf.path}": it is not an array of values.`,
        );
      }
      if (mode === 'addToSet') {
        throw new UnsupportedOperationError(
          `$addToSet cannot be used with the encrypted field "${leaf.path}": encrypted values cannot be compared. Use $push.`,
        );
      }
      target[path] = each
        ? { ...value, $each: each.map((element: any) => this.encrypt(element, leaf.path)) }
        : this.encrypt(value, leaf.path);
      if (leaf.searchable) {
        // The same $position and $slice, so both arrays stay in step.
        target[indexPathOf(path, leaf)] = each
          ? { ...value, $each: each.map((element: any) => this.elementHash(leaf, element)) }
          : this.elementHash(leaf, value);
      }
      return;
    }
    // One element of an array of encrypted values, e.g. "tags.0".
    const single = leaf.elements && isPositional(lastSegment(path));
    if (single && leaf.searchable && (value === undefined || value === null)) {
      // Written to both arrays: past the end, it makes both longer, where an
      // $unset of the hash would leave its array short and out of step.
      target[path] = value;
      target[indexPathOf(path, leaf)] = value;
      return;
    }
    if (value === undefined) {
      target[path] = value;
      if (leaf.searchable) {
        // The driver stores undefined as null (unless the connection ignores
        // undefined): the old value's hash must not keep finding the
        // document, so it is removed, as for null.
        unsetIndexes.push(indexPathOf(path, leaf));
      }
      return;
    }
    if (value === null) {
      target[path] = null;
      if (leaf.searchable) {
        unsetIndexes.push(indexPathOf(path, leaf));
      }
      return;
    }
    target[path] = single ? this.encrypt(value, leaf.path) : this.encryptValue(leaf, value);
    if (leaf.searchable) {
      target[indexPathOf(path, leaf)] = single
        ? this.elementHash(leaf, value)
        : this.storedHash(leaf, value);
    }
  }

  /**
   * With `tenantKeys`, the tenant field chooses the keys of every encrypted
   * value of the document. Changing it with an update would leave values
   * encrypted with the old tenant's keys under the new tenant, unreadable
   * (or, worse, readable by the old tenant's keys after a move). Only a new
   * document may get it (`$setOnInsert`), and `$set` may repeat the value the
   * filter names. Moving a document means replacing it as a whole, which
   * encrypts every field again with the new tenant's keys.
   */
  private checkTenantWrite(operator: string, path: string, value: unknown): void {
    const field = this.tenant?.path;
    if (field === undefined || (path !== field && !path.startsWith(`${field}.`))) {
      return;
    }
    if ((operator === '$set' || operator === '$setOnInsert') && path === field) {
      const named = this.tenant?.name(value);
      // The value the filter names, or, for a new document of an upsert
      // whose filter names no tenant, any tenant (nothing in such an update
      // can be encrypted: there are no keys without a tenant).
      if (
        named !== undefined &&
        (named === this.tenantName ||
          (operator === '$setOnInsert' && this.tenantName === undefined))
      ) {
        return;
      }
    }
    throw new UnsupportedOperationError(
      `"${field}" chooses the keys of the encrypted fields (tenantKeys) and cannot be changed by an ` +
        'update, except to the tenant the filter names. To move a document to another tenant, ' +
        'replace it as a whole.',
    );
  }

  /** {@link checkTenantWrite} for update pipelines. */
  private checkTenantPipeline(pipeline: any[]): void {
    const field = this.tenant?.path;
    if (field === undefined) {
      return;
    }
    for (const stage of pipeline) {
      if (!isRecord(stage)) {
        continue;
      }
      for (const [name, argument] of Object.entries(stage)) {
        const touched =
          name === '$replaceRoot' ||
          name === '$replaceWith' ||
          (name === '$unset' &&
            (Array.isArray(argument) ? argument : [argument]).some(
              (path) => path === field || String(path).startsWith(`${field}.`),
            )) ||
          ((name === '$set' || name === '$addFields' || name === '$project') &&
            isRecord(argument) &&
            Object.keys(argument).some((path) => path === field || path.startsWith(`${field}.`)));
        if (touched) {
          throw new UnsupportedOperationError(
            `An update pipeline with ${name} could change "${field}", which chooses the keys of the ` +
              'encrypted fields (tenantKeys). Use an update document instead.',
          );
        }
      }
    }
  }

  /** `$push` with `$sort` compares the values: refuse it on encrypted ones. */
  private checkPushSort(relation: Relation, path: string, sort: unknown): void {
    const refuse = (field: string): never => {
      throw new UnsupportedOperationError(
        `$push cannot $sort by the encrypted field "${field}": encrypted values cannot be compared.`,
      );
    };
    if (relation.kind === 'leaf') {
      refuse(relation.leaf.path);
    }
    if (relation.kind !== 'ancestor') {
      return;
    }
    if (!isRecord(sort)) {
      // Sorting whole subdocuments compares their encrypted fields too.
      const leaf = firstLeaf(relation.node);
      if (leaf) {
        refuse(leaf.path);
      }
      return;
    }
    for (const key of Object.keys(sort)) {
      const inner = relate(relation.node, key);
      if (inner.kind === 'leaf' || inner.kind === 'inside') {
        refuse(inner.leaf.path);
      }
    }
    void path;
  }

  /**
   * Refuses `arrayFilters` conditions on encrypted fields: MongoDB would
   * compare the encrypted text and silently update nothing.
   */
  checkArrayFilters(update: any, arrayFilters: unknown): void {
    if (!Array.isArray(arrayFilters) || arrayFilters.length === 0) {
      return;
    }
    const paths: string[] = [];
    if (isRecord(update)) {
      for (const [operator, argument] of Object.entries(update)) {
        if (!operator.startsWith('$')) {
          paths.push(operator);
        } else if (isRecord(argument)) {
          paths.push(...Object.keys(argument));
        }
      }
    }
    const visit = (condition: unknown): void => {
      if (Array.isArray(condition)) {
        condition.forEach(visit);
        return;
      }
      if (!isRecord(condition)) {
        return;
      }
      for (const [key, value] of Object.entries(condition)) {
        if (key.startsWith('$')) {
          visit(value);
          continue;
        }
        const [identifier, ...rest] = key.split('.');
        for (const path of paths) {
          const at = path.indexOf(`$[${identifier}]`);
          if (at === -1) {
            continue;
          }
          const target =
            path.slice(0, at + identifier.length + 3) + (rest.length ? `.${rest.join('.')}` : '');
          const relation = relate(this.paths.root, target);
          if (relation.kind === 'leaf' || relation.kind === 'inside') {
            throw new UnsupportedOperationError(
              `arrayFilters cannot test the encrypted field "${relation.leaf.path}": MongoDB would ` +
                'compare the encrypted text and update nothing. Filter on a readable field instead.',
            );
          }
        }
      }
    };
    visit(arrayFilters);
  }

  /** Throws if an operator that cannot work on encrypted data targets one. */
  private checkUntouched(operator: string, path: string, value: any): void {
    const relation = relate(this.paths.root, path);
    if (relation.kind === 'none') {
      return;
    }
    if (relation.kind === 'ancestor') {
      // Allowed while the condition does not look at an encrypted field,
      // e.g. $pull: { contacts: { label: 'home' } }.
      if (!this.mentionsEncrypted(relation.node, value)) {
        return;
      }
    }
    const field = relation.kind === 'ancestor' ? path : relation.leaf.path;
    throw new UnsupportedOperationError(
      `${operator} cannot be used with the encrypted field "${field}": encrypted values cannot be compared or calculated with.`,
    );
  }

  private mentionsEncrypted(node: PathNode, input: any): boolean {
    // Mongoose casts a filter value on a subdocument path into a document or
    // a Mongoose array: look at the data behind it (and at a Map's entries),
    // or an encrypted value inside would be sent and stored as plain text.
    const value = fromMap(raw(input));
    if (Array.isArray(value)) {
      return value.some((element) => this.mentionsEncrypted(node, element));
    }
    if (!isRecord(value)) {
      return false;
    }
    for (const [key, inner] of Object.entries(value)) {
      if (key.startsWith('$')) {
        if (this.mentionsEncrypted(node, inner)) {
          return true;
        }
        continue;
      }
      const relation = relate(node, key);
      if (relation.kind === 'leaf' || relation.kind === 'inside') {
        if (inner !== null && inner !== undefined) {
          return true;
        }
      } else if (relation.kind === 'ancestor' && this.mentionsEncrypted(relation.node, inner)) {
        return true;
      }
    }
    return false;
  }

  private checkPipeline(pipeline: any[]): void {
    const root = this.paths.root;
    for (const stage of pipeline) {
      if (!isRecord(stage)) {
        continue;
      }
      for (const name of PIPELINE_WRITE_STAGES) {
        const argument = raw(stage[name]);
        if (argument === undefined) {
          continue;
        }
        const touches =
          name === '$replaceRoot' || name === '$replaceWith'
            ? true
            : isRecord(argument) &&
              Object.keys(argument).some((path) => relate(root, path).kind !== 'none');
        if (touches) {
          throw new UnsupportedOperationError(
            `An update pipeline with ${name} cannot write encrypted fields. Use update operators such as $set instead.`,
          );
        }
      }
      if (stage.$unset !== undefined) {
        const removed = Array.isArray(stage.$unset) ? stage.$unset : [stage.$unset];
        for (const path of removed) {
          if (typeof path !== 'string') {
            continue;
          }
          const relation = relate(root, path);
          const searchable =
            (relation.kind === 'leaf' && relation.leaf.searchable !== undefined) ||
            (relation.kind === 'ancestor' &&
              this.paths.leaves.some(
                (leaf) => leaf.searchable && leaf.path.startsWith(`${path}.`),
              ));
          if (searchable) {
            throw new UnsupportedOperationError(
              `An update pipeline cannot remove the searchable field "${path}". Use the $unset update operator instead.`,
            );
          }
        }
      }
    }
  }

  /** Throws if a sort uses an encrypted field: the order would be random. */
  checkSort(sort: any): void {
    let keys: unknown[] = [];
    if (sort instanceof Map) {
      keys = [...sort.keys()];
    } else if (Array.isArray(sort)) {
      keys = sort.map((entry) => (Array.isArray(entry) ? entry[0] : entry));
    } else if (isRecord(sort)) {
      keys = Object.keys(sort);
    } else if (typeof sort === 'string') {
      // The driver takes a field name; Mongoose's "-a b" form is split too.
      keys = sort
        .split(/\s+/)
        .filter(Boolean)
        .map((key) => key.replace(/^[-+]/, ''));
    }
    for (const key of keys) {
      const relation = relate(this.paths.root, String(key));
      if (relation.kind === 'leaf' || relation.kind === 'inside') {
        throw new UnsupportedOperationError(
          `Documents cannot be sorted by the encrypted field "${relation.leaf.path}".`,
        );
      }
      // Sorting by an object compares the encrypted fields inside it.
      const inner = relation.kind === 'ancestor' ? firstLeaf(relation.node) : undefined;
      if (inner) {
        throw new UnsupportedOperationError(
          `Documents cannot be sorted by "${String(key)}": it contains the encrypted field "${inner.path}".`,
        );
      }
    }
  }

  /**
   * Returns the aggregation pipeline with the `$match` stages at its start
   * rewritten like a query filter, and refuses a `$sort` by an encrypted
   * field there. Stages after the first one that reshapes documents are
   * left alone.
   */
  transformPipeline(pipeline: any): any {
    if (!Array.isArray(pipeline)) {
      return pipeline;
    }
    let out: any[] | undefined;
    // Arrays of values split into one document per element: each still has the
    // hashes of all elements, so a condition on them would match every one.
    const unwound: Leaf[] = [];
    for (let index = 0; index < pipeline.length; index++) {
      const stage = fromMap(pipeline[index]);
      if (!isRecord(stage)) {
        break;
      }
      const name = Object.keys(stage)[0];
      if (name === '$unwind') {
        const path = isPlainObject(stage.$unwind) ? stage.$unwind.path : stage.$unwind;
        const relation = relate(this.paths.root, String(path).replace(/^\$/, ''));
        if (relation.kind === 'leaf' && relation.leaf.searchable) {
          unwound.push(relation.leaf);
        }
      }
      if (name === '$match') {
        const rewritten = this.transformFilter(stage.$match, undefined, unwound);
        if (rewritten !== stage.$match) {
          out ??= [...pipeline];
          out[index] = { ...stage, $match: rewritten };
        }
      } else if (name === '$sort') {
        this.checkSort(stage.$sort);
      } else if (!SHAPE_KEEPING_STAGES.has(name)) {
        if (name === '$setWindowFields' && isRecord(stage.$setWindowFields)) {
          const windows = stage.$setWindowFields;
          const field = this.expressionField(windows.partitionBy, 0, true);
          if (field) {
            throw new UnsupportedOperationError(
              `$setWindowFields cannot partition by the encrypted field "${field}": equal values are encrypted differently.`,
            );
          }
          if (windows.sortBy !== undefined) {
            this.checkSort(windows.sortBy);
          }
        }
        if (GROUPING_STAGES.has(name)) {
          // Encrypted values differ even when the plain values are equal, so
          // grouping by one gives a group per document: refuse, as for $sort.
          const argument = stage[name];
          const key =
            name === '$sortByCount'
              ? argument
              : name === '$group'
                ? argument?._id
                : argument?.groupBy;
          const field = this.expressionField(key, 0, true);
          if (field) {
            throw new UnsupportedOperationError(
              `${name} cannot group by the encrypted field "${field}": equal values are encrypted ` +
                'differently. Group by a readable field, or group after reading.',
            );
          }
        }
        break;
      }
    }
    return out ?? pipeline;
  }

  // -------------------------------------------------------------------------
  // Filters
  // -------------------------------------------------------------------------

  /**
   * Returns the filter with conditions on searchable fields moved to their
   * blind index. Throws for conditions that can never match encrypted data.
   * Equalities on searchable fields that every match must meet are added to
   * `found`.
   */
  transformFilter(filter: any, found?: SearchEquality[], unwound: Leaf[] = []): any {
    // With tenantKeys, the search hashes are the tenant's own: the filter
    // must name the tenant to query a searchable field.
    return this.inTenantOf(filter, () => {
      this.unwound = unwound;
      try {
        return this.filterNode(this.paths.root, filter, found);
      } finally {
        this.unwound = [];
      }
    });
  }

  /**
   * Returns the projection with its `$elemMatch` conditions rewritten like
   * those of a filter. `filter` names the tenant, with `tenantKeys`.
   */
  transformProjection(projection: any, filter: any): any {
    let out: Record<string, any> | undefined;
    for (const [key, value] of Object.entries(projection)) {
      const elemMatch = isPlainObject(value) ? raw((value as any).$elemMatch) : undefined;
      const relation = isPlainObject(elemMatch) ? relate(this.paths.root, key) : undefined;
      if (relation?.kind === 'leaf') {
        throw new UnsupportedOperationError(
          `A projection cannot use $elemMatch on the encrypted field "${key}". Use "${key}.$" with a filter on it.`,
        );
      }
      if (relation?.kind === 'ancestor') {
        const inner = this.inTenantOf(filter, () => this.filterNode(relation.node, elemMatch));
        if (inner !== elemMatch) {
          out ??= { ...projection };
          out![key] = { ...(value as object), $elemMatch: inner };
        }
      }
    }
    return out ?? projection;
  }

  private filterNode(node: PathNode, filter: any, found?: SearchEquality[]): any {
    if (!isRecord(filter)) {
      return filter;
    }
    let out: Record<string, any> | undefined;
    const write = (): Record<string, any> => (out ??= { ...filter });

    for (const [key, condition] of Object.entries(filter)) {
      if (key === '$and' || key === '$or' || key === '$nor') {
        if (Array.isArray(condition)) {
          // The parts of $and must all hold for a match, and so must the
          // only part of an $or.
          // Mongoose 7 sends a one-element $or as two identical elements,
          // which must hold just the same.
          const sameEverywhere =
            key === '$or' &&
            condition.length > 0 &&
            condition.every((part) => sameFilter(part, condition[0]));
          const inner = key === '$and' || sameEverywhere ? found : undefined;
          const mapped = condition.map((part) => this.filterNode(node, part, inner));
          if (mapped.some((part, index) => part !== condition[index])) {
            write()[key] = mapped;
          }
        }
        continue;
      }
      if (key === '$expr' || key === '$where' || key === '$jsonSchema') {
        this.checkExpression(key, condition);
        continue;
      }
      if (key.startsWith('$')) {
        continue;
      }
      const relation = relate(node, key);
      if (relation.kind === 'none') {
        continue;
      }
      if (relation.kind === 'inside') {
        throw new UnsupportedOperationError(
          `"${key}" is inside the encrypted field "${relation.leaf.path}" and cannot be used in a query.`,
        );
      }
      if (relation.kind === 'ancestor') {
        const elemMatch = isPlainObject(condition) ? raw(condition.$elemMatch) : undefined;
        if (isPlainObject(elemMatch)) {
          const others = { ...condition };
          delete others.$elemMatch;
          if (this.mentionsEncrypted(relation.node, others)) {
            throw new UnsupportedOperationError(
              `The query on "${key}" has another condition on an encrypted field next to $elemMatch. ` +
                'Put each condition in an $and of its own, with $elemMatch or the full path of the field.',
            );
          }
          const inner = this.filterNode(relation.node, elemMatch);
          if (inner !== elemMatch) {
            write()[key] = { ...condition, $elemMatch: inner };
          }
        } else if (this.mentionsEncrypted(relation.node, condition)) {
          throw new UnsupportedOperationError(
            `The query on "${key}" compares an encrypted field. Query the field by its full path instead.`,
          );
        }
        continue;
      }
      const target = write();
      delete target[key];
      this.filterLeaf(target, key, condition, relation.leaf, found);
    }
    return out ?? filter;
  }

  /**
   * Throws if an expression that MongoDB evaluates itself mentions an
   * encrypted field: it would compare the encrypted text and never match.
   * The check looks for the name of the field in the expression.
   */
  private checkExpression(operator: string, expression: unknown): void {
    if (operator === '$expr') {
      const field = this.expressionField(expression);
      if (field) {
        throw new UnsupportedOperationError(
          `$expr cannot use the encrypted field "${field}": MongoDB would compare the encrypted text.`,
        );
      }
      return;
    }
    let text = '';
    try {
      text = typeof expression === 'string' ? expression : (JSON.stringify(expression) ?? '');
    } catch {
      return;
    }
    for (const leaf of this.paths.leaves) {
      const top = leaf.path.split('.')[0];
      // JavaScript ($where) cannot be analyzed exactly: a field name as a
      // whole word counts (so "username" does not match "name").
      const word = new RegExp(`(?<![\\w$])${escapeRegExp(top)}(?![\\w$])`);
      const mentioned = operator === '$where' ? word.test(text) : text.includes(`"${top}"`);
      if (mentioned) {
        throw new UnsupportedOperationError(
          `${operator} cannot use the encrypted field "${leaf.path}": MongoDB would compare the encrypted text.`,
        );
      }
    }
  }

  /**
   * The encrypted field an aggregation expression reads: `"$name"`,
   * `"$$ROOT.name"` / `"$$CURRENT.name"`, or `{ $getField: "name" }`.
   */
  private expressionField(expression: unknown, depth = 0, ancestors = false): string | undefined {
    if (depth > 64) {
      return undefined;
    }
    const encrypted = (path: string): string | undefined => {
      const relation = relate(this.paths.root, path);
      if (relation.kind === 'leaf' || relation.kind === 'inside') {
        return relation.leaf.path;
      }
      // Grouping by an object compares the encrypted fields inside it too.
      return ancestors && relation.kind === 'ancestor' ? firstLeaf(relation.node)?.path : undefined;
    };
    if (typeof expression === 'string') {
      if (expression.startsWith('$$ROOT.') || expression.startsWith('$$CURRENT.')) {
        return encrypted(expression.slice(expression.indexOf('.') + 1));
      }
      if (expression.startsWith('$') && !expression.startsWith('$$')) {
        return encrypted(expression.slice(1));
      }
      return undefined;
    }
    if (Array.isArray(expression)) {
      for (const item of expression) {
        const found = this.expressionField(item, depth + 1, ancestors);
        if (found) {
          return found;
        }
      }
      return undefined;
    }
    if (isRecord(expression)) {
      const getField = expression.$getField;
      const named =
        typeof getField === 'string'
          ? getField
          : isRecord(getField) && typeof getField.field === 'string'
            ? getField.field
            : undefined;
      const input = isRecord(getField) ? getField.input : undefined;
      if (
        named !== undefined &&
        (getField === named || input === undefined || input === '$$ROOT' || input === '$$CURRENT')
      ) {
        const found = encrypted(named);
        if (found) {
          return found;
        }
      }
      for (const value of Object.values(expression)) {
        const found = this.expressionField(value, depth + 1, ancestors);
        if (found) {
          return found;
        }
      }
    }
    return undefined;
  }

  private filterLeaf(
    target: Record<string, any>,
    key: string,
    condition: any,
    leaf: Leaf,
    found?: SearchEquality[],
  ): void {
    // `equality`: the query asked for an exact value, which "searchable" can
    // serve. Patterns and ranges cannot work on encrypted values at all, so
    // suggesting "searchable" for them would send users the wrong way.
    const cannot = (what: string, equality = false): UnsupportedOperationError =>
      new UnsupportedOperationError(
        leaf.searchable
          ? `The encrypted field "${leaf.path}" can only be queried for equality ($eq, $ne, $in, $nin, $all), not with ${what}.`
          : equality
            ? `The encrypted field "${leaf.path}" cannot be used in a query. Add it to "searchable" to query it for equality.`
            : `The encrypted field "${leaf.path}" cannot be queried with ${what}: encrypted values cannot be ` +
              'matched by pattern or range. Only equality works, on fields listed in "searchable".',
      );
    if (this.unwound.includes(leaf)) {
      throw new UnsupportedOperationError(
        `$match cannot use the encrypted field "${leaf.path}" after $unwind has split it. Put the condition before $unwind.`,
      );
    }
    const several = leaf.inArray || leaf.elements;
    const indexKey = leaf.searchable ? indexPathOf(key, leaf) : '';
    const hashes = (value: unknown): string[] => {
      if (value instanceof RegExp) {
        throw cannot('a regular expression');
      }
      if (!leaf.searchable) {
        throw cannot('a value', true);
      }
      if (leaf.elements && Array.isArray(value)) {
        throw cannot('a whole array; use $all for its elements');
      }
      return this.searchValues(leaf, value);
    };
    const isNullish = (value: unknown): boolean => value === null || value === undefined;

    if (isNullish(condition)) {
      target[key] = condition;
      return;
    }
    if (condition instanceof RegExp && leaf.searchable) {
      target[indexKey] = this.partCondition(leaf, condition.source, condition.flags);
      found?.push({ path: key, leaf, value: condition, part: true });
      return;
    }
    if (!isOperatorObject(condition)) {
      const wanted = hashes(condition);
      // With one key it stays the plain equality it always was.
      target[indexKey] = wanted.length === 1 ? wanted[0] : { $in: wanted };
      found?.push({ path: key, leaf, value: condition });
      return;
    }

    const onField: Record<string, any> = {};
    const onIndex: Record<string, any> = {};
    // While the search key changes, a value has several hashes, so $eq
    // becomes $in and $ne becomes $nin. The condition may have that operator
    // already: both must hold, so the lists are intersected or joined.
    const among = (wanted: string[]): void => {
      if (onIndex.$in && several) {
        // In an array, two elements can each meet one of the conditions, so
        // intersecting them would miss documents.
        throw cannot('$eq and $in together, while "searchKey" is a list');
      }
      onIndex.$in = onIndex.$in
        ? onIndex.$in.filter((hash: string) => wanted.includes(hash))
        : wanted;
    };
    const notAmong = (unwanted: string[]): void => {
      onIndex.$nin = [...(onIndex.$nin ?? []), ...unwanted];
    };
    for (const [operator, operand] of Object.entries(condition)) {
      switch (operator) {
        case '$exists':
        case '$type':
        case '$size':
          // These look at the stored value without comparing its content.
          onField[operator] = operand;
          break;
        case '$eq':
        case '$ne':
          if (isNullish(operand)) {
            onField[operator] = operand;
          } else {
            const wanted = hashes(operand);
            if (wanted.length === 1) {
              onIndex[operator] = wanted[0];
            } else if (operator === '$eq') {
              among(wanted);
            } else {
              notAmong(wanted);
            }
            if (operator === '$eq') {
              found?.push({ path: key, leaf, value: operand });
            }
          }
          break;
        case '$in':
        case '$nin': {
          if (!Array.isArray(operand)) {
            throw cannot(`${operator} without an array`);
          }
          const nullish = operand.filter(isNullish);
          if (nullish.length === operand.length) {
            onField[operator] = operand;
          } else if (nullish.length === 0) {
            const wanted = operand.flatMap(hashes);
            if (operator === '$in') {
              among(wanted);
            } else {
              notAmong(wanted);
            }
            if (operator === '$in' && operand.length === 1) {
              // MongoDB treats $in with one value as an equality.
              found?.push({ path: key, leaf, value: operand[0] });
            }
          } else {
            throw cannot(`${operator} that mixes null and values`);
          }
          break;
        }
        case '$all': {
          if (!Array.isArray(operand) || operand.some(isNullish)) {
            throw cannot('$all without an array of values');
          }
          const wanted = operand.map(hashes);
          if (wanted.some((each) => each.length > 1) && !leaf.elements) {
            throw cannot('$all, while "searchKey" is a list');
          }
          if (leaf.elements && isPositional(lastSegment(key))) {
            // One position holds one value, not an array.
            if (wanted.length !== 1) {
              throw cannot('$all with several values for one position');
            }
            among(wanted[0]);
            break;
          }
          onIndex.$all = wanted.map((each) =>
            each.length === 1 ? each[0] : { $elemMatch: { $in: each } },
          );
          // MongoDB treats $all with one value as an equality.
          if (several || operand.length === 1) {
            operand.forEach((value) => found?.push({ path: key, leaf, value }));
          }
          break;
        }
        case '$regex': {
          if (!leaf.searchable) {
            throw cannot('$regex');
          }
          const pattern = operand instanceof RegExp ? operand : undefined;
          const flags = String(condition.$options ?? pattern?.flags ?? '');
          Object.assign(onIndex, this.partCondition(leaf, pattern?.source ?? operand, flags));
          found?.push({ path: key, leaf, value: operand, part: true });
          break;
        }
        case '$options':
          if (condition.$regex === undefined) {
            throw cannot(operator);
          }
          break;
        default:
          throw cannot(operator);
      }
    }
    if (Object.keys(onField).length > 0) {
      target[key] = onField;
    }
    if (Object.keys(onIndex).length > 0) {
      target[indexKey] = onIndex;
    }
  }

  /**
   * Refuses `$` (the element that matched) in the paths of an update or a
   * projection when the filter looks for a value of a searchable array. MongoDB
   * then counts the position in the array of hashes. While documents written
   * before the field was searchable have fewer hashes than values, that is
   * another element, and an update would overwrite the wrong value.
   */
  checkPosition(filter: any, paths: string[]): void {
    if (!paths.some((path) => /(?:^|\.)\$(?:\.|$)/.test(path))) {
      return;
    }
    const conditionOn = (node: PathNode, part: any): Leaf | undefined => {
      if (Array.isArray(part)) {
        return part.map((each) => conditionOn(node, each)).find(Boolean);
      }
      if (!isRecord(part)) {
        return undefined;
      }
      for (const [key, value] of Object.entries(part)) {
        const relation = key.startsWith('$') ? undefined : relate(node, key);
        const found =
          relation === undefined
            ? conditionOn(node, value)
            : relation.kind === 'leaf'
              ? relation.leaf.elements && relation.leaf.searchable
                ? relation.leaf
                : undefined
              : relation.kind === 'ancestor'
                ? conditionOn(relation.node, value)
                : undefined;
        if (found) {
          return found;
        }
      }
      return undefined;
    };
    const leaf = conditionOn(this.paths.root, raw(filter));
    if (leaf) {
      throw new UnsupportedOperationError(
        `"$" cannot be used with a filter on "${leaf.path}", an encrypted array of values: its position ` +
          'could be that of another element. Read the document and write it back, or name the position by number.',
      );
    }
  }

  /**
   * The condition for a pattern on the start or end of a value: `/^017/` with
   * `prefix: 3`, `/5678$/` with `suffix: 4`. Anything else is refused, since
   * it could only be answered by decrypting every document.
   */
  private partCondition(leaf: Leaf, source: unknown, flags: string): Record<string, any> {
    const { normalize, prefix, suffix } = leaf.searchable!;
    const pattern = typeof source === 'string' ? anchored(source) : undefined;
    const examples = [
      ...prefix.map((length) => `/^${'x'.repeat(length)}/ (${length} characters)`),
      ...suffix.map((length) => `/${'x'.repeat(length)}$/ (${length} characters)`),
    ];
    const refuse = (why: string): never => {
      throw new UnsupportedOperationError(
        examples.length > 0
          ? `The encrypted field "${leaf.path}" cannot be queried with this regular expression: ${why}. ` +
              `Possible: ${examples.join(', ')}, and equality.`
          : `The encrypted field "${leaf.path}" can only be queried for equality ($eq, $ne, $in, $nin, $all), not ` +
              'with a regular expression. To search the start or end of the value, set "prefix" or "suffix" in "searchable".',
      );
    };
    if (!pattern) {
      return refuse('encrypted values cannot be matched by pattern');
    }
    const apply = (text: string): unknown => (normalize ? normalize(text) : text);
    if (/[^siu]/.test(flags)) {
      return refuse(`the flags "${flags}" are not supported`);
    }
    const { kind } = pattern;
    if (
      flags.includes('i') &&
      apply(pattern.text.toLowerCase()) !== apply(pattern.text.toUpperCase())
    ) {
      return refuse('to ignore case, use "normalize" (such as toLowerCase)');
    }
    const text = apply(pattern.text);
    const length = typeof text === 'string' ? Array.from(text).length : 0;
    if (!(kind === 'prefix' ? prefix : suffix).includes(length)) {
      return refuse(`it is for ${length} characters at the ${kind === 'prefix' ? 'start' : 'end'}`);
    }
    // $elemMatch: next to other conditions, all about the one hash array.
    const hashes = this.ring.partIndexes(leaf.path, `${kind}:${length}`, text as string);
    return { $elemMatch: { $in: hashes } };
  }

  // -------------------------------------------------------------------------
  // Existing data
  // -------------------------------------------------------------------------

  /**
   * Calls `visit` for every stored value of an encrypted field (each element,
   * for arrays of values), with what its form says. Nothing is decrypted, so
   * values of deleted keys count too.
   */
  inspect(stored: any, visit: (path: string, form: ValueForm) => void): void {
    const legacy = (value: string): boolean =>
      this.tenant === undefined && this.ring.isLegacy(value);
    walk(this.paths.root, stored, (leaf, _container, _key, value) => {
      // Version 1 stored some arrays one encrypted element at a time; any
      // other array in a field that holds one value is that (plain) value.
      const perElement =
        Array.isArray(value) &&
        (leaf.elements || value.some((item) => typeof item === 'string' && legacy(item)));
      for (const item of perElement ? value : [value]) {
        if (item !== null && item !== undefined) {
          visit(leaf.path, valueForm(item) ?? { v1: typeof item === 'string' && legacy(item) });
        }
      }
    });
  }

  /**
   * Looks at a stored document and returns what to write so that every
   * field is encrypted with the current key and every blind index is right,
   * or `undefined` if nothing has to change. `expected` holds the values the
   * changes are based on, to detect a document that changed meanwhile.
   */
  planReencryption(stored: any): StoredChange | undefined {
    return this.withDocument(
      isRecord(stored) ? stored._id : undefined,
      () => this.planFor(stored),
      this.tenantOf(stored),
    );
  }

  private planFor(stored: any): StoredChange | undefined {
    const set: Record<string, unknown> = {};
    const expected: Record<string, unknown> = {};

    const rewrite = (leaf: Leaf, value: unknown, path: string): unknown => {
      if (value === null || value === undefined) {
        return value;
      }
      // Unbound values are read even with bindToDocument: 'require', since
      // binding them is what this is for.
      const plain = this.open(value, false, leaf.path);
      if (!this.ring.isCurrent(value, this.bind !== false)) {
        // Bound values stay bound (never weaker), and become bound with bind.
        const binding =
          this.bind !== false || this.ring.isBound(value) ? this.currentBinding() : undefined;
        set[path] = this.ring.reencrypt(value, plain, leaf.path, binding);
        expected[path] = value;
      }
      return plain;
    };

    const visit = (node: PathNode, value: any, prefix: string): void => {
      if (value === null || typeof value !== 'object') {
        return;
      }
      if (Array.isArray(value)) {
        value.forEach((element, index) => visit(node, element, `${prefix}${index}.`));
        return;
      }
      for (const [key, child] of node.children) {
        const current = value[key];
        if (current === undefined || current === null) {
          continue;
        }
        const path = prefix + key;
        const leaf = child.leaf;
        if (!leaf) {
          visit(child, current, `${path}.`);
          continue;
        }
        // Writes the hash if it is not that of the value, and only while the
        // document still has this value: one that was changed in the meantime
        // would get the hash of its old value.
        const rehash = (plain: unknown): void => {
          const info = leaf.searchable;
          const hash = info && this.storedHash(leaf, asWritten(leaf, plain));
          if (info && hash !== undefined && !sameHash(value[info.indexKey], hash)) {
            set[prefix + info.indexKey] = hash;
            expected[path] ??= current;
          }
        };
        if (leaf.elements && Array.isArray(current)) {
          rehash(current.map((element, index) => rewrite(leaf, element, `${path}.${index}`)));
          continue;
        }
        if (Array.isArray(current) && current.some((element) => this.ring.isLegacy(element))) {
          // Version 1 stored some arrays one encrypted element at a time.
          const plain = current.map((element) => this.ring.decrypt(element, false, leaf.path));
          set[path] = this.encrypt(plain, leaf.path);
          expected[path] = current;
          continue;
        }
        rehash(rewrite(leaf, current, path));
      }
    };

    visit(this.paths.root, stored, '');
    return Object.keys(set).length > 0 ? { set, expected } : undefined;
  }

  /**
   * Looks at a stored document and returns what to write so that the fields
   * (all of them, or those in `only`) hold their plain values and have no
   * blind index, or `undefined` if nothing has to change. The reverse of
   * {@link planReencryption}, with the same `expected`.
   */
  planDecryption(stored: any, only?: ReadonlySet<string>): StoredChange | undefined {
    return this.withDocument(
      isRecord(stored) ? stored._id : undefined,
      () => this.plainPlanFor(stored, only),
      this.tenantOf(stored),
    );
  }

  private plainPlanFor(stored: any, only?: ReadonlySet<string>): StoredChange | undefined {
    const set: Record<string, unknown> = {};
    const unset: Record<string, ''> = {};
    const expected: Record<string, unknown> = {};

    // Plain values are left as they are: a run can be repeated or resumed.
    const reveal = (leaf: Leaf, value: unknown, path: string): void => {
      const plain = this.open(value, false, leaf.path);
      if (plain !== value) {
        set[path] = plain;
        expected[path] = value;
      }
    };

    const visit = (node: PathNode, value: any, prefix: string): void => {
      if (value === null || typeof value !== 'object') {
        return;
      }
      if (Array.isArray(value)) {
        value.forEach((element, index) => visit(node, element, `${prefix}${index}.`));
        return;
      }
      for (const [key, child] of node.children) {
        const current = value[key];
        const path = prefix + key;
        const leaf = child.leaf;
        if (!leaf) {
          visit(child, current, `${path}.`);
          continue;
        }
        if (only && !only.has(leaf.path)) {
          continue;
        }
        if (Array.isArray(current)) {
          // Arrays of values, and the arrays version 1 stored that way.
          current.forEach((element, index) => reveal(leaf, element, `${path}.${index}`));
        } else if (current !== undefined && current !== null) {
          reveal(leaf, current, path);
        }
        // Also the hash of a field that was searchable once and is not now;
        // then only what looks like one, not a field the application named so.
        const indexKey = key + BLIND_INDEX_SUFFIX;
        const hash = value[indexKey];
        if (leaf.searchable ? hash !== undefined : isHash(hash)) {
          unset[prefix + indexKey] = '';
          // Only while the document still has the value looked at here: one
          // that was changed meanwhile has a hash of its own to keep.
          expected[path] = current ?? null;
        }
      }
    };

    visit(this.paths.root, stored, '');
    return Object.keys(set).length + Object.keys(unset).length > 0
      ? { set, unset, expected }
      : undefined;
  }
}

hideKeys(Engine, 'Engine', ['keys']);
