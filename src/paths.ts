import { EncryptionConfigError } from './errors';

/** Suffix of the field that holds the blind index of a searchable field. */
export const BLIND_INDEX_SUFFIX = '__bidx';

/**
 * Per-field options of a searchable (blind-indexed) field.
 *
 * @example
 * ```ts
 * schema.plugin(mongooseEncryptionDecryption, {
 *   fields: ['email'],
 *   keys: [{ id: 'k1', key: process.env.FIELD_KEY! }],
 *   searchKey: process.env.SEARCH_KEY!,
 *   searchable: { email: { normalize: (v: string) => v.trim().toLowerCase(), unique: true } },
 * });
 * ```
 * @since 2.0.0
 */
export interface SearchableOptions {
  /**
   * Changes a value before it is hashed, e.g. to ignore case. It runs on
   * writes and on queries, so both sides hash the same text.
   */
  normalize?: (value: any) => any;
  /**
   * Makes the index unique, to reject two documents with the same value. Not
   * for fields inside an array.
   */
  unique?: boolean;
  /**
   * Lengths of the start of the value that can be searched, with
   * `/^017/` for `prefix: 3`: whole numbers from 3 to 64. Every length is a
   * hash of its own that reveals which documents share that start. For
   * string fields outside arrays, and not with `unique`. A `normalize`
   * must treat the start like the whole (lower case, removing spaces).
   *
   * @since 2.1.0
   */
  prefix?: number | number[];
  /**
   * Like `prefix`, for the end of the value: `/5678$/` for `suffix: 4`.
   *
   * @since 2.1.0
   */
  suffix?: number | number[];
}

export interface SearchableInfo {
  /** Name of the index field inside the object that holds the value. */
  indexKey: string;
  /** Full path of the index field. */
  indexPath: string;
  normalize?: (value: any) => any;
  /** Lengths of the start and the end that can be searched. */
  prefix: number[];
  suffix: number[];
}

/**
 * Deletes the blind index of a field from data, where it is: `segments` is
 * the path of the field from there, through objects and arrays.
 */
export function removeIndex(target: unknown, segments: string[], indexKey: string): void {
  const data = raw(target);
  if (Array.isArray(data)) {
    data.forEach((item) => removeIndex(item, segments, indexKey));
  } else if (isRecord(data)) {
    if (segments.length > 1) {
      removeIndex(data[segments[0]], segments.slice(1), indexKey);
    } else {
      delete data[indexKey];
    }
  }
}

/** One encrypted field, as the options and the schema describe it. */
export interface Leaf {
  /** Path as listed in the options, e.g. `contacts.phone`. */
  path: string;
  /** Last part of the path. */
  key: string;
  /** The schema declares an array of values: each element is encrypted. */
  elements: boolean;
  /** Schema type of one value (of one element for arrays), if declared. */
  type?: any;
  /** Schema type of the array itself, for `elements` fields. */
  arrayType?: any;
  /** The path goes through an array of subdocuments. */
  inArray: boolean;
  searchable?: SearchableInfo;
}

/**
 * What the schema holds at one part of a path:
 * - `nested`: a nested object declared in the schema
 * - `single`: one subdocument with its own schema
 * - `array`: an array of subdocuments
 * - `free`: not declared (inside a Mixed value, or a schema that is not strict)
 */
export type NodeKind = 'nested' | 'single' | 'array' | 'free';

/** Tree of the encrypted paths, built once per schema. */
export interface PathNode {
  children: Map<string, PathNode>;
  leaf?: Leaf;
  kind?: NodeKind;
}

export interface CompiledPaths {
  root: PathNode;
  leaves: Leaf[];
  /** Leaves grouped by the first part of their path. */
  topLevelKeys: string[];
}

/** Errors raised for a path the schema does not declare (see `isUnknownPathError`). */
const UNKNOWN_PATH_ERRORS = new WeakSet<object>();

/**
 * Whether an error from {@link compilePaths} means "this path is not in the
 * schema", which the 1.x-compatible `encodedFields` option tolerates.
 */
export function isUnknownPathError(error: unknown): boolean {
  return typeof error === 'object' && error !== null && UNKNOWN_PATH_ERRORS.has(error);
}

// No dots, no leading $, no whitespace (newlines) and no NUL: the path is part
// of the authenticated data and of the search hash, where "\n" and "\0" are
// separators.
const SEGMENT_PATTERN = /^[^.$\s\0][^.\s\0]*$/;

/** An object's own property: a field can be named `toString` or `constructor`. */
function own(object: Record<string, any>, key: string): any {
  return Object.prototype.hasOwnProperty.call(object, key) ? object[key] : undefined;
}

function describeType(type: any): string {
  return type?.instance ?? 'unknown';
}

interface Resolved {
  type?: any;
  arrayType?: any;
  elements: boolean;
  /** The path goes through an array of subdocuments. */
  throughArray: boolean;
  /** What each part of the path before the last one is. */
  kinds: NodeKind[];
  /** Schema that owns the last part of the path, with the local path in it. */
  owner?: { schema: any; localPath: string };
}

function elementTypeOf(arrayType: any): any {
  return arrayType.$embeddedSchemaType ?? arrayType.embeddedSchemaType ?? arrayType.caster;
}

/**
 * Finds the schema type of a path, walking into nested schemas and arrays of
 * subdocuments.
 */
function resolve(schema: any, path: string): Resolved {
  const total = path.split('.').length;
  let current = schema;
  let rest = path.split('.');
  let throughArray = false;
  const kinds: NodeKind[] = [];
  const free = (): Resolved => {
    while (kinds.length < total - 1) {
      kinds.push('free');
    }
    return { elements: false, throughArray, kinds };
  };

  for (;;) {
    let matched = false;
    for (let length = rest.length; length >= 1; length--) {
      const localPath = rest.slice(0, length).join('.');
      const type = own(current.paths, localPath);
      if (!type) {
        continue;
      }
      matched = true;
      // The parts of a dotted schema path before its last one are nested objects.
      for (let index = 0; index < length - 1; index++) {
        kinds.push('nested');
      }
      if (length === rest.length) {
        return finish(type, path, throughArray, kinds, { schema: current, localPath });
      }
      if (type.instance === 'Mixed') {
        // The rest of the path lives inside a Mixed value: not declared.
        return free();
      }
      if (type.schema && type.instance !== 'Map') {
        if (type.$isMongooseDocumentArray || type.instance === 'Array') {
          throughArray = true;
          kinds.push('array');
        } else {
          kinds.push('single');
        }
        current = type.schema;
        rest = rest.slice(length);
        break;
      }
      throw new EncryptionConfigError(
        `The field "${path}" cannot be encrypted: "${localPath}" has the type ${describeType(type)}, which cannot contain fields.`,
      );
    }
    if (!matched) {
      if (current.options?.strict === false) {
        return free();
      }
      const rest_ = rest.join('.');
      const nested =
        current.nested?.[rest_] === true ||
        Object.keys(current.paths).some((candidate) => candidate.startsWith(`${rest_}.`));
      const error = new EncryptionConfigError(
        nested
          ? `The field "${path}" is a nested object. List the fields inside it, for example "${path}.${
              Object.keys(current.paths)
                .find((candidate) => candidate.startsWith(`${rest_}.`))
                ?.slice(rest_.length + 1) ?? 'name'
            }", or use Schema.Types.Mixed to encrypt it as one value.`
          : `The field "${path}" is not in the schema. Check the spelling, or declare the field.`,
      );
      UNKNOWN_PATH_ERRORS.add(error);
      throw error;
    }
  }
}

function finish(
  type: any,
  path: string,
  throughArray: boolean,
  kinds: NodeKind[],
  owner: { schema: any; localPath: string },
): Resolved {
  if (type.instance === 'Map' || type.$isSchemaMap) {
    throw new EncryptionConfigError(
      `The field "${path}" is a Map, which cannot be encrypted. Use Schema.Types.Mixed instead.`,
    );
  }
  if (type.instance === 'Array') {
    if (type.schema) {
      throw new EncryptionConfigError(
        `The field "${path}" is an array of subdocuments. List the fields inside it, for example "${path}.name".`,
      );
    }
    const elementType = elementTypeOf(type);
    if (elementType?.instance === 'Array' || elementType?.schema) {
      throw new EncryptionConfigError(
        `The field "${path}" is an array of arrays, which cannot be encrypted. Use Schema.Types.Mixed instead.`,
      );
    }
    return { type: elementType, arrayType: type, elements: true, throughArray, kinds, owner };
  }
  if (type.schema) {
    throw new EncryptionConfigError(
      `The field "${path}" is a subdocument. List the fields inside it, for example "${path}.name".`,
    );
  }
  // Any other type: values are encrypted after Mongoose has cast them and
  // decrypted before Mongoose reads them, so the type does not matter.
  return { type, elements: false, throughArray, kinds, owner };
}

/** The `prefix` or `suffix` option as a list of lengths. */
function lengths(path: string, name: string, option: number | number[] | undefined): number[] {
  const list = option === undefined ? [] : Array.isArray(option) ? option : [option];
  for (const length of list) {
    // One or two characters have so few values that their hashes could be
    // guessed by counting; long ones are better served by equality.
    if (!Number.isInteger(length) || length < 3 || length > 64) {
      throw new EncryptionConfigError(
        `"searchable.${path}.${name}" must be a whole number from 3 to 64, or a list of them.`,
      );
    }
  }
  return [...new Set(list)];
}

/**
 * Checks the field lists against the schema and builds the path tree. It
 * also adds the blind index fields of searchable fields to the schema.
 */
export function compilePaths(
  schema: any,
  fields: string[],
  searchable: Record<string, SearchableOptions>,
  registerIndexes = true,
): CompiledPaths {
  if (!Array.isArray(fields) || fields.length === 0) {
    throw new EncryptionConfigError('List the fields to encrypt in "fields" (or "encodedFields").');
  }
  const root: PathNode = { children: new Map() };
  const leaves: Leaf[] = [];
  const seen = new Set<string>();

  for (const path of fields) {
    if (typeof path !== 'string' || path.length === 0) {
      throw new EncryptionConfigError('Every field must be a non-empty string.');
    }
    const segments = path.split('.');
    for (const segment of segments) {
      if (!SEGMENT_PATTERN.test(segment) || /^\d+$/.test(segment)) {
        throw new EncryptionConfigError(
          `"${path}" is not a valid field path. Use names separated by dots, without array positions.`,
        );
      }
    }
    if (segments[0] === '_id') {
      throw new EncryptionConfigError('"_id" cannot be encrypted.');
    }
    if (seen.has(path)) {
      throw new EncryptionConfigError(`The field "${path}" is listed twice.`);
    }
    seen.add(path);

    const resolved = resolve(schema, path);
    const leaf: Leaf = {
      path,
      key: segments[segments.length - 1],
      elements: resolved.elements,
      type: resolved.type,
      arrayType: resolved.arrayType,
      inArray: resolved.throughArray,
    };

    const searchOptions = own(searchable, path);
    if (searchOptions) {
      const prefix = lengths(path, 'prefix', searchOptions.prefix);
      const suffix = lengths(path, 'suffix', searchOptions.suffix);
      if (prefix.length + suffix.length > 0) {
        if (resolved.throughArray || resolved.elements) {
          // The hashes of one value are an array; inside another array, the
          // positional operator ("contacts.$") would point to the wrong one.
          throw new EncryptionConfigError(
            `"searchable.${path}" cannot have "prefix" or "suffix": the field is inside an array.`,
          );
        }
        if (searchOptions.unique) {
          // The index would refuse two values that only share an end.
          throw new EncryptionConfigError(
            `"searchable.${path}" cannot have "unique" together with "prefix" or "suffix".`,
          );
        }
        if (resolved.type?.instance !== 'String') {
          throw new EncryptionConfigError(
            `"searchable.${path}" can only have "prefix" or "suffix" on a String field.`,
          );
        }
      }
      if ((resolved.throughArray || resolved.elements) && searchOptions.unique) {
        // MongoDB indexes an element without the field as null, so two
        // documents with such an element would count as duplicates.
        throw new EncryptionConfigError(
          `The field "${path}" cannot be unique: it is inside an array.`,
        );
      }
      const indexKey = leaf.key + BLIND_INDEX_SUFFIX;
      leaf.searchable = {
        indexKey,
        indexPath: [...segments.slice(0, -1), indexKey].join('.'),
        normalize: searchOptions.normalize,
        prefix,
        suffix,
      };
      if (!resolved.owner) {
        // Mongoose drops fields it does not know from a query (strictQuery),
        // and such a query would then match every document.
        throw new EncryptionConfigError(
          `The field "${path}" cannot be searchable: it is not declared in the schema.`,
        );
      }
      // The hash is written and read below Mongoose, so it needs no field
      // in the schema, only an index.
      if (registerIndexes) {
        schema.index(
          { [leaf.searchable.indexPath]: 1 },
          searchOptions.unique ? { unique: true, sparse: true } : {},
        );
      }
    }

    let node = root;
    segments.forEach((segment, index) => {
      if (node.leaf) {
        throw new EncryptionConfigError(
          `The fields "${node.leaf.path}" and "${path}" overlap. List only one of them.`,
        );
      }
      let child = node.children.get(segment);
      if (!child) {
        child = { children: new Map() };
        node.children.set(segment, child);
      }
      if (index < segments.length - 1) {
        child.kind = resolved.kinds[index];
      }
      if (index === segments.length - 1) {
        if (child.children.size > 0) {
          throw new EncryptionConfigError(
            `The field "${path}" contains other listed fields. List only one of them.`,
          );
        }
        child.leaf = leaf;
      }
      node = child;
    });
    leaves.push(leaf);
  }

  for (const path of Object.keys(searchable)) {
    if (!seen.has(path)) {
      throw new EncryptionConfigError(`The searchable field "${path}" is not in "fields".`);
    }
  }

  return { root, leaves, topLevelKeys: [...root.children.keys()] };
}

/**
 * Whether a value is a Mongoose document. A key `$__` alone does not make it
 * one: a parsed request body can hold that key, and data taken for a document
 * is passed on as it is, so its fields would be stored as plain text. JSON
 * cannot hold a function, so the check asks for one too.
 */
export function isDocument(value: any): boolean {
  return value.$__ !== undefined && typeof value.toObject === 'function';
}

/**
 * Whether an object is a BSON value such as an ObjectId. Those are instances
 * of a class with `_bsontype` on its prototype. As a key of the object itself,
 * or of a plain prototype (`Object.assign({}, body)` with a `__proto__` key in
 * the body), it is data, for the same reason as `$__` in isDocument().
 */
function isBsonValue(value: any): boolean {
  return (
    value._bsontype !== undefined &&
    typeof value.constructor === 'function' &&
    value.constructor !== Object &&
    !Object.keys(value).includes('_bsontype')
  );
}

/**
 * Returns the plain object or array behind a Mongoose document or array, so
 * that it can be read and changed without Mongoose tracking the change.
 */
export function raw(value: any): any {
  if (value !== null && typeof value === 'object') {
    if (isDocument(value) && value._doc !== undefined) {
      return value._doc;
    }
    if (Array.isArray(value)) {
      const inner = (value as any).__array;
      return Array.isArray(inner) ? inner : value;
    }
  }
  return value;
}

export function isPlainObject(value: unknown): value is Record<string, any> {
  if (value === null || typeof value !== 'object') {
    return false;
  }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

/**
 * Whether a value is an object whose properties are fields: a plain object
 * or an instance of a class (a DTO), but not an array, a date, a buffer, a
 * Mongoose document or a BSON value such as an ObjectId.
 */
export function isRecord(value: unknown): value is Record<string, any> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const candidate = value as any;
  return !(
    candidate instanceof Date ||
    candidate instanceof Map ||
    candidate instanceof Set ||
    candidate instanceof RegExp ||
    ArrayBuffer.isView(candidate) ||
    isBsonValue(candidate) ||
    isDocument(candidate)
  );
}

export type LeafVisitor = (leaf: Leaf, container: any, key: string, value: any) => void;

/**
 * Calls `visit` for every encrypted field that has a value in `value`, going
 * through nested objects, subdocuments and arrays. `visitArray` is called
 * for every array of subdocuments on the way.
 */
export function walk(
  node: PathNode,
  value: any,
  visit: LeafVisitor,
  visitArray?: (array: any) => void,
): void {
  const target = raw(value);
  if (target === null || typeof target !== 'object') {
    return;
  }
  if (Array.isArray(target)) {
    visitArray?.(value);
    for (let index = 0; index < target.length; index++) {
      walk(node, target[index], visit, visitArray);
    }
    return;
  }
  if (target instanceof Map) {
    return;
  }
  for (const [key, child] of node.children) {
    const next = target[key];
    if (next === undefined || next === null) {
      continue;
    }
    if (child.leaf) {
      visit(child.leaf, target, key, next);
    } else {
      walk(child, next, visit, visitArray);
    }
  }
}

export type Relation =
  | { kind: 'none' }
  | { kind: 'leaf'; leaf: Leaf }
  | { kind: 'inside'; leaf: Leaf }
  | { kind: 'ancestor'; node: PathNode };

const POSITIONAL_PATTERN = /^(?:\d+|\$|\$\[.*\])$/;

export function isPositional(segment: string): boolean {
  return POSITIONAL_PATTERN.test(segment);
}

/**
 * Says how a path used in a query or an update relates to the encrypted
 * fields. Array positions (`0`, `$`, `$[]`, `$[name]`) are ignored.
 */
export function relate(start: PathNode, path: string): Relation {
  let node = start;
  const segments = path.split('.');
  for (let index = 0; index < segments.length; index++) {
    const segment = segments[index];
    if (isPositional(segment)) {
      continue;
    }
    const child = node.children.get(segment);
    if (!child) {
      return { kind: 'none' };
    }
    if (child.leaf) {
      // Only an array of values has positions; anything else after the
      // field is a part of its (encrypted) value.
      const rest = segments.slice(index + 1);
      const whole = child.leaf.elements
        ? rest.length <= 1 && rest.every(isPositional)
        : rest.length === 0;
      return whole ? { kind: 'leaf', leaf: child.leaf } : { kind: 'inside', leaf: child.leaf };
    }
    node = child;
  }
  return node === start ? { kind: 'none' } : { kind: 'ancestor', node };
}

/**
 * Top-level fields that `encryptAllExcept` never encrypts, because Mongoose
 * reads them itself: `_id`, the version key, the discriminator key and the
 * timestamps. (`_id` at deeper levels is handled by name.)
 */
function alwaysReadable(schema: any): Set<string> {
  const always = new Set<string>(['_id']);
  for (const option of ['versionKey', 'discriminatorKey']) {
    const name = schema?.options?.[option];
    if (typeof name === 'string' && name) {
      always.add(name);
    }
  }
  // Timestamps are metadata that Mongoose writes itself and that is often
  // sorted by; Mongoose also adds their paths only after the plugin ran.
  const timestamps = schema?.options?.timestamps;
  if (timestamps) {
    const names = typeof timestamps === 'object' ? timestamps : {};
    for (const [option, fallback] of [
      ['createdAt', 'createdAt'],
      ['updatedAt', 'updatedAt'],
    ] as const) {
      const value = names[option];
      if (value !== false) {
        always.add(typeof value === 'string' ? value : fallback);
      }
    }
  }
  return always;
}

/**
 * Whether `encryptAllExcept` keeps a path readable: listed (or below a listed
 * path), `_id` at any level, or one of the fields Mongoose reads itself.
 * Array positions in the path are ignored.
 */
export function readableUnder(schema: any, except: string[]): (path: string) => boolean {
  const always = alwaysReadable(schema);
  const list = [...except];
  const declared = declaredPaths(schema);
  return (path) => {
    const segments = path.split('.').filter((segment) => !isPositional(segment));
    const clean = segments.join('.');
    // `_id` counts only where the schema has it: under a declared parent, not
    // under any name (`leak._id` must not be a way to store data readable).
    const parent = segments.slice(0, -1).join('.');
    return (
      (segments[segments.length - 1] === '_id' && (parent === '' || declared.has(parent))) ||
      always.has(clean) ||
      list.some((item) => clean === item || clean.startsWith(`${item}.`))
    );
  };
}

/**
 * The fields of a schema that `encryptAllExcept` encrypts: every declared
 * field, through nested objects, subdocuments and arrays of subdocuments,
 * except the listed ones (and everything below them) and the fields Mongoose
 * needs to read itself: `_id` at any level, the version key, the
 * discriminator key and the timestamps (`createdAt`, `updatedAt`).
 *
 * Fail-safe by design: a field that is added to the schema later is
 * encrypted unless someone lists it. A schema that is not strict is refused,
 * because fields that are not declared could not be known, and an exception
 * that is not a field of the schema is refused, so a typo cannot leave the
 * intended field readable while the misspelled one is "kept readable".
 */
export function allFieldsExcept(schema: any, except: string[]): string[] {
  if (!Array.isArray(except) || except.some((path) => typeof path !== 'string' || !path)) {
    throw new EncryptionConfigError('"encryptAllExcept" must be a list of field paths.');
  }
  if (schema?.options?.strict === false) {
    throw new EncryptionConfigError(
      '"encryptAllExcept" needs a strict schema: fields that the schema does not declare cannot be known, ' +
        'so they would be stored readable. Use "fields" instead, or make the schema strict.',
    );
  }
  const always = alwaysReadable(schema);
  const excepted = (path: string): boolean =>
    except.some((item) => path === item || path.startsWith(`${item}.`));
  const known = new Set<string>();
  const out: string[] = [];

  const stack = new Set<any>();
  const visit = (current: any, prefix: string, top: boolean): void => {
    if (stack.has(current)) {
      throw new EncryptionConfigError(
        `"encryptAllExcept" cannot follow the schema at "${prefix.slice(0, -1)}": it contains ` +
          'itself. List that path in "encryptAllExcept", or use "fields".',
      );
    }
    stack.add(current);
    for (const [local, type] of Object.entries<any>(current.paths)) {
      if (local.includes('$*')) {
        continue; // the values of a Map: the Map itself is the field
      }
      const path = prefix + local;
      const segments = local.split('.');
      known.add(path);
      segments.forEach((_, index) => known.add(prefix + segments.slice(0, index + 1).join('.')));
      if (segments[segments.length - 1] === '_id' || (top && always.has(local))) {
        continue;
      }
      if (excepted(path)) {
        continue;
      }
      // A subdocument or an array of subdocuments: its fields are listed.
      if (type?.schema && type.instance !== 'Map') {
        const embedded = type.schema.discriminators;
        if (embedded && Object.keys(embedded).length > 0) {
          // Their fields are not in this schema, so they would be stored
          // readable: refuse rather than leak.
          throw new EncryptionConfigError(
            `"${path}" has embedded discriminators, whose fields "encryptAllExcept" cannot see. ` +
              `Use "fields" for this schema, or list "${path}" in "encryptAllExcept" to keep it readable.`,
          );
        }
        if (type.schema.options?.strict === false) {
          throw new EncryptionConfigError(
            `"${path}" has a schema that is not strict: fields it does not declare would be stored ` +
              `readable. Make it strict, list "${path}" in "encryptAllExcept", or use "fields".`,
          );
        }
        visit(type.schema, `${path}.`, false);
      } else {
        out.push(path);
      }
    }
    stack.delete(current);
  };
  visit(schema, '', true);

  for (const item of except) {
    if (!known.has(item) && !always.has(item)) {
      throw new EncryptionConfigError(
        `"${item}" in "encryptAllExcept" is not a field of the schema. Check the spelling.`,
      );
    }
  }
  if (out.length === 0) {
    throw new EncryptionConfigError('"encryptAllExcept" leaves no field to encrypt.');
  }
  return out;
}

/**
 * Sets a property as an own, enumerable property. Plain assignment of the key
 * `__proto__` (possible in parsed JSON) would change the object's prototype
 * instead and drop the field; this keeps it as data.
 */
export function put(target: Record<string, any>, key: string, value: unknown): void {
  if (key === '__proto__') {
    Object.defineProperty(target, key, {
      value,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  } else {
    target[key] = value;
  }
}

/**
 * A `Map` as the plain object the driver would store (BSON serializes a Map
 * as a document). Used where maps can stand for documents, operators or
 * operands, so that no check or encryption step is skipped because a value
 * is a Map and not an object.
 */
export function fromMap<T>(value: T): T {
  return (value instanceof Map ? Object.fromEntries(value) : value) as T;
}

/** {@link fromMap} on an update (or each stage of one) and on each operator's operand. */
export function plainUpdate(update: any): any {
  if (Array.isArray(update)) {
    return update.map(plainUpdate);
  }
  const data = fromMap(update);
  if (!isRecord(data)) {
    return data;
  }
  let out: Record<string, any> | undefined;
  for (const [key, value] of Object.entries(data)) {
    if (value instanceof Map) {
      out ??= { ...data };
      put(out, key, Object.fromEntries(value));
    }
  }
  return out ?? data;
}

/** Every path the schema declares, through nested objects and subdocuments. */
function declaredPaths(schema: any): Set<string> {
  const out = new Set<string>();
  const seen = new Set<any>();
  const visit = (current: any, prefix: string): void => {
    if (!current?.paths || seen.has(current)) {
      return;
    }
    seen.add(current);
    for (const [local, type] of Object.entries<any>(current.paths)) {
      const segments = local.split('.');
      segments.forEach((_, index) => out.add(prefix + segments.slice(0, index + 1).join('.')));
      if (type?.schema && type.instance !== 'Map') {
        visit(type.schema, `${prefix}${local}.`);
      }
    }
  };
  visit(schema, '');
  return out;
}
