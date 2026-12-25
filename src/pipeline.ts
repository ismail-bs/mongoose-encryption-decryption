/**
 * Aggregation pipelines: follows the encrypted fields from stage to stage.
 *
 * Responsibility: rewrite `$match` wherever an encrypted field is still what
 * the document holds, also after `$addFields` or inside `$facet`; warn where
 * MongoDB would compute with encrypted text; and say what the last stage
 * writes, so that `$merge` and `$out` cannot store plain text in an encrypted
 * field.
 * Depends on: `paths.ts`, `crypto.ts` (form of a stored value), `errors.ts`,
 * `warnings.ts`. Used by: `engine.ts` (`transformPipeline`) and `plugin.ts`
 * (`checkPipelineTarget`).
 *
 * Two modes. Up to the first stage that reshapes documents, an impossible
 * condition, sort or group is an error, as it always was. After it, 2.1 sent
 * everything to MongoDB as is; an error there could stop applications that
 * run today, so it is a warning (`MED_AGG001`) until the next major version.
 */
import { valueForm } from './crypto';
import { EncryptionError, UnsupportedOperationError } from './errors';
import { fromMap, isPlainObject, isRecord, Leaf, PathNode, raw, relate } from './paths';
import { warnOnce, WarningCodes } from './warnings';

/**
 * What a path holds at some stage: a stored encrypted value, a value MongoDB
 * computed or read in plain text, nothing, or something not known.
 */
export type Content = 'encrypted' | 'plain' | 'absent' | 'unknown';

/** What the schema says about a path that is not encrypted, if it has it. */
export type Declared = (path: string) => Content | undefined;

/** How `$match` treats the fields after a stage that reshaped documents. */
export interface MatchContext {
  /** Arrays of values that an earlier `$unwind` stage split. */
  unwound: Leaf[];
  /** No longer the stored value: a condition on them is left alone. */
  replaced: Set<Leaf>;
  /** Still encrypted, but their search hash is gone. */
  unindexed: Set<Leaf>;
  /** Takes the place of the error for `$expr` on an encrypted field. */
  expression?: (expression: unknown) => void;
}

/** What the engine does for a pipeline. */
export interface PipelineRules {
  root: PathNode;
  leaves: Leaf[];
  match(filter: any, context: MatchContext): any;
  sort(sort: any): void;
  /** The encrypted field an expression reads, also inside an object. */
  field(expression: unknown): string | undefined;
  /** Whether a text has the form of a value stored by version 1. */
  legacy(text: string): boolean;
}

/** Where a pipeline writes its results, and what it writes there. */
export interface PipelineOutput {
  operator: '$merge' | '$out';
  /** `undefined`: the database of the aggregation. */
  db?: string;
  collection: string;
  /**
   * What is written to a path, for every way the stage writes. `own`: the
   * results go back to the collection they come from, so that a field no
   * stage touched stays what it was.
   */
  content(path: string, own: boolean): Content[];
}

export interface PipelineResult {
  pipeline: any;
  output?: PipelineOutput;
}

interface LeafState {
  content: Content;
  /** It is the value that was stored at this path (its hash fits it). */
  original: boolean;
  /** The hash that was stored next to it is still there. */
  hashed: boolean;
}

const just = (content: Content): LeafState => ({ content, original: false, hashed: false });

/** Stages after which every document still has its fields at their paths. */
const KEEPING = new Set(['$limit', '$skip', '$sample', '$unwind', '$lookup']);
const GROUPING = new Set(['$group', '$bucket', '$bucketAuto', '$sortByCount']);

/**
 * Operators that give a wrong result for encrypted text without an error of
 * MongoDB. `$add` or `$year`, which fail on a string, are not here.
 */
const COMPARING = new Set(['$eq', '$ne', '$gt', '$gte', '$lt', '$lte', '$cmp', '$in']);
const MISREADING = new Set([
  ...COMPARING,
  ...['$sum', '$avg', '$min', '$max', '$minN', '$maxN', '$stdDevPop', '$stdDevSamp'],
  ...['$median', '$percentile', '$addToSet', '$concat', '$toLower', '$toUpper', '$strcasecmp'],
  ...['$substr', '$substrBytes', '$substrCP', '$strLenBytes', '$strLenCP', '$split'],
  ...['$indexOfBytes', '$indexOfCP', '$regexMatch', '$regexFind', '$regexFindAll'],
  ...['$replaceOne', '$replaceAll'],
]);

/** Accumulators that pick by an order of their own. */
const SORTING = new Set(['$top', '$topN', '$bottom', '$bottomN']);

/** Operators that return (one of) their arguments, or a list of them. */
const PASSING = new Set([
  ...['$first', '$last', '$min', '$max', '$push', '$addToSet', '$ifNull', '$toString'],
  ...['$trim', '$ltrim', '$rtrim', '$reverseArray', '$concatArrays', '$setUnion'],
  ...['$filter', '$sortArray', '$firstN', '$lastN', '$slice', '$arrayElemAt'],
]);
/** Of those, the ones whose other arguments are not part of the result. */
const PASSING_FIRST = new Set(['$slice', '$arrayElemAt']);
/** Operators that keep the objects of an array whole. */
const KEEPING_ITEMS = new Set(['$filter', '$sortArray', '$slice', '$reverseArray']);

/** Operators whose result MongoDB computes, so it is never a stored value. */
const COMPUTING = new Set([
  ...COMPARING,
  ...['$sum', '$avg', '$count', '$stdDevPop', '$stdDevSamp', '$concat', '$toLower', '$toUpper'],
  ...['$substr', '$substrBytes', '$substrCP', '$strLenBytes', '$strLenCP', '$split', '$size'],
  ...['$replaceOne', '$replaceAll', '$dateToString', '$add', '$subtract', '$multiply', '$divide'],
  ...['$mod', '$abs', '$ceil', '$floor', '$round', '$trunc', '$toInt', '$toLong', '$toDouble'],
  ...['$toDecimal', '$toDate', '$toBool', '$and', '$or', '$not', '$type', '$rand'],
]);

/** The only key of an operator expression, `{ $op: ... }`. */
function operatorOf(expression: Record<string, any>): string | undefined {
  const keys = Object.keys(expression);
  return keys.length === 1 && keys[0].startsWith('$') ? keys[0] : undefined;
}

/** The arguments whose value an operator uses. */
function argumentsOf(operator: string, argument: any): unknown[] {
  if (Array.isArray(argument)) {
    return PASSING_FIRST.has(operator) ? argument.slice(0, 1) : argument;
  }
  if (isPlainObject(argument) && !operatorOf(argument) && 'input' in argument) {
    return [argument.input, argument.find].filter((part) => part !== undefined);
  }
  return [argument];
}

/** The branches of `$cond` and `$switch`, one of which is the result. */
function branchesOf(operator: string, argument: any): unknown[] | undefined {
  if (operator === '$cond') {
    return Array.isArray(argument) ? argument.slice(1) : [argument?.then, argument?.else];
  }
  if (operator === '$switch' && isRecord(argument)) {
    const branches = Array.isArray(argument.branches) ? argument.branches : [];
    return [...branches.map((branch: any) => branch?.then), argument.default];
  }
  return undefined;
}

/** The path that `"$a.b"`, `"$$ROOT.a.b"` or `"$$CURRENT.a.b"` reads. */
function pathOf(expression: unknown): string | undefined {
  if (typeof expression !== 'string') {
    return undefined;
  }
  const match = /^\$(?:\$(?:ROOT|CURRENT)\.)?([^$].*)$/s.exec(expression);
  return match?.[1];
}

/** The mildest description that holds for a value that may be any of these. */
function together(contents: Content[]): Content {
  for (const content of ['plain', 'unknown', 'encrypted'] as const) {
    if (contents.includes(content)) {
      return content;
    }
  }
  return 'absent';
}

function isBelow(path: string, parent: string): boolean {
  return path.startsWith(`${parent}.`);
}

/** What the documents of one stage look like, as far as it matters here. */
class Shape {
  readonly leaves = new Map<Leaf, LeafState>();
  /** Paths that a stage wrote, or removed (`absent`). */
  readonly written = new Map<string, Content>();
  /** Fields that hold a whole document of an earlier stage. */
  readonly copies = new Map<string, Shape>();
  /** Paths that still hold what is stored; `undefined` means all of them. */
  kept: Set<string> | undefined;
  /** Nothing is known any more. */
  opaque = false;
  /** Arrays of values that an `$unwind` stage split. */
  unwound: Leaf[] = [];
  /** Fields that no stage touched are those of the collection. */
  direct = false;

  constructor(readonly rules: PipelineRules) {}

  /** The documents as they are stored. */
  static stored(rules: PipelineRules): Shape {
    const shape = new Shape(rules);
    shape.direct = true;
    for (const leaf of rules.leaves) {
      const hashed = leaf.searchable !== undefined;
      shape.leaves.set(leaf, { content: 'encrypted', original: true, hashed });
    }
    return shape;
  }

  /** Documents without any field. */
  static empty(rules: PipelineRules): Shape {
    const shape = new Shape(rules);
    for (const leaf of rules.leaves) {
      shape.leaves.set(leaf, just('absent'));
    }
    shape.kept = new Set();
    return shape;
  }

  copy(): Shape {
    const shape = new Shape(this.rules);
    this.leaves.forEach((state, leaf) => shape.leaves.set(leaf, state));
    this.written.forEach((content, path) => shape.written.set(path, content));
    this.copies.forEach((copied, path) => shape.copies.set(path, copied));
    shape.kept = this.kept && new Set(this.kept);
    shape.opaque = this.opaque;
    shape.unwound = [...this.unwound];
    shape.direct = this.direct;
    return shape;
  }

  get context(): MatchContext {
    const replaced = new Set<Leaf>();
    const unindexed = new Set<Leaf>();
    this.leaves.forEach((state, leaf) => {
      if (state.content !== 'encrypted') {
        replaced.add(leaf);
      } else if (!state.original || !state.hashed) {
        unindexed.add(leaf);
      }
    });
    return { unwound: this.unwound, replaced, unindexed };
  }

  /** The encrypted field that a path reads or is a part of, if it is still there. */
  leafAt(path: string): { leaf: Leaf; inside: boolean } | undefined {
    const relation = relate(this.rules.root, path);
    return (relation.kind === 'leaf' || relation.kind === 'inside') &&
      this.leaves.get(relation.leaf)?.content === 'encrypted'
      ? { leaf: relation.leaf, inside: relation.kind === 'inside' }
      : undefined;
  }

  /** What a path holds. `missing` stands for a path nothing is known about. */
  at(path: string, declared: Declared, missing: Content): Content {
    if (this.opaque) {
      return 'unknown';
    }
    const relation = relate(this.rules.root, path);
    if (relation.kind === 'leaf') {
      return this.leaves.get(relation.leaf)!.content;
    }
    if (relation.kind === 'inside') {
      const { content } = this.leaves.get(relation.leaf)!;
      return content === 'encrypted' ? 'absent' : content;
    }
    if (relation.kind === 'ancestor') {
      return 'unknown';
    }
    // A later stage changed a part of it.
    if ([...this.written.keys()].some((other) => isBelow(other, path))) {
      return 'unknown';
    }
    for (let part = path; part; part = part.slice(0, Math.max(0, part.lastIndexOf('.')))) {
      const copied = part === path ? undefined : this.copies.get(part);
      if (copied) {
        return copied.at(path.slice(part.length + 1), declared, missing);
      }
      const content = this.written.get(part);
      if (content !== undefined) {
        return part === path || content === 'absent' ? content : 'unknown';
      }
    }
    if (this.holds(path)) {
      return declared(path) ?? missing;
    }
    return this.partsOf(path).length > 0 ? 'unknown' : 'absent';
  }

  /** Whether a stored path is still there, as a whole. */
  private holds(path: string): boolean {
    return !this.kept || [...this.kept].some((other) => other === path || isBelow(path, other));
  }

  /** The parts of a stored object that are still there. */
  private partsOf(path: string): string[] {
    return [...(this.kept ?? [])].filter((other) => isBelow(other, path));
  }

  /** What ends up at a path when these documents are written. */
  result(path: string, declared: Declared, own: boolean): Content {
    return this.direct && own
      ? this.at(path, () => 'encrypted', 'encrypted')
      : this.at(path, declared, 'absent');
  }

  /** The state of an encrypted field, or of the hash of one (`original`: it is there). */
  stateAt(path: string): LeafState {
    const relation = relate(this.rules.root, path);
    if (relation.kind === 'leaf') {
      return this.leaves.get(relation.leaf)!;
    }
    for (const [leaf, state] of this.leaves) {
      if (leaf.searchable?.indexPath === path) {
        return { content: 'unknown', original: state.hashed, hashed: false };
      }
    }
    return just(this.at(path, isDeclaredNowhere, 'unknown'));
  }

  /** Adds the fields of another document over these, as `$mergeObjects` does. */
  overlay(other: Shape): void {
    this.opaque ||= other.opaque;
    other.leaves.forEach((state, leaf) => {
      const before = this.leaves.get(leaf)!;
      if (state.content !== 'absent') {
        // A document may lack the field, and then the value from before stays.
        const mixed = before.content === 'plain' && state.content === 'encrypted';
        this.leaves.set(leaf, mixed ? just('unknown') : state);
      }
    });
    other.written.forEach((content, path) => {
      if (content !== 'absent') {
        this.mark(path, content);
      }
    });
    this.unwound.push(...other.unwound);
    if (this.kept?.size === 0) {
      this.direct = other.direct;
    } else if (other.kept?.size !== 0) {
      this.direct &&= other.direct;
    }
    this.kept = this.kept && other.kept ? new Set([...this.kept, ...other.kept]) : undefined;
  }

  /** Records that a path was written. */
  mark(path: string, content: Content): void {
    for (const map of [this.written, this.copies]) {
      for (const other of [...map.keys()]) {
        if (other === path || isBelow(other, path)) {
          map.delete(other);
        }
      }
    }
    this.written.set(path, content);
  }

  /** Records what a stage stores at a path, for the encrypted fields there. */
  write(path: string, content: (below: string) => LeafState): void {
    this.copies.forEach((copied, parent) => {
      if (isBelow(path, parent)) {
        const changed = copied.copy();
        changed.write(path.slice(parent.length + 1), content);
        this.copies.set(parent, changed);
      }
    });
    this.mark(path, content('').content);
    const relation = relate(this.rules.root, path);
    if (relation.kind === 'leaf') {
      // The hash is a field of its own: this stage did not bring it along.
      const { hashed } = this.leaves.get(relation.leaf)!;
      this.leaves.set(relation.leaf, { ...content(''), hashed });
    } else if (relation.kind === 'inside') {
      // MongoDB replaces the encrypted text with an object that has this part,
      // also when the value is null or missing.
      this.leaves.set(relation.leaf, just('plain'));
    }
    this.leaves.forEach((state, leaf) => {
      if (relation.kind === 'ancestor' && isBelow(leaf.path, path)) {
        this.leaves.set(leaf, content(leaf.path.slice(path.length + 1)));
      } else if (
        leaf.searchable &&
        (leaf.searchable.indexPath === path || isBelow(path, leaf.searchable.indexPath))
      ) {
        this.leaves.set(leaf, { ...state, hashed: content('').original });
      }
    });
  }

  /** Keeps a path of `from`, as an inclusion of `$project` does. */
  include(path: string, from: Shape): void {
    for (const part of from.holds(path) ? [path] : from.partsOf(path)) {
      this.kept?.add(part);
    }
    for (const [other, content] of from.written) {
      if (other === path || isBelow(other, path)) {
        this.written.set(other, content);
      } else if (isBelow(path, other)) {
        this.written.set(path, content === 'absent' ? content : 'unknown');
      }
    }
    from.copies.forEach((copied, other) => {
      if (other === path) {
        this.copies.set(other, copied);
      }
    });
    from.leaves.forEach((state, leaf) => {
      const now = this.leaves.get(leaf)!;
      if (isBelow(leaf.path, path)) {
        this.leaves.set(leaf, state);
      } else if (leaf.path === path) {
        this.leaves.set(leaf, { ...state, hashed: now.hashed });
      } else if (leaf.searchable?.indexPath === path) {
        this.leaves.set(leaf, { ...now, hashed: state.hashed });
      }
    });
  }
}

const isDeclaredNowhere: Declared = () => undefined;

/** The new document in the pipeline of `$merge`: as a whole, and by path. */
interface Incoming {
  shape: Shape;
  at(path: string): Content;
}

/** Reads the expressions of a stage against the documents that reach it. */
class Reader {
  constructor(
    readonly shape: Shape,
    readonly stage: string,
    /** The new document, `$$new`, in the pipeline of `$merge`. */
    readonly incoming?: Incoming,
    readonly declared: Declared = isDeclaredNowhere,
  ) {}

  /** What the value of an expression is. */
  content(expression: unknown): Content {
    const value = raw(expression);
    if (value === null || value === undefined || value === '$$REMOVE') {
      return 'absent';
    }
    if (typeof value === 'string') {
      const path = pathOf(value);
      if (path !== undefined) {
        return this.shape.at(path, this.declared, 'unknown');
      }
      if (this.incoming && value.startsWith('$$new.')) {
        return this.incoming.at(value.slice(6));
      }
      return value.startsWith('$$') ? 'unknown' : this.constant(value);
    }
    if (Array.isArray(value)) {
      return together(value.map((item) => this.content(item)));
    }
    if (!isRecord(value)) {
      return 'plain';
    }
    const operator = operatorOf(value);
    if (!operator) {
      return 'plain';
    }
    const argument = value[operator];
    if (operator === '$literal') {
      return this.constant(argument);
    }
    const branches = branchesOf(operator, argument);
    if (branches || PASSING.has(operator)) {
      return together((branches ?? argumentsOf(operator, argument)).map((it) => this.content(it)));
    }
    return COMPUTING.has(operator) ? 'plain' : 'unknown';
  }

  /** What a constant is: text in a stored format was encrypted by the application. */
  private constant(value: unknown): Content {
    if (value === null || value === undefined) {
      return 'absent';
    }
    if (Array.isArray(value)) {
      return together(value.map((item) => this.constant(item)));
    }
    return typeof value === 'string' &&
      (valueForm(value) !== undefined || this.shape.rules.legacy(value))
      ? 'encrypted'
      : 'plain';
  }

  /** What an expression stores at `path`, and at a path below it. */
  stored(path: string, expression: unknown): (below: string) => LeafState {
    return (below) => {
      let source: unknown = expression;
      for (;;) {
        const operator = isPlainObject(source) ? operatorOf(source) : undefined;
        if (!operator || !KEEPING_ITEMS.has(operator)) {
          break;
        }
        source = argumentsOf(operator, (source as any)[operator])[0];
      }
      // Reordering or shortening an array of values breaks the match with
      // the array of its hashes; objects carry their hashes with them.
      const from = below || source === expression ? pathOf(source) : undefined;
      const suffix = below && `.${below}`;
      if (from !== undefined) {
        const { original, hashed } = this.shape.stateAt(path + suffix);
        return {
          content: this.shape.at(from + suffix, this.declared, 'unknown'),
          original: from === path && original,
          hashed: from === path && hashed,
        };
      }
      const content =
        below && typeof source === 'string' && source.startsWith('$$new.')
          ? this.content(source + suffix)
          : this.content(expression);
      // Below a value that is not an object, there is nothing.
      return just(
        below && content !== 'absent' ? (isScalar(source) ? 'absent' : 'unknown') : content,
      );
    };
  }

  /** The encrypted field whose text an expression passes on, if any. */
  private source(expression: unknown): Leaf | undefined {
    const value = raw(expression);
    const path = pathOf(value);
    if (path !== undefined) {
      return this.shape.leafAt(path)?.leaf;
    }
    const operator = isPlainObject(value) ? operatorOf(value) : undefined;
    if (!operator) {
      return undefined;
    }
    const argument = (value as any)[operator];
    const parts =
      branchesOf(operator, argument) ??
      (operator === '$ifNull' || operator === '$toString' ? argumentsOf(operator, argument) : []);
    for (const part of parts) {
      const leaf = this.source(part);
      if (leaf) {
        return leaf;
      }
    }
    return undefined;
  }

  /** Warns where an expression computes with the text of an encrypted field. */
  check(expression: unknown, depth = 0): void {
    const value = raw(expression);
    if (depth > 64) {
      return;
    }
    const path = pathOf(value);
    if (path !== undefined) {
      const found = this.shape.leafAt(path);
      if (found?.inside) {
        warnPart(this.stage, found.leaf);
      }
      return;
    }
    if (Array.isArray(value)) {
      value.forEach((item) => this.check(item, depth + 1));
      return;
    }
    if (!isRecord(value)) {
      return;
    }
    for (const [key, argument] of Object.entries(value)) {
      if (key === '$literal') {
        continue;
      }
      if (MISREADING.has(key)) {
        const parts = argumentsOf(key, argument);
        // Comparing with null asks whether there is a value: that works.
        const asksForNull =
          COMPARING.has(key) &&
          parts.some(
            (part) =>
              (this.content(part) === 'absent' && !pathOf(part)) ||
              ((key === '$eq' || key === '$ne') && isDefaultOf(part, parts)),
          );
        const leaf = asksForNull ? undefined : parts.map((part) => this.source(part)).find(Boolean);
        if (leaf) {
          warnWrong(`${key} in ${this.stage} reads the encrypted field "${leaf.path}"`);
        }
      }
      if (SORTING.has(key) && isRecord(argument) && isRecord(argument.sortBy)) {
        const leaf = Object.keys(argument.sortBy)
          .map((path) => this.shape.leafAt(path)?.leaf)
          .find(Boolean);
        if (leaf) {
          warnWrong(`${key} in ${this.stage} sorts by the encrypted field "${leaf.path}"`);
        }
      }
      this.check(argument, depth + 1);
    }
  }
}

/**
 * Whether `part` is the `''` that another part falls back to, as in
 * `{ $ne: [{ $ifNull: [x, ''] }, ''] }`: that asks whether there is a value.
 * With `0` or `false`, the stored value itself would matter.
 */
function isDefaultOf(part: unknown, parts: unknown[]): boolean {
  return (
    part === '' &&
    parts.some((other) => {
      const list = isPlainObject(other) ? (other as any).$ifNull : undefined;
      return Array.isArray(list) && list[list.length - 1] === part;
    })
  );
}

function isScalar(value: unknown): boolean {
  return typeof value === 'string'
    ? !value.startsWith('$')
    : value === null || typeof value !== 'object';
}

function warnWrong(what: string): void {
  warnOnce(
    WarningCodes.PIPELINE,
    `${what}. MongoDB sees only the encrypted text there, so the result is wrong. ` +
      'Read the documents and do it in the application.',
    false,
    what,
  );
}

/** Without the path that was asked for: in a Mixed field its keys can be data. */
function warnPart(where: string, leaf: Leaf): void {
  const what = `${where} names a part of the encrypted field "${leaf.path}"`;
  warnOnce(
    WarningCodes.PIPELINE,
    `${what}. MongoDB cannot see the parts of an encrypted value. Use the whole field.`,
    false,
    what,
  );
}

/**
 * Warns when a projection names a part of an encrypted field: including it
 * returns nothing, and excluding it returns the whole value.
 */
export function checkProjectedPath(path: string, leaf: Leaf): void {
  // `field.$` is a position, not a part.
  if (!path.endsWith('.$')) {
    warnPart('A projection', leaf);
  }
}

/** `1`, `true` and `0`, `false` of `$project`, also as numbers of BSON. */
function flagOf(value: unknown): boolean | undefined {
  if (typeof value === 'number' || typeof value === 'boolean') {
    return Boolean(value);
  }
  const type = (value as any)?._bsontype;
  return ['Int32', 'Long', 'Double', 'Decimal128'].includes(type)
    ? Number(String(value)) !== 0
    : undefined;
}

/** The paths and expressions of a stage, with nested objects as dotted paths. */
function* entriesOf(
  rules: PipelineRules,
  fields: any,
  prefix = '',
): Generator<[path: string, expression: unknown]> {
  for (const [key, given] of Object.entries(isRecord(fields) ? fields : {})) {
    const path = prefix + key;
    const value = fromMap(given);
    const kind = relate(rules.root, path).kind;
    if (
      isPlainObject(value) &&
      Object.keys(value).length > 0 &&
      !Object.keys(value).some((name) => name.startsWith('$')) &&
      kind !== 'leaf' &&
      kind !== 'inside'
    ) {
      yield* entriesOf(rules, value, `${path}.`);
    } else {
      yield [path, value];
    }
  }
}

/**
 * Most warnings about impossible stages: their text can hold the name of an
 * operator, which can come from input.
 */
const MAX_IMPOSSIBLE = 100;

/** Follows the stages of one pipeline. */
class Walk {
  /** A stage has reshaped the documents: problems are warnings from here on. */
  late = false;
  output: PipelineOutput | undefined;

  constructor(
    private readonly rules: PipelineRules,
    public shape: Shape,
    private readonly incoming?: Incoming,
    private readonly declared?: Declared,
  ) {}

  run(pipeline: any[]): any[] {
    let out: any[] | undefined;
    for (let index = 0; index < pipeline.length; index++) {
      if (this.shape.opaque) {
        // Only the last stage is still of interest: where the results go.
        index = pipeline.length - 1;
      }
      const stage = fromMap(pipeline[index]);
      if (!isRecord(stage)) {
        break;
      }
      const name = Object.keys(stage)[0];
      const argument = fromMap(stage[name]);
      if (this.shape.opaque && name !== '$merge' && name !== '$out') {
        break;
      }
      if (!KEEPING.has(name) && name !== '$match' && name !== '$sort') {
        this.checkKeys(name, argument);
        this.late = true;
      }
      const next = this.stage(name, argument);
      if (next !== argument) {
        out ??= [...pipeline];
        out[index] = { ...stage, [name]: next };
      }
    }
    return out ?? pipeline;
  }

  /** Runs a check that throws; after a reshaping stage, it only warns. */
  private guard<T>(name: string, fallback: T, fn: () => T): T {
    try {
      return fn();
    } catch (error) {
      if (!this.late) {
        throw error;
      }
      // Also for keys that are not loaded, and a `normalize` that fails: these
      // stages used to run without either. A foreign message can hold a value.
      const reason =
        error instanceof EncryptionError
          ? error.message
          : 'a value of the condition could not be prepared for the search.';
      warnOnce(
        WarningCodes.PIPELINE,
        `A ${name} stage of an aggregation cannot work as written: ${reason}`,
        false,
        `${name} ${reason}`,
        MAX_IMPOSSIBLE,
      );
      return fallback;
    }
  }

  /** Encrypted values differ even when the plain values are equal. */
  private checkKeys(name: string, argument: any): void {
    this.guard(name, undefined, () => {
      if (name === '$setWindowFields' && isRecord(argument)) {
        const field = this.liveField(argument.partitionBy);
        if (field) {
          throw new UnsupportedOperationError(
            `$setWindowFields cannot partition by the encrypted field "${field}": equal values are encrypted differently.`,
          );
        }
        if (argument.sortBy !== undefined) {
          this.sort(argument.sortBy);
        }
      } else if (GROUPING.has(name)) {
        const key =
          name === '$sortByCount'
            ? argument
            : name === '$group'
              ? argument?._id
              : argument?.groupBy;
        const field = this.liveField(key);
        if (field) {
          throw new UnsupportedOperationError(
            `${name} cannot group by the encrypted field "${field}": equal values are encrypted ` +
              'differently. Group by a readable field, or group after reading.',
          );
        }
      }
    });
  }

  /** `rules.field`, unless a stage has replaced that field. */
  private liveField(expression: unknown): string | undefined {
    const field = this.rules.field(expression);
    return field !== undefined && this.shape.leafAt(field) ? field : undefined;
  }

  private sort(sort: any): void {
    // Only fields that a stage replaced are taken out: they hold plain values.
    const keys = isRecord(sort) && this.late ? Object.keys(sort) : undefined;
    this.rules.sort(
      keys
        ? keys.filter((key) => {
            const { kind } = relate(this.rules.root, key);
            return kind === 'ancestor'
              ? this.rules.leaves.some(
                  (leaf) => isBelow(leaf.path, key) && this.shape.leafAt(leaf.path),
                )
              : this.shape.leafAt(key) !== undefined;
          })
        : sort,
    );
  }

  private match(name: string, filter: any): any {
    const context = this.shape.context;
    if (this.late) {
      const reader = this.reader(`${name} $expr`);
      context.expression = (expression) => reader.check(expression);
    }
    return this.guard(name, filter, () => this.rules.match(filter, context));
  }

  private reader(stage: string): Reader {
    return new Reader(this.shape, stage, this.incoming, this.declared);
  }

  /** Handles one stage and returns its argument, rewritten where needed. */
  private stage(name: string, argument: any): any {
    const { rules, shape } = this;
    const reader = this.reader(name);
    const unknown = (): LeafState => just('unknown');
    const plain = (): LeafState => just('plain');
    const writeTo = (next: Shape, path: string, expression: unknown): void => {
      next.write(path, reader.stored(path, expression));
      const copied = this.documentOf(expression, reader);
      if (copied) {
        next.copies.set(path, copied);
      }
    };
    switch (name) {
      case '$limit':
      case '$skip':
      case '$sample':
      case '$densify':
        return argument;
      case '$redact':
        reader.check(argument);
        return argument;
      case '$search':
      case '$vectorSearch':
        shape.opaque = isRecord(argument) && argument.returnStoredSource === true;
        return argument;
      case '$match':
        return this.match(name, argument);
      case '$sort':
        this.guard(name, undefined, () => this.sort(argument));
        return argument;
      case '$unwind': {
        const path = isPlainObject(argument) ? argument.path : argument;
        const relation = relate(rules.root, String(path).replace(/^\$/, ''));
        if (relation.kind === 'leaf' && relation.leaf.searchable) {
          shape.unwound.push(relation.leaf);
        }
        if (isPlainObject(argument) && typeof argument.includeArrayIndex === 'string') {
          shape.write(argument.includeArrayIndex, plain);
        }
        return argument;
      }
      case '$lookup':
      case '$graphLookup': {
        if (isRecord(argument)) {
          const local = argument.localField;
          const found = typeof local === 'string' ? shape.leafAt(local) : undefined;
          const start = name === '$graphLookup' ? this.liveField(argument.startWith) : undefined;
          const field = found?.leaf.path ?? start;
          if (field) {
            warnWrong(`${name} joins by the encrypted field "${field}"`);
          }
          reader.check(argument.let);
          if (typeof argument.as === 'string') {
            shape.write(argument.as, unknown);
          }
        }
        return argument;
      }
      case '$geoNear': {
        if (!isRecord(argument)) {
          return argument;
        }
        const query =
          argument.query === undefined ? undefined : this.match('$geoNear', argument.query);
        for (const key of ['distanceField', 'includeLocs']) {
          if (typeof argument[key] === 'string') {
            shape.write(argument[key], plain);
          }
        }
        return query === argument.query ? argument : { ...argument, query };
      }
      case '$addFields':
      case '$set': {
        reader.check(argument);
        const next = shape.copy();
        for (const [path, expression] of entriesOf(rules, argument)) {
          writeTo(next, path, expression);
        }
        this.shape = next;
        return argument;
      }
      case '$setWindowFields': {
        if (isRecord(argument)) {
          const next = shape.copy();
          for (const [path, value] of Object.entries(
            isRecord(argument.output) ? argument.output : {},
          )) {
            const { window: _window, ...expression } = isRecord(value) ? value : {};
            void _window;
            reader.check(expression);
            writeTo(next, path, expression);
          }
          this.shape = next;
        }
        return argument;
      }
      case '$unset': {
        const next = shape.copy();
        for (const path of [argument].flat()) {
          if (typeof path === 'string') {
            this.remove(next, path);
          }
        }
        this.shape = next;
        return argument;
      }
      case '$project':
        reader.check(argument);
        this.project(argument, writeTo);
        return argument;
      case '$group':
      case '$bucket':
      case '$bucketAuto': {
        const next = Shape.empty(rules);
        next.unwound = [...shape.unwound];
        if (isRecord(argument)) {
          const { _id, ...rest } = argument;
          const grouped = name === '$group';
          if (grouped) {
            writeTo(next, '_id', _id);
          } else {
            // A boundary, or the object { min, max } of $bucketAuto.
            next.write('_id', plain);
          }
          const fields = grouped ? rest : (fromMap(argument.output) ?? { count: { $sum: 1 } });
          reader.check(fields);
          const outputs = Object.entries(isRecord(fields) ? fields : {});
          const picked = outputs.map(([, value]) => {
            const operator = isPlainObject(value) ? operatorOf(value) : undefined;
            return operator === '$first' || operator === '$last' ? operator : undefined;
          });
          // $first takes every field from the same document, and so does $last;
          // together, a value and its hash can come from two documents.
          const mixed = picked.includes('$first') && picked.includes('$last');
          outputs.forEach(([path, value], index) => {
            const operator = mixed ? undefined : picked[index];
            writeTo(next, path, operator ? (value as any)[operator] : value);
          });
        }
        this.shape = next;
        return argument;
      }
      case '$replaceRoot':
      case '$replaceWith': {
        const root = name === '$replaceRoot' ? argument?.newRoot : argument;
        reader.check(root);
        const next = this.documentOf(root, reader);
        if (next) {
          this.shape = next.copy();
        } else {
          shape.opaque = true;
        }
        return argument;
      }
      case '$unionWith':
        // Documents of another collection join in, where a field of the same
        // name may be plain: a rewritten condition would lose them.
        shape.opaque = true;
        return argument;
      case '$facet':
        return this.facet(argument);
      case '$merge':
      case '$out':
        this.output = outputOf(name, argument, shape, rules, this.declared);
        return argument;
      default:
        shape.opaque = true;
        return argument;
    }
  }

  private remove(next: Shape, path: string): void {
    const found = next.leafAt(path);
    if (found?.inside) {
      // Removing a part of the encrypted text changes nothing.
      warnPart('$unset', found.leaf);
      return;
    }
    next.write(path, () => just('absent'));
  }

  private project(
    argument: any,
    writeTo: (next: Shape, path: string, expression: unknown) => void,
  ): void {
    const { shape } = this;
    const entries = [...entriesOf(this.rules, argument)];
    const excludes = entries.every(
      ([path, value]) => flagOf(value) === false || (path === '_id' && flagOf(value)),
    );
    const next = excludes ? shape.copy() : Shape.empty(this.rules);
    if (!excludes) {
      next.direct = shape.direct;
      next.unwound = [...shape.unwound];
      if (!entries.some(([path]) => path === '_id' || isBelow(path, '_id'))) {
        next.include('_id', shape);
      }
    }
    for (const [path, value] of entries) {
      const flag = flagOf(value);
      if (flag === undefined) {
        writeTo(next, path, value);
      } else if (excludes && !flag) {
        this.remove(next, path);
      } else if (flag) {
        const found = shape.leafAt(path);
        if (found?.inside) {
          warnPart('$project', found.leaf);
        }
        next.include(path, shape);
      }
    }
    this.shape = next;
  }

  /** The document an expression returns, if it is a known one. */
  private documentOf(expression: unknown, reader: Reader): Shape | undefined {
    const value = raw(expression);
    if (value === '$$ROOT' || value === '$$CURRENT') {
      return this.shape;
    }
    if (value === '$$new') {
      return this.incoming?.shape;
    }
    const path = pathOf(value);
    if (path !== undefined) {
      return this.shape.copies.get(path);
    }
    if (!isPlainObject(value)) {
      return undefined;
    }
    const operator = operatorOf(value);
    const argument = operator && (value as any)[operator];
    if (operator === '$first' || operator === '$last') {
      return this.documentOf(argument, reader);
    }
    if (operator === '$mergeObjects' && Array.isArray(argument) && argument.length > 0) {
      const base = this.documentOf(argument[0], reader)?.copy();
      for (const part of argument.slice(1)) {
        const fields = raw(part);
        const document =
          operatorOf(isPlainObject(fields) ? fields : {}) || !isPlainObject(fields)
            ? this.documentOf(fields, reader)
            : undefined;
        if (base && document) {
          base.overlay(document);
          continue;
        }
        if (!base || !isPlainObject(fields) || operatorOf(fields)) {
          return undefined;
        }
        for (const [key, given] of Object.entries(fields)) {
          const { kind } = relate(this.rules.root, key);
          const whole = kind === 'leaf' || kind === 'inside';
          if (!whole && isPlainObject(given) && !operatorOf(given)) {
            // Unlike $set, it replaces an object as a whole.
            base.write(key, () => just('absent'));
            this.assign(base, { [key]: given }, reader);
          } else {
            this.overlay(base, key, given, reader);
          }
        }
      }
      return base;
    }
    if (operator) {
      return undefined;
    }
    const built = Shape.empty(this.rules);
    built.unwound = [...this.shape.unwound];
    this.assign(built, value, reader);
    return built;
  }

  private assign(target: Shape, fields: any, reader: Reader): void {
    for (const [path, expression] of entriesOf(this.rules, fields)) {
      target.write(path, reader.stored(path, expression));
    }
  }

  /**
   * Adds a field of an object of `$mergeObjects`. One that turns out to be
   * missing (`$$REMOVE`, a field the document does not have) is not in that
   * object, so the value from before stays.
   */
  private overlay(target: Shape, path: string, expression: unknown, reader: Reader): void {
    const stored = reader.stored(path, expression);
    const before = target.copy();
    target.write(path, (below) => {
      const next = stored(below);
      const old = before.stateAt(below ? `${path}.${below}` : path);
      if (expression === null) {
        return next;
      }
      if (next.content === 'absent') {
        return old;
      }
      return old.content === 'plain' && next.content === 'encrypted' ? just('unknown') : next;
    });
  }

  /** Each output of `$facet` is a pipeline of its own over the same documents. */
  private facet(argument: any): any {
    if (!isRecord(argument)) {
      return argument;
    }
    const after = Shape.empty(this.rules);
    let out: Record<string, any> | undefined;
    for (const [name, stages] of Object.entries(argument)) {
      if (!Array.isArray(stages)) {
        continue;
      }
      const inner = new Walk(this.rules, this.shape.copy(), undefined, this.declared);
      inner.late = true;
      const rewritten = inner.run(stages);
      if (rewritten !== stages) {
        out ??= { ...argument };
        out[name] = rewritten;
      }
      after.write(name, () => just('unknown'));
      if (!inner.shape.opaque) {
        after.copies.set(name, inner.shape);
      }
    }
    this.shape = after;
    return out ?? argument;
  }
}

/**
 * What the pipeline of `whenMatched` leaves at a path. It works on a document
 * of the target, which follows the schema of the target: only the field asked
 * for is known, to be encrypted. For the own collection, the rest is too.
 */
function whenMatchedContent(
  pipeline: any[],
  path: string,
  own: boolean,
  incoming: Shape,
  rules: PipelineRules,
  declared: Declared,
): Content {
  const keys = path.split('.');
  const key = keys[keys.length - 1];
  const leaf: Leaf = { path, key, elements: false, inArray: false };
  const root = keys.reduceRight<PathNode>((node, name) => ({ children: new Map([[name, node]]) }), {
    children: new Map(),
    leaf,
  });
  const target: PipelineRules = { ...rules, root, leaves: [leaf] };
  const document = Shape.stored(target);
  document.leaves.set(leaf, just(incoming.result(path, declared, own)));
  const stored = Shape.stored(rules);
  const walk = new Walk(
    target,
    Shape.stored(target),
    { shape: document, at: (other) => incoming.at(other, declared, 'unknown') },
    own ? (other) => stored.at(other, declared, 'unknown') : isDeclaredNowhere,
  );
  walk.late = true;
  walk.run(pipeline);
  return walk.shape.at(path, isDeclaredNowhere, 'unknown');
}

/** Reads `$merge` and `$out`: where they write, and what. */
function outputOf(
  operator: '$merge' | '$out',
  argument: any,
  shape: Shape,
  rules: PipelineRules,
  declared: Declared = isDeclaredNowhere,
): PipelineOutput | undefined {
  const options = operator === '$merge' && isRecord(argument) && 'into' in argument ? argument : {};
  const into = fromMap('into' in options ? options.into : argument);
  const collection = typeof into === 'string' ? into : into?.coll;
  if (typeof collection !== 'string') {
    return undefined;
  }
  const { whenMatched = 'merge', whenNotMatched = 'insert' } = options;
  const custom = Array.isArray(whenMatched);
  const writesDocument =
    whenNotMatched === 'insert' || whenMatched === 'merge' || whenMatched === 'replace';
  return {
    operator,
    db: typeof into === 'string' ? undefined : into.db,
    collection,
    content(path, own) {
      const contents: Content[] = [];
      if (writesDocument) {
        contents.push(shape.result(path, declared, own));
      }
      if (custom) {
        contents.push(whenMatchedContent(whenMatched, path, own, shape, rules, declared));
      }
      return contents;
    },
  };
}

/**
 * Rewrites the `$match` stages of a pipeline, checks the others, and says
 * where it writes. Never changes the pipeline it is given.
 */
export function rewritePipeline(
  pipeline: any,
  rules: PipelineRules,
  declared?: Declared,
): PipelineResult {
  if (!Array.isArray(pipeline)) {
    return { pipeline };
  }
  const walk = new Walk(rules, Shape.stored(rules), undefined, declared);
  const out = walk.run(pipeline);
  return { pipeline: out, output: walk.output };
}
