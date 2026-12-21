/**
 * Key providers: keys that are loaded at run time (from a KMS, a vault or a
 * secrets manager) and can be refreshed without a restart.
 *
 * Responsibility: load key material, keep the last good set, refresh it on
 * a timer, and let every plugin and cipher that uses the provider check a new
 * set before it is put in use.
 * Depends on: `crypto.ts` (key parsing), `errors.ts`, `warnings.ts`.
 * Used by: `plugin.ts` and `cipher.ts`, which read the current material for
 * every operation. Also holds the per-tenant provider (`tenantKeys` option).
 *
 * Security choices:
 * - Fail closed. Until a first load succeeded, every read and write throws
 *   `KeysUnavailableError`; nothing is stored or returned unencrypted.
 * - A failed refresh keeps the previous keys (a KMS outage must not stop an
 *   application that already has its keys) and is reported.
 * - A new set is checked by every user of the provider before it is used, so
 *   a malformed key or a missing search key never replaces working keys.
 * - The search key can only change through a list that still has the old one:
 *   every stored search hash depends on it.
 * - Key material is kept only in memory and never appears in messages.
 */
import { hideKeys, KeyInput, KeyRing, parseSearchKeys, SearchKeyInput } from './crypto';
import { DiagnosticChannels, KeysLoadedEvent, KeysLoadFailedEvent, publish } from './diagnostics';
import { EncryptionConfigError, KeysUnavailableError } from './errors';
import { warn, WarningCodes } from './warnings';

/**
 * What a key provider's `load` function returns: the keys (the first one
 * encrypts, all of them decrypt) and, optionally, the search key of
 * searchable fields.
 *
 * @since 2.0.0
 */
export interface KeyMaterial {
  /** Encryption keys, as for the `keys` option. */
  keys: KeyInput[];
  /**
   * Key of the search hashes (32 random bytes). Leave it out of later loads
   * to keep it. To change it, return a list, the new key first and the old
   * one after it, until `reencryptAll()` has run (see docs/QUERYING.md): a
   * load that drops the key of the stored hashes is refused.
   */
  searchKey?: SearchKeyInput;
}

/**
 * Options of {@link createKeyProvider}.
 *
 * @since 2.0.0
 */
export interface KeyProviderOptions {
  /**
   * Loads the keys, for example by asking a KMS to decrypt a wrapped data
   * key. Called once right away, then every `refreshInterval`. Return the
   * keys, or `{ keys, searchKey }`.
   */
  load: () => KeyInput[] | KeyMaterial | Promise<KeyInput[] | KeyMaterial>;
  /**
   * Milliseconds between refreshes (at least 1000). Leave out to load only
   * once; call `refresh()` to load again on demand.
   */
  refreshInterval?: number;
  /**
   * Milliseconds a `load` call may take before it counts as failed, so a KMS
   * call that never answers cannot block later refreshes. Default: 30000.
   */
  loadTimeout?: number;
  /**
   * Called when a refresh fails; the previous keys stay in use. Without it,
   * a `MED_KEY001` process warning is emitted (without the error, which may
   * come from your own code).
   */
  onError?: (error: unknown) => void;
}

/**
 * Keys loaded at run time. Pass it as the `keyProvider` option of the plugin
 * or of {@link createFieldCipher}; one provider can serve many models.
 *
 * @since 2.0.0
 */
export interface KeyProvider {
  /**
   * Resolves once keys are loaded. If none are loaded yet, it waits for the
   * load in progress, or starts one, and rejects if that load fails; calling
   * it again tries again. Await it before serving requests.
   */
  ready(): Promise<void>;
  /** Loads the keys now. On failure the previous keys stay in use and the promise rejects. */
  refresh(): Promise<void>;
  /** Stops the refresh timer. The loaded keys stay in use. */
  close(): void;
  /** Whether keys are loaded. */
  readonly loaded: boolean;
}

interface Loaded {
  keys: KeyInput[];
  searchKey?: SearchKeyInput;
  /** Changes with every successful load, so users rebuild their key ring. */
  version: number;
}

type Check = (material: Loaded) => void;

const MIN_INTERVAL = 1000;
// Node.js runs a timer with a longer delay after 1 ms instead (and warns):
// a refresh interval above this would call the KMS in a tight loop.
const MAX_DELAY = 2 ** 31 - 1;
const DEFAULT_LOAD_TIMEOUT = 30_000;
/** How long a failed tenant load is remembered before the vault is asked again. */
const FAILURE_CACHE_MS = 5_000;

class Provider implements KeyProvider {
  private material?: Loaded;
  private version = 0;
  private pending?: Promise<void>;
  /** A load asked for while one was running: runs after it. */
  private queued?: Promise<void>;
  private timer?: ReturnType<typeof setInterval>;
  /** A failure was reported since the last successful load. */
  private reported = false;
  /**
   * Checks of the users of the provider. Held through a weak reference to
   * their owner, so a model or cipher that is gone no longer vetoes new keys
   * (or keeps its engine in memory).
   */
  readonly checks = new Set<{ owner: WeakRef<object>; check: Check }>();

  constructor(private readonly options: KeyProviderOptions) {
    // Loading starts right away. A failure here is reported, and ready()
    // tries again, so nothing is left as an unhandled rejection.
    this.refresh().catch((error) => this.report(error));
    if (options.refreshInterval !== undefined) {
      this.timer = setInterval(() => {
        this.refresh().catch((error) => this.report(error));
      }, options.refreshInterval);
      // A refresh timer must not keep the process alive.
      this.timer.unref?.();
    }
  }

  get loaded(): boolean {
    return this.material !== undefined;
  }

  ready(): Promise<void> {
    if (this.material !== undefined) {
      return Promise.resolve();
    }
    // Wait for the load that runs (and a queued one), or start one.
    return this.queued ?? this.pending ?? this.refresh();
  }

  refresh(): Promise<void> {
    if (!this.pending) {
      this.pending = this.load()
        .then(
          () => {
            const material = this.material as Loaded;
            publish(DiagnosticChannels.KEYS_LOADED, {
              keyIds: material.keys.map((key) => key.id),
              version: material.version,
            } satisfies KeysLoadedEvent);
          },
          (error) => {
            const code = (error as { code?: unknown })?.code;
            publish(DiagnosticChannels.KEYS_LOAD_FAILED, {
              code: typeof code === 'string' && code.startsWith('ERR_MED_') ? code : undefined,
              keysInUse: this.material !== undefined,
            } satisfies KeysLoadFailedEvent);
            throw error;
          },
        )
        .finally(() => {
          this.pending = undefined;
        });
      return this.pending;
    }
    // A load is running, but it may have read the keys before they changed:
    // load once more after it (one follow-up, however many calls).
    if (!this.queued) {
      this.queued = this.pending
        .catch(() => undefined)
        .then(() => {
          this.queued = undefined;
          return this.refresh();
        });
    }
    return this.queued;
  }

  close(): void {
    if (this.timer !== undefined) {
      clearInterval(this.timer);
      this.timer = undefined;
    }
  }

  current(): Loaded {
    if (!this.material) {
      throw new KeysUnavailableError(
        'The encryption keys are not loaded yet (or loading failed): await keyProvider.ready() ' +
          'before reading or writing encrypted fields.',
      );
    }
    return this.material;
  }

  private async load(): Promise<void> {
    const timeout = this.options.loadTimeout ?? DEFAULT_LOAD_TIMEOUT;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const result = await Promise.race([
      Promise.resolve().then(() => this.options.load()),
      new Promise<never>((_, reject) => {
        timer = setTimeout(
          () =>
            reject(
              new KeysUnavailableError(
                `The key provider's load() did not finish within ${timeout} ms.`,
              ),
            ),
          timeout,
        );
        timer.unref?.();
      }),
    ]).finally(() => clearTimeout(timer));
    const next = normalize(result);
    const previous = this.material;
    if (previous?.searchKey !== undefined) {
      if (next.searchKey === undefined) {
        next.searchKey = previous.searchKey;
      } else if (
        !parseSearchKeys(next.searchKey).some((key) =>
          key.equals(parseSearchKeys(previous.searchKey as SearchKeyInput)[0]),
        )
      ) {
        // The key that has been making the hashes must stay in the list, or
        // every document written with it could no longer be found.
        throw new EncryptionConfigError(
          'The search key changed while running, and the old one is not in the list. Every stored ' +
            'search hash depends on it: return searchKey: [newKey, oldKey] until reencryptAll() has run.',
        );
      }
    }
    // Checked here too, so a broken set is rejected even before any model
    // or cipher uses the provider (they add their own checks).
    new KeyRing({ keys: next.keys, searchKey: next.searchKey });
    const candidate: Loaded = { ...next, version: this.version + 1 };
    for (const entry of [...this.checks]) {
      if (entry.owner.deref() === undefined) {
        this.checks.delete(entry);
        continue;
      }
      entry.check(candidate);
    }
    this.version = candidate.version;
    this.material = candidate;
    this.reported = false;
  }

  private report(error: unknown): void {
    if (this.options.onError) {
      try {
        this.options.onError(error);
      } catch {
        // An error handler must not break the refresh timer.
      }
      return;
    }
    if (this.reported) {
      return; // once per run of failures, not on every retry
    }
    this.reported = true;
    warn(
      WarningCodes.KEY_LOAD_FAILED,
      'mongoose-encryption-decryption: the key provider could not load keys' +
        (this.material
          ? '; the previous keys stay in use.'
          : '; encrypted fields cannot be used yet.') +
        ' Pass "onError" to see why.',
    );
  }
}

function normalize(result: unknown): { keys: KeyInput[]; searchKey?: SearchKeyInput } {
  const material: any = Array.isArray(result) ? { keys: result } : result;
  if (material === null || typeof material !== 'object' || !Array.isArray(material.keys)) {
    throw new EncryptionConfigError(
      "The key provider's load() must return [{ id, key }, ...] or { keys, searchKey }.",
    );
  }
  if (material.keys.length === 0) {
    throw new EncryptionConfigError("The key provider's load() returned no keys.");
  }
  // Copied, so later changes to the caller's objects or buffers do not
  // change the keys in use.
  const copy = <T>(key: T): T => (Buffer.isBuffer(key) ? (Buffer.from(key) as T) : key);
  return {
    keys: material.keys.map((input: KeyInput) =>
      input !== null && typeof input === 'object' ? { ...input, key: copy(input.key) } : input,
    ),
    searchKey: Array.isArray(material.searchKey)
      ? material.searchKey.map(copy)
      : copy(material.searchKey),
  };
}

/**
 * Creates a key provider: keys loaded at run time, for example from AWS
 * KMS, Google Cloud KMS, Azure Key Vault or HashiCorp Vault, and optionally
 * refreshed on a timer. The package has no dependency on any of them: your
 * `load` function makes the call.
 *
 * Until the first load succeeds, reads and writes of encrypted fields throw
 * `KeysUnavailableError` (`ERR_MED_KEYS`). A failed refresh keeps the
 * previous keys.
 *
 * @param options - See {@link KeyProviderOptions}.
 * @returns The provider, already loading.
 * @throws {@link EncryptionConfigError} (`ERR_MED_CONFIG`) for invalid options.
 * @example
 * ```ts
 * import { KMSClient, DecryptCommand } from '@aws-sdk/client-kms';
 * import { createKeyProvider, mongooseEncryptionDecryption } from 'mongoose-encryption-decryption';
 *
 * const kms = new KMSClient({});
 * const keyProvider = createKeyProvider({
 *   // The data key is stored encrypted by KMS (envelope encryption): a
 *   // stolen .env file is useless without access to KMS.
 *   async load() {
 *     const wrapped = Buffer.from(process.env.WRAPPED_DATA_KEY!, 'base64');
 *     const { Plaintext } = await kms.send(new DecryptCommand({ CiphertextBlob: wrapped }));
 *     return [{ id: 'k2026', key: Buffer.from(Plaintext!) }];
 *   },
 *   refreshInterval: 60 * 60 * 1000,
 * });
 * schema.plugin(mongooseEncryptionDecryption, { fields: ['ssn'], keyProvider });
 * await keyProvider.ready();
 * ```
 * @since 2.0.0
 */
export function createKeyProvider(options: KeyProviderOptions): KeyProvider {
  if (!options || typeof options.load !== 'function') {
    throw new EncryptionConfigError('createKeyProvider needs a "load" function.');
  }
  const interval = options.refreshInterval;
  if (
    interval !== undefined &&
    (typeof interval !== 'number' ||
      !Number.isFinite(interval) ||
      interval < MIN_INTERVAL ||
      interval > MAX_DELAY)
  ) {
    throw new EncryptionConfigError(
      `"refreshInterval" must be a number of milliseconds from ${MIN_INTERVAL} to ${MAX_DELAY} (about 24.8 days).`,
    );
  }
  const timeout = options.loadTimeout;
  if (
    timeout !== undefined &&
    (typeof timeout !== 'number' || !Number.isFinite(timeout) || timeout < 1 || timeout > MAX_DELAY)
  ) {
    throw new EncryptionConfigError(
      `"loadTimeout" must be a number of milliseconds from 1 to ${MAX_DELAY}.`,
    );
  }
  if (options.onError !== undefined && typeof options.onError !== 'function') {
    throw new EncryptionConfigError('"onError" must be a function.');
  }
  return new Provider(options);
}

// ---------------------------------------------------------------------------
// Keys per tenant
//
// A SaaS application that stores the data of many customers ("tenants") in
// one collection can give each tenant keys of its own. Deleting a tenant's
// keys (in the KMS or vault) then makes every encrypted value of that tenant
// unreadable, including the copies in old backups that a delete cannot
// reach. This is called crypto-shredding.
//
// Keys are loaded per tenant, on demand, and cached in memory. The cache is
// bounded (`maxTenants`) and, with `maxAge`, expires, so a key deleted in the
// KMS stops being used by every process within that time. Reads and writes
// are synchronous inside the plugin (they run where Mongoose hands data to
// the driver), so keys must be loaded before: the plugin's hooks load them
// for the tenant a query or document names, and `ready()` loads them for the
// cases a hook cannot see (populate, bulkWrite, reads across tenants).
// ---------------------------------------------------------------------------

/**
 * A tenant id as stored in the tenant field: a string, a number or an
 * ObjectId. It reaches `load()` as a string (an ObjectId as its hex text).
 *
 * @since 2.0.0
 */
export type TenantId = string | number | ObjectIdLike;

/**
 * Anything with `toHexString()`, such as a Mongoose or BSON ObjectId.
 *
 * @since 2.0.0
 */
export interface ObjectIdLike {
  /** The 24-character hex text of the id. */
  toHexString(): string;
}

/**
 * Options of {@link createTenantKeyProvider}.
 *
 * @since 2.0.0
 */
export interface TenantKeyProviderOptions {
  /**
   * Loads the keys of one tenant, for example by asking a KMS to decrypt the
   * tenant's wrapped data key. Return the keys (the first one encrypts), or
   * `{ keys, searchKey }` when the model has searchable fields (each tenant
   * needs its own search key, so that its search hashes are shredded too).
   * Return `null` or `undefined` for a tenant whose keys were deleted: its
   * values then cannot be read or written (`KeysUnavailableError`).
   */
  load: (
    tenantId: string,
  ) =>
    | KeyInput[]
    | KeyMaterial
    | null
    | undefined
    | Promise<KeyInput[] | KeyMaterial | null | undefined>;
  /**
   * How many tenants' keys are kept in memory; the least recently used are
   * dropped first. Default: 1000.
   */
  maxTenants?: number;
  /**
   * Milliseconds the keys of a tenant are used before they must be loaded
   * again (the next `ready()` or hook loads them). This bounds how long a
   * process keeps using keys that were deleted in the KMS. Default: no limit;
   * call `forget()` after shredding instead.
   */
  maxAge?: number;
  /**
   * Milliseconds a `load` call may take before it counts as failed. Default: 30000.
   */
  loadTimeout?: number;
}

/**
 * Keys per tenant, for the `tenantKeys` option of the plugin. Made by
 * {@link createTenantKeyProvider}.
 *
 * @since 2.0.0
 */
export interface TenantKeyProvider {
  /**
   * Loads the keys of one or more tenants, unless they are loaded already.
   * Rejects with `KeysUnavailableError` (`ERR_MED_KEYS`) when `load()` fails
   * (its error is the `cause`), returns invalid keys or returns no keys. A
   * failed load is remembered for 5 seconds, so a shredded tenant does not
   * cost a vault call per operation. Cheap when the keys are cached: call it
   * at the start of every request of a tenant (for example in a middleware).
   * With several tenants and a small `maxTenants`, the first ones may be
   * dropped again before they are used.
   */
  ready(tenantId: TenantId | TenantId[]): Promise<void>;
  /**
   * Removes the cached keys of a tenant (of every tenant without an
   * argument), and any remembered failure. Call it after deleting a tenant's
   * keys, so this process stops using them at once; a load that was already
   * running when `forget()` was called does not bring them back.
   */
  forget(tenantId?: TenantId): void;
  /** Whether the keys of a tenant are loaded (and not expired). */
  isLoaded(tenantId: TenantId): boolean;
}

/** The cached keys of one tenant. The object identity changes with every load. */
export interface TenantMaterial {
  keys: KeyInput[];
  searchKey?: SearchKeyInput;
  loadedAt: number;
}

const DEFAULT_MAX_TENANTS = 1000;

/**
 * The text a tenant id is cached and loaded under, or `undefined` when the
 * value cannot name a tenant (missing, empty, or another type).
 */
export function tenantText(value: unknown): string | undefined {
  if (typeof value === 'string') {
    return value.length > 0 ? value : undefined;
  }
  if (typeof value === 'number') {
    return Number.isFinite(value) ? String(value) : undefined;
  }
  if (
    value !== null &&
    typeof value === 'object' &&
    typeof (value as any).toHexString === 'function'
  ) {
    return (value as any).toHexString();
  }
  return undefined;
}

class TenantProvider implements TenantKeyProvider {
  // Insertion order is the order of last use: the first entry is evicted.
  private readonly cache = new Map<string, TenantMaterial>();
  private readonly pending = new Map<string, Promise<void>>();
  /**
   * The loads running per tenant. `forget()` cancels them: a cancelled load
   * is never cached or remembered when it finishes, so keys deleted in the
   * vault cannot come back from a load that was already running
   * (crypto-shredding), whatever other loads start or finish meanwhile.
   * Entries exist only while loads run.
   */
  private readonly running = new Map<string, Set<{ cancelled: boolean }>>();
  /**
   * Tenants whose last load failed (no keys, or the vault failed), for a few
   * seconds: every operation on a shredded tenant would otherwise call the
   * vault again, each waiting up to `loadTimeout`.
   */
  private readonly failures = new Map<string, { at: number; error: KeysUnavailableError }>();
  /** Checks of the models that use the provider, as for {@link addKeyCheck}. */
  readonly checks = new Set<{ owner: WeakRef<object>; check: Check }>();

  constructor(private readonly options: TenantKeyProviderOptions) {}

  async ready(tenantId: TenantId | TenantId[]): Promise<void> {
    const ids = Array.isArray(tenantId) ? tenantId : [tenantId];
    await Promise.all(ids.map((id) => this.load(this.name(id))));
  }

  forget(tenantId?: TenantId): void {
    if (tenantId === undefined) {
      for (const loads of this.running.values()) {
        for (const load of loads) load.cancelled = true;
      }
      this.cache.clear();
      this.pending.clear();
      this.failures.clear();
      return;
    }
    const name = this.name(tenantId);
    for (const load of this.running.get(name) ?? []) load.cancelled = true;
    this.cache.delete(name);
    this.pending.delete(name);
    this.failures.delete(name);
  }

  isLoaded(tenantId: TenantId): boolean {
    const name = tenantText(tenantId);
    return name !== undefined && this.fresh(name) !== undefined;
  }

  /** The keys of a loaded tenant; throws `KeysUnavailableError` if none. */
  current(name: string): TenantMaterial {
    const material = this.fresh(name);
    const failed = material ? undefined : this.failure(name);
    if (failed) {
      // Say why: the tenant has no keys (shredded) or the vault failed.
      throw failed.error;
    }
    if (!material) {
      throw new KeysUnavailableError(
        "The keys of this document's tenant are not loaded (or expired): await " +
          'tenantKeys.ready(tenantId) first, for example in a request middleware.',
      );
    }
    // Most recently used: move to the end, away from eviction.
    this.cache.delete(name);
    this.cache.set(name, material);
    return material;
  }

  private fresh(name: string): TenantMaterial | undefined {
    const material = this.cache.get(name);
    if (!material) {
      return undefined;
    }
    const maxAge = this.options.maxAge;
    if (maxAge !== undefined && Date.now() - material.loadedAt >= maxAge) {
      // Expired keys are not used, so a key deleted in the KMS stops being
      // used within maxAge everywhere.
      this.cache.delete(name);
      return undefined;
    }
    return material;
  }

  private name(tenantId: TenantId): string {
    const name = tenantText(tenantId);
    if (name === undefined) {
      throw new EncryptionConfigError(
        'A tenant id must be a non-empty string, a number or an ObjectId.',
      );
    }
    return name;
  }

  private load(name: string): Promise<void> {
    if (this.fresh(name)) {
      return Promise.resolve();
    }
    const failed = this.failure(name);
    if (failed) {
      return Promise.reject(failed.error);
    }
    let running = this.pending.get(name);
    if (!running) {
      const ticket = { cancelled: false };
      const loads = this.running.get(name) ?? new Set();
      loads.add(ticket);
      this.running.set(name, loads);
      const started = (running = this.fetch(name, ticket).finally(() => {
        if (this.pending.get(name) === started) {
          this.pending.delete(name);
        }
        loads.delete(ticket);
        if (loads.size === 0 && this.running.get(name) === loads) {
          this.running.delete(name);
        }
      }));
      this.pending.set(name, running);
    }
    return running;
  }

  /**
   * The remembered failure of a tenant, if recent. Old entries are removed
   * here, and the map is capped like the key cache: tenant ids can come from
   * requests, so failed loads of made-up ids must not grow memory unbounded.
   */
  private failure(name: string): { at: number; error: KeysUnavailableError } | undefined {
    const failed = this.failures.get(name);
    if (failed && Date.now() - failed.at >= FAILURE_CACHE_MS) {
      this.failures.delete(name);
      return undefined;
    }
    return failed;
  }

  private rememberFailure(name: string, error: KeysUnavailableError): void {
    this.failures.delete(name);
    this.failures.set(name, { at: Date.now(), error });
    const limit = this.options.maxTenants ?? DEFAULT_MAX_TENANTS;
    for (const oldest of this.failures.keys()) {
      if (this.failures.size <= limit) break;
      this.failures.delete(oldest);
    }
  }

  private async fetch(name: string, ticket: { cancelled: boolean }): Promise<void> {
    try {
      await this.fetchKeys(name, ticket);
    } catch (error) {
      // Your load() may throw anything, with any text: callers get one error
      // type with a stable code (ERR_MED_KEYS), and the original as `cause`.
      const wrapped =
        error instanceof KeysUnavailableError
          ? error
          : Object.assign(
              new KeysUnavailableError(
                error instanceof EncryptionConfigError
                  ? `The tenant key provider's load() returned invalid keys: ${error.message}`
                  : "The tenant key provider's load() failed; see the error's cause.",
              ),
              { cause: error },
            );
      if (!ticket.cancelled) {
        this.rememberFailure(name, wrapped);
      }
      throw wrapped;
    }
  }

  private async fetchKeys(name: string, ticket: { cancelled: boolean }): Promise<void> {
    const timeout = this.options.loadTimeout ?? DEFAULT_LOAD_TIMEOUT;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const result = await Promise.race([
      Promise.resolve().then(() => this.options.load(name)),
      new Promise<never>((_, reject) => {
        timer = setTimeout(
          () =>
            reject(
              new KeysUnavailableError(
                `The tenant key provider's load() did not finish within ${timeout} ms.`,
              ),
            ),
          timeout,
        );
        timer.unref?.();
      }),
    ]).finally(() => clearTimeout(timer));
    if (result === null || result === undefined) {
      // The tenant's keys were deleted (crypto-shredding) or never existed.
      throw new KeysUnavailableError('The tenant key provider has no keys for this tenant.');
    }
    const next = normalize(result);
    new KeyRing({ keys: next.keys, searchKey: next.searchKey });
    const material: TenantMaterial = { ...next, loadedAt: Date.now() };
    for (const entry of [...this.checks]) {
      if (entry.owner.deref() === undefined) {
        this.checks.delete(entry);
        continue;
      }
      entry.check({ ...material, version: 0 });
    }
    if (ticket.cancelled) {
      // forget() was called while this load ran: do not bring the keys back.
      return;
    }
    this.failures.delete(name);
    this.cache.delete(name);
    this.cache.set(name, material);
    const limit = this.options.maxTenants ?? DEFAULT_MAX_TENANTS;
    while (this.cache.size > limit) {
      this.cache.delete(this.cache.keys().next().value as string);
    }
  }
}

/**
 * Creates a provider of keys per tenant, for the `tenantKeys` option of the
 * plugin: each tenant's values are encrypted with that tenant's own keys, so
 * deleting a tenant's keys makes all of its data unreadable, backups
 * included (crypto-shredding). The package stores no keys: your `load`
 * function fetches them from your KMS or vault.
 *
 * @param options - See {@link TenantKeyProviderOptions}.
 * @returns The provider. Nothing is loaded until a tenant is asked for.
 * @throws {@link EncryptionConfigError} (`ERR_MED_CONFIG`) for invalid options.
 * @example
 * ```ts
 * import { createTenantKeyProvider } from 'mongoose-encryption-decryption';
 *
 * const tenantKeys = createTenantKeyProvider({
 *   // Look up the tenant's key in your vault; null once it was deleted.
 *   async load(tenantId) {
 *     const key = await vault.getTenantKey(tenantId);
 *     return key ? [{ id: 'k1', key }] : null;
 *   },
 *   maxAge: 10 * 60 * 1000,
 * });
 * ```
 * @since 2.0.0
 */
export function createTenantKeyProvider(options: TenantKeyProviderOptions): TenantKeyProvider {
  if (!options || typeof options.load !== 'function') {
    throw new EncryptionConfigError('createTenantKeyProvider needs a "load" function.');
  }
  const positive = (name: string, value: unknown, max: number): void => {
    if (
      value !== undefined &&
      (typeof value !== 'number' || !Number.isInteger(value) || value < 1 || value > max)
    ) {
      throw new EncryptionConfigError(`"${name}" must be a whole number from 1 to ${max}.`);
    }
  };
  positive('maxTenants', options.maxTenants, Number.MAX_SAFE_INTEGER);
  positive('maxAge', options.maxAge, Number.MAX_SAFE_INTEGER);
  positive('loadTimeout', options.loadTimeout, MAX_DELAY);
  return new TenantProvider(options);
}

/** Whether a value is a provider made by {@link createTenantKeyProvider}. */
export function isTenantKeyProvider(value: unknown): value is TenantKeyProvider {
  return value instanceof TenantProvider;
}

/** The loaded keys of a tenant; throws `KeysUnavailableError` if none. */
export function tenantMaterial(provider: TenantKeyProvider, name: string): TenantMaterial {
  return (provider as TenantProvider).current(name);
}

/** Registers a check that every tenant's keys must pass, as {@link addKeyCheck}. */
export function addTenantKeyCheck(provider: TenantKeyProvider, owner: object, check: Check): void {
  (provider as TenantProvider).checks.add({ owner: new WeakRef(owner), check });
}

/** Whether a value is a provider made by {@link createKeyProvider}. */
export function isKeyProvider(value: unknown): value is KeyProvider {
  return value instanceof Provider;
}

/**
 * Registers a check that every new key set must pass before it is used (it
 * throws to reject the set), for as long as `owner` exists. Runs at once if
 * keys are loaded already; a check that fails then is not registered.
 */
export function addKeyCheck(provider: KeyProvider, owner: object, check: Check): void {
  const target = provider as Provider;
  if (target.loaded) {
    check(target.current());
  }
  target.checks.add({ owner: new WeakRef(owner), check });
}

/** The current key material; throws `KeysUnavailableError` if none. */
export function currentKeys(provider: KeyProvider): Loaded {
  return (provider as Provider).current();
}

hideKeys(Provider, 'KeyProvider', ['material']);
hideKeys(TenantProvider, 'TenantKeyProvider', ['cache']);
