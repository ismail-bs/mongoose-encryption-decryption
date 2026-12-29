/**
 * Audit and metrics events through Node.js `diagnostics_channel`.
 *
 * Responsibility: publish what happened (a value that could not be
 * decrypted, keys loaded or not, a re-encryption run) for monitoring and
 * audit logs, without an API to configure: applications subscribe to the
 * channels they want.
 * Depends on: Node.js `diagnostics_channel`. Used by: `plugin.ts`,
 * `cipher.ts`, `keys.ts`, `engine.ts`.
 *
 * Why `diagnostics_channel`: it is built in, costs nothing when nobody
 * subscribes (`hasSubscribers` is checked first), and it is what APM tools
 * already read. Events never contain values, keys or error messages written
 * by user code: only model names, field paths, key ids and error codes. The
 * one exception is the read audit event (`DECRYPT`), which carries the `_id`
 * of the document that was read: an access log must say which record was
 * read. `_id`s are identifiers, not encrypted fields; if your `_id`s hold
 * personal data (an email as `_id`), treat these events as personal data.
 */
import { channel, type Channel } from 'diagnostics_channel';
import type { ErrorCode } from './errors';

/**
 * Names of the diagnostics channels this package publishes to. Stable:
 * subscribe with `diagnostics_channel.subscribe(name, listener)`.
 *
 * @example
 * ```ts
 * import { subscribe } from 'node:diagnostics_channel';
 * import { DiagnosticChannels, type DecryptErrorEvent } from 'mongoose-encryption-decryption';
 *
 * subscribe(DiagnosticChannels.DECRYPT_ERROR, (message) => {
 *   const event = message as DecryptErrorEvent;
 *   console.warn('decryption failed', event.model, event.path, event.keyId, event.code);
 * });
 * ```
 * @since 2.0.0
 */
export const DiagnosticChannels = {
  /**
   * Encrypted fields of a document were decrypted (a read audit log): one
   * event per document, with the fields that were decrypted.
   */
  DECRYPT: 'mongoose-encryption-decryption:decrypt',
  /** A stored value could not be decrypted (tampered, wrong key, missing key, wrong document). */
  DECRYPT_ERROR: 'mongoose-encryption-decryption:decrypt-error',
  /** A key provider loaded a key set. */
  KEYS_LOADED: 'mongoose-encryption-decryption:keys-loaded',
  /** A key provider could not load keys; the previous keys (if any) stay in use. */
  KEYS_LOAD_FAILED: 'mongoose-encryption-decryption:keys-load-failed',
  /** `Model.reencryptAll()` finished. */
  REENCRYPT: 'mongoose-encryption-decryption:reencrypt',
  /** `Model.decryptAll()` finished: stored values were turned into plain ones. */
  DECRYPT_ALL: 'mongoose-encryption-decryption:decrypt-all',
} as const;

/**
 * Message of {@link DiagnosticChannels}.DECRYPT: who can see what was read.
 * Combine it with your own request context (for example `AsyncLocalStorage`)
 * to record which user read it.
 *
 * @example
 * ```ts
 * import { subscribe } from 'node:diagnostics_channel';
 * import { DiagnosticChannels, type DecryptEvent } from 'mongoose-encryption-decryption';
 *
 * subscribe(DiagnosticChannels.DECRYPT, (message) => {
 *   const event = message as DecryptEvent;
 *   console.log('read', event.model, String(event.documentId), event.paths.join(','));
 * });
 * ```
 * @since 2.0.0
 */
export interface DecryptEvent {
  /** Model name. */
  model?: string;
  /**
   * What read it: the collection function (`find`, `findOne`,
   * `findOneAndUpdate`, `aggregate`, `distinct`, `watch`, ...) or
   * `decryptFields`.
   */
  operation: string;
  /**
   * `_id` of the result, when it has one (not for `distinct`). It is the
   * `_id` as returned: a projection that leaves `_id` out gives none, and an
   * aggregation stage or projection can change it, so it may not name the
   * stored document. For an audit trail that must, keep `_id` in results, or
   * use `bindToDocument` (a value then decrypts only under its own `_id`).
   */
  documentId?: unknown;
  /** Paths of the fields that held encrypted values and were decrypted. */
  paths: string[];
}

/**
 * Message of {@link DiagnosticChannels}.DECRYPT_ERROR.
 *
 * @since 2.0.0
 */
export interface DecryptErrorEvent {
  /** Model name, when the value was read through a model. */
  model?: string;
  /** Path of the field, e.g. `contacts.phone`. */
  path?: string;
  /** Key id stored with the value, if it has one. */
  keyId?: string;
  /** Error code of the thrown error. */
  code: ErrorCode;
}

/**
 * Message of {@link DiagnosticChannels}.KEYS_LOADED.
 *
 * @since 2.0.0
 */
export interface KeysLoadedEvent {
  /** Ids of the loaded keys, the encrypting one first. Never the keys. */
  keyIds: string[];
  /** Increases with every successful load. */
  version: number;
}

/**
 * Message of {@link DiagnosticChannels}.KEYS_LOAD_FAILED.
 *
 * @since 2.0.0
 */
export interface KeysLoadFailedEvent {
  /** Error code when the failure is this package's (invalid keys, timeout). */
  code?: string;
  /** Whether earlier keys are still in use. */
  keysInUse: boolean;
}

/**
 * Message of {@link DiagnosticChannels}.REENCRYPT.
 *
 * @since 2.0.0
 */
export interface ReencryptEvent {
  /** Model name. */
  model: string;
  /** Documents read. */
  scanned: number;
  /** Documents rewritten (or that would be, with `dryRun`). */
  updated: number;
  /** Documents that changed during the run and were left alone. */
  skipped: number;
  /** Documents that could not be read (`continueOnError`). */
  failed: number;
  /** Whether it was a dry run. */
  dryRun: boolean;
}

/**
 * Message of {@link DiagnosticChannels}.DECRYPT_ALL.
 *
 * @since 2.1.0
 */
export interface DecryptAllEvent extends ReencryptEvent {
  /** The fields that were decrypted, or `undefined` for all of them. */
  fields?: string[];
}

/**
 * The channels, held for the life of the process. Node.js keeps only a weak
 * reference to a channel nobody subscribes to. Before 22.21 and 24.9 (so on
 * all of 18 and 20), collecting one can also remove the entry of a channel
 * created later under the same name (nodejs/node#59910): a new subscriber then
 * sits on a channel that nothing publishes to, and an audit log misses reads.
 */
const held = new Map<string, Channel>();

function channelOf(name: string): Channel {
  let found = held.get(name);
  if (!found) {
    found = channel(name);
    held.set(name, found);
  }
  return found;
}

/**
 * Whether anyone listens on a channel. Checked before collecting what an
 * event needs, so that unused auditing costs nothing.
 */
export function listening(name: string): boolean {
  try {
    return channelOf(name).hasSubscribers;
  } catch {
    return false;
  }
}

// Held from the start, before a subscriber can come and go.
Object.values(DiagnosticChannels).forEach(listening);

/** Publishes `message` if anyone listens; never throws into the caller. */
export function publish(name: string, message: object): void {
  try {
    const target = channelOf(name);
    if (target.hasSubscribers) {
      target.publish(message);
    }
  } catch {
    // Monitoring must never break encryption or decryption.
  }
}

/** Field path and key id of a decryption error, attached where they are known. */
const details = new WeakMap<object, { path?: string; keyId?: string; published?: boolean }>();

/** Records where a decryption error happened, for the event published later. */
export function noteDecryptError(error: unknown, path: string, value: unknown): void {
  if (error === null || typeof error !== 'object' || details.has(error)) {
    return;
  }
  const keyId =
    typeof value === 'string' ? /^med2d?\.([A-Za-z0-9_-]{1,32})\./.exec(value)?.[1] : undefined;
  details.set(error, { path, keyId });
}

/** Publishes a decryption error once, with the details noted earlier. */
export function publishDecryptError(error: unknown, model?: string): void {
  if (error === null || typeof error !== 'object') {
    return;
  }
  const code = (error as { code?: unknown }).code;
  if (typeof code !== 'string' || !code.startsWith('ERR_MED_')) {
    return;
  }
  const noted = details.get(error) ?? {};
  if (noted.published) {
    return;
  }
  details.set(error, { ...noted, published: true });
  publish(DiagnosticChannels.DECRYPT_ERROR, {
    model,
    path: noted.path,
    keyId: noted.keyId,
    code: code as ErrorCode,
  } satisfies DecryptErrorEvent);
}
