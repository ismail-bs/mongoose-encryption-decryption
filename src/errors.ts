/**
 * Errors thrown by the plugin.
 *
 * Responsibility: one class per kind of failure, each with a stable `code`
 * that callers can match on without parsing messages.
 * Depends on: nothing. Used by: every other module, and re-exported from
 * `index.ts` as public API.
 *
 * Invariant: messages name fields, key ids and operators, never a value, a
 * key or a passphrase, so an error can be logged without leaking data.
 */

/**
 * Stable error codes. A code never changes meaning once released; new codes
 * may be added in minor versions.
 *
 * @since 2.0.0
 */
export const ErrorCodes = {
  /** The plugin options are invalid, or encryption cannot work on this model. */
  CONFIG: 'ERR_MED_CONFIG',
  /** A value could not be encrypted (for example it cannot be serialized). */
  ENCRYPT: 'ERR_MED_ENCRYPT',
  /** A stored value could not be decrypted: wrong key, tampered or damaged. */
  DECRYPT: 'ERR_MED_DECRYPT',
  /** A query or update cannot work on encrypted data (for example `$gt`). */
  UNSUPPORTED: 'ERR_MED_UNSUPPORTED',
  /** The keys of a key provider are not loaded (yet), so nothing can be encrypted or decrypted. */
  KEYS: 'ERR_MED_KEYS',
} as const;

/**
 * One of the values of {@link ErrorCodes}.
 *
 * @since 2.0.0
 */
export type ErrorCode = (typeof ErrorCodes)[keyof typeof ErrorCodes];

/**
 * Base class of every error this package throws, so callers can catch them
 * with one `instanceof` check.
 *
 * @example
 * ```ts
 * import { EncryptionError } from 'mongoose-encryption-decryption';
 *
 * try {
 *   await User.findOne({ email: 'a@example.com' });
 * } catch (error) {
 *   if (error instanceof EncryptionError) console.error(error.code);
 * }
 * ```
 * @since 2.0.0
 */
export class EncryptionError extends Error {
  /** Stable machine-readable code, one of {@link ErrorCodes}. */
  readonly code: ErrorCode;

  /**
   * @param message - Description of the failure. Must not contain plaintext
   *   values or key material.
   * @param code - Stable code; subclasses pass their own.
   */
  constructor(message: string, code: ErrorCode = ErrorCodes.ENCRYPT) {
    super(message);
    this.name = new.target.name;
    this.code = code;
  }
}

/**
 * The plugin options are wrong: a missing or malformed key, an unknown field,
 * a clash between fields. Thrown when `schema.plugin()` runs.
 *
 * Also thrown when a model is made, or by an operation on it, when encryption
 * cannot work there: for example when another Mongoose plugin has replaced
 * the collection of the model in a way that cannot be undone. The operation
 * is stopped before anything is stored.
 *
 * Code: `ERR_MED_CONFIG`.
 *
 * @since 2.0.0
 */
export class EncryptionConfigError extends EncryptionError {
  /** Always `{@link ErrorCodes}.CONFIG` for this class. */
  declare readonly code: typeof ErrorCodes.CONFIG;

  /** @param message - What is wrong with the options. */
  constructor(message: string) {
    super(message, ErrorCodes.CONFIG);
  }
}

/**
 * A stored value could not be decrypted: it was changed, it was written with
 * a key that is not in the key ring, or it is damaged. AES-GCM authenticates
 * every value, so tampering is detected instead of returning garbage.
 *
 * Code: `ERR_MED_DECRYPT`.
 *
 * @since 2.0.0
 */
export class DecryptionError extends EncryptionError {
  /** Always `{@link ErrorCodes}.DECRYPT` for this class. */
  declare readonly code: typeof ErrorCodes.DECRYPT;

  /** @param message - Which field or key failed; never the value. */
  constructor(message: string) {
    super(message, ErrorCodes.DECRYPT);
  }
}

/**
 * A query or update uses an encrypted field in a way that cannot work on
 * encrypted data, such as `$gt`, `$regex` or `$inc`. Thrown instead of
 * silently matching nothing or corrupting data.
 *
 * Code: `ERR_MED_UNSUPPORTED`.
 *
 * @since 2.0.0
 */
export class UnsupportedOperationError extends EncryptionError {
  /** Always `{@link ErrorCodes}.UNSUPPORTED` for this class. */
  declare readonly code: typeof ErrorCodes.UNSUPPORTED;

  /** @param message - Which operator and field are not supported. */
  constructor(message: string) {
    super(message, ErrorCodes.UNSUPPORTED);
  }
}

/**
 * The keys of a key provider are not available: the first load has not
 * finished, or it failed. Reads and writes fail with this error instead of
 * storing or returning anything unencrypted. Await `keyProvider.ready()`
 * before serving requests.
 *
 * Code: `ERR_MED_KEYS`.
 *
 * @since 2.0.0
 */
export class KeysUnavailableError extends EncryptionError {
  /** Always `{@link ErrorCodes}.KEYS` for this class. */
  declare readonly code: typeof ErrorCodes.KEYS;

  /** @param message - Why the keys are not available; never key material. */
  constructor(message: string) {
    super(message, ErrorCodes.KEYS);
  }
}
