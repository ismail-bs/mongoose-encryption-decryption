/**
 * Public entry point of `mongoose-encryption-decryption`.
 *
 * Responsibility: the public API surface, and nothing else. Everything not
 * exported here is internal and may change in any release.
 * Depends on: `plugin.ts`, `cipher.ts`, `keys.ts`, `diagnostics.ts`, `crypto.ts`, `errors.ts`,
 * `warnings.ts`, `paths.ts` (types only).
 *
 * @packageDocumentation
 */
import { mongooseEncryptionDecryption } from './plugin';

export { mongooseEncryptionDecryption };

/**
 * Shorter name of {@link mongooseEncryptionDecryption}; the same function.
 *
 * @example
 * ```ts
 * import { fieldEncryption } from 'mongoose-encryption-decryption';
 * schema.plugin(fieldEncryption, { fields: ['email'], keys: [{ id: 'k1', key: process.env.FIELD_KEY! }] });
 * ```
 * @since 2.0.0
 */
export const fieldEncryption = mongooseEncryptionDecryption;

export default mongooseEncryptionDecryption;

export type {
  EncryptionOptions,
  EncryptionStatics,
  EncryptionStatus,
  EncryptionStatusOptions,
  FieldStatus,
  DecryptAllOptions,
  ReencryptOptions,
  ReencryptResult,
  TenantKeysOption,
} from './plugin';
export type { KeyInput, LegacyOptions, SearchKeyInput, WriteFormat } from './crypto';
export type { SearchableOptions } from './paths';
export { generateKey } from './crypto';
export { createFieldCipher } from './cipher';
export type { FieldCipher, FieldCipherOptions } from './cipher';
export { createKeyProvider, createTenantKeyProvider } from './keys';
export { DiagnosticChannels } from './diagnostics';
export type {
  DecryptAllEvent,
  DecryptEvent,
  DecryptErrorEvent,
  KeysLoadedEvent,
  KeysLoadFailedEvent,
  ReencryptEvent,
} from './diagnostics';
export type {
  KeyMaterial,
  KeyProvider,
  KeyProviderOptions,
  ObjectIdLike,
  TenantId,
  TenantKeyProvider,
  TenantKeyProviderOptions,
} from './keys';
export {
  DecryptionError,
  EncryptionConfigError,
  EncryptionError,
  ErrorCodes,
  KeysUnavailableError,
  UnsupportedOperationError,
} from './errors';
export type { ErrorCode } from './errors';
export { WarningCodes } from './warnings';
