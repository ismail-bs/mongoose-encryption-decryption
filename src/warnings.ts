/**
 * One-time process warnings for deprecated and weak configurations.
 *
 * Responsibility: emit each warning code at most once per process through
 * `process.emitWarning`, so it shows up in the standard Node.js warning
 * channel and can be silenced with standard tools.
 * Depends on: nothing. Used by: `crypto.ts`, `pipeline.ts` and `plugin.ts`.
 *
 * Why `process.emitWarning`: it never throws, it is filtered by
 * `--no-deprecation` / `--no-warnings` and by `process.noDeprecation`, and
 * applications can observe it with `process.on('warning')`. Messages never
 * contain keys, passphrases or values.
 */

/**
 * Codes of the warnings this package can emit. Stable: a code keeps its
 * meaning across releases.
 *
 * @since 2.0.0
 */
export const WarningCodes = {
  /** v1 environment variables (`ALGORITHM`, `HASH_ALGORITHM`, `IV_DIVIDER_SIGN`) are in use. */
  LEGACY_ENV: 'MED_DEP001',
  /** New values are written in the v1 format (AES-256-CBC, no integrity check). */
  LEGACY_WRITE: 'MED_SEC001',
  /** A v1-style option was accepted for compatibility but has no effect. */
  IGNORED_OPTION: 'MED_CFG001',
  /** A key provider could not load its keys; the previous keys stay in use. */
  KEY_LOAD_FAILED: 'MED_KEY001',
  /**
   * An aggregation stage or a projection cannot give the right result with an
   * encrypted field.
   *
   * @since 2.2.0
   */
  PIPELINE: 'MED_AGG001',
} as const;

const emitted = new Set<string>();
/** How many warnings with a limit were emitted, by code. */
const limited = new Map<string, number>();

/**
 * Whether the user turned this package's warnings off with
 * `MED_NO_WARNINGS=1` (all codes) or `MED_NO_WARNINGS=MED_SEC001,MED_DEP001`.
 */
function silenced(code: string): boolean {
  const setting = process.env.MED_NO_WARNINGS;
  if (!setting) {
    return false;
  }
  if (setting === '1' || setting === 'true') {
    return true;
  }
  return setting
    .split(',')
    .map((part) => part.trim())
    .includes(code);
}

/**
 * Emits a warning once per process for a given code and detail key.
 *
 * @param code - One of {@link WarningCodes}.
 * @param message - Human-readable text; must not contain secrets or values.
 * @param deprecation - Emit as a `DeprecationWarning` (silenced by
 *   `--no-deprecation`) instead of a plain `Warning`.
 * @param detailKey - Distinguishes several warnings with one code, such as
 *   one per ignored field; defaults to the code.
 * @param limit - Most warnings of this kind, where the detail can come from
 *   input: the list and the output would grow with every request.
 */
export function warnOnce(
  code: string,
  message: string,
  deprecation = false,
  detailKey: string = code,
  limit?: number,
): void {
  const key = `${code}\n${detailKey}`;
  if (emitted.has(key) || silenced(code)) {
    return;
  }
  if (limit !== undefined) {
    const count = limited.get(code) ?? 0;
    if (count >= limit) {
      return;
    }
    limited.set(code, count + 1);
  }
  emitted.add(key);
  try {
    process.emitWarning(message, {
      type: deprecation ? 'DeprecationWarning' : 'Warning',
      code,
    });
  } catch {
    // A warning must never break the application.
  }
}

/**
 * Emits a warning every time (for events that can repeat, such as a failed
 * key refresh), unless the code is silenced with `MED_NO_WARNINGS`.
 */
export function warn(code: string, message: string): void {
  if (silenced(code)) {
    return;
  }
  try {
    process.emitWarning(message, { type: 'Warning', code });
  } catch {
    // A warning must never break the application.
  }
}

/** Forgets which warnings were emitted. For tests only. */
export function resetWarningsForTests(): void {
  emitted.clear();
  limited.clear();
}
