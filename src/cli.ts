#!/usr/bin/env node
/**
 * Command-line helper: `npx mongoose-encryption-decryption generate-key`.
 *
 * Responsibility: print new random keys (encryption keys and search keys are
 * the same kind: 32 random bytes) so users do not have to write a one-liner.
 * Depends on: `crypto.ts` (`generateKey`). Used by: the `bin` entry of
 * package.json; nothing imports it.
 *
 * Security: keys go to standard output only, so they can be piped straight
 * into a secret manager (`... | aws secretsmanager put-secret-value ...`);
 * advice goes to standard error. Nothing is written to disk or logged.
 */
import { randomBytes } from 'crypto';

const USAGE = `Usage: mongoose-encryption-decryption <command> [options]

Commands:
  generate-key            Print a new random 32-byte key (base64).
                          Use it for "keys" (encryption) or "searchKey" (search);
                          never use the same key for both.

Options for generate-key:
  --count <n>             Print n keys, one per line (1 to 100). Default: 1.
  --format base64|hex     Default: base64. Both are accepted by the plugin.

  --help                  Show this help.
`;

interface Output {
  write(text: string): unknown;
  isTTY?: boolean;
}

class UsageError extends Error {}

function fail(message: string): never {
  throw new UsageError(message);
}

/**
 * Runs the command line `argv` (without `node` and the script) and returns
 * the exit code: 0 on success, 2 for a usage error.
 *
 * @internal Exported for tests; the `bin` entry calls it.
 */
export function run(
  argv: string[],
  stdout: Output = process.stdout,
  stderr: Output = process.stderr,
): number {
  try {
    main(argv, stdout, stderr);
    return 0;
  } catch (error) {
    if (error instanceof UsageError) {
      stderr.write(`${error.message}\n\n${USAGE}`);
      return 2;
    }
    throw error;
  }
}

function main(argv: string[], stdout: Output, stderr: Output): void {
  const [command, ...rest] = argv;
  if (command === undefined || command === '--help' || command === '-h' || command === 'help') {
    stdout.write(USAGE);
    return;
  }
  if (command !== 'generate-key') {
    fail(`Unknown command "${command}".`);
  }
  let count = 1;
  let format: 'base64' | 'hex' = 'base64';
  for (let index = 0; index < rest.length; index++) {
    const option = rest[index];
    const value = rest[index + 1];
    if (option === '--help' || option === '-h') {
      stdout.write(USAGE);
      return;
    }
    if (option === '--count') {
      count = Number(value);
      if (!Number.isInteger(count) || count < 1 || count > 100) {
        fail('"--count" must be a whole number from 1 to 100.');
      }
      index++;
    } else if (option === '--format') {
      if (value !== 'base64' && value !== 'hex') {
        fail('"--format" must be "base64" or "hex".');
      }
      format = value;
      index++;
    } else {
      fail(`Unknown option "${option}".`);
    }
  }
  const lines: string[] = [];
  for (let index = 0; index < count; index++) {
    lines.push(randomBytes(32).toString(format));
  }
  stdout.write(`${lines.join('\n')}\n`);
  if (stderr.isTTY) {
    stderr.write(
      'Store keys in a secret manager or an environment variable, never in code, and back them up apart from the database.\n',
    );
  }
}

if (require.main === module) {
  process.exitCode = run(process.argv.slice(2));
}
