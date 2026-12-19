/** The `generate-key` command line. No database needed. */
import { run } from '../src/cli';
import { createFieldCipher } from '../src';

function capture(argv: string[], tty = false) {
  let out = '';
  let err = '';
  const code = run(
    argv,
    { write: (text: string) => (out += text) },
    { write: (text: string) => (err += text), isTTY: tty },
  );
  return { code, out, err };
}

describe('mongoose-encryption-decryption CLI', () => {
  test('generate-key prints one usable base64 key, advice only on a terminal', () => {
    const { code, out, err } = capture(['generate-key'], true);
    expect(code).toBe(0);
    const key = out.trim();
    expect(Buffer.from(key, 'base64')).toHaveLength(32);
    expect(err).toMatch(/secret manager/);
    const cipher = createFieldCipher({ fields: ['a'], keys: [{ id: 'k1', key }] });
    expect((cipher.decrypt(cipher.encrypt({ a: 'x' })) as any).a).toBe('x');
    expect(capture(['generate-key']).err).toBe(''); // piped: stdout only
  });

  test('--count and --format hex give distinct keys', () => {
    const { code, out } = capture(['generate-key', '--count', '3', '--format', 'hex']);
    expect(code).toBe(0);
    const keys = out.trim().split('\n');
    expect(keys).toHaveLength(3);
    expect(new Set(keys).size).toBe(3);
    for (const key of keys) {
      expect(key).toMatch(/^[0-9a-f]{64}$/);
    }
  });

  test('help, and usage errors with exit code 2', () => {
    for (const argv of [[], ['--help'], ['help'], ['generate-key', '--help']]) {
      const { code, out } = capture(argv);
      expect(code).toBe(0);
      expect(out).toMatch(/Usage:/);
    }
    for (const argv of [
      ['nope'],
      ['generate-key', '--count', '0'],
      ['generate-key', '--count', '101'],
      ['generate-key', '--count', 'x'],
      ['generate-key', '--format', 'base32'],
      ['generate-key', '--bogus'],
    ]) {
      const { code, out, err } = capture(argv);
      expect(code).toBe(2);
      expect(out).toBe('');
      expect(err).toMatch(/Usage:/);
    }
  });
});
