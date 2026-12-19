// Generates test/fixtures/golden.json: ciphertexts written by the published
// 1.2.1 release and by this build, with fake keys. The file is committed and
// only read by the tests; regenerate it only when a format is added, never
// to "fix" a failing golden test (that failure means a format regression).
//
// Usage: npm run build && npm install --prefix compat --ignore-scripts
//        node scripts/generate-golden-fixtures.cjs
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
const { Helper } = require(path.join(root, 'compat/node_modules/med-v1/dist/helper.js'));
const { KeyRing } = require(path.join(root, 'dist/crypto.js'));

// Fake test secrets. Never real keys.
const PASSPHRASE = 'golden-fixture-passphrase-not-a-secret';
const KEY = Buffer.alloc(32, 7).toString('base64');

const samples = ['user@example.com', '', 'ünïcødé ✓ 日本語', 'x'.repeat(1000), '0123456789abcdef'];
const v1Key = Helper.hashPrivateKey(PASSPHRASE);
const v1 = samples.map((plaintext) => ({ plaintext, stored: Helper.encrypt(plaintext, v1Key) }));

const ring = new KeyRing({ keys: [{ id: 'g1', key: KEY }] });
const typed = [
  { type: 'string', value: 'user@example.com' },
  { type: 'number', value: 42.5 },
  { type: 'boolean', value: true },
  { type: 'date', value: '2026-12-18T00:00:00.000Z' },
  { type: 'buffer', value: 'AQIDBA==' },
];
const revive = ({ type, value }) =>
  type === 'date' ? new Date(value) : type === 'buffer' ? Buffer.from(value, 'base64') : value;
const v2 = typed.map((entry) => ({
  ...entry,
  path: 'field',
  stored: ring.encrypt(revive(entry), 'field'),
}));

fs.writeFileSync(
  path.join(root, 'test/fixtures/golden.json'),
  JSON.stringify(
    {
      generatedWith: { v1: '1.2.1', v2: require(path.join(root, 'package.json')).version },
      passphrase: PASSPHRASE,
      key: KEY,
      v1,
      v2,
    },
    null,
    2,
  ) + '\n',
);
console.log(`wrote ${v1.length} v1 and ${v2.length} v2 fixtures`);
