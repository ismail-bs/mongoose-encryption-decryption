// Writes the ES module entry: dist/index.mjs re-exports the CommonJS build
// and dist/index.d.mts types it. Both module systems share one copy of the
// code, which matters here: the plugin keeps a registry of instances and
// proxied collections in module state, and two copies (the "dual package
// hazard") would not see each other's registrations.
const fs = require('fs');
const path = require('path');

const dist = path.join(__dirname, '..', 'dist');
const names = Object.keys(require(path.join(dist, 'index.js'))).filter(
  (name) => name !== 'default' && name !== '__esModule',
);

const lines = [
  "import cjs from './index.js';",
  '',
  ...names.map((name) => `export const ${name} = cjs.${name};`),
  'export default cjs.default;',
  '',
];
fs.writeFileSync(path.join(dist, 'index.mjs'), lines.join('\n'));

const types = [
  "import { mongooseEncryptionDecryption } from './index.js';",
  "export * from './index.js';",
  'export default mongooseEncryptionDecryption;',
  '',
];
fs.writeFileSync(path.join(dist, 'index.d.mts'), types.join('\n'));
