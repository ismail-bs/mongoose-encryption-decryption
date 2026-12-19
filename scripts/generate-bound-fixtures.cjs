// Generates test/fixtures/golden-bound.json: values in the format bound to a
// document (`med2d.`, option bindToDocument), written by this build with fake
// keys. A separate file from golden.json, so adding this format did not
// change any existing fixture. The file is committed and only read by the
// tests; never regenerate it to "fix" a failing golden test (that failure
// means a format regression).
//
// Usage: npm run build && node scripts/generate-bound-fixtures.cjs
const fs = require('fs');
const path = require('path');
const mongoose = require('mongoose');

const root = path.join(__dirname, '..');
const { KeyRing, documentBinding } = require(path.join(root, 'dist/crypto.js'));

// Fake test secret. Never a real key.
const KEY = Buffer.alloc(32, 8).toString('base64');
const ring = new KeyRing({ keys: [{ id: 'g2', key: KEY }] });

const ids = [
  { type: 'objectId', id: '6b2500000000000000000001' },
  { type: 'string', id: 'user-42' },
  { type: 'number', id: 7 },
];
const revive = ({ type, id }) => (type === 'objectId' ? new mongoose.Types.ObjectId(id) : id);
const bound = ids.map((entry) => ({
  idType: entry.type,
  id: entry.id,
  path: 'ssn',
  plaintext: '123-45-6789',
  stored: ring.encrypt('123-45-6789', 'ssn', documentBinding(revive(entry))),
}));

fs.writeFileSync(
  path.join(root, 'test/fixtures/golden-bound.json'),
  JSON.stringify(
    // The release this format first ships in (package.json is bumped at release).
    { generatedWith: '2.0.0', key: KEY, bound },
    null,
    2,
  ) + '\n',
);
console.log(`wrote ${bound.length} bound fixtures`);
