// Measures how fast single values are encrypted and decrypted.
// Run `npm run build` first, then `npm run bench`.
const { KeyRing } = require('../dist/crypto');

const ring = new KeyRing({ keys: [{ id: 'k1', key: Buffer.alloc(32, 1) }] });

function measure(label, fn, iterations = 200000) {
  for (let i = 0; i < 20000; i++) fn(i);
  const start = process.hrtime.bigint();
  for (let i = 0; i < iterations; i++) fn(i);
  const seconds = Number(process.hrtime.bigint() - start) / 1e9;
  const perSecond = Math.round(iterations / seconds);
  console.log(`${label.padEnd(34)} ${perSecond.toLocaleString('en-US').padStart(11)} ops/s`);
}

const short = 'user@example.com';
const long = 'x'.repeat(4096);
const object = { street: '12 Lake Road', city: 'Dhaka', tags: ['a', 'b', 'c'], floor: 4 };
const encryptedShort = ring.encrypt(short);
const encryptedLong = ring.encrypt(long);
const encryptedObject = ring.encrypt(object);

console.log(`Node ${process.version}`);
measure('encrypt a short string', () => ring.encrypt(short));
measure('decrypt a short string', () => ring.decrypt(encryptedShort));
measure('encrypt a 4 kB string', () => ring.encrypt(long), 50000);
measure('decrypt a 4 kB string', () => ring.decrypt(encryptedLong), 50000);
measure('encrypt a small object', () => ring.encrypt(object));
measure('decrypt a small object', () => ring.decrypt(encryptedObject));
