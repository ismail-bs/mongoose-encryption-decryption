// Compares this build with 1.2.1, with no encryption, and with two other
// plugins, on the same machine, MongoDB and settings. Reports throughput
// (docs/s), p95 latency of single-document operations, and heap growth.
//
// The other packages are not dependencies of this project. Run it through
// `npm run bench:compare` (scripts/bench-compare.sh), which installs them
// into a temporary folder with install scripts disabled.
//
// Settings: MED_BENCH_URI (default mongodb://127.0.0.1:27017/med_bench; the
// database is dropped), MED_PATH (this build's folder), N, ROUNDS.
// Every key and passphrase here is random or fake.
const crypto = require('crypto');
const mongoose = require('mongoose');

const N = Number(process.env.N ?? 2000);
const SINGLE = 500;
const ROUNDS = Number(process.env.ROUNDS ?? 5);
const FIELDS = ['email', 'phone', 'ssn', 'address'];
const definition = () => ({
  name: String,
  email: String,
  phone: String,
  ssn: String,
  address: String,
  age: Number,
});
const sample = (i) => ({
  name: `user ${i}`,
  email: `user${i}@example.com`,
  phone: `+1555000${i}`,
  ssn: `${100000000 + i}`,
  address: `${i} Lake Road, Springfield 12345`,
  age: 30,
});

const med = require(process.env.MED_PATH ?? 'mongoose-encryption-decryption');
const version = (name) => {
  try {
    return require(`${name}/package.json`).version;
  } catch {
    return '?';
  }
};

const variants = {
  'no encryption': (s) => s,
  [`this build, keys (v2 format)`]: (s) =>
    s.plugin(med.mongooseEncryptionDecryption, {
      fields: FIELDS,
      keys: [{ id: 'k1', key: crypto.randomBytes(32) }],
    }),
  [`this build, 1.x config (v1 format)`]: (s) =>
    s.plugin(med.mongooseEncryptionDecryption, {
      encodedFields: FIELDS,
      privateKey: 'fake bench passphrase',
      writeFormat: 'v1',
    }),
  [`1.2.1`]: (s) =>
    s.plugin(require('med-v1').mongooseEncryptionDecryption, {
      encodedFields: FIELDS,
      privateKey: 'fake bench passphrase',
    }),
  [`mongoose-field-encryption ${version('mongoose-field-encryption')}`]: (s) =>
    s.plugin(require('mongoose-field-encryption').fieldEncryption, {
      fields: FIELDS,
      secret: 'fake bench secret',
    }),
  [`mongoose-encryption ${version('mongoose-encryption')}`]: (s) =>
    s.plugin(require('mongoose-encryption'), {
      encryptionKey: crypto.randomBytes(32).toString('base64'),
      signingKey: crypto.randomBytes(64).toString('base64'),
      encryptedFields: FIELDS,
    }),
};

// mongoose-encryption does not encrypt or sign documents written by
// insertMany (reads of them then fail its authentication check), so it is
// measured with Model.create, which runs its save hooks. Marked in the output.
const USES_CREATE = new Set([`mongoose-encryption ${version('mongoose-encryption')}`]);

const median = (xs) => xs.slice().sort((a, b) => a - b)[Math.floor(xs.length / 2)];
const p95 = (xs) => xs.slice().sort((a, b) => a - b)[Math.floor(xs.length * 0.95)];
const now = () => process.hrtime.bigint();
const ms = (start) => Number(process.hrtime.bigint() - start) / 1e6;
const heap = () => {
  globalThis.gc?.();
  return process.memoryUsage().heapUsed;
};

(async () => {
  await mongoose.connect(process.env.MED_BENCH_URI ?? 'mongodb://127.0.0.1:27017/med_bench');
  await mongoose.connection.dropDatabase();
  const rows = [];
  let n = 0;
  for (const [label, apply] of Object.entries(variants)) {
    const schema = new mongoose.Schema(definition());
    apply(schema);
    const Model = mongoose.model(`Bench${++n}`, schema);
    const docs = Array.from({ length: N }, (_, i) => sample(i));
    const insert = [];
    const find = [];
    const saveLatency = [];
    const findOneLatency = [];
    const heapBefore = heap();
    for (let round = 0; round < ROUNDS; round++) {
      await Model.deleteMany({});
      let t = now();
      if (USES_CREATE.has(label)) await Model.create(docs.map((d) => ({ ...d })));
      else await Model.insertMany(docs.map((d) => ({ ...d })));
      insert.push(ms(t));
      t = now();
      const all = await Model.find({});
      find.push(ms(t));
      if (all.length !== N || all.find((d) => d.name === 'user 7')?.email !== 'user7@example.com')
        throw new Error(`${label}: wrong result`);
    }
    const ids = (await Model.find({}, { _id: 1 }).lean()).slice(0, SINGLE).map((d) => d._id);
    for (const id of ids) {
      const t = now();
      await Model.findById(id);
      findOneLatency.push(ms(t));
    }
    for (let i = 0; i < SINGLE; i++) {
      const t = now();
      await new Model(sample(i)).save();
      saveLatency.push(ms(t));
    }
    const heapGrowth = (heap() - heapBefore) / 1024 / 1024;
    rows.push({
      variant: USES_CREATE.has(label) ? `${label} (insert via create)` : label,
      'insertMany docs/s': Math.round(N / (median(insert) / 1000)),
      'find docs/s': Math.round(N / (median(find) / 1000)),
      'save p95 ms': p95(saveLatency).toFixed(2),
      'findById p95 ms': p95(findOneLatency).toFixed(2),
      'heap growth MB': heapGrowth.toFixed(1),
    });
  }
  console.log(
    JSON.stringify({ node: process.version, mongoose: mongoose.version, N, ROUNDS, rows }, null, 2),
  );
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
