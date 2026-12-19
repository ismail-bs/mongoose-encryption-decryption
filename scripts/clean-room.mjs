// Clean-room install test: installs the package into fresh projects (CommonJS,
// ES modules, TypeScript), imports it the way users do, and runs a smoke test
// against MongoDB. Proves the tarball works without anything from this repo.
//
//   node scripts/clean-room.mjs                       # packs this build first
//   node scripts/clean-room.mjs --from-registry 2.0.0 # the published version
//
// Needs MED_TEST_MONGODB_URI (a throwaway database). Install scripts are
// disabled in the test projects.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const root = new URL('..', import.meta.url).pathname;
const uri = process.env.MED_TEST_MONGODB_URI;
if (!uri) {
  console.error('Set MED_TEST_MONGODB_URI to a throwaway MongoDB.');
  process.exit(1);
}
const registryIndex = process.argv.indexOf('--from-registry');
const sh = (cmd, args, cwd) =>
  execFileSync(cmd, args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });

let spec;
const work = mkdtempSync(join(tmpdir(), 'med-clean-room-'));
if (registryIndex !== -1) {
  spec = `mongoose-encryption-decryption@${process.argv[registryIndex + 1]}`;
} else {
  const packed = JSON.parse(
    sh('npm', ['pack', '--json', '--ignore-scripts', '--pack-destination', work], root),
  );
  spec = join(work, packed[0].filename);
}
const mongoose = process.env.MONGOOSE ?? '8';

const smoke = (importLine, exportLine = '') => `${importLine}
const schema = new mongoose.Schema({ email: String });
schema.plugin(mongooseEncryptionDecryption, { fields: ['email'], keys: [{ id: 'k1', key: generateKey() }] });
const M = mongoose.model('CleanRoom', schema);
async function main() {
  await mongoose.connect(process.env.MED_TEST_MONGODB_URI as string);
  try {
    const doc = await M.create({ email: 'smoke@example.com' });
    const raw = await mongoose.connection.db.collection(M.collection.name).findOne({ _id: doc._id });
    if (!String(raw.email).startsWith('med2.k1.')) throw new Error('not encrypted at rest');
    const back = await M.findById(doc._id).lean();
    if (back.email !== 'smoke@example.com') throw new Error('round trip failed');
    if (typeof EncryptionError !== 'function') throw new Error('missing export');
    console.log('ok');
  } finally {
    await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
  }
}
main().catch((error) => { console.error(error); process.exit(1); });
${exportLine}`;

const projects = {
  cjs: {
    pkg: { type: 'commonjs' },
    file: 'index.cjs',
    code: smoke(
      "const mongoose = require('mongoose');\nconst { mongooseEncryptionDecryption, generateKey, EncryptionError } = require('mongoose-encryption-decryption');",
    ),
    run: ['node', ['index.cjs']],
    js: true,
  },
  esm: {
    pkg: { type: 'module' },
    file: 'index.mjs',
    code: smoke(
      "import mongoose from 'mongoose';\nimport mongooseEncryptionDecryption, { generateKey, EncryptionError } from 'mongoose-encryption-decryption';",
    ),
    run: ['node', ['index.mjs']],
    js: true,
  },
  ts: {
    pkg: { type: 'module' },
    file: 'index.mts',
    code: smoke(
      "import mongoose from 'mongoose';\nimport { mongooseEncryptionDecryption, generateKey, EncryptionError, type EncryptionOptions } from 'mongoose-encryption-decryption';\nconst _typed: EncryptionOptions = { fields: ['email'], keys: [] };\nvoid _typed;",
    )
      .replace('mongoose.connection.db.collection', 'mongoose.connection.db!.collection')
      .replace('(raw.email)', '(raw!.email)')
      .replace('back.email', 'back!.email'),
    extra: ['typescript@5', '@types/node@22'],
    tsconfig: {
      compilerOptions: {
        module: 'node16',
        moduleResolution: 'node16',
        target: 'es2022',
        strict: true,
        skipLibCheck: false,
        outDir: 'out',
      },
    },
    run: ['node', ['out/index.mjs']],
  },
};

let failed = 0;
for (const [name, project] of Object.entries(projects)) {
  const dir = join(work, name);
  try {
    sh('mkdir', ['-p', dir]);
    writeFileSync(
      join(dir, 'package.json'),
      JSON.stringify({ name: `clean-room-${name}`, private: true, ...project.pkg }),
    );
    writeFileSync(
      join(dir, project.file),
      project.js ? project.code.replace(' as string', '') : project.code,
    );
    sh(
      'npm',
      [
        'install',
        '--ignore-scripts',
        '--no-audit',
        '--no-fund',
        spec,
        `mongoose@${mongoose}`,
        ...(project.extra ?? []),
      ],
      dir,
    );
    if (project.tsconfig) {
      writeFileSync(join(dir, 'tsconfig.json'), JSON.stringify(project.tsconfig));
      sh('npx', ['tsc', '-p', '.'], dir);
    }
    execFileSync(project.run[0], project.run[1], {
      cwd: dir,
      env: {
        ...process.env,
        MED_TEST_MONGODB_URI: uri.replace(/\/([^/?]*)(\?|$)/, `/$1_${name}$2`),
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    console.log(`✔ clean-room ${name} (node ${process.version}, mongoose ${mongoose})`);
  } catch (error) {
    failed++;
    console.error(`✘ clean-room ${name}\n${error.stdout ?? ''}${error.stderr ?? error.message}`);
  }
}
rmSync(work, { recursive: true, force: true });
process.exit(failed ? 1 : 0);
