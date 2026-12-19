// Example gate: every file in examples/ runs against a real MongoDB, and every
// complete code sample in README.md and docs/*.md type-checks against the
// built package. A broken example fails the release.
//
// "Complete" samples are ```ts / ```js blocks that import from
// 'mongoose-encryption-decryption'; fragments without an import are prose.
// Needs: npm run build, and MED_TEST_MONGODB_URI (a throwaway database).
//
// Examples import the package by its own name: Node.js resolves that to this
// repository through the "exports" map (package self-reference), so they run
// against dist/ exactly as a user would import it.
import { execFileSync } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const root = new URL('..', import.meta.url).pathname;
const uri = process.env.MED_TEST_MONGODB_URI;
if (!uri) {
  console.error('Set MED_TEST_MONGODB_URI to a throwaway MongoDB.');
  process.exit(1);
}
const base = uri.replace(/\/[^/?]*(\?.*)?$/, '');
const query = uri.includes('?') ? uri.slice(uri.indexOf('?')) : '';
const env = { ...process.env, MED_NO_WARNINGS: '1', FIELD_KEY: '' };
delete env.FIELD_KEY;

let failed = 0;
const run = (label, command, args, extraEnv = {}) => {
  try {
    const out = execFileSync(command, args, {
      cwd: root,
      env: { ...env, ...extraEnv },
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    console.log(`✔ ${label}${out.trim() ? `\n    ${out.trim().split('\n').join('\n    ')}` : ''}`);
  } catch (error) {
    failed++;
    console.error(`✘ ${label}\n${error.stdout ?? ''}${error.stderr ?? error.message}`);
  }
};

// 1. TypeScript sources: the example and the documentation samples.
const work = join(root, '.examples-check');
rmSync(work, { recursive: true, force: true });
mkdirSync(work, { recursive: true });
const docs = [
  'README.md',
  ...readdirSync(join(root, 'docs'))
    .filter((f) => f.endsWith('.md'))
    .map((f) => `docs/${f}`),
];
let samples = 0;
for (const file of docs) {
  const text = readFileSync(join(root, file), 'utf8');
  const blocks = [...text.matchAll(/```(ts|typescript|js|javascript)\n([\s\S]*?)```/g)];
  blocks.forEach(([, , code], index) => {
    if (
      !/from 'mongoose-encryption-decryption'|require\('mongoose-encryption-decryption'\)/.test(
        code,
      )
    )
      return;
    samples++;
    // Each sample is a module of its own; top-level await is allowed.
    writeFileSync(
      join(work, `${file.replace(/[/.]/g, '_')}_${index}.mts`),
      `${code}\nexport {};\n`,
    );
  });
}
writeFileSync(
  join(work, 'typescript-example.mts'),
  readFileSync(join(root, 'examples/typescript.ts'), 'utf8'),
);
writeFileSync(
  join(work, 'tsconfig.json'),
  JSON.stringify({
    compilerOptions: {
      rootDir: work,
      module: 'node16',
      moduleResolution: 'node16',
      target: 'es2022',
      strict: true,
      noEmit: false,
      outDir: 'out',
      skipLibCheck: true,
      types: ['node'],
      typeRoots: [join(root, 'node_modules/@types')],
    },
    include: ['*.mts'],
  }),
);
run(`type-check ${samples} documentation samples and examples/typescript.ts`, 'npx', [
  'tsc',
  '-p',
  work,
]);

// 2. Run every example against the database.
for (const file of readdirSync(join(root, 'examples')).sort()) {
  const dbUri = `${base}/med_example_${file.replace(/\W/g, '_')}${query}`;
  if (file.endsWith('.ts')) {
    run(`examples/${file}`, 'node', [join(work, 'out', 'typescript-example.mjs')], {
      MED_TEST_MONGODB_URI: dbUri,
    });
  } else if (/\.(c|m)?js$/.test(file)) {
    run(`examples/${file}`, 'node', [`examples/${file}`], { MED_TEST_MONGODB_URI: dbUri });
  }
}
rmSync(work, { recursive: true, force: true });
process.exit(failed ? 1 : 0);
