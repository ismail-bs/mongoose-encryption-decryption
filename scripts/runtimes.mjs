// Runtime and bundler test: installs the packed tarball into fresh projects and
// loads it through every tool users run it with. Version 2.0.0 passed all
// tests under Node.js, yet every import was undefined in Bun, Turbopack,
// webpack, Rollup and Vite (issue #2): each tool has its own CommonJS interop,
// so each has to be run, not assumed.
//
//   node scripts/runtimes.mjs                       # packs this build first
//   node scripts/runtimes.mjs --from-registry 2.0.1 # a published version
//   node scripts/runtimes.mjs --only bun,webpack    # some targets
//   node scripts/runtimes.mjs --all                 # also the early-warning targets
//
// Needs no database. Next.js 16 is also built by scripts/clean-room.mjs, which
// the release smoke test runs. Install scripts are disabled in the projects,
// so Bun and Deno run from their platform packages. Used by: ci.yml, canary.yml.
import { spawn } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { availableParallelism, tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const option = (name) => {
  const index = process.argv.indexOf(name);
  return index === -1 ? undefined : process.argv[index + 1];
};
// The real name of the folder: on Windows runners the temporary folder has a
// short name (RUNNER~1). Vite then sees one file under two names and bundles
// the package twice.
const work = mkdtempSync(join(realpathSync.native(tmpdir()), 'med-runtimes-'));

// Resolves with the output; rejects, with the start and end of it, on failure.
function run(cmd, args, cwd, env = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, {
      cwd,
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 5 * 60 * 1000,
      // On Windows npm and npx are .cmd files, which only a shell can start.
      shell: process.platform === 'win32' && (cmd === 'npm' || cmd === 'npx'),
      env: { ...process.env, NEXT_TELEMETRY_DISABLED: '1', DENO_NO_UPDATE_CHECK: '1', ...env },
    });
    let output = '';
    child.stdout.on('data', (chunk) => (output += chunk));
    child.stderr.on('data', (chunk) => (output += chunk));
    child.on('error', reject);
    child.on('close', (code) => {
      if (code === 0) return resolve(output);
      const lines = output.split('\n').map((line) => line.slice(0, 300));
      const shown = lines.length > 60 ? [...lines.slice(0, 20), '…', ...lines.slice(-40)] : lines;
      reject(new Error(`${cmd} ${args.join(' ')}\n${shown.join('\n')}`));
    });
  });
}

let spec;
if (option('--from-registry')) {
  spec = `mongoose-encryption-decryption@${option('--from-registry')}`;
} else {
  // npm packs a folder without its build too, and every target then fails
  // with "Cannot find module", which looks like a bug of the package.
  for (const file of ['index.js', 'index.mjs', 'index.d.ts']) {
    if (!existsSync(join(root, 'dist', file))) {
      console.error(`dist/${file} is missing: run "npm run build" first.`);
      process.exit(1);
    }
  }
  const packed = await run(
    'npm',
    ['pack', '--silent', '--ignore-scripts', '--pack-destination', work],
    root,
  );
  spec = join(work, packed.trim().split('\n').pop());
}

// What every target loads: default, named and namespace imports, a round trip,
// a 1.x-style and a 2.x schema, and that import and require give one plugin
// (two copies would not see each other's registrations).
const app = {
  'esm.mjs': `import def, * as ns from 'mongoose-encryption-decryption';
import { mongooseEncryptionDecryption, fieldEncryption, createFieldCipher, generateKey, EncryptionError } from 'mongoose-encryption-decryption';
import mongoose from 'mongoose';
export function check() {
  const failed = [];
  if (typeof def !== 'function') failed.push('default import is ' + typeof def);
  if (def !== mongooseEncryptionDecryption || def !== fieldEncryption) failed.push('named imports differ from the default');
  if (typeof ns.createKeyProvider !== 'function') failed.push('namespace import');
  if (typeof EncryptionError !== 'function') failed.push('error classes');
  try {
    const keys = [{ id: 'k1', key: generateKey() }];
    const cipher = createFieldCipher({ fields: ['email'], keys });
    const stored = cipher.encrypt({ email: 'a@example.com' });
    if (!String(stored.email).startsWith('med2.k1.') || cipher.decrypt(stored).email !== 'a@example.com') failed.push('round trip');
    new mongoose.Schema({ email: String }).plugin(def, { fields: ['email'], keys });
    new mongoose.Schema({ email: String }).plugin(def, { encodedFields: ['email'], privateKey: 'k'.repeat(32) });
  } catch (error) { failed.push(error.message); }
  return { plugin: def, failed };
}
`,
  'cjs.cjs': `const m = require('mongoose-encryption-decryption');
module.exports = { plugin: m.mongooseEncryptionDecryption, same: m.default === m.mongooseEncryptionDecryption };
`,
  'main.mjs': `import { check } from './esm.mjs';
import cjs from './cjs.cjs';
const { plugin, failed } = check();
if (!cjs.same) failed.push('require: default differs');
if (plugin !== cjs.plugin) failed.push('import and require give two copies');
if (failed.length) throw new Error('RUNTIME CHECK FAILED: ' + failed.join('; '));
console.log('RUNTIME CHECK OK');
export default 'ok';
`,
};

const bundle = (config) =>
  `module.exports = { mode: 'production', target: 'node', entry: './main.mjs', output: { path: __dirname + '/out', filename: 'out.cjs' }, externals: { mongoose: 'commonjs mongoose' }${config} };\n`;

const nextApp = {
  'app/layout.tsx':
    'export default function Layout({ children }: { children: React.ReactNode }) { return <html><body>{children}</body></html>; }\n',
  'app/page.tsx':
    "// @ts-ignore plain JavaScript\nimport ok from '../main.mjs';\nexport default function Page() { return <p>{ok}</p>; }\n",
  'app/api/check/route.ts':
    "// @ts-ignore plain JavaScript\nimport ok from '../../../main.mjs';\nexport async function GET() { return new Response(ok); }\n",
};
const nextDeps = (major, react) => [
  `next@${major}`,
  `react@${react}`,
  `react-dom@${react}`,
  'typescript@5',
  `@types/react@${react}`,
  '@types/node@22',
];

// The binary of a tool that ships one package per platform.
function platformBinary(dir, scope, prefix, file) {
  const base = join(dir, 'node_modules', scope);
  for (const name of existsSync(base) ? readdirSync(base) : []) {
    const path = join(base, name, file);
    if (name.startsWith(prefix) && existsSync(path)) return path;
  }
  throw new Error(`no ${scope}/${prefix}* binary was installed for this platform`);
}
const bun = (dir) => platformBinary(dir, '@oven', 'bun-', 'bin/bun');
const deno = (dir) => platformBinary(dir, '@deno', '', 'deno');
const expectOk = (output) => {
  if (!output.includes('RUNTIME CHECK OK')) throw new Error(`the check did not run\n${output}`);
};

const targets = {
  node: { run: async (dir) => expectOk(await run('node', ['main.mjs'], dir)) },
  tsx: {
    deps: ['tsx@4'],
    run: async (dir) => expectOk(await run('npx', ['tsx', 'main.mjs'], dir)),
  },
  bun: { deps: ['bun@1'], run: async (dir) => expectOk(await run(bun(dir), ['main.mjs'], dir)) },
  'bun-build': {
    deps: ['bun@1'],
    run: async (dir) => {
      const args = ['build', 'main.mjs', '--target=node', '--external', 'mongoose'];
      await run(bun(dir), [...args, '--outfile=out/out.mjs'], dir);
      expectOk(await run('node', ['out/out.mjs'], dir));
    },
  },
  deno: {
    deps: ['deno@2'],
    run: async (dir) =>
      expectOk(await run(deno(dir), ['run', '-A', '--node-modules-dir=manual', 'main.mjs'], dir)),
  },
  webpack: {
    deps: ['webpack@5', 'webpack-cli@6'],
    files: { 'webpack.config.cjs': bundle(', optimization: { minimize: false }') },
    run: async (dir) => {
      await run('npx', ['webpack'], dir);
      expectOk(await run('node', ['out/out.cjs'], dir));
    },
  },
  // Early warning only: webpack 5.114 replaced Terser with a minifier of its
  // own that gives two variables one name (`for (let o of Object.keys(o))`),
  // which breaks any package with that pattern. 5.113 works.
  'webpack-minified': {
    early: true,
    deps: ['webpack@5', 'webpack-cli@6'],
    files: { 'webpack.config.cjs': bundle('') },
    run: async (dir) => {
      await run('npx', ['webpack'], dir);
      expectOk(await run('node', ['out/out.cjs'], dir));
    },
  },
  rspack: {
    deps: ['@rspack/core@1', '@rspack/cli@1'],
    files: { 'rspack.config.cjs': bundle('') },
    run: async (dir) => {
      await run('npx', ['rspack', 'build'], dir);
      expectOk(await run('node', ['out/out.cjs'], dir));
    },
  },
  rollup: {
    deps: ['rollup@4', '@rollup/plugin-node-resolve@16', '@rollup/plugin-commonjs@28'],
    files: {
      'rollup.config.mjs': `import resolve from '@rollup/plugin-node-resolve';
import commonjs from '@rollup/plugin-commonjs';
export default { input: 'main.mjs', output: { file: 'out/out.mjs', format: 'es' }, external: ['mongoose'], plugins: [resolve(), commonjs()] };
`,
    },
    run: async (dir) => {
      await run('npx', ['rollup', '-c'], dir);
      expectOk(await run('node', ['out/out.mjs'], dir));
    },
  },
  'vite-ssr': {
    deps: ['vite@7'],
    files: {
      'vite.config.mjs':
        "export default { build: { ssr: 'main.mjs', outDir: 'out', rollupOptions: { external: ['mongoose'] } }, ssr: { noExternal: ['mongoose-encryption-decryption'] } };\n",
    },
    run: async (dir) => {
      await run('npx', ['vite', 'build'], dir);
      expectOk(await run('node', ['out/main.mjs'], dir));
    },
  },
  esbuild: {
    deps: ['esbuild@0'],
    run: async (dir) => {
      const args = ['main.mjs', '--bundle', '--platform=node', '--external:mongoose'];
      await run('npx', ['esbuild', ...args, '--format=cjs', '--outfile=out/out.cjs'], dir);
      expectOk(await run('node', ['out/out.cjs'], dir));
      // ES module output needs the createRequire banner (README, FAQ).
      const banner =
        "import { createRequire } from 'module'; const require = createRequire(import.meta.url);";
      await run(
        'npx',
        ['esbuild', ...args, '--format=esm', `--banner:js=${banner}`, '--outfile=out/out.mjs'],
        dir,
      );
      expectOk(await run('node', ['out/out.mjs'], dir));
    },
  },
  jest: {
    deps: ['jest@30'],
    files: {
      'esm.test.mjs': "import ok from './main.mjs';\ntest('loads', () => expect(ok).toBe('ok'));\n",
      'cjs.test.cjs': "test('loads', () => expect(require('./cjs.cjs').same).toBe(true));\n",
    },
    run: async (dir) =>
      await run('npx', ['jest', '--testMatch', '**/*.test.?js'], dir, {
        NODE_OPTIONS: '--experimental-vm-modules',
      }),
  },
  vitest: {
    deps: ['vitest@4'],
    files: {
      'app.test.mjs':
        "import { expect, test } from 'vitest';\nimport ok from './main.mjs';\ntest('loads', () => expect(ok).toBe('ok'));\n",
      'inline.config.mjs':
        "export default { test: { server: { deps: { inline: ['mongoose-encryption-decryption'] } } } };\n",
    },
    run: async (dir) => {
      await run('npx', ['vitest', 'run'], dir);
      await run('npx', ['vitest', 'run', '-c', 'inline.config.mjs'], dir);
    },
  },
  // Next.js 14 has Turbopack only in `next dev`; its build uses webpack.
  next14: {
    deps: nextDeps(14, 18),
    files: nextApp,
    run: async (dir) => run('npx', ['next', 'build'], dir),
  },
  next15: {
    deps: nextDeps(15, 19),
    files: nextApp,
    run: async (dir) => {
      await run('npx', ['next', 'build', '--turbopack'], dir);
      await run('npx', ['next', 'build'], dir);
    },
  },
  next16: {
    deps: nextDeps(16, 19),
    files: nextApp,
    run: async (dir) => {
      await run('npx', ['next', 'build'], dir);
      await run('npx', ['next', 'build', '--webpack'], dir);
    },
  },
};

const all = process.argv.includes('--all');
const names =
  option('--only')?.split(',') ??
  Object.keys(targets).filter((name) => all || !targets[name].early);
for (const name of names) {
  if (!targets[name]) {
    throw new Error(`Unknown target "${name}": ${Object.keys(targets).join(', ')}`);
  }
}

async function test(name) {
  const target = targets[name];
  const dir = join(work, name);
  const files = { 'package.json': '{ "private": true }\n', ...app, ...target.files };
  for (const [file, code] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, file)), { recursive: true });
    writeFileSync(join(dir, file), code);
  }
  // --legacy-peer-deps: npm's resolver crashes on Vitest's optional peers
  // ("Cannot read properties of null (reading 'edgesOut')").
  const install = ['install', '--ignore-scripts', '--legacy-peer-deps', '--no-audit', '--no-fund'];
  await run('npm', [...install, 'mongoose@8', spec, ...(target.deps ?? [])], dir);
  await target.run(dir);
  rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
}

// A few at a time: each target is an install and a build of its own.
const failures = [];
const queue = [...names];
async function worker() {
  for (let name = queue.shift(); name; name = queue.shift()) {
    const started = Date.now();
    try {
      await test(name);
      console.log(`✔ ${name} (${Math.round((Date.now() - started) / 1000)} s)`);
    } catch (error) {
      failures.push(name);
      console.error(`✘ ${name}\n${error.message}`);
    }
  }
}
await Promise.all(Array.from({ length: Math.min(4, availableParallelism()) }, worker));
rmSync(work, { recursive: true, force: true, maxRetries: 5 });
console.log(
  failures.length
    ? `failed: ${failures.join(', ')}`
    : `all ${names.length} runtimes and bundlers load the package (node ${process.version})`,
);
process.exit(failures.length ? 1 : 0);
