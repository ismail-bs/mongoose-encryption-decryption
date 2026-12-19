// Prints the CHANGELOG.md section of one version, for the GitHub Release.
//   node scripts/release-notes.mjs 2.0.0
import { readFileSync } from 'node:fs';

const version = process.argv[2];
const text = readFileSync(new URL('../CHANGELOG.md', import.meta.url), 'utf8');
const start = text.search(new RegExp(`^## \\[?${version.replace(/\./g, '\\.')}\\]?\\b`, 'm'));
if (start === -1) {
  console.error(`CHANGELOG.md has no section for ${version}`);
  process.exit(1);
}
const rest = text.slice(start);
const next = rest.slice(3).search(/^## /m);
console.log((next === -1 ? rest : rest.slice(0, next + 3)).trim());
