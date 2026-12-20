---
'mongoose-encryption-decryption': patch
---

Fix every `import` from the package (default and named) being `undefined` in Bun, in Next.js with Turbopack (14, 15, 16), and when webpack 5, Rollup or Vite SSR bundle the package. It failed with "First param to `schema.plugin()` must be a function". The ES module entry now loads the CommonJS build in a way Node.js, Bun and every bundler read the same. Node.js itself, Deno, `require()`, and Next.js with webpack were not affected. ([#2](https://github.com/ismail-bs/mongoose-encryption-decryption/issues/2))
