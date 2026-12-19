import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    globals: true,
    environment: 'node',
    include: ['test/**/*.spec.ts'],
    // The compatibility suite needs the 1.2.1 release installed: npm run test:compat.
    exclude: ['test/compat/**', 'node_modules/**'],
    testTimeout: 30000,
    hookTimeout: 30000,
    // The test files share one database, so they run one after another.
    fileParallelism: false,
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'],
      reporter: ['text-summary', 'lcov'],
      // Release gate (docs/RELEASING.md): at least 90% everywhere.
      thresholds: { lines: 90, statements: 90, functions: 90, branches: 90 },
    },
  },
});
