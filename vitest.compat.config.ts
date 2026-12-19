import { defineConfig } from 'vitest/config';

// Compatibility suite: 1.2.1 from npm against this build. See test/compat.
export default defineConfig({
  test: {
    globals: true,
    environment: 'node',
    include: ['test/compat/**/*.spec.ts'],
    testTimeout: 30000,
    hookTimeout: 30000,
    fileParallelism: false,
  },
});
