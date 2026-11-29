import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    globalSetup: ["./test/setup.ts"],
    // Throughput runs only on demand: `pnpm perf`.
    exclude: process.env.PERF ? [] : ["**/*.perf.test.ts"],
    include: ["test/**/*.test.ts"],
    testTimeout: 30_000,
    hookTimeout: 60_000,
  },
});
