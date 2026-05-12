/// <reference types="vitest" />
import { defineConfig } from "vitest/config";
import { fileURLToPath } from "node:url";

/**
 * Vitest config for slice 8 unit tests.
 *
 * - node env by default (formatters / sse-validator / auth-roundtrip are
 *   pure logic). Tests that need jsdom can opt-in via
 *   `// @vitest-environment jsdom` at the top of the file.
 * - alias `@/...` → repo root, matching `frontend/tsconfig.json#paths`.
 * - SESSION_SECRET injected here so `lib/auth.ts` can sign/verify in tests
 *   without requiring callers to set env per-process.
 */
process.env.SESSION_SECRET =
  process.env.SESSION_SECRET || "test-secret-32chars-padding-12345";

const root = fileURLToPath(new URL(".", import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      "@": root,
    },
  },
  test: {
    environment: "node",
    globals: false,
    include: ["tests/unit/**/*.test.ts", "tests/unit/**/*.test.tsx"],
    exclude: ["tests/e2e/**", "node_modules/**", ".next/**"],
    reporters: ["default"],
  },
});
