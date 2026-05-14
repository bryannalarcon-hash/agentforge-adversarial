import { defineConfig, devices } from "@playwright/test";

/**
 * Playwright config for slice 8 e2e tests.
 *
 * - Chromium-only for MVP (slice 8 acceptance only requires one browser).
 * - `webServer` boots `next dev` if no server is already running on :3000.
 *   PLATFORM_URL points at a non-routable host: every test mocks the platform
 *   via `page.route(...)` so the real backend is never required.
 * - SESSION_SECRET fixed so tests can mint cookies if desired.
 */
export default defineConfig({
  testDir: "./tests/e2e",
  globalSetup: "./tests/e2e/_global-setup.cjs",
  globalTeardown: "./tests/e2e/_global-teardown.cjs",
  // Manual specs (under tests/e2e/manual/) are auto-skipped at runtime via
  // the spec's own `test.skip(!STACK_URL, ...)`. They require real API keys +
  // a live OpenEMR target and cost real tokens. Operator-invoked via
  // `make demo-e2e` or explicit `npx playwright test tests/e2e/manual/...`.
  timeout: 90_000,
  expect: { timeout: 10_000 },
  fullyParallel: false,
  // The mock platform holds shared state, so run tests serially. Parallel
  // workers would race on the resume-flips-findings transitions.
  workers: 1,
  forbidOnly: !!process.env.CI,
  reporter: process.env.CI ? "list" : "list",
  retries: 0,
  // `next dev` compiles routes on first hit, which can blow past short
  // action/navigation timeouts. Be generous so first-compile doesn't flake.
  use: {
    baseURL: "http://127.0.0.1:3000",
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    actionTimeout: 30_000,
    navigationTimeout: 60_000,
  },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] },
    },
  ],
  webServer: {
    command: "npm run dev -- --port 3000",
    url: "http://127.0.0.1:3000/login",
    reuseExistingServer: !process.env.CI,
    timeout: 120_000,
    env: {
      SESSION_SECRET: "test-secret-32chars-padding-12345",
      // Mock platform booted by globalSetup; matches MOCK_PLATFORM_PORT.
      PLATFORM_URL: "http://127.0.0.1:9090",
      COOKIE_SECURE: "0",
    },
  },
});
