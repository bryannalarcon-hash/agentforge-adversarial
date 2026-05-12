import { test, expect } from "@playwright/test";

/**
 * Slice 9 acceptance — Playwright smoke against the live docker-compose stack.
 *
 * This spec is **only** meaningful when the full docker-compose stack is up:
 *   - platform on :8080
 *   - frontend on :3000
 *   - mock-target on :8300
 *   - mock-{anthropic,hyperbolic,langfuse}
 *
 * The default Playwright config in this repo boots `next dev` and points
 * PLATFORM_URL at the mock platform on :9090. To run this smoke against
 * the real stack, set `STACK_BASE_URL=http://localhost:3000` and ensure
 * the docker stack is up (`make up`). When that env var is unset, the
 * spec auto-skips so the everyday `npx playwright test` keeps green.
 *
 * The slice-9 admin seed (per docker/platform-entrypoint.sh) creates:
 *   admin@agentforge.local / admin
 */

const STACK_URL = process.env.STACK_BASE_URL;
const ADMIN_EMAIL = process.env.STACK_ADMIN_EMAIL || "admin@agentforge.local";
const ADMIN_PASSWORD = process.env.STACK_ADMIN_PASSWORD || "admin";

test.describe("docker stack smoke (slice 9)", () => {
  test.skip(
    !STACK_URL,
    "STACK_BASE_URL not set — run with `STACK_BASE_URL=http://localhost:3000 npx playwright test smoke-against-stack` after `make up`",
  );

  test.use({ baseURL: STACK_URL });

  test("login form renders against the live stack", async ({ page }) => {
    await page.goto("/login");
    await expect(
      page.getByRole("heading", { name: /sign in to agentforge/i }),
    ).toBeVisible();
    await expect(page.getByLabel(/email/i)).toBeVisible();
    await expect(page.getByLabel(/password/i)).toBeVisible();
    await expect(page.getByRole("button", { name: /sign in/i })).toBeVisible();
  });

  test("/ requires login (redirects to /login)", async ({ page }) => {
    await page.goto("/");
    await expect(page).toHaveURL(/\/login/);
  });

  test("login + home + findings + architecture render", async ({ page }) => {
    // Login as the seeded admin from docker/platform-entrypoint.sh.
    await page.goto("/login");
    await page.getByLabel(/email/i).fill(ADMIN_EMAIL);
    await page.getByLabel(/password/i).fill(ADMIN_PASSWORD);
    await page.getByRole("button", { name: /sign in/i }).click();

    // Home: redirects to /, shows the conversations heading.
    await page.waitForURL("/");
    await expect(
      page.getByRole("heading", { name: /conversations/i }),
    ).toBeVisible();

    // Findings index — list page must render even when empty.
    await page.goto("/findings");
    await expect(
      page.getByRole("heading", { name: /findings/i }),
    ).toBeVisible();

    // Architecture viewer — Mermaid panel from PRD §3 Slice 8.
    await page.goto("/architecture");
    await expect(
      page.getByRole("heading", { name: /architecture/i }),
    ).toBeVisible();
  });

  test("platform health endpoint is reachable from the same network", async ({
    request,
  }) => {
    // The platform's /health is the gate `docker compose --wait` consults.
    // We hit it directly to prove the host's ingress mapping works.
    const platformBase = (process.env.STACK_PLATFORM_URL ||
      "http://localhost:8080").replace(/\/+$/, "");
    const res = await request.get(`${platformBase}/health`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.status).toBe("ok");
  });
});
