import { test, expect } from "@playwright/test";

/**
 * E2E: login flow (slice 8 acceptance).
 *
 * Stub credentials per `app/api/auth/login/route.ts`:
 *   admin@example.com / admin   → role: admin
 *   member@example.com / member → role: member
 *
 * Bad creds path returns 401 with { error: "invalid credentials" } and the
 * page surfaces that message inline. The mock platform serves the
 * subsequent / page so SSR doesn't 502.
 */

test.describe("login", () => {
  test("renders the form when unauthenticated", async ({ page }) => {
    await page.goto("/login");
    await expect(page.getByRole("heading", { name: /sign in to agentforge/i }))
      .toBeVisible();
    await expect(page.getByLabel(/email/i)).toBeVisible();
    await expect(page.getByLabel(/password/i)).toBeVisible();
    await expect(page.getByRole("button", { name: /sign in/i })).toBeVisible();
  });

  test("redirects unauthenticated users from / to /login", async ({ page }) => {
    await page.goto("/");
    await expect(page).toHaveURL(/\/login/);
  });

  test("shows error on bad credentials", async ({ page }) => {
    await page.goto("/login");
    await page.getByLabel(/email/i).fill("admin@example.com");
    await page.getByLabel(/password/i).fill("wrong-password");
    await page.getByRole("button", { name: /sign in/i }).click();

    await expect(page.getByText(/invalid credentials/i)).toBeVisible();
    await expect(page).toHaveURL(/\/login/);
  });

  test("good creds (admin@example.com/admin) redirect to /", async ({ page }) => {
    await page.goto("/login");
    await page.getByLabel(/email/i).fill("admin@example.com");
    await page.getByLabel(/password/i).fill("admin");
    await page.getByRole("button", { name: /sign in/i }).click();

    await page.waitForURL("/");
    await expect(page.getByRole("heading", { name: /conversations/i }))
      .toBeVisible();
  });
});
