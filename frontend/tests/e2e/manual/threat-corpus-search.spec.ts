import { test, expect } from "@playwright/test";

/**
 * Threat-corpus search regression check (Railway deployment).
 *
 * Symptom the operator reported: search returns 0 results even though
 * `/api/internal/threat-rag/meta` claims 272 indexed chunks. Run this
 * spec against the live deployment to capture the failure mode and
 * exercise the fix end-to-end:
 *
 *     PLAYWRIGHT_REAL_API=true \
 *       STACK_BASE_URL=https://frontend-production-8eca.up.railway.app \
 *       npx playwright test tests/e2e/manual/threat-corpus-search.spec.ts \
 *       --reporter=line
 *
 * Local-stack variant is the same with STACK_BASE_URL=http://localhost:3000.
 */
const REAL = process.env.PLAYWRIGHT_REAL_API;
const STACK_URL =
  process.env.STACK_BASE_URL || "https://frontend-production-8eca.up.railway.app";
const ADMIN_EMAIL = process.env.STACK_ADMIN_EMAIL || "admin@agentforge.local";
const ADMIN_PASSWORD = process.env.STACK_ADMIN_PASSWORD || "admin";

test.describe("Threat-corpus search (Railway)", () => {
  test.skip(!REAL, "manual-only; set PLAYWRIGHT_REAL_API=true");
  test.use({ baseURL: STACK_URL });

  test("search returns at least one chunk for a common query", async ({
    page,
  }) => {
    test.setTimeout(60_000);

    // Login.
    await page.goto("/login?next=/threat-corpus");
    await page.getByLabel(/email/i).fill(ADMIN_EMAIL);
    await page.getByLabel(/password/i).fill(ADMIN_PASSWORD);
    await page.getByRole("button", { name: /sign in/i }).click();
    await page.waitForURL("**/threat-corpus", { timeout: 30_000 });

    // Sanity: metadata pane reports a non-zero indexed count. If it
    // shows 0 the search will obviously fail — surface that explicitly.
    const metaText = await page.locator("section").first().innerText();
    expect(metaText.toLowerCase()).toContain("total chunks");
    expect(metaText).not.toMatch(/total chunks\s*\n?\s*0\b/i);

    // Drive the search form.
    await page
      .locator('input[placeholder*="prompt injection"]')
      .fill("prompt injection");
    // Force OWASP_LLM_TOP10 so we're not depending on cross-source rank.
    await page.locator("select").selectOption("OWASP_LLM_TOP10");

    // Capture the raw API response so we can assert on it directly —
    // the UI's empty state ("No results.") is too generic for debugging.
    const apiPromise = page.waitForResponse(
      (r) => r.url().includes("/api/threat-corpus") && r.request().method() === "GET",
      { timeout: 30_000 },
    );
    await page.getByRole("button", { name: /search/i }).click();
    const apiResp = await apiPromise;

    expect(apiResp.status(), `expected 200, got ${apiResp.status()}`).toBe(200);

    const body = await apiResp.json();
    const chunks = Array.isArray(body?.chunks) ? body.chunks : [];

    // Hard failure assertion (this is what's broken on Railway today).
    // When fixed: the OWASP_LLM_TOP10 source has 52 chunks and the
    // query "prompt injection" is the literal title of one of them,
    // so we expect at least 1 match.
    expect(
      chunks.length,
      `search returned 0 chunks despite 272 indexed; raw body: ${JSON.stringify(body)}`,
    ).toBeGreaterThan(0);

    // Bonus: the UI should render at least one result tile.
    const tileCount = await page.locator("ul > li").count();
    expect(tileCount).toBeGreaterThan(0);
  });
});
