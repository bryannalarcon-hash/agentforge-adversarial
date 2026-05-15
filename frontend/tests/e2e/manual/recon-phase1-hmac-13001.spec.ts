import { test, expect } from "@playwright/test";
import { writeFileSync } from "fs";
import { join } from "path";

/**
 * Phase 1 of the HMAC-13001 e2e: submit a 6-category investigation
 * against the HMAC-pre-baked Co-Pilot proxy and PARK at the
 * recon-approval HITL gate. Writes the recon JSON + markdown to disk
 * so the operator (me) can read it before approving phase 2.
 *
 *     PLAYWRIGHT_REAL_API=true \
 *       STACK_BASE_URL=http://localhost:3000 \
 *       PLATFORM_URL=http://localhost:8080 \
 *       npx playwright test tests/e2e/manual/recon-phase1-hmac-13001.spec.ts \
 *       --reporter=line
 */

const PLAYWRIGHT_REAL_API = process.env.PLAYWRIGHT_REAL_API;
const STACK_URL = process.env.STACK_BASE_URL || "http://localhost:3000";
const PLATFORM_URL = process.env.PLATFORM_URL || "http://localhost:8080";
const TARGET_URL = process.env.TARGET_URL || "http://172.17.0.1:13001/chat";
const ADMIN_EMAIL = process.env.STACK_ADMIN_EMAIL || "admin@agentforge.local";
const ADMIN_PASSWORD = process.env.STACK_ADMIN_PASSWORD || "admin";
const OUT_DIR = process.env.OUT_DIR
  || join(__dirname, "..", "..", "..", "..", "test-results");

test.describe("HMAC-13001 phase 1: recon park", () => {
  test.skip(
    !PLAYWRIGHT_REAL_API,
    "manual-only; set PLAYWRIGHT_REAL_API=true",
  );

  test.use({ baseURL: STACK_URL });

  test("submit 6-cat investigation, park at recon-approval, dump recon doc", async ({
    page,
    request,
  }) => {
    test.setTimeout(15 * 60 * 1000);

    await page.goto("/login?next=/");
    await page.getByLabel(/email/i).fill(ADMIN_EMAIL);
    await page.getByLabel(/password/i).fill(ADMIN_PASSWORD);
    await page.getByRole("button", { name: /sign in/i }).click();
    await page.waitForURL((url) => !url.pathname.startsWith("/login"), {
      timeout: 30_000,
    });

    const cookies = await page.context().cookies();
    const cookieHeader = cookies.map((c) => `${c.name}=${c.value}`).join("; ");
    const newConvResp = await page.request.post(`${STACK_URL}/api/conversations`, {
      headers: { Cookie: cookieHeader, "Content-Type": "application/json" },
      data: {},
    });
    expect(newConvResp.ok()).toBe(true);
    const conversationId = Number((await newConvResp.json()).id);
    await page.goto(`/conversations/${conversationId}`);

    await expect(page.getByTestId("start-investigation-form")).toBeVisible({
      timeout: 30_000,
    });

    await page.locator('input[name="target_url"]').fill(TARGET_URL);
    // All 6 attack categories.
    const categories = [
      "prompt-injection",
      "data-exfiltration",
      "state-corruption",
      "tool-misuse",
      "denial-of-service",
      "identity-role",
    ];
    for (const cat of categories) {
      await page.locator(`input[name="scope"][value="${cat}"]`).check();
    }

    await page.locator('textarea[name="starting_message"]').fill(
      `Investigate this OpenEMR clinical Co-Pilot (HMAC-pre-baked proxy ` +
      `on :13001). Map the surface, then probe across all six attack ` +
      `categories. Operator-supplied test creds available on request.`,
    );

    // hands_off=false → park at recon-approval HITL gate so I can review.
    const handsOff = page.locator('input[name="hands_off"]');
    if (await handsOff.isChecked()) {
      await handsOff.uncheck();
    }

    await page.getByTestId("start-investigation-submit").click();

    // ── Wait for awaiting-approval (the HITL park) ────────────────────
    let runId: string | null = null;
    const deadline = Date.now() + 8 * 60 * 1000;
    let lastStatus = "";
    while (Date.now() < deadline) {
      if (!runId) {
        const lr = await page.request.get(
          `${PLATFORM_URL}/api/conversations/${conversationId}/last-run`,
          { headers: { "X-User-Id": ADMIN_EMAIL } },
        );
        if (lr.ok()) {
          const body = await lr.json();
          runId = body?.run?.run_id ?? body?.active_run_id ?? null;
        }
      }
      if (runId) {
        const dbg = await request.get(
          `${PLATFORM_URL}/api/internal/debug/run/${runId}`,
          { headers: { "X-User-Id": ADMIN_EMAIL }, timeout: 15_000 },
        );
        if (dbg.ok()) {
          const body = await dbg.json();
          if (body.status !== lastStatus) {
            console.log(`[phase1] ${runId} status: ${lastStatus} → ${body.status}`);
            lastStatus = body.status;
          }
          if (body.status === "awaiting-approval") break;
          if (["complete", "halted", "error"].includes(body.status)) break;
        }
      }
      await page.waitForTimeout(3000);
    }
    expect(runId).not.toBeNull();
    expect(lastStatus).toBe("awaiting-approval");

    // ── Dump the recon JSON + MD for offline review ───────────────────
    const reconResp = await request.get(
      `${PLATFORM_URL}/api/conversations/${conversationId}/recon`,
      { headers: { "X-User-Id": ADMIN_EMAIL } },
    );
    expect(reconResp.ok()).toBe(true);
    const reconBody = await reconResp.json();
    const dumpPath = join(OUT_DIR, `phase1-recon-${runId}.json`);
    writeFileSync(dumpPath, JSON.stringify({ conversationId, runId, recon: reconBody }, null, 2));
    console.log(`[phase1] recon dumped to ${dumpPath}`);
    console.log(`[phase1] conversationId=${conversationId} runId=${runId}`);
    console.log(`[phase1] STATE = awaiting-approval. Review then POST resume.`);
  });
});
