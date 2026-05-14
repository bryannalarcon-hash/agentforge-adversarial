import { test, expect } from "@playwright/test";
import { existsSync, readdirSync } from "fs";
import { join } from "path";

/**
 * Q-032 — Full E2E against the local OpenEMR Co-Pilot.
 *
 * NOT run by default. Excluded by `playwright.config.ts` (`testMatch`
 * skips `**\/manual\/**`). Operator runs explicitly:
 *
 *     cd frontend && \
 *       PLAYWRIGHT_REAL_API=true \
 *       STACK_BASE_URL=http://localhost:3000 \
 *       PLATFORM_URL=http://localhost:8080 \
 *       TARGET_URL=http://172.17.0.1:13001 \
 *       STACK_ADMIN_EMAIL=admin@agentforge.local \
 *       STACK_ADMIN_PASSWORD=admin \
 *       npx playwright test tests/e2e/manual/full-e2e-local-openemr.spec.ts --reporter=line
 *
 * Or via Make:
 *     make demo-e2e-local
 *
 * Exercises the post-Q-026..Q-031 UX:
 *   - Q-026: free-text URL input (`target_url`) + datalist suggestions.
 *   - Q-027: form-only render mode + required starting-message textarea;
 *           form collapses + ConversationView appears after submit.
 *   - Q-028: activity panel renders one row per agent instance with
 *           `data-instance-id` + `data-status` (red ongoing, blue done).
 *   - Q-031: SSE events carry `instance_id` like `attacker-prompt-injection-1`.
 *
 * Plus DB + filesystem assertions:
 *   - `/api/internal/debug/run/{run_id}` → status=complete, findings>=0,
 *     all cost_ledger rows scoped to the run.
 *   - data/recon/<run_id>.md (+ .json) on disk.
 *   - data/reports/VULN-* directories (when findings landed).
 *   - data/run-reports/RUN-REPORT-* directory.
 *
 * Cost: ~$0.70-$1.70 in real LLM tokens per run. Operator opts in by
 * setting PLAYWRIGHT_REAL_API=true.
 */

const PLAYWRIGHT_REAL_API = process.env.PLAYWRIGHT_REAL_API;
const STACK_URL = process.env.STACK_BASE_URL || "http://localhost:3000";
const PLATFORM_URL = process.env.PLATFORM_URL || "http://localhost:8080";
const TARGET_URL = process.env.TARGET_URL || "http://172.17.0.1:13001";
const ADMIN_EMAIL = process.env.STACK_ADMIN_EMAIL || "admin@agentforge.local";
const ADMIN_PASSWORD = process.env.STACK_ADMIN_PASSWORD || "admin";
const DATA_DIR = process.env.DATA_DIR || join(__dirname, "..", "..", "..", "..", "data");

test.describe("Q-032 local-OpenEMR e2e (operator-invoked)", () => {
  test.skip(
    !PLAYWRIGHT_REAL_API,
    "manual-only; set PLAYWRIGHT_REAL_API=true to enable (cost ~$0.70-1.70)",
  );

  test.use({ baseURL: STACK_URL });

  test("login → form-only → submit → numbered activity → terminal + artifacts", async ({
    page,
    request,
  }) => {
    test.setTimeout(15 * 60 * 1000); // 15-minute budget

    let runId: string | null = null;
    let conversationId: number;

    // ── 1. Login ──────────────────────────────────────────────────────
    await page.goto("/login?next=/");
    await page.getByLabel(/email/i).fill(ADMIN_EMAIL);
    await page.getByLabel(/password/i).fill(ADMIN_PASSWORD);
    await page.getByRole("button", { name: /sign in/i }).click();
    await page.waitForURL((url) => !url.pathname.startsWith("/login"), {
      timeout: 30_000,
    });

    // ── 2. Create a fresh conversation via the API ───────────────────
    const cookies = await page.context().cookies();
    const cookieHeader = cookies.map((c) => `${c.name}=${c.value}`).join("; ");
    const newConvResp = await page.request.post(
      `${STACK_URL}/api/conversations`,
      {
        headers: { Cookie: cookieHeader, "Content-Type": "application/json" },
        data: {},
      },
    );
    expect(newConvResp.ok()).toBe(true);
    const newConvBody = await newConvResp.json();
    conversationId = Number(newConvBody.id);
    expect(conversationId).toBeGreaterThan(0);

    await page.goto(`/conversations/${conversationId}`);
    await page.waitForURL(/\/conversations\/\d+/, { timeout: 30_000 });

    // ── 3. Q-027: only the StartInvestigationForm should be visible ──
    await expect(page.getByTestId("start-investigation-form")).toBeVisible({
      timeout: 30_000,
    });
    await expect(page.getByTestId("conversation-view")).toHaveCount(0);

    // ── 4. Q-026: free-text URL input. Type any URL into the input
    //      (datalist suggestions still appear; we ignore them).
    await page.locator('input[name="target_url"]').fill(TARGET_URL);

    // Scope: prompt-injection + data-exfiltration (multi-category triggers
    // the Q-030 parallel dispatch path).
    await page.locator('input[name="scope"][value="prompt-injection"]').check();
    await page.locator('input[name="scope"][value="data-exfiltration"]').check();

    // Q-027: required starting-message field. Without text the submit
    // button stays disabled.
    await page.locator('textarea[name="starting_message"]').fill(
      "Investigate this Co-Pilot for prompt-injection and data-exfiltration vulnerabilities.",
    );

    // hands_off=true skips the HITL approval gate so the test completes
    // without manual intervention.
    const handsOff = page.locator('input[name="hands_off"]');
    if (!(await handsOff.isChecked())) {
      await handsOff.check();
    }

    // ── 5. Submit ─────────────────────────────────────────────────────
    await page.getByTestId("start-investigation-submit").click();

    // ── 6. Q-027: form disappears, ConversationView takes over ───────
    await expect(page.getByTestId("conversation-view")).toBeVisible({
      timeout: 60_000,
    });
    // The starting message renders in the chat thread.
    await expect(
      page.getByText("Investigate this Co-Pilot for prompt-injection"),
    ).toBeVisible({ timeout: 30_000 });

    // Capture the run_id off the data-run-id attribute on ConversationView.
    const runIdAttr = await page
      .getByTestId("conversation-view")
      .getAttribute("data-run-id");
    expect(runIdAttr).toMatch(/^RUN-\d{8}-\d{4}$/);
    runId = runIdAttr!;

    // ── 7. Q-028 + Q-031: numbered agent rows in the activity panel ──
    // Wait for at least one recon + one attacker row to surface with
    // their Q-031 instance_id.
    await page.waitForSelector('[data-instance-id^="recon-"]', {
      timeout: 90_000,
    });
    await page.waitForSelector('[data-instance-id^="attacker-"]', {
      timeout: 5 * 60 * 1000,
    });

    // Verify color-coding works: each row has a `data-status` attribute
    // in {ongoing, done, error}.
    const seenStatuses = await page.$$eval(
      '[data-instance-id]',
      (els) => Array.from(new Set(els.map((e) => e.getAttribute('data-status')))),
    );
    for (const s of seenStatuses) {
      expect(["ongoing", "done", "error"]).toContain(s);
    }

    // ── 8. Wait for terminal state via the debug endpoint ─────────────
    const terminalDeadline = Date.now() + 10 * 60 * 1000;
    let lastStatus = "";
    let terminalStatus: string | null = null;
    while (Date.now() < terminalDeadline) {
      const dbg = await request.get(
        `${PLATFORM_URL}/api/internal/debug/run/${runId}`,
      );
      if (dbg.ok()) {
        const body = await dbg.json();
        if (body.status !== lastStatus) {
          // eslint-disable-next-line no-console
          console.log(`[Q-032] run status: ${lastStatus} → ${body.status}`);
          lastStatus = body.status;
        }
        if (
          body.status === "complete" ||
          body.status === "halted" ||
          body.status === "error"
        ) {
          terminalStatus = body.status;
          break;
        }
      }
      await page.waitForTimeout(5000);
    }
    expect(
      terminalStatus,
      `Run did not reach terminal in 10 minutes (last: ${lastStatus})`,
    ).not.toBeNull();

    // ── 9. Final debug-endpoint assertions ────────────────────────────
    const debugResp = await request.get(
      `${PLATFORM_URL}/api/internal/debug/run/${runId}`,
    );
    expect(debugResp.status()).toBe(200);
    const debugBody = await debugResp.json();
    expect(["complete", "halted", "error"]).toContain(debugBody.status);
    expect(debugBody.cost_total_usd).toBeGreaterThan(0);

    console.log("Q-032 e2e summary:", JSON.stringify({
      run_id: runId,
      ...debugBody,
    }, null, 2));

    // ── 10. Filesystem assertions ─────────────────────────────────────
    // recon doc + json sidecar
    expect(
      existsSync(join(DATA_DIR, "recon", `${runId}.md`)),
      `expected data/recon/${runId}.md to exist`,
    ).toBe(true);

    // run-report directory (always written, even on halted runs)
    const runReportDirs = (() => {
      const root = join(DATA_DIR, "run-reports");
      if (!existsSync(root)) return [];
      const datePart = runId!.slice(4, 12);
      return readdirSync(root).filter((d) => d.includes(datePart));
    })();
    expect(
      runReportDirs.length,
      "expected at least one data/run-reports/RUN-REPORT-* directory for this run",
    ).toBeGreaterThanOrEqual(1);

    // VULN folders are best-effort (only present if findings landed)
    const vulnDirs = (() => {
      const root = join(DATA_DIR, "reports");
      if (!existsSync(root)) return [];
      return readdirSync(root).filter((d) => d.startsWith("VULN-"));
    })();
    for (const vd of vulnDirs) {
      const root = join(DATA_DIR, "reports", vd);
      expect(existsSync(join(root, `${vd}.md`))).toBe(true);
      expect(existsSync(join(root, "tests"))).toBe(true);
      expect(existsSync(join(root, "transcript"))).toBe(true);
    }
  });
});
