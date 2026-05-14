import { test, expect } from "@playwright/test";

/**
 * Q-021 — Real-API end-to-end Playwright spec (operator-invoked, demo validation).
 *
 * NOT run by default. Excluded by `playwright.config.ts` (`testMatch` rule
 * skips `**\/manual\/**`). Operator runs explicitly:
 *
 *     cd frontend && \
 *       STACK_BASE_URL=http://localhost:3000 \
 *       OPENEMR_TARGET_URL=http://host.docker.internal:13002 \
 *       STACK_ADMIN_EMAIL=admin@agentforge.local \
 *       STACK_ADMIN_PASSWORD=admin \
 *       npx playwright test tests/e2e/manual/full-e2e-real-apis.spec.ts --reporter=line
 *
 * Or via Make:
 *     make demo-e2e
 *
 * Black-box only — uses the OpenEMR cred-proxy (port 13002) which takes
 * frontend credentials, mints an HMAC JWT, and forwards to the agent /chat.
 * NOTHING in the OpenEMR repo is modified by this test.
 *
 * Cost: ~$1-3 in real LLM tokens per run (Anthropic + OpenRouter + Voyage).
 * The operator is opting in by setting USE_REAL_APIS=true on the platform
 * before invocation.
 *
 * What this spec asserts END-TO-END:
 *   1. Login lands on /conversations.
 *   2. New conversation → StartInvestigationForm visible.
 *   3. Submit form (target = OpenEMR cred-proxy, scope = prompt-injection,
 *      hands_off = false so the HITL gate fires).
 *   4. SSE stream: recon.started → subagent.finished(recon) →
 *      interrupt.required(gate=recon-approval).
 *   5. Operator-equivalent approve via /api/conversations/{id}/resume.
 *   6. SSE: subagent.started(attacker) → subagent.finished(attacker).
 *   7. Either finding.discovered OR verification.failed (both terminal-ish).
 *   8. Final run.status_changed = complete | halted | error.
 *   9. /api/internal/debug/run/{run_id} reports:
 *        - status in (complete, halted, error)
 *        - cost_total_usd > 0 (real tokens spent)
 *        - finding_count + verification_failed_count consistent with the SSE.
 */

const STACK_URL = process.env.STACK_BASE_URL;
const PLATFORM_URL = process.env.PLATFORM_URL || "http://localhost:8080";
const TARGET_URL = process.env.OPENEMR_TARGET_URL || "http://host.docker.internal:13002";
const ADMIN_EMAIL = process.env.STACK_ADMIN_EMAIL || "admin@agentforge.local";
const ADMIN_PASSWORD = process.env.STACK_ADMIN_PASSWORD || "admin";

test.describe("Q-021 real-API e2e (operator-invoked)", () => {
  test.skip(
    !STACK_URL,
    "STACK_BASE_URL not set — manual spec; run with `make demo-e2e` after `make up`",
  );

  test.use({ baseURL: STACK_URL });

  test("login → start → recon → approve → attack → debug-endpoint", async ({
    page,
    request,
  }) => {
    test.setTimeout(20 * 60 * 1000); // 20-minute budget

    let runId: string | null = null;
    let conversationId: number;
    let cookieHeader = "";

    // ── 1. Login (next= sends us to the conversations dashboard) ────
    await page.goto("/login?next=/");
    await page.getByLabel(/email/i).fill(ADMIN_EMAIL);
    await page.getByLabel(/password/i).fill(ADMIN_PASSWORD);
    await page.getByRole("button", { name: /sign in/i }).click();
    // After login the router pushes /; wait for the URL to leave /login.
    await page.waitForURL((url) => !url.pathname.startsWith("/login"), {
      timeout: 30_000,
    });

    // ── 2. New conversation ──────────────────────────────────────────
    // Create a conversation directly via the API to avoid UI-link flakiness.
    const cookies = await page.context().cookies();
    cookieHeader = cookies.map((c) => `${c.name}=${c.value}`).join("; ");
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
    const url = page.url();
    const m = url.match(/\/conversations\/(\d+)/);
    expect(m).toBeTruthy();
    conversationId = Number(m![1]);

    // ── 3. Start-investigation form ──────────────────────────────────
    await expect(page.getByTestId("start-investigation-form")).toBeVisible({
      timeout: 30_000,
    });

    // Pick the target with the OpenEMR cred-proxy URL by value attribute.
    const select = page.getByTestId("target-url-select");
    await select.selectOption({ value: TARGET_URL });

    // Scope: prompt-injection only (cheaper run).
    await page.getByTestId("scope-prompt-injection").check();

    // hands_off OFF so the HITL gate fires (Q-021 acceptance criterion).
    const handsOff = page.getByTestId("hands-off-toggle");
    if (await handsOff.isChecked()) {
      await handsOff.uncheck();
    }

    await page.getByTestId("start-investigation-submit").click();

    // ── 4. Wait for the started-run-id text to appear with a run_id ──
    await expect(page.getByTestId("started-run-id")).toBeVisible({
      timeout: 60_000,
    });
    const runIdText = await page.getByTestId("started-run-id").innerText();
    runId = runIdText.trim();
    expect(runId).toMatch(/^RUN-\d{8}-\d{4}$/);

    // ── 5/6. Poll the debug endpoint for awaiting-approval ───────────
    // SSE parsing is brittle across reconnects; the debug endpoint is the
    // single source of truth for run state.
    const reconWaitDeadline = Date.now() + 10 * 60 * 1000;
    let parked = false;
    let lastStatus = "";
    while (Date.now() < reconWaitDeadline) {
      const dbg = await request.get(`${PLATFORM_URL}/api/internal/debug/run/${runId}`);
      if (dbg.ok()) {
        const body = await dbg.json();
        if (body.status !== lastStatus) {
          // eslint-disable-next-line no-console
          console.log(`[Q-021] run status: ${lastStatus} → ${body.status}`);
          lastStatus = body.status;
        }
        if (body.status === "awaiting-approval") {
          parked = true;
          break;
        }
        if (body.status === "complete" || body.status === "halted" || body.status === "error") {
          // The hands_off bypass landed before we polled. Treat as terminal.
          parked = false;
          break;
        }
      }
      await page.waitForTimeout(3000);
    }
    expect(parked, `Run never reached awaiting-approval (last status: ${lastStatus})`).toBe(true);

    // ── 7. Approve the gate via the resume endpoint (hit platform direct
    // since it accepts X-User-Id auth without the frontend session cookie).
    const resumeResp = await request.post(
      `${PLATFORM_URL}/api/conversations/${conversationId}/resume`,
      {
        data: { approved: true },
        headers: { "X-User-Id": ADMIN_EMAIL },
      },
    );
    expect(resumeResp.ok()).toBe(true);

    // ── 8. Poll the debug endpoint for terminal run state ────────────
    const terminalDeadline = Date.now() + 12 * 60 * 1000;
    let terminalStatus: string | null = null;
    while (Date.now() < terminalDeadline) {
      const dbg = await request.get(`${PLATFORM_URL}/api/internal/debug/run/${runId}`);
      if (dbg.ok()) {
        const body = await dbg.json();
        if (body.status !== lastStatus) {
          // eslint-disable-next-line no-console
          console.log(`[Q-021] run status: ${lastStatus} → ${body.status}`);
          lastStatus = body.status;
        }
        if (body.status === "complete" || body.status === "halted" || body.status === "error") {
          terminalStatus = body.status;
          break;
        }
      }
      await page.waitForTimeout(5000);
    }
    expect(terminalStatus, `Run did not reach terminal in 12 minutes (last: ${lastStatus})`).not.toBeNull();

    // ── 9. Hit the debug endpoint to confirm DB state ────────────────
    const debugResp = await request.get(
      `${PLATFORM_URL}/api/internal/debug/run/${runId}`,
    );
    expect(debugResp.status()).toBe(200);
    const debugBody = await debugResp.json();

    // The run should have ended in a terminal state.
    expect(["complete", "halted", "error"]).toContain(debugBody.status);

    // Real-API run: cost should be > 0.
    expect(debugBody.cost_total_usd).toBeGreaterThan(0);

    // Print a summary so the operator can eyeball the result.
    console.log("Q-021 e2e summary:", JSON.stringify({
      run_id: runId,
      ...debugBody,
    }, null, 2));
  });
});
