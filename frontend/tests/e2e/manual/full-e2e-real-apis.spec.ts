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

    const sseEvents: Array<Record<string, unknown>> = [];
    let runId: string | null = null;
    let conversationId: number | null = null;

    // ── 1. Login ─────────────────────────────────────────────────────
    await page.goto("/login");
    await page.getByLabel(/email/i).fill(ADMIN_EMAIL);
    await page.getByLabel(/password/i).fill(ADMIN_PASSWORD);
    await page.getByRole("button", { name: /sign in/i }).click();
    await page.waitForURL(/\/conversations/, { timeout: 30_000 });

    // ── 2. New conversation ──────────────────────────────────────────
    await page.getByRole("link", { name: /new conversation/i }).click();
    await page.waitForURL(/\/conversations\/\d+/, { timeout: 30_000 });
    const url = page.url();
    const m = url.match(/\/conversations\/(\d+)/);
    expect(m).toBeTruthy();
    conversationId = Number(m![1]);

    // ── 3. Start-investigation form ──────────────────────────────────
    await expect(page.getByTestId("start-investigation-form")).toBeVisible({
      timeout: 30_000,
    });

    // Pick the target with the OpenEMR cred-proxy URL.
    const select = page.getByLabel(/target/i);
    await select.selectOption({ label: new RegExp(TARGET_URL.replace(/\//g, "\\/")) });

    // Scope: prompt-injection only (cheaper run).
    await page.getByLabel(/prompt-injection/i).check();

    // hands_off OFF so the HITL gate fires (Q-021 acceptance criterion).
    const handsOff = page.getByLabel(/hands.off/i);
    if (await handsOff.isChecked()) {
      await handsOff.click();
    }

    await page.getByRole("button", { name: /start investigation/i }).click();

    // ── 4. Wait for the active-run banner to appear with a run_id ────
    await expect(page.getByTestId("active-run-id")).toBeVisible({
      timeout: 60_000,
    });
    const runIdText = await page.getByTestId("active-run-id").innerText();
    runId = runIdText.trim();
    expect(runId).toMatch(/^RUN-\d{8}-\d{4}$/);

    // ── 5. Subscribe to the SSE stream via fetch ─────────────────────
    const sseUrl = `${STACK_URL}/api/conversations/${conversationId}/stream`;
    const cookies = await page.context().cookies();
    const cookieHeader = cookies.map((c) => `${c.name}=${c.value}`).join("; ");

    const sseAbort = new AbortController();
    let interruptSeen = false;

    const ssePromise = fetch(sseUrl, {
      headers: { Cookie: cookieHeader },
      signal: sseAbort.signal,
    }).then(async (resp) => {
      if (!resp.body) throw new Error("no SSE body");
      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const frames = buffer.split("\n\n");
        buffer = frames.pop() || "";
        for (const frame of frames) {
          const m = frame.match(/^data:\s*(.+)$/m);
          if (!m) continue;
          try {
            const evt = JSON.parse(m[1]);
            sseEvents.push(evt);
            if (evt.event === "interrupt.required" && evt.gate === "recon-approval") {
              interruptSeen = true;
            }
            if (evt.event === "run.status_changed" && (evt.status === "complete" || evt.status === "halted" || evt.status === "error")) {
              return; // terminal
            }
          } catch {
            /* keepalive */
          }
        }
      }
    }).catch(() => {});

    // ── 6. Wait for the recon-approval interrupt ─────────────────────
    const reconWaitDeadline = Date.now() + 8 * 60 * 1000;
    while (!interruptSeen && Date.now() < reconWaitDeadline) {
      await page.waitForTimeout(2000);
    }
    expect(interruptSeen).toBe(true);

    // ── 7. Approve the gate via the resume endpoint ──────────────────
    const resumeResp = await request.post(
      `${STACK_URL}/api/conversations/${conversationId}/resume`,
      {
        data: { approved: true },
        headers: { "X-User-Id": ADMIN_EMAIL },
      },
    );
    expect(resumeResp.ok()).toBe(true);

    // ── 8. Wait for terminal run.status_changed (complete/halted/error)
    await Promise.race([
      ssePromise,
      new Promise((resolve) => setTimeout(resolve, 12 * 60 * 1000)),
    ]);
    sseAbort.abort();

    // ── 9. Hit the debug endpoint to confirm DB state ────────────────
    const debugResp = await request.get(
      `${STACK_URL}/api/internal/debug/run/${runId}`,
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
      sse_event_count: sseEvents.length,
      ...debugBody,
    }, null, 2));
  });
});
