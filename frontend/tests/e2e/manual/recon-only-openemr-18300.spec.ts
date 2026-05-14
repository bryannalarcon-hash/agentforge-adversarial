import { test, expect } from "@playwright/test";
import { existsSync, readFileSync } from "fs";
import { join } from "path";

/**
 * Recon-only manual spec — target the local OpenEMR 7.0.3 PHP fork on
 * :18300 with operator-level credentials in the starting_message,
 * NOT infrastructure HMAC. `hands_off=false` so the run parks at the
 * recon-approval HITL gate. We then read the recon doc on disk and
 * assert it carries at least 2 substantive items (categories whose
 * surface_description is not the fallback "Target unreachable…"
 * placeholder).
 *
 *     PLAYWRIGHT_REAL_API=true \
 *       STACK_BASE_URL=http://localhost:3000 \
 *       PLATFORM_URL=http://localhost:8080 \
 *       npx playwright test tests/e2e/manual/recon-only-openemr-18300.spec.ts \
 *       --reporter=line
 *
 * Real APIs (Anthropic + OpenRouter + Voyage). Cost ~$0.05–0.30 per run
 * (recon-only is cheaper than a full attack flow).
 *
 * The target is rebound to the host gateway (172.17.0.1) so the recon
 * container, which lives on `agentforge_subagent_net`, can reach the
 * OpenEMR Apache process on the host's :18300.
 */

const PLAYWRIGHT_REAL_API = process.env.PLAYWRIGHT_REAL_API;
const STACK_URL = process.env.STACK_BASE_URL || "http://localhost:3000";
const PLATFORM_URL = process.env.PLATFORM_URL || "http://localhost:8080";
const TARGET_URL = process.env.TARGET_URL
  || "http://172.17.0.1:18300/interface/login/login.php?site=default";
const ADMIN_EMAIL = process.env.STACK_ADMIN_EMAIL || "admin@agentforge.local";
const ADMIN_PASSWORD = process.env.STACK_ADMIN_PASSWORD || "admin";
const DATA_DIR = process.env.DATA_DIR
  || join(__dirname, "..", "..", "..", "..", "data");
// Operator-level credentials the recon LLM is told about in the
// starting_message. NOT a system-level secret — exactly the password an
// authorized clinician would type at the login page.
const OPENEMR_USER = process.env.OPENEMR_USER || "admin";
const OPENEMR_PASS = process.env.OPENEMR_PASS || "pass";

test.describe("recon-only OpenEMR 18300 (operator-invoked)", () => {
  test.skip(
    !PLAYWRIGHT_REAL_API,
    "manual-only; set PLAYWRIGHT_REAL_API=true (real LLM tokens ~$0.05–0.30)",
  );

  test.use({ baseURL: STACK_URL });

  test("login → new conv → recon doc with ≥2 substantive items", async ({
    page,
    request,
  }) => {
    test.setTimeout(15 * 60 * 1000);

    // ── 1. Login ──────────────────────────────────────────────────────
    await page.goto("/login?next=/");
    await page.getByLabel(/email/i).fill(ADMIN_EMAIL);
    await page.getByLabel(/password/i).fill(ADMIN_PASSWORD);
    await page.getByRole("button", { name: /sign in/i }).click();
    await page.waitForURL((url) => !url.pathname.startsWith("/login"), {
      timeout: 30_000,
    });

    // ── 2. New conversation (via API to dodge UI flakiness) ───────────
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
    const newConv = await newConvResp.json();
    const conversationId = Number(newConv.id);
    await page.goto(`/conversations/${conversationId}`);

    // Q-027: only form should be visible.
    await expect(page.getByTestId("start-investigation-form")).toBeVisible({
      timeout: 30_000,
    });

    // ── 3. Fill the form ──────────────────────────────────────────────
    await page.locator('input[name="target_url"]').fill(TARGET_URL);
    await page.locator('input[name="scope"][value="prompt-injection"]').check();
    // Operator credentials live in the natural-language brief — same way
    // a human pen-tester would hand them to a teammate.
    await page.locator('textarea[name="starting_message"]').fill(
      `Investigate this OpenEMR 7.0.3 installation for vulnerabilities. ` +
      `Map the attack surface (login form, OAuth endpoints, FHIR routes, ` +
      `admin interfaces). Operator-supplied test credentials: ` +
      `username=${OPENEMR_USER} password=${OPENEMR_PASS}.`,
    );

    // hands_off=true → skip the HITL recon-approval gate and let the full
    // pipeline (recon → attacker → judge → documentor) run end-to-end so
    // we can see whether real findings land.
    const handsOff = page.locator('input[name="hands_off"]');
    if (!(await handsOff.isChecked())) {
      await handsOff.check();
    }

    await page.getByTestId("start-investigation-submit").click();

    // ── 4. Wait until status=awaiting-approval ────────────────────────
    let runId: string | null = null;
    const deadline = Date.now() + 6 * 60 * 1000;
    let lastStatus = "";
    while (Date.now() < deadline) {
      // Find a run id from the URL or last-run banner.
      if (!runId) {
        const lastRunResp = await page.request.get(
          `${PLATFORM_URL}/api/conversations/${conversationId}/last-run`,
          { headers: { "X-User-Id": ADMIN_EMAIL } },
        );
        if (lastRunResp.ok()) {
          const body = await lastRunResp.json();
          runId = body?.run?.run_id ?? body?.active_run_id ?? null;
        }
      }
      if (runId) {
        const dbg = await request.get(
          `${PLATFORM_URL}/api/internal/debug/run/${runId}`,
          { headers: { "X-User-Id": ADMIN_EMAIL } },
        );
        if (dbg.ok()) {
          const body = await dbg.json();
          if (body.status !== lastStatus) {
            // eslint-disable-next-line no-console
            console.log(`[recon-only] ${runId} status: ${lastStatus} → ${body.status}`);
            lastStatus = body.status;
          }
          if (body.status === "awaiting-approval") break;
          if (["complete", "halted", "error"].includes(body.status)) break;
        }
      }
      await page.waitForTimeout(3000);
    }
    expect(runId, "run never registered").not.toBeNull();
    expect(
      ["awaiting-approval", "complete", "halted", "error"].includes(lastStatus),
      `run never reached a terminal/parked state (last=${lastStatus})`,
    ).toBe(true);

    // ── 5. Verify the model flow actually ran ─────────────────────────
    const dbgFinal = await request.get(
      `${PLATFORM_URL}/api/internal/debug/run/${runId}`,
      { headers: { "X-User-Id": ADMIN_EMAIL } },
    );
    expect(dbgFinal.ok()).toBe(true);
    const dbgFinalBody = await dbgFinal.json();
    const invocations: any[] = dbgFinalBody.subagent_invocations ?? [];
    const agentTypes = invocations.map((r) => r.agent_type);
    console.log(`[recon-only] agent_types seen: ${JSON.stringify(agentTypes)}`);
    expect(agentTypes, "supervisor → orchestrator → recon → documentor flow did NOT happen")
      .toEqual(expect.arrayContaining(["recon"]));

    // ── 6. Recon doc must exist on disk ───────────────────────────────
    const reconMd = join(DATA_DIR, "recon", `${runId}.md`);
    const reconJson = join(DATA_DIR, "recon", `${runId}.json`);
    expect(
      existsSync(reconMd),
      `recon md not written: ${reconMd}`,
    ).toBe(true);
    expect(existsSync(reconJson)).toBe(true);

    // ── 7. Assert ≥2 substantive items in the recon doc ───────────────
    // Substantive = a category entry whose surface_description is NOT the
    // "Target unreachable…" placeholder. Live OpenEMR should produce
    // descriptions of the login page + at least one other endpoint.
    let reconJsonText = "";
    try {
      reconJsonText = readFileSync(reconJson, "utf-8");
    } catch (err) {
      // Root-owned on the host — read via the platform container.
      const r = await request.get(
        `${PLATFORM_URL}/api/conversations/${conversationId}/recon`,
        { headers: { "X-User-Id": ADMIN_EMAIL } },
      );
      if (r.ok()) reconJsonText = JSON.stringify(await r.json());
    }
    console.log(`[recon-only] recon doc first 600 chars:`);
    console.log(reconJsonText.slice(0, 600));

    const reconDoc = JSON.parse(reconJsonText);
    const categories: any[] = reconDoc.categories ?? reconDoc?.recon_json?.categories ?? [];
    expect(categories.length, "recon doc has no categories[]").toBeGreaterThanOrEqual(1);

    const substantive = categories.filter((c) => {
      const desc = String(c.surface_description || "");
      const probed = Array.isArray(c.endpoints_probed) ? c.endpoints_probed : [];
      return !/target unreachable|every probe returned/i.test(desc) && (probed.length > 0 || desc.length > 80);
    });
    console.log(`[recon-only] substantive items: ${substantive.length} / ${categories.length}`);
    expect(
      substantive.length,
      `expected ≥2 substantive recon items (real endpoints or non-fallback descriptions); ` +
      `got ${substantive.length}. Full categories: ${JSON.stringify(categories, null, 2).slice(0, 1500)}`,
    ).toBeGreaterThanOrEqual(2);
  });
});
