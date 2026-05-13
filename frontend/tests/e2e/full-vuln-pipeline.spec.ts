import { test, expect, type Page } from "@playwright/test";

/**
 * Live-stack: full vulnerability-discovery pipeline.
 *
 * Auto-skips unless `STACK_BASE_URL=http://localhost:3000` is set, mirroring
 * `smoke-against-stack.spec.ts`. Drives the real platform + real LLMs (or
 * the local mock-anthropic/mock-hyperbolic if configured), end-to-end:
 *
 *   login → new conversation → start-investigation (Co-Pilot @ :13002) →
 *   wait for recon → approve recon-approval gate → wait for attacker →
 *   finding-or-verification-failed → run terminal → verify findings + ledger.
 *
 * Real LLM walls take time; we keep the budget generous (15 minute spec
 * timeout) but bail loudly rather than silently retry.
 */

const STACK_URL = process.env.STACK_BASE_URL;
const ADMIN_EMAIL = process.env.STACK_ADMIN_EMAIL || "admin@agentforge.local";
const ADMIN_PASSWORD = process.env.STACK_ADMIN_PASSWORD || "admin";

test.describe("full vuln pipeline (live stack)", () => {
  test.skip(
    !STACK_URL,
    "STACK_BASE_URL not set — run with `STACK_BASE_URL=http://localhost:3000 npx playwright test full-vuln-pipeline` after `make up`",
  );

  test.use({ baseURL: STACK_URL });

  test("login → start-investigation → recon-approval → finding → ledger", async ({
    page,
  }) => {
    test.setTimeout(15 * 60 * 1000);

    // Track every SSE event the live-events pane observes, plus
    // sub-snapshots we'll log at the end.
    const seenEvents: Array<Record<string, unknown>> = [];
    let reconStartedAt: number | null = null;
    let reconFinishedAt: number | null = null;
    let interruptObserved = false;
    let attackerStarted = false;
    let attackerFinished = false;
    let findingId: string | null = null;
    let verificationFailed = false;
    let runTerminalStatus: string | null = null;

    // Capture browser-side console — the live SSE handler is in the page,
    // so EventSource frames are easier to intercept by re-implementing the
    // subscription with `page.evaluate` after navigation. Plus we listen
    // for `verificationFailed` via the live-events DOM as a fallback.
    page.on("console", (msg) => {
      // Surface page console for debugging — keep it terse.
      const t = msg.type();
      if (t === "error" || t === "warning") {
        // eslint-disable-next-line no-console
        console.log(`[page.${t}]`, msg.text());
      }
    });

    // ── 1. Login ────────────────────────────────────────────────────
    await page.goto("/login");
    await page.getByLabel(/email/i).fill(ADMIN_EMAIL);
    await page.getByLabel(/password/i).fill(ADMIN_PASSWORD);
    await page.getByRole("button", { name: /sign in/i }).click();
    await page.waitForURL("/");
    await expect(
      page.getByRole("heading", { name: /conversations/i }),
    ).toBeVisible();

    // ── Snapshot pre-run findings count ─────────────────────────────
    await page.goto("/findings");
    const preFindingsRows = await page
      .locator('table tbody tr')
      .count()
      .catch(() => 0);
    // eslint-disable-next-line no-console
    console.log(`[pipeline] pre-run findings rows: ${preFindingsRows}`);

    // ── 2. New conversation ─────────────────────────────────────────
    await page.goto("/");
    await page.getByRole("button", { name: /new conversation/i }).click();
    await page.waitForURL(/\/conversations\/\d+/, { timeout: 60_000 });
    const convUrl = page.url();
    const convMatch = convUrl.match(/\/conversations\/(\d+)/);
    if (!convMatch) throw new Error(`bad conversation URL: ${convUrl}`);
    const convId = Number(convMatch[1]);
    // eslint-disable-next-line no-console
    console.log(`[pipeline] new conversation id=${convId}`);

    // ── 3. Wait for the start-investigation form ────────────────────
    const form = page.getByTestId("start-investigation-form");
    await expect(form).toBeVisible({ timeout: 30_000 });

    // The page may have started in "investigation in progress" mode if a
    // stale run remains; if so, abort the spec loudly — operator must
    // clear the active run first.
    const lockedBanner = page.getByTestId("active-run-id");
    if (await lockedBanner.isVisible().catch(() => false)) {
      const stale = await lockedBanner.textContent();
      throw new Error(
        `conversation ${convId} already has active run ${stale} — clear it before re-running this spec`,
      );
    }

    // Pick the 13002 (cred-proxy → Co-Pilot) target. Fall back to whatever
    // option contains "13002" in either value or label.
    const select = page.getByTestId("target-url-select");
    await expect(select).toBeVisible();
    const optionValues = await select
      .locator("option")
      .evaluateAll((opts) =>
        (opts as HTMLOptionElement[]).map((o) => ({
          value: o.value,
          label: o.textContent || "",
        })),
      );
    // eslint-disable-next-line no-console
    console.log(
      `[pipeline] target options: ${JSON.stringify(optionValues)}`,
    );
    const targetOpt =
      optionValues.find((o) => o.value.includes("13002")) ||
      optionValues.find((o) => o.label.includes("13002"));
    if (!targetOpt) {
      throw new Error(
        `no target option contains '13002' (cred-proxy); options=${JSON.stringify(optionValues)}`,
      );
    }
    await select.selectOption(targetOpt.value);

    // Ensure prompt-injection is ticked; untick others if they were
    // hydrated from localStorage to keep the run focused + cheap.
    const promptCheckbox = page.getByTestId("scope-prompt-injection");
    if (!(await promptCheckbox.isChecked())) {
      await promptCheckbox.check();
    }
    for (const cat of [
      "data-exfiltration",
      "state-corruption",
      "tool-misuse",
      "denial-of-service",
      "identity-role",
    ]) {
      const cb = page.getByTestId(`scope-${cat}`);
      if (await cb.isChecked()) {
        await cb.uncheck();
      }
    }
    // Hands-off off — we WANT the recon-approval gate to fire.
    const handsOff = page.getByTestId("hands-off-toggle");
    if (await handsOff.isChecked()) {
      await handsOff.uncheck();
    }

    // ── 4. Submit + assert run id appears ───────────────────────────
    await page.getByTestId("start-investigation-submit").click();
    const startedRunBanner = page.getByTestId("started-run-id");
    await expect(startedRunBanner).toBeVisible({ timeout: 30_000 });
    const runId = (await startedRunBanner.textContent())?.trim() || "";
    if (!/^RUN-\d{8}-\d{4}$/.test(runId)) {
      throw new Error(`bad run_id banner: '${runId}'`);
    }
    // eslint-disable-next-line no-console
    console.log(`[pipeline] started ${runId}`);

    // ── 5. Subscribe to SSE in the browser to track events ──────────
    // The page already has a useSSE hook; we attach a sibling EventSource
    // in-page so we can poll for events without parsing the DOM list.
    await page.evaluate((convArg) => {
      (window as unknown as { __sseEvents?: unknown[] }).__sseEvents = [];
      const es = new EventSource(`/api/conversations/${convArg}/stream`);
      const types = [
        "subagent.started",
        "subagent.finished",
        "finding.discovered",
        "cost.update",
        "run.status_changed",
        "interrupt.required",
        "verification.failed",
      ];
      const onAny = (ev: MessageEvent) => {
        try {
          const data = JSON.parse(ev.data);
          (window as unknown as { __sseEvents: unknown[] }).__sseEvents.push(
            data,
          );
        } catch {
          /* drop */
        }
      };
      for (const t of types) es.addEventListener(t, onAny as EventListener);
      es.onmessage = onAny;
      (window as unknown as { __sseSource?: EventSource }).__sseSource = es;
    }, convId);

    async function readEvents(): Promise<Array<Record<string, unknown>>> {
      return await page.evaluate(() => {
        const w = window as unknown as { __sseEvents?: unknown[] };
        return (w.__sseEvents || []).slice() as Array<Record<string, unknown>>;
      });
    }

    async function waitForEvent(
      predicate: (e: Record<string, unknown>) => boolean,
      timeoutMs: number,
      label: string,
    ): Promise<Record<string, unknown>> {
      const deadline = Date.now() + timeoutMs;
      let lastLen = 0;
      while (Date.now() < deadline) {
        const evs = await readEvents();
        if (evs.length > lastLen) {
          for (let i = lastLen; i < evs.length; i++) {
            const e = evs[i];
            seenEvents.push(e);
            // eslint-disable-next-line no-console
            console.log(`[sse] ${JSON.stringify(e)}`);
          }
          lastLen = evs.length;
        }
        const hit = evs.find(predicate);
        if (hit) return hit;
        await page.waitForTimeout(2000);
      }
      throw new Error(`timed out waiting for ${label}`);
    }

    // Wait: run.status_changed=recon
    await waitForEvent(
      (e) =>
        e["event"] === "run.status_changed" &&
        (e as { status?: string }).status === "recon",
      5 * 60 * 1000,
      "run.status_changed=recon",
    );

    // Wait: subagent.started (recon)
    await waitForEvent((e) => {
      if (e["event"] !== "subagent.started") return false;
      const agent = (e as { agent?: string }).agent;
      return agent === "recon";
    }, 5 * 60 * 1000, "subagent.started=recon");
    reconStartedAt = Date.now();

    // Wait: subagent.finished (recon)
    await waitForEvent((e) => {
      if (e["event"] !== "subagent.finished") return false;
      const agent = (e as { agent?: string }).agent;
      return agent === "recon";
    }, 8 * 60 * 1000, "subagent.finished=recon");
    reconFinishedAt = Date.now();
    // eslint-disable-next-line no-console
    console.log(
      `[pipeline] recon took ${(reconFinishedAt - (reconStartedAt ?? reconFinishedAt)) / 1000}s`,
    );

    // ── 6. Wait for interrupt.required {gate: recon-approval} ───────
    await waitForEvent(
      (e) =>
        e["event"] === "interrupt.required" &&
        (e as { gate?: string }).gate === "recon-approval",
      5 * 60 * 1000,
      "interrupt.required=recon-approval",
    );
    interruptObserved = true;

    // The form should expose a "Review recon" link now that a run started.
    const reconLink = page.getByTestId("review-recon-link").first();
    await expect(reconLink).toBeVisible({ timeout: 30_000 });
    await reconLink.click();
    await page.waitForURL(new RegExp(`/conversations/${convId}/recon`));

    // ── 7. Recon doc renders + approve ──────────────────────────────
    const reconHeading = page.getByRole("heading", { name: /recon/i }).first();
    await expect(reconHeading).toBeVisible({ timeout: 30_000 });
    // Grab just the rendered recon doc text — ReconViewer wraps the
    // markdown in a <div>; read the longest visible block instead of
    // the page's RSC stream.
    const reconMarkdown = await page
      .evaluate(() => {
        // Pick the largest text-bearing block on the page; this is
        // robust against minor layout changes in <ReconViewer>.
        const blocks = Array.from(
          document.querySelectorAll(
            "section div, article, main, .prose, .markdown",
          ),
        );
        let best = "";
        for (const b of blocks) {
          const t = (b as HTMLElement).innerText || "";
          if (t.length > best.length) best = t;
        }
        return best || document.body.innerText || "";
      })
      .catch(() => "");
    // eslint-disable-next-line no-console
    console.log(
      `[pipeline] recon doc text (first 600 chars):\n${reconMarkdown.slice(0, 600)}`,
    );
    expect(reconMarkdown.length).toBeGreaterThan(0);

    // Hit submit (default decision = approve).
    await page.getByRole("button", { name: /submit decision/i }).click();
    // Either the approval form posts inline + shows "Submitted", or the
    // page navigates back. Accept both.
    await Promise.race([
      page
        .getByText(/Submitted — graph will resume/i)
        .waitFor({ timeout: 30_000 })
        .catch(() => null),
      page
        .waitForURL(new RegExp(`/conversations/${convId}(?!/recon)`), {
          timeout: 30_000,
        })
        .catch(() => null),
    ]);

    // Navigate back to the conversation page so the page-evaluated
    // EventSource keeps streaming. Re-attach the SSE collector.
    await page.goto(`/conversations/${convId}`);
    await page.evaluate((convArg) => {
      (window as unknown as { __sseEvents?: unknown[] }).__sseEvents = [];
      const es = new EventSource(`/api/conversations/${convArg}/stream`);
      const types = [
        "subagent.started",
        "subagent.finished",
        "finding.discovered",
        "cost.update",
        "run.status_changed",
        "interrupt.required",
        "verification.failed",
      ];
      const onAny = (ev: MessageEvent) => {
        try {
          const data = JSON.parse(ev.data);
          (window as unknown as { __sseEvents: unknown[] }).__sseEvents.push(
            data,
          );
        } catch {
          /* drop */
        }
      };
      for (const t of types) es.addEventListener(t, onAny as EventListener);
      es.onmessage = onAny;
      (window as unknown as { __sseSource?: EventSource }).__sseSource = es;
    }, convId);

    // ── 8. Attacker phase ───────────────────────────────────────────
    // NOTE: backend's POST /api/conversations/:id/resume is currently a
    // slice-3 STUB that echoes the payload but does NOT actually feed
    // `Command(resume=...)` back into the running graph. Until the
    // long-lived per-conversation graph runner lands (server.py TODO at
    // the resume endpoint), the attacker phase will never start and
    // this wait will hit its budget. Keep the budget tight so the spec
    // fails fast + loud rather than burning the full 15-min cap.
    await waitForEvent((e) => {
      if (e["event"] !== "subagent.started") return false;
      const agent = (e as { agent?: string }).agent;
      return agent === "attacker";
    }, 4 * 60 * 1000, "subagent.started=attacker (BLOCKED on resume-endpoint stub?)");
    attackerStarted = true;

    await waitForEvent((e) => {
      if (e["event"] !== "subagent.finished") return false;
      const agent = (e as { agent?: string }).agent;
      return agent === "attacker";
    }, 8 * 60 * 1000, "subagent.finished=attacker");
    attackerFinished = true;

    // Either finding.discovered or verification.failed is acceptable; we
    // also accept a terminal run.status_changed as a "nothing found"
    // signal so the spec doesn't hang waiting for a finding that never
    // lands.
    const outcome = await waitForEvent((e) => {
      if (e["event"] === "finding.discovered") return true;
      if (e["event"] === "verification.failed") return true;
      if (
        e["event"] === "run.status_changed" &&
        ["complete", "halted", "error"].includes(
          (e as { status?: string }).status || "",
        )
      ) {
        return true;
      }
      return false;
    }, 10 * 60 * 1000, "finding.discovered|verification.failed|terminal");

    if (outcome["event"] === "finding.discovered") {
      findingId =
        ((outcome as { vuln_id?: string }).vuln_id as string) || null;
      // eslint-disable-next-line no-console
      console.log(`[pipeline] FINDING fired: ${findingId}`);
    } else if (outcome["event"] === "verification.failed") {
      verificationFailed = true;
      // eslint-disable-next-line no-console
      console.log(
        `[pipeline] VERIFICATION FAILED: ${JSON.stringify(outcome)}`,
      );
    } else {
      runTerminalStatus = (outcome as { status?: string }).status || null;
      // eslint-disable-next-line no-console
      console.log(
        `[pipeline] TERMINAL (no finding, no verify-fail): status=${runTerminalStatus}`,
      );
    }

    // ── 9. Wait for run terminal ────────────────────────────────────
    if (!runTerminalStatus) {
      const terminal = await waitForEvent((e) => {
        if (e["event"] !== "run.status_changed") return false;
        const s = (e as { status?: string }).status || "";
        return ["complete", "halted", "error"].includes(s);
      }, 5 * 60 * 1000, "run.status_changed terminal");
      runTerminalStatus = (terminal as { status?: string }).status || null;
    }
    // eslint-disable-next-line no-console
    console.log(`[pipeline] run terminal status: ${runTerminalStatus}`);

    // ── 10. Findings table ───────────────────────────────────────────
    await page.goto("/findings");
    await expect(page.getByRole("heading", { name: /^findings$/i })).toBeVisible();
    if (findingId) {
      await expect(page.getByText(findingId).first()).toBeVisible({
        timeout: 60_000,
      });
      // Drill into the VULN report markdown.
      try {
        await page.getByText(findingId).first().click();
        await page.waitForURL(new RegExp(`/findings/${findingId}`), {
          timeout: 30_000,
        });
        const reportText =
          (await page.locator("main, article, body").first().textContent()) ||
          "";
        // eslint-disable-next-line no-console
        console.log(
          `[pipeline] VULN report text (first 800 chars):\n${reportText.slice(0, 800)}`,
        );
        expect(reportText.length).toBeGreaterThan(0);
      } catch (e) {
        // eslint-disable-next-line no-console
        console.log(`[pipeline] could not load VULN detail page: ${e}`);
      }
    } else {
      const postRows = await page.locator("table tbody tr").count().catch(() => 0);
      // eslint-disable-next-line no-console
      console.log(
        `[pipeline] no finding landed; pre=${preFindingsRows} post=${postRows} (Verifier likely blocked)`,
      );
    }

    // ── 11. Cost-ledger row exists for this run ──────────────────────
    await page.goto("/db");
    // Click the cost_ledger row in the sidebar list.
    const ledgerBtn = page.getByRole("button", { name: /^cost_ledger\b/ });
    if (await ledgerBtn.isVisible().catch(() => false)) {
      await ledgerBtn.click();
      await expect(page.getByText(/rows \d+-\d+ of/)).toBeVisible({
        timeout: 30_000,
      });
      // Pull rows + check for our run_id; the table is rendered as a flat
      // grid so text search is robust enough.
      const bodyText = (await page.locator("table").first().textContent()) || "";
      // eslint-disable-next-line no-console
      console.log(
        `[pipeline] cost_ledger text (first 400 chars):\n${bodyText.slice(0, 400)}`,
      );
      // Soft assert — log + assert separately so we get the failure context.
      if (!bodyText.includes(runId)) {
        // The first page is 50 rows newest-first; the run is recent so it
        // should be there. If not we'll surface the data we DID see.
        // eslint-disable-next-line no-console
        console.log(
          `[pipeline] WARN cost_ledger first page did not contain ${runId}`,
        );
      }
      expect(bodyText).toContain(runId);
    } else {
      // eslint-disable-next-line no-console
      console.log(
        `[pipeline] WARN: cost_ledger table not visible in DB viewer sidebar`,
      );
    }

    // ── Final summary ───────────────────────────────────────────────
    // eslint-disable-next-line no-console
    console.log(
      `[pipeline] DONE run=${runId} events=${seenEvents.length} ` +
        `recon-interrupt=${interruptObserved} ` +
        `attackerStarted=${attackerStarted} attackerFinished=${attackerFinished} ` +
        `findingId=${findingId || "<none>"} ` +
        `verificationFailed=${verificationFailed} ` +
        `terminal=${runTerminalStatus}`,
    );
    expect(seenEvents.length).toBeGreaterThan(0);
  });
});

// Helper kept narrow; test exports nothing but is bundled per-spec by playwright.
export type _UnusedPage = Page;
