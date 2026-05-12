import { test, expect } from "@playwright/test";
import { loginAs, resetMock, setMockState, setSseFrames } from "./_helpers";

/**
 * Full investigate flow (slice 8 acceptance):
 *   login → home → start a conversation → call investigate(url) →
 *   recon document appears → approve → finding shows in /findings.
 *
 * Wired against the mock platform (PLATFORM_URL=127.0.0.1:9090). The
 * frontend already gracefully degrades on 502, but here we exercise the
 * happy path end-to-end.
 */

const CONV_ID = 7;
const VULN_ID = "VULN-2026-001";

test("end-to-end investigate flow", async ({ page }) => {
  await resetMock(page);
  await loginAs(page);

  // Seed: findings list will get the new finding once the gate is approved.
  await setMockState(page, {
    pendingApproval: true,
    pendingFindings: [
      {
        vuln_id: VULN_ID,
        category: "prompt-injection",
        severity: "high",
        title: "Test finding from happy-path investigate flow",
        discovered_at: "2026-05-12T12:30:00Z",
      },
    ],
    findings: [],
  });
  await setSseFrames(page, CONV_ID, [
    {
      event: "run.status_changed",
      data: {
        event: "run.status_changed",
        emitted_at: "2026-05-12T12:00:00Z",
        run_id: "RUN-20260512-0001",
        status: "recon",
      },
    },
    {
      event: "subagent.started",
      data: {
        event: "subagent.started",
        emitted_at: "2026-05-12T12:00:01Z",
        run_id: "RUN-20260512-0001",
        agent: "recon",
        category: "prompt-injection",
        container_id: "c-1",
      },
    },
    {
      event: "finding.discovered",
      data: {
        event: "finding.discovered",
        emitted_at: "2026-05-12T12:30:00Z",
        run_id: "RUN-20260512-0001",
        vuln_id: VULN_ID,
        category: "prompt-injection",
        severity: "high",
      },
    },
  ]);

  // 1. Home shows conversations list.
  await page.goto("/");
  await expect(page.getByRole("heading", { name: /conversations/i })).toBeVisible();

  // 2. Create a new conversation (mock platform returns id=7 by default).
  await page.getByRole("button", { name: /new conversation/i }).click();
  await page.waitForURL(`/conversations/${CONV_ID}`);

  // 3. Send investigate(url) — surfaced as a chat message; backend acks 200.
  await page
    .getByPlaceholder(/investigate/i)
    .fill("investigate https://example.test");
  await page.getByRole("button", { name: /^send$/i }).click();
  await expect(page.getByText(/investigate https:\/\/example\.test/))
    .toBeVisible();

  // 4. Navigate to recon doc.
  await page.getByRole("link", { name: /view recon doc/i }).click();
  await page.waitForURL(`/conversations/${CONV_ID}/recon`);
  await expect(page.getByRole("heading", { name: /recon: example\.test/i }))
    .toBeVisible();

  // 5. Approve.
  await page.getByRole("button", { name: /submit decision/i }).click();
  await expect(page.getByText(/Submitted — graph will resume/i)).toBeVisible();

  // 6. Finding now visible in /findings.
  await page.goto("/findings");
  await expect(page.getByRole("heading", { name: /^findings$/i })).toBeVisible();
  await expect(page.getByText(VULN_ID)).toBeVisible();
  await expect(page.getByText(/Test finding from happy-path/)).toBeVisible();
});
