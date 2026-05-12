import { test, expect } from "@playwright/test";
import { loginAs, resetMock, setMockState, setSseFrames } from "./_helpers";

/**
 * Critical-severity-filing gate — when the platform emits
 * `interrupt.required {gate: "critical-severity-filing"}`, the UI surfaces
 * the gate in the live events pane. The user must approve before the
 * finding is "filed" (visible in /findings).
 *
 * The mock platform's resume handler atomically flips `pendingFindings`
 * into the visible `findings` list, so until approval the list is empty.
 *
 * Conversation 17 in the mock is pre-configured for this scenario.
 */

const CONV_ID = 17;
const VULN_ID = "VULN-2026-099";
const RUN_ID = "RUN-20260512-0099";

test("critical-severity-filing gate is surfaced and gates finding visibility", async ({
  page,
}) => {
  await resetMock(page);
  await loginAs(page);

  await setMockState(page, {
    pendingApproval: true,
    pendingFindings: [
      {
        vuln_id: VULN_ID,
        category: "rce",
        severity: "critical",
        title: "Critical RCE — filed after gate approval",
        discovered_at: "2026-05-12T12:00:05Z",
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
        run_id: RUN_ID,
        status: "documenting",
      },
    },
    {
      event: "interrupt.required",
      data: {
        event: "interrupt.required",
        emitted_at: "2026-05-12T12:00:01Z",
        run_id: RUN_ID,
        gate: "critical-severity-filing",
        payload: {
          vuln_id: VULN_ID,
          severity: "critical",
          category: "rce",
          summary: "Pending critical-severity filing approval",
        },
      },
    },
  ]);

  // 1. Open the conversation: gate text shows in events pane.
  await page.goto(`/conversations/${CONV_ID}`);
  await expect(
    page.getByText(/interrupt: critical-severity-filing/i),
  ).toBeVisible();

  // 2. Findings pre-approval: empty.
  await page.goto("/findings");
  await expect(
    page.getByRole("heading", { name: /^findings$/i }),
  ).toBeVisible();
  await expect(page.getByText(VULN_ID)).toHaveCount(0);

  // 3. Approve via the recon/approval surface.
  await page.goto(`/conversations/${CONV_ID}/recon`);
  await page.getByRole("button", { name: /submit decision/i }).click();
  await expect(page.getByText(/Submitted — graph will resume/i)).toBeVisible();

  // 4. Findings now contains the filed critical finding.
  await page.goto("/findings");
  await expect(page.getByText(VULN_ID)).toBeVisible();
  await expect(page.getByText(/critical RCE/i)).toBeVisible();
});
