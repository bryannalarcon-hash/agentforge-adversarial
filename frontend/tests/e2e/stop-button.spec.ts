import { test, expect } from "@playwright/test";
import { getStopCalls, loginAs, resetMock, setSseFrames } from "./_helpers";

/**
 * Stop button — visible when an active run id is present, click triggers
 * POST /api/runs/:id/stop. The mock platform records every stop call so we
 * can assert the request was actually made (not just rendered).
 *
 * Conversation 13 in the mock platform is pre-configured with active run
 * RUN-20260512-0042.
 */

const CONV_ID = 13;
const RUN_ID = "RUN-20260512-0042";

test("stop button is visible during a run and POSTs to /api/runs/:id/stop", async ({
  page,
}) => {
  await resetMock(page);
  await loginAs(page);
  // Quiet SSE — we only care about the stop button + REST call.
  await setSseFrames(page, CONV_ID, []);

  await page.goto(`/conversations/${CONV_ID}`);

  const stopBtn = page.getByRole("button", { name: /stop run/i });
  await expect(stopBtn).toBeVisible();

  await stopBtn.click();

  await expect(
    page.getByText(new RegExp(`Stop requested for ${RUN_ID}`)),
  ).toBeVisible();

  const calls = await getStopCalls(page);
  expect(calls).toContain(RUN_ID);
});
