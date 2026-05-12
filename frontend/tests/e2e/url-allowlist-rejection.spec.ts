import { test, expect } from "@playwright/test";
import { loginAs, resetMock } from "./_helpers";

/**
 * URL allowlist rejection — investigate(unregistered_url) surfaces the
 * structured error from the backend in the UI.
 *
 * Conversation 11 in the mock platform is pre-configured to reject
 * messages with HTTP 400 + `{ error: "url_not_in_allowlist", … }`.
 */

const CONV_ID = 11;

test("investigate(unregistered_url) surfaces a structured error", async ({
  page,
}) => {
  await resetMock(page);
  await loginAs(page);

  await page.goto(`/conversations/${CONV_ID}`);

  await page
    .getByPlaceholder(/investigate/i)
    .fill("investigate https://evil.example.com");
  await page.getByRole("button", { name: /^send$/i }).click();

  await expect(page.getByText(/send failed: 400/i)).toBeVisible();
  await expect(page.getByText(/url_not_in_allowlist/i)).toBeVisible();
});
