/**
 * Shared helpers for slice 8 e2e tests.
 *
 * The mock platform (tests/e2e/_mock-platform.cjs) is started by Playwright
 * globalSetup; the Next dev server's PLATFORM_URL points at it. Tests use
 * the platform's `/__test__/...` control endpoints to seed state, then drive
 * the UI normally.
 *
 * loginAs: hits /api/auth/login with the static stub creds and returns
 *   when the cookie is set, so subsequent navigations are authenticated.
 *
 * sseFrames: format an array of SSE event payloads as the wire format that
 *   the proxy will hand to the EventSource. Used here to register frames
 *   on the mock platform via /__test__/sse.
 */

import type { Page } from "@playwright/test";

const MOCK_PLATFORM = process.env.MOCK_PLATFORM_URL || "http://127.0.0.1:9090";

export interface SseFrame {
  event: string;
  data: Record<string, unknown>;
}

export async function loginAs(
  page: Page,
  email = "admin@example.com",
  password = "admin",
) {
  // First-compile of /api/auth/login by `next dev` can take a while; bump
  // the per-request timeout well beyond the default actionTimeout.
  const ctx = page.context();
  const res = await ctx.request.post("/api/auth/login", {
    data: { email, password },
    timeout: 60_000,
  });
  if (!res.ok()) {
    throw new Error(`login stub failed: ${res.status()} ${await res.text()}`);
  }
}

/** Replace top-level mock state. See _mock-platform.cjs for keys. */
export async function setMockState(page: Page, patch: Record<string, unknown>) {
  const ctx = page.context();
  const res = await ctx.request.post(`${MOCK_PLATFORM}/__test__/state`, {
    data: patch,
    timeout: 5_000,
  });
  if (!res.ok()) {
    throw new Error(`mock state patch failed: ${res.status()}`);
  }
}

export async function resetMock(page: Page) {
  const ctx = page.context();
  await ctx.request.post(`${MOCK_PLATFORM}/__test__/reset`, {
    timeout: 5_000,
  });
}

export async function setSseFrames(
  page: Page,
  conversationId: number | string,
  frames: SseFrame[],
) {
  const ctx = page.context();
  await ctx.request.post(`${MOCK_PLATFORM}/__test__/sse`, {
    data: { conversationId, frames },
    timeout: 5_000,
  });
}

export async function getStopCalls(page: Page): Promise<string[]> {
  const ctx = page.context();
  const res = await ctx.request.get(`${MOCK_PLATFORM}/__test__/stop-calls`, {
    timeout: 5_000,
  });
  return (await res.json()) as string[];
}
