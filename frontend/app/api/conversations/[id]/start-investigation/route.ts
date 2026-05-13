import { NextResponse } from "next/server";
import { platformFetch } from "@/lib/api";

/**
 * POST /api/conversations/:id/start-investigation
 *
 * Proxy to the platform's start-investigation endpoint. Body:
 *   { target_url: string, scope: string[], hands_off: boolean }
 * Backend returns 202 `{ run_id, status: 'started' }` on success, 4xx
 * with `{ detail: <code> }` on validation failure.
 */
export async function POST(
  req: Request,
  ctx: { params: Promise<{ id: string }> },
) {
  const { id } = await ctx.params;
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "invalid JSON" }, { status: 400 });
  }
  try {
    const res = await platformFetch(
      `/api/conversations/${id}/start-investigation`,
      { method: "POST", body },
    );
    return new NextResponse(await res.text(), {
      status: res.status,
      headers: { "Content-Type": "application/json" },
    });
  } catch (err) {
    return NextResponse.json(
      { error: (err as Error).message },
      { status: 502 },
    );
  }
}
