import { NextResponse } from "next/server";
import { platformFetch } from "@/lib/api";

/**
 * POST /api/conversations/:id/resume
 *
 * Forwards the approval/resume payload to the platform. Mirrors the
 * `ResumePayload` model in `agentforge/rpc/server.py`.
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
    const res = await platformFetch(`/api/conversations/${id}/resume`, {
      method: "POST",
      body,
    });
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
