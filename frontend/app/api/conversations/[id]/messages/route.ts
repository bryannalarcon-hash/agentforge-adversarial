import { NextResponse } from "next/server";
import { platformFetch } from "@/lib/api";

/**
 * POST /api/conversations/:id/messages
 *
 * Sends a user message to the Supervisor for the given conversation.
 *
 * TODO: backend endpoint shape — once the per-conversation graph runner
 * lands (see slice 8 backend follow-up), this should POST to the platform
 * route that enqueues the user message and (re)triggers the supervisor.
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
    const res = await platformFetch(`/api/conversations/${id}/messages`, {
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
