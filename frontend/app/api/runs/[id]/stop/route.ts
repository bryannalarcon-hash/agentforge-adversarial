import { NextResponse } from "next/server";
import { platformFetch } from "@/lib/api";

/**
 * POST /api/runs/:id/stop
 *
 * Forwards to platform `/api/runs/:id/stop` (see server.py `stop_run`).
 */
export async function POST(
  _req: Request,
  ctx: { params: Promise<{ id: string }> },
) {
  const { id } = await ctx.params;
  try {
    const res = await platformFetch(`/api/runs/${encodeURIComponent(id)}/stop`, {
      method: "POST",
      body: {},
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
