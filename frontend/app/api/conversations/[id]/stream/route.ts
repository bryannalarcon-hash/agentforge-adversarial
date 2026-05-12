import { NextResponse } from "next/server";
import { readSession } from "@/lib/auth";

/**
 * SSE proxy: GET /api/conversations/:id/stream
 *
 * Re-streams the upstream platform SSE so the auth cookie (and X-User-Id
 * header derived from it) stays at the Next layer — we cannot redirect
 * the browser's EventSource cross-origin.
 *
 * Implementation: open a fetch() with `cache: "no-store"`, then pipe the
 * upstream body straight back via Response(ReadableStream).
 */

export const dynamic = "force-dynamic";
// SSE needs to stay open; the Node.js runtime is required because the
// edge runtime has stricter streaming-duration limits.
export const runtime = "nodejs";

export async function GET(
  _req: Request,
  ctx: { params: Promise<{ id: string }> },
) {
  const { id } = await ctx.params;
  const session = await readSession();
  if (!session) {
    return NextResponse.json({ error: "unauthenticated" }, { status: 401 });
  }
  const platform = process.env.PLATFORM_URL;
  if (!platform) {
    return NextResponse.json(
      { error: "PLATFORM_URL not configured" },
      { status: 500 },
    );
  }

  const upstreamUrl = `${platform.replace(/\/+$/, "")}/api/conversations/${encodeURIComponent(id)}/stream`;
  const upstream = await fetch(upstreamUrl, {
    method: "GET",
    headers: {
      Accept: "text/event-stream",
      "X-User-Id": session.userId,
    },
    cache: "no-store",
    // @ts-expect-error — duplex required by undici when streaming.
    duplex: "half",
  });

  if (!upstream.ok || !upstream.body) {
    const text = await upstream.text().catch(() => "");
    return NextResponse.json(
      { error: `upstream ${upstream.status}`, detail: text },
      { status: upstream.status || 502 },
    );
  }

  return new Response(upstream.body, {
    status: 200,
    headers: {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    },
  });
}
