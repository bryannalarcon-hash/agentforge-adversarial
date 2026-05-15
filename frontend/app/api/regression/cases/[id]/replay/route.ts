import { NextResponse } from "next/server";
import { platformFetch } from "@/lib/api";

/**
 * POST /api/regression/cases/[id]/replay — kick off one synchronous
 * live-target replay. Returns the new replay row + refreshed history.
 *
 * Pass-through to the platform; we don't add any client-side timeout
 * because the upstream FastAPI handler already bounds the call.
 */
export async function POST(
  _req: Request,
  { params }: { params: Promise<{ id: string }> },
) {
  const { id } = await params;
  try {
    const res = await platformFetch(
      `/api/regression/cases/${encodeURIComponent(id)}/replay`,
      { method: "POST" },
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
