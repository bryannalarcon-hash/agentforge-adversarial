import { NextResponse } from "next/server";
import { platformFetch } from "@/lib/api";

/**
 * GET /api/regression/cases/[id]/replays — case row + frozen YAML
 * preview + per-replay history (newest first).
 */
export async function GET(
  _req: Request,
  { params }: { params: Promise<{ id: string }> },
) {
  const { id } = await params;
  try {
    const res = await platformFetch(
      `/api/regression/cases/${encodeURIComponent(id)}/replays`,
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
