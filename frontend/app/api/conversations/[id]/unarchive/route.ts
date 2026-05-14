/**
 * Q-022 follow-up: POST /api/conversations/:id/unarchive
 * Proxies to the platform's restore endpoint.
 */
import { NextResponse } from "next/server";
import { platformFetch } from "@/lib/api";

export async function POST(
  _request: Request,
  context: { params: Promise<{ id: string }> },
) {
  const { id } = await context.params;
  try {
    const res = await platformFetch(
      `/api/conversations/${id}/unarchive`,
      { method: "POST" },
    );
    if (!res.ok) {
      const text = await res.text().catch(() => "");
      return NextResponse.json(
        { error: text || `platform_${res.status}` },
        { status: res.status },
      );
    }
    return new NextResponse(null, { status: 204 });
  } catch (e) {
    return NextResponse.json(
      { error: (e as Error).message },
      { status: 500 },
    );
  }
}
