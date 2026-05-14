/**
 * GET /api/run-reports/:id  → proxy to platform's run-report endpoint.
 */
import { NextResponse } from "next/server";
import { platformFetch } from "@/lib/api";

export async function GET(
  _request: Request,
  context: { params: Promise<{ id: string }> },
) {
  const { id } = await context.params;
  try {
    const res = await platformFetch(`/api/run-reports/${encodeURIComponent(id)}`);
    const text = await res.text();
    return new NextResponse(text, {
      status: res.status,
      headers: { "Content-Type": "application/json" },
    });
  } catch (e) {
    return NextResponse.json({ error: (e as Error).message }, { status: 500 });
  }
}
