import { NextResponse } from "next/server";
import { platformFetch } from "@/lib/api";

/**
 * GET /api/findings — list all findings.
 *
 * TODO: backend endpoint not yet specified for slice 8 — this proxy
 * assumes `/api/findings`. If the backend names it differently, update
 * this single file.
 */
export async function GET() {
  try {
    const res = await platformFetch("/api/findings");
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
