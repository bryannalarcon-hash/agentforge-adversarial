import { NextResponse } from "next/server";
import { platformFetch } from "@/lib/api";

/**
 * GET /api/regression — list regression cases + last verdict per case.
 * Backend route TBD; proxy as-is.
 */
export async function GET() {
  try {
    const res = await platformFetch("/api/regression");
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
