import { NextResponse } from "next/server";
import { platformFetch } from "@/lib/api";
import { readSession } from "@/lib/auth";

/**
 * GET /api/targets
 *
 * Proxy to the platform's `/api/targets` endpoint. Returns the list of
 * ACTIVE target_versions so the start-investigation form can populate
 * its dropdown. Auth-gated — any logged-in user.
 */
export async function GET() {
  const session = await readSession();
  if (!session) {
    return NextResponse.json({ error: "unauthenticated" }, { status: 401 });
  }
  try {
    const res = await platformFetch("/api/targets");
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
