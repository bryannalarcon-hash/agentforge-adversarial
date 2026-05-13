import { NextResponse } from "next/server";
import { platformFetch } from "@/lib/api";
import { readSession } from "@/lib/auth";

/**
 * GET /api/admin/db/tables
 *
 * Admin-only proxy. Returns the platform's table list — the front-end
 * /db page renders these in the sidebar.
 */
export async function GET() {
  const session = await readSession();
  if (!session || session.role !== "admin") {
    return NextResponse.json({ error: "forbidden" }, { status: 403 });
  }
  try {
    const res = await platformFetch("/api/admin/db/tables");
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
