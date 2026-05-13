import { NextResponse } from "next/server";
import { platformFetch } from "@/lib/api";
import { readSession } from "@/lib/auth";

/**
 * GET /api/admin/db/{table}?limit=50&offset=0
 *
 * Admin-only proxy. The platform validates `table` against its visible-
 * tables allowlist, so we don't need to re-check it here — but we DO
 * forward the limit/offset query params verbatim.
 */
export async function GET(
  req: Request,
  ctx: { params: Promise<{ table: string }> },
) {
  const session = await readSession();
  if (!session || session.role !== "admin") {
    return NextResponse.json({ error: "forbidden" }, { status: 403 });
  }
  const { table } = await ctx.params;
  const url = new URL(req.url);
  const search = new URLSearchParams();
  const limit = url.searchParams.get("limit");
  const offset = url.searchParams.get("offset");
  if (limit) search.set("limit", limit);
  if (offset) search.set("offset", offset);
  const qs = search.toString();
  const path = `/api/admin/db/${encodeURIComponent(table)}${qs ? `?${qs}` : ""}`;
  try {
    const res = await platformFetch(path);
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
