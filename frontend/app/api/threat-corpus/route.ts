import { NextResponse } from "next/server";
import { platformFetch } from "@/lib/api";
import { readSession } from "@/lib/auth";

/**
 * GET /api/threat-corpus?query=...&category=...
 *
 * Admin-only — surface the threat-corpus chunk store + index meta.
 * Maps to the platform's `/api/internal/threat-rag` (slice 10 returns
 * real chunks; until then this returns the stub `[]`).
 */
export async function GET(req: Request) {
  const session = await readSession();
  if (!session || session.role !== "admin") {
    return NextResponse.json({ error: "forbidden" }, { status: 403 });
  }
  const url = new URL(req.url);
  const search = new URLSearchParams();
  const q = url.searchParams.get("query");
  if (q) search.set("query", q);
  const cat = url.searchParams.get("category");
  if (cat) search.set("category", cat);
  const topK = url.searchParams.get("top_k") ?? "10";
  search.set("top_k", topK);

  try {
    const res = await platformFetch(`/api/internal/threat-rag?${search.toString()}`);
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
