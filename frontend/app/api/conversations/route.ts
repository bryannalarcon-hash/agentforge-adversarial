import { NextResponse } from "next/server";
import { platformFetch } from "@/lib/api";

/**
 * GET  /api/conversations  → list
 * POST /api/conversations  → create new conversation
 *
 * TODO: backend endpoint shape — slice 6/8 follow-up may add the
 *       canonical /api/conversations CRUD on the platform; for now we
 *       proxy to whatever the backend exposes.
 */

export async function GET() {
  try {
    const res = await platformFetch("/api/conversations");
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

export async function POST(req: Request) {
  let body: unknown = {};
  try {
    body = await req.json();
  } catch {
    // empty body is fine — backend uses defaults.
  }
  try {
    const res = await platformFetch("/api/conversations", {
      method: "POST",
      body,
    });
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
