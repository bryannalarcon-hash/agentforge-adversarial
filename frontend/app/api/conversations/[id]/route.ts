/**
 * Q-022: DELETE /api/conversations/:id  → soft-archive the conversation.
 *
 * Proxies to the platform's DELETE handler (which stamps archived_at).
 * The platform's audit-trail rows (runs, findings, ledger) survive.
 */
import { NextResponse } from "next/server";
import { platformFetch } from "@/lib/api";

export async function DELETE(
  _request: Request,
  context: { params: Promise<{ id: string }> },
) {
  const { id } = await context.params;
  try {
    const res = await platformFetch(`/api/conversations/${id}`, {
      method: "DELETE",
    });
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
