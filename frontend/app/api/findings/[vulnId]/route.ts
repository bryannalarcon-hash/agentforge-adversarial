import { NextResponse } from "next/server";
import { platformDelete, platformFetch } from "@/lib/api";

export async function GET(
  _req: Request,
  ctx: { params: Promise<{ vulnId: string }> },
) {
  const { vulnId } = await ctx.params;
  try {
    const res = await platformFetch(
      `/api/findings/${encodeURIComponent(vulnId)}`,
    );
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

export async function DELETE(
  _req: Request,
  ctx: { params: Promise<{ vulnId: string }> },
) {
  const { vulnId } = await ctx.params;
  try {
    const res = await platformDelete(
      `/api/findings/${encodeURIComponent(vulnId)}`,
    );
    // Backend returns 204 with no body on success — preserve that.
    if (res.status === 204) {
      return new NextResponse(null, { status: 204 });
    }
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
