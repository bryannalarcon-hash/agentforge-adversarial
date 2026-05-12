import { NextResponse } from "next/server";
import { clearSessionCookie } from "@/lib/auth";

export async function POST(req: Request) {
  await clearSessionCookie();
  // Redirect back to login as a 303 so the form post lands on a GET.
  return NextResponse.redirect(new URL("/login", req.url), 303);
}
