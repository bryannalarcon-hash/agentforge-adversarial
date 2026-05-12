/**
 * Auth-guard middleware — redirects unauthenticated users to /login.
 *
 * Edge runtime: we cannot import server-only `cookies()` here, so we read
 * the cookie directly off `req.cookies`. We do NOT verify the JWT here
 * (would require WebCrypto + secret) — the route handlers + RSCs do full
 * verification via `readSession()`. This middleware only checks presence.
 */

import { NextResponse, type NextRequest } from "next/server";
import { SESSION_COOKIE_NAME } from "./lib/auth";

export const config = {
  // Match every page route except _next, favicon, and the login routes.
  matcher: [
    "/((?!_next|favicon.ico|api/auth/login|login).*)",
  ],
};

export function middleware(req: NextRequest) {
  const hasSession = !!req.cookies.get(SESSION_COOKIE_NAME)?.value;
  if (hasSession) return NextResponse.next();

  // Allow API routes to return 401 themselves so JSON callers don't get a redirect.
  if (req.nextUrl.pathname.startsWith("/api/")) {
    return new NextResponse(JSON.stringify({ error: "unauthenticated" }), {
      status: 401,
      headers: { "Content-Type": "application/json" },
    });
  }

  const loginUrl = req.nextUrl.clone();
  loginUrl.pathname = "/login";
  loginUrl.searchParams.set("next", req.nextUrl.pathname);
  return NextResponse.redirect(loginUrl);
}
