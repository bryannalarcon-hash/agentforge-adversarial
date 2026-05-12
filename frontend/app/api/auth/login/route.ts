import { NextResponse } from "next/server";
import { issueSessionCookie } from "@/lib/auth";

/**
 * POST /api/auth/login
 *
 * TODO: replace with real backend `/api/auth/login` call once the backend
 * exposes one (planned: slice 6 or 9 — see PRD §12). Until then we issue
 * a session cookie locally after a stubbed credential check so the e2e
 * flow can be exercised end-to-end.
 */

interface LoginBody {
  email?: string;
  password?: string;
}

const STUB_USERS: Record<
  string,
  { password: string; userId: string; role: "admin" | "member" }
> = {
  // TODO: replace with real backend auth call.
  "admin@example.com": { password: "admin", userId: "user-admin", role: "admin" },
  "member@example.com": { password: "member", userId: "user-member", role: "member" },
};

export async function POST(req: Request) {
  let body: LoginBody;
  try {
    body = (await req.json()) as LoginBody;
  } catch {
    return NextResponse.json({ error: "invalid JSON" }, { status: 400 });
  }
  const email = body.email?.trim().toLowerCase();
  const password = body.password ?? "";
  if (!email || !password) {
    return NextResponse.json(
      { error: "email and password required" },
      { status: 400 },
    );
  }

  // TODO: backend /api/auth/login slice 9 or 6 — proxy via platformFetch
  // and trust the backend's user record + role assignment.
  const user = STUB_USERS[email];
  if (!user || user.password !== password) {
    return NextResponse.json({ error: "invalid credentials" }, { status: 401 });
  }

  await issueSessionCookie({
    userId: user.userId,
    email,
    role: user.role,
  });

  return NextResponse.json({ ok: true, role: user.role });
}
