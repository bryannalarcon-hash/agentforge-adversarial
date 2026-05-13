import { NextResponse } from "next/server";
import { issueSessionCookie } from "@/lib/auth";

interface LoginBody {
  email?: string;
  password?: string;
}

interface BackendLoginResponse {
  token: string;
  expires_at: string;
  user: { id: number | string; email: string; role: "admin" | "member" };
}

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

  const platformUrl = process.env.PLATFORM_URL?.replace(/\/+$/, "");
  if (!platformUrl) {
    return NextResponse.json(
      { error: "platform_url_unset" },
      { status: 500 },
    );
  }

  const upstream = await fetch(`${platformUrl}/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
    cache: "no-store",
  });

  if (upstream.status === 401) {
    return NextResponse.json({ error: "invalid credentials" }, { status: 401 });
  }
  if (!upstream.ok) {
    return NextResponse.json(
      { error: "platform_login_failed", upstream_status: upstream.status },
      { status: 502 },
    );
  }

  const data = (await upstream.json()) as BackendLoginResponse;

  await issueSessionCookie({
    userId: String(data.user.id),
    email: data.user.email,
    role: data.user.role,
  });

  return NextResponse.json({ ok: true, role: data.user.role });
}
