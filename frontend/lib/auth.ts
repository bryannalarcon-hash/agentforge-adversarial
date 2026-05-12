/**
 * Cookie session helpers — read/write a signed JWT cookie.
 *
 * Backed by `jose` (HS256). Real backend auth handshake lives in a future
 * slice; for now we issue + verify the cookie at the Next.js layer.
 *
 * TODO: replace with real backend `/api/auth/login` once slice 6/9 lands.
 */

import { cookies } from "next/headers";
import { SignJWT, jwtVerify } from "jose";

const COOKIE_NAME = "agentforge_session";
const COOKIE_TTL_SECONDS = 60 * 60 * 24 * 7; // 7 days

export interface SessionPayload {
  /** User ID forwarded to the backend as `X-User-Id`. */
  userId: string;
  email: string;
  role: "admin" | "member";
}

function sessionSecret(): Uint8Array {
  const raw = process.env.SESSION_SECRET;
  if (!raw || raw.length < 32) {
    throw new Error(
      "SESSION_SECRET env var missing or too short (need 32+ chars). " +
        "See frontend/.env.example.",
    );
  }
  return new TextEncoder().encode(raw);
}

function isSecure(): boolean {
  return process.env.COOKIE_SECURE === "1";
}

export async function issueSessionCookie(payload: SessionPayload): Promise<void> {
  const token = await new SignJWT({
    sub: payload.userId,
    email: payload.email,
    role: payload.role,
  })
    .setProtectedHeader({ alg: "HS256" })
    .setIssuedAt()
    .setExpirationTime(`${COOKIE_TTL_SECONDS}s`)
    .sign(sessionSecret());

  const jar = await cookies();
  jar.set(COOKIE_NAME, token, {
    httpOnly: true,
    secure: isSecure(),
    sameSite: "strict",
    path: "/",
    maxAge: COOKIE_TTL_SECONDS,
  });
}

export async function clearSessionCookie(): Promise<void> {
  const jar = await cookies();
  jar.set(COOKIE_NAME, "", {
    httpOnly: true,
    secure: isSecure(),
    sameSite: "strict",
    path: "/",
    maxAge: 0,
  });
}

/**
 * Read + verify the signed session cookie. Returns `null` for missing or
 * invalid sessions — callers redirect to /login.
 */
export async function readSession(): Promise<SessionPayload | null> {
  const jar = await cookies();
  const token = jar.get(COOKIE_NAME)?.value;
  if (!token) return null;
  try {
    const { payload } = await jwtVerify(token, sessionSecret());
    if (
      typeof payload.sub !== "string" ||
      typeof payload.email !== "string" ||
      (payload.role !== "admin" && payload.role !== "member")
    ) {
      return null;
    }
    return {
      userId: payload.sub,
      email: payload.email,
      role: payload.role,
    };
  } catch {
    return null;
  }
}

export const SESSION_COOKIE_NAME = COOKIE_NAME;
