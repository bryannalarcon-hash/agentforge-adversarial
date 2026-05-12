/**
 * Unit tests for cookie sign/verify roundtrip (slice 8 acceptance).
 *
 * `lib/auth.ts` uses `next/headers#cookies()` under the hood, so we mock
 * that with an in-memory cookie jar. Then we exercise:
 *   1. issue → read returns the same payload (sub/email/role);
 *   2. expired cookie returns null (we directly sign a JWT with a past `exp`
 *      using jose, then drop it into the jar and call readSession);
 *   3. tampered cookie returns null;
 *   4. unsigned/garbage cookie returns null.
 */

import { describe, it, expect, beforeEach, vi } from "vitest";
import { SignJWT } from "jose";

// In-memory cookie jar mock for `next/headers#cookies()`.
const jar = new Map<string, string>();

vi.mock("next/headers", () => ({
  cookies: async () => ({
    get: (name: string) => {
      const v = jar.get(name);
      return v === undefined ? undefined : { name, value: v };
    },
    set: (
      name: string,
      value: string,
      _opts?: Record<string, unknown>,
    ) => {
      if (value === "" && _opts && (_opts as { maxAge?: number }).maxAge === 0) {
        jar.delete(name);
      } else {
        jar.set(name, value);
      }
    },
    delete: (name: string) => jar.delete(name),
  }),
}));

// Must import after the mock is registered.
const SECRET = "test-secret-32chars-padding-12345";
process.env.SESSION_SECRET = SECRET;

const { issueSessionCookie, readSession, clearSessionCookie, SESSION_COOKIE_NAME } =
  await import("../../lib/auth");

describe("session cookie sign/verify roundtrip", () => {
  beforeEach(() => {
    jar.clear();
  });

  it("issues a cookie that readSession can verify (admin)", async () => {
    await issueSessionCookie({
      userId: "user-admin",
      email: "admin@example.com",
      role: "admin",
    });
    expect(jar.has(SESSION_COOKIE_NAME)).toBe(true);

    const session = await readSession();
    expect(session).not.toBeNull();
    expect(session?.userId).toBe("user-admin");
    expect(session?.email).toBe("admin@example.com");
    expect(session?.role).toBe("admin");
  });

  it("issues a member cookie with correct role", async () => {
    await issueSessionCookie({
      userId: "user-member",
      email: "member@example.com",
      role: "member",
    });
    const session = await readSession();
    expect(session?.role).toBe("member");
  });

  it("returns null when no cookie present", async () => {
    expect(await readSession()).toBeNull();
  });

  it("clears cookie on clearSessionCookie", async () => {
    await issueSessionCookie({
      userId: "user-admin",
      email: "admin@example.com",
      role: "admin",
    });
    await clearSessionCookie();
    expect(await readSession()).toBeNull();
  });

  it("rejects an expired cookie", async () => {
    // Sign a JWT with `exp` already in the past (1 second ago).
    const past = Math.floor(Date.now() / 1000) - 1;
    const expired = await new SignJWT({
      sub: "user-admin",
      email: "admin@example.com",
      role: "admin",
    })
      .setProtectedHeader({ alg: "HS256" })
      .setIssuedAt(past - 60)
      .setExpirationTime(past)
      .sign(new TextEncoder().encode(SECRET));
    jar.set(SESSION_COOKIE_NAME, expired);

    expect(await readSession()).toBeNull();
  });

  it("rejects a cookie signed with a different secret (tampering)", async () => {
    const wrongSecret = "wrong-secret-32-chars-padding-1234567";
    const token = await new SignJWT({
      sub: "attacker",
      email: "a@b.c",
      role: "admin",
    })
      .setProtectedHeader({ alg: "HS256" })
      .setIssuedAt()
      .setExpirationTime("1h")
      .sign(new TextEncoder().encode(wrongSecret));
    jar.set(SESSION_COOKIE_NAME, token);

    expect(await readSession()).toBeNull();
  });

  it("rejects garbage/unsigned cookie value", async () => {
    jar.set(SESSION_COOKIE_NAME, "not-a-real-jwt");
    expect(await readSession()).toBeNull();
  });

  it("rejects a JWT missing required claims (no email)", async () => {
    const token = await new SignJWT({
      sub: "user-admin",
      role: "admin",
    })
      .setProtectedHeader({ alg: "HS256" })
      .setIssuedAt()
      .setExpirationTime("1h")
      .sign(new TextEncoder().encode(SECRET));
    jar.set(SESSION_COOKIE_NAME, token);
    expect(await readSession()).toBeNull();
  });

  it("rejects a JWT with an invalid role value", async () => {
    const token = await new SignJWT({
      sub: "u",
      email: "e@x.y",
      role: "superuser",
    })
      .setProtectedHeader({ alg: "HS256" })
      .setIssuedAt()
      .setExpirationTime("1h")
      .sign(new TextEncoder().encode(SECRET));
    jar.set(SESSION_COOKIE_NAME, token);
    expect(await readSession()).toBeNull();
  });
});
