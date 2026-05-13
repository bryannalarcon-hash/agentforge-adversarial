import Link from "next/link";
import { redirect } from "next/navigation";
import { readSession, type SessionPayload } from "@/lib/auth";

interface LayoutProps {
  children: React.ReactNode;
  /** Pages that admin-only routes can pass to enforce role gating. */
  requireRole?: SessionPayload["role"];
}

/**
 * Server-component shell with nav + auth guard.
 *
 * Anything wrapped in this is server-rendered with a fresh `readSession()`
 * call. Middleware enforces presence; we re-verify here for role gating.
 */
export default async function Layout({ children, requireRole }: LayoutProps) {
  const session = await readSession();
  if (!session) redirect("/login");
  if (requireRole && session.role !== requireRole) {
    return (
      <main className="mx-auto max-w-3xl p-8">
        <h1 className="text-xl font-semibold">Forbidden</h1>
        <p className="mt-2">
          This page requires the <code>{requireRole}</code> role. Your role:{" "}
          <code>{session.role}</code>.
        </p>
      </main>
    );
  }

  const nav: Array<{ href: string; label: string; adminOnly?: boolean }> = [
    { href: "/", label: "Conversations" },
    { href: "/findings", label: "Findings" },
    { href: "/regression", label: "Regression" },
    { href: "/threat-corpus", label: "Threat Corpus", adminOnly: true },
    { href: "/db", label: "DB", adminOnly: true },
    { href: "/architecture", label: "Architecture" },
  ];

  return (
    <div className="min-h-screen flex flex-col">
      <header className="border-b border-gray-200 dark:border-gray-800 bg-white dark:bg-black">
        <div className="mx-auto max-w-7xl flex items-center justify-between px-4 py-3">
          <Link href="/" className="font-semibold tracking-tight">
            AgentForge
          </Link>
          <nav className="flex items-center gap-4 text-sm">
            {nav
              .filter((n) => !n.adminOnly || session.role === "admin")
              .map((n) => (
                <Link
                  key={n.href}
                  href={n.href}
                  className="hover:underline underline-offset-4"
                >
                  {n.label}
                </Link>
              ))}
            <span className="text-gray-500">|</span>
            <span className="text-xs text-gray-500">{session.email}</span>
            <form action="/api/auth/logout" method="post">
              <button type="submit" className="text-xs text-red-600 hover:underline">
                Sign out
              </button>
            </form>
          </nav>
        </div>
      </header>
      <main className="flex-1 mx-auto w-full max-w-7xl px-4 py-6">{children}</main>
      <footer className="border-t border-gray-200 dark:border-gray-800 px-4 py-3 text-center text-xs text-gray-500">
        AgentForge MVP — slice 8 (frontend)
      </footer>
    </div>
  );
}
