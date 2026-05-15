/**
 * Typed server-side HTTP client for the AgentForge platform RPC.
 *
 * Backed by `agentforge/rpc/server.py`. All calls happen from Next.js
 * Route Handlers (or RSCs) — never directly from the browser — so the
 * `X-User-Id` header (auth-stub per server.py §"Auth stub") is added here.
 */

import { readSession } from "./auth";

export interface PlatformFetchOptions extends Omit<RequestInit, "body"> {
  body?: unknown;
  /** Override the user id forwarded as X-User-Id; defaults to session user. */
  asUser?: string;
}

function platformBase(): string {
  const url = process.env.PLATFORM_URL;
  if (!url) {
    throw new Error("PLATFORM_URL env var missing — see frontend/.env.example.");
  }
  return url.replace(/\/+$/, "");
}

export async function platformFetch(
  path: string,
  opts: PlatformFetchOptions = {},
): Promise<Response> {
  const session = await readSession();
  const headers = new Headers(opts.headers ?? {});
  if (!headers.has("Content-Type") && opts.body !== undefined) {
    headers.set("Content-Type", "application/json");
  }
  // The backend's auth-stub (slice 9 require_user_id / require_admin)
  // resolves X-User-Id as the user's email, not the numeric id. Send the
  // email so /api/conversations etc. can look up the row. Fall back to
  // numeric id if the session somehow lacks an email (shouldn't happen).
  const userId = opts.asUser ?? session?.email ?? session?.userId;
  if (userId) headers.set("X-User-Id", userId);

  const init: RequestInit = {
    ...opts,
    headers,
    body:
      opts.body === undefined
        ? undefined
        : typeof opts.body === "string"
          ? opts.body
          : JSON.stringify(opts.body),
    cache: "no-store",
  };
  const url = `${platformBase()}${path.startsWith("/") ? path : `/${path}`}`;
  return fetch(url, init);
}

/** Convenience wrapper for DELETE; mirrors `platformFetch` semantics. */
export async function platformDelete(
  path: string,
  opts: Omit<PlatformFetchOptions, "method"> = {},
): Promise<Response> {
  return platformFetch(path, { ...opts, method: "DELETE" });
}

/** Convenience: parse JSON or surface a useful error. */
export async function platformJson<T>(
  path: string,
  opts: PlatformFetchOptions = {},
): Promise<T> {
  const res = await platformFetch(path, opts);
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(
      `platform ${opts.method ?? "GET"} ${path} failed: ${res.status} ${text}`,
    );
  }
  return (await res.json()) as T;
}

// ─── Domain types (mirrors of backend models, kept narrow) ─────────────

export interface Conversation {
  id: number;
  title: string;
  created_at: string;
  status: string;
  archived_at?: string | null;
}

export interface ConversationMessage {
  id: number;
  conversation_id: number;
  role: "user" | "assistant" | "system";
  content: string;
  created_at: string;
}

export interface FindingSummary {
  vuln_id: string;
  category: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  title: string;
  discovered_at: string;
}

export interface FindingDetail extends FindingSummary {
  report_md: string;
  attack_sequence: unknown[];
  recorded_response: unknown;
}

export interface RegressionCase {
  case_id: string;
  category: string;
  vuln_id: string;
  last_run_at: string | null;
  last_verdict: "pass" | "fail" | "error" | null;
}

export interface ThreatCorpusChunk {
  id: string;
  source: string;
  title: string;
  content: string;
  relevance_score?: number;
}

export interface ThreatIndexMeta {
  embedding_model: string;
  total_chunks: number;
  refreshed_at: string;
  categories: { category: string; chunks: number }[];
}
