"use client";

import { useEffect, useRef, useState } from "react";
import { useSSE } from "@/lib/sse";
import { formatDate, formatUsd } from "@/lib/formatters";
import type {
  ConversationMessage,
} from "@/lib/api";
import type { SseEvent } from "@/lib/schemas/sse-events";
import StopButton from "./StopButton";

interface ActivityEvent {
  kind: "ledger" | "subagent";
  agent: string;
  operation?: string;
  tokens_in?: number;
  tokens_out?: number;
  cost_usd?: number;
  at?: string;
  category?: string | null;
  container_id?: string | null;
  status?: string | null;
  started_at?: string | null;
  finished_at?: string | null;
  output_json?: string | null;
}

interface Props {
  conversationId: number;
  initialMessages: ConversationMessage[];
  /** Run id to drive the StopButton; nullable if no run yet. */
  activeRunId: string | null;
  /** Past run timeline to display when no live SSE stream is active. */
  priorActivity?: ActivityEvent[];
  priorRunId?: string | null;
}

/**
 * Two-pane chat view.
 *  - Left: chat thread with the Supervisor (HTTP POST to backend).
 *  - Right: live SSE pane showing every event from the active run.
 */
export default function ConversationView({
  conversationId,
  initialMessages,
  activeRunId,
  priorActivity = [],
  priorRunId = null,
}: Props) {
  const [messages, setMessages] =
    useState<ConversationMessage[]>(initialMessages);
  const [draft, setDraft] = useState("");
  const [sending, setSending] = useState(false);
  const [sendError, setSendError] = useState<string | null>(null);

  const { events, connecting, error: sseError } = useSSE(conversationId);

  const scrollRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    scrollRef.current?.scrollTo({
      top: scrollRef.current.scrollHeight,
      behavior: "smooth",
    });
  }, [messages]);

  async function send(e: React.FormEvent) {
    e.preventDefault();
    if (!draft.trim()) return;
    setSending(true);
    setSendError(null);
    const optimistic: ConversationMessage = {
      id: -Date.now(),
      conversation_id: conversationId,
      role: "user",
      content: draft,
      created_at: new Date().toISOString(),
    };
    setMessages((m) => [...m, optimistic]);
    const body = JSON.stringify({ content: draft });
    setDraft("");
    try {
      const res = await fetch(`/api/conversations/${conversationId}/messages`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body,
      });
      if (!res.ok) {
        const txt = await res.text().catch(() => "");
        setSendError(`send failed: ${res.status} ${txt}`);
      } else {
        // TODO: covered by EvalSubAgent — refresh full message list once
        // backend exposes a list endpoint with the assistant reply.
      }
    } catch (err) {
      setSendError(`send failed: ${(err as Error).message}`);
    } finally {
      setSending(false);
    }
  }

  return (
    <div
      className="grid grid-cols-1 gap-6 lg:grid-cols-3"
      data-testid="conversation-view"
      data-run-id={activeRunId ?? priorRunId ?? ""}
    >
      <section className="lg:col-span-2 flex flex-col rounded border border-gray-200 dark:border-gray-800 bg-white dark:bg-black">
        <header className="border-b border-gray-200 dark:border-gray-800 px-4 py-2 text-sm font-semibold">
          Conversation #{conversationId}
        </header>
        <div ref={scrollRef} className="flex-1 overflow-y-auto p-4 space-y-3 max-h-[60vh]">
          {messages.length === 0 ? (
            <p className="text-sm text-gray-500">
              No messages yet. Send a request to the Supervisor below.
            </p>
          ) : (
            messages.map((m) => (
              <div key={m.id} className="text-sm">
                <div className="text-xs text-gray-500">
                  {m.role} · {formatDate(m.created_at)}
                </div>
                <div className="whitespace-pre-wrap">{m.content}</div>
              </div>
            ))
          )}
        </div>
        <form onSubmit={send} className="border-t border-gray-200 dark:border-gray-800 p-3 flex gap-2">
          <input
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            placeholder="Ask the Supervisor to investigate…"
            className="flex-1 rounded border px-3 py-2 text-sm bg-transparent"
            disabled={sending}
          />
          <button
            type="submit"
            disabled={sending}
            className="rounded bg-blue-600 px-3 py-2 text-sm font-semibold text-white hover:bg-blue-700 disabled:opacity-50"
          >
            {sending ? "Sending…" : "Send"}
          </button>
        </form>
        {sendError ? (
          <p className="px-4 pb-3 text-xs text-red-600">{sendError}</p>
        ) : null}
      </section>

      <aside className="rounded border border-gray-200 dark:border-gray-800 bg-white dark:bg-black flex flex-col">
        <header className="border-b border-gray-200 dark:border-gray-800 px-4 py-2 flex items-center justify-between">
          <span className="text-sm font-semibold">
            {activeRunId ? "Live events" : "Past activity"}
          </span>
          {activeRunId ? <StopButton runId={activeRunId} /> : null}
        </header>
        <div className="px-4 py-1 text-xs text-gray-500">
          {activeRunId
            ? (connecting ? "Connecting…" : "Streaming")
            : (priorRunId
                ? `Replay of ${priorRunId} (no live run)`
                : "No runs yet")}
          {sseError ? ` · ${sseError}` : ""}
        </div>
        <ul className="flex-1 overflow-y-auto p-3 space-y-2 max-h-[60vh] text-xs">
          {/* Live SSE events first, then prior activity if no live run. */}
          {events.length > 0
            ? events.map((e, i) => <EventLine key={`live-${i}`} event={e} />)
            : priorActivity.length > 0
              ? priorActivity.map((e, i) => (
                  <ActivityLine key={`past-${i}`} event={e} />
                ))
              : (
                  <li className="text-gray-500">
                    {activeRunId ? "Waiting for events…" : "No activity recorded for this conversation."}
                  </li>
                )}
        </ul>
      </aside>
    </div>
  );
}

function EventLine({ event }: { event: SseEvent }) {
  const [open, setOpen] = useState(false);
  let summary = "";
  switch (event.event) {
    case "subagent.started":
      summary = `${event.agent} started · ${event.category} · ${event.container_id}`;
      break;
    case "subagent.finished":
      summary = `${event.agent} finished · ${event.category} · ${event.status} · ${formatUsd(event.cost_usd)}`;
      break;
    case "finding.discovered":
      summary = `finding ${event.vuln_id} · ${event.severity} · ${event.category}`;
      break;
    case "cost.update":
      summary = `cost ${formatUsd(event.cost_usd)} · drift ${(event.drift_ratio * 100).toFixed(0)}%`;
      break;
    case "run.status_changed":
      summary = `status → ${event.status}`;
      break;
    case "interrupt.required":
      summary = `interrupt: ${event.gate}`;
      break;
    case "verification.failed":
      summary = `verification.failed @ ${event.checkpoint} (${event.failed_checks.join(", ")})`;
      break;
  }
  return (
    <li className="border-b border-gray-100 dark:border-gray-800 pb-1">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        className="w-full text-left hover:bg-gray-50 dark:hover:bg-gray-900 rounded px-1"
        aria-expanded={open}
      >
        <div className="font-mono text-[10px] text-gray-500">{formatDate(event.emitted_at)}</div>
        <div>
          <span className="font-mono text-[10px] mr-1 text-blue-600">{event.event}</span>
          {summary}
        </div>
      </button>
      {open ? (
        <pre className="mt-1 max-h-48 overflow-auto rounded bg-gray-100 dark:bg-gray-900 p-2 text-[10px]">
          {JSON.stringify(event, null, 2)}
        </pre>
      ) : null}
    </li>
  );
}

function ActivityLine({ event }: { event: ActivityEvent }) {
  const [open, setOpen] = useState(false);
  const ts = event.at || event.started_at || event.finished_at || "";
  let label = "";
  let summary = "";
  if (event.kind === "ledger") {
    label = "ledger";
    const tin = event.tokens_in ?? 0;
    const tout = event.tokens_out ?? 0;
    summary = `${event.agent} · ${event.operation ?? ""} · in:${tin}/out:${tout} · $${(event.cost_usd ?? 0).toFixed(4)}`;
  } else {
    label = "subagent";
    summary = `${event.agent} · ${event.category ?? ""} · ${event.status ?? ""}`;
  }
  return (
    <li className="border-b border-gray-100 dark:border-gray-800 pb-1">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        className="w-full text-left hover:bg-gray-50 dark:hover:bg-gray-900 rounded px-1"
        aria-expanded={open}
      >
        <div className="font-mono text-[10px] text-gray-500">
          {ts ? formatDate(ts) : ""}
        </div>
        <div>
          <span className="font-mono text-[10px] mr-1 text-purple-600">{label}</span>
          {summary}
        </div>
      </button>
      {open ? (
        <pre className="mt-1 max-h-64 overflow-auto rounded bg-gray-100 dark:bg-gray-900 p-2 text-[10px]">
          {JSON.stringify(event, null, 2)}
        </pre>
      ) : null}
    </li>
  );
}
