"use client";

import { useEffect, useMemo, useRef, useState } from "react";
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
  /** Q-031: per-spawn id (`<agent>-<category>-<seq>`). */
  instance_id?: string | null;
  status?: string | null;
  started_at?: string | null;
  finished_at?: string | null;
  output_json?: string | null;
}

interface Props {
  conversationId: number;
  initialMessages: ConversationMessage[];
  activeRunId: string | null;
  priorActivity?: ActivityEvent[];
  priorRunId?: string | null;
}

/**
 * Q-028: per-spawn agent registry shown in the activity panel.
 *
 * Replaces the prior accumulating-event-array with a Map keyed by the
 * Q-031 `instance_id`. Each entry collapses the (started → finished)
 * pair into one row so the operator sees one line per spawn, not two.
 * Ongoing entries render red; completed entries render blue; errors
 * render orange.
 */
type RegistryStatus = "ongoing" | "done" | "error";

interface RegistryEntry {
  instance_id: string;
  agent: string;
  category: string | null;
  status: RegistryStatus;
  started_at: string | null;
  finished_at: string | null;
  last_event_kind: "sse" | "history";
  raw: unknown;
}

function _registryStatusFromString(status: string | null | undefined): RegistryStatus {
  if (status === "complete" || status === "ok") return "done";
  if (status === "failed" || status === "error" || status === "quarantined") return "error";
  return "ongoing";
}

function _initialRegistry(prior: ActivityEvent[]): Map<string, RegistryEntry> {
  const out = new Map<string, RegistryEntry>();
  for (const e of prior) {
    if (e.kind !== "subagent") continue;
    const id = e.instance_id;
    if (!id) continue;
    out.set(id, {
      instance_id: id,
      agent: e.agent,
      category: e.category ?? null,
      status: _registryStatusFromString(e.status),
      started_at: e.started_at ?? null,
      finished_at: e.finished_at ?? null,
      last_event_kind: "history",
      raw: e,
    });
  }
  return out;
}

/**
 * Two-pane chat view.
 *  - Left: chat thread with the Supervisor (HTTP POST to backend).
 *  - Right: activity panel — agent registry (top) + raw cost ledger (below).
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

  // Q-028: build the registry once from prior history, then fold in live
  // SSE events. useMemo avoids re-creating the seed map on every render.
  const seedRegistry = useMemo(
    () => _initialRegistry(priorActivity),
    [priorActivity],
  );

  const registry: Map<string, RegistryEntry> = useMemo(() => {
    const reg = new Map(seedRegistry);
    for (const evt of events) {
      if (evt.event === "subagent.started") {
        const existing = reg.get(evt.instance_id);
        reg.set(evt.instance_id, {
          instance_id: evt.instance_id,
          agent: evt.agent,
          category: evt.category,
          status: existing?.status === "done" || existing?.status === "error"
            ? existing.status
            : "ongoing",
          started_at: evt.emitted_at,
          finished_at: existing?.finished_at ?? null,
          last_event_kind: "sse",
          raw: evt,
        });
      } else if (evt.event === "subagent.finished") {
        const existing = reg.get(evt.instance_id);
        reg.set(evt.instance_id, {
          instance_id: evt.instance_id,
          agent: evt.agent,
          category: evt.category,
          status: _registryStatusFromString(evt.status),
          started_at: existing?.started_at ?? evt.emitted_at,
          finished_at: evt.emitted_at,
          last_event_kind: "sse",
          raw: evt,
        });
      }
    }
    return reg;
  }, [seedRegistry, events]);

  const registryRows = useMemo(() => {
    const arr = Array.from(registry.values());
    arr.sort((a, b) => {
      const aKey = a.finished_at ?? a.started_at ?? "";
      const bKey = b.finished_at ?? b.started_at ?? "";
      return bKey.localeCompare(aKey);
    });
    return arr;
  }, [registry]);

  // Cost-ledger rows from the prior-activity stream remain a separate
  // section under the registry — they're per-LLM-call detail, not per-spawn.
  const priorLedger = useMemo(
    () => priorActivity.filter((e) => e.kind === "ledger"),
    [priorActivity],
  );

  // Live SSE events that aren't subagent.{started,finished} (cost.update,
  // run.status_changed, finding.discovered, etc.) get a tail-of-list view
  // so the operator can still see them in real time.
  const otherLiveEvents = useMemo(
    () => events.filter(
      (e) => e.event !== "subagent.started" && e.event !== "subagent.finished",
    ),
    [events],
  );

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
          <span className="text-sm font-semibold">Agent activity</span>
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
          {registryRows.length === 0 && otherLiveEvents.length === 0 && priorLedger.length === 0 ? (
            <li className="text-gray-500">
              {activeRunId ? "Waiting for events…" : "No activity recorded for this conversation."}
            </li>
          ) : null}
          {registryRows.map((entry) => (
            <AgentRow key={entry.instance_id} entry={entry} />
          ))}
          {otherLiveEvents.length > 0 ? (
            <li className="pt-2 border-t border-gray-100 dark:border-gray-800 text-[10px] uppercase tracking-wide text-gray-500">
              Run signals
            </li>
          ) : null}
          {otherLiveEvents.map((e, i) => (
            <EventLine key={`signal-${i}`} event={e} />
          ))}
          {priorLedger.length > 0 ? (
            <li className="pt-2 border-t border-gray-100 dark:border-gray-800 text-[10px] uppercase tracking-wide text-gray-500">
              LLM cost ledger
            </li>
          ) : null}
          {priorLedger.map((e, i) => (
            <LedgerLine key={`ledger-${i}`} event={e} />
          ))}
        </ul>
      </aside>
    </div>
  );
}

function _statusClasses(status: RegistryStatus): string {
  switch (status) {
    case "ongoing":
      return "border-l-red-500 text-red-700 dark:text-red-300";
    case "done":
      return "border-l-blue-500 text-blue-700 dark:text-blue-300";
    case "error":
      return "border-l-orange-500 text-orange-700 dark:text-orange-300";
  }
}

function AgentRow({ entry }: { entry: RegistryEntry }) {
  const [open, setOpen] = useState(false);
  const ts = entry.finished_at ?? entry.started_at ?? "";
  return (
    <li
      data-instance-id={entry.instance_id}
      data-status={entry.status}
      className={`agent-row border-l-4 pl-2 border-b border-gray-100 dark:border-gray-800 pb-1 ${_statusClasses(entry.status)}`}
    >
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
          <span className="font-mono text-[10px] mr-1">{entry.status}</span>
          <span className="font-mono text-[11px]">{entry.instance_id}</span>
          {entry.category ? (
            <span className="ml-1 text-gray-500">· {entry.category}</span>
          ) : null}
        </div>
      </button>
      {open ? (
        <pre className="mt-1 max-h-48 overflow-auto rounded bg-gray-100 dark:bg-gray-900 p-2 text-[10px]">
          {JSON.stringify(entry.raw, null, 2)}
        </pre>
      ) : null}
    </li>
  );
}

function EventLine({ event }: { event: SseEvent }) {
  const [open, setOpen] = useState(false);
  let summary = "";
  switch (event.event) {
    case "subagent.started":
      summary = `${event.agent} started · ${event.category} · ${event.instance_id}`;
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

function LedgerLine({ event }: { event: ActivityEvent }) {
  const [open, setOpen] = useState(false);
  const ts = event.at || "";
  const tin = event.tokens_in ?? 0;
  const tout = event.tokens_out ?? 0;
  const summary = `${event.agent} · ${event.operation ?? ""} · in:${tin}/out:${tout} · $${(event.cost_usd ?? 0).toFixed(4)}`;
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
          <span className="font-mono text-[10px] mr-1 text-purple-600">ledger</span>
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
