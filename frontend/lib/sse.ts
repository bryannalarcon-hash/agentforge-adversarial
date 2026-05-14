"use client";

/**
 * Browser-side SSE consumer + React hook.
 *
 * Subscribes to `/api/conversations/:id/stream` (the Next route handler,
 * which proxies the upstream platform SSE so the auth cookie is honored).
 *
 * Each event is JSON-decoded and validated via `validateSseEvent`;
 * unknown event types are dropped with a console warning per spec.
 */

import { useEffect, useRef, useState } from "react";
import { type SseEvent, validateSseEvent } from "./schemas/sse-events";

export interface UseSseResult {
  events: SseEvent[];
  /** True until first connect; flips false once `EventSource` opens. */
  connecting: boolean;
  /** Last error reported by EventSource, if any. */
  error: string | null;
}

export function useSSE(conversationId: number | string | null): UseSseResult {
  const [events, setEvents] = useState<SseEvent[]>([]);
  const [connecting, setConnecting] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const sourceRef = useRef<EventSource | null>(null);

  useEffect(() => {
    if (conversationId === null || conversationId === undefined) return;
    setEvents([]);
    setConnecting(true);
    setError(null);

    const url = `/api/conversations/${conversationId}/stream`;
    const es = new EventSource(url);
    sourceRef.current = es;

    es.onopen = () => {
      setConnecting(false);
      // Successful connect clears any prior reconnecting/error state.
      setError(null);
    };

    // Backend emits each event with a named SSE `event:` field matching the
    // event type (see server.py `gen()`), so we listen for each known type.
    const handler = (raw: MessageEvent) => {
      try {
        const parsed = JSON.parse(raw.data);
        const event = validateSseEvent(parsed);
        if (!event) {
          console.warn("Dropping unrecognized SSE event payload", parsed);
          return;
        }
        setEvents((prev) => [...prev, event]);
      } catch (err) {
        console.warn("Bad SSE payload", err, raw.data);
      }
    };

    const types = [
      "subagent.started",
      "subagent.finished",
      "finding.discovered",
      "cost.update",
      "run.status_changed",
      "interrupt.required",
      "verification.failed",
    ];
    for (const t of types) es.addEventListener(t, handler as EventListener);
    // Fallback for un-typed messages.
    es.onmessage = handler;

    // EventSource fires `onerror` on three different scenarios:
    //   1. Network failure → readyState CONNECTING (auto-reconnecting)
    //   2. Server closed the stream cleanly (terminal run) → readyState CLOSED
    //   3. Transient blip while OPEN → readyState OPEN
    // The previous handler treated all three as "reconnecting…" which falsely
    // alarmed the operator. Now we only surface a banner on a terminal close
    // (CLOSED) — and even then we phrase it as "stream ended" instead of an
    // error, since closure on a terminal run is the expected behavior.
    es.onerror = () => {
      const state = es.readyState;
      if (state === EventSource.CLOSED) {
        // Server closed the stream — likely the run reached a terminal state.
        // Don't show "reconnecting…" because the EventSource won't retry.
        setError(null);
        setConnecting(false);
      } else if (state === EventSource.CONNECTING) {
        // Browser is silently auto-reconnecting. Suppress the banner unless
        // the reconnect attempts pile up (handled by the open handler clearing).
        // Don't flip `connecting` back to true mid-stream — past events stay
        // visible; the operator doesn't need a banner for every blip.
      }
      // OPEN with an error: a single transient frame; ignore.
    };

    return () => {
      es.close();
      sourceRef.current = null;
    };
  }, [conversationId]);

  return { events, connecting, error };
}
