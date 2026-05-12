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

    es.onopen = () => setConnecting(false);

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

    es.onerror = () => {
      setError("SSE stream error — reconnecting…");
      setConnecting(true);
    };

    return () => {
      es.close();
      sourceRef.current = null;
    };
  }, [conversationId]);

  return { events, connecting, error };
}
