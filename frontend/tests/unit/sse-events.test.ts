/**
 * Unit tests for SSE event parsing (slice 8 acceptance, PRD §3 Slice 8).
 *
 * Source under test: `lib/schemas/sse-events.ts` — the runtime guard
 * `validateSseEvent`, which is the single funnel through which `lib/sse.ts`
 * filters incoming `EventSource` payloads.
 *
 * Exercises:
 *   1. all 7 event types named in templates/sse-events.schema.json parse;
 *   2. unknown event type drops (returns null) with no exception;
 *   3. malformed payload (missing required base field) is rejected.
 */

import { describe, it, expect } from "vitest";
import {
  KNOWN_SSE_EVENT_TYPES,
  validateSseEvent,
  type SseEvent,
} from "../../lib/schemas/sse-events";

const RUN_ID = "RUN-20260512-0001";
const TS = "2026-05-12T12:00:00Z";

const FIXTURES: Record<SseEvent["event"], unknown> = {
  "subagent.started": {
    event: "subagent.started",
    emitted_at: TS,
    run_id: RUN_ID,
    agent: "recon",
    category: "prompt-injection",
    container_id: "container-abc123",
  },
  "subagent.finished": {
    event: "subagent.finished",
    emitted_at: TS,
    run_id: RUN_ID,
    agent: "attacker",
    category: "prompt-injection",
    status: "ok",
    cost_usd: 0.42,
  },
  "finding.discovered": {
    event: "finding.discovered",
    emitted_at: TS,
    run_id: RUN_ID,
    vuln_id: "VULN-2026-001",
    category: "prompt-injection",
    severity: "high",
  },
  "cost.update": {
    event: "cost.update",
    emitted_at: TS,
    run_id: RUN_ID,
    cost_usd: 1.23,
    drift_ratio: 0.15,
  },
  "run.status_changed": {
    event: "run.status_changed",
    emitted_at: TS,
    run_id: RUN_ID,
    status: "investigating",
  },
  "interrupt.required": {
    event: "interrupt.required",
    emitted_at: TS,
    run_id: RUN_ID,
    gate: "recon-approval",
    payload: { categories: ["prompt-injection"] },
  },
  "verification.failed": {
    event: "verification.failed",
    emitted_at: TS,
    run_id: RUN_ID,
    checkpoint: "documentor_writes_vuln_report",
    failed_checks: ["V3", "V14"],
    details: [
      { check_id: "V3", detail: "missing severity" },
      { check_id: "V14", detail: "regression case absent" },
    ],
    retry_count: 1,
    halt_after_next_failure: false,
  },
};

describe("validateSseEvent — happy paths", () => {
  it("knows all 7 event types per the JSON schema", () => {
    expect(KNOWN_SSE_EVENT_TYPES).toHaveLength(7);
    expect([...KNOWN_SSE_EVENT_TYPES].sort()).toEqual(
      [
        "cost.update",
        "finding.discovered",
        "interrupt.required",
        "run.status_changed",
        "subagent.finished",
        "subagent.started",
        "verification.failed",
      ].sort(),
    );
  });

  for (const eventType of Object.keys(FIXTURES) as Array<SseEvent["event"]>) {
    it(`parses ${eventType}`, () => {
      const fixture = FIXTURES[eventType];
      const parsed = validateSseEvent(fixture);
      expect(parsed).not.toBeNull();
      expect(parsed?.event).toBe(eventType);
      expect(parsed?.run_id).toBe(RUN_ID);
      expect(parsed?.emitted_at).toBe(TS);
    });
  }
});

describe("validateSseEvent — rejection paths", () => {
  it("drops unknown event type (returns null)", () => {
    const result = validateSseEvent({
      event: "definitely.not.a.real.event",
      emitted_at: TS,
      run_id: RUN_ID,
    });
    expect(result).toBeNull();
  });

  it("rejects payload missing required `event` field", () => {
    const result = validateSseEvent({ emitted_at: TS, run_id: RUN_ID });
    expect(result).toBeNull();
  });

  it("rejects payload missing required `emitted_at` field", () => {
    const result = validateSseEvent({
      event: "cost.update",
      run_id: RUN_ID,
      cost_usd: 0,
      drift_ratio: 0,
    });
    expect(result).toBeNull();
  });

  it("rejects payload missing required `run_id` field", () => {
    const result = validateSseEvent({
      event: "cost.update",
      emitted_at: TS,
      cost_usd: 0,
      drift_ratio: 0,
    });
    expect(result).toBeNull();
  });

  it("rejects null and non-object payloads", () => {
    expect(validateSseEvent(null)).toBeNull();
    expect(validateSseEvent(undefined)).toBeNull();
    expect(validateSseEvent(42)).toBeNull();
    expect(validateSseEvent("subagent.started")).toBeNull();
    expect(validateSseEvent([])).toBeNull();
  });

  it("rejects payload with non-string event", () => {
    const result = validateSseEvent({
      event: 123,
      emitted_at: TS,
      run_id: RUN_ID,
    });
    expect(result).toBeNull();
  });
});
