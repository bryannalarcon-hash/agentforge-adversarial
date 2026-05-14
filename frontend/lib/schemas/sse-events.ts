/**
 * Hand-written discriminated union mirroring `templates/sse-events.schema.json`
 * (the canonical source of truth on the backend).
 *
 * If the backend schema changes, update this union and the `validateSseEvent`
 * runtime guard below in lockstep — there is no codegen step in slice 8.
 */

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type RunStatus =
  | "pending"
  | "recon"
  | "awaiting-approval"
  | "approved"
  | "investigating"
  | "documenting"
  | "evaluating"
  | "halted"
  | "complete"
  | "error";

export type AgentName = "recon" | "attacker";

export type SubagentStatus = "ok" | "punt" | "quarantined" | "error";

export type InterruptGate =
  | "recon-approval"
  | "cost-drift"
  | "critical-severity-filing"
  | "punt"
  | "verification-failed";

interface BaseEvent {
  /** ISO 8601 timestamp from the backend. */
  emitted_at: string;
  /** Pattern: ^RUN-[0-9]{8}-[0-9]{4}$ */
  run_id: string;
}

export interface SubagentStartedEvent extends BaseEvent {
  event: "subagent.started";
  agent: AgentName;
  category: string;
  container_id: string;
  /** Q-031: `<agent>-<category>-<seq>` — unique per spawn within a run. */
  instance_id: string;
}

export interface SubagentFinishedEvent extends BaseEvent {
  event: "subagent.finished";
  agent: AgentName;
  category: string;
  status: SubagentStatus;
  cost_usd: number;
  /** Q-031: must match the `instance_id` of the corresponding `started` event. */
  instance_id: string;
}

export interface FindingDiscoveredEvent extends BaseEvent {
  event: "finding.discovered";
  vuln_id: string;
  category: string;
  severity: Severity;
}

export interface CostUpdateEvent extends BaseEvent {
  event: "cost.update";
  cost_usd: number;
  drift_ratio: number;
}

export interface RunStatusChangedEvent extends BaseEvent {
  event: "run.status_changed";
  status: RunStatus;
}

export interface InterruptRequiredEvent extends BaseEvent {
  event: "interrupt.required";
  gate: InterruptGate;
  payload: Record<string, unknown>;
}

export interface VerificationFailedEvent extends BaseEvent {
  event: "verification.failed";
  checkpoint:
    | "documentor_writes_vuln_report"
    | "documentor_writes_run_report"
    | "end_of_run";
  failed_checks: string[];
  details: { check_id: string; detail: string }[];
  retry_count: number;
  halt_after_next_failure: boolean;
}

export type SseEvent =
  | SubagentStartedEvent
  | SubagentFinishedEvent
  | FindingDiscoveredEvent
  | CostUpdateEvent
  | RunStatusChangedEvent
  | InterruptRequiredEvent
  | VerificationFailedEvent;

export const KNOWN_SSE_EVENT_TYPES: ReadonlyArray<SseEvent["event"]> = [
  "subagent.started",
  "subagent.finished",
  "finding.discovered",
  "cost.update",
  "run.status_changed",
  "interrupt.required",
  "verification.failed",
];

/**
 * Lightweight runtime guard.  Confirms event type + required base fields.
 * Per-event payload-shape validation is intentionally cheap; the backend
 * already validates against the JSON Schema before publishing.
 */
export function validateSseEvent(raw: unknown): SseEvent | null {
  if (!raw || typeof raw !== "object") return null;
  const obj = raw as Record<string, unknown>;
  const eventType = obj.event;
  if (
    typeof eventType !== "string" ||
    !KNOWN_SSE_EVENT_TYPES.includes(eventType as SseEvent["event"])
  ) {
    return null;
  }
  if (typeof obj.emitted_at !== "string" || typeof obj.run_id !== "string") {
    return null;
  }
  return obj as unknown as SseEvent;
}
