/**
 * Pure formatting helpers — no React, no fetch.
 * Used by both server and client components.
 */

import type { Severity } from "./schemas/sse-events";

export function formatUsd(amount: number): string {
  if (!Number.isFinite(amount)) return "$0.00";
  return `$${amount.toFixed(amount < 1 ? 4 : 2)}`;
}

export function formatDate(iso: string): string {
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toISOString().replace("T", " ").slice(0, 19) + "Z";
  } catch {
    return iso;
  }
}

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

export function severityRank(s: Severity): number {
  return SEVERITY_RANK[s] ?? 99;
}

export function compareBySeverity<T extends { severity: Severity }>(
  a: T,
  b: T,
): number {
  return severityRank(a.severity) - severityRank(b.severity);
}

export function severityClass(s: Severity): string {
  // Tailwind utility classes — kept centralized so badges stay consistent.
  switch (s) {
    case "critical":
      return "bg-critical text-white";
    case "high":
      return "bg-high text-white";
    case "medium":
      return "bg-medium text-white";
    case "low":
      return "bg-low text-white";
    case "info":
      return "bg-info text-white";
    default:
      return "bg-gray-400 text-white";
  }
}
