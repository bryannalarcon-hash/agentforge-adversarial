/**
 * Unit tests for `lib/formatters.ts` — severity badges + cost formatters.
 *
 * Slice 8 acceptance: cover the entire severity range and the cost-formatter
 * dual-precision branch (under $1 → 4 decimals, ≥ $1 → 2 decimals).
 */

import { describe, it, expect } from "vitest";
import {
  compareBySeverity,
  formatDate,
  formatUsd,
  severityClass,
  severityRank,
} from "../../lib/formatters";
import type { Severity } from "../../lib/schemas/sse-events";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

describe("formatUsd", () => {
  it("uses 4 decimals for amounts under $1 (LLM-call granularity)", () => {
    expect(formatUsd(0)).toBe("$0.0000");
    expect(formatUsd(0.0001)).toBe("$0.0001");
    expect(formatUsd(0.42)).toBe("$0.4200");
    expect(formatUsd(0.9999)).toBe("$0.9999");
  });

  it("uses 2 decimals for amounts >= $1", () => {
    expect(formatUsd(1)).toBe("$1.00");
    expect(formatUsd(1.234)).toBe("$1.23");
    expect(formatUsd(10)).toBe("$10.00");
    expect(formatUsd(123.456)).toBe("$123.46");
  });

  it("falls back to $0.00 for non-finite input", () => {
    expect(formatUsd(Number.NaN)).toBe("$0.00");
    expect(formatUsd(Number.POSITIVE_INFINITY)).toBe("$0.00");
    expect(formatUsd(Number.NEGATIVE_INFINITY)).toBe("$0.00");
  });
});

describe("formatDate", () => {
  it("formats ISO timestamps as 'YYYY-MM-DD HH:MM:SSZ'", () => {
    expect(formatDate("2026-05-12T12:34:56Z")).toBe("2026-05-12 12:34:56Z");
  });

  it("returns the input string for non-parseable input", () => {
    expect(formatDate("not-a-date")).toBe("not-a-date");
  });
});

describe("severityRank + compareBySeverity", () => {
  it("ranks critical < high < medium < low < info", () => {
    const ranks = SEVERITIES.map(severityRank);
    expect(ranks).toEqual([0, 1, 2, 3, 4]);
  });

  it("compareBySeverity sorts critical first, info last", () => {
    const findings: { severity: Severity }[] = [
      { severity: "info" },
      { severity: "critical" },
      { severity: "low" },
      { severity: "high" },
      { severity: "medium" },
    ];
    const sorted = [...findings].sort(compareBySeverity);
    expect(sorted.map((f) => f.severity)).toEqual([
      "critical",
      "high",
      "medium",
      "low",
      "info",
    ]);
  });
});

describe("severityClass", () => {
  it("returns a tailwind class for each severity", () => {
    for (const s of SEVERITIES) {
      const cls = severityClass(s);
      expect(cls).toMatch(/^bg-/);
      expect(cls).toContain("text-white");
    }
  });

  it("maps each severity to its dedicated color class", () => {
    expect(severityClass("critical")).toContain("bg-critical");
    expect(severityClass("high")).toContain("bg-high");
    expect(severityClass("medium")).toContain("bg-medium");
    expect(severityClass("low")).toContain("bg-low");
    expect(severityClass("info")).toContain("bg-info");
  });

  it("returns gray fallback for an unknown severity at runtime", () => {
    // Cast to bypass the type check; this models a backend that emits an
    // unexpected severity string (defensive default branch).
    const cls = severityClass("nuclear" as unknown as Severity);
    expect(cls).toContain("bg-gray-400");
  });
});
