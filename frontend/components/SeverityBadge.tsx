import { severityClass } from "@/lib/formatters";
import type { Severity } from "@/lib/schemas/sse-events";

export default function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-block rounded px-2 py-0.5 text-xs font-semibold uppercase ${severityClass(
        severity,
      )}`}
    >
      {severity}
    </span>
  );
}
