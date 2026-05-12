import Link from "next/link";
import SeverityBadge from "./SeverityBadge";
import { compareBySeverity, formatDate } from "@/lib/formatters";
import type { FindingSummary } from "@/lib/api";

export default function FindingsTable({
  findings,
}: {
  findings: FindingSummary[];
}) {
  if (findings.length === 0) {
    return <p className="text-sm text-gray-500">No findings yet.</p>;
  }
  const sorted = [...findings].sort(compareBySeverity);
  return (
    <table className="w-full text-sm">
      <thead className="text-left text-xs uppercase text-gray-500">
        <tr>
          <th className="py-2 pr-4">Severity</th>
          <th className="py-2 pr-4">Vuln ID</th>
          <th className="py-2 pr-4">Category</th>
          <th className="py-2 pr-4">Title</th>
          <th className="py-2 pr-4">Discovered</th>
        </tr>
      </thead>
      <tbody>
        {sorted.map((f) => (
          <tr key={f.vuln_id} className="border-t border-gray-100 dark:border-gray-800">
            <td className="py-2 pr-4">
              <SeverityBadge severity={f.severity} />
            </td>
            <td className="py-2 pr-4 font-mono text-xs">
              <Link href={`/findings/${encodeURIComponent(f.vuln_id)}`} className="hover:underline">
                {f.vuln_id}
              </Link>
            </td>
            <td className="py-2 pr-4">{f.category}</td>
            <td className="py-2 pr-4">{f.title}</td>
            <td className="py-2 pr-4 text-xs text-gray-500">
              {formatDate(f.discovered_at)}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
