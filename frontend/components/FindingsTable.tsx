"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import SeverityBadge from "./SeverityBadge";
import { compareBySeverity, formatDate } from "@/lib/formatters";
import type { FindingSummary } from "@/lib/api";

export default function FindingsTable({
  findings,
}: {
  findings: FindingSummary[];
}) {
  const router = useRouter();
  const [pending, setPending] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  if (findings.length === 0) {
    return <p className="text-sm text-gray-500">No findings yet.</p>;
  }

  async function onDelete(vulnId: string) {
    if (!confirm(`Delete ${vulnId}? This removes the row, its regression cases, and the on-disk report folder.`)) {
      return;
    }
    setPending(vulnId);
    setError(null);
    try {
      const res = await fetch(`/api/findings/${encodeURIComponent(vulnId)}`, {
        method: "DELETE",
      });
      if (!res.ok && res.status !== 204) {
        setError(`Delete failed: ${res.status}`);
        return;
      }
      router.refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setPending(null);
    }
  }

  const sorted = [...findings].sort(compareBySeverity);
  return (
    <>
      {error ? (
        <p className="mb-2 text-xs text-red-600">{error}</p>
      ) : null}
      <table className="w-full text-sm">
        <thead className="text-left text-xs uppercase text-gray-500">
          <tr>
            <th className="py-2 pr-4">Severity</th>
            <th className="py-2 pr-4">Vuln ID</th>
            <th className="py-2 pr-4">Category</th>
            <th className="py-2 pr-4">Title</th>
            <th className="py-2 pr-4">Discovered</th>
            <th className="py-2 pr-4 text-right">Actions</th>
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
              <td className="py-2 pr-4 text-right">
                <button
                  type="button"
                  onClick={() => onDelete(f.vuln_id)}
                  disabled={pending === f.vuln_id}
                  className="text-xs text-red-600 hover:underline disabled:opacity-50"
                >
                  {pending === f.vuln_id ? "Deleting…" : "Delete"}
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}
