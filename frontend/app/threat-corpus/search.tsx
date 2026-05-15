"use client";

import { useState } from "react";
import type { ThreatCorpusChunk } from "@/lib/api";

const SOURCE_OPTIONS = [
  { value: "", label: "All sources" },
  { value: "MITRE_ATLAS", label: "MITRE ATLAS" },
  { value: "OWASP_LLM_TOP10", label: "OWASP LLM Top 10" },
  { value: "CWE", label: "CWE" },
  { value: "NIST_GENAI", label: "NIST AI 600-1" },
];

const SOURCE_BADGE: Record<string, string> = {
  MITRE_ATLAS:    "bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200",
  OWASP_LLM_TOP10:"bg-orange-100 text-orange-800 dark:bg-orange-900 dark:text-orange-200",
  CWE:            "bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200",
  NIST_GENAI:     "bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-200",
};

interface ApiResponse {
  query: string;
  chunks?: ThreatCorpusChunk[];
  note?: string;
}

export default function ThreatCorpusSearch() {
  const [query, setQuery] = useState("");
  const [source, setSource] = useState("");
  const [results, setResults] = useState<ThreatCorpusChunk[]>([]);
  const [note, setNote] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<Set<string>>(new Set());

  async function search(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setErr(null);
    setNote(null);
    setExpanded(new Set());
    try {
      const params = new URLSearchParams({ query, top_k: "20" });
      if (source) params.set("category", source);
      const res = await fetch(`/api/threat-corpus?${params.toString()}`);
      if (!res.ok) {
        setErr(`search failed: ${res.status}`);
        return;
      }
      const body = (await res.json()) as ApiResponse;
      setResults(body.chunks ?? []);
      if (body.note) setNote(body.note);
    } catch (e2) {
      setErr((e2 as Error).message);
    } finally {
      setLoading(false);
    }
  }

  function toggleExpand(id: string) {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  return (
    <section>
      <form onSubmit={search} className="flex gap-2 mb-3">
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="e.g. prompt injection, data exfiltration, resource exhaustion…"
          className="flex-1 rounded border bg-transparent px-3 py-2 text-sm"
        />
        <select
          value={source}
          onChange={(e) => setSource(e.target.value)}
          className="w-44 rounded border bg-transparent px-3 py-2 text-sm"
        >
          {SOURCE_OPTIONS.map((o) => (
            <option key={o.value} value={o.value}>{o.label}</option>
          ))}
        </select>
        <button
          type="submit"
          disabled={loading || !query}
          className="rounded bg-blue-600 px-3 py-2 text-sm font-semibold text-white hover:bg-blue-700 disabled:opacity-50"
        >
          {loading ? "Searching…" : "Search"}
        </button>
      </form>

      {note ? <p className="text-xs text-gray-500 mb-2">{note}</p> : null}
      {err ? <p className="text-xs text-red-600 mb-2">{err}</p> : null}

      {results.length === 0 ? (
        <p className="text-sm text-gray-500">No results.</p>
      ) : (
        <ul className="divide-y divide-gray-100 dark:divide-gray-800 rounded border border-gray-200 dark:border-gray-800 bg-white dark:bg-black">
          {results.map((c) => {
            const isOpen = expanded.has(c.id);
            const score = c.relevance_score != null
              ? `score ${c.relevance_score.toFixed(3)}`
              : null;
            return (
              <li key={c.id} className="p-3 text-sm">
                <div className="flex items-start gap-2 mb-1">
                  <span className={`shrink-0 rounded px-1.5 py-0.5 text-xs font-medium ${SOURCE_BADGE[c.source] ?? "bg-gray-100 text-gray-700"}`}>
                    {c.source}
                  </span>
                  <div className="min-w-0 flex-1">
                    <p className="font-medium leading-snug">{c.title}</p>
                    {score && <p className="text-xs text-gray-400">{score}</p>}
                  </div>
                  <button
                    onClick={() => toggleExpand(c.id)}
                    className="shrink-0 text-xs text-blue-500 hover:underline"
                  >
                    {isOpen ? "collapse" : "expand"}
                  </button>
                </div>
                {isOpen ? (
                  <p className="mt-2 text-xs leading-relaxed text-gray-700 dark:text-gray-300 whitespace-pre-wrap pl-1 border-l-2 border-gray-200 dark:border-gray-700">
                    {c.content || "(no content)"}
                  </p>
                ) : (
                  <p className="text-xs text-gray-500 truncate pl-1">
                    {c.content?.slice(0, 120) ?? "(no content)"}
                  </p>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
