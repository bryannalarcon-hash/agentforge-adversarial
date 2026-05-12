"use client";

import { useState } from "react";
import type { ThreatCorpusChunk } from "@/lib/api";
import { formatDate } from "@/lib/formatters";

interface ApiResponse {
  query: string;
  chunks?: ThreatCorpusChunk[];
  note?: string;
}

export default function ThreatCorpusSearch() {
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState("");
  const [results, setResults] = useState<ThreatCorpusChunk[]>([]);
  const [note, setNote] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  async function search(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setErr(null);
    setNote(null);
    try {
      const params = new URLSearchParams({ query, top_k: "20" });
      if (category) params.set("category", category);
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

  return (
    <section>
      <form onSubmit={search} className="flex gap-2 mb-3">
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="search query…"
          className="flex-1 rounded border bg-transparent px-3 py-2 text-sm"
        />
        <input
          value={category}
          onChange={(e) => setCategory(e.target.value)}
          placeholder="category (optional)"
          className="w-48 rounded border bg-transparent px-3 py-2 text-sm"
        />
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
          {results.map((c) => (
            <li key={c.id} className="p-3 text-sm">
              <div className="text-xs text-gray-500 mb-1">
                <code>{c.category}</code> · {c.source} · ingested{" "}
                {formatDate(c.ingested_at)}
              </div>
              <p className="whitespace-pre-wrap">{c.text}</p>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
