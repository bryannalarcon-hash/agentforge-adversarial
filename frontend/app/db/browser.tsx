"use client";

import { useEffect, useState } from "react";

interface TableSummary {
  name: string;
  row_count: number;
}

interface TablePage {
  table: string;
  columns: string[];
  rows: unknown[][];
  total: number;
  limit: number;
  offset: number;
}

const PAGE_SIZE = 50;

export default function DbBrowser({ tables }: { tables: TableSummary[] }) {
  const [active, setActive] = useState<string | null>(
    tables.length > 0 ? tables[0].name : null,
  );
  const [page, setPage] = useState<TablePage | null>(null);
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    if (!active) return;
    let cancelled = false;
    async function load() {
      setLoading(true);
      setErr(null);
      try {
        const params = new URLSearchParams({
          limit: String(PAGE_SIZE),
          offset: String(offset),
        });
        const res = await fetch(
          `/api/admin/db/${encodeURIComponent(active!)}?${params.toString()}`,
        );
        if (!res.ok) {
          setErr(`Load failed: ${res.status}`);
          setPage(null);
          return;
        }
        const body = (await res.json()) as TablePage;
        if (!cancelled) setPage(body);
      } catch (e) {
        if (!cancelled) setErr((e as Error).message);
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    load();
    return () => {
      cancelled = true;
    };
  }, [active, offset]);

  function pickTable(name: string) {
    setActive(name);
    setOffset(0);
  }

  if (tables.length === 0) {
    return (
      <p className="text-sm text-gray-500">
        No browsable tables (or platform endpoint not reachable).
      </p>
    );
  }

  return (
    <div className="grid grid-cols-[14rem_1fr] gap-4">
      <aside className="rounded border border-gray-200 dark:border-gray-800 bg-white dark:bg-black p-2 text-sm">
        <ul className="divide-y divide-gray-100 dark:divide-gray-800">
          {tables.map((t) => (
            <li key={t.name}>
              <button
                type="button"
                onClick={() => pickTable(t.name)}
                className={`w-full px-2 py-1.5 text-left hover:bg-gray-50 dark:hover:bg-gray-900 ${
                  active === t.name
                    ? "font-semibold text-blue-700 dark:text-blue-400"
                    : ""
                }`}
              >
                <div className="flex justify-between">
                  <span className="font-mono text-xs">{t.name}</span>
                  <span className="text-xs text-gray-500">{t.row_count}</span>
                </div>
              </button>
            </li>
          ))}
        </ul>
      </aside>

      <section className="rounded border border-gray-200 dark:border-gray-800 bg-white dark:bg-black p-3">
        <header className="mb-3 flex items-center justify-between text-sm">
          <h2 className="font-semibold">
            {active ? <code>{active}</code> : "Pick a table"}
          </h2>
          {page ? (
            <div className="flex items-center gap-2 text-xs text-gray-500">
              <span>
                rows {page.offset + 1}-
                {Math.min(page.offset + page.rows.length, page.total)} of{" "}
                {page.total}
              </span>
              <button
                type="button"
                disabled={offset === 0 || loading}
                onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                className="rounded border px-2 py-0.5 disabled:opacity-50"
              >
                Prev
              </button>
              <button
                type="button"
                disabled={
                  loading || page.offset + page.rows.length >= page.total
                }
                onClick={() => setOffset(offset + PAGE_SIZE)}
                className="rounded border px-2 py-0.5 disabled:opacity-50"
              >
                Next
              </button>
            </div>
          ) : null}
        </header>

        {err ? <p className="mb-2 text-xs text-red-600">{err}</p> : null}
        {loading ? (
          <p className="text-xs text-gray-500">Loading…</p>
        ) : page && page.rows.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="text-left uppercase text-gray-500">
                <tr>
                  {page.columns.map((c) => (
                    <th key={c} className="border-b border-gray-100 dark:border-gray-800 py-1 pr-3">
                      {c}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {page.rows.map((row, i) => (
                  <tr key={i} className="border-b border-gray-100 dark:border-gray-800">
                    {row.map((v, j) => (
                      <td key={j} className="py-1 pr-3 align-top font-mono">
                        {v === null ? (
                          <span className="text-gray-400">NULL</span>
                        ) : typeof v === "object" ? (
                          JSON.stringify(v)
                        ) : (
                          String(v)
                        )}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-xs text-gray-500">No rows.</p>
        )}
      </section>
    </div>
  );
}
