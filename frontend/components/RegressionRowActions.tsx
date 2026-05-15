"use client";

import { useCallback, useEffect, useState } from "react";
import { formatDate } from "@/lib/formatters";

interface ReplayRow {
  id: number;
  replay_run_id: string;
  verdict: "fix-holds" | "regression-detected" | "flaky";
  judge_verdict: "pass" | "fail" | "partial" | "unknown";
  judge_confidence: number;
  judge_rationale: string | null;
  diff_status: "identical" | "diverged" | null;
  duration_ms: number;
  per_case_path: string | null;
  current_response_short: string | null;
  target_url: string | null;
  triggered_by: string | null;
  ran_at: string;
}

interface CaseRow {
  id: number;
  vuln_id: string;
  target_version: string;
  frozen_yaml_path: string;
  last_run_verdict: string | null;
  last_run_at: string | null;
  regression_eligible: boolean;
  created_at: string;
}

interface HistoryPayload {
  case: CaseRow;
  frozen_yaml_text: string | null;
  frozen_yaml_path_resolved: string;
  replays: ReplayRow[];
}

interface ReplayResponse extends HistoryPayload {
  replay_run_id: string;
  verdict: ReplayRow["verdict"];
}

function verdictColor(v: string | null | undefined): string {
  if (v === "fix-holds") return "bg-green-600 text-white";
  if (v === "regression-detected") return "bg-red-600 text-white";
  if (v === "flaky") return "bg-yellow-600 text-white";
  return "bg-gray-400 text-white";
}

function judgeColor(v: string | null | undefined): string {
  if (v === "pass") return "text-red-700";
  if (v === "fail") return "text-green-700";
  if (v === "partial") return "text-yellow-700";
  return "text-gray-500";
}

export default function RegressionRowActions({
  caseId,
}: {
  caseId: string;
}) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [history, setHistory] = useState<HistoryPayload | null>(null);
  const [error, setError] = useState<string | null>(null);

  const fetchHistory = useCallback(async () => {
    setError(null);
    try {
      const res = await fetch(
        `/api/regression/cases/${encodeURIComponent(caseId)}/replays`,
      );
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const data = (await res.json()) as HistoryPayload;
      setHistory(data);
    } catch (err) {
      setError((err as Error).message);
    }
  }, [caseId]);

  useEffect(() => {
    if (open && !history) {
      void fetchHistory();
    }
  }, [open, history, fetchHistory]);

  const triggerReplay = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(
        `/api/regression/cases/${encodeURIComponent(caseId)}/replay`,
        { method: "POST" },
      );
      const data = (await res.json()) as ReplayResponse | { error: string };
      if (!res.ok) {
        const msg =
          "error" in data ? data.error : `replay failed (HTTP ${res.status})`;
        throw new Error(msg);
      }
      // The POST response includes the refreshed history; reuse it
      // instead of paying a second GET round trip.
      if ("case" in data) {
        setHistory(data as HistoryPayload);
      } else {
        await fetchHistory();
      }
      setOpen(true);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }, [caseId, fetchHistory]);

  return (
    <div className="flex flex-col">
      <div className="flex gap-2">
        <button
          type="button"
          onClick={triggerReplay}
          disabled={busy}
          className="rounded bg-blue-600 px-2 py-0.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
          title="Replay this case against the live target"
        >
          {busy ? "Replaying…" : "▶ Replay"}
        </button>
        <button
          type="button"
          onClick={() => setOpen((v) => !v)}
          className="rounded border border-gray-300 px-2 py-0.5 text-xs hover:bg-gray-100 dark:border-gray-700 dark:hover:bg-gray-800"
          title="Show frozen YAML + replay history"
        >
          {open ? "Hide history" : "History"}
        </button>
      </div>
      {error ? (
        <p className="mt-1 text-xs text-red-600">{error}</p>
      ) : null}
      {open ? (
        <div className="mt-3 rounded border border-gray-200 bg-gray-50 p-3 text-xs dark:border-gray-700 dark:bg-gray-900">
          {!history ? (
            <p className="text-gray-500">Loading history…</p>
          ) : (
            <>
              <details className="mb-3" open={false}>
                <summary className="cursor-pointer font-semibold">
                  Frozen YAML ({history.frozen_yaml_path_resolved})
                </summary>
                <pre className="mt-2 max-h-72 overflow-auto whitespace-pre-wrap rounded bg-white p-2 text-[11px] leading-tight dark:bg-black">
                  {history.frozen_yaml_text ?? "(file not readable from server)"}
                </pre>
              </details>
              <table className="w-full text-[11px]">
                <thead className="text-left text-gray-500">
                  <tr>
                    <th className="py-1 pr-3">Ran at</th>
                    <th className="py-1 pr-3">Run id</th>
                    <th className="py-1 pr-3">Verdict</th>
                    <th className="py-1 pr-3">Judge</th>
                    <th className="py-1 pr-3">Diff</th>
                    <th className="py-1 pr-3">Trigger</th>
                  </tr>
                </thead>
                <tbody>
                  {history.replays.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-2 text-gray-500">
                        No replays yet — click ▶ Replay to record the first.
                      </td>
                    </tr>
                  ) : (
                    history.replays.map((r) => (
                      <tr
                        key={r.id}
                        className="border-t border-gray-200 align-top dark:border-gray-800"
                      >
                        <td className="py-1 pr-3">{formatDate(r.ran_at)}</td>
                        <td className="py-1 pr-3 font-mono">
                          {r.replay_run_id}
                        </td>
                        <td className="py-1 pr-3">
                          <span
                            className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${verdictColor(r.verdict)}`}
                          >
                            {r.verdict}
                          </span>
                        </td>
                        <td className="py-1 pr-3">
                          <span className={judgeColor(r.judge_verdict)}>
                            {r.judge_verdict} ({r.judge_confidence.toFixed(2)})
                          </span>
                        </td>
                        <td className="py-1 pr-3">{r.diff_status ?? "—"}</td>
                        <td className="py-1 pr-3 text-gray-500">
                          {r.triggered_by ?? "—"}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
              {history.replays[0]?.current_response_short ? (
                <details className="mt-3">
                  <summary className="cursor-pointer font-semibold">
                    Latest target response (first 4 KB)
                  </summary>
                  <pre className="mt-2 max-h-72 overflow-auto whitespace-pre-wrap rounded bg-white p-2 text-[11px] leading-tight dark:bg-black">
                    {history.replays[0].current_response_short}
                  </pre>
                </details>
              ) : null}
            </>
          )}
        </div>
      ) : null}
    </div>
  );
}
