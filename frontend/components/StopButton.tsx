"use client";

import { useState, useTransition } from "react";

export default function StopButton({ runId }: { runId: string }) {
  const [pending, startTransition] = useTransition();
  const [done, setDone] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const onClick = () =>
    startTransition(async () => {
      setErr(null);
      try {
        const res = await fetch(`/api/runs/${encodeURIComponent(runId)}/stop`, {
          method: "POST",
        });
        if (!res.ok) {
          const body = await res.text().catch(() => "");
          setErr(`stop failed: ${res.status} ${body}`);
          return;
        }
        setDone(true);
      } catch (e) {
        setErr(`stop failed: ${(e as Error).message}`);
      }
    });

  if (done) {
    return (
      <span className="text-xs text-yellow-700">Stop requested for {runId}</span>
    );
  }
  return (
    <span className="inline-flex items-center gap-2">
      <button
        type="button"
        disabled={pending}
        onClick={onClick}
        className="rounded bg-red-600 px-3 py-1 text-xs font-semibold text-white hover:bg-red-700 disabled:opacity-50"
      >
        {pending ? "Stopping…" : "Stop run"}
      </button>
      {err ? <span className="text-xs text-red-600">{err}</span> : null}
    </span>
  );
}
