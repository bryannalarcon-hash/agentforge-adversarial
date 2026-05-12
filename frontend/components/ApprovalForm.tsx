"use client";

import { useState, useTransition } from "react";

interface Props {
  conversationId: number;
  /** Categories listed in the recon doc; pre-checked. */
  candidateCategories: string[];
}

type Decision = "approve" | "modify" | "reject";

/**
 * The recon-approval gate (PRD §3 Slice 8 / ARCHITECTURE.md §6.1).
 * Posts to `/api/conversations/:id/resume`.
 */
export default function ApprovalForm({
  conversationId,
  candidateCategories,
}: Props) {
  const [decision, setDecision] = useState<Decision>("approve");
  const [scope, setScope] = useState<string[]>(candidateCategories);
  const [reason, setReason] = useState("");
  const [pending, startTransition] = useTransition();
  const [result, setResult] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  function toggle(cat: string) {
    setScope((prev) =>
      prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat],
    );
  }

  function submit(e: React.FormEvent) {
    e.preventDefault();
    setResult(null);
    setErr(null);
    const body = {
      approved: decision === "approve" || decision === "modify",
      scope: decision === "reject" ? [] : scope,
      reason: reason.trim() || undefined,
      decision,
    };
    startTransition(async () => {
      try {
        const res = await fetch(
          `/api/conversations/${conversationId}/resume`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body),
          },
        );
        if (!res.ok) {
          const text = await res.text().catch(() => "");
          setErr(`resume failed: ${res.status} ${text}`);
          return;
        }
        setResult("Submitted — graph will resume.");
      } catch (e2) {
        setErr(`resume failed: ${(e2 as Error).message}`);
      }
    });
  }

  return (
    <form onSubmit={submit} className="space-y-4 rounded border border-gray-200 dark:border-gray-800 p-4 bg-white dark:bg-black">
      <fieldset className="space-y-2">
        <legend className="text-sm font-semibold">Decision</legend>
        {(["approve", "modify", "reject"] as Decision[]).map((d) => (
          <label key={d} className="flex items-center gap-2 text-sm">
            <input
              type="radio"
              name="decision"
              value={d}
              checked={decision === d}
              onChange={() => setDecision(d)}
            />
            <span className="capitalize">{d}</span>
          </label>
        ))}
      </fieldset>

      {decision !== "reject" ? (
        <fieldset className="space-y-2">
          <legend className="text-sm font-semibold">Scope (categories)</legend>
          {candidateCategories.length === 0 ? (
            <p className="text-xs text-gray-500">
              No candidate categories provided.
            </p>
          ) : (
            candidateCategories.map((cat) => (
              <label key={cat} className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={scope.includes(cat)}
                  onChange={() => toggle(cat)}
                  disabled={decision === "approve"}
                />
                <code className="text-xs">{cat}</code>
              </label>
            ))
          )}
        </fieldset>
      ) : null}

      <label className="block">
        <span className="text-sm font-semibold">Note (optional)</span>
        <textarea
          className="mt-1 w-full rounded border bg-transparent px-2 py-1 text-sm"
          rows={2}
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          placeholder="Why are you approving / modifying / rejecting?"
        />
      </label>

      <button
        type="submit"
        disabled={pending}
        className="rounded bg-blue-600 px-3 py-2 text-sm font-semibold text-white hover:bg-blue-700 disabled:opacity-50"
      >
        {pending ? "Submitting…" : "Submit decision"}
      </button>

      {result ? <p className="text-xs text-green-700">{result}</p> : null}
      {err ? <p className="text-xs text-red-600">{err}</p> : null}
    </form>
  );
}
