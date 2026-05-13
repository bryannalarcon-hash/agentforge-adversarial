"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

export default function DeleteFindingButton({ vulnId }: { vulnId: string }) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onClick() {
    if (!confirm(`Delete ${vulnId}? Removes the finding row, regression cases, and on-disk report folder.`)) {
      return;
    }
    setPending(true);
    setError(null);
    try {
      const res = await fetch(`/api/findings/${encodeURIComponent(vulnId)}`, {
        method: "DELETE",
      });
      if (!res.ok && res.status !== 204) {
        setError(`Delete failed: ${res.status}`);
        setPending(false);
        return;
      }
      router.push("/findings");
      router.refresh();
    } catch (e) {
      setError((e as Error).message);
      setPending(false);
    }
  }

  return (
    <div className="flex flex-col items-end">
      <button
        type="button"
        onClick={onClick}
        disabled={pending}
        className="rounded border border-red-300 bg-white px-3 py-1 text-xs font-semibold text-red-700 hover:bg-red-50 disabled:opacity-50 dark:bg-black dark:hover:bg-red-950"
      >
        {pending ? "Deleting…" : "Delete this finding"}
      </button>
      {error ? <p className="mt-1 text-xs text-red-600">{error}</p> : null}
    </div>
  );
}
