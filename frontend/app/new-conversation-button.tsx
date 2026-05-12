"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

export default function NewConversationButton() {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  async function onClick() {
    setPending(true);
    setErr(null);
    try {
      const res = await fetch("/api/conversations", { method: "POST" });
      if (!res.ok) {
        setErr(`create failed: ${res.status}`);
        return;
      }
      const body = (await res.json().catch(() => null)) as { id?: number } | null;
      if (body?.id) {
        router.push(`/conversations/${body.id}`);
      } else {
        router.refresh();
      }
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setPending(false);
    }
  }

  return (
    <span className="inline-flex items-center gap-2">
      <button
        type="button"
        onClick={onClick}
        disabled={pending}
        className="rounded bg-blue-600 px-3 py-2 text-sm font-semibold text-white hover:bg-blue-700 disabled:opacity-50"
      >
        {pending ? "Creating…" : "+ New conversation"}
      </button>
      {err ? <span className="text-xs text-red-600">{err}</span> : null}
    </span>
  );
}
