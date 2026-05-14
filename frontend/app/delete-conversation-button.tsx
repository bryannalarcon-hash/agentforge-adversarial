"use client";

/**
 * Q-022: small × button next to each conversation row.
 *
 * Click → confirmation dialog → DELETE /api/conversations/:id → router.refresh().
 * The platform soft-archives the row (audit trail preserved).
 */
import { useTransition } from "react";
import { useRouter } from "next/navigation";

export default function DeleteConversationButton({ id }: { id: number }) {
  const router = useRouter();
  const [pending, startTransition] = useTransition();

  async function onClick() {
    const ok = window.confirm(
      "Archive this conversation? Findings from its runs remain accessible.",
    );
    if (!ok) return;
    startTransition(async () => {
      const res = await fetch(`/api/conversations/${id}`, { method: "DELETE" });
      if (!res.ok && res.status !== 204) {
        // eslint-disable-next-line no-alert
        alert(`Archive failed: HTTP ${res.status}`);
        return;
      }
      router.refresh();
    });
  }

  return (
    <button
      type="button"
      onClick={onClick}
      disabled={pending}
      data-testid={`archive-conversation-${id}`}
      aria-label={`Archive conversation ${id}`}
      title="Archive conversation"
      className="ml-2 rounded px-2 py-0.5 text-xs text-gray-500 hover:bg-red-50 hover:text-red-600 disabled:opacity-40"
    >
      {pending ? "…" : "×"}
    </button>
  );
}
