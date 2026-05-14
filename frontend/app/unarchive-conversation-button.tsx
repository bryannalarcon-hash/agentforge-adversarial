"use client";

/**
 * Restore button for archived conversations: POST /api/conversations/:id/unarchive.
 */
import { useTransition } from "react";
import { useRouter } from "next/navigation";

export default function UnarchiveConversationButton({ id }: { id: number }) {
  const router = useRouter();
  const [pending, startTransition] = useTransition();

  async function onClick() {
    startTransition(async () => {
      const res = await fetch(
        `/api/conversations/${id}/unarchive`,
        { method: "POST" },
      );
      if (!res.ok && res.status !== 204) {
        // eslint-disable-next-line no-alert
        alert(`Restore failed: HTTP ${res.status}`);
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
      data-testid={`unarchive-conversation-${id}`}
      aria-label={`Restore conversation ${id}`}
      title="Restore conversation"
      className="ml-2 rounded px-2 py-0.5 text-xs text-gray-500 hover:bg-green-50 hover:text-green-600 disabled:opacity-40"
    >
      {pending ? "…" : "↩"}
    </button>
  );
}
