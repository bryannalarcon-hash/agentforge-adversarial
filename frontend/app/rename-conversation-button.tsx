"use client";

/**
 * Inline rename: click the ✎ icon → window.prompt → PATCH the title.
 *
 * window.prompt is intentional: keeps the affordance one click + one type
 * with no modal-state plumbing. If the operator cancels (returns null) we
 * leave the current title alone.
 */
import { useTransition } from "react";
import { useRouter } from "next/navigation";

export default function RenameConversationButton({
  id,
  current,
}: {
  id: number;
  current: string;
}) {
  const router = useRouter();
  const [pending, startTransition] = useTransition();

  function onClick() {
    const next = window.prompt("Rename conversation:", current);
    if (next === null) return;
    const trimmed = next.trim();
    if (!trimmed || trimmed === current) return;

    startTransition(async () => {
      const res = await fetch(`/api/conversations/${id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title: trimmed }),
      });
      if (!res.ok) {
        // eslint-disable-next-line no-alert
        alert(`Rename failed: HTTP ${res.status}`);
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
      data-testid={`rename-conversation-${id}`}
      aria-label={`Rename conversation ${id}`}
      title="Rename conversation"
      className="ml-2 rounded px-2 py-0.5 text-xs text-gray-500 hover:bg-blue-50 hover:text-blue-600 disabled:opacity-40"
    >
      {pending ? "…" : "✎"}
    </button>
  );
}
