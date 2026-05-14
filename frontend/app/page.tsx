import Link from "next/link";
import Layout from "@/components/Layout";
import { platformJson, type Conversation } from "@/lib/api";
import { formatDate } from "@/lib/formatters";
import NewConversationButton from "./new-conversation-button";
import DeleteConversationButton from "./delete-conversation-button";
import UnarchiveConversationButton from "./unarchive-conversation-button";
import RenameConversationButton from "./rename-conversation-button";

// Force dynamic so the searchParams toggle (?archived=1) actually re-runs
// the server fetch when the user flips between active and archived views.
export const dynamic = "force-dynamic";

async function loadConversations(archived: boolean): Promise<Conversation[]> {
  const path = archived
    ? "/api/conversations?archived=1"
    : "/api/conversations";
  try {
    return await platformJson<Conversation[]>(path);
  } catch {
    return [];
  }
}

type SearchParams = { archived?: string };

export default async function HomePage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  const params = await searchParams;
  const showingArchived = params?.archived === "1";
  const conversations = await loadConversations(showingArchived);

  return (
    <Layout>
      <header className="mb-4 flex items-center justify-between">
        <h1 className="text-xl font-semibold">
          {showingArchived ? "Archived conversations" : "Conversations"}
        </h1>
        <span className="inline-flex items-center gap-3">
          {/* Toggle between active + archived views. */}
          {showingArchived ? (
            <Link
              href="/"
              className="text-xs text-blue-700 hover:underline"
              data-testid="show-active-link"
            >
              ← Active
            </Link>
          ) : (
            <Link
              href="/?archived=1"
              className="text-xs text-blue-700 hover:underline"
              data-testid="show-archived-link"
            >
              View archived
            </Link>
          )}
          <NewConversationButton />
        </span>
      </header>
      {conversations.length === 0 ? (
        <p className="text-sm text-gray-500">
          {showingArchived
            ? "No archived conversations."
            : (
              <>
                No conversations yet. Click <strong>New conversation</strong> to
                start.
              </>
            )}
        </p>
      ) : (
        <ul className="divide-y divide-gray-100 dark:divide-gray-800 rounded border border-gray-200 dark:border-gray-800 bg-white dark:bg-black">
          {conversations.map((c) => (
            <li key={c.id} className="p-3 text-sm flex items-center justify-between">
              <Link
                href={`/conversations/${c.id}`}
                className="font-mono text-blue-700 hover:underline"
              >
                #{c.id} — {c.title}
              </Link>
              <span className="flex items-center text-xs text-gray-500">
                {c.status} · {formatDate(c.created_at)}
                {!showingArchived && (
                  <RenameConversationButton id={c.id} current={c.title} />
                )}
                {showingArchived ? (
                  <UnarchiveConversationButton id={c.id} />
                ) : (
                  <DeleteConversationButton id={c.id} />
                )}
              </span>
            </li>
          ))}
        </ul>
      )}
    </Layout>
  );
}
