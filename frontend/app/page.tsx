import Link from "next/link";
import Layout from "@/components/Layout";
import { platformJson, type Conversation } from "@/lib/api";
import { formatDate } from "@/lib/formatters";
import NewConversationButton from "./new-conversation-button";
import DeleteConversationButton from "./delete-conversation-button";

async function loadConversations(): Promise<Conversation[]> {
  try {
    return await platformJson<Conversation[]>("/api/conversations");
  } catch {
    // Backend list endpoint may not yet exist — show empty state instead
    // of a 500 page. TODO: covered by EvalSubAgent once /api/conversations
    // is shipped (slice 8 backend follow-up).
    return [];
  }
}

export default async function HomePage() {
  const conversations = await loadConversations();
  return (
    <Layout>
      <header className="mb-4 flex items-center justify-between">
        <h1 className="text-xl font-semibold">Conversations</h1>
        <NewConversationButton />
      </header>
      {conversations.length === 0 ? (
        <p className="text-sm text-gray-500">
          No conversations yet. Click <strong>New conversation</strong> to start.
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
                <DeleteConversationButton id={c.id} />
              </span>
            </li>
          ))}
        </ul>
      )}
    </Layout>
  );
}
