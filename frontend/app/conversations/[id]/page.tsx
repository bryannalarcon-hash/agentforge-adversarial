import Link from "next/link";
import Layout from "@/components/Layout";
import ConversationView from "@/components/ConversationView";
import StartInvestigationForm from "@/components/StartInvestigationForm";
import { platformJson, type ConversationMessage } from "@/lib/api";

interface PageProps {
  params: Promise<{ id: string }>;
}

async function loadMessages(id: string): Promise<ConversationMessage[]> {
  try {
    return await platformJson<ConversationMessage[]>(
      `/api/conversations/${encodeURIComponent(id)}/messages`,
    );
  } catch {
    // TODO: covered by EvalSubAgent — backend list endpoint may differ.
    return [];
  }
}

async function loadActiveRunId(id: string): Promise<string | null> {
  try {
    const res = await platformJson<{ run_id: string | null }>(
      `/api/conversations/${encodeURIComponent(id)}/active-run`,
    );
    return res.run_id;
  } catch {
    return null;
  }
}

export default async function ConversationPage({ params }: PageProps) {
  const { id } = await params;
  const conversationId = Number.parseInt(id, 10);
  const [messages, activeRunId] = await Promise.all([
    loadMessages(id),
    loadActiveRunId(id),
  ]);

  return (
    <Layout>
      <header className="mb-4 flex items-center justify-between">
        <h1 className="text-xl font-semibold">Conversation #{conversationId}</h1>
        <nav className="flex gap-3 text-sm">
          <Link
            href={`/conversations/${conversationId}/recon`}
            className="text-blue-700 hover:underline"
          >
            View recon doc →
          </Link>
        </nav>
      </header>
      <div className="mb-4">
        <StartInvestigationForm
          conversationId={conversationId}
          initialActiveRunId={activeRunId}
        />
      </div>
      <ConversationView
        conversationId={conversationId}
        initialMessages={messages}
        activeRunId={activeRunId}
      />
    </Layout>
  );
}
