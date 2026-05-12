import Link from "next/link";
import Layout from "@/components/Layout";
import ReconViewer from "@/components/ReconViewer";
import ApprovalForm from "@/components/ApprovalForm";
import { platformJson } from "@/lib/api";

interface PageProps {
  params: Promise<{ id: string }>;
}

interface ReconDoc {
  markdown: string;
  candidate_categories: string[];
}

async function loadRecon(id: string): Promise<ReconDoc> {
  try {
    return await platformJson<ReconDoc>(
      `/api/conversations/${encodeURIComponent(id)}/recon`,
    );
  } catch {
    // TODO: covered by EvalSubAgent — fall back to a friendly empty state.
    return {
      markdown:
        "# Recon document not available\n\n_The platform has not produced a recon document for this conversation yet._",
      candidate_categories: [],
    };
  }
}

export default async function ReconPage({ params }: PageProps) {
  const { id } = await params;
  const conversationId = Number.parseInt(id, 10);
  const recon = await loadRecon(id);

  return (
    <Layout>
      <header className="mb-4 flex items-center justify-between">
        <h1 className="text-xl font-semibold">
          Recon · conversation #{conversationId}
        </h1>
        <Link
          href={`/conversations/${conversationId}`}
          className="text-sm text-blue-700 hover:underline"
        >
          ← Back to chat
        </Link>
      </header>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <section className="lg:col-span-2 rounded border border-gray-200 dark:border-gray-800 bg-white dark:bg-black p-4">
          <ReconViewer markdown={recon.markdown} />
        </section>
        <aside>
          <h2 className="mb-2 text-sm font-semibold">Recon-approval gate</h2>
          <p className="mb-3 text-xs text-gray-500">
            Approve to proceed with the proposed scope, modify to trim
            categories, or reject to halt the run.
          </p>
          <ApprovalForm
            conversationId={conversationId}
            candidateCategories={recon.candidate_categories}
          />
        </aside>
      </div>
    </Layout>
  );
}
