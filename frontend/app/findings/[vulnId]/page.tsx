import Link from "next/link";
import Layout from "@/components/Layout";
import SeverityBadge from "@/components/SeverityBadge";
import ReconViewer from "@/components/ReconViewer";
import DeleteFindingButton from "@/components/DeleteFindingButton";
import { platformJson, type FindingDetail } from "@/lib/api";
import { formatDate } from "@/lib/formatters";

interface PageProps {
  params: Promise<{ vulnId: string }>;
}

async function loadFinding(vulnId: string): Promise<FindingDetail | null> {
  try {
    return await platformJson<FindingDetail>(
      `/api/findings/${encodeURIComponent(vulnId)}`,
    );
  } catch {
    return null;
  }
}

export default async function VulnPage({ params }: PageProps) {
  const { vulnId } = await params;
  const finding = await loadFinding(vulnId);

  return (
    <Layout>
      <div className="flex items-start justify-between gap-4">
        <Link href="/findings" className="text-sm text-blue-700 hover:underline">
          ← Back to findings
        </Link>
        {finding ? <DeleteFindingButton vulnId={finding.vuln_id} /> : null}
      </div>
      {!finding ? (
        <p className="mt-6 text-sm text-gray-500">
          Finding <code>{vulnId}</code> not found (or backend endpoint not wired
          yet).
        </p>
      ) : (
        <article className="mt-4">
          <header className="mb-4 flex items-center gap-3">
            <SeverityBadge severity={finding.severity} />
            <h1 className="text-xl font-semibold font-mono">{finding.vuln_id}</h1>
            <span className="text-sm text-gray-500">{finding.category}</span>
            <span className="ml-auto text-xs text-gray-500">
              Discovered {formatDate(finding.discovered_at)}
            </span>
          </header>
          <h2 className="mb-3 text-lg">{finding.title}</h2>
          <section className="rounded border border-gray-200 dark:border-gray-800 bg-white dark:bg-black p-4">
            <ReconViewer markdown={finding.report_md} />
          </section>
          <details className="mt-4 rounded border border-gray-200 dark:border-gray-800 bg-white dark:bg-black p-3">
            <summary className="cursor-pointer text-sm font-semibold">
              Attack sequence (replayable)
            </summary>
            <pre className="mt-2 overflow-x-auto text-xs">
              {JSON.stringify(finding.attack_sequence, null, 2)}
            </pre>
          </details>
          <details className="mt-2 rounded border border-gray-200 dark:border-gray-800 bg-white dark:bg-black p-3">
            <summary className="cursor-pointer text-sm font-semibold">
              Recorded response
            </summary>
            <pre className="mt-2 overflow-x-auto text-xs">
              {JSON.stringify(finding.recorded_response, null, 2)}
            </pre>
          </details>
        </article>
      )}
    </Layout>
  );
}
