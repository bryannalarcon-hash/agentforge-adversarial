import Link from "next/link";
import Layout from "@/components/Layout";
import { platformJson } from "@/lib/api";

interface PageProps {
  params: Promise<{ id: string }>;
}

interface RunReportDetail {
  report_id: string;
  run_id: string;
  md_path: string;
  json_path: string;
  total_cost_usd: number;
  markdown: string;
  sidecar_json: string;
}

async function loadReport(id: string): Promise<RunReportDetail | null> {
  try {
    return await platformJson<RunReportDetail>(
      `/api/run-reports/${encodeURIComponent(id)}`,
    );
  } catch {
    return null;
  }
}

export default async function RunReportPage({ params }: PageProps) {
  const { id } = await params;
  const report = await loadReport(id);

  if (!report) {
    return (
      <Layout>
        <p className="text-sm text-gray-500">
          Run report <code className="font-mono">{id}</code> not found.
        </p>
        <Link href="/" className="text-blue-700 hover:underline text-sm">
          ← Conversations
        </Link>
      </Layout>
    );
  }

  return (
    <Layout>
      <header className="mb-4">
        <h1 className="text-xl font-semibold">{report.report_id}</h1>
        <div className="mt-1 text-xs text-gray-500 flex gap-4">
          <span>
            run: <span className="font-mono">{report.run_id}</span>
          </span>
          <span>cost: ${report.total_cost_usd.toFixed(4)}</span>
          <span>md_path: <span className="font-mono">{report.md_path}</span></span>
        </div>
      </header>
      <article
        className="rounded border border-gray-200 dark:border-gray-800 bg-white dark:bg-black p-4 prose prose-sm max-w-none dark:prose-invert overflow-x-auto"
        data-testid="run-report-markdown"
      >
        {report.markdown ? (
          <pre className="whitespace-pre-wrap font-mono text-xs">
            {report.markdown}
          </pre>
        ) : (
          <p className="text-gray-500">
            (markdown body not readable — file may have been pruned)
          </p>
        )}
      </article>
      {report.sidecar_json ? (
        <details className="mt-4 rounded border border-gray-200 dark:border-gray-800 bg-white dark:bg-black p-3">
          <summary className="cursor-pointer text-xs text-gray-600">
            JSON sidecar
          </summary>
          <pre className="mt-2 overflow-auto rounded bg-gray-100 dark:bg-gray-900 p-2 text-[10px]">
            {report.sidecar_json}
          </pre>
        </details>
      ) : null}
    </Layout>
  );
}
