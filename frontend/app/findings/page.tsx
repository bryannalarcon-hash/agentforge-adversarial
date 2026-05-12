import Layout from "@/components/Layout";
import FindingsTable from "@/components/FindingsTable";
import { platformJson, type FindingSummary } from "@/lib/api";

async function loadFindings(): Promise<FindingSummary[]> {
  try {
    return await platformJson<FindingSummary[]>("/api/findings");
  } catch {
    return [];
  }
}

export default async function FindingsPage() {
  const findings = await loadFindings();
  return (
    <Layout>
      <header className="mb-4">
        <h1 className="text-xl font-semibold">Findings</h1>
        <p className="text-sm text-gray-500">
          Sorted by severity. Click a row for the full vulnerability report.
        </p>
      </header>
      <div className="rounded border border-gray-200 dark:border-gray-800 bg-white dark:bg-black p-3 overflow-x-auto">
        <FindingsTable findings={findings} />
      </div>
    </Layout>
  );
}
