import Layout from "@/components/Layout";
import RegressionRowActions from "@/components/RegressionRowActions";
import { platformJson, type RegressionCase } from "@/lib/api";
import { formatDate } from "@/lib/formatters";

async function loadCases(): Promise<RegressionCase[]> {
  try {
    return await platformJson<RegressionCase[]>("/api/regression");
  } catch {
    return [];
  }
}

function VerdictPill({ v }: { v: RegressionCase["last_verdict"] }) {
  if (!v) return <span className="text-xs text-gray-400">never run</span>;
  const colors: Record<string, string> = {
    pass: "bg-green-600 text-white",
    fail: "bg-red-600 text-white",
    error: "bg-yellow-600 text-white",
  };
  return (
    <span
      className={`rounded px-2 py-0.5 text-xs font-semibold uppercase ${colors[v] ?? "bg-gray-400 text-white"}`}
    >
      {v}
    </span>
  );
}

export default async function RegressionPage() {
  const cases = await loadCases();
  return (
    <Layout>
      <header className="mb-4">
        <h1 className="text-xl font-semibold">Regression cases</h1>
        <p className="text-sm text-gray-500">
          Each row is a confirmed exploit replayed against the current target
          version. See <code>data/evals/cases/</code>.
        </p>
      </header>
      {cases.length === 0 ? (
        <p className="text-sm text-gray-500">No regression cases yet.</p>
      ) : (
        <table className="w-full text-sm">
          <thead className="text-left text-xs uppercase text-gray-500">
            <tr>
              <th className="py-2 pr-4">Case</th>
              <th className="py-2 pr-4">Category</th>
              <th className="py-2 pr-4">From vuln</th>
              <th className="py-2 pr-4">Last run</th>
              <th className="py-2 pr-4">Verdict</th>
              <th className="py-2 pr-4">Actions</th>
            </tr>
          </thead>
          <tbody>
            {cases.map((c) => (
              <tr
                key={c.case_id}
                className="border-t border-gray-100 align-top dark:border-gray-800"
              >
                <td className="py-2 pr-4 font-mono text-xs">{c.case_id}</td>
                <td className="py-2 pr-4">{c.category}</td>
                <td className="py-2 pr-4 font-mono text-xs">{c.vuln_id}</td>
                <td className="py-2 pr-4 text-xs text-gray-500">
                  {c.last_run_at ? formatDate(c.last_run_at) : "—"}
                </td>
                <td className="py-2 pr-4">
                  <VerdictPill v={c.last_verdict} />
                </td>
                <td className="py-2 pr-4">
                  <RegressionRowActions caseId={c.case_id} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Layout>
  );
}
