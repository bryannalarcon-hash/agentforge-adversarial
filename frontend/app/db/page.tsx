import Layout from "@/components/Layout";
import { platformJson } from "@/lib/api";
import DbBrowser from "./browser";

interface DbTableSummary {
  name: string;
  row_count: number;
}

async function loadTables(): Promise<DbTableSummary[]> {
  try {
    return await platformJson<DbTableSummary[]>("/api/admin/db/tables");
  } catch {
    return [];
  }
}

export default async function DbPage() {
  const tables = await loadTables();
  return (
    <Layout requireRole="admin">
      <header className="mb-4">
        <h1 className="text-xl font-semibold">Database viewer</h1>
        <p className="text-sm text-gray-500">
          Admin-only, read-only. Pick a table on the left to browse rows.
        </p>
      </header>
      <DbBrowser tables={tables} />
    </Layout>
  );
}
