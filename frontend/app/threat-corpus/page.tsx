import Layout from "@/components/Layout";
import ThreatCorpusSearch from "./search";
import { platformJson, type ThreatIndexMeta } from "@/lib/api";
import { formatDate } from "@/lib/formatters";

async function loadMeta(): Promise<ThreatIndexMeta | null> {
  try {
    return await platformJson<ThreatIndexMeta>("/api/internal/threat-rag/meta");
  } catch {
    // TODO: covered by EvalSubAgent — slice 10 will publish a meta endpoint.
    return null;
  }
}

export default async function ThreatCorpusPage() {
  const meta = await loadMeta();
  return (
    <Layout requireRole="admin">
      <header className="mb-4">
        <h1 className="text-xl font-semibold">Threat corpus</h1>
        <p className="text-sm text-gray-500">
          Admin-only. Search the threat-corpus chunks indexed by the slice 10
          refresher.
        </p>
      </header>

      <section className="mb-6 rounded border border-gray-200 dark:border-gray-800 bg-white dark:bg-black p-4 text-sm">
        <h2 className="font-semibold">Index metadata</h2>
        {meta ? (
          <dl className="mt-2 grid grid-cols-2 gap-x-4 gap-y-1 text-xs">
            <dt className="text-gray-500">Embedding model</dt>
            <dd className="font-mono">{meta.embedding_model}</dd>
            <dt className="text-gray-500">Total chunks</dt>
            <dd>{meta.total_chunks}</dd>
            <dt className="text-gray-500">Refreshed</dt>
            <dd>{formatDate(meta.refreshed_at)}</dd>
            <dt className="text-gray-500">Categories</dt>
            <dd>
              {meta.categories.map((c) => (
                <span key={c.category} className="mr-2">
                  <code>{c.category}</code> ({c.chunks})
                </span>
              ))}
            </dd>
          </dl>
        ) : (
          <p className="mt-2 text-xs text-gray-500">
            Index meta not available yet (slice 10 ships the refresher).
          </p>
        )}
      </section>

      <ThreatCorpusSearch />
    </Layout>
  );
}
