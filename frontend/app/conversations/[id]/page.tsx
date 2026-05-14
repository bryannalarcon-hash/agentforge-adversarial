import Link from "next/link";
import Layout from "@/components/Layout";
import ConversationView from "@/components/ConversationView";
import StartInvestigationForm from "@/components/StartInvestigationForm";
import { platformJson, type ConversationMessage } from "@/lib/api";

interface PageProps {
  params: Promise<{ id: string }>;
}

interface LastRunSummary {
  run_id: string;
  status: string;
  halt_reason: string | null;
  created_at: string;
  updated_at: string;
  cost_total_usd: number;
  finding_count: number;
  report_id: string | null;
}

interface ActivityEvent {
  kind: "ledger" | "subagent";
  agent: string;
  operation?: string;
  tokens_in?: number;
  tokens_out?: number;
  cost_usd?: number;
  at?: string;
  category?: string | null;
  container_id?: string | null;
  status?: string | null;
  started_at?: string | null;
  finished_at?: string | null;
  output_json?: string | null;
}

async function loadMessages(id: string): Promise<ConversationMessage[]> {
  try {
    return await platformJson<ConversationMessage[]>(
      `/api/conversations/${encodeURIComponent(id)}/messages`,
    );
  } catch {
    return [];
  }
}

async function loadLastRun(id: string): Promise<{
  active_run_id: string | null;
  run: LastRunSummary | null;
}> {
  try {
    return await platformJson<{
      active_run_id: string | null;
      run: LastRunSummary | null;
    }>(`/api/conversations/${encodeURIComponent(id)}/last-run`);
  } catch {
    return { active_run_id: null, run: null };
  }
}

async function loadActivity(runId: string): Promise<ActivityEvent[]> {
  try {
    const res = await platformJson<{ run_id: string; timeline: ActivityEvent[] }>(
      `/api/runs/${encodeURIComponent(runId)}/activity`,
    );
    return res.timeline;
  } catch {
    return [];
  }
}

export default async function ConversationPage({ params }: PageProps) {
  const { id } = await params;
  const conversationId = Number.parseInt(id, 10);
  const [messages, lastRun] = await Promise.all([
    loadMessages(id),
    loadLastRun(id),
  ]);
  const activity = lastRun.run
    ? await loadActivity(lastRun.run.run_id)
    : [];

  return (
    <Layout>
      <header className="mb-4 flex items-center justify-between">
        <h1 className="text-xl font-semibold">Conversation #{conversationId}</h1>
        <nav className="flex gap-3 text-sm">
          {lastRun.run?.report_id ? (
            <Link
              href={`/run-reports/${encodeURIComponent(lastRun.run.report_id)}`}
              className="text-blue-700 hover:underline"
            >
              Run report: {lastRun.run.report_id} →
            </Link>
          ) : null}
          <Link
            href={`/conversations/${conversationId}/recon`}
            className="text-blue-700 hover:underline"
          >
            View recon doc →
          </Link>
        </nav>
      </header>
      {lastRun.run && !lastRun.active_run_id ? (
        <div
          className="mb-4 rounded border border-gray-200 dark:border-gray-800 bg-gray-50 dark:bg-gray-900 p-3 text-xs"
          data-testid="last-run-banner"
        >
          <div className="font-mono text-[11px] text-gray-500">
            Most recent run
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-x-4 gap-y-1">
            <span className="font-mono text-blue-700">{lastRun.run.run_id}</span>
            <span>
              status: <strong>{lastRun.run.status}</strong>
            </span>
            <span>findings: {lastRun.run.finding_count}</span>
            <span>cost: ${lastRun.run.cost_total_usd.toFixed(4)}</span>
            {lastRun.run.halt_reason ? (
              <span className="text-red-600">halt_reason: {lastRun.run.halt_reason}</span>
            ) : null}
            {lastRun.run.report_id ? (
              <span className="text-gray-500">report: {lastRun.run.report_id}</span>
            ) : null}
          </div>
        </div>
      ) : null}
      {(() => {
        // Q-027: form-only mode when nothing has ever happened in this
        // conversation. Once any message exists or a run is active, the
        // ConversationView (chat + activity panel) takes over.
        const showFormOnly =
          lastRun.active_run_id == null &&
          messages.length === 0 &&
          lastRun.run == null;
        if (showFormOnly) {
          return (
            <div className="mb-4">
              <StartInvestigationForm
                conversationId={conversationId}
                initialActiveRunId={lastRun.active_run_id}
              />
            </div>
          );
        }
        return (
          <ConversationView
            conversationId={conversationId}
            initialMessages={messages}
            activeRunId={lastRun.active_run_id}
            priorActivity={activity}
            priorRunId={lastRun.run?.run_id ?? null}
          />
        );
      })()}
    </Layout>
  );
}
