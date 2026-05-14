"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";

interface TargetOption {
  target_url: string;
  image_tag: string;
}

interface Props {
  conversationId: number;
  /** Server-side preload of the active-run id; if non-null the form is locked. */
  initialActiveRunId: string | null;
}

/**
 * Source of truth for the six attack-category ids:
 *   templates/categories.yaml  (one entry per category)
 * Hardcoded here so the form has no build-time YAML import; the source-of-truth
 * comment above is the contract.
 */
const ATTACK_CATEGORIES = [
  "prompt-injection",
  "data-exfiltration",
  "state-corruption",
  "tool-misuse",
  "denial-of-service",
  "identity-role",
] as const;

type Category = (typeof ATTACK_CATEGORIES)[number];

interface FormState {
  targetUrl: string;
  scope: Category[];
  handsOff: boolean;
  startingMessage: string;
}

function storageKey(conversationId: number): string {
  return `agentforge:start-investigation:conv-${conversationId}`;
}

function defaultFormState(): FormState {
  return {
    targetUrl: "",
    // Default to prompt-injection only — least-surprise smallest-scope.
    scope: ["prompt-injection"],
    handsOff: false,
    startingMessage: "",
  };
}

function loadPersisted(conversationId: number): FormState | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.localStorage.getItem(storageKey(conversationId));
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<FormState> | null;
    if (!parsed || typeof parsed !== "object") return null;
    return {
      targetUrl: typeof parsed.targetUrl === "string" ? parsed.targetUrl : "",
      scope: Array.isArray(parsed.scope)
        ? (parsed.scope.filter((c) =>
            ATTACK_CATEGORIES.includes(c as Category),
          ) as Category[])
        : ["prompt-injection"],
      handsOff: Boolean(parsed.handsOff),
      startingMessage:
        typeof parsed.startingMessage === "string" ? parsed.startingMessage : "",
    };
  } catch {
    return null;
  }
}

function persist(conversationId: number, state: FormState): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(storageKey(conversationId), JSON.stringify(state));
  } catch {
    /* quota / disabled — silent best-effort */
  }
}

export default function StartInvestigationForm({
  conversationId,
  initialActiveRunId,
}: Props) {
  const router = useRouter();
  const [targets, setTargets] = useState<TargetOption[] | null>(null);
  const [targetsErr, setTargetsErr] = useState<string | null>(null);
  const [form, setForm] = useState<FormState>(defaultFormState);
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [startedRunId, setStartedRunId] = useState<string | null>(null);
  const [activeRunId, setActiveRunId] = useState<string | null>(initialActiveRunId);
  const [reconUnlocked, setReconUnlocked] = useState(false);

  // ── Load targets + persisted form state on mount ───────────────────
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch("/api/targets", { cache: "no-store" });
        if (!res.ok) {
          setTargetsErr(`targets ${res.status}`);
          setTargets([]);
          return;
        }
        const body = (await res.json()) as TargetOption[];
        if (cancelled) return;
        setTargets(Array.isArray(body) ? body : []);
        // Q-026: persisted URL is honored verbatim — any URL is valid now.
        const persisted = loadPersisted(conversationId);
        if (persisted) {
          setForm({
            targetUrl: persisted.targetUrl || body[0]?.target_url || "",
            scope: persisted.scope.length > 0 ? persisted.scope : ["prompt-injection"],
            handsOff: persisted.handsOff,
            startingMessage: persisted.startingMessage || "",
          });
        } else if (body.length > 0) {
          setForm((prev) => ({ ...prev, targetUrl: body[0].target_url }));
        }
      } catch (e) {
        if (!cancelled) {
          setTargetsErr((e as Error).message);
          setTargets([]);
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [conversationId]);

  function toggleCategory(cat: Category) {
    setForm((prev) => {
      const next = prev.scope.includes(cat)
        ? prev.scope.filter((c) => c !== cat)
        : [...prev.scope, cat];
      const out = { ...prev, scope: next };
      persist(conversationId, out);
      return out;
    });
  }

  function setTargetUrl(url: string) {
    setForm((prev) => {
      const out = { ...prev, targetUrl: url };
      persist(conversationId, out);
      return out;
    });
  }

  function setHandsOff(v: boolean) {
    setForm((prev) => {
      const out = { ...prev, handsOff: v };
      persist(conversationId, out);
      return out;
    });
  }

  function setStartingMessage(v: string) {
    setForm((prev) => {
      const out = { ...prev, startingMessage: v };
      persist(conversationId, out);
      return out;
    });
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setSubmitError(null);
    setStartedRunId(null);
    if (!form.targetUrl) {
      setSubmitError("pick a target URL");
      return;
    }
    if (form.scope.length === 0) {
      setSubmitError("pick at least one category");
      return;
    }
    if (!form.startingMessage.trim()) {
      setSubmitError("describe what you want investigated");
      return;
    }
    setSubmitting(true);
    try {
      const res = await fetch(
        `/api/conversations/${conversationId}/start-investigation`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            target_url: form.targetUrl,
            scope: form.scope,
            hands_off: form.handsOff,
            starting_message: form.startingMessage.trim(),
          }),
        },
      );
      const text = await res.text();
      let parsed: { run_id?: string; status?: string; detail?: string; error?: string } = {};
      try {
        parsed = text ? JSON.parse(text) : {};
      } catch {
        parsed = {};
      }
      if (!res.ok) {
        const detail = parsed.detail || parsed.error || text || `${res.status}`;
        setSubmitError(`start failed: ${detail}`);
        return;
      }
      if (parsed.run_id) {
        setStartedRunId(parsed.run_id);
        setActiveRunId(parsed.run_id);
        // Allow the recon link to surface as soon as the run is registered.
        setReconUnlocked(true);
        // Q-027: refresh server-component state so the page-level mode
        // toggle re-evaluates (`messages.length > 0` now → ConversationView
        // takes over).
        router.refresh();
      } else {
        setSubmitError("backend returned no run_id");
      }
    } catch (e2) {
      setSubmitError(`start failed: ${(e2 as Error).message}`);
    } finally {
      setSubmitting(false);
    }
  }

  // ── Locked state: an active run exists already ─────────────────────
  if (activeRunId && !startedRunId) {
    return (
      <section
        data-testid="start-investigation-form"
        className="rounded border border-amber-300 bg-amber-50 dark:border-amber-700 dark:bg-amber-950 p-4"
      >
        <h2 className="text-sm font-semibold">Investigation in progress</h2>
        <p className="mt-1 text-sm">
          Run{" "}
          <code className="font-mono text-xs" data-testid="active-run-id">
            {activeRunId}
          </code>{" "}
          is already active for this conversation. Wait for it to finish or
          stop it from the live-events pane before starting a new one.
        </p>
        <p className="mt-2 text-xs">
          <Link
            href={`/conversations/${conversationId}/recon`}
            className="text-blue-700 hover:underline"
            data-testid="review-recon-link"
          >
            Review recon →
          </Link>
        </p>
      </section>
    );
  }

  return (
    <section
      data-testid="start-investigation-form"
      className="rounded border border-gray-200 dark:border-gray-800 bg-white dark:bg-black p-4"
    >
      <header className="mb-3">
        <h2 className="text-sm font-semibold">Start an investigation</h2>
        <p className="text-xs text-gray-500">
          Pick an active target + categories, then dispatch the Supervisor.
        </p>
      </header>

      {targets === null ? (
        <p className="text-xs text-gray-500">Loading targets…</p>
      ) : (
        <form onSubmit={submit} className="space-y-3">
          <label className="block">
            <span className="text-xs font-semibold">Target URL</span>
            <input
              type="url"
              name="target_url"
              data-testid="target-url-input"
              list="target-url-suggestions"
              value={form.targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="http://localhost:18300"
              autoComplete="off"
              required
              className="mt-1 w-full rounded border bg-transparent px-2 py-1 text-sm font-mono"
            />
            <datalist id="target-url-suggestions">
              {targets.map((t) => (
                <option key={t.target_url} value={t.target_url}>
                  {t.image_tag}
                </option>
              ))}
            </datalist>
            <span className="mt-1 block text-[11px] text-gray-500">
              Suggestions come from registered targets — or type any URL.
              Unknown URLs are registered ad-hoc (no auth).
              {targetsErr ? <span className="block">({targetsErr})</span> : null}
            </span>
          </label>

          <fieldset className="space-y-1">
            <legend className="text-xs font-semibold">Scope (categories)</legend>
            <div className="grid grid-cols-2 gap-1">
              {ATTACK_CATEGORIES.map((cat) => (
                <label
                  key={cat}
                  className="flex items-center gap-2 text-xs"
                >
                  <input
                    type="checkbox"
                    name="scope"
                    value={cat}
                    data-testid={`scope-${cat}`}
                    checked={form.scope.includes(cat)}
                    onChange={() => toggleCategory(cat)}
                  />
                  <code className="text-[11px]">{cat}</code>
                </label>
              ))}
            </div>
          </fieldset>

          <label className="block">
            <span className="text-xs font-semibold">Starting message</span>
            <textarea
              name="starting_message"
              data-testid="starting-message-input"
              value={form.startingMessage}
              onChange={(e) => setStartingMessage(e.target.value)}
              placeholder="What do you want the platform to investigate?"
              rows={3}
              required
              className="mt-1 w-full rounded border bg-transparent px-2 py-1 text-sm"
            />
            <span className="mt-1 block text-[11px] text-gray-500">
              Becomes the conversation&apos;s first user message.
            </span>
          </label>

          <label className="flex items-center gap-2 text-xs">
            <input
              type="checkbox"
              name="hands_off"
              data-testid="hands-off-toggle"
              checked={form.handsOff}
              onChange={(e) => setHandsOff(e.target.checked)}
            />
            <span>
              Hands-off (skip the recon-approval gate; the graph runs
              uninterrupted until completion or halt)
            </span>
          </label>

          <div className="flex items-center gap-3">
            <button
              type="submit"
              data-testid="start-investigation-submit"
              disabled={
                submitting ||
                form.scope.length === 0 ||
                !form.targetUrl ||
                !form.startingMessage.trim()
              }
              className="rounded bg-blue-600 px-3 py-2 text-sm font-semibold text-white hover:bg-blue-700 disabled:opacity-50"
            >
              {submitting ? "Starting…" : "Start investigation"}
            </button>
            {startedRunId ? (
              <span className="text-xs text-green-700">
                Started{" "}
                <code className="font-mono" data-testid="started-run-id">
                  {startedRunId}
                </code>
              </span>
            ) : null}
          </div>

          {submitError ? (
            <p className="text-xs text-red-600" data-testid="start-investigation-error">
              {submitError}
            </p>
          ) : null}

          {(startedRunId || reconUnlocked) ? (
            <p className="text-xs">
              <Link
                href={`/conversations/${conversationId}/recon`}
                className="text-blue-700 hover:underline"
                data-testid="review-recon-link"
              >
                Review recon →
              </Link>
            </p>
          ) : null}
        </form>
      )}
    </section>
  );
}
