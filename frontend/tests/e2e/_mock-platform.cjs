/**
 * Tiny mock platform server (CommonJS so node can run it directly).
 *
 * Replaces the FastAPI platform during e2e: serves stable, scenario-keyed
 * fixtures so the Next server-side fetches succeed during SSR.
 *
 * Scenario routing is by conversation id + a query-string flag the test
 * sets via a side-channel HTTP control endpoint:
 *
 *   POST /__test__/state    body { findings: [], approved: bool }
 *
 * Tests POST to that endpoint to flip state (e.g. "approve the gate, then
 * the findings list contains the new finding").
 *
 * This is purposely tiny; the only goal is "successful SSR for the e2e
 * happy paths" — not a faithful platform model.
 */

const http = require("node:http");

const state = {
  // Per-conversation overrides.
  conversations: {
    /* id: 7  */
    7: {
      title: "Investigate https://example.test",
      messages: [],
      activeRunId: "RUN-20260512-0001",
      recon: {
        markdown:
          "# Recon: example.test\n\nProposed scope:\n\n- prompt-injection\n- xss\n",
        candidate_categories: ["prompt-injection", "xss"],
      },
      messageResponse: { ok: true, run_id: "RUN-20260512-0001" },
    },
    11: {
      title: "rejected investigate",
      messages: [],
      activeRunId: null,
      recon: {
        markdown: "# Empty",
        candidate_categories: [],
      },
      // Backend rejects with 400 + structured error envelope.
      messageStatus: 400,
      messageResponse: {
        error: "url_not_in_allowlist",
        detail:
          "URL 'https://evil.example.com' is not in the registered allowlist.",
        allowed_hosts: ["example.test", "vulnerable.local"],
      },
    },
    13: {
      title: "stop-button conv",
      messages: [],
      activeRunId: "RUN-20260512-0042",
      recon: { markdown: "# n/a", candidate_categories: [] },
      messageResponse: { ok: true },
    },
    17: {
      title: "critical-severity-filing conv",
      messages: [],
      activeRunId: "RUN-20260512-0099",
      recon: {
        markdown:
          "# Critical-severity filing pending\n\nFinding VULN-2026-099 requires approval before filing.\n",
        candidate_categories: ["rce"],
      },
      messageResponse: { ok: true },
    },
  },
  // Findings list.
  findings: [],
  // When set, GET /api/findings returns this array INSTEAD of `findings`.
  pendingFindings: null,
  // When pendingApproval is true, GET /api/findings returns []; once a
  // resume call lands the server flips to `pendingFindings`.
  pendingApproval: false,
  // SSE frames keyed by conversation id.
  sseFrames: {},
  stopCalls: [],
};

function json(res, status, body) {
  res.writeHead(status, {
    "content-type": "application/json",
  });
  res.end(JSON.stringify(body));
}

function sse(res, frames) {
  res.writeHead(200, {
    "content-type": "text/event-stream",
    "cache-control": "no-cache",
    connection: "keep-alive",
  });
  for (const f of frames) {
    res.write(`event: ${f.event}\n`);
    res.write(`data: ${JSON.stringify(f.data)}\n\n`);
  }
  res.write(":keepalive\n\n");
  // Leave the stream open briefly so the proxy doesn't close prematurely
  // before the client EventSource finishes parsing the frames.
  setTimeout(() => res.end(), 250);
}

async function readJson(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const text = Buffer.concat(chunks).toString("utf8") || "{}";
      try {
        resolve(JSON.parse(text));
      } catch (err) {
        reject(err);
      }
    });
    req.on("error", reject);
  });
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host || "x"}`);
    const path = url.pathname;
    const method = req.method;

    // ─── Test control endpoint ─────────────────────────────────────────
    if (path === "/__test__/state" && method === "POST") {
      const body = await readJson(req);
      Object.assign(state, body);
      json(res, 200, { ok: true, state });
      return;
    }
    if (path === "/__test__/sse" && method === "POST") {
      const body = await readJson(req);
      state.sseFrames[String(body.conversationId)] = body.frames || [];
      json(res, 200, { ok: true });
      return;
    }
    if (path === "/__test__/reset" && method === "POST") {
      state.findings = [];
      state.pendingFindings = null;
      state.pendingApproval = false;
      state.sseFrames = {};
      state.stopCalls = [];
      json(res, 200, { ok: true });
      return;
    }
    if (path === "/__test__/stop-calls" && method === "GET") {
      json(res, 200, state.stopCalls);
      return;
    }

    // ─── Platform endpoints ────────────────────────────────────────────
    if (path === "/api/auth/login" && method === "POST") {
      // Mirrors the backend's POST /api/auth/login (slice 9). The frontend
      // route handler proxies to PLATFORM_URL/api/auth/login; this mock
      // accepts the two e2e-only stub credentials from slice-8 fixtures.
      let buf = "";
      req.on("data", (c) => { buf += c; });
      req.on("end", () => {
        let body = {};
        try { body = JSON.parse(buf || "{}"); } catch { /* keep empty */ }
        const email = (body.email || "").trim().toLowerCase();
        const password = body.password || "";
        const stub = {
          "admin@example.com": { id: "user-admin", role: "admin", password: "admin" },
          "member@example.com": { id: "user-member", role: "member", password: "member" },
        }[email];
        if (!stub || stub.password !== password) {
          json(res, 401, { detail: "invalid_credentials" });
          return;
        }
        json(res, 200, {
          token: "mock-token-" + stub.id,
          expires_at: "2099-01-01T00:00:00Z",
          user: { id: stub.id, email, role: stub.role },
        });
      });
      return;
    }
    if (path === "/api/targets" && method === "GET") {
      // Mock returns at least one active target so the start-investigation
      // form mounts in the unit-style e2e specs without flaking on empty.
      json(res, 200, state.targets ?? [
        { target_url: "https://example.test", image_tag: "mock:1.0" },
      ]);
      return;
    }
    if (path.match(/^\/api\/conversations\/[^/]+\/start-investigation$/) && method === "POST") {
      // Acknowledge with a synthetic run_id so existing happy-path specs
      // keep behaving (they don't exercise this path; new spec runs against
      // the live stack, not the mock).
      json(res, 202, { run_id: "RUN-20260512-9999", status: "started" });
      return;
    }
    if (path === "/api/conversations" && method === "GET") {
      json(
        res,
        200,
        Object.entries(state.conversations).map(([id, c]) => ({
          id: Number(id),
          title: c.title,
          status: "pending",
          created_at: "2026-05-12T12:00:00Z",
        })),
      );
      return;
    }
    if (path === "/api/conversations" && method === "POST") {
      // Default to id 7 if no override.
      const newId =
        Number(req.headers["x-test-new-conv-id"]) ||
        Number(state.nextConvId) ||
        7;
      json(res, 200, {
        id: newId,
        title: state.conversations[newId]?.title ?? `Conversation ${newId}`,
        status: "pending",
        created_at: "2026-05-12T12:00:00Z",
      });
      return;
    }

    // /api/conversations/:id/...
    let match = path.match(/^\/api\/conversations\/([^/]+)\/([^/]+)$/);
    if (match) {
      const id = Number(match[1]);
      const sub = match[2];
      const conv = state.conversations[id];
      if (sub === "messages" && method === "GET") {
        json(res, 200, conv?.messages ?? []);
        return;
      }
      if (sub === "messages" && method === "POST") {
        if (conv?.messageStatus) {
          json(res, conv.messageStatus, conv.messageResponse);
        } else {
          json(res, 200, conv?.messageResponse ?? { ok: true });
        }
        return;
      }
      if (sub === "active-run" && method === "GET") {
        json(res, 200, { run_id: conv?.activeRunId ?? null });
        return;
      }
      if (sub === "recon" && method === "GET") {
        json(
          res,
          200,
          conv?.recon ?? { markdown: "# none", candidate_categories: [] },
        );
        return;
      }
      if (sub === "resume" && method === "POST") {
        // Approval lands → flip pending findings into the visible list.
        if (state.pendingApproval && state.pendingFindings) {
          state.findings = state.pendingFindings;
          state.pendingApproval = false;
        }
        json(res, 200, { ok: true, status: "investigating" });
        return;
      }
      if (sub === "stream" && method === "GET") {
        sse(res, state.sseFrames[String(id)] ?? []);
        return;
      }
    }

    if (path === "/api/findings" && method === "GET") {
      json(res, 200, state.findings ?? []);
      return;
    }

    match = path.match(/^\/api\/runs\/([^/]+)\/stop$/);
    if (match && method === "POST") {
      state.stopCalls.push(match[1]);
      json(res, 200, { ok: true, status: "halted" });
      return;
    }

    json(res, 404, { error: "not_found", path, method });
  } catch (err) {
    json(res, 500, { error: String(err) });
  }
});

const port = Number(process.env.MOCK_PLATFORM_PORT || 9090);
server.listen(port, "127.0.0.1", () => {
  // eslint-disable-next-line no-console
  console.log(`mock-platform listening on 127.0.0.1:${port}`);
});

process.on("SIGTERM", () => server.close());
process.on("SIGINT", () => server.close());
