import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AiAnalystPage } from "@/features/analyst/AiAnalystPage";
import { AuthProvider } from "@/features/auth/AuthContext";
import { ThreatIntelligencePage } from "@/features/intelligence/ThreatIntelligencePage";

const MOCK_USER = {
  id: "u-1",
  email: "owner@aegisgraph.example",
  full_name: "Demo Owner",
  is_active: true,
  is_verified: true,
  default_workspace_id: "ws-1",
  created_at: "2026-12-01T00:00:00Z",
};

const MOCK_WORKSPACES = [
  {
    id: "ws-1",
    name: "AegisGraph Demo Environment",
    slug: "aegisgraph-demo",
    description: null,
    is_archived: false,
    archived_at: null,
    created_by: "u-1",
    created_at: "2026-12-01T00:00:00Z",
    updated_at: "2026-12-01T00:00:00Z",
    my_role: "owner",
    member_count: 1,
    asset_count: 3,
  },
];

const MOCK_CORRELATION = {
  id: "cor-1",
  workspace_id: "ws-1",
  correlation_fingerprint: "fp-cor-1",
  correlation_type: "kev_on_attack_path",
  title: "Exploitable CVE-2021-44228 along attack path 'Gateway -> DB'",
  summary: "CISA KEV vulnerability on gateway enables hop 1.",
  severity: "critical",
  confidence: 0.96,
  evidence_classification: "verified_intelligence",
  status: "active",
  asset_id: "a1",
  vulnerability_id: "v1",
  detection_id: null,
  attack_path_id: "ap1",
  cve_ids_json: ["CVE-2021-44228"],
  mitre_technique_ids_json: ["T1190"],
  threat_actors_json: [],
  evidence_refs_json: [{ type: "vulnerability", id: "v1" }],
  provenance_json: { sources: ["cisa_kev", "attack_paths"] },
  analyst_notes: null,
  first_seen_at: "2026-12-12T00:00:00Z",
  last_seen_at: "2026-12-12T00:00:00Z",
  source_freshness_at: "2026-12-12T00:00:00Z",
  created_at: "2026-12-12T00:00:00Z",
  updated_at: "2026-12-12T00:00:00Z",
};

const MOCK_OVERVIEW = {
  workspace_id: "ws-1",
  total_correlations: 1,
  active_correlations: 1,
  verified_count: 1,
  inferred_count: 0,
  contextual_count: 0,
  critical_or_high_count: 1,
  kev_correlated_count: 1,
  unique_cves_count: 1,
  unique_mitre_techniques_count: 1,
  threat_context_catalog_count: 1,
  latest_sync_run: {
    id: "run-1",
    workspace_id: "ws-1",
    triggered_by: "u-1",
    celery_task_id: null,
    status: "completed",
    include_external_refresh: false,
    correlations_created: 1,
    correlations_updated: 0,
    provider_statuses: {},
    stale_warnings: ["NVD catalog exceeds configured cache TTL."],
    error_message: null,
    started_at: "2026-12-12T00:00:00Z",
    completed_at: "2026-12-12T00:00:01Z",
    duration_ms: 42,
    created_at: "2026-12-12T00:00:00Z",
  },
  provider_freshness: {},
  top_correlations: [MOCK_CORRELATION],
};

const MOCK_CITATION = {
  citation_id: "VUL-abc12345",
  source_type: "vulnerability",
  source_id: "v1",
  title: "CVE-2021-44228 Log4Shell",
  relevance_score: 0.94,
  is_verified_fact: true,
  snippet: "CISA KEV Log4j2 JNDI flaw on gateway.",
  route_path: "/vulnerabilities/v1",
  injection_sanitized: false,
};

const MOCK_SESSION = {
  id: "sess-1",
  workspace_id: "ws-1",
  created_by: "u-1",
  title: "Gateway Investigation",
  focus_entity_type: null,
  focus_entity_id: null,
  summary_text: "Latest query: exposure (1 citation(s))",
  status: "active",
  created_at: "2026-12-12T00:00:00Z",
  updated_at: "2026-12-12T00:00:00Z",
};

function setupFetchMock() {
  const fetchSpy = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input.toString();
    const method = init?.method ?? "GET";

    if (url.endsWith("/api/v1/auth/refresh")) {
      return new Response(
        JSON.stringify({
          access_token: "tok",
          token_type: "bearer",
          expires_in: 900,
          user: MOCK_USER,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (url.endsWith("/api/v1/workspaces") || url.includes("/api/v1/workspaces?include_archived")) {
      return new Response(JSON.stringify(MOCK_WORKSPACES), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url.includes("/intel/overview")) {
      return new Response(JSON.stringify(MOCK_OVERVIEW), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url.includes("/intel/correlations/cor-1") && method === "PATCH") {
      return new Response(
        JSON.stringify({ ...MOCK_CORRELATION, status: "acknowledged" }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (url.includes("/intel/correlations")) {
      return new Response(
        JSON.stringify({ items: [MOCK_CORRELATION], total: 1, page: 1, page_size: 40 }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (url.includes("/analyst/status")) {
      return new Response(
        JSON.stringify({
          workspace_id: "ws-1",
          embedding_model: "sentence-transformers/all-MiniLM-L6-v2",
          total_indexed_chunks: 12,
          counts_by_type: { vulnerability: 3 },
          last_indexed_at: "2026-12-12T00:00:00Z",
          llm_provider: "openrouter",
          llm_model: "openai/gpt-4o-mini",
          llm_configured: false,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (url.endsWith("/analyst/sessions")) {
      return new Response(JSON.stringify([MOCK_SESSION]), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url.endsWith("/analyst/sessions/sess-1/ask/stream") && method === "POST") {
      const sse =
        'event: citations\ndata: [{"citation_id":"VUL-abc12345","source_type":"vulnerability","source_id":"vuln-1","title":"CVE-2021-44228 Log4Shell","relevance_score":0.94,"is_verified_fact":true,"snippet":"Log4Shell evidence","route_path":"/vulnerabilities/vuln-1","injection_sanitized":false}]\n\n' +
        'event: token\ndata: {"delta":"### Verified Evidence\\n- **[VUL-abc12345] CVE-2021-44228**"}\n\n' +
        'event: done\ndata: {"assistant_message":{"response_mode":"extractive_fallback","citations_json":[]},"retrieved_citations":[]}\n\n';
      return new Response(sse, {
        status: 200,
        headers: { "content-type": "text/event-stream" },
      });
    }
    if (url.endsWith("/analyst/sessions/sess-1/ask") && method === "POST") {
      const asstMsg = {
        id: "m-2",
        workspace_id: "ws-1",
        session_id: "sess-1",
        role: "assistant",
        content: "### Verified Evidence\n- **[VUL-abc12345] CVE-2021-44228**",
        response_mode: "extractive_fallback",
        provider_name: "openrouter",
        model_name: "extractive-grounded-v1",
        citations_json: [MOCK_CITATION],
        grounding_summary_json: { grounding_passed: true },
        recommendations_json: [{ title: "Patch log4j-core", category: "advisory" }],
        confidence: 0.94,
        latency_ms: 35,
        token_usage_json: {},
        created_at: "2026-12-12T00:01:00Z",
      };
      return new Response(
        JSON.stringify({
          session: MOCK_SESSION,
          user_message: { ...asstMsg, id: "m-1", role: "user", content: "What is top risk?" },
          assistant_message: asstMsg,
          retrieved_citations: [MOCK_CITATION],
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (url.endsWith("/analyst/sessions/sess-1")) {
      return new Response(JSON.stringify({ ...MOCK_SESSION, messages: [] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    return new Response(JSON.stringify({ detail: "Not found" }), { status: 404 });
  });
  vi.stubGlobal("fetch", fetchSpy);
}

describe("Phase 8 Threat Correlation & AI Security Analyst UI", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    sessionStorage.clear();
  });

  it("renders correlation explorer, stale feed warning, and status updates", async () => {
    setupFetchMock();
    const user = userEvent.setup();

    render(
      <MemoryRouter initialEntries={["/intelligence"]}>
        <AuthProvider>
          <Routes>
            <Route path="/intelligence" element={<ThreatIntelligencePage />} />
          </Routes>
        </AuthProvider>
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(
        screen.getAllByText(/Exploitable CVE-2021-44228 along attack path/i).length,
      ).toBeGreaterThanOrEqual(1);
    });
    expect(screen.getByText("NVD catalog exceeds configured cache TTL.")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Mark acknowledged" }));
    await waitFor(() => {
      expect(screen.getByText(/Correlation status updated to 'acknowledged'/i)).toBeInTheDocument();
    });
  });

  it("renders AI Security Analyst, submits grounded question, and inspects citations", async () => {
    setupFetchMock();
    const user = userEvent.setup();

    render(
      <MemoryRouter initialEntries={["/analyst"]}>
        <AuthProvider>
          <Routes>
            <Route path="/analyst" element={<AiAnalystPage />} />
          </Routes>
        </AuthProvider>
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getAllByText("Gateway Investigation").length).toBeGreaterThanOrEqual(1);
    });

    await user.type(screen.getByLabelText("Ask AI Security Analyst"), "What is top risk?");
    await user.click(screen.getByRole("button", { name: /Ask Analyst/i }));

    await waitFor(() => {
      expect(screen.getByText("CVE-2021-44228 Log4Shell")).toBeInTheDocument();
    });
    expect(screen.getByText("Verified Record")).toBeInTheDocument();
  });
});
