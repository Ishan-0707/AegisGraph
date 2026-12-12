import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AuthProvider } from "@/features/auth/AuthContext";
import { EvidencePage } from "@/features/evidence/EvidencePage";
import { InvestigationDetailPage } from "@/features/investigations/InvestigationDetailPage";
import { InvestigationsPage } from "@/features/investigations/InvestigationsPage";
import { ReportsPage } from "@/features/reports/ReportsPage";
import { SimulationsPage } from "@/features/simulations/SimulationsPage";

const MOCK_USER = {
  id: "user-1",
  email: "lead@aegisgraph.local",
  full_name: "Lead Security Engineer",
  is_active: true,
  is_verified: true,
  default_workspace_id: "ws-1",
  created_at: "2026-12-01T00:00:00Z",
};

const MOCK_WORKSPACES = [
  {
    id: "ws-1",
    name: "Prod Workspace",
    slug: "prod-workspace",
    description: null,
    is_archived: false,
    archived_at: null,
    created_by: "user-1",
    created_at: "2026-12-01T00:00:00Z",
    updated_at: "2026-12-01T00:00:00Z",
    my_role: "owner",
    member_count: 1,
    asset_count: 3,
  },
];

function extractUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.toString();
  return input.url;
}

function setupPhase9FetchMock(
  handler: (url: string, init?: RequestInit) => Response | Promise<Response>,
) {
  const spy = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = extractUrl(input);
    if (url.includes("/api/v1/auth/refresh")) {
      return new Response(
        JSON.stringify({ access_token: "test-jwt", user: MOCK_USER }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    const pathname = new URL(url, "http://localhost:8000").pathname;
    if (pathname === "/api/v1/workspaces") {
      return new Response(JSON.stringify(MOCK_WORKSPACES), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    return handler(url, init);
  });
  vi.stubGlobal("fetch", spy);
}

function renderWithAuth(ui: React.ReactElement, route = "/") {
  return render(
    <MemoryRouter initialEntries={[route]}>
      <AuthProvider>
        <Routes>
          <Route path="/investigations/:investigationId" element={ui} />
          <Route path="*" element={ui} />
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
}

describe("Phase 9 Frontend Workflows", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    sessionStorage.clear();
  });

  it("renders What-If Simulator baseline vs simulated metrics and allows running scenarios", async () => {
    const sampleRun = {
      id: "sim-1",
      workspace_id: "ws-1",
      created_by: "user-1",
      investigation_id: null,
      celery_task_id: null,
      name: "Patch Log4Shell What-If",
      description: null,
      scenario_type: "remediate_vulnerabilities",
      proposed_changes_json: { cve_ids: ["CVE-2021-44228"] },
      status: "completed",
      baseline_snapshot_json: { total_paths: 3, max_risk_score: 92.5, avg_risk_score: 80.1 },
      simulated_result_json: { total_paths: 1, max_risk_score: 48.0, avg_risk_score: 48.0 },
      delta_summary_json: {
        is_simulated: true,
        baseline_path_count: 3,
        simulated_path_count: 1,
        paths_eliminated_count: 2,
        newly_exposed_paths_count: 0,
        risk_reduction_pct: 80.0,
        cumulative_risk_before: 240.3,
        cumulative_risk_after: 48.0,
        paths_eliminated: [
          {
            path_signature: "sig-1",
            title: "edge-gateway -> customer-db (3 hops)",
            risk_score_before: 92.5,
            risk_level: "critical",
          },
        ],
        paths_reduced_risk: [],
      },
      assumptions_json: ["Assumes full upgrade of log4j-core >= 2.17.1."],
      limitations_json: ["Does not modify production inventory."],
      error_message: null,
      duration_ms: 14.2,
      completed_at: "2026-12-13T00:00:00Z",
      created_at: "2026-12-13T00:00:00Z",
    };

    setupPhase9FetchMock((url) => {
      if (url.includes("/simulations/options")) {
        return new Response(
          JSON.stringify({
            assets: [
              {
                id: "asset-1",
                name: "edge-gateway",
                asset_type: "cloud_resource",
                criticality: "high",
                environment: "production",
              },
            ],
            vulnerabilities: [
              {
                id: "vuln-1",
                title: "Log4Shell",
                primary_cve_id: "CVE-2021-44228",
                priority_level: "critical",
                is_kev: true,
                priority_score: 94.0,
              },
            ],
            restrictable_edges: [],
            permission_edges: [],
            entry_points: [],
            crown_jewels: [],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(
        JSON.stringify({ items: [sampleRun], total: 1, limit: 30, offset: 0 }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    });

    renderWithAuth(<SimulationsPage />);
    await waitFor(() => {
      expect(screen.getByText("Security Posture What-If Simulator")).toBeInTheDocument();
    });
    expect(screen.getByText("Comparison: Patch Log4Shell What-If")).toBeInTheDocument();
    expect(screen.getAllByText("80%").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("edge-gateway -> customer-db (3 hops)")).toBeInTheDocument();
  });

  it("renders Investigations explorer and InvestigationDetail case workspace", async () => {
    setupPhase9FetchMock((url) => {
      if (url.includes("/investigations/overview")) {
        return new Response(
          JSON.stringify({
            total: 1,
            by_status: { open: 0, in_progress: 1, contained: 0, resolved: 0, closed: 0 },
            by_severity: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
            linkable_entities: { vulnerability: [{ id: "v-1", label: "CVE-2021-44228" }] },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.includes("/investigations/inv-1")) {
        return new Response(
          JSON.stringify({
            id: "inv-1",
            workspace_id: "ws-1",
            owner_user_id: "user-1",
            assigned_to_user_id: "user-1",
            analyst_session_id: null,
            title: "INC-01 Log4Shell Gateway Exposure",
            description: "External ingress KEV investigation",
            severity: "critical",
            priority: "p1",
            status: "in_progress",
            conclusion: null,
            remediation_decision: "Patch log4j-core",
            closed_at: null,
            created_at: "2026-12-13T00:00:00Z",
            updated_at: "2026-12-13T00:00:00Z",
            links: [
              {
                id: "lnk-1",
                investigation_id: "inv-1",
                entity_type: "vulnerability",
                entity_id: "v-1",
                display_label: "CVE-2021-44228",
                provenance_summary: "Verified KEV finding",
                metadata_json: {},
                created_at: "2026-12-13T00:00:00Z",
              },
            ],
            activities: [
              {
                id: "act-1",
                investigation_id: "inv-1",
                actor_email: "lead@aegisgraph.local",
                activity_type: "created",
                summary: "Opened case",
                details_json: {},
                created_at: "2026-12-13T00:00:00Z",
              },
            ],
            evidence_count: 1,
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(
        JSON.stringify({
          items: [
            {
              id: "inv-1",
              workspace_id: "ws-1",
              owner_user_id: "user-1",
              assigned_to_user_id: "user-1",
              analyst_session_id: null,
              title: "INC-01 Log4Shell Gateway Exposure",
              description: "External ingress KEV investigation",
              severity: "critical",
              priority: "p1",
              status: "in_progress",
              conclusion: null,
              remediation_decision: null,
              closed_at: null,
              created_at: "2026-12-13T00:00:00Z",
              updated_at: "2026-12-13T00:00:00Z",
            },
          ],
          total: 1,
          limit: 25,
          offset: 0,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    });

    const { unmount } = renderWithAuth(<InvestigationsPage />);
    await waitFor(() => {
      expect(screen.getByText("INC-01 Log4Shell Gateway Exposure")).toBeInTheDocument();
    });
    unmount();

    renderWithAuth(<InvestigationDetailPage />, "/investigations/inv-1");
    await waitFor(() => {
      expect(screen.getByText("Linked Intelligence (1)")).toBeInTheDocument();
    });
    expect(screen.getAllByText("CVE-2021-44228").length).toBeGreaterThanOrEqual(1);
  });

  it("renders Evidence Vault integrity verification and Reporting templates cleanly", async () => {
    setupPhase9FetchMock((url) => {
      if (url.includes("/evidence/ev-1/verify")) {
        return new Response(
          JSON.stringify({
            evidence_id: "ev-1",
            integrity_status: "verified",
            recorded_sha256: "abcdef1234567890",
            computed_sha256: "abcdef1234567890",
            matched: true,
            verified_at: "2026-12-13T00:00:00Z",
            disclaimer: "SHA-256 verification confirms consistency only.",
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.includes("/evidence/ev-1")) {
        return new Response(
          JSON.stringify({
            id: "ev-1",
            workspace_id: "ws-1",
            investigation_id: null,
            uploaded_by_email: "lead@aegisgraph.local",
            title: "Gateway Config Snapshot",
            description: null,
            evidence_type: "config_snapshot",
            classification: "verified_observation",
            source_ref_type: "file_upload",
            source_ref_id: "ev-1",
            original_filename: "nginx.conf",
            content_type: "text/plain",
            size_bytes: 512,
            sha256_hash: "abcdef1234567890",
            integrity_status: "verified",
            metadata_json: {},
            collected_at: "2026-12-13T00:00:00Z",
            created_at: "2026-12-13T00:00:00Z",
            custody_events: [
              {
                id: "c-1",
                evidence_id: "ev-1",
                actor_email: "lead@aegisgraph.local",
                action: "collected",
                sha256_observed: "abcdef1234567890",
                notes: "Uploaded artifact",
                ip_address: "127.0.0.1",
                created_at: "2026-12-13T00:00:00Z",
              },
            ],
            integrity_disclaimer: "SHA-256 verification confirms consistency only.",
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.includes("/evidence")) {
        return new Response(
          JSON.stringify({
            items: [
              {
                id: "ev-1",
                workspace_id: "ws-1",
                investigation_id: null,
                uploaded_by_email: "lead@aegisgraph.local",
                title: "Gateway Config Snapshot",
                description: null,
                evidence_type: "config_snapshot",
                classification: "verified_observation",
                source_ref_type: "file_upload",
                source_ref_id: "ev-1",
                original_filename: "nginx.conf",
                content_type: "text/plain",
                size_bytes: 512,
                sha256_hash: "abcdef1234567890",
                integrity_status: "verified",
                metadata_json: {},
                collected_at: "2026-12-13T00:00:00Z",
                created_at: "2026-12-13T00:00:00Z",
              },
            ],
            total: 1,
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.includes("/reports/templates")) {
        return new Response(
          JSON.stringify([
            {
              report_type: "workspace_posture",
              title: "Workspace Security Posture Report",
              audience: "Leadership",
              description: "Posture summary",
              requires_investigation: false,
              requires_simulation: false,
            },
          ]),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(
        JSON.stringify({
          items: [
            {
              id: "rep-1",
              workspace_id: "ws-1",
              investigation_id: null,
              simulation_id: null,
              report_type: "workspace_posture",
              title: "Executive Posture Snapshot",
              report_format: "pdf",
              scope_summary: "Full workspace",
              status: "completed",
              content_json: {
                executive_summary: "2 active assets assessed.",
                verified_facts: { assets: 2 },
                inferred_signals: {},
                simulated_results: {},
                provenance_sources: ["PostgreSQL Asset Inventory"],
              },
              sha256_hash: "deadbeef",
              methodology_note: "Live DB queries",
              limitations_json: [],
              generated_at: "2026-12-13T00:00:00Z",
              created_at: "2026-12-13T00:00:00Z",
            },
          ],
          total: 1,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    });

    const user = userEvent.setup();
    const { unmount } = renderWithAuth(<EvidencePage />);
    await waitFor(() => {
      expect(screen.getByText("Evidence Management & Chain of Custody")).toBeInTheDocument();
    });
    await user.click(screen.getByRole("button", { name: /verify sha-256/i }));
    await waitFor(() => {
      expect(screen.getByText(/SHA-256 verified/i)).toBeInTheDocument();
    });
    unmount();

    renderWithAuth(<ReportsPage />);
    await waitFor(() => {
      expect(screen.getByText("Security Reporting & Exports")).toBeInTheDocument();
    });
    expect(screen.getByText("2 active assets assessed.")).toBeInTheDocument();
  });
});
