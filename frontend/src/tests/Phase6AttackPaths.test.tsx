import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { App } from "@/app/App";

const SESSION_ANALYST = {
  access_token: "analyst-token",
  token_type: "bearer",
  expires_in: 900,
  user: {
    id: "u-analyst",
    email: "analyst@aegis.local",
    full_name: "Alice Analyst",
    is_active: true,
    default_workspace_id: "ws-1",
    created_at: "2026-12-12T00:00:00Z",
  },
};

const WORKSPACE_LIST = [
  {
    id: "ws-1",
    name: "Prod Perimeter",
    slug: "prod-perimeter",
    description: "Production perimeter",
    is_archived: false,
    archived_at: null,
    created_by: "u-owner",
    created_at: "2026-12-12T00:00:00Z",
    updated_at: "2026-12-12T00:00:00Z",
    my_role: "analyst",
    is_default: true,
    member_count: 2,
    asset_count: 2,
  },
];

const GRAPH_VIS = {
  workspace_id: "ws-1",
  nodes: [
    {
      id: "node-entry",
      workspace_id: "ws-1",
      node_key: "asset:a1",
      entity_type: "asset",
      display_name: "public-edge-api",
      source_table: "assets",
      source_id: "a1",
      attributes_json: { criticality: "high" },
      provenance_json: {},
      is_active: true,
      created_at: "2026-12-12T00:00:00Z",
      updated_at: "2026-12-12T00:00:00Z",
    },
    {
      id: "node-vuln",
      workspace_id: "ws-1",
      node_key: "vuln:v1",
      entity_type: "vulnerability",
      display_name: "CVE-2021-44228",
      source_table: "vulnerability_findings",
      source_id: "v1",
      attributes_json: { is_kev: true },
      provenance_json: {},
      is_active: true,
      created_at: "2026-12-12T00:00:00Z",
      updated_at: "2026-12-12T00:00:00Z",
    },
    {
      id: "node-cj",
      workspace_id: "ws-1",
      node_key: "asset:a2",
      entity_type: "sensitive_resource",
      display_name: "core-customer-db",
      source_table: "assets",
      source_id: "a2",
      attributes_json: { criticality: "critical" },
      provenance_json: {},
      is_active: true,
      created_at: "2026-12-12T00:00:00Z",
      updated_at: "2026-12-12T00:00:00Z",
    },
  ],
  edges: [
    {
      id: "edge-1",
      workspace_id: "ws-1",
      source_node_id: "node-entry",
      target_node_id: "node-vuln",
      relationship_type: "HAS_VULNERABILITY",
      classification: "observed",
      confidence: 1.0,
      provenance_source: "canonical_vuln",
      evidence_ref: "vuln:v1",
      metadata_json: {},
      is_active: true,
      first_observed_at: "2026-12-12T00:00:00Z",
      last_observed_at: "2026-12-12T00:00:00Z",
    },
  ],
  truncated: false,
  total_matching_nodes: 3,
};

const DASHBOARD_RESP = {
  latest_run: {
    id: "run-1",
    workspace_id: "ws-1",
    triggered_by: "u-analyst",
    celery_task_id: null,
    status: "completed",
    methodology_version: "ap-risk-v1.0",
    max_hops: 5,
    max_paths_per_pair: 5,
    include_inferred: true,
    entry_point_count: 1,
    crown_jewel_count: 1,
    candidate_path_count: 1,
    critical_path_count: 1,
    high_path_count: 0,
    chokepoint_count: 1,
    summary_json: {},
    error_message: null,
    started_at: "2026-12-12T00:00:00Z",
    completed_at: "2026-12-12T00:00:05Z",
    duration_ms: 42,
    created_at: "2026-12-12T00:00:00Z",
  },
  candidate_paths_count: 1,
  critical_paths_count: 1,
  high_paths_count: 0,
  medium_paths_count: 0,
  low_paths_count: 0,
  exposed_entry_points_count: 1,
  crown_jewels_count: 1,
  crown_jewels_at_risk_count: 1,
  chokepoints_count: 1,
  risk_distribution: { critical: 1, high: 0, medium: 0, low: 0 },
  classification_distribution: {
    evidence_supported: 1,
    inferred_assisted: 0,
    incomplete_evidence: 0,
  },
  highest_risk_paths: [],
  top_chokepoints: [],
  top_remediations: [],
  methodology_version: "ap-risk-v1.0",
  score_disclaimer:
    "AegisGraph Candidate Attack Path Score (0-100) is NOT an official CVSS, EPSS, or CISA KEV score.",
};

const PATH_SUMMARY = {
  id: "path-1",
  workspace_id: "ws-1",
  analysis_run_id: "run-1",
  path_signature: "sig-1",
  title: "public-edge-api -> core-customer-db (2 hops)",
  entry_node_id: "node-entry",
  target_node_id: "node-cj",
  entry_display_name: "public-edge-api",
  target_display_name: "core-customer-db",
  hop_count: 2,
  overall_risk_score: 88.5,
  risk_level: "critical",
  confidence_score: 0.96,
  evidence_coverage_pct: 100.0,
  path_classification: "evidence_supported",
  contains_inferred_edges: false,
  has_missing_evidence: false,
  methodology_version: "ap-risk-v1.0",
  score_breakdown_json: {
    methodology_version: "ap-risk-v1.0",
    score_disclaimer: "Not official CVSS.",
    components: {
      vulnerability_exploitation: { score: 34.0, max: 35 },
      crown_jewel_impact: { score: 25.0, max: 25 },
      entry_exposure: { score: 14.5, max: 15 },
      relationship_confidence_evidence: { score: 15.0, max: 15 },
      path_conciseness: { score: 10.0, max: 10 },
    },
  },
  created_at: "2026-12-12T00:00:00Z",
};

const PATH_DETAIL = {
  ...PATH_SUMMARY,
  explanation_json: {
    narrative:
      "Candidate route starts at public-edge-api (internet_facing) and reaches core-customer-db via CVE-2021-44228.",
  },
  missing_information_json: [],
  evidence_summary_json: [{ source: "canonical_vuln", ref: "CVE-2021-44228" }],
  remediation_summary_json: [],
  steps: [
    {
      id: "step-1",
      step_order: 1,
      source_node_id: "node-entry",
      target_node_id: "node-vuln",
      source_display_name: "public-edge-api",
      source_entity_type: "asset",
      target_display_name: "CVE-2021-44228",
      target_entity_type: "vulnerability",
      graph_edge_id: "edge-1",
      relationship_type: "HAS_VULNERABILITY",
      transition_type: "vulnerability_exploitation",
      observed_status: "observed",
      confidence: 1.0,
      step_weight: 0.5,
      vulnerability_id: "v1",
      cve_id: "CVE-2021-44228",
      mitre_technique_ids: ["T1190"],
      evidence_refs_json: [{ source: "trivy", ref: "scan:1" }],
      preconditions_json: ["Internet ingress reaches Log4j parser."],
      limitations_json: [],
      explanation: "public-edge-api hosts KEV vulnerability CVE-2021-44228.",
    },
  ],
  chokepoints: [
    {
      id: "cp-1",
      workspace_id: "ws-1",
      analysis_run_id: "run-1",
      graph_node_id: "node-vuln",
      node_display_name: "CVE-2021-44228",
      entity_type: "vulnerability",
      paths_through_count: 1,
      critical_paths_count: 1,
      high_risk_paths_count: 0,
      total_path_share_pct: 100.0,
      downstream_crown_jewels_count: 1,
      associated_vuln_count: 1,
      chokepoint_score: 79.0,
      reason: "Converges critical routes.",
      remediation_impact_note: "Patching disrupts modeled path.",
      mitigated_path_ids_json: ["path-1"],
      created_at: "2026-12-12T00:00:00Z",
    },
  ],
  remediations: [
    {
      id: "rem-1",
      workspace_id: "ws-1",
      analysis_run_id: "run-1",
      attack_path_id: "path-1",
      chokepoint_id: "cp-1",
      recommendation_category: "evidence_supported",
      action_type: "patch_dependency",
      title: "Remediate CVE-2021-44228 on path to core-customer-db",
      description: "Upgrade log4j-core immediately.",
      target_node_id: "node-vuln",
      target_display_name: "CVE-2021-44228",
      vulnerability_id: "v1",
      impacted_paths_count: 1,
      priority_rank: 1,
      evidence_refs_json: [{ source: "trivy", ref: "scan:1" }],
      non_destructive_note: "Advisory recommendation only — no automated changes are applied.",
      created_at: "2026-12-12T00:00:00Z",
    },
  ],
};

describe("Phase 6B Attack Path Explorer, Dashboard, Detail & Modernized Shell", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    sessionStorage.clear();
    window.history.pushState({}, "", "/");
  });

  it("renders upgraded shell, explorer, chokepoints, remediations, and detail view", async () => {
    window.history.pushState({}, "", "/attack-paths");
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/api/v1/auth/refresh")) {
        return Promise.resolve(
          new Response(JSON.stringify(SESSION_ANALYST), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
        );
      }
      if (url.includes("/api/v1/workspaces?include_archived") || url.endsWith("/api/v1/workspaces")) {
        return Promise.resolve(
          new Response(JSON.stringify(WORKSPACE_LIST), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
        );
      }
      if (url.includes("/attack-paths/dashboard")) {
        return Promise.resolve(
          new Response(JSON.stringify(DASHBOARD_RESP), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
        );
      }
      if (url.includes("/attack-paths/chokepoints")) {
        return Promise.resolve(
          new Response(JSON.stringify(PATH_DETAIL.chokepoints), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
        );
      }
      if (url.includes("/attack-paths/remediations")) {
        return Promise.resolve(
          new Response(JSON.stringify(PATH_DETAIL.remediations), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
        );
      }
      if (url.includes("/attack-paths/entry-points")) {
        return Promise.resolve(
          new Response(
            JSON.stringify([
              {
                id: "ep-1",
                workspace_id: "ws-1",
                graph_node_id: "node-entry",
                asset_id: "a1",
                node_key: "asset:a1",
                display_name: "public-edge-api",
                classification_source: "auto_rule",
                is_entry_point: true,
                exposure_type: "internet_facing",
                reason: "Explicit internet-facing tag.",
                evidence_json: {},
                confidence: 0.92,
                classified_by: null,
                created_at: "2026-12-12T00:00:00Z",
                updated_at: "2026-12-12T00:00:00Z",
              },
            ]),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.includes("/attack-paths/crown-jewels")) {
        return Promise.resolve(
          new Response(
            JSON.stringify([
              {
                id: "cj-1",
                workspace_id: "ws-1",
                graph_node_id: "node-cj",
                asset_id: "a2",
                node_key: "asset:a2",
                display_name: "core-customer-db",
                designation_source: "manual",
                is_crown_jewel: true,
                sensitivity_tier: "tier_1",
                business_impact_note: "Customer PII store.",
                evidence_json: {},
                designated_by: "u-analyst",
                created_at: "2026-12-12T00:00:00Z",
                updated_at: "2026-12-12T00:00:00Z",
              },
            ]),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.includes("/attack-paths/path-1")) {
        return Promise.resolve(
          new Response(JSON.stringify(PATH_DETAIL), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
        );
      }
      if (url.includes("/attack-paths")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              analysis_run: DASHBOARD_RESP.latest_run,
              items: [PATH_SUMMARY],
              total: 1,
              page: 1,
              page_size: 50,
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.includes("/graph/visualization")) {
        return Promise.resolve(
          new Response(JSON.stringify(GRAPH_VIS), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
        );
      }
      if (url.includes("/assets")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({ items: [], total: 0, page: 1, page_size: 100 }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/health")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              status: "healthy",
              timestamp: "2026-12-12T00:00:00Z",
              version: "0.1.0",
              environment: "development",
              services: {
                database: { status: "healthy", latency_ms: 1.5, pgvector_enabled: true },
                redis: { status: 1, statusText: "healthy", latency_ms: 1.0 },
              },
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify({}), { status: 200, headers: { "content-type": "application/json" } }),
      );
    });

    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByText("Attack Path Analysis & Risk Engine")).toBeInTheDocument();
      expect(screen.getByTestId("attack-path-canvas")).toBeInTheDocument();
    });
    await waitFor(() => {
      expect(screen.getAllByText("public-edge-api -> core-customer-db (2 hops)").length).toBeGreaterThanOrEqual(1);
      expect(screen.getByText("Internet ingress reaches Log4j parser.")).toBeInTheDocument();
    });

    // Switch to Risk Dashboard & Chokepoints tab
    await user.click(screen.getByRole("tab", { name: /risk dashboard & chokepoints/i }));
    await waitFor(() => {
      expect(screen.getByText("Top Shared Chokepoints")).toBeInTheDocument();
    });
    expect(screen.getByText("Remediate CVE-2021-44228 on path to core-customer-db")).toBeInTheDocument();

    // Switch to Governance tab (Entry Points & Crown Jewels)
    await user.click(screen.getByRole("tab", { name: /entry points & crown jewels/i }));
    await waitFor(() => {
      expect(screen.getByText("Customer PII store.")).toBeInTheDocument();
    });

    // Navigate back to Explorer and open full detail page
    await user.click(screen.getByRole("tab", { name: /attack path explorer/i }));
    await waitFor(() => {
      expect(screen.getByRole("link", { name: /full investigation/i })).toBeInTheDocument();
    });
    await user.click(screen.getByRole("link", { name: /full investigation/i }));
    await waitFor(() => {
      expect(screen.getByText("Risk Score Contribution Breakdown")).toBeInTheDocument();
    });
    expect(screen.getByText("Visual Attack Sequence")).toBeInTheDocument();
    expect(screen.getByText("Evidence-Supported Remediations")).toBeInTheDocument();
  });
});
