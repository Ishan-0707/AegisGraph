import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { App } from "@/app/App";

const MOCK_SESSION = {
  access_token: "phase5-access-token",
  token_type: "bearer",
  expires_in: 900,
  user: {
    id: "u-owner",
    email: "owner@aegis.local",
    full_name: "Alex Owner",
    is_active: true,
    default_workspace_id: "ws-1",
    created_at: "2026-12-12T00:00:00Z",
  },
};

const NODE_ASSET = {
  id: "gn-asset-1",
  workspace_id: "ws-1",
  node_key: "asset:a-1",
  entity_type: "asset",
  display_name: "edge-gateway",
  source_table: "assets",
  source_id: "a-1",
  attributes_json: { criticality: "critical", environment: "production" },
  provenance_json: { source: "asset_inventory" },
  is_active: true,
  created_at: "2026-12-12T00:00:00Z",
  updated_at: "2026-12-12T00:00:00Z",
};

const NODE_VULN = {
  id: "gn-vuln-1",
  workspace_id: "ws-1",
  node_key: "vuln:v-1",
  entity_type: "vulnerability",
  display_name: "CVE-2021-44228",
  source_table: "vulnerability_findings",
  source_id: "v-1",
  attributes_json: { priority_level: "critical", is_kev: true },
  provenance_json: { primary_scanner: "trivy" },
  is_active: true,
  created_at: "2026-12-12T00:00:00Z",
  updated_at: "2026-12-12T00:00:00Z",
};

const EDGE_HAS_VULN = {
  id: "ge-1",
  workspace_id: "ws-1",
  source_node_id: "gn-asset-1",
  target_node_id: "gn-vuln-1",
  relationship_type: "HAS_VULNERABILITY",
  classification: "observed",
  confidence: 1.0,
  provenance_source: "canonical_vuln",
  evidence_ref: "vuln:v-1",
  metadata_json: {},
  is_active: true,
  first_observed_at: "2026-12-12T00:00:00Z",
  last_observed_at: "2026-12-12T00:00:00Z",
  created_at: "2026-12-12T00:00:00Z",
  updated_at: "2026-12-12T00:00:00Z",
};

describe("Security Graph Explorer UI & Visual System", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    window.history.pushState({}, "", "/");
  });

  it("renders hybrid chrome, Cytoscape graph, node/edge inspection, neighborhood expansion & sync", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      const method = (init?.method || "GET").toUpperCase();

      if (url.endsWith("/api/v1/auth/refresh")) {
        return Promise.resolve(
          new Response(JSON.stringify(MOCK_SESSION), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
        );
      }
      if (url.includes("/api/v1/workspaces?include_archived")) {
        return Promise.resolve(
          new Response(
            JSON.stringify([
              {
                id: "ws-1",
                name: "SecOps Prod",
                slug: "secops-prod",
                is_archived: false,
                my_role: "owner",
                is_default: true,
                member_count: 1,
                asset_count: 1,
              },
            ]),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/workspaces/ws-1/graph/overview")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              total_nodes: 2,
              total_edges: 1,
              by_entity_type: { asset: 1, vulnerability: 1 },
              by_relationship_type: { HAS_VULNERABILITY: 1 },
              by_classification: { observed: 1, inferred: 0 },
              connected_components: 1,
              isolated_nodes: 0,
              density: 0.5,
              asset_relationship_count: 1,
              vulnerability_exposure_edges: 1,
              methodology_notes: ["Structural metrics from active workspace graph records."],
              latest_sync_run: null,
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.includes("/api/v1/workspaces/ws-1/graph/visualization")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              total_matching_nodes: 2,
              truncated: false,
              nodes: [NODE_ASSET, NODE_VULN],
              edges: [EDGE_HAS_VULN],
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.includes("/api/v1/workspaces/ws-1/graph/analytics/centrality")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              total_nodes_evaluated: 2,
              sampled_betweenness_k: null,
              items: [
                {
                  node_id: "gn-asset-1",
                  display_name: "edge-gateway",
                  entity_type: "asset",
                  source_table: "assets",
                  source_id: "a-1",
                  in_degree: 0,
                  out_degree: 1,
                  total_degree: 1,
                  degree_centrality: 1.0,
                  betweenness_centrality: 0.0,
                },
              ],
              methodology_notes: ["Degree measures neighborhood size; weighted paths in Phase 6."],
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.includes("/api/v1/workspaces/ws-1/graph/analytics/components")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              total_components: 1,
              items: [
                {
                  component_index: 1,
                  node_count: 2,
                  edge_count: 1,
                  density: 0.5,
                  by_entity_type: { asset: 1, vulnerability: 1 },
                  sample_nodes: [{ id: "gn-asset-1", display_name: "edge-gateway", entity_type: "asset" }],
                },
              ],
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/workspaces/ws-1/graph/nodes/gn-asset-1/neighborhood?depth=1&limit=200")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              root_node: NODE_ASSET,
              depth: 1,
              truncated: false,
              nodes: [
                { node: NODE_ASSET, hop_distance: 0 },
                { node: NODE_VULN, hop_distance: 1 },
              ],
              edges: [EDGE_HAS_VULN],
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/workspaces/ws-1/graph/nodes/gn-asset-1/blast-radius?max_hops=3")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              root_node_id: "gn-asset-1",
              root_display_name: "edge-gateway",
              root_entity_type: "asset",
              max_hops: 3,
              in_degree: 0,
              out_degree: 1,
              direct_neighbors_count: 1,
              multi_hop_reachable_count: 0,
              total_reachable_nodes: 1,
              reachable_by_entity_type: { vulnerability: 1 },
              sample_reachable_nodes: [
                { id: "gn-vuln-1", display_name: "CVE-2021-44228", entity_type: "vulnerability", hop_distance: 1 },
              ],
              limitation_notice: "Structural reachability up to max_hops; weighted paths in Phase 6.",
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/workspaces/ws-1/graph/nodes/gn-asset-1")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              node: NODE_ASSET,
              in_degree: 0,
              out_degree: 1,
              total_degree: 1,
              outgoing_edges: [
                { edge: EDGE_HAS_VULN, source_node: NODE_ASSET, target_node: NODE_VULN },
              ],
              incoming_edges: [],
              associated_assets: [],
              related_vulnerabilities: [NODE_VULN],
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/workspaces/ws-1/graph/edges/ge-1")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              edge: EDGE_HAS_VULN,
              source_node: NODE_ASSET,
              target_node: NODE_VULN,
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/workspaces/ws-1/graph/sync") && method === "POST") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: "sync-1",
              workspace_id: "ws-1",
              status: "completed",
              nodes_upserted: 2,
              edges_upserted: 1,
              nodes_deactivated: 0,
              edges_deactivated: 0,
              duration_ms: 15,
              created_at: "2026-12-12T00:01:00Z",
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/health")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              status: "healthy",
              version: "0.1.0",
              environment: "test",
              timestamp: "2026-12-12T00:00:00Z",
              services: {
                database: { status: "healthy", latency_ms: 1.0, pgvector_enabled: true },
                redis: { status: "healthy", latency_ms: 0.8 },
              },
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      return Promise.resolve(
        new Response(
          JSON.stringify({
            name: "AegisGraph",
            version: "0.1.0",
            environment: "test",
            api_version: "v1",
            current_phase: 5,
            phase_name: "Graph Infrastructure & Relationship Intelligence",
            timestamp: "2026-12-12T00:00:00Z",
            runtime: {
              python_version: "3.12.16",
              fastapi_version: "0.167.0",
              sqlalchemy_version: "2.1.10",
            },
            modules: [],
            services: {
              database: { status: "healthy", latency_ms: 1.0, pgvector_enabled: true },
              redis: { status: 200, status_text: "healthy" },
            },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
      );
    });

    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "Security Overview" })).toBeInTheDocument();
    });
    // Zero theme switcher in hybrid system
    expect(screen.queryByRole("button", { name: /theme|light/i })).not.toBeInTheDocument();

    await user.click(screen.getByRole("link", { name: /^Security Graph$/i }));

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "Security Graph" })).toBeInTheDocument();
    });
    expect(screen.getByTestId("cytoscape-graph-container")).toBeInTheDocument();

    // Select a node and inspect entity attributes, connected vulns, and blast radius
    await user.click(screen.getByRole("button", { name: /edge-gateway asset/i }));
    await waitFor(() => {
      expect(screen.getByText(/Structural Blast Radius/i)).toBeInTheDocument();
    });
    expect(screen.getByRole("link", { name: /Open Asset/i })).toHaveAttribute("href", "/assets/a-1");
    expect(
      screen.getByText(/weighted attack-path risk scoring is available in Attack Paths/i),
    ).toBeInTheDocument();
    expect(screen.queryByText(/\bphase\s+\d+[a-z]?\b/i)).not.toBeInTheDocument();

    // Expand 1-hop neighborhood
    await user.click(screen.getByRole("button", { name: /Explore 1-Hop/i }));
    await waitFor(() => {
      expect(screen.getByText(/1-hop view: edge-gateway/i)).toBeInTheDocument();
    });

    // Select an edge and verify provenance + evidence ref
    await user.click(screen.getByRole("button", { name: /HAS_VULNERABILITY observed/i }));
    await waitFor(() => {
      expect(screen.getByText("canonical_vuln")).toBeInTheDocument();
    });
    expect(screen.getByText("vuln:v-1")).toBeInTheDocument();

    // Sync knowledge graph
    await user.click(screen.getByRole("button", { name: /Sync Knowledge Graph/i }));
    await waitFor(() => {
      expect(screen.getByText(/Graph synchronized \(completed\)/i)).toBeInTheDocument();
    });
  });
});
