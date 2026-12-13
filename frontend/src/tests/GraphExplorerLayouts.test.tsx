import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { App } from "@/app/App";
import {
  computeAttackPathKillChainLayout,
  computeConcentricRiskLayout,
  computeSemanticLayout,
  deriveNodeRisk,
  formatConciseNodeLabel,
} from "@/features/graph/graphLayouts";
import type { AttackPathDetail } from "@/lib/api/attackPaths";
import type { GraphEdge, GraphNode } from "@/lib/api/graph";

function makeNode(
  id: string,
  entity_type: GraphNode["entity_type"],
  display_name: string,
  attributes_json: Record<string, unknown> = {},
): GraphNode {
  return {
    id,
    workspace_id: "ws-1",
    node_key: `${entity_type}:${id}`,
    entity_type,
    display_name,
    source_table: entity_type === "asset" ? "assets" : "vulnerability_findings",
    source_id: id,
    attributes_json,
    provenance_json: {},
    is_active: true,
    created_at: "2026-12-13T00:00:00Z",
    updated_at: "2026-12-13T00:00:00Z",
  };
}

function makeEdge(
  id: string,
  source_node_id: string,
  target_node_id: string,
  relationship_type: GraphEdge["relationship_type"] = "ASSOCIATED_WITH",
  classification: GraphEdge["classification"] = "observed",
): GraphEdge {
  return {
    id,
    workspace_id: "ws-1",
    source_node_id,
    target_node_id,
    relationship_type,
    classification,
    confidence: classification === "observed" ? 1 : 0.85,
    provenance_source: "test",
    evidence_ref: id,
    metadata_json: {},
    is_active: true,
    first_observed_at: "2026-12-13T00:00:00Z",
    last_observed_at: "2026-12-13T00:00:00Z",
    created_at: "2026-12-13T00:00:00Z",
    updated_at: "2026-12-13T00:00:00Z",
  };
}

describe("Graph Layout Engine & Visual Hierarchy", () => {
  it("prevents node and label overlap across a dense 30-node, 37-edge topology", () => {
    const nodes: GraphNode[] = [
      makeNode("ws", "workspace", "AegisGraph Demo Workspace"),
      makeNode("a1", "asset", "demo-public-gateway", { criticality: "high", environment: "production" }),
      makeNode("a2", "asset", "demo-auth-service", { criticality: "high", environment: "production" }),
      makeNode("a3", "sensitive_resource", "demo-customer-pii-database", { criticality: "critical" }),
      makeNode("a4", "asset", "demo-telemetry-worker", { criticality: "medium" }),
      makeNode("r1", "repository", "https://github.com/org/very-long-repository-service-name.git"),
    ];

    for (let i = 0; i < 12; i++) {
      nodes.push(makeNode(`p${i}`, "software_package", `extremely-long-package-identifier-${i}@1.2.${i}`));
    }
    for (let i = 0; i < 6; i++) {
      nodes.push(
        makeNode(`v${i}`, "vulnerability", `CVE-2021-4422${i}: Long Vulnerability Description`, {
          primary_cve_id: `CVE-2021-4422${i}`,
          priority_level: i === 0 ? "critical" : "high",
          is_kev: i === 0,
        }),
      );
    }
    for (let i = 0; i < 6; i++) {
      nodes.push(makeNode(`f${i}`, "finding", `semgrep: python.lang.security.audit.subprocess-shell-${i}`));
    }

    const edges: GraphEdge[] = [
      makeEdge("e1", "ws", "a1", "HAS_ASSET"),
      makeEdge("e2", "ws", "a2", "HAS_ASSET"),
      makeEdge("e3", "ws", "a3", "HAS_ASSET"),
      makeEdge("e4", "ws", "a4", "HAS_ASSET"),
      makeEdge("e5", "a1", "r1", "ASSOCIATED_WITH"),
    ];

    const assetTargets = ["a1", "a2", "a3", "a4"];
    for (let i = 0; i < 12; i++) {
      edges.push(makeEdge(`ep${i}`, assetTargets[i % 4], `p${i}`, "RUNS_PACKAGE"));
    }
    for (let i = 0; i < 6; i++) {
      edges.push(makeEdge(`ev${i}`, assetTargets[i % 3], `v${i}`, "HAS_VULNERABILITY"));
      edges.push(makeEdge(`epv${i}`, `p${i}`, `v${i}`, "AFFECTED_BY", i % 2 === 0 ? "observed" : "inferred"));
    }
    for (let i = 0; i < 6; i++) {
      edges.push(makeEdge(`ef${i}`, `f${i}`, assetTargets[i % 4], "OBSERVED_ON"));
    }
    edges.push(makeEdge("em1", "a1", "a2", "CONNECTS_TO", "inferred"));
    edges.push(makeEdge("em2", "a2", "a3", "ACCESSES", "inferred"));

    const positions = computeSemanticLayout(nodes, edges, "overview");
    expect(Object.keys(positions)).toHaveLength(nodes.length);

    // Every pair must maintain readable label separation (no overlapping node boxes)
    const ids = nodes.map((n) => n.id);
    for (let i = 0; i < ids.length; i++) {
      for (let j = i + 1; j < ids.length; j++) {
        const a = positions[ids[i]];
        const b = positions[ids[j]];
        const dx = Math.abs(a.x - b.x);
        const dy = Math.abs(a.y - b.y);
        expect(dx >= 120 || dy >= 75).toBe(true);
      }
    }

    const concentric = computeConcentricRiskLayout(nodes, edges);
    expect(Object.keys(concentric)).toHaveLength(nodes.length);
  });

  it("truncates long entity names cleanly while preserving CVE and risk prominence", () => {
    const longVuln = makeNode("v1", "vulnerability", "CVE-2021-44228: Apache Log4j2 JNDI Remote Code Execution", {
      primary_cve_id: "CVE-2021-44228",
      priority_level: "critical",
      is_kev: true,
    });
    const pkg = makeNode("p1", "software_package", "org.apache.logging.log4j:log4j-core@2.14.1");
    const db = makeNode("db1", "sensitive_resource", "production-customer-pii-primary-cluster", {
      criticality: "critical",
    });

    expect(formatConciseNodeLabel(longVuln)).toBe("CVE-2021-44228");
    expect(formatConciseNodeLabel(pkg).length).toBeLessThanOrEqual(22);

    const vulnMeta = deriveNodeRisk(longVuln, 3);
    const pkgMeta = deriveNodeRisk(pkg, 1);
    const dbMeta = deriveNodeRisk(db, 4, { crownJewelNodeIds: new Set(["db1"]) });

    expect(vulnMeta.badgeText).toBe("CISA KEV");
    expect(vulnMeta.size).toBeGreaterThan(pkgMeta.size);
    expect(dbMeta.isCrownJewel).toBe(true);
    expect(dbMeta.size).toBeGreaterThan(pkgMeta.size);
  });

  it("places attack path steps in strict left-to-right directional order", () => {
    const nodes = [
      makeNode("n1", "asset", "demo-public-gateway"),
      makeNode("n2", "vulnerability", "CVE-2021-44228"),
      makeNode("n3", "asset", "demo-auth-service"),
      makeNode("n4", "sensitive_resource", "demo-customer-db"),
    ];
    const edges = [
      makeEdge("e1", "n1", "n2", "HAS_VULNERABILITY", "observed"),
      makeEdge("e2", "n2", "n3", "ASSOCIATED_WITH", "inferred"),
      makeEdge("e3", "n3", "n4", "ACCESSES", "observed"),
    ];
    const detail: AttackPathDetail = {
      id: "ap-1",
      workspace_id: "ws-1",
      analysis_run_id: "run-1",
      path_signature: "sig-1",
      title: "Gateway -> Customer DB",
      entry_node_id: "n1",
      target_node_id: "n4",
      entry_display_name: "demo-public-gateway",
      target_display_name: "demo-customer-db",
      hop_count: 3,
      overall_risk_score: 91,
      risk_level: "critical",
      confidence_score: 0.9,
      evidence_coverage_pct: 90,
      path_classification: "inferred_assisted",
      contains_inferred_edges: true,
      has_missing_evidence: false,
      methodology_version: "ap-risk-v1.0",
      score_breakdown_json: {},
      created_at: "2026-12-13T00:00:00Z",
      explanation_json: {},
      missing_information_json: [],
      evidence_summary_json: [],
      remediation_summary_json: [],
      chokepoints: [],
      remediations: [],
      steps: [
        {
          id: "s1",
          step_order: 1,
          source_node_id: "n1",
          target_node_id: "n2",
          source_display_name: "demo-public-gateway",
          source_entity_type: "asset",
          target_display_name: "CVE-2021-44228",
          target_entity_type: "vulnerability",
          graph_edge_id: "e1",
          relationship_type: "HAS_VULNERABILITY",
          transition_type: "exploit",
          observed_status: "observed",
          confidence: 1.0,
          step_weight: 0.4,
          vulnerability_id: null,
          cve_id: "CVE-2021-44228",
          mitre_technique_ids: ["T1190"],
          evidence_refs_json: [],
          preconditions_json: [],
          limitations_json: [],
          explanation: "Observed vuln",
        },
        {
          id: "s2",
          step_order: 2,
          source_node_id: "n2",
          target_node_id: "n3",
          source_display_name: "CVE-2021-44228",
          source_entity_type: "vulnerability",
          target_display_name: "demo-auth-service",
          target_entity_type: "asset",
          graph_edge_id: "e2",
          relationship_type: "ASSOCIATED_WITH",
          transition_type: "pivot",
          observed_status: "inferred",
          confidence: 0.85,
          step_weight: 0.6,
          vulnerability_id: null,
          cve_id: null,
          mitre_technique_ids: [],
          evidence_refs_json: [],
          preconditions_json: [],
          limitations_json: [],
          explanation: "Inferred pivot",
        },
        {
          id: "s3",
          step_order: 3,
          source_node_id: "n3",
          target_node_id: "n4",
          source_display_name: "demo-auth-service",
          source_entity_type: "asset",
          target_display_name: "demo-customer-db",
          target_entity_type: "sensitive_resource",
          graph_edge_id: "e3",
          relationship_type: "ACCESSES",
          transition_type: "impact",
          observed_status: "observed",
          confidence: 1.0,
          step_weight: 0.3,
          vulnerability_id: null,
          cve_id: null,
          mitre_technique_ids: [],
          evidence_refs_json: [],
          preconditions_json: [],
          limitations_json: [],
          explanation: "DB access",
        },
      ],
    };

    const pos = computeAttackPathKillChainLayout(nodes, edges, detail);
    expect(pos.n1.x).toBeLessThan(pos.n2.x);
    expect(pos.n2.x).toBeLessThan(pos.n3.x);
    expect(pos.n3.x).toBeLessThan(pos.n4.x);
  });
});

describe("Redesigned GraphExplorerPage Interactive Modes & Filters", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    window.history.pushState({}, "", "/");
  });

  it("supports switching visualization modes, collapsing groups, and hiding inspector", async () => {
    const assetNode = makeNode("gn-a1", "asset", "demo-public-gateway", { criticality: "high" });
    const pkgNode = makeNode("gn-p1", "software_package", "log4j-core@2.14.1");
    const vulnNode = makeNode("gn-v1", "vulnerability", "CVE-2021-44228", {
      primary_cve_id: "CVE-2021-44228",
      priority_level: "critical",
      is_kev: true,
    });

    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/api/v1/auth/refresh")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              access_token: "tok",
              token_type: "bearer",
              expires_in: 900,
              user: { id: "u1", email: "o@a.io", full_name: "Owner", is_active: true, default_workspace_id: "ws-1" },
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.includes("/api/v1/workspaces?include_archived")) {
        return Promise.resolve(
          new Response(
            JSON.stringify([{ id: "ws-1", name: "Demo", slug: "demo", is_archived: false, my_role: "owner", is_default: true, member_count: 1, asset_count: 1 }]),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.includes("/graph/overview")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              total_nodes: 3,
              total_edges: 2,
              by_entity_type: { asset: 1, software_package: 1, vulnerability: 1 },
              by_relationship_type: { RUNS_PACKAGE: 1, HAS_VULNERABILITY: 1 },
              by_classification: { observed: 1, inferred: 1 },
              connected_components: 1,
              isolated_nodes: 0,
              density: 0.5,
              asset_relationship_count: 1,
              vulnerability_exposure_edges: 1,
              methodology_notes: [],
              latest_sync_run: null,
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.includes("/graph/visualization")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              total_matching_nodes: 3,
              truncated: false,
              nodes: [assetNode, pkgNode, vulnNode],
              edges: [
                makeEdge("ge-1", "gn-a1", "gn-p1", "RUNS_PACKAGE", "observed"),
                makeEdge("ge-2", "gn-a1", "gn-v1", "HAS_VULNERABILITY", "inferred"),
              ],
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.includes("/graph/analytics/centrality")) {
        return Promise.resolve(
          new Response(JSON.stringify({ total_nodes_evaluated: 3, sampled_betweenness_k: null, items: [], methodology_notes: [] }), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
        );
      }
      if (url.includes("/graph/analytics/components")) {
        return Promise.resolve(
          new Response(JSON.stringify({ total_components: 1, items: [] }), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
        );
      }
      if (url.includes("/attack-paths?")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              items: [
                {
                  id: "ap-1",
                  title: "demo-public-gateway -> CVE-2021-44228",
                  risk_level: "critical",
                  overall_risk_score: 92,
                },
              ],
              total: 1,
              page: 1,
              page_size: 25,
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.includes("/attack-paths/ap-1")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: "ap-1",
              entry_node_id: "gn-a1",
              target_node_id: "gn-v1",
              steps: [
                {
                  id: "s1",
                  step_order: 1,
                  source_node_id: "gn-a1",
                  target_node_id: "gn-v1",
                  source_display_name: "demo-public-gateway",
                  source_entity_type: "asset",
                  target_display_name: "CVE-2021-44228",
                  target_entity_type: "vulnerability",
                  graph_edge_id: "ge-2",
                  relationship_type: "HAS_VULNERABILITY",
                  transition_type: "exploit",
                  observed_status: "inferred",
                  confidence: 0.85,
                  step_weight: 0.5,
                  cve_id: "CVE-2021-44228",
                  mitre_technique_ids: [],
                  evidence_refs_json: [],
                  preconditions_json: [],
                  limitations_json: [],
                  explanation: "Exploit path",
                },
              ],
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
              timestamp: "2026-12-13T00:00:00Z",
              services: {
                database: { status: "healthy", latency_ms: 1.0, pgvector_enabled: true },
                redis: { status: "healthy", latency_ms: 1.0 },
              },
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      return Promise.resolve(new Response(JSON.stringify({}), { status: 200, headers: { "content-type": "application/json" } }));
    });

    window.history.pushState({}, "", "/graph");
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByText(/Showing 3 node\(s\) · 2 edge\(s\)/i)).toBeInTheDocument();
    });

    // Hide software packages via declutter group toggle
    await user.click(screen.getByRole("button", { name: /Hide Packages/i }));
    await waitFor(() => {
      expect(screen.getByText(/Showing 2 node\(s\) · 1 edge\(s\)/i)).toBeInTheDocument();
    });

    // Switch to Attack Path View mode and verify directional kill-chain ribbon renders
    await user.click(screen.getByRole("tab", { name: /Attack Path View/i }));
    await waitFor(() => {
      expect(screen.getByText(/Active Attack Chain/i)).toBeInTheDocument();
    });
    expect(screen.getAllByText(/Entry Point/i).length).toBeGreaterThanOrEqual(1);

    // Collapse right-hand inspector
    await user.click(screen.getByRole("button", { name: /Collapse inspector/i }));
    expect(screen.queryByText(/Selected Entity \/ Relationship/i)).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Open inspector/i }));
    expect(screen.getByText(/Selected Entity \/ Relationship/i)).toBeInTheDocument();
  });
});
