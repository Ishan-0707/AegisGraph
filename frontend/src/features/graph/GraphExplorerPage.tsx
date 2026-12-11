import {
  AlertTriangle,
  CheckCircle2,
  Crosshair,
  ExternalLink,
  GitFork,
  Maximize2,
  Network,
  RefreshCw,
  RotateCcw,
  Share2,
  ShieldAlert,
  Sparkles,
  X,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";

import {
  Button,
  DataTable,
  EmptyState,
  ErrorState,
  LoadingState,
  MetricCard,
  PageHeader,
  StatusBadge,
  SurfaceCard,
  type DataTableColumn,
} from "@/design-system/components";
import {
  fetchCentralityAnalytics,
  fetchConnectedComponents,
  fetchGraphEdgeDetail,
  fetchGraphNodeDetail,
  fetchGraphOverview,
  fetchGraphVisualization,
  fetchNodeBlastRadius,
  fetchNodeNeighborhood,
  triggerGraphSync,
  type BlastRadiusResponse,
  type CentralityAnalyticsResponse,
  type CentralityNodeItem,
  type ConnectedComponentsResponse,
  type EdgeClassification,
  type GraphEdge,
  type GraphEdgeType,
  type GraphEdgeWithPeers,
  type GraphNode,
  type GraphNodeDetail,
  type GraphNodeType,
  type GraphOverview,
} from "@/lib/api/graph";

import { useAuth } from "../auth/AuthContext";

import { CytoscapeCanvas, type CytoscapeCanvasHandle, type GraphLayoutName } from "./CytoscapeCanvas";

const NODE_TYPE_OPTIONS: { value: GraphNodeType; label: string }[] = [
  { value: "asset", label: "Assets" },
  { value: "sensitive_resource", label: "Sensitive Resources" },
  { value: "repository", label: "Repositories" },
  { value: "software_package", label: "Packages" },
  { value: "vulnerability", label: "Vulnerabilities" },
  { value: "finding", label: "Findings" },
  { value: "network_address", label: "Network IPs" },
  { value: "user", label: "Users" },
  { value: "identity", label: "Identities" },
  { value: "workspace", label: "Workspace" },
];

const EDGE_TYPE_OPTIONS: GraphEdgeType[] = [
  "HAS_ASSET",
  "RUNS_PACKAGE",
  "HAS_VULNERABILITY",
  "AFFECTED_BY",
  "ASSOCIATED_WITH",
  "HAS_PERMISSION",
  "OBSERVED_ON",
  "CONTAINS",
  "CONNECTS_TO",
  "AUTHENTICATES_TO",
  "ACCESSES",
  "TRIGGERED",
  "DEPENDS_ON",
];

function sourceNavigationPath(node: GraphNode): { label: string; to: string } | null {
  if (node.source_table === "assets") {
    return { label: "Open Asset", to: `/assets/${node.source_id}` };
  }
  if (node.source_table === "vulnerability_findings") {
    return { label: "Open Vulnerability", to: `/vulnerabilities/${node.source_id}` };
  }
  if (node.source_table === "security_findings") {
    return { label: "Open Raw Finding", to: `/findings/${node.source_id}` };
  }
  return null;
}

export function GraphExplorerPage() {
  const { activeWorkspace, activeRole } = useAuth();
  const canSync = activeRole === "owner" || activeRole === "admin" || activeRole === "analyst";
  const canvasRef = useRef<CytoscapeCanvasHandle | null>(null);

  const [overview, setOverview] = useState<GraphOverview | null>(null);
  const [nodes, setNodes] = useState<GraphNode[]>([]);
  const [edges, setEdges] = useState<GraphEdge[]>([]);
  const [truncated, setTruncated] = useState(false);

  const [centrality, setCentrality] = useState<CentralityAnalyticsResponse | null>(null);
  const [components, setComponents] = useState<ConnectedComponentsResponse | null>(null);
  const [analyticsTab, setAnalyticsTab] = useState<"centrality" | "components">("centrality");

  const [search, setSearch] = useState("");
  const [selectedEntityTypes, setSelectedEntityTypes] = useState<GraphNodeType[]>([]);
  const [selectedRelType, setSelectedRelType] = useState<GraphEdgeType | "">("");
  const [classificationFilter, setClassificationFilter] = useState<EdgeClassification | "">("");
  const [layout, setLayout] = useState<GraphLayoutName>("cose");
  const [neighborhoodMode, setNeighborhoodMode] = useState<{
    rootName: string;
    depth: number;
  } | null>(null);

  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [nodeDetail, setNodeDetail] = useState<GraphNodeDetail | null>(null);
  const [edgeDetail, setEdgeDetail] = useState<GraphEdgeWithPeers | null>(null);
  const [blastRadius, setBlastRadius] = useState<BlastRadiusResponse | null>(null);

  const [loading, setLoading] = useState(true);
  const [detailLoading, setDetailLoading] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [syncMsg, setSyncMsg] = useState<string | null>(null);

  const loadGraph = useCallback(async () => {
    if (!activeWorkspace) return;
    setLoading(true);
    setError(null);
    setNeighborhoodMode(null);
    try {
      const [ovRes, visRes, centRes, compRes] = await Promise.all([
        fetchGraphOverview(activeWorkspace.id),
        fetchGraphVisualization(activeWorkspace.id, {
          entity_types: selectedEntityTypes.length ? selectedEntityTypes : undefined,
          relationship_types: selectedRelType ? [selectedRelType] : undefined,
          classification: classificationFilter || undefined,
          search: search.trim() || undefined,
          limit: 250,
        }),
        fetchCentralityAnalytics(activeWorkspace.id, 15),
        fetchConnectedComponents(activeWorkspace.id),
      ]);
      setOverview(ovRes);
      setNodes(visRes.nodes);
      setEdges(visRes.edges);
      setTruncated(visRes.truncated);
      setCentrality(centRes);
      setComponents(compRes);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load workspace graph.");
    } finally {
      setLoading(false);
    }
  }, [activeWorkspace, classificationFilter, search, selectedEntityTypes, selectedRelType]);

  useEffect(() => {
    void loadGraph();
  }, [loadGraph]);

  const handleSelectNode = useCallback(
    async (nodeId: string) => {
      if (!activeWorkspace) return;
      setSelectedNodeId(nodeId);
      setSelectedEdgeId(null);
      setEdgeDetail(null);
      setDetailLoading(true);
      try {
        const [det, blast] = await Promise.all([
          fetchGraphNodeDetail(activeWorkspace.id, nodeId),
          fetchNodeBlastRadius(activeWorkspace.id, nodeId, 3),
        ]);
        setNodeDetail(det);
        setBlastRadius(blast);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to inspect node.");
      } finally {
        setDetailLoading(false);
      }
    },
    [activeWorkspace],
  );

  const handleSelectEdge = useCallback(
    async (edgeId: string) => {
      if (!activeWorkspace) return;
      setSelectedEdgeId(edgeId);
      setSelectedNodeId(null);
      setNodeDetail(null);
      setBlastRadius(null);
      setDetailLoading(true);
      try {
        setEdgeDetail(await fetchGraphEdgeDetail(activeWorkspace.id, edgeId));
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to inspect relationship.");
      } finally {
        setDetailLoading(false);
      }
    },
    [activeWorkspace],
  );

  const handleClearSelection = useCallback(() => {
    setSelectedNodeId(null);
    setSelectedEdgeId(null);
    setNodeDetail(null);
    setEdgeDetail(null);
    setBlastRadius(null);
  }, []);

  async function handleExpandNeighborhood(nodeId: string, depth: number) {
    if (!activeWorkspace) return;
    setDetailLoading(true);
    setError(null);
    try {
      const nb = await fetchNodeNeighborhood(activeWorkspace.id, nodeId, depth, 200);
      setNodes(nb.nodes.map((item) => item.node));
      setEdges(nb.edges);
      setTruncated(nb.truncated);
      setNeighborhoodMode({ rootName: nb.root_node.display_name, depth: nb.depth });
      await handleSelectNode(nodeId);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to expand node neighborhood.");
    } finally {
      setDetailLoading(false);
    }
  }

  async function handleSyncGraph() {
    if (!activeWorkspace) return;
    setSyncing(true);
    setSyncMsg(null);
    setError(null);
    try {
      const run = await triggerGraphSync(activeWorkspace.id, false);
      setSyncMsg(
        `Graph synchronized (${run.status}): ${run.nodes_upserted} node(s), ${run.edges_upserted} relationship(s).`,
      );
      handleClearSelection();
      await loadGraph();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Graph synchronization failed.");
    } finally {
      setSyncing(false);
    }
  }

  function toggleEntityType(value: GraphNodeType) {
    setSelectedEntityTypes((prev) =>
      prev.includes(value) ? prev.filter((item) => item !== value) : [...prev, value],
    );
  }

  if (!activeWorkspace) {
    return (
      <EmptyState
        title="No Active Workspace"
        description="Select a workspace to explore security entity relationships."
      />
    );
  }

  const centralityColumns: DataTableColumn<CentralityNodeItem>[] = [
    {
      key: "name",
      header: "Entity",
      render: (row) => (
        <button
          type="button"
          onClick={() => void handleSelectNode(row.node_id)}
          className="text-left font-medium text-accent-primary hover:underline"
        >
          {row.display_name}
        </button>
      ),
    },
    {
      key: "type",
      header: "Type",
      render: (row) => <StatusBadge label={row.entity_type} tone="neutral" />,
    },
    {
      key: "deg",
      header: "Degree (In/Out)",
      className: "font-mono",
      render: (row) => `${row.total_degree} (${row.in_degree}/${row.out_degree})`,
    },
    {
      key: "dc",
      header: "Degree Cent.",
      className: "font-mono",
      render: (row) => row.degree_centrality.toFixed(4),
    },
    {
      key: "bc",
      header: "Betweenness",
      className: "font-mono",
      render: (row) => row.betweenness_centrality.toFixed(4),
    },
  ];

  const sourceLink = nodeDetail ? sourceNavigationPath(nodeDetail.node) : null;

  return (
    <div>
      <PageHeader
        title="Topology & Relationship Graph"
        description={`PostgreSQL + NetworkX security knowledge graph visualizing factual asset, package, user, network, finding, and vulnerability relationships in ${activeWorkspace.name}.`}
        breadcrumbs={[
          { label: "AegisGraph", to: "/" },
          { label: "Topology Graph" },
        ]}
        badge={{
          label: `Phase 5 · ${overview?.total_nodes ?? 0} nodes / ${overview?.total_edges ?? 0} edges`,
          tone: "info",
        }}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {canSync ? (
              <Button
                size="sm"
                variant="primary"
                disabled={syncing}
                onClick={() => void handleSyncGraph()}
              >
                <Sparkles className="h-3.5 w-3.5" />
                {syncing ? "Syncing Graph..." : "Sync Knowledge Graph"}
              </Button>
            ) : null}
            <Button
              size="sm"
              variant="secondary"
              disabled={loading}
              onClick={() => void loadGraph()}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              Refresh
            </Button>
          </div>
        }
      />

      {syncMsg ? (
        <div className="mb-4 flex items-center gap-2 rounded-md border border-status-healthy/40 bg-status-healthy/10 px-3 py-2 text-xs text-status-healthy">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{syncMsg}</span>
        </div>
      ) : null}

      {error ? (
        <div className="mb-4">
          <ErrorState title="Graph Error" message={error} onRetry={() => void loadGraph()} />
        </div>
      ) : null}

      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          label="Graph Nodes"
          value={String(overview?.total_nodes ?? 0)}
          statusLabel={`${overview?.isolated_nodes ?? 0} isolated`}
          statusTone="neutral"
          detail="Active canonical domain references"
          icon={<Network className="h-4 w-4" />}
        />
        <MetricCard
          label="Typed Relationships"
          value={String(overview?.total_edges ?? 0)}
          statusLabel={`${overview?.by_classification.observed ?? 0} observed / ${overview?.by_classification.inferred ?? 0} inferred`}
          statusTone="info"
          detail="Provenance-tracked directed edges"
          icon={<Share2 className="h-4 w-4" />}
        />
        <MetricCard
          label="Connected Components"
          value={String(overview?.connected_components ?? 0)}
          statusLabel={`Density ${overview ? overview.density.toFixed(4) : "0.0000"}`}
          statusTone="neutral"
          detail="Weakly connected clusters"
          icon={<GitFork className="h-4 w-4" />}
        />
        <MetricCard
          label="Vuln Exposure Edges"
          value={String(overview?.vulnerability_exposure_edges ?? 0)}
          statusLabel={`${overview?.asset_relationship_count ?? 0} asset edges`}
          statusTone={(overview?.vulnerability_exposure_edges ?? 0) > 0 ? "medium" : "healthy"}
          detail="HAS_VULNERABILITY & AFFECTED_BY"
          icon={<ShieldAlert className="h-4 w-4" />}
        />
      </section>

      <SurfaceCard
        title="Explorer Controls & Filters"
        subtitle="Filter by entity category, relationship type, or provenance classification"
        className="mt-6"
      >
        <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
          <input
            type="search"
            aria-label="Search graph entities"
            placeholder="Search nodes by display name..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="rounded-md border border-border-strong bg-surface px-3 py-1.5 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
          />
          <select
            aria-label="Relationship Type Filter"
            value={selectedRelType}
            onChange={(e) => setSelectedRelType(e.target.value as GraphEdgeType | "")}
            className="rounded-md border border-border-strong bg-surface px-2.5 py-1.5 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
          >
            <option value="">All Relationship Types</option>
            {EDGE_TYPE_OPTIONS.map((rt) => (
              <option key={rt} value={rt}>
                {rt}
              </option>
            ))}
          </select>
          <select
            aria-label="Edge Classification Filter"
            value={classificationFilter}
            onChange={(e) => setClassificationFilter(e.target.value as EdgeClassification | "")}
            className="rounded-md border border-border-strong bg-surface px-2.5 py-1.5 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
          >
            <option value="">Observed &amp; Inferred Edges</option>
            <option value="observed">Observed Only</option>
            <option value="inferred">Inferred Only</option>
          </select>
          <select
            aria-label="Graph Layout"
            value={layout}
            onChange={(e) => setLayout(e.target.value as GraphLayoutName)}
            className="rounded-md border border-border-strong bg-surface px-2.5 py-1.5 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
          >
            <option value="cose">Layout: Force-Directed (COSE)</option>
            <option value="breadthfirst">Layout: Hierarchical (Breadthfirst)</option>
            <option value="concentric">Layout: Concentric</option>
            <option value="circle">Layout: Circle</option>
          </select>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-1.5">
          {NODE_TYPE_OPTIONS.map((opt) => {
            const active = selectedEntityTypes.includes(opt.value);
            return (
              <button
                key={opt.value}
                type="button"
                onClick={() => toggleEntityType(opt.value)}
                className={`rounded-full border px-2.5 py-1 text-[11px] font-medium transition-colors ${
                  active
                    ? "border-accent-primary bg-accent-primary text-white"
                    : "border-border-strong bg-elevated text-text-secondary hover:bg-interactive"
                }`}
              >
                {opt.label}
              </button>
            );
          })}
          {selectedEntityTypes.length > 0 ? (
            <button
              type="button"
              onClick={() => setSelectedEntityTypes([])}
              className="ml-1 text-[11px] text-accent-primary hover:underline"
            >
              Reset entity filters
            </button>
          ) : null}
        </div>
      </SurfaceCard>

      <section className="mt-6 grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="space-y-3 xl:col-span-2">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border-subtle bg-surface px-3.5 py-2.5 shadow-sm">
            <div className="flex items-center gap-2 text-xs text-text-secondary">
              <span className="font-mono font-medium text-text-primary">
                Showing {nodes.length} node(s) · {edges.length} edge(s)
              </span>
              {truncated ? (
                <StatusBadge label="Bounded Result" tone="degraded" />
              ) : null}
              {neighborhoodMode ? (
                <span className="inline-flex items-center gap-1 rounded bg-accent-muted px-2 py-0.5 text-[11px] font-medium text-accent-primary">
                  {neighborhoodMode.depth}-hop view: {neighborhoodMode.rootName}
                  <button
                    type="button"
                    onClick={() => void loadGraph()}
                    aria-label="Exit neighborhood view"
                    className="ml-1 hover:text-text-primary"
                  >
                    <X className="h-3 w-3" />
                  </button>
                </span>
              ) : null}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <Button
                size="sm"
                variant="secondary"
                onClick={() => canvasRef.current?.zoomIn()}
                aria-label="Zoom in"
              >
                <ZoomIn className="h-3.5 w-3.5" />
              </Button>
              <Button
                size="sm"
                variant="secondary"
                onClick={() => canvasRef.current?.zoomOut()}
                aria-label="Zoom out"
              >
                <ZoomOut className="h-3.5 w-3.5" />
              </Button>
              <Button
                size="sm"
                variant="secondary"
                onClick={() => canvasRef.current?.fit()}
                aria-label="Fit graph to screen"
              >
                <Maximize2 className="h-3.5 w-3.5" />
                Fit
              </Button>
              <Button
                size="sm"
                variant="secondary"
                onClick={() => canvasRef.current?.resetViewport()}
                aria-label="Reset viewport"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                Reset
              </Button>
              {selectedNodeId || selectedEdgeId ? (
                <Button size="sm" variant="ghost" onClick={handleClearSelection}>
                  Clear Selection
                </Button>
              ) : null}
            </div>
          </div>

          {loading ? (
            <LoadingState label="Constructing Cytoscape knowledge graph..." />
          ) : nodes.length === 0 ? (
            <EmptyState
              title="No Graph Entities in Workspace"
              description="Synchronize workspace assets, packages, scans, and vulnerabilities to populate the cybersecurity knowledge graph."
              action={
                canSync ? (
                  <Button size="sm" variant="primary" onClick={() => void handleSyncGraph()}>
                    <Sparkles className="h-3.5 w-3.5" />
                    Sync Knowledge Graph
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <>
              <CytoscapeCanvas
                ref={canvasRef}
                nodes={nodes}
                edges={edges}
                layout={layout}
                selectedNodeId={selectedNodeId}
                selectedEdgeId={selectedEdgeId}
                onSelectNode={(id) => void handleSelectNode(id)}
                onSelectEdge={(id) => void handleSelectEdge(id)}
                onClearSelection={handleClearSelection}
              />

              {/* Accessible interactive entity & relationship quick-list for keyboard navigation and verification */}
              <SurfaceCard
                title="Visible Graph Elements"
                subtitle="Select any node or relationship to inspect provenance, neighbors, and blast radius"
              >
                <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                  <div>
                    <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-text-muted">
                      Nodes ({nodes.length})
                    </div>
                    <div className="max-h-40 space-y-1 overflow-y-auto pr-1">
                      {nodes.slice(0, 30).map((n) => (
                        <button
                          key={n.id}
                          type="button"
                          onClick={() => void handleSelectNode(n.id)}
                          className={`flex w-full items-center justify-between rounded px-2 py-1 text-left text-xs ${
                            selectedNodeId === n.id
                              ? "bg-accent-muted font-medium text-accent-primary"
                              : "hover:bg-elevated text-text-primary"
                          }`}
                        >
                          <span className="truncate">{n.display_name}</span>
                          <StatusBadge label={n.entity_type} tone="neutral" />
                        </button>
                      ))}
                    </div>
                  </div>
                  <div>
                    <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-text-muted">
                      Relationships ({edges.length})
                    </div>
                    <div className="max-h-40 space-y-1 overflow-y-auto pr-1">
                      {edges.slice(0, 30).map((e) => (
                        <button
                          key={e.id}
                          type="button"
                          onClick={() => void handleSelectEdge(e.id)}
                          className={`flex w-full items-center justify-between rounded px-2 py-1 text-left text-xs ${
                            selectedEdgeId === e.id
                              ? "bg-accent-muted font-medium text-accent-primary"
                              : "hover:bg-elevated text-text-secondary"
                          }`}
                        >
                          <span className="truncate font-mono text-[11px]">
                            {e.relationship_type}
                          </span>
                          <StatusBadge
                            label={e.classification}
                            tone={e.classification === "observed" ? "healthy" : "degraded"}
                          />
                        </button>
                      ))}
                    </div>
                  </div>
                </div>
              </SurfaceCard>
            </>
          )}
        </div>

        <div className="space-y-6">
          <SurfaceCard
            title="Selected Entity / Relationship"
            subtitle="Canonical provenance, connected neighbors, and blast radius"
          >
            {detailLoading ? (
              <LoadingState label="Loading entity details..." />
            ) : nodeDetail ? (
              <div className="space-y-4 text-xs">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <h3 className="text-sm font-semibold text-text-primary">
                      {nodeDetail.node.display_name}
                    </h3>
                    <div className="mt-1 flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-text-muted">
                      <StatusBadge label={nodeDetail.node.entity_type} tone="info" />
                      <span>
                        {nodeDetail.node.source_table}:{nodeDetail.node.source_id.slice(0, 8)}
                      </span>
                    </div>
                  </div>
                  {sourceLink ? (
                    <Link
                      to={sourceLink.to}
                      className="inline-flex items-center gap-1 rounded border border-border-strong bg-elevated px-2 py-1 text-[11px] font-medium text-accent-primary hover:bg-interactive"
                    >
                      {sourceLink.label}
                      <ExternalLink className="h-3 w-3" />
                    </Link>
                  ) : null}
                </div>

                <div className="flex flex-wrap gap-1.5">
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => void handleExpandNeighborhood(nodeDetail.node.id, 1)}
                  >
                    <Crosshair className="h-3 w-3" />
                    Explore 1-Hop
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => void handleExpandNeighborhood(nodeDetail.node.id, 2)}
                  >
                    Expand 2-Hop
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => canvasRef.current?.focusNode(nodeDetail.node.id)}
                  >
                    Center
                  </Button>
                </div>

                <div className="grid grid-cols-3 gap-2 rounded-md border border-border-subtle bg-elevated/60 p-2.5 text-center font-mono">
                  <div>
                    <div className="text-[10px] text-text-muted">IN DEGREE</div>
                    <div className="text-sm font-semibold text-text-primary">
                      {nodeDetail.in_degree}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] text-text-muted">OUT DEGREE</div>
                    <div className="text-sm font-semibold text-text-primary">
                      {nodeDetail.out_degree}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] text-text-muted">TOTAL</div>
                    <div className="text-sm font-semibold text-accent-primary">
                      {nodeDetail.total_degree}
                    </div>
                  </div>
                </div>

                {blastRadius ? (
                  <div className="rounded-md border border-border-subtle bg-elevated/50 p-3">
                    <div className="flex items-center justify-between font-medium text-text-primary">
                      <span>Structural Blast Radius ({blastRadius.max_hops}-hop)</span>
                      <span className="font-mono text-accent-primary">
                        {blastRadius.total_reachable_nodes} reachable
                      </span>
                    </div>
                    <p className="mt-1 text-[11px] text-text-secondary">
                      Direct: {blastRadius.direct_neighbors_count} · Multi-hop:{" "}
                      {blastRadius.multi_hop_reachable_count}
                    </p>
                    <p className="mt-1.5 text-[10px] text-text-muted">
                      {blastRadius.limitation_notice}
                    </p>
                  </div>
                ) : null}

                {Object.keys(nodeDetail.node.attributes_json).length > 0 ? (
                  <div>
                    <div className="mb-1 font-medium text-text-secondary">Entity Attributes</div>
                    <dl className="divide-y divide-border-subtle rounded border border-border-subtle bg-surface">
                      {Object.entries(nodeDetail.node.attributes_json).map(([k, val]) => (
                        <div key={k} className="flex justify-between gap-2 px-2.5 py-1.5">
                          <dt className="font-mono text-[11px] text-text-muted">{k}</dt>
                          <dd className="truncate font-mono text-[11px] text-text-primary">
                            {val === null || val === undefined ? "—" : String(val)}
                          </dd>
                        </div>
                      ))}
                    </dl>
                  </div>
                ) : null}

                {nodeDetail.related_vulnerabilities.length > 0 ? (
                  <div>
                    <div className="mb-1 font-medium text-text-secondary">
                      Connected Vulnerabilities ({nodeDetail.related_vulnerabilities.length})
                    </div>
                    <div className="space-y-1">
                      {nodeDetail.related_vulnerabilities.map((rv) => (
                        <button
                          key={rv.id}
                          type="button"
                          onClick={() => void handleSelectNode(rv.id)}
                          className="flex w-full items-center justify-between rounded border border-border-subtle bg-surface px-2.5 py-1.5 text-left hover:bg-elevated"
                        >
                          <span className="truncate font-medium text-text-primary">
                            {rv.display_name}
                          </span>
                          <StatusBadge label="vuln" tone="medium" />
                        </button>
                      ))}
                    </div>
                  </div>
                ) : null}

                <div>
                  <div className="mb-1 font-medium text-text-secondary">
                    Connected Relationships (
                    {nodeDetail.outgoing_edges.length + nodeDetail.incoming_edges.length})
                  </div>
                  <div className="max-h-48 space-y-1.5 overflow-y-auto">
                    {nodeDetail.outgoing_edges.map((item) => (
                      <button
                        key={item.edge.id}
                        type="button"
                        onClick={() => void handleSelectEdge(item.edge.id)}
                        className="block w-full rounded border border-border-subtle bg-surface px-2.5 py-1.5 text-left hover:bg-elevated"
                      >
                        <div className="font-mono text-[11px] text-accent-primary">
                          -&gt; {item.edge.relationship_type} ({item.edge.classification})
                        </div>
                        <div className="truncate text-text-primary">
                          {item.target_node.display_name}
                        </div>
                      </button>
                    ))}
                    {nodeDetail.incoming_edges.map((item) => (
                      <button
                        key={item.edge.id}
                        type="button"
                        onClick={() => void handleSelectEdge(item.edge.id)}
                        className="block w-full rounded border border-border-subtle bg-surface px-2.5 py-1.5 text-left hover:bg-elevated"
                      >
                        <div className="font-mono text-[11px] text-text-secondary">
                          &lt;- {item.edge.relationship_type} ({item.edge.classification})
                        </div>
                        <div className="truncate text-text-primary">
                          {item.source_node.display_name}
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            ) : edgeDetail ? (
              <div className="space-y-3 text-xs">
                <div className="flex items-center justify-between">
                  <StatusBadge label={edgeDetail.edge.relationship_type} tone="info" />
                  <StatusBadge
                    label={edgeDetail.edge.classification}
                    tone={edgeDetail.edge.classification === "observed" ? "healthy" : "degraded"}
                  />
                </div>
                <div className="rounded border border-border-subtle bg-elevated/60 p-3">
                  <div className="text-[11px] text-text-muted">Source Entity</div>
                  <button
                    type="button"
                    onClick={() => void handleSelectNode(edgeDetail.source_node.id)}
                    className="font-semibold text-accent-primary hover:underline"
                  >
                    {edgeDetail.source_node.display_name} ({edgeDetail.source_node.entity_type})
                  </button>
                  <div className="mt-2 text-[11px] text-text-muted">Target Entity</div>
                  <button
                    type="button"
                    onClick={() => void handleSelectNode(edgeDetail.target_node.id)}
                    className="font-semibold text-accent-primary hover:underline"
                  >
                    {edgeDetail.target_node.display_name} ({edgeDetail.target_node.entity_type})
                  </button>
                </div>

                <dl className="divide-y divide-border-subtle rounded border border-border-subtle text-[11px]">
                  <div className="flex justify-between px-2.5 py-1.5">
                    <dt className="text-text-muted">Provenance Source</dt>
                    <dd className="font-mono text-text-primary">
                      {edgeDetail.edge.provenance_source}
                    </dd>
                  </div>
                  <div className="flex justify-between px-2.5 py-1.5">
                    <dt className="text-text-muted">Evidence Ref</dt>
                    <dd className="font-mono text-text-primary">{edgeDetail.edge.evidence_ref}</dd>
                  </div>
                  <div className="flex justify-between px-2.5 py-1.5">
                    <dt className="text-text-muted">Confidence</dt>
                    <dd className="font-mono text-text-primary">
                      {edgeDetail.edge.confidence !== null
                        ? `${Math.round(edgeDetail.edge.confidence * 100)}%`
                        : "—"}
                    </dd>
                  </div>
                  <div className="flex justify-between px-2.5 py-1.5">
                    <dt className="text-text-muted">First Observed</dt>
                    <dd className="font-mono text-text-secondary">
                      {edgeDetail.edge.first_observed_at.slice(0, 19).replace("T", " ")}
                    </dd>
                  </div>
                  <div className="flex justify-between px-2.5 py-1.5">
                    <dt className="text-text-muted">Last Observed</dt>
                    <dd className="font-mono text-text-secondary">
                      {edgeDetail.edge.last_observed_at.slice(0, 19).replace("T", " ")}
                    </dd>
                  </div>
                </dl>
              </div>
            ) : (
              <EmptyState
                title="No Entity Selected"
                description="Click any node or edge in the dark Cytoscape canvas or element list to inspect attributes, evidence provenance, neighbors, and blast radius."
              />
            )}
          </SurfaceCard>
        </div>
      </section>

      <SurfaceCard
        title="NetworkX Structural Analytics"
        subtitle="Deterministic centrality rankings and connected component diagnostics"
        action={
          <div className="flex gap-1.5">
            <Button
              size="sm"
              variant={analyticsTab === "centrality" ? "primary" : "secondary"}
              onClick={() => setAnalyticsTab("centrality")}
            >
              Centrality
            </Button>
            <Button
              size="sm"
              variant={analyticsTab === "components" ? "primary" : "secondary"}
              onClick={() => setAnalyticsTab("components")}
            >
              Components ({components?.total_components ?? 0})
            </Button>
          </div>
        }
        className="mt-6"
      >
        {analyticsTab === "centrality" ? (
          <>
            <DataTable
              columns={centralityColumns}
              rows={centrality?.items ?? []}
              rowKey={(r) => r.node_id}
              isLoading={loading}
              emptyTitle="No Centrality Metrics Yet"
              emptyDescription="Synchronize the workspace graph to evaluate degree and betweenness centrality."
            />
            {centrality?.methodology_notes.length ? (
              <div className="mt-3 flex items-start gap-2 rounded-md border border-border-subtle bg-elevated/60 p-3 text-[11px] text-text-secondary">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-text-muted" />
                <ul className="space-y-1">
                  {centrality.methodology_notes.map((note) => (
                    <li key={note}>{note}</li>
                  ))}
                </ul>
              </div>
            ) : null}
          </>
        ) : components && components.items.length > 0 ? (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
            {components.items.map((comp) => (
              <div
                key={comp.component_index}
                className="rounded-md border border-border-subtle bg-elevated/50 p-3 text-xs"
              >
                <div className="flex items-center justify-between font-semibold text-text-primary">
                  <span>Component #{comp.component_index}</span>
                  <span className="font-mono text-[11px] text-accent-primary">
                    {comp.node_count} nodes · {comp.edge_count} edges
                  </span>
                </div>
                <div className="mt-1 font-mono text-[11px] text-text-muted">
                  Density: {comp.density.toFixed(4)}
                </div>
                <div className="mt-2 flex flex-wrap gap-1">
                  {Object.entries(comp.by_entity_type).map(([etype, cnt]) => (
                    <StatusBadge key={etype} label={`${etype}: ${cnt}`} tone="neutral" />
                  ))}
                </div>
              </div>
            ))}
          </div>
        ) : (
          <EmptyState
            title="No Connected Components"
            description="Synchronize workspace records to inspect connected security clusters."
          />
        )}
      </SurfaceCard>
    </div>
  );
}
