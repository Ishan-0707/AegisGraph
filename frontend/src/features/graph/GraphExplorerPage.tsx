import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bug,
  CheckCircle2,
  Compass,
  Crosshair,
  ExternalLink,
  EyeOff,
  FolderSearch,
  GitBranch,
  GitFork,
  Layers,
  Maximize2,
  Minimize2,
  Network,
  PanelRightClose,
  PanelRightOpen,
  RefreshCw,
  RotateCcw,
  Search,
  Share2,
  Sparkles,
  Target,
  X,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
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
  fetchCorrelations,
  type ThreatCorrelationItem,
} from "@/lib/api/aiAnalyst";
import {
  fetchAttackPathDetail,
  fetchCandidatePaths,
  fetchCrownJewels,
  fetchEntryPoints,
  type AttackPathDetail,
  type AttackPathSummary,
} from "@/lib/api/attackPaths";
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
import {
  fetchInvestigationDetail,
  fetchInvestigations,
  type InvestigationDetailItem,
  type InvestigationItem,
} from "@/lib/api/investigations";

import { useAuth } from "../auth/AuthContext";

import {
  CytoscapeCanvas,
  type CytoscapeCanvasHandle,
  type GraphLayoutName,
} from "./CytoscapeCanvas";
import {
  deriveNodeRisk,
  nodeMatchesSeverityFilter,
  type GraphExplorerMode,
  type SeverityFilter,
} from "./graphLayouts";

const hasInternalPhaseReference = (text: string) => /\bphase\s+\d+[a-z]?\b/i.test(text);

const MODE_DEFINITIONS: Array<{
  id: GraphExplorerMode;
  label: string;
  description: string;
  defaultLayout: GraphLayoutName;
}> = [
  {
    id: "overview",
    label: "Workspace Overview",
    description: "Clustered constellation of assets, software packages, identities, findings, and exposures.",
    defaultLayout: "semantic",
  },
  {
    id: "attack_path",
    label: "Attack Path View",
    description: "Directional trace from exposed entry point through pivots to crown-jewel targets.",
    defaultLayout: "semantic",
  },
  {
    id: "asset_relationships",
    label: "Asset Relationships",
    description: "Asset-centric dependency, network IP, repository, owner, and package topology.",
    defaultLayout: "semantic",
  },
  {
    id: "threat_intel",
    label: "Threat Intelligence",
    description: "Vulnerabilities, CISA KEVs, ML detections, and cross-signal threat exposure layers.",
    defaultLayout: "layered",
  },
  {
    id: "investigation_context",
    label: "Investigation Context",
    description: "Subgraph scoped around entities and observations linked to an active case.",
    defaultLayout: "semantic",
  },
];

const NODE_TYPE_OPTIONS: { value: GraphNodeType; label: string }[] = [
  { value: "asset", label: "Assets" },
  { value: "sensitive_resource", label: "Sensitive Resources" },
  { value: "repository", label: "Repositories" },
  { value: "software_package", label: "Packages" },
  { value: "vulnerability", label: "Vulnerabilities" },
  { value: "detection", label: "ML Detections" },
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
  if (node.source_table === "threat_detections") {
    return { label: "Open Detection", to: `/ml-analytics/${node.source_id}` };
  }
  return null;
}

export function GraphExplorerPage() {
  const { activeWorkspace, activeRole } = useAuth();
  const canSync = activeRole === "owner" || activeRole === "admin" || activeRole === "analyst";
  const canvasRef = useRef<CytoscapeCanvasHandle | null>(null);

  const [overview, setOverview] = useState<GraphOverview | null>(null);
  const [rawNodes, setRawNodes] = useState<GraphNode[]>([]);
  const [rawEdges, setRawEdges] = useState<GraphEdge[]>([]);
  const [truncated, setTruncated] = useState(false);

  const [centrality, setCentrality] = useState<CentralityAnalyticsResponse | null>(null);
  const [components, setComponents] = useState<ConnectedComponentsResponse | null>(null);
  const [analyticsTab, setAnalyticsTab] = useState<"centrality" | "components">("centrality");

  // Modes & domain intelligence overlays
  const [mode, setMode] = useState<GraphExplorerMode>("overview");
  const [layout, setLayout] = useState<GraphLayoutName>("semantic");
  const [attackPaths, setAttackPaths] = useState<AttackPathSummary[]>([]);
  const [selectedAttackPathId, setSelectedAttackPathId] = useState<string>("");
  const [attackPathDetail, setAttackPathDetail] = useState<AttackPathDetail | null>(null);
  const [entryPointNodeIds, setEntryPointNodeIds] = useState<Set<string>>(new Set());
  const [crownJewelNodeIds, setCrownJewelNodeIds] = useState<Set<string>>(new Set());
  const [correlations, setCorrelations] = useState<ThreatCorrelationItem[]>([]);
  const [investigations, setInvestigations] = useState<InvestigationItem[]>([]);
  const [selectedInvestigationId, setSelectedInvestigationId] = useState<string>("");
  const [investigationDetail, setInvestigationDetail] = useState<InvestigationDetailItem | null>(null);

  // Filters & interactive controls
  const [search, setSearch] = useState("");
  const [selectedEntityTypes, setSelectedEntityTypes] = useState<GraphNodeType[]>([]);
  const [collapsedEntityTypes, setCollapsedEntityTypes] = useState<GraphNodeType[]>([]);
  const [selectedRelType, setSelectedRelType] = useState<GraphEdgeType | "">("");
  const [classificationFilter, setClassificationFilter] = useState<EdgeClassification | "">("");
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("all");
  const [focusMode, setFocusMode] = useState(true);
  const [showMinimap, setShowMinimap] = useState(true);
  const [expandedCanvas, setExpandedCanvas] = useState(false);
  const [inspectorOpen, setInspectorOpen] = useState(true);
  const [isolateModeSubgraph, setIsolateModeSubgraph] = useState(true);

  const [neighborhoodMode, setNeighborhoodMode] = useState<{
    rootName: string;
    depth: number;
  } | null>(null);

  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [nodeDetail, setNodeDetail] = useState<GraphNodeDetail | null>(null);
  const [edgeDetail, setEdgeDetail] = useState<GraphEdgeWithPeers | null>(null);
  const [blastRadius, setBlastRadius] = useState<BlastRadiusResponse | null>(null);
  const methodologyNotes =
    centrality?.methodology_notes.filter((note) => !hasInternalPhaseReference(note)) ?? [];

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
          search: undefined,
          limit: 250,
        }),
        fetchCentralityAnalytics(activeWorkspace.id, 15),
        fetchConnectedComponents(activeWorkspace.id),
      ]);
      setOverview(ovRes);
      setRawNodes(visRes.nodes);
      setRawEdges(visRes.edges);
      setTruncated(visRes.truncated);
      setCentrality(centRes);
      setComponents(compRes);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load workspace graph.");
    } finally {
      setLoading(false);
    }
  }, [activeWorkspace, classificationFilter, selectedEntityTypes, selectedRelType]);

  useEffect(() => {
    void loadGraph();
  }, [loadGraph]);

  // Load enrichment metadata for Entry Points, Crown Jewels, Attack Paths, Intel & Cases safely
  useEffect(() => {
    const wsId = activeWorkspace?.id;
    if (!wsId) return;
    let cancelled = false;
    void (async () => {
      const [epRes, cjRes, apRes, corrRes, invRes] = await Promise.allSettled([
        fetchEntryPoints(wsId),
        fetchCrownJewels(wsId),
        fetchCandidatePaths(wsId, { page_size: 25 }),
        fetchCorrelations(wsId, { page_size: 40 }),
        fetchInvestigations(wsId, { limit: 25 }),
      ]);
      if (cancelled) return;
      if (epRes.status === "fulfilled" && Array.isArray(epRes.value)) {
        setEntryPointNodeIds(
          new Set(
            epRes.value
              .filter((ep) => ep.is_entry_point && ep.graph_node_id)
              .map((ep) => ep.graph_node_id as string),
          ),
        );
      }
      if (cjRes.status === "fulfilled" && Array.isArray(cjRes.value)) {
        setCrownJewelNodeIds(
          new Set(
            cjRes.value
              .filter((cj) => cj.is_crown_jewel && cj.graph_node_id)
              .map((cj) => cj.graph_node_id as string),
          ),
        );
      }
      if (apRes.status === "fulfilled" && Array.isArray(apRes.value?.items)) {
        const items = apRes.value.items;
        setAttackPaths(items);
        setSelectedAttackPathId((prev) =>
          prev && items.some((p: AttackPathSummary) => p.id === prev)
            ? prev
            : items[0]?.id ?? "",
        );
      }
      if (corrRes.status === "fulfilled" && Array.isArray(corrRes.value?.items)) {
        setCorrelations(corrRes.value.items);
      }
      if (invRes.status === "fulfilled" && Array.isArray(invRes.value?.items)) {
        setInvestigations(invRes.value.items);
        setSelectedInvestigationId((prev) =>
          prev && invRes.value.items.some((inv) => inv.id === prev)
            ? prev
            : invRes.value.items[0]?.id ?? "",
        );
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [activeWorkspace?.id]);

  // Fetch detailed Attack Path steps when an attack path is selected
  useEffect(() => {
    const wsId = activeWorkspace?.id;
    if (!wsId || !selectedAttackPathId) {
      setAttackPathDetail(null);
      return;
    }
    let cancelled = false;
    void (async () => {
      try {
        const detail = await fetchAttackPathDetail(wsId, selectedAttackPathId);
        if (!cancelled && detail && Array.isArray(detail.steps)) {
          setAttackPathDetail(detail);
        }
      } catch {
        if (!cancelled) setAttackPathDetail(null);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [activeWorkspace?.id, selectedAttackPathId]);

  // Fetch Investigation details when active in Investigation Context mode
  useEffect(() => {
    const wsId = activeWorkspace?.id;
    if (!wsId || !selectedInvestigationId || mode !== "investigation_context") {
      return;
    }
    let cancelled = false;
    void (async () => {
      try {
        const detail = await fetchInvestigationDetail(wsId, selectedInvestigationId);
        if (!cancelled && detail && Array.isArray(detail.links)) {
          setInvestigationDetail(detail);
        }
      } catch {
        if (!cancelled) setInvestigationDetail(null);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [activeWorkspace?.id, selectedInvestigationId, mode]);

  const handleSelectNode = useCallback(
    async (nodeId: string) => {
      if (!activeWorkspace) return;
      setSelectedNodeId(nodeId);
      setSelectedEdgeId(null);
      setEdgeDetail(null);
      setInspectorOpen(true);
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
      setInspectorOpen(true);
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
      setRawNodes(nb.nodes.map((item) => item.node));
      setRawEdges(nb.edges);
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

  function handleModeChange(nextMode: GraphExplorerMode) {
    setMode(nextMode);
    const meta = MODE_DEFINITIONS.find((m) => m.id === nextMode);
    if (meta) setLayout(meta.defaultLayout);
  }

  function toggleEntityType(value: GraphNodeType) {
    setSelectedEntityTypes((prev) =>
      prev.includes(value) ? prev.filter((item) => item !== value) : [...prev, value],
    );
  }

  function toggleCollapsedGroup(entityType: GraphNodeType) {
    setCollapsedEntityTypes((prev) =>
      prev.includes(entityType)
        ? prev.filter((t) => t !== entityType)
        : [...prev, entityType],
    );
  }

  // Compute active Attack Path highlighted nodes and edges
  const { pathNodeIds, pathEdgeIds } = useMemo(() => {
    const pNodes = new Set<string>();
    const pEdges = new Set<string>();
    if (!attackPathDetail) return { pathNodeIds: pNodes, pathEdgeIds: pEdges };
    pNodes.add(attackPathDetail.entry_node_id);
    pNodes.add(attackPathDetail.target_node_id);
    for (const step of attackPathDetail.steps) {
      pNodes.add(step.source_node_id);
      pNodes.add(step.target_node_id);
      if (step.graph_edge_id) {
        pEdges.add(step.graph_edge_id);
      } else {
        for (const e of rawEdges) {
          if (
            (e.source_node_id === step.source_node_id && e.target_node_id === step.target_node_id) ||
            (e.source_node_id === step.target_node_id && e.target_node_id === step.source_node_id)
          ) {
            pEdges.add(e.id);
          }
        }
      }
    }
    return { pathNodeIds: pNodes, pathEdgeIds: pEdges };
  }, [attackPathDetail, rawEdges]);

  // Compute Investigation Context matching node IDs from linked assets, vulns, detections, and paths
  const investigationNodeIds = useMemo(() => {
    const ids = new Set<string>();
    if (!investigationDetail) return ids;
    const sourceIds = new Set<string>();
    for (const lnk of investigationDetail.links) {
      sourceIds.add(lnk.entity_id);
      if (lnk.entity_type === "attack_path") {
        const matchedPath = attackPaths.find((p) => p.id === lnk.entity_id);
        if (matchedPath) {
          ids.add(matchedPath.entry_node_id);
          ids.add(matchedPath.target_node_id);
        }
      }
    }
    for (const n of rawNodes) {
      if (sourceIds.has(n.source_id) || sourceIds.has(n.id)) {
        ids.add(n.id);
      }
    }
    // Expand 1 hop around directly linked records so context is clear
    const directIds = new Set(ids);
    for (const e of rawEdges) {
      if (directIds.has(e.source_node_id)) ids.add(e.target_node_id);
      if (directIds.has(e.target_node_id)) ids.add(e.source_node_id);
    }
    return ids;
  }, [investigationDetail, attackPaths, rawNodes, rawEdges]);

  // Apply client-side mode scoping, collapsed groups, severity filters, and search highlight
  const { visibleNodes, visibleEdges, searchMatches } = useMemo(() => {
    const degMap = new Map<string, number>();
    for (const n of rawNodes) degMap.set(n.id, 0);
    for (const e of rawEdges) {
      degMap.set(e.source_node_id, (degMap.get(e.source_node_id) ?? 0) + 1);
      degMap.set(e.target_node_id, (degMap.get(e.target_node_id) ?? 0) + 1);
    }

    const collapsedSet = new Set(collapsedEntityTypes);
    const term = search.trim().toLowerCase();

    const filteredByMode = rawNodes.filter((n) => {
      if (collapsedSet.has(n.entity_type)) return false;

      const meta = deriveNodeRisk(n, degMap.get(n.id) ?? 0, {
        crownJewelNodeIds,
        entryPointNodeIds,
        activePathNodeIds: pathNodeIds,
      });
      if (!nodeMatchesSeverityFilter(meta, severityFilter)) return false;

      if (!isolateModeSubgraph) return true;

      if (mode === "attack_path" && pathNodeIds.size > 0) {
        if (pathNodeIds.has(n.id)) return true;
        // Include direct neighboring vulnerabilities/packages on path assets
        return rawEdges.some(
          (e) =>
            (pathNodeIds.has(e.source_node_id) && e.target_node_id === n.id) ||
            (pathNodeIds.has(e.target_node_id) && e.source_node_id === n.id),
        );
      }

      if (mode === "asset_relationships") {
        return n.entity_type !== "finding" && n.entity_type !== "workspace";
      }

      if (mode === "threat_intel") {
        if (
          n.entity_type === "vulnerability" ||
          n.entity_type === "detection" ||
          n.entity_type === "finding"
        ) {
          return true;
        }
        if (n.entity_type === "asset" || n.entity_type === "sensitive_resource" || n.entity_type === "software_package") {
          return rawEdges.some((e) => {
            const peerId = e.source_node_id === n.id ? e.target_node_id : e.target_node_id === n.id ? e.source_node_id : null;
            if (!peerId) return false;
            const peer = rawNodes.find((x) => x.id === peerId);
            return peer
              ? peer.entity_type === "vulnerability" ||
                  peer.entity_type === "detection" ||
                  peer.entity_type === "finding"
              : false;
          });
        }
        return false;
      }

      if (mode === "investigation_context" && investigationNodeIds.size > 0) {
        return investigationNodeIds.has(n.id);
      }

      return true;
    });

    const nodePool = filteredByMode.length > 0 ? filteredByMode : rawNodes.filter((n) => !collapsedSet.has(n.entity_type));

    const matches = term
      ? nodePool.filter(
          (n) =>
            n.display_name.toLowerCase().includes(term) ||
            n.entity_type.toLowerCase().includes(term) ||
            n.node_key.toLowerCase().includes(term),
        )
      : [];

    const finalNodes = term && matches.length > 0 && matches.length < nodePool.length
      ? (() => {
          const matchIds = new Set(matches.map((m) => m.id));
          const expandedIds = new Set(matchIds);
          for (const e of rawEdges) {
            if (matchIds.has(e.source_node_id)) expandedIds.add(e.target_node_id);
            if (matchIds.has(e.target_node_id)) expandedIds.add(e.source_node_id);
          }
          return nodePool.filter((n) => expandedIds.has(n.id));
        })()
      : nodePool;

    const finalNodeSet = new Set(finalNodes.map((n) => n.id));
    const finalEdges = rawEdges.filter(
      (e) => finalNodeSet.has(e.source_node_id) && finalNodeSet.has(e.target_node_id),
    );

    return { visibleNodes: finalNodes, visibleEdges: finalEdges, searchMatches: matches.slice(0, 8) };
  }, [
    rawNodes,
    rawEdges,
    collapsedEntityTypes,
    search,
    crownJewelNodeIds,
    entryPointNodeIds,
    pathNodeIds,
    severityFilter,
    isolateModeSubgraph,
    mode,
    investigationNodeIds,
  ]);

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
          onClick={() => {
            void handleSelectNode(row.node_id);
            canvasRef.current?.focusNode(row.node_id);
          }}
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
  const activeModeMeta = MODE_DEFINITIONS.find((m) => m.id === mode)!;
  const selectedNodeRisk = nodeDetail
    ? deriveNodeRisk(nodeDetail.node, nodeDetail.total_degree, {
        crownJewelNodeIds,
        entryPointNodeIds,
        activePathNodeIds: pathNodeIds,
      })
    : null;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Security Graph"
        description={`PostgreSQL + NetworkX security knowledge graph visualizing factual asset, package, user, network, finding, and vulnerability relationships in ${activeWorkspace.name}.`}
        breadcrumbs={[
          { label: "AegisGraph", to: "/" },
          { label: "Security Graph" },
        ]}
        badge={{
          label: `${overview?.total_nodes ?? 0} nodes / ${overview?.total_edges ?? 0} edges`,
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
        <div className="flex items-center gap-2 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3.5 py-2 text-xs text-emerald-300">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{syncMsg}</span>
        </div>
      ) : null}

      {error ? (
        <ErrorState title="Graph Error" message={error} onRetry={() => void loadGraph()} />
      ) : null}

      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          label="Graph Nodes"
          value={String(overview?.total_nodes ?? 0)}
          statusLabel={`${overview?.isolated_nodes ?? 0} isolated`}
          statusTone="neutral"
          accent="primary"
          detail="Active canonical domain references"
          icon={<Network className="h-4 w-4" />}
        />
        <MetricCard
          label="Typed Relationships"
          value={String(overview?.total_edges ?? 0)}
          statusLabel={`${overview?.by_classification.observed ?? 0} observed / ${overview?.by_classification.inferred ?? 0} inferred`}
          statusTone="info"
          accent="teal"
          detail="Provenance-tracked directed edges"
          icon={<Share2 className="h-4 w-4" />}
        />
        <MetricCard
          label="Connected Components"
          value={String(overview?.connected_components ?? 0)}
          statusLabel={`Density ${overview ? overview.density.toFixed(4) : "0.0000"}`}
          statusTone="neutral"
          accent="healthy"
          detail="Weakly connected clusters"
          icon={<GitFork className="h-4 w-4" />}
        />
        <MetricCard
          label="Vuln Exposure Edges"
          value={String(overview?.vulnerability_exposure_edges ?? 0)}
          statusLabel={`${overview?.asset_relationship_count ?? 0} asset edges`}
          statusTone={(overview?.vulnerability_exposure_edges ?? 0) > 0 ? "medium" : "healthy"}
          accent="amber"
          detail="HAS_VULNERABILITY & AFFECTED_BY"
          icon={<Bug className="h-4 w-4" />}
        />
      </section>

      {/* Graph Visualization Mode Switcher + Context Ribbon */}
      <SurfaceCard
        title="Intelligence Perspective & Filtering"
        subtitle={activeModeMeta.description}
        action={
          <label className="inline-flex cursor-pointer items-center gap-2 text-[11px] text-text-secondary">
            <input
              type="checkbox"
              checked={isolateModeSubgraph}
              onChange={(e) => setIsolateModeSubgraph(e.target.checked)}
              className="rounded border-border-strong bg-elevated text-cyan-400"
            />
            Scope canvas to mode
          </label>
        }
      >
        <div
          role="tablist"
          aria-label="Graph Visualization Modes"
          className="flex flex-wrap gap-2 border-b border-border-subtle pb-3.5"
        >
          {MODE_DEFINITIONS.map((m) => {
            const active = mode === m.id;
            return (
              <button
                key={m.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => handleModeChange(m.id)}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-all ${
                  active
                    ? "border-cyan-400/70 bg-cyan-500/15 text-cyan-200 shadow-glow"
                    : "border-border-subtle bg-elevated/60 text-text-secondary hover:border-border-strong hover:text-text-primary"
                }`}
              >
                {m.id === "attack_path" && <GitBranch className="h-3.5 w-3.5 text-cyan-400" />}
                {m.id === "overview" && <Network className="h-3.5 w-3.5 text-teal-400" />}
                {m.id === "asset_relationships" && <Layers className="h-3.5 w-3.5 text-sky-400" />}
                {m.id === "threat_intel" && <Activity className="h-3.5 w-3.5 text-amber-400" />}
                {m.id === "investigation_context" && <FolderSearch className="h-3.5 w-3.5 text-accent-secondary" />}
                {m.label}
              </button>
            );
          })}
        </div>

        {/* Mode-specific tactical ribbon */}
        {mode === "attack_path" ? (
          <div className="mt-3.5 rounded-xl border border-cyan-500/25 bg-canvas/70 p-3.5">
            {attackPaths.length === 0 ? (
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-text-secondary">
                <span>
                  No candidate attack paths persisted yet. Showing entry-point & vulnerability topology.
                </span>
                <Link
                  to="/attack-paths"
                  className="inline-flex items-center gap-1 text-cyan-400 hover:underline"
                >
                  Open Attack Path Engine <ExternalLink className="h-3 w-3" />
                </Link>
              </div>
            ) : (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-cyan-300">
                      <Target className="h-3.5 w-3.5" /> Active Attack Chain
                    </span>
                    <select
                      aria-label="Select candidate attack path"
                      value={selectedAttackPathId}
                      onChange={(e) => setSelectedAttackPathId(e.target.value)}
                      className="rounded-lg border border-border-strong bg-elevated px-2.5 py-1 text-xs text-text-primary focus:border-cyan-400 focus:outline-none"
                    >
                      {attackPaths.map((ap) => (
                        <option key={ap.id} value={ap.id}>
                          [{ap.risk_level.toUpperCase()} {ap.overall_risk_score.toFixed(0)}] {ap.title}
                        </option>
                      ))}
                    </select>
                  </div>
                  {attackPathDetail ? (
                    <Link
                      to={`/attack-paths/${attackPathDetail.id}`}
                      className="inline-flex items-center gap-1 rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1 text-[11px] font-medium text-cyan-300 hover:bg-cyan-500/20"
                    >
                      Full Path Analysis <ExternalLink className="h-3 w-3" />
                    </Link>
                  ) : null}
                </div>

                {attackPathDetail && attackPathDetail.steps.length > 0 ? (
                  <div className="flex flex-wrap items-center gap-2 overflow-x-auto pb-1">
                    {attackPathDetail.steps
                      .slice()
                      .sort((a, b) => a.step_order - b.step_order)
                      .map((step, idx) => (
                        <div key={step.id} className="flex items-center gap-2">
                          {idx === 0 ? (
                            <button
                              type="button"
                              onClick={() => {
                                void handleSelectNode(step.source_node_id);
                                canvasRef.current?.focusNode(step.source_node_id);
                              }}
                              className="rounded-lg border border-cyan-400/50 bg-cyan-500/10 px-2.5 py-1 text-left text-[11px]"
                            >
                              <div className="font-mono text-[9px] uppercase text-cyan-300">
                                Entry Point
                              </div>
                              <div className="font-semibold text-white">
                                {step.source_display_name}
                              </div>
                            </button>
                          ) : null}
                          <div className="flex flex-col items-center">
                            <span
                              className={`font-mono text-[9px] uppercase ${
                                step.observed_status === "observed"
                                  ? "text-cyan-300"
                                  : "text-amber-300"
                              }`}
                            >
                              {step.relationship_type} ({step.observed_status})
                            </span>
                            <ArrowRight
                              className={`h-3.5 w-3.5 ${
                                step.observed_status === "observed"
                                  ? "text-cyan-400"
                                  : "text-amber-400"
                              }`}
                            />
                          </div>
                          <button
                            type="button"
                            onClick={() => {
                              void handleSelectNode(step.target_node_id);
                              canvasRef.current?.focusNode(step.target_node_id);
                            }}
                            className={`rounded-lg border px-2.5 py-1 text-left text-[11px] ${
                              idx === attackPathDetail.steps.length - 1
                                ? "border-rose-400/60 bg-rose-500/15"
                                : "border-border-strong bg-elevated"
                            }`}
                          >
                            <div className="font-mono text-[9px] uppercase text-text-muted">
                              {idx === attackPathDetail.steps.length - 1
                                ? "Crown Jewel Target"
                                : step.cve_id || `Pivot #${step.step_order}`}
                            </div>
                            <div className="font-semibold text-white">
                              {step.target_display_name}
                            </div>
                          </button>
                        </div>
                      ))}
                  </div>
                ) : null}
              </div>
            )}
          </div>
        ) : null}

        {mode === "threat_intel" ? (
          <div className="mt-3.5 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/25 bg-canvas/70 px-3.5 py-2.5 text-xs">
            <div className="flex flex-wrap items-center gap-3">
              <span className="font-semibold text-amber-300">
                Active Threat Correlations: {correlations.length}
              </span>
              {correlations.slice(0, 3).map((c) => (
                <span
                  key={c.id}
                  className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 font-mono text-[11px] text-amber-200"
                >
                  {c.cve_ids_json[0] ?? c.correlation_type} · {c.severity.toUpperCase()}
                </span>
              ))}
            </div>
            <Link to="/intelligence" className="text-[11px] text-cyan-400 hover:underline">
              Open Correlation Workbench →
            </Link>
          </div>
        ) : null}

        {mode === "investigation_context" ? (
          <div className="mt-3.5 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-accent-secondary/25 bg-canvas/70 px-3.5 py-2.5 text-xs">
            {investigations.length === 0 ? (
              <span className="text-text-secondary">
                No workspace investigations exist yet. Open a case in Investigations to isolate linked graph evidence.
              </span>
            ) : (
              <>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-amber-200">Case Context:</span>
                  <select
                    aria-label="Select investigation context"
                    value={selectedInvestigationId}
                    onChange={(e) => setSelectedInvestigationId(e.target.value)}
                    className="rounded-lg border border-border-strong bg-elevated px-2.5 py-1 text-xs text-text-primary focus:border-cyan-400 focus:outline-none"
                  >
                    {investigations.map((inv) => (
                      <option key={inv.id} value={inv.id}>
                        [{inv.severity.toUpperCase()}] {inv.title} ({inv.status})
                      </option>
                    ))}
                  </select>
                  <span className="font-mono text-[11px] text-text-muted">
                    {investigationNodeIds.size} linked graph node(s)
                  </span>
                </div>
                {selectedInvestigationId ? (
                  <Link
                    to={`/investigations/${selectedInvestigationId}`}
                    className="inline-flex items-center gap-1 text-[11px] text-cyan-400 hover:underline"
                  >
                    Open Case <ExternalLink className="h-3 w-3" />
                  </Link>
                ) : null}
              </>
            )}
          </div>
        ) : null}

        {/* Filter Toolbar */}
        <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-5">
          <div className="relative md:col-span-2">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-text-muted" />
            <input
              type="search"
              aria-label="Search graph entities"
              placeholder="Locate node by name, CVE, IP, or type..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full rounded-lg border border-border-strong bg-elevated py-1.5 pl-8 pr-3 text-xs text-text-primary placeholder:text-text-muted focus:border-cyan-400 focus:outline-none"
            />
            {searchMatches.length > 0 ? (
              <div className="absolute left-0 right-0 top-9 z-40 max-h-44 overflow-y-auto rounded-xl border border-cyan-500/35 bg-[#101815] p-1.5 shadow-obsidian">
                {searchMatches.map((m) => (
                  <button
                    key={m.id}
                    type="button"
                    onClick={() => {
                      void handleSelectNode(m.id);
                      canvasRef.current?.focusNode(m.id);
                    }}
                    className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left text-xs hover:bg-interactive"
                  >
                    <span className="truncate font-medium text-text-primary">{m.display_name}</span>
                    <StatusBadge label={m.entity_type} tone="neutral" />
                  </button>
                ))}
              </div>
            ) : null}
          </div>

          <select
            aria-label="Severity & Risk Filter"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value as SeverityFilter)}
            className="rounded-lg border border-border-strong bg-elevated px-2.5 py-1.5 text-xs text-text-primary focus:border-cyan-400 focus:outline-none"
          >
            <option value="all">All Risk &amp; Severity Tiers</option>
            <option value="critical">Critical / KEV / Crown Jewels</option>
            <option value="high_plus">High &amp; Critical Only</option>
            <option value="medium_plus">Medium+ Exposed</option>
          </select>

          <select
            aria-label="Relationship Type Filter"
            value={selectedRelType}
            onChange={(e) => setSelectedRelType(e.target.value as GraphEdgeType | "")}
            className="rounded-lg border border-border-strong bg-elevated px-2.5 py-1.5 text-xs text-text-primary focus:border-cyan-400 focus:outline-none"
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
            className="rounded-lg border border-border-strong bg-elevated px-2.5 py-1.5 text-xs text-text-primary focus:border-cyan-400 focus:outline-none"
          >
            <option value="">Observed &amp; Inferred Edges</option>
            <option value="observed">Observed Only</option>
            <option value="inferred">Inferred Only</option>
          </select>
        </div>

        {/* Entity Type Filter Chips & Group Collapse Controls */}
        <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            {NODE_TYPE_OPTIONS.map((opt) => {
              const active = selectedEntityTypes.includes(opt.value);
              const hidden = collapsedEntityTypes.includes(opt.value);
              return (
                <button
                  key={opt.value}
                  type="button"
                  onClick={() => toggleEntityType(opt.value)}
                  className={`rounded-full border px-2.5 py-1 text-[11px] font-medium transition-colors ${
                    active
                      ? "border-cyan-400 bg-cyan-500/20 text-cyan-200"
                      : hidden
                        ? "border-border-subtle bg-canvas/50 text-text-muted line-through opacity-60"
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
                className="ml-1 text-[11px] text-cyan-400 hover:underline"
              >
                Reset entity filters
              </button>
            ) : null}
          </div>

          {/* Quick Collapse Group Toggles */}
          <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
            <span className="inline-flex items-center gap-1 text-text-muted">
              <EyeOff className="h-3 w-3" /> Declutter:
            </span>
            {(["software_package", "finding", "workspace"] as GraphNodeType[]).map((grp) => {
              const isHidden = collapsedEntityTypes.includes(grp);
              const label =
                grp === "software_package"
                  ? "Packages"
                  : grp === "finding"
                    ? "Raw Findings"
                    : "Workspace Hub";
              return (
                <button
                  key={grp}
                  type="button"
                  onClick={() => toggleCollapsedGroup(grp)}
                  className={`rounded-md border px-2 py-0.5 transition-colors ${
                    isHidden
                      ? "border-amber-400/50 bg-amber-500/15 text-amber-200"
                      : "border-border-subtle bg-elevated/70 text-text-secondary hover:text-text-primary"
                  }`}
                >
                  {isHidden ? `Show ${label}` : `Hide ${label}`}
                </button>
              );
            })}
          </div>
        </div>
      </SurfaceCard>

      {/* Main Graph Canvas + Collapsible Inspector Workspace */}
      <section className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        <div className={`space-y-3 ${inspectorOpen ? "xl:col-span-8" : "xl:col-span-12"}`}>
          {/* Canvas Action Toolbar */}
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-border-subtle bg-surface px-3.5 py-2.5">
            <div className="flex flex-wrap items-center gap-2 text-xs text-text-secondary">
              <span className="font-mono font-medium text-text-primary">
                Showing {visibleNodes.length} node(s) · {visibleEdges.length} edge(s)
              </span>
              {truncated ? <StatusBadge label="Bounded Result" tone="degraded" /> : null}
              {neighborhoodMode ? (
                <span className="inline-flex items-center gap-1 rounded bg-cyan-500/15 px-2 py-0.5 text-[11px] font-medium text-cyan-300">
                  {neighborhoodMode.depth}-hop view: {neighborhoodMode.rootName}
                  <button
                    type="button"
                    onClick={() => void loadGraph()}
                    aria-label="Exit neighborhood view"
                    className="ml-1 hover:text-white"
                  >
                    <X className="h-3 w-3" />
                  </button>
                </span>
              ) : null}
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <select
                aria-label="Graph Layout"
                value={layout}
                onChange={(e) => setLayout(e.target.value as GraphLayoutName)}
                className="rounded-lg border border-border-strong bg-elevated px-2.5 py-1.5 text-xs text-text-primary focus:border-cyan-400 focus:outline-none"
              >
                <option value="semantic">Layout: Smart Constellation</option>
                <option value="layered">Layout: Layered Flow</option>
                <option value="cose">Layout: Force-Directed (Spaced)</option>
                <option value="concentric">Layout: Risk Concentric</option>
              </select>

              <Button
                size="sm"
                variant={focusMode ? "primary" : "secondary"}
                onClick={() => setFocusMode((prev) => !prev)}
                aria-pressed={focusMode}
                title="Dim unrelated nodes when selecting an entity"
              >
                <Crosshair className="h-3.5 w-3.5" />
                Focus
              </Button>
              <Button
                size="sm"
                variant={showMinimap ? "primary" : "secondary"}
                onClick={() => setShowMinimap((prev) => !prev)}
                aria-label="Toggle minimap"
              >
                <Compass className="h-3.5 w-3.5" />
              </Button>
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
              <Button
                size="sm"
                variant="secondary"
                onClick={() => setExpandedCanvas((prev) => !prev)}
                aria-label="Toggle canvas height"
                title={expandedCanvas ? "Standard canvas height" : "Expand canvas height"}
              >
                {expandedCanvas ? (
                  <Minimize2 className="h-3.5 w-3.5" />
                ) : (
                  <Maximize2 className="h-3.5 w-3.5 text-cyan-400" />
                )}
              </Button>
              <Button
                size="sm"
                variant="secondary"
                onClick={() => setInspectorOpen((prev) => !prev)}
                aria-label={inspectorOpen ? "Collapse inspector" : "Open inspector"}
              >
                {inspectorOpen ? (
                  <PanelRightClose className="h-3.5 w-3.5" />
                ) : (
                  <PanelRightOpen className="h-3.5 w-3.5 text-cyan-400" />
                )}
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
          ) : visibleNodes.length === 0 ? (
            <EmptyState
              title="No Graph Entities Match Current Filters"
              description="Adjust severity, entity group, or visualization mode filters, or synchronize workspace records."
              action={
                collapsedEntityTypes.length > 0 || severityFilter !== "all" || search ? (
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => {
                      setCollapsedEntityTypes([]);
                      setSeverityFilter("all");
                      setSearch("");
                      setSelectedEntityTypes([]);
                    }}
                  >
                    Clear All Filters
                  </Button>
                ) : canSync ? (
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
                nodes={visibleNodes}
                edges={visibleEdges}
                mode={mode}
                layout={layout}
                selectedNodeId={selectedNodeId}
                selectedEdgeId={selectedEdgeId}
                focusMode={focusMode}
                showMinimap={showMinimap}
                expandedHeight={expandedCanvas}
                activeAttackPath={mode === "attack_path" ? attackPathDetail : null}
                entryPointNodeIds={entryPointNodeIds}
                crownJewelNodeIds={crownJewelNodeIds}
                highlightedNodeIds={mode === "attack_path" ? pathNodeIds : undefined}
                highlightedEdgeIds={mode === "attack_path" ? pathEdgeIds : undefined}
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
                      Nodes ({visibleNodes.length})
                    </div>
                    <div className="max-h-44 space-y-1 overflow-y-auto pr-1">
                      {visibleNodes.slice(0, 40).map((n) => (
                        <button
                          key={n.id}
                          type="button"
                          onClick={() => {
                            void handleSelectNode(n.id);
                            canvasRef.current?.focusNode(n.id);
                          }}
                          className={`flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left text-xs ${
                            selectedNodeId === n.id
                              ? "bg-cyan-500/15 font-medium text-cyan-300"
                              : "text-text-primary hover:bg-elevated"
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
                      Relationships ({visibleEdges.length})
                    </div>
                    <div className="max-h-44 space-y-1 overflow-y-auto pr-1">
                      {visibleEdges.slice(0, 40).map((e) => (
                        <button
                          key={e.id}
                          type="button"
                          onClick={() => void handleSelectEdge(e.id)}
                          className={`flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left text-xs ${
                            selectedEdgeId === e.id
                              ? "bg-cyan-500/15 font-medium text-cyan-300"
                              : "text-text-secondary hover:bg-elevated"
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

        {/* Collapsible Right-Hand Context Inspector */}
        {inspectorOpen ? (
          <div className="space-y-5 xl:col-span-4">
            <SurfaceCard
              title="Selected Entity / Relationship"
              subtitle="Risk context, related entities, provenance, and blast radius"
              action={
                selectedNodeId || selectedEdgeId ? (
                  <button
                    type="button"
                    onClick={handleClearSelection}
                    className="text-[11px] text-cyan-400 hover:underline"
                  >
                    Clear
                  </button>
                ) : null
              }
            >
              {detailLoading ? (
                <LoadingState label="Loading entity details..." />
              ) : nodeDetail ? (
                <div className="space-y-4 text-xs">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <h3 className="break-words text-sm font-semibold text-text-primary">
                        {nodeDetail.node.display_name}
                      </h3>
                      <div className="mt-1.5 flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-text-muted">
                        <StatusBadge label={nodeDetail.node.entity_type} tone="info" />
                        {selectedNodeRisk?.badgeText ? (
                          <StatusBadge
                            label={selectedNodeRisk.badgeText}
                            tone={
                              selectedNodeRisk.riskTier === "critical" || selectedNodeRisk.isKev || selectedNodeRisk.isCrownJewel
                                ? "critical"
                                : selectedNodeRisk.riskTier === "high"
                                  ? "high"
                                  : "info"
                            }
                          />
                        ) : null}
                        <span>
                          {nodeDetail.node.source_table}:{nodeDetail.node.source_id.slice(0, 8)}
                        </span>
                      </div>
                    </div>
                    {sourceLink ? (
                      <Link
                        to={sourceLink.to}
                        className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-cyan-500/35 bg-cyan-500/10 px-2.5 py-1 text-[11px] font-medium text-cyan-300 hover:bg-cyan-500/20"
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
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => toggleCollapsedGroup(nodeDetail.node.entity_type)}
                    >
                      Hide {nodeDetail.node.entity_type}
                    </Button>
                  </div>

                  <div className="grid grid-cols-3 gap-2 rounded-lg border border-border-subtle bg-elevated/60 p-2.5 text-center font-mono">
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
                      <div className="text-sm font-semibold text-cyan-400">
                        {nodeDetail.total_degree}
                      </div>
                    </div>
                  </div>

                  {blastRadius ? (
                    <div className="rounded-lg border border-border-subtle bg-elevated/50 p-3">
                      <div className="flex items-center justify-between font-medium text-text-primary">
                        <span>Structural Blast Radius ({blastRadius.max_hops}-hop)</span>
                        <span className="font-mono text-cyan-400">
                          {blastRadius.total_reachable_nodes} reachable
                        </span>
                      </div>
                      <p className="mt-1 text-[11px] text-text-secondary">
                        Direct: {blastRadius.direct_neighbors_count} · Multi-hop:{" "}
                        {blastRadius.multi_hop_reachable_count}
                      </p>
                      <p className="mt-1.5 text-[10px] text-text-muted">
                        {hasInternalPhaseReference(blastRadius.limitation_notice)
                          ? "Structural reachability is limited to the configured hop count; weighted attack-path risk scoring is available in Attack Paths."
                          : blastRadius.limitation_notice}
                      </p>
                    </div>
                  ) : null}

                  {nodeDetail.associated_assets.length > 0 ? (
                    <div>
                      <div className="mb-1 font-medium text-text-secondary">
                        Related Assets ({nodeDetail.associated_assets.length})
                      </div>
                      <div className="space-y-1">
                        {nodeDetail.associated_assets.map((asset) => (
                          <button
                            key={asset.id}
                            type="button"
                            onClick={() => void handleSelectNode(asset.id)}
                            className="flex w-full items-center justify-between rounded-lg border border-border-subtle bg-elevated/50 px-2.5 py-1.5 text-left hover:border-cyan-500/40"
                          >
                            <span className="truncate font-medium text-text-primary">
                              {asset.display_name}
                            </span>
                            <StatusBadge label={asset.entity_type} tone="healthy" />
                          </button>
                        ))}
                      </div>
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
                            className="flex w-full items-center justify-between rounded-lg border border-border-subtle bg-elevated/50 px-2.5 py-1.5 text-left hover:border-amber-400/50"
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

                  {Object.keys(nodeDetail.node.attributes_json).length > 0 ? (
                    <div>
                      <div className="mb-1 font-medium text-text-secondary">
                        Attributes &amp; Evidence Metadata
                      </div>
                      <dl className="divide-y divide-border-subtle rounded-lg border border-border-subtle bg-canvas/60">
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
                          className="block w-full rounded-lg border border-border-subtle bg-elevated/50 px-2.5 py-1.5 text-left hover:border-cyan-500/40"
                        >
                          <div className="flex items-center justify-between font-mono text-[11px] text-cyan-400">
                            <span>-&gt; {item.edge.relationship_type}</span>
                            <span className="text-[10px] text-text-muted">
                              ({item.edge.classification})
                            </span>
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
                          className="block w-full rounded-lg border border-border-subtle bg-elevated/50 px-2.5 py-1.5 text-left hover:border-cyan-500/40"
                        >
                          <div className="flex items-center justify-between font-mono text-[11px] text-text-secondary">
                            <span>&lt;- {item.edge.relationship_type}</span>
                            <span className="text-[10px] text-text-muted">
                              ({item.edge.classification})
                            </span>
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
                  <div className="space-y-2 rounded-lg border border-border-subtle bg-elevated/60 p-3">
                    <div>
                      <div className="text-[10px] uppercase tracking-wider text-text-muted">
                        Source Entity
                      </div>
                      <button
                        type="button"
                        onClick={() => void handleSelectNode(edgeDetail.source_node.id)}
                        className="font-semibold text-cyan-400 hover:underline"
                      >
                        {edgeDetail.source_node.display_name} ({edgeDetail.source_node.entity_type})
                      </button>
                    </div>
                    <div className="flex items-center gap-1.5 font-mono text-[10px] text-text-muted">
                      <ArrowRight className="h-3 w-3 text-cyan-400" />
                      {edgeDetail.edge.relationship_type}
                    </div>
                    <div>
                      <div className="text-[10px] uppercase tracking-wider text-text-muted">
                        Target Entity
                      </div>
                      <button
                        type="button"
                        onClick={() => void handleSelectNode(edgeDetail.target_node.id)}
                        className="font-semibold text-cyan-400 hover:underline"
                      >
                        {edgeDetail.target_node.display_name} ({edgeDetail.target_node.entity_type})
                      </button>
                    </div>
                  </div>

                  <dl className="divide-y divide-border-subtle rounded-lg border border-border-subtle bg-canvas/60 text-[11px]">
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
                  description="Click any node or edge in the obsidian graph canvas, search box, or element list to inspect risk, related entities, provenance, and blast radius."
                />
              )}
            </SurfaceCard>
          </div>
        ) : null}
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
            {methodologyNotes.length ? (
              <div className="mt-3 flex items-start gap-2 rounded-lg border border-border-subtle bg-elevated/60 p-3 text-[11px] text-text-secondary">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
                <ul className="space-y-1">
                  {methodologyNotes.map((note) => (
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
                className="rounded-lg border border-border-subtle bg-elevated/50 p-3 text-xs"
              >
                <div className="flex items-center justify-between font-semibold text-text-primary">
                  <span>Component #{comp.component_index}</span>
                  <span className="font-mono text-[11px] text-cyan-400">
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
