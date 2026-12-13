import {
  AlertTriangle,
  Crosshair,
  ExternalLink,
  GitBranch,
  KeyRound,
  Layers,
  Maximize2,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Target,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import {
  CHART_THEME,
  Button,
  DataTable,
  EmptyState,
  ErrorState,
  LoadingState,
  MetricCard,
  PageHeader,
  StatusBadge,
  SurfaceCard,
  Tabs,
  type BadgeTone,
  type DataTableColumn,
} from "@/design-system/components";
import { fetchAssets, type Asset } from "@/lib/api/assets";
import {
  analyzeAttackPaths,
  detectEntryPoints,
  fetchAttackPathDashboard,
  fetchAttackPathDetail,
  fetchCandidatePaths,
  fetchChokepoints,
  fetchCrownJewels,
  fetchEntryPoints,
  fetchRemediations,
  upsertCrownJewel,
  upsertEntryPoint,
  type AttackPathDashboardResponse,
  type AttackPathDetail,
  type AttackPathStep,
  type AttackPathSummary,
  type ChokepointItem,
  type CrownJewelItem,
  type EntryPointItem,
  type PathClassification,
  type PathRiskLevel,
  type RemediationItem,
  type SensitivityTier,
} from "@/lib/api/attackPaths";
import { fetchGraphVisualization, type GraphEdge, type GraphNode } from "@/lib/api/graph";

import { useAuth } from "../auth/AuthContext";

import { AttackPathCanvas, type AttackPathCanvasHandle } from "./AttackPathCanvas";

const RISK_BAR_COLORS: Record<string, string> = {
  critical: "#e16f67",
  high: "#d89c61",
  medium: "#d3b36e",
  low: "#70b998",
};

function riskTone(level: PathRiskLevel | string): BadgeTone {
  if (level === "critical" || level === "high" || level === "medium" || level === "low") {
    return level;
  }
  return "neutral";
}

function classificationTone(cls: string): BadgeTone {
  if (cls === "evidence_supported") return "healthy";
  if (cls === "inferred_assisted") return "degraded";
  return "neutral";
}

export function AttackPathsPage() {
  const { activeWorkspace, activeRole } = useAuth();
  const [searchParams] = useSearchParams();
  const canManage = activeRole === "owner" || activeRole === "admin" || activeRole === "analyst";

  const [activeTab, setActiveTab] = useState<"explorer" | "dashboard" | "governance">("explorer");
  const [dashboard, setDashboard] = useState<AttackPathDashboardResponse | null>(null);
  const [paths, setPaths] = useState<AttackPathSummary[]>([]);
  const [chokepoints, setChokepoints] = useState<ChokepointItem[]>([]);
  const [remediations, setRemediations] = useState<RemediationItem[]>([]);
  const [entryPoints, setEntryPoints] = useState<EntryPointItem[]>([]);
  const [crownJewels, setCrownJewels] = useState<CrownJewelItem[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [graphNodes, setGraphNodes] = useState<GraphNode[]>([]);
  const [graphEdges, setGraphEdges] = useState<GraphEdge[]>([]);

  const [selectedPathId, setSelectedPathId] = useState<string | null>(null);
  const [selectedPathDetail, setSelectedPathDetail] = useState<AttackPathDetail | null>(null);
  const [selectedStep, setSelectedStep] = useState<AttackPathStep | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const [riskFilter, setRiskFilter] = useState<PathRiskLevel | "">("");
  const [classFilter, setClassFilter] = useState<PathClassification | "">("");
  const [chokepointFilter, setChokepointFilter] = useState("");
  const [search, setSearch] = useState(searchParams.get("search") ?? "");
  const [maxHops, setMaxHops] = useState(5);
  const [includeInferred, setIncludeInferred] = useState(true);

  const [selectedAssetKey, setSelectedAssetKey] = useState("");
  const [cjTier, setCjTier] = useState<SensitivityTier>("tier_1");
  const [cjNote, setCjNote] = useState("Critical business data store or core operational service.");

  const [loading, setLoading] = useState(true);
  const [runningAnalysis, setRunningAnalysis] = useState(false);
  const [mutating, setMutating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  const canvasRef = useRef<AttackPathCanvasHandle | null>(null);

  const loadWorkspaceData = useCallback(async () => {
    if (!activeWorkspace) return;
    setLoading(true);
    setError(null);
    try {
      const [dashRes, pathsRes, cpRes, remRes, epRes, cjRes, visRes, assetRes] =
        await Promise.all([
          fetchAttackPathDashboard(activeWorkspace.id),
          fetchCandidatePaths(activeWorkspace.id, {
            risk_level: riskFilter,
            classification: classFilter,
            chokepoint_node_id: chokepointFilter || undefined,
            search: search || undefined,
            page_size: 50,
          }),
          fetchChokepoints(activeWorkspace.id),
          fetchRemediations(activeWorkspace.id),
          fetchEntryPoints(activeWorkspace.id),
          fetchCrownJewels(activeWorkspace.id),
          fetchGraphVisualization(activeWorkspace.id, { limit: 250 }),
          fetchAssets(activeWorkspace.id, { page_size: 100 }),
        ]);
      setDashboard(dashRes);
      setPaths(pathsRes.items);
      setChokepoints(cpRes);
      setRemediations(remRes);
      setEntryPoints(epRes);
      setCrownJewels(cjRes);
      setGraphNodes(visRes.nodes);
      setGraphEdges(visRes.edges);
      setAssets(assetRes.items);

      if (assetRes.items.length > 0 && !selectedAssetKey) {
        setSelectedAssetKey(`asset:${assetRes.items[0].id}`);
      }

      const nextSelected =
        pathsRes.items.find((p) => p.id === selectedPathId)?.id ?? pathsRes.items[0]?.id ?? null;
      setSelectedPathId(nextSelected);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load attack-path workspace.");
    } finally {
      setLoading(false);
    }
  }, [activeWorkspace, chokepointFilter, classFilter, riskFilter, search, selectedAssetKey, selectedPathId]);

  useEffect(() => {
    void loadWorkspaceData();
  }, [loadWorkspaceData]);

  useEffect(() => {
    if (!activeWorkspace || !selectedPathId) {
      setSelectedPathDetail(null);
      setSelectedStep(null);
      return;
    }
    let cancelled = false;
    void fetchAttackPathDetail(activeWorkspace.id, selectedPathId)
      .then((detail) => {
        if (!cancelled) {
          setSelectedPathDetail(detail);
          setSelectedStep(detail.steps[0] ?? null);
        }
      })
      .catch(() => {
        if (!cancelled) setSelectedPathDetail(null);
      });
    return () => {
      cancelled = true;
    };
  }, [activeWorkspace, selectedPathId]);

  async function handleRunAnalysis() {
    if (!activeWorkspace) return;
    setRunningAnalysis(true);
    setActionMsg(null);
    setError(null);
    try {
      const run = await analyzeAttackPaths(activeWorkspace.id, {
        max_hops: maxHops,
        max_paths_per_pair: 5,
        include_inferred: includeInferred,
        auto_detect_entry_points: true,
      });
      setActionMsg(
        `Analysis completed: ${run.candidate_path_count} candidate path(s), ` +
          `${run.critical_path_count} critical, ${run.chokepoint_count} chokepoint(s).`,
      );
      await loadWorkspaceData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Attack-path analysis failed.");
    } finally {
      setRunningAnalysis(false);
    }
  }

  async function handleDetectEntryPoints() {
    if (!activeWorkspace) return;
    setMutating(true);
    setActionMsg(null);
    setError(null);
    try {
      const eps = await detectEntryPoints(activeWorkspace.id);
      setEntryPoints(eps);
      const count = eps.filter((e) => e.is_entry_point).length;
      setActionMsg(`Entry-point scan finished (${count} active entry point(s)).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Entry-point detection failed.");
    } finally {
      setMutating(false);
    }
  }

  async function handleDesignateCrownJewel(nodeKey: string, enable: boolean) {
    if (!activeWorkspace || !nodeKey) return;
    setMutating(true);
    setActionMsg(null);
    setError(null);
    try {
      await upsertCrownJewel(activeWorkspace.id, nodeKey, {
        is_crown_jewel: enable,
        sensitivity_tier: cjTier,
        business_impact_note: cjNote.trim() || "Designated target resource.",
      });
      setActionMsg(enable ? "Crown jewel designation saved." : "Crown jewel designation removed.");
      await loadWorkspaceData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update crown-jewel status.");
    } finally {
      setMutating(false);
    }
  }

  async function handleToggleEntryPoint(ep: EntryPointItem) {
    if (!activeWorkspace) return;
    setMutating(true);
    setActionMsg(null);
    try {
      await upsertEntryPoint(activeWorkspace.id, ep.node_key, {
        is_entry_point: !ep.is_entry_point,
        exposure_type: "manual",
        reason: ep.is_entry_point
          ? "Manually excluded from attack-surface entry points."
          : "Manually marked as attack-surface entry point.",
      });
      await loadWorkspaceData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to toggle entry point.");
    } finally {
      setMutating(false);
    }
  }

  const entryNodeIds = useMemo(
    () =>
      new Set(
        entryPoints
          .filter((e) => e.is_entry_point && e.graph_node_id)
          .map((e) => e.graph_node_id as string),
      ),
    [entryPoints],
  );

  const crownJewelNodeIds = useMemo(
    () =>
      new Set(
        crownJewels
          .filter((c) => c.is_crown_jewel && c.graph_node_id)
          .map((c) => c.graph_node_id as string),
      ),
    [crownJewels],
  );

  const selectedGraphNode = useMemo(
    () => graphNodes.find((n) => n.id === selectedNodeId) ?? null,
    [graphNodes, selectedNodeId],
  );

  const riskChartData = useMemo(() => {
    if (!dashboard) return [];
    return ["critical", "high", "medium", "low"].map((lvl) => ({
      level: lvl.toUpperCase(),
      key: lvl,
      count: dashboard.risk_distribution[lvl] ?? 0,
    }));
  }, [dashboard]);

  const pathColumns: DataTableColumn<AttackPathSummary>[] = [
    {
      key: "title",
      header: "Candidate Path",
      render: (row) => (
        <div className="min-w-0">
          <div className="truncate font-medium text-text-primary">{row.title}</div>
          <div className="mt-0.5 text-[11px] text-text-muted">
            {row.entry_display_name} → {row.target_display_name}
          </div>
        </div>
      ),
    },
    {
      key: "risk",
      header: "AegisGraph Score",
      render: (row) => (
        <div className="flex items-center gap-2">
          <span className="font-mono text-xs font-semibold tabular-nums text-text-primary">
            {row.overall_risk_score.toFixed(1)}
          </span>
          <StatusBadge label={row.risk_level} tone={riskTone(row.risk_level)} />
        </div>
      ),
    },
    {
      key: "classification",
      header: "Evidence Class",
      render: (row) => (
        <StatusBadge
          label={row.path_classification.replace("_", " ")}
          tone={classificationTone(row.path_classification)}
        />
      ),
    },
    {
      key: "hops",
      header: "Hops",
      className: "font-mono tabular-nums",
      render: (row) => `${row.hop_count}`,
    },
    {
      key: "action",
      header: "",
      className: "text-right",
      render: (row) => (
        <Link
          to={`/attack-paths/${row.id}`}
          onClick={(e) => e.stopPropagation()}
          className="inline-flex items-center gap-1 rounded-md border border-border-subtle bg-elevated px-2 py-1 text-[11px] font-medium text-accent-primary hover:border-accent-primary/50"
        >
          Inspect
          <ExternalLink className="h-3 w-3" />
        </Link>
      ),
    },
  ];

  const chokepointColumns: DataTableColumn<ChokepointItem>[] = [
    {
      key: "node",
      header: "Chokepoint Entity",
      render: (row) => (
        <div>
          <div className="font-medium text-text-primary">{row.node_display_name}</div>
          <div className="font-mono text-[10px] uppercase text-text-muted">{row.entity_type}</div>
        </div>
      ),
    },
    {
      key: "paths",
      header: "Paths Through",
      className: "font-mono tabular-nums",
      render: (row) => `${row.paths_through_count} (${row.total_path_share_pct.toFixed(0)}%)`,
    },
    {
      key: "crit",
      header: "Critical / High",
      className: "font-mono tabular-nums",
      render: (row) => `${row.critical_paths_count}C / ${row.high_risk_paths_count}H`,
    },
    {
      key: "score",
      header: "Score",
      className: "font-mono font-semibold tabular-nums text-text-primary",
      render: (row) => row.chokepoint_score.toFixed(1),
    },
    {
      key: "filter",
      header: "",
      className: "text-right",
      render: (row) => (
        <Button
          size="sm"
          variant="secondary"
          onClick={() => {
            setChokepointFilter(row.graph_node_id);
            setActiveTab("explorer");
          }}
        >
          Filter Paths
        </Button>
      ),
    },
  ];

  if (!activeWorkspace) {
    return (
      <EmptyState
        title="No Active Workspace"
        description="Select or create a workspace to analyze attack paths and crown jewels."
      />
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Attack Path Analysis & Risk Engine"
        description="Bounded multi-hop discovery from exposed entry points to designated crown jewels with explainable scoring, chokepoint prioritization, and non-destructive remediations."
        breadcrumbs={[{ label: "AegisGraph", to: "/" }, { label: "Attack Paths" }]}
        badge={{
          label: `Methodology ${dashboard?.methodology_version ?? "ap-risk-v1.0"}`,
          tone: "info",
        }}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {canManage ? (
              <>
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={mutating}
                  onClick={() => void handleDetectEntryPoints()}
                >
                  <Crosshair className="h-3.5 w-3.5" />
                  Detect Entry Points
                </Button>
                <Button
                  variant="primary"
                  size="sm"
                  disabled={runningAnalysis}
                  onClick={() => void handleRunAnalysis()}
                >
                  <Play className={`h-3.5 w-3.5 ${runningAnalysis ? "animate-pulse" : ""}`} />
                  {runningAnalysis ? "Analyzing..." : "Analyze Attack Paths"}
                </Button>
              </>
            ) : null}
            <Button
              variant="secondary"
              size="sm"
              disabled={loading}
              onClick={() => void loadWorkspaceData()}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              Refresh
            </Button>
          </div>
        }
      />

      {error ? <ErrorState message={error} onRetry={() => void loadWorkspaceData()} /> : null}
      {actionMsg ? (
        <div className="flex items-center justify-between rounded-xl border border-status-healthy/35 bg-status-healthy/10 px-4 py-2.5 text-xs text-text-primary">
          <span>{actionMsg}</span>
          <button
            type="button"
            onClick={() => setActionMsg(null)}
            className="text-text-muted hover:text-text-primary"
          >
            Dismiss
          </button>
        </div>
      ) : null}

      {/* Executive KPI Strip */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
        <MetricCard
          label="Candidate Paths"
          value={String(dashboard?.candidate_paths_count ?? 0)}
          detail={
            dashboard?.latest_run
              ? `Max hops: ${dashboard.latest_run.max_hops}`
              : "Run analysis to discover paths"
          }
          accent="primary"
          icon={<GitBranch className="h-4 w-4" />}
        />
        <MetricCard
          label="Critical / High Paths"
          value={`${dashboard?.critical_paths_count ?? 0} / ${dashboard?.high_paths_count ?? 0}`}
          detail="AegisGraph derived score (0–100)"
          accent="critical"
          statusLabel={
            (dashboard?.critical_paths_count ?? 0) > 0 ? "Action Needed" : "Clear"
          }
          statusTone={(dashboard?.critical_paths_count ?? 0) > 0 ? "critical" : "healthy"}
          icon={<ShieldAlert className="h-4 w-4" />}
        />
        <MetricCard
          label="Exposed Entry Points"
          value={String(dashboard?.exposed_entry_points_count ?? 0)}
          detail="Explicit tags / KEV / open apps"
          accent="amber"
          icon={<Crosshair className="h-4 w-4" />}
        />
        <MetricCard
          label="Crown Jewels At Risk"
          value={`${dashboard?.crown_jewels_at_risk_count ?? 0} / ${dashboard?.crown_jewels_count ?? 0}`}
          detail="Reachable designated targets"
          accent="teal"
          icon={<Target className="h-4 w-4" />}
        />
        <MetricCard
          label="Shared Chokepoints"
          value={String(dashboard?.chokepoints_count ?? 0)}
          detail="High-leverage path bottlenecks"
          accent="healthy"
          icon={<Layers className="h-4 w-4" />}
        />
      </div>

      {/* Explicit Disclaimer Strip */}
      <div className="flex items-start gap-2.5 rounded-xl border border-border-strong bg-surface px-4 py-3 text-xs text-text-secondary">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
        <div>
          <span className="font-semibold text-text-primary">Analytical Boundary: </span>
          {dashboard?.score_disclaimer ??
            "Candidate paths represent potential graph reachability and are NOT proof of active exploitation or official CVSS/EPSS scores."}
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <Tabs
          activeTab={activeTab}
          onChange={(id) => setActiveTab(id as "explorer" | "dashboard" | "governance")}
          tabs={[
            {
              id: "explorer",
              label: "Attack Path Explorer",
              count: paths.length,
              icon: <GitBranch className="h-3.5 w-3.5" />,
            },
            {
              id: "dashboard",
              label: "Risk Dashboard & Chokepoints",
              count: chokepoints.length,
              icon: <ShieldAlert className="h-3.5 w-3.5" />,
            },
            {
              id: "governance",
              label: "Entry Points & Crown Jewels",
              count:
                entryPoints.filter((e) => e.is_entry_point).length +
                crownJewels.filter((c) => c.is_crown_jewel).length,
              icon: <KeyRound className="h-3.5 w-3.5" />,
            },
          ]}
        />

        {canManage ? (
          <div className="flex flex-wrap items-center gap-3 rounded-xl border border-border-subtle bg-surface px-3 py-2 text-xs">
            <label className="flex items-center gap-1.5 text-text-secondary">
              <span>Max Hops</span>
              <select
                value={maxHops}
                onChange={(e) => setMaxHops(Number(e.target.value))}
                aria-label="Maximum path hops"
                className="rounded border border-border-strong bg-elevated px-2 py-0.5 text-xs text-text-primary"
              >
                {[2, 3, 4, 5, 6].map((h) => (
                  <option key={h} value={h}>
                    {h}
                  </option>
                ))}
              </select>
            </label>
            <label className="flex items-center gap-1.5 text-text-secondary">
              <input
                type="checkbox"
                checked={includeInferred}
                onChange={(e) => setIncludeInferred(e.target.checked)}
              />
              <span>Include inferred pivots</span>
            </label>
          </div>
        ) : null}
      </div>

      {loading && !dashboard ? (
        <LoadingState label="Loading attack-path intelligence..." />
      ) : activeTab === "explorer" ? (
        <div className="space-y-5">
          {/* Explorer Filters Bar */}
          <SurfaceCard>
            <div className="flex flex-wrap items-center gap-3">
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter paths by entry, target, or title..."
                aria-label="Search candidate attack paths"
                className="h-8 min-w-[220px] flex-1 rounded-lg border border-border-strong bg-elevated px-3 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
              />
              <select
                value={riskFilter}
                onChange={(e) => setRiskFilter(e.target.value as PathRiskLevel | "")}
                aria-label="Filter by risk level"
                className="h-8 rounded-lg border border-border-strong bg-elevated px-2.5 text-xs text-text-primary"
              >
                <option value="">All Risk Levels</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
              <select
                value={classFilter}
                onChange={(e) => setClassFilter(e.target.value as PathClassification | "")}
                aria-label="Filter by evidence classification"
                className="h-8 rounded-lg border border-border-strong bg-elevated px-2.5 text-xs text-text-primary"
              >
                <option value="">All Evidence Classes</option>
                <option value="evidence_supported">Evidence Supported</option>
                <option value="inferred_assisted">Inferred Assisted</option>
                <option value="incomplete_evidence">Incomplete Evidence</option>
              </select>
              {chokepointFilter ? (
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => setChokepointFilter("")}
                >
                  Clear Chokepoint Filter
                </Button>
              ) : null}
            </div>
          </SurfaceCard>

          <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
            {/* Dark Cytoscape Canvas */}
            <div className="space-y-4 xl:col-span-7">
              <SurfaceCard
                title="Attack Path Graph Canvas"
                subtitle={
                  selectedPathDetail
                    ? `Highlighting: ${selectedPathDetail.title}`
                    : "Select a candidate path below to highlight transitions"
                }
                action={
                  <div className="flex items-center gap-1">
                    <Button
                      size="icon"
                      variant="secondary"
                      aria-label="Zoom in graph"
                      onClick={() => canvasRef.current?.zoomIn()}
                    >
                      <ZoomIn className="h-3.5 w-3.5" />
                    </Button>
                    <Button
                      size="icon"
                      variant="secondary"
                      aria-label="Zoom out graph"
                      onClick={() => canvasRef.current?.zoomOut()}
                    >
                      <ZoomOut className="h-3.5 w-3.5" />
                    </Button>
                    <Button
                      size="icon"
                      variant="secondary"
                      aria-label="Fit graph"
                      onClick={() => canvasRef.current?.fit()}
                    >
                      <Maximize2 className="h-3.5 w-3.5" />
                    </Button>
                    <Button
                      size="icon"
                      variant="secondary"
                      aria-label="Reset graph layout"
                      onClick={() => canvasRef.current?.resetViewport()}
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                }
              >
                {graphNodes.length === 0 && paths.length === 0 ? (
                  <EmptyState
                    title="No Graph or Candidate Paths Yet"
                    description="Sync your knowledge graph, mark at least one Crown Jewel, and click Analyze Attack Paths."
                  />
                ) : (
                  <div className="space-y-3">
                    <AttackPathCanvas
                      ref={canvasRef}
                      nodes={graphNodes}
                      edges={graphEdges}
                      entryNodeIds={entryNodeIds}
                      crownJewelNodeIds={crownJewelNodeIds}
                      highlightedSteps={selectedPathDetail?.steps ?? []}
                      highlightedRiskLevel={selectedPathDetail?.risk_level ?? "high"}
                      selectedNodeId={selectedNodeId}
                      selectedStepId={selectedStep?.id ?? null}
                      onSelectNode={setSelectedNodeId}
                      onSelectStep={setSelectedStep}
                    />
                    <div className="flex flex-wrap items-center gap-4 text-[11px] text-text-secondary">
                      <span className="inline-flex items-center gap-1.5">
                        <span className="h-2.5 w-2.5 rounded-xs border-2 border-[#70b998] bg-[#4bc696]" />
                        Entry Point
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <span className="h-2.5 w-2.5 rotate-45 border-2 border-[#c5a96f] bg-[#4bc696]" />
                        Crown Jewel
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <span className="h-2.5 w-2.5 rounded-full bg-[#80b69d]" />
                        Package
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <span className="h-2.5 w-2.5 rounded-full bg-[#d89c61]" />
                        Vulnerability
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <span className="h-0.5 w-4 bg-slate-400" />
                        Observed Edge
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <span className="h-0.5 w-4 border-t-2 border-dashed border-slate-400" />
                        Inferred Pivot
                      </span>
                    </div>
                  </div>
                )}
              </SurfaceCard>

              <SurfaceCard title="Candidate Attack Paths" subtitle="Ranked by AegisGraph risk score">
                <DataTable
                  columns={pathColumns}
                  rows={paths}
                  rowKey={(row) => row.id}
                  activeRowKey={selectedPathId}
                  onRowClick={(row) => setSelectedPathId(row.id)}
                  emptyTitle="No Candidate Paths Discovered"
                  emptyDescription="Designate at least one Crown Jewel and Entry Point, then run Analyze Attack Paths."
                />
              </SurfaceCard>
            </div>

            {/* Selected Path & Evidence Inspector Panel */}
            <div className="space-y-4 xl:col-span-5">
              <SurfaceCard
                title="Selected Path Inspector"
                subtitle="Transition evidence, preconditions & uncertainty"
                action={
                  selectedPathDetail ? (
                    <Link to={`/attack-paths/${selectedPathDetail.id}`}>
                      <Button size="sm" variant="primary">
                        Full Investigation
                        <ExternalLink className="h-3 w-3" />
                      </Button>
                    </Link>
                  ) : null
                }
              >
                {!selectedPathDetail ? (
                  <EmptyState
                    title="No Path Selected"
                    description="Choose a candidate path to inspect step transitions, confidence, and evidence provenance."
                  />
                ) : (
                  <div className="space-y-4 text-xs">
                    <div className="rounded-lg border border-border-subtle bg-elevated/60 p-3.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-text-primary">
                          {selectedPathDetail.title}
                        </span>
                        <div className="flex items-center gap-1.5">
                          <StatusBadge
                            label={`${selectedPathDetail.overall_risk_score.toFixed(1)} · ${selectedPathDetail.risk_level}`}
                            tone={riskTone(selectedPathDetail.risk_level)}
                          />
                          <StatusBadge
                            label={selectedPathDetail.path_classification.replace("_", " ")}
                            tone={classificationTone(selectedPathDetail.path_classification)}
                          />
                        </div>
                      </div>
                      <p className="mt-2 leading-relaxed text-text-secondary">
                        {String(selectedPathDetail.explanation_json.narrative ?? "")}
                      </p>
                      <div className="mt-2.5 flex flex-wrap gap-3 font-mono text-[11px] text-text-muted">
                        <span>
                          Confidence: {(selectedPathDetail.confidence_score * 100).toFixed(0)}%
                        </span>
                        <span>
                          Evidence coverage: {selectedPathDetail.evidence_coverage_pct.toFixed(0)}%
                        </span>
                        <span>Hops: {selectedPathDetail.hop_count}</span>
                      </div>
                    </div>

                    {selectedPathDetail.missing_information_json.length > 0 ? (
                      <div className="rounded-lg border border-status-degraded/35 bg-status-degraded/10 p-3">
                        <div className="font-semibold text-text-primary">
                          Uncertainty & Missing Information
                        </div>
                        <ul className="mt-1.5 list-disc space-y-1 pl-4 text-[11px] text-text-secondary">
                          {selectedPathDetail.missing_information_json.map((msg, idx) => (
                            <li key={idx}>{msg}</li>
                          ))}
                        </ul>
                      </div>
                    ) : null}

                    <div>
                      <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-text-muted">
                        Step-by-Step Transitions ({selectedPathDetail.steps.length})
                      </div>
                      <div className="space-y-2">
                        {selectedPathDetail.steps.map((step) => {
                          const isChosen = selectedStep?.id === step.id;
                          return (
                            <button
                              key={step.id}
                              type="button"
                              onClick={() => setSelectedStep(step)}
                              className={`w-full rounded-lg border p-3 text-left transition-colors ${
                                isChosen
                                  ? "border-accent-primary bg-accent-primary/8"
                                  : "border-border-subtle bg-surface hover:bg-elevated"
                              }`}
                            >
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-mono text-[11px] font-semibold text-text-primary">
                                  #{step.step_order} · {step.relationship_type}
                                </span>
                                <StatusBadge
                                  label={step.observed_status}
                                  tone={step.observed_status === "observed" ? "healthy" : "degraded"}
                                />
                              </div>
                              <div className="mt-1 text-xs font-medium text-text-primary">
                                {step.source_display_name} → {step.target_display_name}
                              </div>
                              {step.cve_id ? (
                                <div className="mt-1 font-mono text-[11px] text-severity-critical">
                                  CVE: {step.cve_id}
                                </div>
                              ) : null}
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    {selectedStep ? (
                      <div className="rounded-lg border border-border-strong bg-elevated/40 p-3.5">
                        <div className="text-[11px] font-semibold uppercase tracking-wider text-text-muted">
                          Transition Evidence (#{selectedStep.step_order})
                        </div>
                        <p className="mt-1.5 text-xs text-text-secondary">
                          {selectedStep.explanation}
                        </p>
                        {selectedStep.preconditions_json.length > 0 ? (
                          <div className="mt-2">
                            <span className="font-semibold text-text-primary">Preconditions: </span>
                            <span className="text-text-secondary">
                              {selectedStep.preconditions_json.join(" ")}
                            </span>
                          </div>
                        ) : null}
                        {selectedStep.limitations_json.length > 0 ? (
                          <div className="mt-1">
                            <span className="font-semibold text-text-primary">Limitations: </span>
                            <span className="text-text-secondary">
                              {selectedStep.limitations_json.join(" ")}
                            </span>
                          </div>
                        ) : null}
                        <div className="mt-2 flex flex-wrap gap-1.5">
                          {selectedStep.evidence_refs_json.map((ref, idx) => (
                            <span
                              key={idx}
                              className="rounded border border-border-subtle bg-surface px-2 py-0.5 font-mono text-[10px] text-text-secondary"
                            >
                              {String(ref.source ?? "ref")}: {String(ref.ref ?? "")}
                            </span>
                          ))}
                        </div>
                      </div>
                    ) : null}

                    {selectedGraphNode ? (
                      <div className="rounded-lg border border-border-subtle bg-surface p-3">
                        <div className="text-[11px] font-semibold uppercase tracking-wider text-text-muted">
                          Selected Canvas Entity
                        </div>
                        <div className="mt-1 flex items-center justify-between">
                          <span className="font-semibold text-text-primary">
                            {selectedGraphNode.display_name}
                          </span>
                          <StatusBadge label={selectedGraphNode.entity_type} tone="info" />
                        </div>
                        {selectedGraphNode.source_table === "assets" ? (
                          <Link
                            to={`/assets/${selectedGraphNode.source_id}`}
                            className="mt-2 inline-flex items-center gap-1 text-accent-primary hover:underline"
                          >
                            Open Asset Inventory Record <ExternalLink className="h-3 w-3" />
                          </Link>
                        ) : selectedGraphNode.source_table === "vulnerability_findings" ? (
                          <Link
                            to={`/vulnerabilities/${selectedGraphNode.source_id}`}
                            className="mt-2 inline-flex items-center gap-1 text-accent-primary hover:underline"
                          >
                            Open Vulnerability Workbench <ExternalLink className="h-3 w-3" />
                          </Link>
                        ) : null}
                      </div>
                    ) : null}
                  </div>
                )}
              </SurfaceCard>
            </div>
          </div>
        </div>
      ) : activeTab === "dashboard" ? (
        <div className="space-y-5">
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            <SurfaceCard
              title="Candidate Path Risk Distribution"
              subtitle="Counts by AegisGraph path severity tier"
            >
              <div className="h-60 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={riskChartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke={CHART_THEME.gridStroke} vertical={false} />
                    <XAxis dataKey="level" tick={CHART_THEME.axisTick} axisLine={{ stroke: CHART_THEME.gridStroke }} tickLine={false} />
                    <YAxis allowDecimals={false} tick={CHART_THEME.axisTick} axisLine={{ stroke: CHART_THEME.gridStroke }} tickLine={false} />
                    <Tooltip
                      cursor={{ fill: "rgba(34, 211, 238, 0.08)" }}
                      contentStyle={CHART_THEME.tooltipContentStyle}
                      labelStyle={CHART_THEME.tooltipLabelStyle}
                      itemStyle={CHART_THEME.tooltipItemStyle}
                    />
                    <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                      {riskChartData.map((entry) => (
                        <Cell
                          key={entry.key}
                          fill={RISK_BAR_COLORS[entry.key] ?? "#70b998"}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </SurfaceCard>

            <SurfaceCard
              title="Top Shared Chokepoints"
              subtitle="Entities whose hardening disrupts multiple candidate paths"
            >
              <DataTable
                columns={chokepointColumns}
                rows={chokepoints}
                rowKey={(row) => row.id}
                emptyTitle="No Chokepoints Computed"
                emptyDescription="Chokepoints appear once candidate paths converge through shared entities."
              />
            </SurfaceCard>
          </div>

          <SurfaceCard
            title="Defensive Remediation Opportunities"
            subtitle="Advisory only — clearly separated between evidence-supported actions and best practices"
          >
            {remediations.length === 0 ? (
              <EmptyState
                title="No Remediations Generated"
                description="Run attack-path analysis to synthesize prioritized defensive remediations."
              />
            ) : (
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                {remediations.map((rem) => (
                  <div
                    key={rem.id}
                    className="rounded-xl border border-border-subtle bg-elevated/40 p-4 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <StatusBadge
                        label={
                          rem.recommendation_category === "evidence_supported"
                            ? "Evidence Supported"
                            : "Best Practice"
                        }
                        tone={
                          rem.recommendation_category === "evidence_supported"
                            ? "healthy"
                            : "info"
                        }
                      />
                      <span className="font-mono text-[11px] text-text-muted">
                        Impacts {rem.impacted_paths_count} path(s)
                      </span>
                    </div>
                    <h3 className="mt-2 font-semibold text-text-primary">{rem.title}</h3>
                    <p className="mt-1 leading-relaxed text-text-secondary">{rem.description}</p>
                    <div className="mt-2 text-[11px] text-text-muted">
                      {rem.non_destructive_note}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </SurfaceCard>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <SurfaceCard
            title="Crown Jewel Designations"
            subtitle="Explicitly mark critical targets (production status alone never auto-designates crown jewels)"
          >
            <div className="space-y-4">
              {canManage ? (
                <div className="space-y-3 rounded-xl border border-border-subtle bg-elevated/50 p-4 text-xs">
                  <div className="font-semibold text-text-primary">
                    Designate Asset as Crown Jewel
                  </div>
                  <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                    <select
                      value={selectedAssetKey}
                      onChange={(e) => setSelectedAssetKey(e.target.value)}
                      aria-label="Select asset to designate crown jewel"
                      className="h-8 rounded-lg border border-border-strong bg-surface px-2.5 text-xs text-text-primary"
                    >
                      {assets.map((a) => (
                        <option key={a.id} value={`asset:${a.id}`}>
                          {a.name} ({a.asset_type} · {a.criticality})
                        </option>
                      ))}
                    </select>
                    <select
                      value={cjTier}
                      onChange={(e) => setCjTier(e.target.value as SensitivityTier)}
                      aria-label="Select sensitivity tier"
                      className="h-8 rounded-lg border border-border-strong bg-surface px-2.5 text-xs text-text-primary"
                    >
                      <option value="tier_1">Tier 1 — Maximum Impact</option>
                      <option value="tier_2">Tier 2 — High Impact</option>
                      <option value="tier_3">Tier 3 — Sensitive Asset</option>
                    </select>
                  </div>
                  <input
                    type="text"
                    value={cjNote}
                    onChange={(e) => setCjNote(e.target.value)}
                    aria-label="Business impact note"
                    className="h-8 w-full rounded-lg border border-border-strong bg-surface px-2.5 text-xs text-text-primary"
                  />
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={mutating || !selectedAssetKey}
                    onClick={() => void handleDesignateCrownJewel(selectedAssetKey, true)}
                  >
                    <Target className="h-3.5 w-3.5" />
                    Save Crown Jewel Designation
                  </Button>
                </div>
              ) : null}

              {crownJewels.length === 0 ? (
                <EmptyState
                  title="No Crown Jewels Designated"
                  description="Designate high-value databases, keys, or core applications above to anchor attack-path analysis."
                />
              ) : (
                <div className="space-y-2">
                  {crownJewels.map((cj) => (
                    <div
                      key={cj.id}
                      className="flex items-center justify-between gap-3 rounded-lg border border-border-subtle bg-surface p-3 text-xs"
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="font-semibold text-text-primary">
                            {cj.display_name}
                          </span>
                          <StatusBadge
                            label={cj.is_crown_jewel ? cj.sensitivity_tier : "inactive"}
                            tone={cj.is_crown_jewel ? "critical" : "neutral"}
                          />
                        </div>
                        <p className="mt-0.5 text-text-secondary">{cj.business_impact_note}</p>
                      </div>
                      {canManage ? (
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={mutating}
                          onClick={() =>
                            void handleDesignateCrownJewel(cj.node_key, !cj.is_crown_jewel)
                          }
                        >
                          {cj.is_crown_jewel ? "Remove" : "Restore"}
                        </Button>
                      ) : null}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </SurfaceCard>

          <SurfaceCard
            title="Attack-Surface Entry Points"
            subtitle="Auto-detected from exposure tags, KEV/critical CVEs, and apps (never from IP address alone)"
          >
            {entryPoints.length === 0 ? (
              <EmptyState
                title="No Entry Points Classified"
                description="Click Detect Entry Points to evaluate asset exposure tags and vulnerability intelligence."
              />
            ) : (
              <div className="space-y-2">
                {entryPoints.map((ep) => (
                  <div
                    key={ep.id}
                    className="flex items-center justify-between gap-3 rounded-lg border border-border-subtle bg-surface p-3 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-text-primary">{ep.display_name}</span>
                        <StatusBadge
                          label={ep.is_entry_point ? ep.exposure_type : "excluded"}
                          tone={ep.is_entry_point ? "high" : "neutral"}
                        />
                        <span className="font-mono text-[10px] text-text-muted">
                          {(ep.confidence * 100).toFixed(0)}% conf
                        </span>
                      </div>
                      <p className="mt-1 text-text-secondary">{ep.reason}</p>
                    </div>
                    {canManage ? (
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={mutating}
                        onClick={() => void handleToggleEntryPoint(ep)}
                      >
                        {ep.is_entry_point ? "Exclude" : "Mark Entry"}
                      </Button>
                    ) : null}
                  </div>
                ))}
              </div>
            )}
          </SurfaceCard>
        </div>
      )}
    </div>
  );
}
