import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  FlaskConical,
  Play,
  RefreshCw,
  SlidersHorizontal,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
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
  RiskGauge,
  StatusBadge,
  SurfaceCard,
  type DataTableColumn,
} from "@/design-system/components";
import { useAuth } from "@/features/auth/AuthContext";
import { ApiClientError } from "@/lib/api/client";
import {
  createSimulation,
  fetchSimulationOptions,
  fetchSimulations,
  rerunSimulation,
  type SimulationOptionsResponse,
  type SimulationRunItem,
  type SimulationScenarioType,
} from "@/lib/api/simulations";

const SCENARIO_LABELS: Record<SimulationScenarioType, string> = {
  remediate_vulnerabilities: "Remediate Selected Vulnerabilities (CVE)",
  isolate_asset: "Isolate Exposed Asset from Graph",
  restrict_network_connection: "Restrict Network Connection Edge",
  remove_permission_edge: "Remove Excessive Permission / Access Edge",
  apply_security_control: "Apply Compensating Control (WAF / MFA / Segmentation)",
  reduce_asset_exposure: "Reduce Asset Exposure / Criticality",
  composite: "Composite Multi-Control Counterfactual",
};

export function SimulationsPage() {
  const { activeWorkspace } = useAuth();
  const wsId = activeWorkspace?.id ?? "";
  const canRun = ["owner", "admin", "analyst"].includes(activeWorkspace?.my_role ?? "");

  const [options, setOptions] = useState<SimulationOptionsResponse | null>(null);
  const [runs, setRuns] = useState<SimulationRunItem[]>([]);
  const [selectedRun, setSelectedRun] = useState<SimulationRunItem | null>(null);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const submitInFlightRef = useRef(false);
  const [error, setError] = useState<string | null>(null);

  // Builder state
  const [name, setName] = useState("");
  const [scenarioType, setScenarioType] = useState<SimulationScenarioType>(
    "remediate_vulnerabilities",
  );
  const [selectedVulnIds, setSelectedVulnIds] = useState<string[]>([]);
  const [selectedAssetIds, setSelectedAssetIds] = useState<string[]>([]);
  const [selectedEdgeIds, setSelectedEdgeIds] = useState<string[]>([]);
  const [controlName, setControlName] = useState("WAF + Network Micro-Segmentation");
  const [maxHops, setMaxHops] = useState(5);

  const loadData = useCallback(async () => {
    if (!wsId) return;
    setLoading(true);
    setError(null);
    try {
      const [opts, listRes] = await Promise.all([
        fetchSimulationOptions(wsId),
        fetchSimulations(wsId, { limit: 30 }),
      ]);
      setOptions(opts);
      setRuns(listRes.items);
      if (listRes.items.length > 0) {
        setSelectedRun((prev) =>
          prev ? listRes.items.find((r) => r.id === prev.id) ?? listRes.items[0] : listRes.items[0],
        );
      } else {
        setSelectedRun(null);
      }
      if (opts.vulnerabilities.length > 0 && selectedVulnIds.length === 0) {
        setSelectedVulnIds([opts.vulnerabilities[0].id]);
      }
      if (opts.assets.length > 0 && selectedAssetIds.length === 0) {
        setSelectedAssetIds([opts.assets[0].id]);
      }
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load simulation workspace.");
    } finally {
      setLoading(false);
    }
  }, [wsId]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const hasActiveRun = runs.some(
    (run) => run.status === "queued" || run.status === "running",
  );

  useEffect(() => {
    if (!hasActiveRun || !wsId) return;
    let cancelled = false;
    let inFlight = false;
    const interval = window.setInterval(async () => {
      if (inFlight || cancelled) return;
      inFlight = true;
      try {
        const listRes = await fetchSimulations(wsId, { limit: 30 });
        if (cancelled) return;
        setRuns(listRes.items);
        setSelectedRun((prev) =>
          prev ? listRes.items.find((run) => run.id === prev.id) ?? prev : listRes.items[0] ?? null,
        );
        if (!listRes.items.some((run) => run.status === "queued" || run.status === "running")) {
          window.clearInterval(interval);
        }
      } catch {
        window.clearInterval(interval);
      } finally {
        inFlight = false;
      }
    }, 2000);
    return () => {
      cancelled = true;
      window.clearInterval(interval);
    };
  }, [hasActiveRun, wsId]);

  const handleRunSimulation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!wsId || !canRun || submitting || submitInFlightRef.current) return;
    submitInFlightRef.current = true;
    setSubmitting(true);
    setError(null);

    const proposed_changes: Record<string, unknown> = {
      max_hops: maxHops,
      include_inferred: true,
    };
    if (scenarioType === "remediate_vulnerabilities" || scenarioType === "composite") {
      proposed_changes.vulnerability_ids = selectedVulnIds;
    }
    if (scenarioType === "isolate_asset" || scenarioType === "composite") {
      proposed_changes.isolate_asset_ids = selectedAssetIds;
    }
    if (scenarioType === "restrict_network_connection" || scenarioType === "remove_permission_edge") {
      proposed_changes.remove_edge_ids = selectedEdgeIds;
    }
    if (scenarioType === "apply_security_control" || scenarioType === "composite") {
      proposed_changes.control_name = controlName.trim() || "Compensating Security Control";
      proposed_changes.control_target_asset_ids = selectedAssetIds;
    }
    if (scenarioType === "reduce_asset_exposure") {
      proposed_changes.exposure_reductions = selectedAssetIds.map((id) => ({
        asset_id: id,
        new_criticality: "medium",
        remove_internet_facing: true,
      }));
    }

    const effectiveName =
      name.trim() || `${SCENARIO_LABELS[scenarioType].split("(")[0].trim()} Run`;

    try {
      const created = await createSimulation(wsId, {
        name: effectiveName,
        scenario_type: scenarioType,
        proposed_changes,
        run_async: true,
      });
      setName("");
      setRuns((prev) => [created, ...prev]);
      setSelectedRun(created);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Simulation execution failed.");
    } finally {
      submitInFlightRef.current = false;
      setSubmitting(false);
    }
  };

  const handleRerun = async (runId: string) => {
    if (!wsId || !canRun || submitting || submitInFlightRef.current) return;
    submitInFlightRef.current = true;
    setSubmitting(true);
    try {
      const cloned = await rerunSimulation(wsId, runId);
      setRuns((prev) => [cloned, ...prev]);
      setSelectedRun(cloned);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to re-run simulation.");
    } finally {
      submitInFlightRef.current = false;
      setSubmitting(false);
    }
  };

  const toggleItem = (list: string[], id: string, setter: (v: string[]) => void) => {
    setter(list.includes(id) ? list.filter((x) => x !== id) : [...list, id]);
  };

  const comparisonChartData = useMemo(() => {
    if (!selectedRun) return [];
    const base = selectedRun.baseline_snapshot_json ?? {};
    const sim = selectedRun.simulated_result_json ?? {};
    return [
      {
        metric: "Attack Paths",
        Baseline: base.total_paths ?? 0,
        Simulated: sim.total_paths ?? 0,
      },
      {
        metric: "Max Risk Score",
        Baseline: base.max_risk_score ?? 0,
        Simulated: sim.max_risk_score ?? 0,
      },
      {
        metric: "Avg Risk Score",
        Baseline: base.avg_risk_score ?? 0,
        Simulated: sim.avg_risk_score ?? 0,
      },
    ];
  }, [selectedRun]);

  const historyColumns: DataTableColumn<SimulationRunItem>[] = [
    {
      key: "name",
      header: "Scenario",
      className: "font-medium text-text-primary",
      render: (row) => (
        <button
          type="button"
          onClick={() => setSelectedRun(row)}
          className="text-left hover:text-brand-600 focus:outline-none"
        >
          <div className="font-semibold">{row.name}</div>
          <div className="text-xs text-text-muted">{row.scenario_type}</div>
        </button>
      ),
    },
    {
      key: "status",
      header: "Status",
      render: (row) => (
        <StatusBadge
          label={row.status}
          tone={row.status === "completed" ? "healthy" : row.status === "failed" ? "critical" : "info"}
        />
      ),
    },
    {
      key: "eliminated",
      header: "Paths Eliminated",
      render: (row) => (
        <span className="font-mono text-emerald-400">
          -{row.delta_summary_json?.paths_eliminated_count ?? 0} /{" "}
          {row.delta_summary_json?.baseline_path_count ?? 0}
        </span>
      ),
    },
    {
      key: "reduction",
      header: "Risk Reduction",
      render: (row) => (
        <StatusBadge
          label={`${row.delta_summary_json?.risk_reduction_pct ?? 0}%`}
          tone={(row.delta_summary_json?.risk_reduction_pct ?? 0) > 0 ? "healthy" : "neutral"}
        />
      ),
    },
    {
      key: "actions",
      header: "",
      render: (row) =>
        canRun ? (
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void handleRerun(row.id)}
            disabled={submitting}
          >
            Re-run
          </Button>
        ) : null,
    },
  ];

  if (loading && runs.length === 0) {
    return <LoadingState label="Loading isolated security posture simulator..." />;
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Posture What-If Simulator"
        description="Non-destructive counterfactual analysis on detached copies of your workspace attack graph. Production records remain untouched."
        actions={
          <Button variant="secondary" size="sm" onClick={() => void loadData()} disabled={loading}>
            <RefreshCw className="mr-1.5 h-3.5 w-3.5" />
            Refresh
          </Button>
        }
      />

      {error && <ErrorState title="Simulation Workspace Notice" message={error} />}

      <div className="flex items-start gap-3 rounded-lg border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
        <div>
          <span className="font-semibold">Simulated Counterfactual Boundary:</span> Scenarios mutate
          an isolated in-memory graph copy only. Eliminated paths indicate modeled graph reachability
          reduction under explicit assumptions—not guaranteed production immunity.
        </div>
      </div>

      {/* Selected Run Metrics */}
      {selectedRun && (
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
          <MetricCard
            label="Baseline Paths"
            value={String(selectedRun.delta_summary_json?.baseline_path_count ?? 0)}
            detail={`Max Risk ${selectedRun.delta_summary_json?.max_risk_before ?? 0}`}
            icon={<SlidersHorizontal className="h-4 w-4" />}
          />
          <MetricCard
            label="Simulated Residual Paths"
            value={String(selectedRun.delta_summary_json?.simulated_path_count ?? 0)}
            detail={`Max Risk ${selectedRun.delta_summary_json?.max_risk_after ?? 0}`}
            icon={<FlaskConical className="h-4 w-4" />}
          />
          <MetricCard
            label="Paths Eliminated"
            value={String(selectedRun.delta_summary_json?.paths_eliminated_count ?? 0)}
            detail={`Newly Exposed: ${selectedRun.delta_summary_json?.newly_exposed_paths_count ?? 0}`}
            icon={<CheckCircle2 className="h-4 w-4" />}
          />
          <MetricCard
            label="Cumulative Risk Delta"
            value={`${selectedRun.delta_summary_json?.risk_reduction_pct ?? 0}%`}
            detail={`Index ${selectedRun.delta_summary_json?.cumulative_risk_before ?? 0} → ${selectedRun.delta_summary_json?.cumulative_risk_after ?? 0}`}
            icon={<ArrowRight className="h-4 w-4" />}
          />
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-12">
        {/* Scenario Builder */}
        <SurfaceCard
          title="Scenario Builder"
          subtitle="Select a defensive intervention to evaluate against current graph state."
          className="lg:col-span-5"
        >
          {!canRun ? (
            <EmptyState
              title="Read-Only Access"
              description="Viewer role can inspect past simulation comparisons; Analyst or higher permissions are required to execute new simulations."
            />
          ) : (
            <form onSubmit={(e) => void handleRunSimulation(e)} className="space-y-4">
              <div>
                <label className="mb-1 block text-xs font-medium text-text-secondary">
                  Scenario Name
                </label>
                <input
                  type="text"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="e.g. Patch KEV CVEs on Public Gateway"
                  className="w-full rounded-md border border-border-subtle bg-elevated px-3 py-2 text-sm text-text-primary focus:border-accent-primary focus:outline-none"
                />
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-text-secondary">
                  Intervention Type
                </label>
                <select
                  value={scenarioType}
                  onChange={(e) => setScenarioType(e.target.value as SimulationScenarioType)}
                  className="w-full rounded-md border border-border-subtle bg-elevated px-3 py-2 text-sm text-text-primary focus:border-accent-primary focus:outline-none"
                >
                  {(Object.keys(SCENARIO_LABELS) as SimulationScenarioType[]).map((key) => (
                    <option key={key} value={key}>
                      {SCENARIO_LABELS[key]}
                    </option>
                  ))}
                </select>
              </div>

              {(scenarioType === "remediate_vulnerabilities" || scenarioType === "composite") &&
                options && (
                  <div>
                    <div className="mb-1 text-xs font-medium text-text-secondary">
                      Target Vulnerabilities ({selectedVulnIds.length} selected)
                    </div>
                    <div className="max-h-36 space-y-1 overflow-y-auto rounded-md border border-border-subtle p-2">
                      {options.vulnerabilities.length === 0 ? (
                        <p className="text-xs text-text-muted">No vulnerabilities indexed yet.</p>
                      ) : (
                        options.vulnerabilities.map((v) => (
                          <label
                            key={v.id}
                            className="flex cursor-pointer items-center gap-2 rounded px-1.5 py-1 text-xs hover:bg-interactive"
                          >
                            <input
                              type="checkbox"
                              checked={selectedVulnIds.includes(v.id)}
                              onChange={() =>
                                toggleItem(selectedVulnIds, v.id, setSelectedVulnIds)
                              }
                            />
                            <span className="font-mono font-semibold">
                              {v.primary_cve_id ?? "No-CVE"}
                            </span>
                            <span className="truncate text-text-secondary">{v.title}</span>
                          </label>
                        ))
                      )}
                    </div>
                  </div>
                )}

              {(scenarioType === "isolate_asset" ||
                scenarioType === "apply_security_control" ||
                scenarioType === "reduce_asset_exposure" ||
                scenarioType === "composite") &&
                options && (
                  <div>
                    <div className="mb-1 text-xs font-medium text-text-secondary">
                      Target Assets ({selectedAssetIds.length} selected)
                    </div>
                    <div className="max-h-36 space-y-1 overflow-y-auto rounded-md border border-border-subtle p-2">
                      {options.assets.map((a) => (
                        <label
                          key={a.id}
                          className="flex cursor-pointer items-center gap-2 rounded px-1.5 py-1 text-xs hover:bg-slate-50"
                        >
                          <input
                            type="checkbox"
                            checked={selectedAssetIds.includes(a.id)}
                            onChange={() =>
                              toggleItem(selectedAssetIds, a.id, setSelectedAssetIds)
                            }
                          />
                          <span className="font-medium text-text-primary">{a.name}</span>
                          <span className="text-text-muted">({a.criticality})</span>
                        </label>
                      ))}
                    </div>
                  </div>
                )}

              {(scenarioType === "restrict_network_connection" ||
                scenarioType === "remove_permission_edge") &&
                options && (
                  <div>
                    <div className="mb-1 text-xs font-medium text-text-secondary">
                      Graph Edges to Restrict ({selectedEdgeIds.length} selected)
                    </div>
                    <div className="max-h-36 space-y-1 overflow-y-auto rounded-md border border-border-subtle p-2">
                      {(scenarioType === "remove_permission_edge"
                        ? options.permission_edges
                        : options.restrictable_edges
                      ).map((ed) => (
                        <label
                          key={ed.id}
                          className="flex cursor-pointer items-center gap-2 rounded px-1.5 py-1 text-xs hover:bg-slate-50"
                        >
                          <input
                            type="checkbox"
                            checked={selectedEdgeIds.includes(ed.id)}
                            onChange={() => toggleItem(selectedEdgeIds, ed.id, setSelectedEdgeIds)}
                          />
                          <span className="truncate">
                            {ed.source_name} —[{ed.relationship_type}]→ {ed.target_name}
                          </span>
                        </label>
                      ))}
                    </div>
                  </div>
                )}

              {(scenarioType === "apply_security_control" || scenarioType === "composite") && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-text-secondary">
                    Control Name
                  </label>
                  <input
                    type="text"
                    value={controlName}
                    onChange={(e) => setControlName(e.target.value)}
                    className="w-full rounded-md border border-border-subtle bg-elevated px-3 py-2 text-sm text-text-primary focus:border-accent-primary focus:outline-none"
                  />
                </div>
              )}

              <div>
                <label className="mb-1 block text-xs font-medium text-text-secondary">
                  Max Hop Depth ({maxHops})
                </label>
                <input
                  type="range"
                  min={2}
                  max={6}
                  value={maxHops}
                  onChange={(e) => setMaxHops(Number(e.target.value))}
                  className="w-full"
                />
              </div>

              <Button type="submit" className="w-full" disabled={submitting}>
                <Play className="mr-1.5 h-4 w-4" />
                {submitting ? "Simulating Isolated Copy..." : "Run Non-Destructive Simulation"}
              </Button>
            </form>
          )}
        </SurfaceCard>

        {/* Comparison Chart & Impact Diff */}
        <div className="space-y-6 lg:col-span-7">
          {!selectedRun ? (
            <SurfaceCard title="Baseline vs Simulated Comparison">
              <EmptyState
                title="No Simulations Executed Yet"
                description="Configure a defensive scenario on the left to compute non-destructive attack-path reduction deltas."
              />
            </SurfaceCard>
          ) : (
            <>
              <SurfaceCard
                title={`Comparison: ${selectedRun.name}`}
                subtitle="Baseline Workspace Posture vs Isolated Counterfactual Projection"
              >
                <div className="grid grid-cols-1 gap-4 sm:grid-cols-12 sm:items-center">
                  <div className="flex flex-col items-center justify-center rounded-xl border border-border-subtle bg-canvas/70 p-3 sm:col-span-4">
                    <RiskGauge
                      score={selectedRun.delta_summary_json?.risk_reduction_pct ?? 0}
                      label="Risk Reduction"
                      sublabel={`${selectedRun.delta_summary_json?.paths_eliminated_count ?? 0} path(s) severed`}
                      size={96}
                      invertGood
                    />
                  </div>
                  <div className="h-60 w-full sm:col-span-8">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={comparisonChartData}>
                        <CartesianGrid strokeDasharray="3 3" stroke={CHART_THEME.gridStroke} vertical={false} />
                        <XAxis dataKey="metric" tick={CHART_THEME.axisTick} axisLine={{ stroke: CHART_THEME.gridStroke }} tickLine={false} />
                        <YAxis tick={CHART_THEME.axisTick} axisLine={{ stroke: CHART_THEME.gridStroke }} tickLine={false} />
                        <Tooltip
                          cursor={{ fill: "rgba(34, 211, 238, 0.08)" }}
                          contentStyle={CHART_THEME.tooltipContentStyle}
                          labelStyle={CHART_THEME.tooltipLabelStyle}
                          itemStyle={CHART_THEME.tooltipItemStyle}
                        />
                        <Legend wrapperStyle={{ fontSize: "11px", color: "#94A3B8" }} />
                        <Bar dataKey="Baseline" fill="#F59E0B" radius={[6, 6, 0, 0]} />
                        <Bar dataKey="Simulated" fill="#43c894" radius={[6, 6, 0, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              </SurfaceCard>

              <SurfaceCard
                title="Attack-Path Impact Breakdown"
                subtitle="Eliminated paths, risk-reduced chains, assumptions, and modeling limitations."
              >
                <div className="space-y-4">
                  <div>
                    <h4 className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-emerald-400">
                      Eliminated Paths ({selectedRun.delta_summary_json?.paths_eliminated?.length ?? 0})
                    </h4>
                    {(selectedRun.delta_summary_json?.paths_eliminated ?? []).length === 0 ? (
                      <p className="text-xs text-text-muted">No paths completely severed by this change.</p>
                    ) : (
                      <div className="space-y-1.5">
                        {selectedRun.delta_summary_json?.paths_eliminated?.map((p) => (
                          <div
                            key={p.path_signature}
                            className="flex items-center justify-between rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs"
                          >
                            <span className="font-medium text-text-primary">{p.title}</span>
                            <StatusBadge label={`Was ${p.risk_score_before}`} tone="healthy" />
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {(selectedRun.delta_summary_json?.paths_reduced_risk ?? []).length > 0 && (
                    <div>
                      <h4 className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-cyan-400">
                        Risk-Reduced Residual Paths
                      </h4>
                      <div className="space-y-1.5">
                        {selectedRun.delta_summary_json?.paths_reduced_risk?.map((p) => (
                          <div
                            key={p.path_signature}
                            className="flex items-center justify-between rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-1.5 text-xs"
                          >
                            <span className="text-text-primary">{p.title}</span>
                            <span className="font-mono text-cyan-300">
                              {p.risk_score_before} → {p.risk_score_after} ({p.delta})
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  <div className="grid gap-3 border-t border-border-subtle pt-3 md:grid-cols-2">
                    <div>
                      <h5 className="mb-1 text-xs font-semibold text-text-primary">Assumptions</h5>
                      <ul className="list-disc space-y-1 pl-4 text-xs text-text-secondary">
                        {selectedRun.assumptions_json.map((a, idx) => (
                          <li key={idx}>{a}</li>
                        ))}
                      </ul>
                    </div>
                    <div>
                      <h5 className="mb-1 text-xs font-semibold text-text-primary">Limitations</h5>
                      <ul className="list-disc space-y-1 pl-4 text-xs text-text-secondary">
                        {selectedRun.limitations_json.map((l, idx) => (
                          <li key={idx}>{l}</li>
                        ))}
                      </ul>
                    </div>
                  </div>
                </div>
              </SurfaceCard>
            </>
          )}
        </div>
      </div>

      <SurfaceCard title="Simulation History" subtitle="Persisted non-destructive scenario runs">
        {runs.length === 0 ? (
          <EmptyState
            title="No Simulation Runs"
            description="Run your first scenario above to inspect historical comparisons."
          />
        ) : (
          <DataTable
            columns={historyColumns}
            rows={runs}
            rowKey={(r) => r.id}
            emptyTitle="No Simulation Runs"
            emptyDescription="Run your first scenario above to inspect historical comparisons."
          />
        )}
      </SurfaceCard>
    </div>
  );
}
