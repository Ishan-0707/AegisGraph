import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Bot,
  ExternalLink,
  GitBranch,
  Layers,
  Network,
  ShieldCheck,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  Bar,
  BarChart,
  CartesianGrid,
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
  type BadgeTone,
  type DataTableColumn,
} from "@/design-system/components";
import {
  fetchAttackPathDetail,
  type AttackPathDetail,
  type AttackPathStep,
} from "@/lib/api/attackPaths";

import { useAuth } from "../auth/AuthContext";

function riskTone(level: string): BadgeTone {
  if (level === "critical" || level === "high" || level === "medium" || level === "low") {
    return level;
  }
  return "neutral";
}

export function AttackPathDetailPage() {
  const { pathId } = useParams<{ pathId: string }>();
  const { activeWorkspace } = useAuth();

  const [detail, setDetail] = useState<AttackPathDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!activeWorkspace || !pathId) return;
    setLoading(true);
    setError(null);
    try {
      const res = await fetchAttackPathDetail(activeWorkspace.id, pathId);
      setDetail(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load attack path detail.");
    } finally {
      setLoading(false);
    }
  }, [activeWorkspace, pathId]);

  useEffect(() => {
    void load();
  }, [load]);

  const breakdownData = useMemo(() => {
    const components = (detail?.score_breakdown_json?.components ?? {}) as Record<
      string,
      { score?: number; max?: number }
    >;
    const defs = [
      { key: "vulnerability_exploitation", label: "Vulnerability Intel", max: 35 },
      { key: "crown_jewel_impact", label: "Crown Jewel Impact", max: 25 },
      { key: "entry_exposure", label: "Entry Exposure", max: 15 },
      { key: "relationship_confidence_evidence", label: "Confidence & Evidence", max: 15 },
      { key: "path_conciseness", label: "Path Conciseness", max: 10 },
    ];
    return defs.map((d) => ({
      factor: d.label,
      score: Number(components[d.key]?.score ?? 0),
      max: Number(components[d.key]?.max ?? d.max),
    }));
  }, [detail]);

  const stepColumns: DataTableColumn<AttackPathStep>[] = [
    {
      key: "order",
      header: "#",
      className: "w-12 font-mono font-semibold text-text-primary",
      render: (row) => `#${row.step_order}`,
    },
    {
      key: "transition",
      header: "Transition",
      render: (row) => (
        <div className="space-y-1">
          <div className="font-medium text-text-primary">
            {row.source_display_name} → {row.target_display_name}
          </div>
          <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px] text-text-muted">
            <span>{row.relationship_type}</span>
            <span>·</span>
            <span>{row.transition_type}</span>
          </div>
        </div>
      ),
    },
    {
      key: "status",
      header: "Classification",
      render: (row) => (
        <div className="space-y-1">
          <StatusBadge
            label={row.observed_status}
            tone={row.observed_status === "observed" ? "healthy" : "degraded"}
          />
          <div className="font-mono text-[10px] text-text-muted">
            {(row.confidence * 100).toFixed(0)}% conf
          </div>
        </div>
      ),
    },
    {
      key: "signals",
      header: "Vulnerabilities / ATT&CK",
      render: (row) => (
        <div className="space-y-1">
          {row.cve_id ? (
            row.vulnerability_id ? (
              <Link
                to={`/vulnerabilities/${row.vulnerability_id}`}
                className="inline-flex items-center gap-1 font-mono text-xs font-medium text-severity-critical hover:underline"
              >
                {row.cve_id}
                <ExternalLink className="h-3 w-3" />
              </Link>
            ) : (
              <span className="font-mono text-xs text-severity-critical">{row.cve_id}</span>
            )
          ) : (
            <span className="text-text-muted">—</span>
          )}
          {row.mitre_technique_ids.length > 0 ? (
            <div className="flex flex-wrap gap-1">
              {row.mitre_technique_ids.map((tid) => (
                <span
                  key={tid}
                  className="rounded border border-border-subtle bg-elevated px-1.5 py-0.5 font-mono text-[10px]"
                >
                  {tid}
                </span>
              ))}
            </div>
          ) : null}
        </div>
      ),
    },
    {
      key: "context",
      header: "Preconditions & Limitations",
      render: (row) => (
        <div className="max-w-md space-y-1 text-[11px]">
          <p className="text-text-secondary">{row.explanation}</p>
          {row.preconditions_json.length > 0 ? (
            <p className="text-text-muted">
              <strong className="text-text-primary">Preconditions:</strong>{" "}
              {row.preconditions_json.join(" ")}
            </p>
          ) : null}
          {row.limitations_json.length > 0 ? (
            <p className="text-status-degraded">
              <strong>Limitations:</strong> {row.limitations_json.join(" ")}
            </p>
          ) : null}
        </div>
      ),
    },
  ];

  if (!activeWorkspace) {
    return (
      <EmptyState
        title="No Active Workspace"
        description="Select a workspace to inspect candidate attack path details."
      />
    );
  }

  if (loading) {
    return <LoadingState label="Loading attack path investigation..." />;
  }

  if (error || !detail) {
    return (
      <ErrorState
        message={error ?? "Attack path not found in this workspace."}
        onRetry={() => void load()}
      />
    );
  }

  const evidenceRemediations = detail.remediations.filter(
    (r) => r.recommendation_category === "evidence_supported",
  );
  const bestPracticeRemediations = detail.remediations.filter(
    (r) => r.recommendation_category !== "evidence_supported",
  );

  return (
    <div className="space-y-6">
      <PageHeader
        title={detail.title}
        description={String(detail.explanation_json.narrative ?? "")}
        breadcrumbs={[
          { label: "AegisGraph", to: "/" },
          { label: "Attack Paths", to: "/attack-paths" },
          { label: detail.entry_display_name },
        ]}
        badge={{
          label: `${detail.overall_risk_score.toFixed(1)} · ${detail.risk_level}`,
          tone: riskTone(detail.risk_level),
        }}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Link to={`/analyst?focus_type=attack_path&focus_id=${detail.id}`}>
              <Button size="sm" variant="primary">
                <Bot className="h-3.5 w-3.5" />
                Explain with AI
              </Button>
            </Link>
            <Link to="/graph">
              <Button size="sm" variant="secondary">
                <Network className="h-3.5 w-3.5" />
                Open Topology Graph
              </Button>
            </Link>
            <Link to="/attack-paths">
              <Button size="sm" variant="secondary">
                <ArrowLeft className="h-3.5 w-3.5" />
                Back to Attack Paths
              </Button>
            </Link>
          </div>
        }
      />

      {/* Disclaimer */}
      <div className="flex items-start gap-2.5 rounded-xl border border-border-strong bg-surface px-4 py-3 text-xs text-text-secondary">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
        <div>
          <strong className="text-text-primary">Score Methodology ({detail.methodology_version}): </strong>
          {String(detail.score_breakdown_json.score_disclaimer ?? "")}
        </div>
      </div>

      {/* KPI Summary */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricCard
          label="AegisGraph Risk Score"
          value={detail.overall_risk_score.toFixed(1)}
          statusLabel={detail.risk_level}
          statusTone={riskTone(detail.risk_level)}
          accent="critical"
          icon={<GitBranch className="h-4 w-4" />}
        />
        <MetricCard
          label="Confidence Score"
          value={`${(detail.confidence_score * 100).toFixed(0)}%`}
          detail={detail.contains_inferred_edges ? "Contains inferred pivot(s)" : "Observed chain"}
          accent="primary"
        />
        <MetricCard
          label="Evidence Coverage"
          value={`${detail.evidence_coverage_pct.toFixed(0)}%`}
          detail={`${detail.evidence_summary_json.length} provenance source(s)`}
          accent="teal"
        />
        <MetricCard
          label="Path Length"
          value={`${detail.hop_count} hops`}
          detail={`Class: ${detail.path_classification.replace("_", " ")}`}
          accent="amber"
        />
      </div>

      {/* Visual Sequence Diagram */}
      <SurfaceCard
        title="Visual Attack Sequence"
        subtitle="Entry point through intermediate hops to target crown jewel"
      >
        <div className="flex flex-wrap items-center gap-2">
          <div className="rounded-lg border-2 border-[#70b998] bg-[#101815] px-3 py-2 text-xs text-white">
            <div className="font-mono text-[10px] uppercase text-[#70b998]">Entry Point</div>
            <div className="font-semibold">{detail.entry_display_name}</div>
          </div>
          {detail.steps.map((step) => (
            <div key={step.id} className="flex items-center gap-2">
              <div className="flex flex-col items-center px-1 text-center">
                <span className="font-mono text-[10px] text-text-muted">
                  {step.relationship_type} ({step.observed_status})
                </span>
                <ArrowRight className="h-4 w-4 text-accent-primary" />
              </div>
              <div
                className={`rounded-lg border px-3 py-2 text-xs ${
                  step.target_node_id === detail.target_node_id
                    ? "border-2 border-[#c5a96f] bg-[#101815] text-white"
                    : "border-border-strong bg-elevated text-text-primary"
                }`}
              >
                <div className="font-mono text-[10px] uppercase text-text-muted">
                  {step.target_node_id === detail.target_node_id
                    ? "Crown Jewel"
                    : step.target_entity_type}
                </div>
                <div className="font-semibold">{step.target_display_name}</div>
              </div>
            </div>
          ))}
        </div>
      </SurfaceCard>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Risk Score Breakdown Chart */}
        <SurfaceCard
          className="lg:col-span-6"
          title="Risk Score Contribution Breakdown"
          subtitle="Deterministic factor contributions (sum = overall AegisGraph path score)"
        >
          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={breakdownData} layout="vertical" margin={{ left: 24 }}>
                <CartesianGrid strokeDasharray="3 3" stroke={CHART_THEME.gridStroke} horizontal={false} />
                <XAxis type="number" domain={[0, 35]} tick={CHART_THEME.axisTick} axisLine={{ stroke: CHART_THEME.gridStroke }} tickLine={false} />
                <YAxis type="category" dataKey="factor" width={140} tick={{ fill: "#b7c5bb", fontSize: 11 }} axisLine={{ stroke: CHART_THEME.gridStroke }} tickLine={false} />
                <Tooltip
                  cursor={{ fill: "rgba(67, 200, 148, 0.08)" }}
                  contentStyle={CHART_THEME.tooltipContentStyle}
                  labelStyle={CHART_THEME.tooltipLabelStyle}
                  itemStyle={CHART_THEME.tooltipItemStyle}
                />
                <Bar dataKey="score" fill="#43c894" radius={[0, 6, 6, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </SurfaceCard>

        {/* Confidence, Missing Information & Chokepoints */}
        <SurfaceCard
          className="lg:col-span-6"
          title="Uncertainty & Intersecting Chokepoints"
          subtitle="Explicitly surfaced gaps plus shared entities disrupting this route"
          icon={<Layers className="h-4 w-4" />}
        >
          <div className="space-y-4 text-xs">
            <div>
              <div className="font-semibold text-text-primary">Confidence & Missing Information</div>
              {detail.missing_information_json.length === 0 ? (
                <p className="mt-1 text-status-healthy">
                  All traversed edges have direct provenance and enrichment signals.
                </p>
              ) : (
                <ul className="mt-1.5 list-disc space-y-1 pl-4 text-text-secondary">
                  {detail.missing_information_json.map((item, idx) => (
                    <li key={idx}>{item}</li>
                  ))}
                </ul>
              )}
            </div>

            <div className="border-t border-border-subtle pt-3">
              <div className="font-semibold text-text-primary">
                Intersecting Chokepoints ({detail.chokepoints.length})
              </div>
              {detail.chokepoints.length === 0 ? (
                <p className="mt-1 text-text-muted">No multi-path chokepoints intersect this path.</p>
              ) : (
                <div className="mt-2 space-y-2">
                  {detail.chokepoints.map((cp) => (
                    <div
                      key={cp.id}
                      className="rounded-lg border border-border-subtle bg-elevated/50 p-2.5"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-text-primary">
                          {cp.node_display_name} ({cp.entity_type})
                        </span>
                        <StatusBadge label={`Score ${cp.chokepoint_score.toFixed(1)}`} tone="high" />
                      </div>
                      <p className="mt-1 text-text-secondary">{cp.remediation_impact_note}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </SurfaceCard>
      </div>

      {/* Step Transition Table */}
      <SurfaceCard
        title="Intermediate Transitions & Provenance"
        subtitle="Full hop-by-hop breakdown with preconditions, limitations, and evidence"
      >
        <DataTable columns={stepColumns} rows={detail.steps} rowKey={(r) => r.id} />
      </SurfaceCard>

      {/* Remediations */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <SurfaceCard
          title="Evidence-Supported Remediations"
          subtitle="Directly anchored to scanned packages, CVEs, or entry-point exposure"
          icon={<ShieldCheck className="h-4 w-4 text-status-healthy" />}
        >
          {evidenceRemediations.length === 0 ? (
            <EmptyState
              title="No Evidence-Anchored Actions"
              description="No direct CVE or package patch steps attached to this candidate route."
            />
          ) : (
            <div className="space-y-2.5 text-xs">
              {evidenceRemediations.map((rem) => (
                <div
                  key={rem.id}
                  className="rounded-lg border border-status-healthy/30 bg-status-healthy/5 p-3"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-text-primary">{rem.title}</span>
                    <StatusBadge label={rem.action_type} tone="healthy" />
                  </div>
                  <p className="mt-1 text-text-secondary">{rem.description}</p>
                  <div className="mt-1.5 text-[11px] text-text-muted">{rem.non_destructive_note}</div>
                </div>
              ))}
            </div>
          )}
        </SurfaceCard>

        <SurfaceCard
          title="Security Best Practices"
          subtitle="Advisory segmentation, least-privilege, and visibility improvements"
        >
          {bestPracticeRemediations.length === 0 ? (
            <EmptyState
              title="No General Advisories"
              description="All transitions carry full observed evidence."
            />
          ) : (
            <div className="space-y-2.5 text-xs">
              {bestPracticeRemediations.map((rem) => (
                <div
                  key={rem.id}
                  className="rounded-lg border border-border-subtle bg-elevated/40 p-3"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-text-primary">{rem.title}</span>
                    <StatusBadge label={rem.action_type} tone="info" />
                  </div>
                  <p className="mt-1 text-text-secondary">{rem.description}</p>
                  <div className="mt-1.5 text-[11px] text-text-muted">{rem.non_destructive_note}</div>
                </div>
              ))}
            </div>
          )}
        </SurfaceCard>
      </div>
    </div>
  );
}
