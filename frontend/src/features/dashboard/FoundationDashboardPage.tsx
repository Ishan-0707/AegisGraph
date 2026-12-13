import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  ArrowUpRight,
  Boxes,
  Bug,
  CheckCircle2,
  Clock3,
  FileCheck2,
  FileSearch,
  GitBranch,
  Radar,
  RefreshCw,
  ScanSearch,
  type LucideIcon,
} from "lucide-react";
import { Link } from "react-router-dom";
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { ErrorState, LoadingState, PageHeader } from "@/design-system/components";
import { AnimatedNumber } from "@/design-system/components/AnimatedNumber";
import { getStaggerDelay, useReducedMotion } from "@/design-system/motion";
import { fetchAssets, type AssetListResponse } from "@/lib/api/assets";
import { fetchAttackPathDashboard, type AttackPathDashboardResponse } from "@/lib/api/attackPaths";
import { fetchFindings, fetchScans, type SecurityFindingListResponse, type ScanJob } from "@/lib/api/ingestion";
import { fetchInvestigations, type InvestigationItem } from "@/lib/api/investigations";
import {
  fetchBehavioralAnalytics,
  fetchThreatDetections,
  type BehavioralAnalyticsResponse,
  type ThreatDetectionItem,
} from "@/lib/api/mlDetection";
import {
  fetchVulnerabilities,
  fetchVulnerabilitySummary,
  type VulnerabilityFinding,
  type VulnerabilitySummary,
} from "@/lib/api/vulnIntel";
import { useAuth } from "../auth/AuthContext";
import type { SystemTelemetryState } from "../system/useSystemHealth";

interface ActivityEvent {
  id: string;
  timestamp: string;
  kind: string;
  title: string;
  detail: string;
  status: string;
  tone: "green" | "gold" | "red" | "muted";
  href: string;
  icon: LucideIcon;
}

interface OverviewData {
  assets: AssetListResponse | null;
  findings: SecurityFindingListResponse | null;
  vulnerabilitySummary: VulnerabilitySummary | null;
  vulnerabilities: VulnerabilityFinding[];
  analytics: BehavioralAnalyticsResponse | null;
  detections: ThreatDetectionItem[];
  scans: ScanJob[];
  investigations: InvestigationItem[];
  attackPaths: AttackPathDashboardResponse | null;
}

const EMPTY_DATA: OverviewData = {
  assets: null,
  findings: null,
  vulnerabilitySummary: null,
  vulnerabilities: [],
  analytics: null,
  detections: [],
  scans: [],
  investigations: [],
  attackPaths: null,
};

const SEVERITY_COLORS: Record<string, string> = {
  critical: "#df7068",
  high: "#d99b60",
  medium: "#c5a96f",
  low: "#58bc8a",
};

const CHART_TOOLTIP = {
  backgroundColor: "#17211d",
  border: "1px solid rgba(178,199,186,.18)",
  borderRadius: "10px",
  color: "#e8eee9",
  fontSize: "11px",
  boxShadow: "0 12px 30px rgba(0,0,0,.32)",
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isListResponse(value: unknown): value is { items: unknown[] } {
  return isRecord(value) && Array.isArray(value.items);
}

function isAssetResponse(value: unknown): value is AssetListResponse {
  if (!isRecord(value) || !isRecord(value.summary)) return false;
  return Array.isArray(value.items)
    && typeof value.summary.total_active === "number"
    && typeof value.summary.total_archived === "number";
}

function isFindingResponse(value: unknown): value is SecurityFindingListResponse {
  return isRecord(value)
    && Array.isArray(value.items)
    && typeof value.total === "number"
    && isRecord(value.summary)
    && isRecord(value.summary.by_severity);
}

function isVulnerabilitySummary(value: unknown): value is VulnerabilitySummary {
  return isRecord(value)
    && isRecord(value.by_severity)
    && isRecord(value.by_priority)
    && typeof value.kev_count === "number";
}

function isBehavioralAnalytics(value: unknown): value is BehavioralAnalyticsResponse {
  return isRecord(value)
    && typeof value.open_detections_count === "number"
    && typeof value.total_detections_count === "number"
    && isRecord(value.detection_severity_counts);
}

function dayStamp(date: Date) {
  return `${date.getFullYear()}-${date.getMonth()}-${date.getDate()}`;
}

function dateLabel(date: Date) {
  return new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric" }).format(date);
}

function createActivityEvents(data: OverviewData): ActivityEvent[] {
  const events: ActivityEvent[] = [];

  data.scans.forEach((scan) => {
    events.push({
      id: `scan-${scan.id}`,
      timestamp: scan.completed_at ?? scan.started_at ?? scan.created_at,
      kind: "Security scan",
      title: scan.status === "completed" ? "Scan completed" : `Scan ${scan.status.replaceAll("_", " ")}`,
      detail: `${scan.total_findings} finding${scan.total_findings === 1 ? "" : "s"} · ${scan.scanners_requested.join(", ") || "scanner run"}`,
      status: scan.status.replaceAll("_", " "),
      tone: scan.status === "failed" ? "red" : scan.status === "completed" ? "green" : "muted",
      href: `/findings?scan_job_id=${encodeURIComponent(scan.id)}`,
      icon: FileCheck2,
    });
  });

  data.findings?.items.forEach((finding) => {
    events.push({
      id: `finding-${finding.id}`,
      timestamp: finding.detected_at,
      kind: "Security finding",
      title: finding.title,
      detail: `${finding.severity} · ${finding.source_scanner}${finding.file_path ? ` · ${finding.file_path}` : ""}`,
      status: finding.severity,
      tone: finding.severity === "critical" || finding.severity === "high" ? "red" : "gold",
      href: `/findings/${finding.id}`,
      icon: FileSearch,
    });
  });

  data.vulnerabilities.forEach((vulnerability) => {
    events.push({
      id: `vulnerability-${vulnerability.id}`,
      timestamp: vulnerability.first_seen_at,
      kind: "Vulnerability",
      title: vulnerability.title,
      detail: `${vulnerability.primary_cve_id ?? vulnerability.primary_scanner} · ${vulnerability.priority_level}`,
      status: vulnerability.triage_status.replaceAll("_", " "),
      tone: vulnerability.priority_level === "critical" ? "red" : "gold",
      href: `/vulnerabilities/${vulnerability.id}`,
      icon: Bug,
    });
  });

  data.detections.forEach((detection) => {
    events.push({
      id: `detection-${detection.id}`,
      timestamp: detection.first_detected_at,
      kind: "Threat detection",
      title: detection.title,
      detail: `${detection.severity} · ${detection.detection_source}`,
      status: detection.triage_status.replaceAll("_", " "),
      tone: detection.severity === "critical" || detection.severity === "high" ? "red" : "green",
      href: `/ml-analytics/${detection.id}`,
      icon: Radar,
    });
  });

  data.investigations.forEach((investigation) => {
    events.push({
      id: `investigation-${investigation.id}`,
      timestamp: investigation.updated_at,
      kind: "Investigation",
      title: investigation.title,
      detail: `${investigation.severity} · ${investigation.status.replaceAll("_", " ")}`,
      status: investigation.status.replaceAll("_", " "),
      tone: investigation.status === "resolved" || investigation.status === "closed" ? "muted" : "green",
      href: `/investigations/${investigation.id}`,
      icon: ScanSearch,
    });
  });

  const latestRun = data.attackPaths?.latest_run;
  if (latestRun) {
    events.push({
      id: `attack-analysis-${latestRun.id}`,
      timestamp: latestRun.completed_at ?? latestRun.started_at ?? latestRun.created_at,
      kind: "Attack-path analysis",
      title: "Attack-path analysis",
      detail: `${latestRun.candidate_path_count} candidate paths · ${latestRun.critical_path_count} critical`,
      status: latestRun.status.replaceAll("_", " "),
      tone: latestRun.status === "failed" ? "red" : "green",
      href: "/attack-paths",
      icon: GitBranch,
    });
  }

  return events
    .filter((event) => Number.isFinite(Date.parse(event.timestamp)))
    .sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp))
    .slice(-6);
}

function buildTrend(data: OverviewData) {
  const now = new Date();
  const days = Array.from({ length: 7 }, (_, index) => {
    const date = new Date(now);
    date.setHours(0, 0, 0, 0);
    date.setDate(now.getDate() - (6 - index));
    return { date, stamp: dayStamp(date), label: dateLabel(date), findings: 0, vulnerabilities: 0 };
  });
  const lookup = new Map(days.map((day) => [day.stamp, day]));

  data.findings?.items.forEach((finding) => {
    const date = new Date(finding.detected_at);
    const bucket = lookup.get(dayStamp(date));
    if (bucket) bucket.findings += 1;
  });
  data.vulnerabilities.forEach((vulnerability) => {
    const date = new Date(vulnerability.first_seen_at);
    const bucket = lookup.get(dayStamp(date));
    if (bucket) bucket.vulnerabilities += 1;
  });

  return days;
}

function KpiPanel({
  label,
  value,
  detail,
  icon: Icon,
  accent,
  to,
  index,
}: {
  label: string;
  value: string;
  detail: string;
  icon: LucideIcon;
  accent: "jade" | "gold" | "red" | "sage";
  to: string;
  index: number;
}) {
  const styles = {
    jade: "text-emerald-300 bg-emerald-400/10",
    gold: "text-amber-200 bg-amber-300/10",
    red: "text-rose-300 bg-rose-400/10",
    sage: "text-teal-200 bg-teal-300/10",
  };
  return (
    <Link
      to={to}
      style={{ animationDelay: getStaggerDelay(index) }}
      className="aegis-stagger-enter aegis-interactive-card group relative min-w-0 overflow-hidden rounded-xl border border-border-subtle bg-surface px-4 py-4 sm:px-5"
    >
      <span className="pointer-events-none absolute -right-10 -top-14 h-32 w-32 rounded-full bg-emerald-400/[0.04] blur-2xl transition-opacity group-hover:opacity-100" />
      <div className="relative flex items-center justify-between gap-2">
        <span className="truncate text-xs font-medium text-text-secondary">{label}</span>
        <span className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg ${styles[accent]}`}>
          <Icon className="h-4 w-4" strokeWidth={1.8} />
        </span>
      </div>
      <div className="relative mt-3 flex items-end justify-between gap-3">
        <span className="font-display text-[28px] font-semibold leading-none tracking-tight tabular-nums text-text-primary">
          <AnimatedNumber value={value} />
        </span>
        <ArrowUpRight className="mb-0.5 h-4 w-4 text-text-muted transition-transform group-hover:-translate-y-0.5 group-hover:translate-x-0.5" />
      </div>
      <p className="relative mt-2 truncate text-[11px] text-text-muted">{detail}</p>
    </Link>
  );
}

export function FoundationDashboardPage({ telemetry }: { telemetry: SystemTelemetryState }) {
  const { activeWorkspace } = useAuth();
  const prefersReducedMotion = useReducedMotion();
  const { isLoading: healthLoading, error: healthError, refresh } = telemetry;
  const [data, setData] = useState<OverviewData>(EMPTY_DATA);
  const [loading, setLoading] = useState(true);
  const [sourceErrors, setSourceErrors] = useState<string[]>([]);
  const [refreshVersion, setRefreshVersion] = useState(0);

  useEffect(() => {
    const workspaceId = activeWorkspace?.id;
    if (!workspaceId) {
      setData(EMPTY_DATA);
      setLoading(false);
      setSourceErrors([]);
      return;
    }

    let cancelled = false;
    setLoading(true);
    setSourceErrors([]);
    void Promise.allSettled([
      fetchAssets(workspaceId, { page_size: 1 }),
      fetchFindings(workspaceId, { page_size: 100 }),
      fetchVulnerabilitySummary(workspaceId),
      fetchVulnerabilities(workspaceId, { page_size: 100, sort_by: "last_seen_at", sort_dir: "desc" }),
      fetchBehavioralAnalytics(workspaceId),
      fetchThreatDetections(workspaceId, { page_size: 100 }),
      fetchScans(workspaceId, { page: 1, page_size: 25 }),
      fetchInvestigations(workspaceId, { limit: 25 }),
      fetchAttackPathDashboard(workspaceId),
    ]).then((results) => {
      if (cancelled) return;
      const sourceNames = ["assets", "security findings", "vulnerability summary", "vulnerability history", "behavioral analytics", "threat detections", "scan activity", "investigations", "attack-path analysis"];
      const failures = results.flatMap((result, index) => result.status === "rejected" ? [sourceNames[index]] : []);
      const valid = [
        results[0].status === "fulfilled" && isAssetResponse(results[0].value),
        results[1].status === "fulfilled" && isFindingResponse(results[1].value),
        results[2].status === "fulfilled" && isVulnerabilitySummary(results[2].value),
        results[3].status === "fulfilled" && isListResponse(results[3].value),
        results[4].status === "fulfilled" && isBehavioralAnalytics(results[4].value),
        results[5].status === "fulfilled" && isListResponse(results[5].value),
        results[6].status === "fulfilled" && isListResponse(results[6].value),
        results[7].status === "fulfilled" && isListResponse(results[7].value),
        results[8].status === "fulfilled" && isRecord(results[8].value),
      ];
      const invalidSources = valid.flatMap((isValid, index) =>
        !isValid && results[index].status === "fulfilled" ? [sourceNames[index]] : [],
      );
      const unavailableSources = [...new Set([...failures, ...invalidSources])];
      setData({
        assets: valid[0] && results[0].status === "fulfilled" ? results[0].value : null,
        findings: valid[1] && results[1].status === "fulfilled" ? results[1].value : null,
        vulnerabilitySummary: valid[2] && results[2].status === "fulfilled" ? results[2].value : null,
        vulnerabilities: valid[3] && results[3].status === "fulfilled" ? results[3].value.items : [],
        analytics: valid[4] && results[4].status === "fulfilled" ? results[4].value : null,
        detections: valid[5] && results[5].status === "fulfilled" ? results[5].value.items : [],
        scans: valid[6] && results[6].status === "fulfilled" ? results[6].value.items : [],
        investigations: valid[7] && results[7].status === "fulfilled" ? results[7].value.items : [],
        attackPaths: valid[8] && results[8].status === "fulfilled" ? results[8].value : null,
      });
      setSourceErrors(unavailableSources);
      setLoading(false);
    });
    return () => { cancelled = true; };
  }, [activeWorkspace?.id, refreshVersion]);

  const timeline = useMemo(() => createActivityEvents(data), [data]);
  const trend = useMemo(() => buildTrend(data), [data]);
  const hasTrend = trend.some((day) => day.findings > 0 || day.vulnerabilities > 0);
  const severity = ["critical", "high", "medium", "low"].map((level) => ({
    name: level[0].toUpperCase() + level.slice(1),
    value: data.analytics?.detection_severity_counts?.[level] ?? 0,
    fill: SEVERITY_COLORS[level],
  }));
  const detectionCount = severity.reduce((total, item) => total + item.value, 0);
  const criticalVulnerabilities = data.vulnerabilitySummary?.by_severity?.critical
    ?? data.vulnerabilitySummary?.by_priority?.critical
    ?? null;

  return (
    <div className="space-y-4 sm:space-y-5">
      <PageHeader
        title="Security Overview"
        description="A live view of findings, assets, active threats, and incident progression."
        breadcrumbs={[{ label: "AegisGraph" }, { label: "Overview" }]}
        actions={
          <button
            type="button"
            onClick={() => { void refresh(); setRefreshVersion((version) => version + 1); }}
            disabled={healthLoading || loading}
            className="inline-flex h-9 items-center gap-2 rounded-lg border border-border-strong bg-elevated px-3 text-xs font-medium text-text-secondary transition-colors hover:bg-interactive disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${healthLoading || loading ? "animate-spin" : ""}`} />
            Refresh data
          </button>
        }
      />

      {healthError ? <ErrorState title="Platform health unavailable" message={healthError} onRetry={() => void refresh()} /> : null}
      {loading ? <LoadingState label="Loading workspace security data..." /> : (
        <>
          <section aria-label="Security metrics" className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <KpiPanel
              label="Total Security Findings"
              value={data.findings ? data.findings.total.toLocaleString() : "—"}
              detail={data.findings ? `${data.findings.summary.by_severity.critical ?? 0} critical · ${data.findings.summary.by_severity.high ?? 0} high` : "Findings data unavailable"}
              icon={FileSearch}
              accent="jade"
              to="/findings"
              index={0}
            />
            <KpiPanel
              label="Managed Assets"
              value={data.assets ? data.assets.summary.total_active.toLocaleString() : "—"}
              detail={data.assets ? `${data.assets.summary.total_archived} archived · ${activeWorkspace?.name ?? "Workspace"}` : "Asset data unavailable"}
              icon={Boxes}
              accent="sage"
              to="/assets"
              index={1}
            />
            <KpiPanel
              label="Critical Vulnerabilities"
              value={criticalVulnerabilities === null ? "—" : criticalVulnerabilities.toLocaleString()}
              detail={data.vulnerabilitySummary ? `${data.vulnerabilitySummary.kev_count} listed in CISA KEV` : "Vulnerability data unavailable"}
              icon={Bug}
              accent="red"
              to="/vulnerabilities"
              index={2}
            />
            <KpiPanel
              label="Active Threat Detections"
              value={data.analytics ? data.analytics.open_detections_count.toLocaleString() : "—"}
              detail={data.analytics ? `${data.analytics.total_detections_count} detections recorded` : "Detection data unavailable"}
              icon={Activity}
              accent="gold"
              to="/ml-analytics"
              index={3}
            />
          </section>

          <section aria-label="Incident timeline" className="relative overflow-hidden rounded-xl border border-border-subtle bg-surface p-4 sm:p-5">
            <div className="pointer-events-none absolute -right-24 -top-28 h-72 w-72 rounded-full bg-emerald-400/[0.055] blur-3xl" />
            <div className="relative mb-5 flex flex-wrap items-start justify-between gap-3 border-b border-border-subtle pb-4">
              <div className="flex items-start gap-3">
                <span className="mt-0.5 flex h-9 w-9 items-center justify-center rounded-lg bg-emerald-400/10 text-emerald-300">
                  <GitBranch className="h-[18px] w-[18px]" />
                </span>
                <div>
                  <h2 className="text-sm font-semibold text-text-primary">Incident &amp; Attack Progression</h2>
                  <p className="mt-1 text-[11px] text-text-muted">Recent events · chronological from left to right</p>
                </div>
              </div>
              <div className="flex items-center gap-2 text-[10px] text-text-muted">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-300" />
                {activeWorkspace?.name ?? "No workspace selected"}
              </div>
            </div>

            {sourceErrors.length > 0 ? (
              <p role="status" className="relative mb-4 rounded-lg border border-amber-300/15 bg-amber-300/[0.05] px-3 py-2 text-[11px] text-amber-100/80">
                Some activity sources could not be loaded: {sourceErrors.join(", ")}.
              </p>
            ) : null}

            {timeline.length === 0 ? (
              <div className="relative flex min-h-36 flex-col items-center justify-center text-center">
                <Clock3 className="mb-2 h-5 w-5 text-text-muted" />
                <p className="text-xs font-medium text-text-secondary">No recorded security activity yet</p>
                <p className="mt-1 text-[11px] text-text-muted">Run a scan or review workspace detections to begin building an incident timeline.</p>
              </div>
            ) : (
              <div className="relative grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-6">
                {timeline.map((event, index) => {
                  const EventIcon = event.icon;
                  const toneClass = event.tone === "red"
                    ? "border-red-300/50 bg-red-400/10 text-red-300"
                    : event.tone === "gold"
                      ? "border-amber-200/45 bg-amber-300/10 text-amber-200"
                      : event.tone === "green"
                        ? "border-emerald-300/50 bg-emerald-400/10 text-emerald-300"
                        : "border-border-strong bg-elevated text-text-muted";
                  return (
                    <Link
                      key={event.id}
                      to={event.href}
                      style={{ animationDelay: getStaggerDelay(index) }}
                      className="aegis-stagger-enter aegis-interactive-card group relative min-w-0 rounded-lg border border-transparent px-2 py-2"
                    >
                      {index < timeline.length - 1 ? (
                        <span
                          aria-hidden="true"
                          className="aegis-timeline-line absolute left-[38px] top-[25px] hidden h-px w-[calc(100%-24px)] bg-gradient-to-r from-emerald-300/45 to-border-subtle 2xl:block"
                          style={{ animationDelay: getStaggerDelay(index + 1) }}
                        />
                      ) : null}
                      <span className={`relative z-10 flex h-9 w-9 items-center justify-center rounded-full border ${toneClass}`}>
                        <EventIcon className="h-4 w-4" strokeWidth={1.8} />
                      </span>
                      <span className="mt-3 block text-[9px] font-semibold uppercase tracking-[0.12em] text-text-muted">{event.kind}</span>
                      <span className="mt-1 block min-h-9 line-clamp-2 text-xs font-semibold leading-snug text-text-primary group-hover:text-emerald-200">{event.title}</span>
                      <span className="mt-1 block min-h-8 line-clamp-2 text-[10px] leading-relaxed text-text-muted">{event.detail}</span>
                      <span className="mt-2 flex items-center justify-between gap-2">
                        <time dateTime={event.timestamp} className="text-[10px] tabular-nums text-text-secondary">
                          {new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }).format(new Date(event.timestamp))}
                        </time>
                        <span className="max-w-[90px] truncate rounded-full bg-elevated px-2 py-1 text-[9px] capitalize text-text-muted">{event.status}</span>
                      </span>
                    </Link>
                  );
                })}
              </div>
            )}
          </section>

          <section aria-label="Security analytics" className="grid grid-cols-1 gap-4 xl:grid-cols-2">
            <div
              className="aegis-stagger-enter rounded-xl border border-border-subtle bg-surface p-4 sm:p-5"
              style={{ animationDelay: getStaggerDelay(0) }}
            >
              <div className="mb-4 flex items-center justify-between gap-3 border-b border-border-subtle pb-3">
                <div>
                  <h2 className="text-sm font-semibold text-text-primary">Finding &amp; Vulnerability Activity</h2>
                  <p className="mt-1 text-[10px] text-text-muted">Recent API records · last seven days</p>
                </div>
                <Link to="/findings" aria-label="Open security findings" className="rounded-lg p-2 text-text-muted hover:bg-elevated hover:text-emerald-300">
                  <ArrowUpRight className="h-4 w-4" />
                </Link>
              </div>
              {hasTrend ? (
                <div className="h-[210px] w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={trend} margin={{ top: 8, right: 6, bottom: 0, left: -20 }}>
                      <defs>
                        <linearGradient id="findingFill" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="0%" stopColor="#43c894" stopOpacity={0.25} />
                          <stop offset="95%" stopColor="#43c894" stopOpacity={0.01} />
                        </linearGradient>
                        <linearGradient id="vulnerabilityFill" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="0%" stopColor="#c5a96f" stopOpacity={0.2} />
                          <stop offset="95%" stopColor="#c5a96f" stopOpacity={0.01} />
                        </linearGradient>
                      </defs>
                      <CartesianGrid stroke="rgba(178,199,186,.10)" vertical={false} />
                      <XAxis dataKey="label" tick={{ fill: "#829188", fontSize: 10 }} axisLine={{ stroke: "rgba(178,199,186,.14)" }} tickLine={false} />
                      <YAxis allowDecimals={false} tick={{ fill: "#829188", fontSize: 10 }} axisLine={false} tickLine={false} />
                      <Tooltip contentStyle={CHART_TOOLTIP} labelStyle={{ color: "#b7c5bb" }} />
                      <Area type="monotone" dataKey="findings" name="Findings" stroke="#43c894" strokeWidth={2} fill="url(#findingFill)" activeDot={{ r: 4, strokeWidth: 0 }} isAnimationActive={!prefersReducedMotion} animationDuration={450} />
                      <Area type="monotone" dataKey="vulnerabilities" name="Vulnerabilities" stroke="#c5a96f" strokeWidth={2} fill="url(#vulnerabilityFill)" activeDot={{ r: 4, strokeWidth: 0 }} isAnimationActive={!prefersReducedMotion} animationDuration={450} />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <div className="flex h-[210px] flex-col items-center justify-center text-center">
                  <Activity className="mb-2 h-5 w-5 text-text-muted" />
                  <p className="text-xs font-medium text-text-secondary">No recent trend records</p>
                  <p className="mt-1 max-w-xs text-[10px] text-text-muted">The chart will populate from persisted finding and vulnerability timestamps.</p>
                </div>
              )}
              <div className="mt-3 flex flex-wrap items-center gap-4 border-t border-border-subtle pt-3 text-[10px] text-text-muted">
                <span className="inline-flex items-center gap-2"><i className="h-2 w-2 rounded-full bg-emerald-300" /> Findings</span>
                <span className="inline-flex items-center gap-2"><i className="h-2 w-2 rounded-full bg-amber-200" /> Vulnerabilities</span>
              </div>
            </div>

            <div
              className="aegis-stagger-enter rounded-xl border border-border-subtle bg-surface p-4 sm:p-5"
              style={{ animationDelay: getStaggerDelay(1) }}
            >
              <div className="mb-4 flex items-center justify-between gap-3 border-b border-border-subtle pb-3">
                <div>
                  <h2 className="text-sm font-semibold text-text-primary">Threat Detections by Severity</h2>
                  <p className="mt-1 text-[10px] text-text-muted">Current persisted detection distribution</p>
                </div>
                <Link to="/ml-analytics" aria-label="Open threat analytics" className="rounded-lg p-2 text-text-muted hover:bg-elevated hover:text-emerald-300">
                  <ArrowUpRight className="h-4 w-4" />
                </Link>
              </div>
              {detectionCount > 0 ? (
                <div className="grid min-h-[210px] grid-cols-1 items-center gap-4 sm:grid-cols-[minmax(160px,1fr)_minmax(160px,0.8fr)]">
                  <div className="relative mx-auto h-[200px] w-full max-w-[280px]">
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie data={severity.filter((item) => item.value > 0)} dataKey="value" nameKey="name" innerRadius="64%" outerRadius="88%" paddingAngle={3} stroke="none" isAnimationActive={!prefersReducedMotion} animationDuration={450}>
                          {severity.filter((item) => item.value > 0).map((item) => <Cell key={item.name} fill={item.fill} />)}
                        </Pie>
                        <Tooltip contentStyle={CHART_TOOLTIP} />
                      </PieChart>
                    </ResponsiveContainer>
                    <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                      <span className="font-display text-2xl font-semibold text-text-primary">{detectionCount.toLocaleString()}</span>
                      <span className="text-[10px] text-text-muted">detections</span>
                    </div>
                  </div>
                  <div className="space-y-3">
                    {severity.map((item) => (
                      <div key={item.name} className="flex items-center justify-between gap-3 text-xs">
                        <span className="flex items-center gap-2 text-text-secondary">
                          <i className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: item.fill }} />
                          {item.name}
                        </span>
                        <span className="font-medium tabular-nums text-text-primary">{item.value.toLocaleString()}</span>
                      </div>
                    ))}
                    <div className="border-t border-border-subtle pt-3 text-[10px] leading-relaxed text-text-muted">
                      {data.analytics?.data_status_notice || `${data.analytics?.open_detections_count ?? 0} open detections require review.`}
                    </div>
                  </div>
                </div>
              ) : (
                <div className="flex h-[210px] flex-col items-center justify-center text-center">
                  {data.analytics ? <CheckCircle2 className="mb-2 h-5 w-5 text-emerald-300" /> : <Radar className="mb-2 h-5 w-5 text-text-muted" />}
                  <p className="text-xs font-medium text-text-secondary">{data.analytics ? "No threat detections recorded" : "Detection analytics unavailable"}</p>
                  <p className="mt-1 max-w-xs text-[10px] text-text-muted">{data.analytics?.data_status_notice ?? "Connect to the workspace analytics endpoint to view severity distribution."}</p>
                </div>
              )}
            </div>
          </section>
        </>
      )}
    </div>
  );
}
