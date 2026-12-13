import {
  AlertTriangle,
  CheckCircle2,
  Bug,
  Flame,
  Layers,
  RefreshCw,
  Sparkles,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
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
  type BadgeTone,
  type DataTableColumn,
} from "@/design-system/components";
import { fetchAssets, type Asset } from "@/lib/api/assets";
import {
  fetchVulnerabilities,
  fetchVulnerabilitySummary,
  syncDedupFindings,
  triggerIntelSync,
  type EnrichmentStatus,
  type PriorityLevel,
  type TriageStatus,
  type VulnerabilityFinding,
  type VulnerabilitySummary,
  type VulnSortField,
} from "@/lib/api/vulnIntel";

import { useAuth } from "../auth/AuthContext";

function priorityTone(level: PriorityLevel): BadgeTone {
  if (level === "critical" || level === "high" || level === "medium" || level === "low") {
    return level;
  }
  return "neutral";
}

function enrichmentTone(status: EnrichmentStatus): BadgeTone {
  if (status === "enriched") return "healthy";
  if (status === "partial") return "degraded";
  if (status === "unavailable") return "unhealthy";
  if (status === "pending") return "info";
  return "neutral";
}

function triageTone(status: TriageStatus): BadgeTone {
  if (status === "resolved") return "healthy";
  if (status === "in_progress" || status === "acknowledged") return "info";
  if (status === "accepted_risk") return "degraded";
  if (status === "false_positive") return "neutral";
  return "high";
}

const PRIORITY_CHART_COLORS: Record<string, string> = {
  critical: "#e16f67",
  high: "#d89c61",
  medium: "#d3b36e",
  low: "#70b998",
  unrated: "#829188",
};

export function VulnerabilitiesPage() {
  const { activeWorkspace, activeRole } = useAuth();
  const [searchParams] = useSearchParams();
  const canOperate = activeRole === "owner" || activeRole === "admin" || activeRole === "analyst";

  const [summary, setSummary] = useState<VulnerabilitySummary | null>(null);
  const [items, setItems] = useState<VulnerabilityFinding[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);

  const [search, setSearch] = useState(searchParams.get("search") ?? "");
  const [priorityFilter, setPriorityFilter] = useState<PriorityLevel | "">("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [triageFilter, setTriageFilter] = useState<TriageStatus | "">("");
  const [scannerFilter, setScannerFilter] = useState("");
  const [assetFilter, setAssetFilter] = useState("");
  const [kevOnly, setKevOnly] = useState(false);
  const [minEpss, setMinEpss] = useState("");
  const [sortBy, setSortBy] = useState<VulnSortField>("priority_score");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [actionErr, setActionErr] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    if (!activeWorkspace) return;
    setLoading(true);
    setError(null);
    try {
      const [sumRes, listRes, assetsRes] = await Promise.all([
        fetchVulnerabilitySummary(activeWorkspace.id),
        fetchVulnerabilities(activeWorkspace.id, {
          search: search.trim() || undefined,
          priority_level: priorityFilter || undefined,
          severity: severityFilter || undefined,
          triage_status: triageFilter || undefined,
          source_scanner: scannerFilter || undefined,
          asset_id: assetFilter || undefined,
          is_kev: kevOnly ? true : undefined,
          min_epss: minEpss ? Number(minEpss) : undefined,
          sort_by: sortBy,
          sort_dir: sortDir,
          page,
          page_size: 15,
        }),
        fetchAssets(activeWorkspace.id, { page: 1, page_size: 100 }),
      ]);
      setSummary(sumRes);
      setItems(listRes.items);
      setTotal(listRes.total);
      setAssets(assetsRes.items);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Unable to load vulnerability intelligence.",
      );
    } finally {
      setLoading(false);
    }
  }, [
    activeWorkspace,
    assetFilter,
    kevOnly,
    minEpss,
    page,
    priorityFilter,
    scannerFilter,
    search,
    severityFilter,
    sortBy,
    sortDir,
    triageFilter,
  ]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  async function handleDedupSync() {
    if (!activeWorkspace) return;
    setSyncing(true);
    setActionErr(null);
    setActionMsg(null);
    try {
      const res = await syncDedupFindings(activeWorkspace.id);
      setActionMsg(
        `Synchronized ${res.canonical_total} canonical vulnerabilities (${res.newly_created} newly grouped).`,
      );
      await loadData();
    } catch (err) {
      setActionErr(err instanceof Error ? err.message : "Failed to synchronize scan findings.");
    } finally {
      setSyncing(false);
    }
  }

  async function handleIntelSync(forceRefresh = false) {
    if (!activeWorkspace) return;
    setSyncing(true);
    setActionErr(null);
    setActionMsg(null);
    try {
      const run = await triggerIntelSync(activeWorkspace.id, {
        provider: "all",
        force_refresh: forceRefresh,
        execute_async: false,
      });
      if (run.status === "partial") {
        setActionErr(
          "Threat intelligence sync completed with partial provider outages. Cached records were preserved.",
        );
      } else if (run.status === "failed") {
        setActionErr(run.error_message || "All external threat-intelligence providers failed.");
      } else {
        setActionMsg(
          `Threat intelligence sync (${run.status}) updated ${run.records_updated} provider record(s).`,
        );
      }
      await loadData();
    } catch (err) {
      setActionErr(err instanceof Error ? err.message : "Threat intelligence sync failed.");
    } finally {
      setSyncing(false);
    }
  }

  if (!activeWorkspace) {
    return (
      <EmptyState
        title="No Active Workspace"
        description="Select a workspace to inspect vulnerability intelligence."
      />
    );
  }

  const enrichedCount =
    (summary?.by_enrichment_status.enriched ?? 0) + (summary?.by_enrichment_status.partial ?? 0);
  const coveragePct =
    summary && summary.total_vulnerabilities > 0
      ? Math.round((enrichedCount / summary.total_vulnerabilities) * 100)
      : 0;
  const critHighCount =
    (summary?.by_priority.critical ?? 0) + (summary?.by_priority.high ?? 0);

  const priorityChartData = summary
    ? (["critical", "high", "medium", "low", "unrated"] as const).map((lvl) => ({
        level: lvl.toUpperCase(),
        key: lvl,
        count: summary.by_priority[lvl] ?? 0,
      }))
    : [];

  const epssChartData = summary
    ? [
        { bucket: "EPSS >= 70%", count: summary.epss_distribution.high_ge_0_7 ?? 0 },
        { bucket: "30% - 70%", count: summary.epss_distribution.medium_0_3_to_0_7 ?? 0 },
        { bucket: "< 30%", count: summary.epss_distribution.low_lt_0_3 ?? 0 },
        { bucket: "No EPSS", count: summary.epss_distribution.unavailable ?? 0 },
      ]
    : [];

  const latestSync = summary?.latest_sync_run;
  const providerEntries = latestSync ? Object.entries(latestSync.provider_statuses || {}) : [];
  const hasProviderOutage = providerEntries.some(
    ([, info]) => info.status === "unavailable" || info.status === "baseline_fallback",
  );

  const columns: DataTableColumn<VulnerabilityFinding>[] = [
    {
      key: "priority",
      header: "Priority",
      render: (v) => (
        <div className="flex items-center gap-2">
          <StatusBadge label={v.priority_level} tone={priorityTone(v.priority_level)} />
          <span className="font-mono text-xs font-semibold text-text-primary">
            {v.priority_score.toFixed(1)}
          </span>
        </div>
      ),
    },
    {
      key: "title",
      header: "Vulnerability & Asset",
      render: (v) => (
        <div className="min-w-[220px] max-w-md">
          <Link
            to={`/vulnerabilities/${v.id}`}
            className="line-clamp-1 font-medium text-accent-primary hover:underline"
          >
            {v.title}
          </Link>
          <div className="mt-0.5 flex flex-wrap items-center gap-2 font-mono text-[11px] text-text-muted">
            {v.primary_cve_id ? (
              <span className="text-text-secondary">{v.primary_cve_id}</span>
            ) : (
              <span>{v.rule_id || v.primary_scanner}</span>
            )}
            {v.package_name ? (
              <span>
                · {v.package_name}
                {v.package_version ? `@${v.package_version}` : ""}
              </span>
            ) : null}
            {v.asset_name ? <span>· Asset: {v.asset_name}</span> : null}
            <span>· {v.observation_count} obs</span>
          </div>
        </div>
      ),
    },
    {
      key: "intel",
      header: "NVD / EPSS / KEV",
      render: (v) => (
        <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
          <StatusBadge
            label={v.cvss_score !== null ? `CVSS ${v.cvss_score.toFixed(1)}` : `Raw ${v.scanner_severity}`}
            tone={v.cvss_score !== null ? "info" : "neutral"}
          />
          {v.epss_probability !== null ? (
            <StatusBadge
              label={`EPSS ${(v.epss_probability * 100).toFixed(1)}%`}
              tone={v.epss_probability >= 0.5 ? "high" : "neutral"}
            />
          ) : null}
          {v.is_kev ? <StatusBadge label="CISA KEV" tone="critical" withDot /> : null}
        </div>
      ),
    },
    {
      key: "enrichment",
      header: "Intel Status",
      render: (v) => (
        <StatusBadge label={v.enrichment_status} tone={enrichmentTone(v.enrichment_status)} />
      ),
    },
    {
      key: "triage",
      header: "Triage",
      render: (v) => (
        <div>
          <StatusBadge
            label={v.triage_status.replace("_", " ")}
            tone={triageTone(v.triage_status)}
          />
          {v.assigned_to_email ? (
            <div className="mt-0.5 truncate font-mono text-[10px] text-text-muted">
              {v.assigned_to_email}
            </div>
          ) : null}
        </div>
      ),
    },
  ];

  const totalPages = Math.max(1, Math.ceil(total / 15));

  return (
    <div>
      <PageHeader
        title="Vulnerability & Threat Intelligence"
        description={`Deduplicated workspace vulnerabilities enriched with NVD CVSS, CISA KEV, FIRST EPSS, and MITRE ATT&CK in ${activeWorkspace.name}.`}
        breadcrumbs={[
          { label: "AegisGraph", to: "/" },
          { label: "Vulnerability Intel" },
        ]}
        badge={{ label: `${total} canonical findings`, tone: "info" }}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {canOperate ? (
              <>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={syncing}
                  onClick={() => void handleDedupSync()}
                >
                  <Layers className="h-3.5 w-3.5" />
                  Sync Scan Findings
                </Button>
                <Button
                  size="sm"
                  variant="primary"
                  disabled={syncing}
                  onClick={() => void handleIntelSync(false)}
                >
                  <Sparkles className="h-3.5 w-3.5" />
                  {syncing ? "Syncing..." : "Enrich Threat Intel"}
                </Button>
              </>
            ) : null}
            <Button size="sm" variant="ghost" onClick={() => void loadData()} disabled={loading}>
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              Refresh
            </Button>
          </div>
        }
      />

      {actionMsg ? (
        <div className="mb-4 flex items-center gap-2 rounded-md border border-status-healthy/40 bg-status-healthy/10 px-3 py-2 text-xs text-status-healthy">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{actionMsg}</span>
        </div>
      ) : null}

      {actionErr || hasProviderOutage ? (
        <div className="mb-4 flex items-center gap-2 rounded-md border border-status-degraded/40 bg-status-degraded/10 px-3 py-2 text-xs text-status-degraded">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>
            {actionErr ||
              "One or more external threat-intelligence feeds experienced degraded availability during the last sync. Scanner evidence and cached intelligence remain intact."}
          </span>
        </div>
      ) : null}

      {error ? (
        <ErrorState
          title="Vulnerability Intelligence Unavailable"
          message={error}
          onRetry={() => void loadData()}
        />
      ) : loading && !summary ? (
        <LoadingState label="Loading workspace vulnerability intelligence..." />
      ) : (
        <>
          <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <MetricCard
              label="Canonical Vulnerabilities"
              value={String(summary?.total_vulnerabilities ?? 0)}
              statusLabel={`${critHighCount} Crit/High`}
              statusTone={critHighCount > 0 ? "high" : "healthy"}
              detail="Deduplicated per (workspace, fingerprint)"
              icon={<Bug className="h-4 w-4" />}
            />
            <MetricCard
              label="CISA KEV Exposure"
              value={String(summary?.kev_count ?? 0)}
              statusLabel={(summary?.kev_count ?? 0) > 0 ? "KEV Listed" : "Zero KEV"}
              statusTone={(summary?.kev_count ?? 0) > 0 ? "critical" : "healthy"}
              detail="Active wild exploitation signal (not proven local exploit)"
              icon={<Flame className="h-4 w-4" />}
            />
            <MetricCard
              label="Intel Enrichment Coverage"
              value={`${coveragePct}%`}
              statusLabel={
                latestSync ? `Last sync: ${latestSync.status}` : "Not yet synced"
              }
              statusTone={
                latestSync?.status === "completed"
                  ? "healthy"
                  : latestSync?.status === "partial"
                    ? "degraded"
                    : "neutral"
              }
              detail={`${enrichedCount} of ${summary?.total_vulnerabilities ?? 0} enriched`}
              icon={<Sparkles className="h-4 w-4" />}
            />
            <MetricCard
              label="Outstanding Triage"
              value={String(summary?.outstanding_triage_count ?? 0)}
              statusLabel={`New: ${summary?.by_triage_status.new ?? 0}`}
              statusTone={
                (summary?.outstanding_triage_count ?? 0) > 0 ? "medium" : "healthy"
              }
              detail={`Resolved/Accepted/FP: ${
                (summary?.total_vulnerabilities ?? 0) -
                (summary?.outstanding_triage_count ?? 0)
              }`}
              icon={<Layers className="h-4 w-4" />}
            />
          </section>

          <section className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-3">
            <SurfaceCard
              title="Derived Priority Distribution"
              subtitle="Composite score tiers (distinct from raw CVSS)"
            >
              <div className="h-52 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={priorityChartData}>
                    <CartesianGrid stroke={CHART_THEME.gridStroke} strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="level" tick={CHART_THEME.axisTick} axisLine={{ stroke: CHART_THEME.gridStroke }} tickLine={false} />
                    <YAxis allowDecimals={false} tick={CHART_THEME.axisTick} axisLine={{ stroke: CHART_THEME.gridStroke }} tickLine={false} />
                    <Tooltip
                      cursor={{ fill: "rgba(34, 211, 238, 0.08)" }}
                      contentStyle={CHART_THEME.tooltipContentStyle}
                      labelStyle={CHART_THEME.tooltipLabelStyle}
                      itemStyle={CHART_THEME.tooltipItemStyle}
                    />
                    <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                      {priorityChartData.map((entry) => (
                        <Cell
                          key={entry.key}
                          fill={PRIORITY_CHART_COLORS[entry.key] || "#70b998"}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </SurfaceCard>

            <SurfaceCard
              title="FIRST EPSS Risk Distribution"
              subtitle="30-day exploitation probability buckets"
            >
              <div className="h-52 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={epssChartData}>
                    <CartesianGrid stroke={CHART_THEME.gridStroke} strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="bucket" tick={{ ...CHART_THEME.axisTick, fontSize: 10 }} axisLine={{ stroke: CHART_THEME.gridStroke }} tickLine={false} />
                    <YAxis allowDecimals={false} tick={CHART_THEME.axisTick} axisLine={{ stroke: CHART_THEME.gridStroke }} tickLine={false} />
                    <Tooltip
                      cursor={{ fill: "rgba(34, 211, 238, 0.08)" }}
                      contentStyle={CHART_THEME.tooltipContentStyle}
                      labelStyle={CHART_THEME.tooltipLabelStyle}
                      itemStyle={CHART_THEME.tooltipItemStyle}
                    />
                    <Bar dataKey="count" fill="#43c894" radius={[6, 6, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </SurfaceCard>

            <SurfaceCard
              title="Threat Intelligence Providers"
              subtitle="Latest sync provenance across NVD, KEV, EPSS & ATT&CK"
            >
              {providerEntries.length > 0 ? (
                <div className="space-y-2.5 text-xs">
                  {providerEntries.map(([provider, info]) => (
                    <div
                      key={provider}
                      className="flex items-center justify-between rounded-md border border-border-subtle bg-elevated/60 px-3 py-2"
                    >
                      <div>
                        <div className="font-mono font-semibold uppercase text-text-primary">
                          {provider}
                        </div>
                        {info.error ? (
                          <div className="mt-0.5 text-[11px] text-status-degraded">{info.error}</div>
                        ) : (
                          <div className="mt-0.5 font-mono text-[11px] text-text-muted">
                            {info.cached ? "Served from cache" : `Updated: ${info.fetched ?? info.entries ?? 0}`}
                          </div>
                        )}
                      </div>
                      <StatusBadge
                        label={info.status || "ok"}
                        tone={
                          info.status === "ok"
                            ? "healthy"
                            : info.status === "baseline_fallback"
                              ? "degraded"
                              : "unhealthy"
                        }
                      />
                    </div>
                  ))}
                </div>
              ) : (
                <EmptyState
                  title="No External Intel Sync Yet"
                  description="Trigger 'Enrich Threat Intel' to populate NVD CVSS, CISA KEV, and FIRST EPSS catalogs for this workspace."
                />
              )}
            </SurfaceCard>
          </section>

          <SurfaceCard
            title="Vulnerability Explorer"
            subtitle="Multi-facet filtering, sorting, and provenance-backed prioritization"
            className="mt-6"
          >
            <div className="mb-4 grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-6">
              <input
                type="search"
                aria-label="Search vulnerabilities"
                placeholder="Search title, CVE, package, path..."
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setPage(1);
                }}
                className="rounded-md border border-border-strong bg-elevated px-3 py-1.5 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
              />
              <select
                aria-label="Priority Filter"
                value={priorityFilter}
                onChange={(e) => {
                  setPriorityFilter(e.target.value as PriorityLevel | "");
                  setPage(1);
                }}
                className="rounded-md border border-border-strong bg-elevated px-2.5 py-1.5 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
              >
                <option value="">All Priorities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="unrated">Unrated</option>
              </select>
              <select
                aria-label="Severity Filter"
                value={severityFilter}
                onChange={(e) => {
                  setSeverityFilter(e.target.value);
                  setPage(1);
                }}
                className="rounded-md border border-border-strong bg-elevated px-2.5 py-1.5 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
              >
                <option value="">All Scanner Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
              <select
                aria-label="Triage Status Filter"
                value={triageFilter}
                onChange={(e) => {
                  setTriageFilter(e.target.value as TriageStatus | "");
                  setPage(1);
                }}
                className="rounded-md border border-border-strong bg-elevated px-2.5 py-1.5 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
              >
                <option value="">All Triage States</option>
                <option value="new">New</option>
                <option value="acknowledged">Acknowledged</option>
                <option value="in_progress">In Progress</option>
                <option value="resolved">Resolved</option>
                <option value="accepted_risk">Accepted Risk</option>
                <option value="false_positive">False Positive</option>
              </select>
              <select
                aria-label="Scanner Filter"
                value={scannerFilter}
                onChange={(e) => {
                  setScannerFilter(e.target.value);
                  setPage(1);
                }}
                className="rounded-md border border-border-strong bg-elevated px-2.5 py-1.5 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
              >
                <option value="">All Scanners</option>
                <option value="semgrep">Semgrep</option>
                <option value="osv-scanner">OSV-Scanner</option>
                <option value="trivy">Trivy</option>
              </select>
              <select
                aria-label="Asset Filter"
                value={assetFilter}
                onChange={(e) => {
                  setAssetFilter(e.target.value);
                  setPage(1);
                }}
                className="rounded-md border border-border-strong bg-elevated px-2.5 py-1.5 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
              >
                <option value="">All Assets</option>
                {assets.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name}
                  </option>
                ))}
              </select>
            </div>

            <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-3 text-xs text-text-secondary">
                <label className="inline-flex cursor-pointer items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={kevOnly}
                    onChange={(e) => {
                      setKevOnly(e.target.checked);
                      setPage(1);
                    }}
                    className="accent-accent-primary"
                  />
                  CISA KEV Only
                </label>
                <select
                  aria-label="Minimum EPSS"
                  value={minEpss}
                  onChange={(e) => {
                    setMinEpss(e.target.value);
                    setPage(1);
                  }}
                  className="rounded-md border border-border-strong bg-elevated px-2 py-1 text-xs text-text-primary"
                >
                  <option value="">Any EPSS</option>
                  <option value="0.5">EPSS &ge; 50%</option>
                  <option value="0.1">EPSS &ge; 10%</option>
                  <option value="0.01">EPSS &ge; 1%</option>
                </select>
              </div>
              <div className="flex items-center gap-2 text-xs">
                <select
                  aria-label="Sort Vulnerabilities"
                  value={sortBy}
                  onChange={(e) => setSortBy(e.target.value as VulnSortField)}
                  className="rounded-md border border-border-strong bg-elevated px-2.5 py-1 text-xs text-text-primary"
                >
                  <option value="priority_score">Sort: Derived Priority</option>
                  <option value="cvss_score">Sort: NVD CVSS</option>
                  <option value="epss_probability">Sort: FIRST EPSS</option>
                  <option value="last_seen_at">Sort: Last Seen</option>
                </select>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => setSortDir((d) => (d === "desc" ? "asc" : "desc"))}
                >
                  {sortDir.toUpperCase()}
                </Button>
              </div>
            </div>

            {!loading && items.length === 0 ? (
              <EmptyState
                title="No Canonical Vulnerabilities Found"
                description="Run a security scan or click 'Sync Scan Findings' to group raw findings into enriched vulnerabilities."
                action={
                  canOperate ? (
                    <Button size="sm" variant="primary" onClick={() => void handleDedupSync()}>
                      Sync Scan Findings
                    </Button>
                  ) : undefined
                }
              />
            ) : (
              <DataTable
                columns={columns}
                rows={items}
                rowKey={(v) => v.id}
                isLoading={loading}
                error={null}
                emptyTitle="No Canonical Vulnerabilities Found"
                emptyDescription="Run a security scan or click 'Sync Scan Findings' to group raw findings into enriched vulnerabilities."
              />
            )}

            {total > 15 ? (
              <div className="mt-4 flex items-center justify-between text-xs text-text-muted">
                <span>
                  Page {page} of {totalPages} · {total} canonical findings
                </span>
                <div className="flex gap-2">
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={page <= 1}
                    onClick={() => setPage((p) => p - 1)}
                  >
                    Previous
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={page >= totalPages}
                    onClick={() => setPage((p) => p + 1)}
                  >
                    Next
                  </Button>
                </div>
              </div>
            ) : null}
          </SurfaceCard>
        </>
      )}
    </div>
  );
}
