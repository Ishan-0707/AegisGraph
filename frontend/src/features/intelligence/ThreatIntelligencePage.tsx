import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  Bot,
  Link2,
  RefreshCw,
  Sparkles,
  Workflow,
} from "lucide-react";
import { Link, useNavigate } from "react-router-dom";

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
  type BadgeTone,
  type DataTableColumn,
} from "@/design-system/components";
import { useAuth } from "@/features/auth/AuthContext";
import {
  fetchCorrelations,
  fetchIntelOverview,
  runIntelCorrelation,
  updateCorrelationStatus,
  type CorrelationStatus,
  type ThreatCorrelationItem,
  type ThreatIntelOverviewResponse,
} from "@/lib/api/aiAnalyst";
import { ApiClientError } from "@/lib/api/client";

function severityTone(sev: string): BadgeTone {
  if (sev === "critical") return "critical";
  if (sev === "high") return "high";
  if (sev === "medium") return "medium";
  if (sev === "low") return "low";
  return "neutral";
}

function classTone(cls: string): BadgeTone {
  if (cls === "verified_intelligence") return "healthy";
  if (cls === "inferred_association") return "medium";
  return "info";
}

function classLabel(cls: string): string {
  if (cls === "verified_intelligence") return "Verified Intel";
  if (cls === "inferred_association") return "Inferred Link";
  return "Contextual Ref";
}

export function ThreatIntelligencePage() {
  const { activeWorkspace } = useAuth();
  const wsId = activeWorkspace?.id ?? "";
  const canManage = ["owner", "admin", "analyst"].includes(activeWorkspace?.my_role ?? "");
  const navigate = useNavigate();

  const [overview, setOverview] = useState<ThreatIntelOverviewResponse | null>(null);
  const [items, setItems] = useState<ThreatCorrelationItem[]>([]);
  const [total, setTotal] = useState(0);
  const [selected, setSelected] = useState<ThreatCorrelationItem | null>(null);

  const [severityFilter, setSeverityFilter] = useState("");
  const [clsFilter, setClsFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [searchQuery, setSearchQuery] = useState("");

  const [isLoading, setIsLoading] = useState(true);
  const [isBusy, setIsBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    if (!wsId) return;
    setIsLoading(true);
    setError(null);
    try {
      const [ovRes, listRes] = await Promise.all([
        fetchIntelOverview(wsId),
        fetchCorrelations(wsId, {
          severity: severityFilter || undefined,
          classification: clsFilter || undefined,
          status: statusFilter || undefined,
          search: searchQuery || undefined,
          page_size: 40,
        }),
      ]);
      setOverview(ovRes);
      setItems(listRes.items);
      setTotal(listRes.total);
      setSelected((prev) => {
        if (!prev) return listRes.items[0] ?? null;
        return listRes.items.find((x) => x.id === prev.id) ?? listRes.items[0] ?? null;
      });
    } catch (err) {
      setError(
        err instanceof ApiClientError ? err.message : "Failed to load threat correlations",
      );
    } finally {
      setIsLoading(false);
    }
  }, [wsId, severityFilter, clsFilter, statusFilter, searchQuery]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function handleCorrelate(refreshExternal: boolean) {
    if (!wsId) return;
    setIsBusy(true);
    setNotice(null);
    setError(null);
    try {
      const run = await runIntelCorrelation(wsId, {
        include_external_refresh: refreshExternal,
        run_async: false,
      });
      setNotice(
        `Correlation ${run.status}: +${run.correlations_created} created, ${run.correlations_updated} updated.`,
      );
      await loadAll();
    } catch (err) {
      setError(
        err instanceof ApiClientError ? err.message : "Failed to run intelligence correlation",
      );
    } finally {
      setIsBusy(false);
    }
  }

  async function handleStatusChange(corId: string, nextStatus: CorrelationStatus) {
    if (!wsId) return;
    setIsBusy(true);
    try {
      const updated = await updateCorrelationStatus(wsId, corId, { status: nextStatus });
      setSelected(updated);
      setItems((prev) => prev.map((x) => (x.id === corId ? updated : x)));
      setNotice(`Correlation status updated to '${nextStatus}'.`);
    } catch (err) {
      setError(
        err instanceof ApiClientError ? err.message : "Failed to update correlation status",
      );
    } finally {
      setIsBusy(false);
    }
  }

  const columns: DataTableColumn<ThreatCorrelationItem>[] = [
    {
      key: "title",
      header: "Correlated Signal",
      render: (row) => (
        <div className="space-y-1">
          <p className="font-semibold text-text-primary">{row.title}</p>
          <p className="font-mono text-[11px] text-text-muted">
            {row.correlation_type} · Confidence {(row.confidence * 100).toFixed(0)}%
          </p>
        </div>
      ),
    },
    {
      key: "classification",
      header: "Classification",
      render: (row) => (
        <StatusBadge
          label={classLabel(row.evidence_classification)}
          tone={classTone(row.evidence_classification)}
        />
      ),
    },
    {
      key: "severity",
      header: "Severity",
      render: (row) => <StatusBadge label={row.severity} tone={severityTone(row.severity)} />,
    },
    {
      key: "refs",
      header: "CVE / ATT&CK",
      render: (row) => (
        <div className="flex flex-wrap gap-1 font-mono text-[11px]">
          {row.cve_ids_json.slice(0, 2).map((c) => (
            <span key={c} className="rounded bg-elevated px-1.5 py-0.5 text-text-primary">
              {c}
            </span>
          ))}
          {row.mitre_technique_ids_json.slice(0, 2).map((t) => (
            <span
              key={t}
              className="rounded border border-accent-primary/30 bg-accent-primary/10 px-1.5 py-0.5 text-accent-primary"
            >
              {t}
            </span>
          ))}
        </div>
      ),
    },
    {
      key: "status",
      header: "Status",
      render: (row) => <StatusBadge label={row.status} tone="neutral" />,
    },
  ];

  if (!wsId) {
    return (
      <EmptyState
        title="No Workspace Selected"
        description="Select a workspace to inspect cross-signal threat intelligence correlations."
      />
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Intelligence Correlation"
        description="Cross-signal correlation linking NVD, CISA KEV, FIRST EPSS, and MITRE ATT&CK with workspace vulnerabilities, ML detections, and attack paths."
        breadcrumbs={[{ label: "AegisGraph" }, { label: "Threat Correlation" }]}
        badge={{ label: "Correlation Engine", tone: "info" }}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void handleCorrelate(false)}
              disabled={isBusy || !canManage}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${isBusy ? "animate-spin" : ""}`} />
              Correlate Cached Intel
            </Button>
            <Button
              variant="primary"
              size="sm"
              onClick={() => void handleCorrelate(true)}
              disabled={isBusy || !canManage}
            >
              <Sparkles className="h-3.5 w-3.5" />
              Refresh Feeds & Correlate
            </Button>
          </div>
        }
      />

      {notice && (
        <div className="rounded-lg border border-accent-primary/30 bg-accent-primary/5 px-4 py-2.5 text-xs text-text-primary">
          {notice}
        </div>
      )}
      {error && (
        <ErrorState
          title="Correlation Error"
          message={error}
          onRetry={() => void loadAll()}
        />
      )}

      {overview?.latest_sync_run && overview.latest_sync_run.stale_warnings.length > 0 && (
        <div className="flex items-start gap-3 rounded-xl border border-[#F59E0B]/40 bg-[#F59E0B]/10 p-3.5 text-xs text-text-primary">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          <div>
            <p className="font-semibold">Intelligence Freshness & Feed Notices</p>
            <ul className="mt-1 list-disc space-y-0.5 pl-4 text-text-secondary">
              {overview.latest_sync_run.stale_warnings.map((w, i) => (
                <li key={i}>{w}</li>
              ))}
            </ul>
          </div>
        </div>
      )}

      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricCard
          label="Active Correlations"
          value={String(overview?.active_correlations ?? 0)}
          statusLabel={`${overview?.total_correlations ?? 0} total`}
          statusTone={(overview?.critical_or_high_count ?? 0) > 0 ? "high" : "healthy"}
          accent="critical"
          detail={`${overview?.critical_or_high_count ?? 0} critical/high priority`}
          icon={<Workflow className="h-4 w-4" />}
        />
        <MetricCard
          label="Verified vs Inferred"
          value={`${overview?.verified_count ?? 0} / ${overview?.inferred_count ?? 0}`}
          statusLabel={`${overview?.contextual_count ?? 0} contextual`}
          statusTone="info"
          accent="primary"
          detail="Strictly separates confirmed facts from inferred links"
          icon={<Link2 className="h-4 w-4" />}
        />
        <MetricCard
          label="KEV Attack-Path Links"
          value={String(overview?.kev_correlated_count ?? 0)}
          statusLabel={`${overview?.unique_cves_count ?? 0} CVEs`}
          statusTone={(overview?.kev_correlated_count ?? 0) > 0 ? "critical" : "healthy"}
          accent="amber"
          detail="CISA KEV findings mapped onto active attack paths"
        />
        <MetricCard
          label="MITRE ATT&CK Coverage"
          value={String(overview?.unique_mitre_techniques_count ?? 0)}
          statusLabel={`${overview?.threat_context_catalog_count ?? 0} STIX refs`}
          statusTone="healthy"
          accent="healthy"
          detail="Techniques & STIX reference groups in catalog"
        />
      </section>

      {isLoading ? (
        <LoadingState label="Loading workspace threat correlations..." />
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-5">
          <SurfaceCard
            title={`Correlated Signals (${total})`}
            subtitle="Click any correlation row to inspect evidence provenance, confidence weighting, and defensive options."
            className="lg:col-span-3"
          >
            <div className="mb-4 grid grid-cols-1 gap-2 sm:grid-cols-4">
              <input
                type="search"
                placeholder="Search title..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="rounded-lg border border-border-subtle bg-elevated px-2.5 py-1.5 text-xs text-text-primary"
              />
              <select
                aria-label="Filter correlation severity"
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="rounded-lg border border-border-subtle bg-elevated px-2.5 py-1.5 text-xs text-text-primary"
              >
                <option value="">All severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
              <select
                aria-label="Filter evidence classification"
                value={clsFilter}
                onChange={(e) => setClsFilter(e.target.value)}
                className="rounded-lg border border-border-subtle bg-elevated px-2.5 py-1.5 text-xs text-text-primary"
              >
                <option value="">All classifications</option>
                <option value="verified_intelligence">Verified Intel</option>
                <option value="inferred_association">Inferred Link</option>
                <option value="contextual_intelligence">Contextual Ref</option>
              </select>
              <select
                aria-label="Filter status"
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="rounded-lg border border-border-subtle bg-elevated px-2.5 py-1.5 text-xs text-text-primary"
              >
                <option value="">All statuses</option>
                <option value="active">Active</option>
                <option value="acknowledged">Acknowledged</option>
                <option value="mitigated">Mitigated</option>
                <option value="dismissed">Dismissed</option>
              </select>
            </div>

            <DataTable<ThreatCorrelationItem>
              columns={columns}
              rows={items}
              rowKey={(r) => r.id}
              activeRowKey={selected?.id ?? null}
              onRowClick={(r) => setSelected(r)}
              emptyTitle="No Threat Correlations Found"
              emptyDescription="Click 'Correlate Cached Intel' to correlate workspace vulnerabilities, attack paths, and ML signals."
            />
          </SurfaceCard>

          <SurfaceCard
            title="Correlation Evidence Inspector"
            subtitle="Provenance, supporting signals, and cross-module navigation"
            className="lg:col-span-2"
            action={
              selected ? (
                <Button
                  variant="primary"
                  size="sm"
                  onClick={() =>
                    navigate(`/analyst?focus_type=correlation&focus_id=${selected.id}`)
                  }
                >
                  <Bot className="h-3.5 w-3.5" />
                  Investigate with AI
                </Button>
              ) : null
            }
          >
            {selected ? (
              <div className="space-y-4 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <StatusBadge
                    label={classLabel(selected.evidence_classification)}
                    tone={classTone(selected.evidence_classification)}
                  />
                  <StatusBadge
                    label={`Confidence ${(selected.confidence * 100).toFixed(0)}%`}
                    tone="info"
                  />
                  <StatusBadge label={selected.status} tone="neutral" />
                </div>

                <p className="text-sm font-semibold text-text-primary">{selected.title}</p>
                <p className="leading-relaxed text-text-secondary">{selected.summary}</p>

                <div className="flex flex-wrap gap-2">
                  {selected.asset_id && (
                    <Link
                      to={`/assets/${selected.asset_id}`}
                      className="rounded-lg border border-border-subtle bg-elevated px-2.5 py-1 font-medium text-text-primary hover:border-accent-primary"
                    >
                      Inspect Asset →
                    </Link>
                  )}
                  {selected.vulnerability_id && (
                    <Link
                      to={`/vulnerabilities/${selected.vulnerability_id}`}
                      className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 font-medium text-amber-300 hover:border-amber-400"
                    >
                      Inspect Vulnerability →
                    </Link>
                  )}
                  {selected.attack_path_id && (
                    <Link
                      to={`/attack-paths/${selected.attack_path_id}`}
                      className="rounded-lg border border-accent-primary/30 bg-accent-primary/10 px-2.5 py-1 font-medium text-accent-primary"
                    >
                      Inspect Attack Path →
                    </Link>
                  )}
                  {selected.detection_id && (
                    <Link
                      to={`/ml-analytics/${selected.detection_id}`}
                      className="rounded-lg border border-border-subtle bg-elevated px-2.5 py-1 font-medium text-text-primary hover:border-accent-primary"
                    >
                      Inspect ML Detection →
                    </Link>
                  )}
                </div>

                {selected.threat_actors_json.length > 0 && (
                  <div className="rounded-lg border border-border-subtle bg-elevated/60 p-3">
                    <p className="font-semibold text-text-primary">
                      MITRE STIX Reference Context (Non-Attribution)
                    </p>
                    <ul className="mt-1.5 space-y-1 text-text-secondary">
                      {selected.threat_actors_json.map((a, i) => (
                        <li key={i}>
                          <strong>{String(a.name)}</strong> ({String(a.external_id)}) —{" "}
                          {String(a.attribution_disclaimer ?? "Contextual reference only")}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                <div className="rounded-lg border border-border-subtle bg-elevated/60 p-3">
                  <p className="font-semibold text-text-primary">Evidence References & Provenance</p>
                  <pre className="mt-1.5 overflow-x-auto font-mono text-[11px] text-text-secondary">
                    {JSON.stringify(
                      {
                        evidence_refs: selected.evidence_refs_json,
                        provenance: selected.provenance_json,
                        freshness: selected.source_freshness_at,
                      },
                      null,
                      2,
                    )}
                  </pre>
                </div>

                {canManage && (
                  <div className="flex flex-wrap gap-2 border-t border-border-subtle pt-3">
                    {(["acknowledged", "mitigated", "dismissed"] as CorrelationStatus[]).map(
                      (st) => (
                        <Button
                          key={st}
                          variant="secondary"
                          size="sm"
                          disabled={isBusy || selected.status === st}
                          onClick={() => void handleStatusChange(selected.id, st)}
                        >
                          Mark {st}
                        </Button>
                      ),
                    )}
                  </div>
                )}
              </div>
            ) : (
              <EmptyState
                title="Select a Correlation"
                description="Choose a correlated signal from the table to inspect evidence provenance."
              />
            )}
          </SurfaceCard>
        </div>
      )}
    </div>
  );
}
