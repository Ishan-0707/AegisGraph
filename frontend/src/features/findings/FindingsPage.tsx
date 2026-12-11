import { Search, ShieldAlert } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";

import {
  Button,
  DataTable,
  EmptyState,
  MetricCard,
  PageHeader,
  StatusBadge,
  SurfaceCard,
  type DataTableColumn,
} from "@/design-system/components";
import {
  fetchFindings,
  type FindingSeverity,
  type ScannerName,
  type SecurityFinding,
  type SecurityFindingListResponse,
} from "@/lib/api/ingestion";

import { useAuth } from "../auth/AuthContext";

function severityTone(sev: FindingSeverity) {
  return sev === "info" ? "info" : sev;
}

export function FindingsPage() {
  const { activeWorkspace } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();

  const [data, setData] = useState<SecurityFindingListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [q, setQ] = useState("");
  const [scanner, setScanner] = useState<ScannerName | "">("");
  const [severity, setSeverity] = useState<FindingSeverity | "">("");
  const [page, setPage] = useState(1);

  const scanJobId = searchParams.get("scan_job_id") || "";

  const load = useCallback(async () => {
    if (!activeWorkspace) return;
    setLoading(true);
    setError(null);
    try {
      const res = await fetchFindings(activeWorkspace.id, {
        q: q.trim() || undefined,
        source_scanner: scanner,
        severity,
        scan_job_id: scanJobId || undefined,
        page,
        page_size: 15,
      });
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load normalized findings.");
    } finally {
      setLoading(false);
    }
  }, [activeWorkspace, page, q, scanJobId, scanner, severity]);

  useEffect(() => {
    void load();
  }, [load]);

  if (!activeWorkspace) {
    return (
      <EmptyState
        title="No Active Workspace"
        description="Select a workspace to inspect normalized security findings."
      />
    );
  }

  const columns: DataTableColumn<SecurityFinding>[] = [
    {
      key: "severity",
      header: "Severity",
      render: (f) => <StatusBadge label={f.severity} tone={severityTone(f.severity)} withDot />,
    },
    {
      key: "title",
      header: "Finding",
      render: (f) => (
        <div className="max-w-md">
          <Link
            to={`/findings/${f.id}`}
            className="font-medium text-text-primary hover:text-accent-primary hover:underline"
          >
            {f.title}
          </Link>
          <div className="font-mono text-[11px] text-text-muted">
            {f.rule_id || "—"}
          </div>
        </div>
      ),
    },
    {
      key: "scanner",
      header: "Scanner",
      render: (f) => <StatusBadge label={f.source_scanner} tone="neutral" />,
    },
    {
      key: "location",
      header: "Location / Package",
      className: "font-mono text-[11px]",
      render: (f) =>
        f.package_name
          ? `${f.package_name}@${f.package_version ?? "*"}`
          : f.file_path
            ? `${f.file_path}${f.line_start ? `:${f.line_start}` : ""}`
            : "—",
    },
    {
      key: "ids",
      header: "CVE / CWE",
      render: (f) => {
        const ids = [...f.cve_ids, ...f.cwe_ids].slice(0, 2);
        return ids.length > 0 ? (
          <div className="flex flex-wrap gap-1">
            {ids.map((id) => (
              <StatusBadge key={id} label={id} tone="info" />
            ))}
          </div>
        ) : (
          <span className="text-text-muted">—</span>
        );
      },
    },
  ];

  const summary = data?.summary;
  const totalPages = data ? Math.max(1, Math.ceil(data.total / data.page_size)) : 1;

  return (
    <div>
      <PageHeader
        title="Security Findings"
        description={`Normalized findings and provenance ingested from Semgrep, OSV-Scanner, and Trivy in ${activeWorkspace.name}. Threat-feed enrichment (NVD/KEV/EPSS) activates in Phase 4.`}
        breadcrumbs={[
          { label: "AegisGraph", to: "/" },
          { label: "Security Scans", to: "/scans" },
          { label: "Security Findings" },
        ]}
        badge={{ label: "Phase 3 · Normalized", tone: "info" }}
      />

      <section className="mb-6 grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          label="Total Findings"
          value={String(summary?.total ?? 0)}
          detail={`Scoped to ${activeWorkspace.name}`}
          icon={<ShieldAlert className="h-4 w-4" />}
        />
        <MetricCard
          label="Critical & High"
          value={String((summary?.by_severity?.critical ?? 0) + (summary?.by_severity?.high ?? 0))}
          statusLabel={`${summary?.by_severity?.critical ?? 0} critical`}
          statusTone={(summary?.by_severity?.critical ?? 0) > 0 ? "critical" : "neutral"}
          detail={`${summary?.by_severity?.high ?? 0} high · ${summary?.by_severity?.medium ?? 0} medium`}
        />
        <MetricCard
          label="Semgrep SAST"
          value={String(summary?.by_scanner?.semgrep ?? 0)}
          detail="Static analysis findings"
        />
        <MetricCard
          label="OSV & Trivy"
          value={String(
            (summary?.by_scanner?.["osv-scanner"] ?? 0) + (summary?.by_scanner?.trivy ?? 0),
          )}
          detail={`${summary?.by_scanner?.["osv-scanner"] ?? 0} OSV · ${summary?.by_scanner?.trivy ?? 0} Trivy`}
        />
      </section>

      <SurfaceCard
        title="Normalized Findings Inventory"
        subtitle={
          scanJobId
            ? `Filtered to Scan Job ${scanJobId.slice(0, 8)}`
            : `${data?.total ?? 0} matching findings`
        }
        action={
          scanJobId ? (
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                searchParams.delete("scan_job_id");
                setSearchParams(searchParams);
              }}
            >
              Clear Scan Filter
            </Button>
          ) : null
        }
      >
        <div className="mb-4 grid grid-cols-1 gap-3 md:grid-cols-4">
          <div className="relative md:col-span-2">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-text-muted" />
            <input
              type="search"
              aria-label="Search findings"
              value={q}
              onChange={(e) => {
                setQ(e.target.value);
                setPage(1);
              }}
              placeholder="Search title, rule, file path, or package..."
              className="w-full rounded-md border border-border-strong bg-elevated py-1.5 pl-8 pr-3 text-xs text-text-primary placeholder:text-text-muted focus:border-accent-primary focus:outline-none"
            />
          </div>

          <select
            aria-label="Filter by scanner"
            value={scanner}
            onChange={(e) => {
              setScanner(e.target.value as ScannerName | "");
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
            aria-label="Filter by severity"
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value as FindingSeverity | "");
              setPage(1);
            }}
            className="rounded-md border border-border-strong bg-elevated px-2.5 py-1.5 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
          >
            <option value="">All Severities</option>
            <option value="critical">CRITICAL</option>
            <option value="high">HIGH</option>
            <option value="medium">MEDIUM</option>
            <option value="low">LOW</option>
            <option value="info">INFO</option>
          </select>
        </div>

        <DataTable
          columns={columns}
          rows={data?.items ?? []}
          rowKey={(f) => f.id}
          isLoading={loading}
          error={error}
          onRetry={() => void load()}
          emptyTitle="No Normalized Findings"
          emptyDescription="Run a Semgrep, OSV-Scanner, or Trivy scan from Security Scans to ingest real findings."
        />

        {data && data.total > 0 ? (
          <div className="mt-4 flex items-center justify-between text-xs text-text-secondary">
            <span>
              Page {data.page} of {totalPages}
            </span>
            <div className="flex items-center gap-2">
              <Button
                size="sm"
                variant="secondary"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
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
    </div>
  );
}
