import {
  FileUp,
  GitBranch,
  Play,
  RefreshCw,
  Square,
  Terminal,
  X,
} from "lucide-react";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";

import {
  Button,
  DataTable,
  EmptyState,
  ErrorState,
  PageHeader,
  StatusBadge,
  SurfaceCard,
  type BadgeTone,
  type DataTableColumn,
} from "@/design-system/components";
import { fetchAssets, type Asset } from "@/lib/api/assets";
import {
  cancelScanJob,
  createScanJob,
  fetchScanDetail,
  fetchScannersStatus,
  fetchScans,
  registerRepositoryArtifact,
  uploadIngestionArtifact,
  type ArtifactSourceType,
  type ScanJob,
  type ScanJobDetail,
  type ScannerName,
  type ScannersStatusResponse,
  type ScanStatus,
} from "@/lib/api/ingestion";

import { useAuth } from "../auth/AuthContext";

const ALL_SCANNERS: { id: ScannerName; label: string; hint: string }[] = [
  { id: "semgrep", label: "Semgrep", hint: "Static code & config rules" },
  { id: "osv-scanner", label: "OSV-Scanner", hint: "Lockfile & SBOM CVEs" },
  { id: "trivy", label: "Trivy", hint: "FS, dependencies & misconfigs" },
];

function scanStatusTone(status: ScanStatus | string): BadgeTone {
  if (status === "completed" || status === "succeeded") return "healthy";
  if (status === "running" || status === "queued") return "info";
  if (status === "completed_with_errors" || status === "cancelled" || status === "skipped") {
    return "degraded";
  }
  return "unhealthy";
}

export function ScansPage() {
  const { activeWorkspace, activeRole } = useAuth();
  const canLaunch = activeRole === "owner" || activeRole === "admin" || activeRole === "analyst";

  const [scannersStatus, setScannersStatus] = useState<ScannersStatusResponse | null>(null);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [scans, setScans] = useState<ScanJob[]>([]);
  const [totalScans, setTotalScans] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [mode, setMode] = useState<"upload" | "repository">("upload");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [sourceType, setSourceType] = useState<ArtifactSourceType | "auto">("auto");
  const [repoUrl, setRepoUrl] = useState("");
  const [gitRef, setGitRef] = useState("");
  const [selectedAssetId, setSelectedAssetId] = useState("");
  const [selectedScanners, setSelectedScanners] = useState<ScannerName[]>([
    "semgrep",
    "osv-scanner",
    "trivy",
  ]);
  const [submitting, setSubmitting] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [selectedDetail, setSelectedDetail] = useState<ScanJobDetail | null>(null);

  const loadAll = useCallback(async () => {
    if (!activeWorkspace) return;
    setError(null);
    try {
      const [statusRes, scansRes, assetsRes] = await Promise.all([
        fetchScannersStatus(activeWorkspace.id),
        fetchScans(activeWorkspace.id, { page, page_size: 10 }),
        fetchAssets(activeWorkspace.id, { page: 1, page_size: 100 }),
      ]);
      setScannersStatus(statusRes);
      setScans(scansRes.items);
      setTotalScans(scansRes.total);
      setAssets(assetsRes.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load scan console.");
    } finally {
      setLoading(false);
    }
  }, [activeWorkspace, page]);

  useEffect(() => {
    setLoading(true);
    void loadAll();
  }, [loadAll]);

  // Poll automatically while any scan is queued or running
  useEffect(() => {
    if (!activeWorkspace) return;
    const hasActive = scans.some((s) => s.status === "queued" || s.status === "running");
    if (!hasActive) return;

    const timer = setInterval(() => {
      void loadAll();
      if (selectedDetail && (selectedDetail.status === "queued" || selectedDetail.status === "running")) {
        void fetchScanDetail(activeWorkspace.id, selectedDetail.id).then(setSelectedDetail).catch(() => {});
      }
    }, 3000);
    return () => clearInterval(timer);
  }, [activeWorkspace, loadAll, scans, selectedDetail]);

  if (!activeWorkspace) {
    return (
      <EmptyState
        title="No Active Workspace"
        description="Select or create a workspace to ingest artifacts and run security scans."
      />
    );
  }

  const toggleScanner = (name: ScannerName) => {
    setSelectedScanners((prev) =>
      prev.includes(name) ? prev.filter((s) => s !== name) : [...prev, name],
    );
  };

  const handleLaunchScan = async (e: FormEvent) => {
    e.preventDefault();
    setActionError(null);
    if (selectedScanners.length === 0) {
      setActionError("Select at least one scanner to execute.");
      return;
    }

    setSubmitting(true);
    try {
      let artifactId: string;
      if (mode === "upload") {
        if (!selectedFile) {
          setActionError("Choose a file, archive (.zip/.tar.gz), SBOM, or report JSON to upload.");
          setSubmitting(false);
          return;
        }
        const artifact = await uploadIngestionArtifact(activeWorkspace.id, {
          file: selectedFile,
          sourceType: sourceType === "auto" ? undefined : sourceType,
          assetId: selectedAssetId || undefined,
        });
        artifactId = artifact.id;
      } else {
        const artifact = await registerRepositoryArtifact(activeWorkspace.id, {
          repository_url: repoUrl.trim(),
          git_ref: gitRef.trim() || undefined,
          asset_id: selectedAssetId || null,
        });
        artifactId = artifact.id;
      }

      const detail = await createScanJob(activeWorkspace.id, {
        artifact_id: artifactId,
        asset_id: selectedAssetId || null,
        scanners: selectedScanners,
      });
      setSelectedFile(null);
      setRepoUrl("");
      setGitRef("");
      setSelectedDetail(detail);
      await loadAll();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to launch security scan.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleInspect = async (scanId: string) => {
    try {
      const detail = await fetchScanDetail(activeWorkspace.id, scanId);
      setSelectedDetail(detail);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to fetch scan details.");
    }
  };

  const handleCancel = async (scanId: string) => {
    try {
      const detail = await cancelScanJob(activeWorkspace.id, scanId);
      setSelectedDetail(detail);
      await loadAll();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Unable to cancel scan.");
    }
  };

  const columns: DataTableColumn<ScanJob>[] = [
    {
      key: "id",
      header: "Scan Job",
      render: (s) => (
        <div>
          <button
            type="button"
            onClick={() => void handleInspect(s.id)}
            className="font-mono text-xs font-medium text-accent-primary hover:underline"
          >
            {s.id.slice(0, 8)}
          </button>
          <div className="font-mono text-[10px] text-text-muted">{s.created_at}</div>
        </div>
      ),
    },
    {
      key: "scanners",
      header: "Scanners",
      render: (s) => (
        <div className="flex flex-wrap gap-1">
          {s.scanners_requested.map((sc) => (
            <StatusBadge key={sc} label={sc} tone="neutral" />
          ))}
        </div>
      ),
    },
    {
      key: "status",
      header: "Status",
      render: (s) => <StatusBadge label={s.status} tone={scanStatusTone(s.status)} withDot />,
    },
    {
      key: "findings",
      header: "Findings",
      className: "font-mono text-text-primary",
      render: (s) => (
        <Link
          to={`/findings?scan_job_id=${s.id}`}
          className="text-accent-primary hover:underline"
        >
          {s.total_findings}
        </Link>
      ),
    },
    {
      key: "duration",
      header: "Duration",
      className: "font-mono text-text-muted",
      render: (s) => (s.duration_ms !== null ? `${s.duration_ms} ms` : "—"),
    },
    {
      key: "actions",
      header: "Actions",
      className: "text-right",
      render: (s) => (
        <div className="inline-flex items-center gap-1.5">
          <Button size="sm" variant="secondary" onClick={() => void handleInspect(s.id)}>
            Inspect
          </Button>
          {canLaunch && (s.status === "queued" || s.status === "running") ? (
            <Button size="sm" variant="danger" onClick={() => void handleCancel(s.id)}>
              <Square className="h-3 w-3" />
              Cancel
            </Button>
          ) : null}
        </div>
      ),
    },
  ];

  const totalPages = Math.max(1, Math.ceil(totalScans / 10));

  return (
    <div>
      <PageHeader
        title="Security Scans & Ingestion"
        description={`Ingest source files, archives, CycloneDX/SPDX SBOMs, or authorized HTTPS repositories and execute Semgrep, OSV-Scanner, and Trivy in ${activeWorkspace.name}.`}
        breadcrumbs={[
          { label: "AegisGraph", to: "/" },
          { label: "Security Scans" },
        ]}
        badge={{ label: `Role: ${activeRole ?? "viewer"}`, tone: "info" }}
        actions={
          <Button variant="secondary" size="sm" onClick={() => void loadAll()}>
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </Button>
        }
      />

      <SurfaceCard
        title="Scanner Worker Readiness"
        subtitle={
          scannersStatus
            ? `Celery worker ${scannersStatus.worker_online ? "online" : "offline"} · source: ${scannersStatus.source}`
            : "Checking scanner binaries..."
        }
        className="mb-6"
      >
        <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
          <div className="rounded-md border border-border-subtle bg-elevated/60 p-3">
            <div className="text-[11px] uppercase tracking-wider text-text-muted">Celery Worker</div>
            <div className="mt-1.5">
              <StatusBadge
                label={scannersStatus?.worker_online ? "Online" : "Offline"}
                tone={scannersStatus?.worker_online ? "healthy" : "unhealthy"}
                withDot
              />
            </div>
          </div>
          {(scannersStatus?.scanners ?? []).map((sc) => (
            <div key={sc.name} className="rounded-md border border-border-subtle bg-elevated/60 p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-xs font-semibold text-text-primary">{sc.name}</span>
                <StatusBadge
                  label={sc.available ? "Ready" : "Missing"}
                  tone={sc.available ? "healthy" : "unhealthy"}
                  withDot
                />
              </div>
              <p className="mt-1.5 truncate font-mono text-[11px] text-text-muted">
                {sc.version || sc.error || "Not available"}
              </p>
            </div>
          ))}
        </div>
      </SurfaceCard>

      {actionError ? (
        <div className="mb-4">
          <ErrorState title="Scan Ingestion Error" message={actionError} />
        </div>
      ) : null}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <SurfaceCard
          title="Ingest & Launch Scan"
          subtitle={canLaunch ? "Dispatches asynchronous Celery assessment" : "Read-only for Viewer role"}
          className="lg:col-span-1"
        >
          <div className="mb-4 flex gap-2">
            <Button
              type="button"
              size="sm"
              variant={mode === "upload" ? "primary" : "secondary"}
              onClick={() => setMode("upload")}
              className="flex-1"
            >
              <FileUp className="h-3.5 w-3.5" />
              Upload Artifact
            </Button>
            <Button
              type="button"
              size="sm"
              variant={mode === "repository" ? "primary" : "secondary"}
              onClick={() => setMode("repository")}
              className="flex-1"
            >
              <GitBranch className="h-3.5 w-3.5" />
              HTTPS Repo
            </Button>
          </div>

          <form onSubmit={handleLaunchScan} className="space-y-4">
            {mode === "upload" ? (
              <>
                <div>
                  <label htmlFor="scan-file" className="mb-1 block text-xs font-medium text-text-secondary">
                    Artifact File (.py, .js, .zip, .tar.gz, CycloneDX/SPDX JSON, lockfile)
                  </label>
                  <input
                    key="scan-file-input"
                    id="scan-file"
                    type="file"
                    disabled={!canLaunch}
                    onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
                    className="w-full rounded-md border border-border-strong bg-elevated px-2.5 py-2 text-xs text-text-secondary file:mr-3 file:rounded file:border-0 file:bg-accent-primary/15 file:px-2.5 file:py-1 file:text-xs file:font-medium file:text-accent-primary"
                  />
                </div>
                <div>
                  <label htmlFor="scan-source-type" className="mb-1 block text-xs font-medium text-text-secondary">
                    Ingestion Type
                  </label>
                  <select
                    id="scan-source-type"
                    disabled={!canLaunch}
                    value={sourceType}
                    onChange={(e) => setSourceType(e.target.value as ArtifactSourceType | "auto")}
                    className="w-full rounded-md border border-border-strong bg-elevated px-2.5 py-2 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
                  >
                    <option value="auto">Auto-detect (File / Archive / SBOM)</option>
                    <option value="file_upload">Source / Lockfile</option>
                    <option value="archive_upload">Archive (.zip / .tar.gz)</option>
                    <option value="sbom_upload">SBOM (CycloneDX / SPDX JSON)</option>
                    <option value="scanner_report_upload">Pre-generated Scanner Report JSON</option>
                  </select>
                </div>
              </>
            ) : (
              <>
                <div>
                  <label htmlFor="repo-url" className="mb-1 block text-xs font-medium text-text-secondary">
                    Authorized HTTPS Repository URL
                  </label>
                  <input
                    key="repo-url-input"
                    id="repo-url"
                    type="url"
                    required
                    disabled={!canLaunch}
                    value={repoUrl}
                    onChange={(e) => setRepoUrl(e.target.value)}
                    placeholder="https://github.com/org/service.git"
                    className="w-full rounded-md border border-border-strong bg-elevated px-3 py-2 font-mono text-xs text-text-primary focus:border-accent-primary focus:outline-none"
                  />
                </div>
                <div>
                  <label htmlFor="repo-ref" className="mb-1 block text-xs font-medium text-text-secondary">
                    Branch / Tag <span className="text-text-muted">(optional)</span>
                  </label>
                  <input
                    id="repo-ref"
                    type="text"
                    disabled={!canLaunch}
                    value={gitRef}
                    onChange={(e) => setGitRef(e.target.value)}
                    placeholder="main"
                    className="w-full rounded-md border border-border-strong bg-elevated px-3 py-2 font-mono text-xs text-text-primary focus:border-accent-primary focus:outline-none"
                  />
                </div>
              </>
            )}

            <div>
              <label htmlFor="scan-asset" className="mb-1 block text-xs font-medium text-text-secondary">
                Associate Asset <span className="text-text-muted">(optional)</span>
              </label>
              <select
                id="scan-asset"
                disabled={!canLaunch}
                value={selectedAssetId}
                onChange={(e) => setSelectedAssetId(e.target.value)}
                className="w-full rounded-md border border-border-strong bg-elevated px-2.5 py-2 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
              >
                <option value="">Workspace-level (unlinked)</option>
                {assets.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name} ({a.asset_type})
                  </option>
                ))}
              </select>
            </div>

            <div>
              <span className="mb-1.5 block text-xs font-medium text-text-secondary">
                Scanners to Execute
              </span>
              <div className="space-y-2">
                {ALL_SCANNERS.map((sc) => (
                  <label
                    key={sc.id}
                    className="flex items-start gap-2.5 rounded-md border border-border-subtle bg-elevated/60 p-2.5 text-xs"
                  >
                    <input
                      type="checkbox"
                      disabled={!canLaunch}
                      checked={selectedScanners.includes(sc.id)}
                      onChange={() => toggleScanner(sc.id)}
                      className="mt-0.5 rounded border-border-strong bg-elevated accent-accent-primary"
                    />
                    <div>
                      <div className="font-medium text-text-primary">{sc.label}</div>
                      <div className="text-[11px] text-text-muted">{sc.hint}</div>
                    </div>
                  </label>
                ))}
              </div>
            </div>

            <Button type="submit" variant="primary" className="w-full" disabled={!canLaunch || submitting}>
              <Play className="h-3.5 w-3.5" />
              {submitting ? "Dispatching Scan..." : "Run Security Scan"}
            </Button>
          </form>
        </SurfaceCard>

        <SurfaceCard
          title="Scan History"
          subtitle={`${totalScans} scan job${totalScans === 1 ? "" : "s"} in ${activeWorkspace.name}`}
          className="lg:col-span-2"
        >
          <DataTable
            columns={columns}
            rows={scans}
            rowKey={(s) => s.id}
            isLoading={loading}
            error={error}
            onRetry={() => void loadAll()}
            emptyTitle="No Security Scans Yet"
            emptyDescription="Upload a source file, archive, SBOM, or register an HTTPS repository to launch Semgrep, OSV-Scanner, or Trivy."
          />

          {totalScans > 0 ? (
            <div className="mt-4 flex items-center justify-between text-xs text-text-secondary">
              <span>
                Page {page} of {totalPages}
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

      {selectedDetail ? (
        <section className="mt-6">
          <SurfaceCard
            title={`Scan Execution Telemetry · ${selectedDetail.id.slice(0, 8)}`}
            subtitle={`Status: ${selectedDetail.status} · Total Findings: ${selectedDetail.total_findings}`}
            action={
              <div className="flex items-center gap-2">
                <Link
                  to={`/findings?scan_job_id=${selectedDetail.id}`}
                  className="inline-flex h-7 items-center rounded-md border border-accent-primary/40 bg-accent-primary/15 px-2.5 text-xs font-medium text-accent-primary hover:bg-accent-primary/25"
                >
                  View Normalized Findings
                </Link>
                <Button size="sm" variant="ghost" onClick={() => setSelectedDetail(null)}>
                  <X className="h-3.5 w-3.5" />
                </Button>
              </div>
            }
          >
            {selectedDetail.error_message ? (
              <div className="mb-4">
                <ErrorState title="Scan Job Error" message={selectedDetail.error_message} />
              </div>
            ) : null}

            <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
              {selectedDetail.executions.map((ex) => (
                <div key={ex.id} className="rounded-md border border-border-subtle bg-elevated/70 p-4 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-1.5 font-mono font-semibold text-text-primary">
                      <Terminal className="h-3.5 w-3.5 text-accent-primary" />
                      {ex.scanner_name}
                    </span>
                    <StatusBadge label={ex.status} tone={scanStatusTone(ex.status)} withDot />
                  </div>
                  <div className="mt-2 space-y-1 font-mono text-[11px] text-text-secondary">
                    <div>Version: {ex.scanner_version || "—"}</div>
                    <div>Findings: {ex.findings_count} · Exit: {ex.exit_code ?? "—"}</div>
                    <div>Duration: {ex.duration_ms !== null ? `${ex.duration_ms} ms` : "—"}</div>
                  </div>
                  {ex.error_message ? (
                    <p className="mt-2 rounded border border-status-unhealthy/30 bg-status-unhealthy/10 p-2 text-[11px] text-status-unhealthy">
                      {ex.error_message}
                    </p>
                  ) : null}
                  {ex.stderr_excerpt ? (
                    <pre className="mt-2 max-h-24 overflow-auto rounded bg-canvas p-2 font-mono text-[10px] text-text-muted">
                      {ex.stderr_excerpt}
                    </pre>
                  ) : null}
                </div>
              ))}
            </div>
          </SurfaceCard>
        </section>
      ) : null}
    </div>
  );
}
