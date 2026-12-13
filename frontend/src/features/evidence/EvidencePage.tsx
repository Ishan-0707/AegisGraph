import { useCallback, useEffect, useState } from "react";
import { CheckCircle2, Download, FileLock2, RefreshCw, ShieldCheck, Upload } from "lucide-react";

import {
  Button,
  DataTable,
  EmptyState,
  ErrorState,
  LoadingState,
  PageHeader,
  StatusBadge,
  SurfaceCard,
  type DataTableColumn,
} from "@/design-system/components";
import { useAuth } from "@/features/auth/AuthContext";
import { ApiClientError } from "@/lib/api/client";
import {
  downloadEvidenceArtifact,
  fetchEvidenceDetail,
  fetchEvidenceList,
  uploadEvidenceFile,
  verifyEvidenceIntegrity,
  type EvidenceDetailItem,
  type EvidenceRecordItem,
} from "@/lib/api/evidence";

function triggerBrowserSave(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function EvidencePage() {
  const { activeWorkspace } = useAuth();
  const wsId = activeWorkspace?.id ?? "";
  const canManage = ["owner", "admin", "analyst"].includes(activeWorkspace?.my_role ?? "");

  const [items, setItems] = useState<EvidenceRecordItem[]>([]);
  const [selected, setSelected] = useState<EvidenceDetailItem | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [verifyBanner, setVerifyBanner] = useState<string | null>(null);

  const [title, setTitle] = useState("");
  const [evidenceType, setEvidenceType] = useState("config_snapshot");
  const [file, setFile] = useState<File | null>(null);

  const loadList = useCallback(async () => {
    if (!wsId) return;
    setLoading(true);
    setError(null);
    try {
      const res = await fetchEvidenceList(wsId, { limit: 40 });
      setItems(res.items);
      if (res.items.length > 0) {
        const targetId = selected?.id ?? res.items[0].id;
        const det = await fetchEvidenceDetail(wsId, targetId);
        setSelected(det);
      } else {
        setSelected(null);
      }
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load evidence records.");
    } finally {
      setLoading(false);
    }
  }, [wsId]);

  useEffect(() => {
    void loadList();
  }, [loadList]);

  const selectRow = async (id: string) => {
    if (!wsId) return;
    setVerifyBanner(null);
    try {
      const det = await fetchEvidenceDetail(wsId, id);
      setSelected(det);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to inspect evidence.");
    }
  };

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!wsId || !canManage || !file || title.trim().length < 3) return;
    setBusy(true);
    setError(null);
    try {
      const fd = new FormData();
      fd.append("title", title.trim());
      fd.append("evidence_type", evidenceType);
      fd.append("classification", "supporting_artifact");
      fd.append("file", file);
      const created = await uploadEvidenceFile(wsId, fd);
      setTitle("");
      setFile(null);
      const det = await fetchEvidenceDetail(wsId, created.id);
      setItems((prev) => [created, ...prev]);
      setSelected(det);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Evidence upload rejected.");
    } finally {
      setBusy(false);
    }
  };

  const handleVerify = async (id: string) => {
    if (!wsId) return;
    setBusy(true);
    setError(null);
    try {
      const res = await verifyEvidenceIntegrity(wsId, id);
      setVerifyBanner(
        res.matched
          ? `SHA-256 verified (${res.computed_sha256?.slice(0, 16)}...) — ${res.disclaimer}`
          : `Integrity mismatch detected (${res.integrity_status})`,
      );
      const det = await fetchEvidenceDetail(wsId, id);
      setSelected(det);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Integrity verification failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleDownload = async (id: string) => {
    if (!wsId) return;
    try {
      const { blob, filename } = await downloadEvidenceArtifact(wsId, id);
      triggerBrowserSave(blob, filename);
      const det = await fetchEvidenceDetail(wsId, id);
      setSelected(det);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Evidence export failed.");
    }
  };

  const columns: DataTableColumn<EvidenceRecordItem>[] = [
    {
      key: "title",
      header: "Evidence Artifact",
      className: "font-medium text-text-primary",
      render: (row) => (
        <button
          type="button"
          onClick={() => void selectRow(row.id)}
          className="text-left hover:text-brand-600"
        >
          <div className="font-semibold">{row.title}</div>
          <div className="font-mono text-[11px] text-text-muted">
            {row.sha256_hash ? `sha256:${row.sha256_hash.slice(0, 16)}...` : "No digest"}
          </div>
        </button>
      ),
    },
    {
      key: "type",
      header: "Type",
      render: (row) => <StatusBadge label={row.evidence_type} tone="info" />,
    },
    {
      key: "integrity",
      header: "Integrity",
      render: (row) => (
        <StatusBadge
          label={row.integrity_status}
          tone={row.integrity_status === "verified" ? "healthy" : "high"}
        />
      ),
    },
  ];

  if (loading && items.length === 0) {
    return <LoadingState label="Loading evidence vault and custody records..." />;
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Evidence Management & Chain of Custody"
        description="Cryptographic SHA-256 checksums, validated artifact storage, and immutable custody access trails."
        actions={
          <Button variant="secondary" size="sm" onClick={() => void loadList()}>
            <RefreshCw className="mr-1.5 h-3.5 w-3.5" /> Refresh
          </Button>
        }
      />

      {error && <ErrorState title="Evidence Notice" message={error} />}

      {verifyBanner && (
        <div className="flex items-start gap-2 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200">
          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
          <span>{verifyBanner}</span>
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-12">
        <div className="space-y-6 lg:col-span-6">
          {canManage && (
            <SurfaceCard
              title="Upload Evidence Artifact"
              subtitle="Accepts logs, configs, JSON, PDF, Markdown, CSV, and PNG (max 10 MB). Executables are blocked."
            >
              <form onSubmit={(e) => void handleUpload(e)} className="space-y-3">
                <input
                  type="text"
                  required
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="Evidence title (e.g. Nginx Access Log Slice)"
                  className="w-full rounded-md border border-border-subtle bg-elevated px-3 py-2 text-sm text-text-primary focus:border-accent-primary focus:outline-none"
                />
                <div className="grid gap-3 md:grid-cols-2">
                  <select
                    value={evidenceType}
                    onChange={(e) => setEvidenceType(e.target.value)}
                    className="rounded-md border border-border-subtle bg-elevated px-3 py-2 text-sm text-text-primary focus:border-accent-primary focus:outline-none"
                  >
                    <option value="config_snapshot">Config Snapshot</option>
                    <option value="log_export">Log Export</option>
                    <option value="scanner_output">Scanner Output</option>
                    <option value="file_artifact">Supporting File</option>
                    <option value="network_capture_meta">Network Metadata</option>
                  </select>
                  <input
                    type="file"
                    onChange={(e) => setFile(e.target.files?.[0] ?? null)}
                    className="text-xs text-text-secondary"
                  />
                </div>
                <Button type="submit" size="sm" disabled={busy || !file || title.trim().length < 3}>
                  <Upload className="mr-1.5 h-3.5 w-3.5" />
                  {busy ? "Hashing & Storing..." : "Upload & Record Custody"}
                </Button>
              </form>
            </SurfaceCard>
          )}

          <SurfaceCard title="Workspace Evidence Inventory">
            <DataTable
              columns={columns}
              rows={items}
              rowKey={(r) => r.id}
              emptyTitle="No Evidence Stored"
              emptyDescription="Upload supporting artifacts or attach canonical references from an investigation."
            />
          </SurfaceCard>
        </div>

        <SurfaceCard
          title={selected ? selected.title : "Chain of Custody Inspector"}
          subtitle="Provenance metadata, SHA-256 verification, and access history."
          className="lg:col-span-6"
        >
          {!selected ? (
            <EmptyState
              title="Select an Evidence Record"
              description="Click an evidence row on the left to inspect its SHA-256 digest and custody timeline."
            />
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => void handleVerify(selected.id)}
                  disabled={busy}
                >
                  <ShieldCheck className="mr-1.5 h-3.5 w-3.5" /> Verify SHA-256
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => void handleDownload(selected.id)}
                >
                  <Download className="mr-1.5 h-3.5 w-3.5" /> Secure Export
                </Button>
              </div>

              <div className="rounded-lg border border-cyan-500/30 bg-canvas/80 p-3.5 text-xs">
                <div className="flex items-center gap-1.5 font-semibold text-text-primary">
                  <FileLock2 className="h-3.5 w-3.5 text-cyan-400" />
                  SHA-256 Digest
                </div>
                <p className="mt-1 break-all font-mono text-[11px] text-cyan-200">
                  {selected.sha256_hash ?? "Not recorded"}
                </p>
                <p className="mt-2 text-[11px] text-text-muted">{selected.integrity_disclaimer}</p>
              </div>

              <div>
                <h4 className="mb-2 text-xs font-semibold uppercase tracking-wide text-text-secondary">
                  Chain-of-Custody Timeline ({selected.custody_events.length})
                </h4>
                <div className="space-y-2">
                  {selected.custody_events.map((ev) => (
                    <div
                      key={ev.id}
                      className="rounded border border-border-subtle px-3 py-2 text-xs"
                    >
                      <div className="flex items-center justify-between">
                        <StatusBadge label={ev.action} tone="info" />
                        <span className="text-text-muted">
                          {new Date(ev.created_at).toLocaleString()}
                        </span>
                      </div>
                      <p className="mt-1 text-text-primary">{ev.notes}</p>
                      <div className="mt-0.5 text-[11px] text-text-muted">
                        Actor: {ev.actor_email ?? "system"}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </SurfaceCard>
      </div>
    </div>
  );
}
