import { useCallback, useEffect, useRef, useState } from "react";
import { Download, FileCheck2, FileText, RefreshCw } from "lucide-react";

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
  downloadReportArtifact,
  fetchReportTemplates,
  fetchReports,
  generateReport,
  type GeneratedReportItem,
  type ReportFormat,
  type ReportTemplateInfo,
  type ReportType,
} from "@/lib/api/reports";
import { fetchInvestigations, type InvestigationItem } from "@/lib/api/investigations";
import { fetchSimulations, type SimulationRunItem } from "@/lib/api/simulations";

function triggerDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function ReportsPage() {
  const { activeWorkspace } = useAuth();
  const wsId = activeWorkspace?.id ?? "";
  const canGenerate = ["owner", "admin", "analyst"].includes(activeWorkspace?.my_role ?? "");

  const [templates, setTemplates] = useState<ReportTemplateInfo[]>([]);
  const [reports, setReports] = useState<GeneratedReportItem[]>([]);
  const [selectedReport, setSelectedReport] = useState<GeneratedReportItem | null>(null);
  const [loading, setLoading] = useState(true);
  const [generating, setGenerating] = useState(false);
  const generateInFlightRef = useRef(false);
  const [error, setError] = useState<string | null>(null);

  const [reportType, setReportType] = useState<ReportType>("workspace_posture");
  const [reportFormat, setReportFormat] = useState<ReportFormat>("pdf");
  const [customTitle, setCustomTitle] = useState("");
  const [scopeSummary, setScopeSummary] = useState("Full authorized workspace scope");
  const [investigations, setInvestigations] = useState<InvestigationItem[]>([]);
  const [simulations, setSimulations] = useState<SimulationRunItem[]>([]);
  const [investigationId, setInvestigationId] = useState("");
  const [simulationId, setSimulationId] = useState("");

  const loadData = useCallback(async () => {
    if (!wsId) return;
    setLoading(true);
    setError(null);
    try {
      const [tpls, listRes, invRes, simRes] = await Promise.all([
        fetchReportTemplates(wsId),
        fetchReports(wsId, { limit: 30 }),
        fetchInvestigations(wsId, { limit: 100 }),
        fetchSimulations(wsId, { limit: 100 }),
      ]);
      setInvestigations(invRes.items);
      setSimulations(simRes.items);
      setTemplates(tpls);
      setReports(listRes.items);
      if (listRes.items.length > 0) {
        setSelectedReport((prev) =>
          prev ? listRes.items.find((r) => r.id === prev.id) ?? listRes.items[0] : listRes.items[0],
        );
      } else {
        setSelectedReport(null);
      }
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load reports.");
    } finally {
      setLoading(false);
    }
  }, [wsId]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const hasActiveReport = reports.some(
    (report) => report.status === "queued" || report.status === "running",
  );

  useEffect(() => {
    if (!hasActiveReport || !wsId) return;
    let cancelled = false;
    let inFlight = false;
    const interval = window.setInterval(async () => {
      if (inFlight || cancelled) return;
      inFlight = true;
      try {
        const listRes = await fetchReports(wsId, { limit: 30 });
        if (cancelled) return;
        setReports(listRes.items);
        setSelectedReport((prev) =>
          prev ? listRes.items.find((report) => report.id === prev.id) ?? prev : listRes.items[0] ?? null,
        );
        if (
          !listRes.items.some(
            (report) => report.status === "queued" || report.status === "running",
          )
        ) {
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
  }, [hasActiveReport, wsId]);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!wsId || !canGenerate || generating || generateInFlightRef.current) return;
    if (reportType === "investigation_report" && !investigationId) {
      setError("Select an investigation for an Investigation Case Report.");
      return;
    }
    if (reportType === "simulation_comparison" && !simulationId) {
      setError("Select a simulation for a Security Simulation Comparison Report.");
      return;
    }
    generateInFlightRef.current = true;
    setGenerating(true);
    setError(null);
    try {
      const created = await generateReport(wsId, {
        report_type: reportType,
        report_format: reportFormat,
        title: customTitle.trim() || undefined,
        scope_summary: scopeSummary.trim() || "Full workspace",
        investigation_id: reportType === "investigation_report" ? investigationId : undefined,
        simulation_id: reportType === "simulation_comparison" ? simulationId : undefined,
        run_async: true,
      });
      setCustomTitle("");
      setReports((prev) => [created, ...prev]);
      setSelectedReport(created);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Report generation failed.");
    } finally {
      generateInFlightRef.current = false;
      setGenerating(false);
    }
  };

  const handleExport = async (repId: string, fmt: ReportFormat) => {
    if (!wsId) return;
    try {
      const { blob, filename } = await downloadReportArtifact(wsId, repId, fmt);
      triggerDownload(blob, filename);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to download report.");
    }
  };

  const columns: DataTableColumn<GeneratedReportItem>[] = [
    {
      key: "title",
      header: "Report Title",
      className: "font-medium text-text-primary",
      render: (row) => (
        <button
          type="button"
          onClick={() => setSelectedReport(row)}
          className="text-left hover:text-brand-600"
        >
          <div className="font-semibold">{row.title}</div>
          <div className="text-xs text-text-muted">{row.report_type}</div>
        </button>
      ),
    },
    {
      key: "format",
      header: "Format",
      render: (row) => <StatusBadge label={row.report_format.toUpperCase()} tone="info" />,
    },
    {
      key: "status",
      header: "Status",
      render: (row) => (
        <StatusBadge
          label={row.status}
          tone={row.status === "completed" ? "healthy" : row.status === "failed" ? "critical" : "medium"}
        />
      ),
    },
    {
      key: "exports",
      header: "Downloads",
      render: (row) =>
        row.status === "completed" ? (
          <div className="flex gap-1.5">
            <Button
              size="sm"
              variant="secondary"
              onClick={() => void handleExport(row.id, "pdf")}
            >
              PDF
            </Button>
            <Button
              size="sm"
              variant="secondary"
              onClick={() => void handleExport(row.id, "json")}
            >
              JSON
            </Button>
            <Button
              size="sm"
              variant="secondary"
              onClick={() => void handleExport(row.id, "markdown")}
            >
              MD
            </Button>
          </div>
        ) : null,
    },
  ];

  if (loading && reports.length === 0) {
    return <LoadingState label="Loading evidence-backed reporting engine..." />;
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Reporting & Exports"
        description="Generate executive and technical PDF, JSON, and Markdown reports directly from live workspace records."
        actions={
          <Button variant="secondary" size="sm" onClick={() => void loadData()}>
            <RefreshCw className="mr-1.5 h-3.5 w-3.5" /> Refresh
          </Button>
        }
      />

      {error && <ErrorState title="Reporting Error" message={error} />}

      <div className="grid gap-6 lg:grid-cols-12">
        {/* Builder */}
        <SurfaceCard
          title="Generate Evidence-Backed Report"
          subtitle="Explicitly separates verified observations, inferred signals, and simulated projections."
          className="lg:col-span-5"
        >
          {!canGenerate ? (
            <EmptyState
              title="Read-Only Access"
              description="Viewer accounts can inspect and export existing reports; Analyst role or higher is required to generate new reports."
            />
          ) : (
            <form onSubmit={(e) => void handleGenerate(e)} className="space-y-4">
              <div>
                <label className="mb-1 block text-xs font-medium text-text-secondary">
                  Report Template ({templates.length} supported)
                </label>
                <select
                  value={reportType}
                  onChange={(e) => setReportType(e.target.value as ReportType)}
                  className="w-full rounded-md border border-border-subtle bg-elevated px-3 py-2 text-sm text-text-primary focus:border-accent-primary focus:outline-none"
                >
                  {templates.map((t) => (
                    <option key={t.report_type} value={t.report_type}>
                      {t.title} — {t.audience}
                    </option>
                  ))}
                </select>
                <p className="mt-1 text-xs text-text-muted">
                  {templates.find((t) => t.report_type === reportType)?.description}
                </p>
              </div>

              {reportType === "investigation_report" && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-text-secondary">
                    Investigation
                  </label>
                  <select
                    value={investigationId}
                    onChange={(event) => setInvestigationId(event.target.value)}
                    className="w-full rounded-md border border-border-subtle bg-elevated px-3 py-2 text-sm text-text-primary"
                  >
                    <option value="">Select an investigation</option>
                    {investigations.map((item) => (
                      <option key={item.id} value={item.id}>
                        {item.title}
                      </option>
                    ))}
                  </select>
                </div>
              )}

              {reportType === "simulation_comparison" && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-text-secondary">
                    Simulation
                  </label>
                  <select
                    value={simulationId}
                    onChange={(event) => setSimulationId(event.target.value)}
                    className="w-full rounded-md border border-border-subtle bg-elevated px-3 py-2 text-sm text-text-primary"
                  >
                    <option value="">Select a simulation</option>
                    {simulations.map((item) => (
                      <option key={item.id} value={item.id}>
                        {item.name}
                      </option>
                    ))}
                  </select>
                </div>
              )}

              <div>
                <label className="mb-1 block text-xs font-medium text-text-secondary">
                  Custom Title (Optional)
                </label>
                <input
                  type="text"
                  value={customTitle}
                  onChange={(e) => setCustomTitle(e.target.value)}
                  placeholder="Uses template title if blank"
                  className="w-full rounded-md border border-border-subtle bg-elevated px-3 py-2 text-sm text-text-primary focus:border-accent-primary focus:outline-none"
                />
              </div>

              <div className="grid gap-3 md:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-text-secondary">
                    Primary Format
                  </label>
                  <select
                    value={reportFormat}
                    onChange={(e) => setReportFormat(e.target.value as ReportFormat)}
                    className="w-full rounded-md border border-border-subtle bg-elevated px-3 py-2 text-sm text-text-primary focus:border-accent-primary focus:outline-none"
                  >
                    <option value="pdf">Structured PDF</option>
                    <option value="json">Structured JSON</option>
                    <option value="markdown">Portable Markdown</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-text-secondary">
                    Scope Label
                  </label>
                  <input
                    type="text"
                    value={scopeSummary}
                    onChange={(e) => setScopeSummary(e.target.value)}
                    className="w-full rounded-md border border-border-subtle bg-elevated px-3 py-2 text-sm text-text-primary focus:border-accent-primary focus:outline-none"
                  />
                </div>
              </div>

              <Button type="submit" className="w-full" disabled={generating}>
                <FileText className="mr-1.5 h-4 w-4" />
                {generating ? "Generating Report..." : "Generate Report"}
              </Button>
            </form>
          )}
        </SurfaceCard>

        {/* Live Report Preview */}
        <SurfaceCard
          title={selectedReport ? selectedReport.title : "Structured Report Preview"}
          subtitle="Live JSON preview & downloadable artifacts"
          className="lg:col-span-7"
        >
          {!selectedReport ? (
            <EmptyState
              title="No Report Selected"
              description="Generate or select a report from history to preview verified facts, inferred analytics, and export links."
            />
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border-subtle bg-elevated/80 px-3 py-2 text-xs">
                <div className="flex items-center gap-2">
                  <FileCheck2 className="h-4 w-4 text-emerald-400" />
                  <span>
                    Provenance:{" "}
                    {(selectedReport.content_json?.provenance_sources ?? []).join(", ") ||
                      "Workspace DB"}
                  </span>
                </div>
                <div className="flex gap-2">
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => void handleExport(selectedReport.id, "pdf")}
                  >
                    <Download className="mr-1 h-3.5 w-3.5" /> PDF
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => void handleExport(selectedReport.id, "json")}
                  >
                    JSON
                  </Button>
                </div>
              </div>

              <div>
                <h4 className="mb-1 text-xs font-semibold uppercase tracking-wide text-text-secondary">
                  Executive Summary
                </h4>
                <p className="text-sm text-text-primary">
                  {selectedReport.content_json?.executive_summary ?? "No summary generated."}
                </p>
              </div>

              <div className="grid gap-3 md:grid-cols-2">
                <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3">
                  <h5 className="mb-1 text-xs font-semibold text-emerald-300">
                    Verified Facts & Evidence
                  </h5>
                  <pre className="max-h-48 overflow-auto font-mono text-[11px] text-text-secondary">
                    {JSON.stringify(selectedReport.content_json?.verified_facts ?? {}, null, 2)}
                  </pre>
                </div>
                <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3">
                  <h5 className="mb-1 text-xs font-semibold text-amber-300">
                    Inferred / Simulated Results
                  </h5>
                  <pre className="max-h-48 overflow-auto font-mono text-[11px] text-text-secondary">
                    {JSON.stringify(
                      {
                        inferred_signals: selectedReport.content_json?.inferred_signals ?? {},
                        simulated_results: selectedReport.content_json?.simulated_results ?? {},
                      },
                      null,
                      2,
                    )}
                  </pre>
                </div>
              </div>

              <div>
                <h5 className="mb-1 text-xs font-semibold text-text-secondary">
                  Methodology & Limitations
                </h5>
                <p className="text-xs text-text-muted">{selectedReport.methodology_note}</p>
              </div>
            </div>
          )}
        </SurfaceCard>
      </div>

      <SurfaceCard title="Report History" subtitle="Previously generated workspace security reports">
        <DataTable
          columns={columns}
          rows={reports}
          rowKey={(r) => r.id}
          emptyTitle="No Reports Generated"
          emptyDescription="Generate a Workspace Posture or Investigation report above."
        />
      </SurfaceCard>
    </div>
  );
}
