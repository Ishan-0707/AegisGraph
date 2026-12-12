import { apiDownloadBlob, apiRequest } from "./client";

export type ReportType =
  | "workspace_posture"
  | "vulnerability_remediation"
  | "attack_path_exposure"
  | "threat_detection_analytics"
  | "threat_intel_correlation"
  | "investigation_report"
  | "simulation_comparison";

export type ReportFormat = "pdf" | "json" | "markdown";

export interface ReportTemplateInfo {
  report_type: ReportType;
  title: string;
  audience: string;
  description: string;
  requires_investigation: boolean;
  requires_simulation: boolean;
}

export interface GeneratedReportItem {
  id: string;
  workspace_id: string;
  investigation_id: string | null;
  simulation_id: string | null;
  report_type: ReportType;
  title: string;
  report_format: ReportFormat;
  scope_summary: string;
  status: string;
  content_json: {
    metadata?: Record<string, unknown>;
    executive_summary?: string;
    verified_facts?: Record<string, unknown>;
    inferred_signals?: Record<string, unknown>;
    simulated_results?: Record<string, unknown>;
    recommendations?: string[];
    provenance_sources?: string[];
    methodology_and_limitations?: { methodology?: string; limitations?: string[] };
  };
  sha256_hash: string | null;
  methodology_note: string;
  limitations_json: string[];
  generated_at: string | null;
  created_at: string;
}

export async function fetchReportTemplates(workspaceId: string): Promise<ReportTemplateInfo[]> {
  const res = await apiRequest<ReportTemplateInfo[]>(
    `/api/v1/workspaces/${workspaceId}/reports/templates`,
  );
  return res.data;
}

export async function fetchReports(
  workspaceId: string,
  params?: { report_type?: string; limit?: number; offset?: number },
): Promise<{ items: GeneratedReportItem[]; total: number }> {
  const qs = new URLSearchParams();
  if (params?.report_type) qs.set("report_type", params.report_type);
  if (params?.limit) qs.set("limit", String(params.limit));
  if (params?.offset) qs.set("offset", String(params.offset));
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  const res = await apiRequest<{ items: GeneratedReportItem[]; total: number }>(
    `/api/v1/workspaces/${workspaceId}/reports${suffix}`,
  );
  return res.data;
}

export async function generateReport(
  workspaceId: string,
  payload: {
    report_type: ReportType;
    title?: string;
    report_format: ReportFormat;
    scope_summary?: string;
    investigation_id?: string;
    simulation_id?: string;
    run_async?: boolean;
  },
): Promise<GeneratedReportItem> {
  const res = await apiRequest<GeneratedReportItem>(
    `/api/v1/workspaces/${workspaceId}/reports`,
    { method: "POST", json: payload, timeoutMs: 25000 },
  );
  return res.data;
}

export async function downloadReportArtifact(
  workspaceId: string,
  reportId: string,
  format?: ReportFormat,
): Promise<{ blob: Blob; filename: string }> {
  const qs = format ? `?format=${format}` : "";
  return apiDownloadBlob(`/api/v1/workspaces/${workspaceId}/reports/${reportId}/download${qs}`);
}
