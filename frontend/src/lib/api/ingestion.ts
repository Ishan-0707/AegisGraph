import { apiRequest } from "./client";

export type ArtifactSourceType =
  | "file_upload"
  | "archive_upload"
  | "sbom_upload"
  | "scanner_report_upload"
  | "repository";

export type ScannerName = "semgrep" | "osv-scanner" | "trivy";

export type ScanStatus =
  | "queued"
  | "running"
  | "completed"
  | "completed_with_errors"
  | "failed"
  | "cancelled";

export type ExecutionStatus =
  | "queued"
  | "running"
  | "succeeded"
  | "failed"
  | "timed_out"
  | "skipped"
  | "cancelled";

export type FindingSeverity = "critical" | "high" | "medium" | "low" | "info";

export interface ScannerInfo {
  name: ScannerName;
  available: boolean;
  version: string | null;
  binary_path: string | null;
  capabilities: string[];
  error: string | null;
}

export interface ScannersStatusResponse {
  worker_online: boolean;
  checked_at: string | null;
  source: "worker_cache" | "local_probe";
  scanners: ScannerInfo[];
}

export interface IngestionArtifact {
  id: string;
  workspace_id: string;
  asset_id: string | null;
  uploaded_by: string | null;
  source_type: ArtifactSourceType;
  original_filename: string | null;
  repository_url: string | null;
  git_ref: string | null;
  content_type: string | null;
  sha256: string | null;
  size_bytes: number | null;
  sbom_format: string | null;
  validation_status: string;
  validation_error: string | null;
  metadata_json: Record<string, unknown>;
  created_at: string;
}

export interface ScannerExecution {
  id: string;
  scan_job_id: string;
  scanner_name: ScannerName;
  scanner_version: string | null;
  status: ExecutionStatus;
  exit_code: number | null;
  command_summary: string | null;
  stdout_excerpt: string | null;
  stderr_excerpt: string | null;
  findings_count: number;
  error_message: string | null;
  duration_ms: number | null;
  started_at: string | null;
  completed_at: string | null;
}

export interface ScanJob {
  id: string;
  workspace_id: string;
  asset_id: string | null;
  artifact_id: string | null;
  created_by: string | null;
  celery_task_id: string | null;
  scanners_requested: string[];
  status: ScanStatus;
  total_findings: number;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  duration_ms: number | null;
  created_at: string;
  updated_at: string;
}

export interface ScanJobDetail extends ScanJob {
  executions: ScannerExecution[];
  artifact: IngestionArtifact | null;
}

export interface ScanJobListResponse {
  items: ScanJob[];
  total: number;
  page: number;
  page_size: number;
}

export interface SecurityFinding {
  id: string;
  workspace_id: string;
  scan_job_id: string;
  scanner_execution_id: string;
  asset_id: string | null;
  artifact_id: string | null;
  source_scanner: ScannerName;
  rule_id: string | null;
  title: string;
  description: string | null;
  severity: FindingSeverity;
  file_path: string | null;
  line_start: number | null;
  line_end: number | null;
  package_name: string | null;
  package_version: string | null;
  fixed_version: string | null;
  cve_ids: string[];
  cwe_ids: string[];
  evidence_json: Record<string, unknown>;
  remediation: string | null;
  raw_source_ref: Record<string, unknown>;
  fingerprint: string;
  detected_at: string;
  created_at: string;
}

export interface FindingsSummary {
  total: number;
  by_severity: Record<string, number>;
  by_scanner: Record<string, number>;
}

export interface SecurityFindingListResponse {
  items: SecurityFinding[];
  total: number;
  page: number;
  page_size: number;
  summary: FindingsSummary;
}

export async function fetchScannersStatus(workspaceId: string): Promise<ScannersStatusResponse> {
  const { data } = await apiRequest<ScannersStatusResponse>(
    `/api/v1/workspaces/${workspaceId}/scanners`,
  );
  return data;
}

export async function uploadIngestionArtifact(
  workspaceId: string,
  payload: {
    file: File;
    sourceType?: ArtifactSourceType;
    assetId?: string;
  },
): Promise<IngestionArtifact> {
  const form = new FormData();
  form.append("file", payload.file);
  if (payload.sourceType) {
    form.append("source_type", payload.sourceType);
  }
  if (payload.assetId) {
    form.append("asset_id", payload.assetId);
  }
  const { data } = await apiRequest<IngestionArtifact>(
    `/api/v1/workspaces/${workspaceId}/artifacts/upload`,
    {
      method: "POST",
      body: form,
      timeoutMs: 30000,
    },
  );
  return data;
}

export async function registerRepositoryArtifact(
  workspaceId: string,
  payload: {
    repository_url: string;
    git_ref?: string;
    asset_id?: string | null;
  },
): Promise<IngestionArtifact> {
  const { data } = await apiRequest<IngestionArtifact>(
    `/api/v1/workspaces/${workspaceId}/artifacts/repository`,
    {
      method: "POST",
      json: payload,
    },
  );
  return data;
}

export async function createScanJob(
  workspaceId: string,
  payload: {
    artifact_id: string;
    asset_id?: string | null;
    scanners: ScannerName[];
  },
): Promise<ScanJobDetail> {
  const { data } = await apiRequest<ScanJobDetail>(`/api/v1/workspaces/${workspaceId}/scans`, {
    method: "POST",
    json: payload,
  });
  return data;
}

export async function fetchScans(
  workspaceId: string,
  params: { status?: ScanStatus | ""; page?: number; page_size?: number } = {},
): Promise<ScanJobListResponse> {
  const qs = new URLSearchParams();
  if (params.status) qs.set("status", params.status);
  qs.set("page", String(params.page ?? 1));
  qs.set("page_size", String(params.page_size ?? 15));
  const { data } = await apiRequest<ScanJobListResponse>(
    `/api/v1/workspaces/${workspaceId}/scans?${qs.toString()}`,
  );
  return data;
}

export async function fetchScanDetail(
  workspaceId: string,
  scanId: string,
): Promise<ScanJobDetail> {
  const { data } = await apiRequest<ScanJobDetail>(
    `/api/v1/workspaces/${workspaceId}/scans/${scanId}`,
  );
  return data;
}

export async function cancelScanJob(
  workspaceId: string,
  scanId: string,
): Promise<ScanJobDetail> {
  const { data } = await apiRequest<ScanJobDetail>(
    `/api/v1/workspaces/${workspaceId}/scans/${scanId}/cancel`,
    { method: "POST" },
  );
  return data;
}

export async function fetchFindings(
  workspaceId: string,
  params: {
    q?: string;
    source_scanner?: ScannerName | "";
    severity?: FindingSeverity | "";
    scan_job_id?: string;
    page?: number;
    page_size?: number;
  } = {},
): Promise<SecurityFindingListResponse> {
  const qs = new URLSearchParams();
  if (params.q) qs.set("q", params.q);
  if (params.source_scanner) qs.set("source_scanner", params.source_scanner);
  if (params.severity) qs.set("severity", params.severity);
  if (params.scan_job_id) qs.set("scan_job_id", params.scan_job_id);
  qs.set("page", String(params.page ?? 1));
  qs.set("page_size", String(params.page_size ?? 20));
  const { data } = await apiRequest<SecurityFindingListResponse>(
    `/api/v1/workspaces/${workspaceId}/findings?${qs.toString()}`,
  );
  return data;
}

export async function fetchFindingDetail(
  workspaceId: string,
  findingId: string,
): Promise<SecurityFinding> {
  const { data } = await apiRequest<SecurityFinding>(
    `/api/v1/workspaces/${workspaceId}/findings/${findingId}`,
  );
  return data;
}
