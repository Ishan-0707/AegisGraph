import { apiRequest } from "./client";

export type EventSource =
  | "auth"
  | "api"
  | "network"
  | "process"
  | "container"
  | "audit"
  | "synthetic_demo"
  | "other";

export type EventOutcome = "success" | "failure" | "denied" | "blocked" | "unknown";
export type SeverityLevel = "critical" | "high" | "medium" | "low" | "info";
export type DetectionTriageStatus =
  | "new"
  | "acknowledged"
  | "investigating"
  | "resolved"
  | "false_positive";

export interface TelemetryIngestResponse {
  ingested_count: number;
  deduplicated_count: number;
  total_workspace_events: number;
  synthetic_count: number;
}

export interface SecurityEventItem {
  id: string;
  workspace_id: string;
  asset_id: string | null;
  event_source: string;
  event_type: string;
  actor_identifier: string | null;
  source_ip: string | null;
  target_resource: string | null;
  action: string;
  outcome: string;
  severity_hint: string;
  is_synthetic: boolean;
  label: number | null;
  event_timestamp: string;
  provenance_json: Record<string, unknown>;
  created_at: string;
}

export interface MLTrainingRunItem {
  id: string;
  workspace_id: string;
  triggered_by: string | null;
  celery_task_id: string | null;
  model_family: string;
  status: string;
  total_events_count: number;
  train_count: number;
  val_count: number;
  test_count: number;
  labelled_count: number;
  dataset_summary_json: Record<string, unknown>;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  duration_ms: number | null;
  created_at: string;
}

export interface MLModelVersionItem {
  id: string;
  workspace_id: string;
  training_run_id: string | null;
  model_name: string;
  model_family: string;
  version_tag: string;
  framework: string;
  scoring_kind: "unsupervised_anomaly" | "calibrated_probability" | string;
  feature_schema_version: string;
  is_active: boolean;
  is_synthetic_baseline: boolean;
  hyperparameters_json: Record<string, unknown>;
  metrics_json: {
    precision?: number | null;
    recall?: number | null;
    f1?: number | null;
    roc_auc?: number | null;
    pr_auc?: number | null;
    false_positive_rate?: number | null;
    threshold?: number | null;
    labelled_test_samples?: number;
    test_samples?: number;
    train_final_mse?: number;
    p95_reconstruction_mse?: number;
    evaluation_note?: string;
  };
  training_samples_count: number;
  trained_at: string;
}

export interface FeatureAttribution {
  feature: string;
  value: number;
  contribution: number;
  rationale: string;
}

export interface ThreatDetectionItem {
  id: string;
  workspace_id: string;
  fingerprint: string;
  model_version_id: string | null;
  asset_id: string | null;
  vulnerability_id: string | null;
  attack_path_id: string | null;
  title: string;
  description: string;
  detection_source: string;
  signal_kind: string;
  severity: SeverityLevel | string;
  anomaly_score: number;
  calibrated_probability: number | null;
  aegis_risk_score: number;
  confidence: number;
  triage_status: DetectionTriageStatus | string;
  assigned_to_user_id: string | null;
  investigation_notes: string | null;
  feature_attributions_json: FeatureAttribution[];
  evidence_json: Record<string, unknown>;
  correlated_cves_json: string[];
  is_synthetic_demo: boolean;
  occurrence_count: number;
  first_detected_at: string;
  last_detected_at: string;
  created_at: string;
  updated_at: string;
}

export interface DetectionTriageEventItem {
  id: string;
  detection_id: string;
  actor_user_id: string | null;
  from_status: string | null;
  to_status: string;
  note: string | null;
  created_at: string;
}

export interface ThreatDetectionDetail extends ThreatDetectionItem {
  triage_history: DetectionTriageEventItem[];
}

export interface ThreatDetectionListResponse {
  items: ThreatDetectionItem[];
  total: number;
  page: number;
  page_size: number;
}

export interface BehavioralActorSummary {
  actor_identifier: string;
  total_events: number;
  failed_events: number;
  failed_ratio: number;
  distinct_ips: number;
  off_hours_events: number;
}

export interface BehavioralAssetSummary {
  asset_id: string | null;
  asset_name: string;
  total_events: number;
  failed_events: number;
  high_severity_events: number;
}

export interface HourlyActivityPoint {
  hour_utc: number;
  total_events: number;
  failed_events: number;
}

export interface TimelineTrendPoint {
  bucket: string;
  total_events: number;
  failed_events: number;
  detections_count: number;
}

export interface BehavioralAnalyticsResponse {
  workspace_id: string;
  total_events: number;
  synthetic_events_count: number;
  failed_auth_count: number;
  failed_auth_ratio: number;
  off_hours_ratio: number;
  insufficient_data: boolean;
  data_status_notice: string;
  top_anomalous_actors: BehavioralActorSummary[];
  asset_activity: BehavioralAssetSummary[];
  hourly_distribution: HourlyActivityPoint[];
  timeline: TimelineTrendPoint[];
  detection_severity_counts: Record<string, number>;
  active_models_count: number;
  total_detections_count: number;
  open_detections_count: number;
  methodology_note: string;
}

export interface RunDetectionResponse {
  events_scored: number;
  detections_created: number;
  detections_updated: number;
  models_used: string[];
  insufficient_data: boolean;
  notice: string | null;
}

export async function fetchBehavioralAnalytics(
  workspaceId: string,
): Promise<BehavioralAnalyticsResponse> {
  const { data } = await apiRequest<BehavioralAnalyticsResponse>(
    `/api/v1/workspaces/${workspaceId}/ml/analytics`,
  );
  return data;
}

export async function fetchMlModels(workspaceId: string): Promise<MLModelVersionItem[]> {
  const { data } = await apiRequest<MLModelVersionItem[]>(
    `/api/v1/workspaces/${workspaceId}/ml/models`,
  );
  return data;
}

export async function fetchTrainingRuns(workspaceId: string): Promise<MLTrainingRunItem[]> {
  const { data } = await apiRequest<MLTrainingRunItem[]>(
    `/api/v1/workspaces/${workspaceId}/ml/training-runs`,
  );
  return data;
}

export async function triggerMlTraining(
  workspaceId: string,
  payload: {
    model_family: "all" | "isolation_forest" | "hist_gradient_boosting" | "pytorch_autoencoder";
    contamination?: number;
    epochs?: number;
    run_async?: boolean;
  },
): Promise<MLTrainingRunItem> {
  const { data } = await apiRequest<MLTrainingRunItem>(
    `/api/v1/workspaces/${workspaceId}/ml/train`,
    {
      method: "POST",
      json: payload,
      timeoutMs: 30000,
    },
  );
  return data;
}

export async function runThreatDetection(
  workspaceId: string,
  payload: {
    max_events?: number;
    anomaly_threshold?: number;
    probability_threshold?: number;
    run_async?: boolean;
  } = {},
): Promise<RunDetectionResponse> {
  const { data } = await apiRequest<RunDetectionResponse>(
    `/api/v1/workspaces/${workspaceId}/ml/detect`,
    {
      method: "POST",
      json: payload,
      timeoutMs: 20000,
    },
  );
  return data;
}

export async function syncAuditTelemetry(workspaceId: string): Promise<TelemetryIngestResponse> {
  const { data } = await apiRequest<TelemetryIngestResponse>(
    `/api/v1/workspaces/${workspaceId}/telemetry/sync-audit`,
    { method: "POST" },
  );
  return data;
}

export async function ingestTelemetryJson(
  workspaceId: string,
  events: Array<{
    event_source: EventSource;
    event_type: string;
    actor_identifier?: string | null;
    source_ip?: string | null;
    target_resource?: string | null;
    asset_id?: string | null;
    action: string;
    outcome: EventOutcome;
    severity_hint: SeverityLevel;
    is_synthetic?: boolean;
    label?: number | null;
    event_timestamp?: string;
  }>,
): Promise<TelemetryIngestResponse> {
  const { data } = await apiRequest<TelemetryIngestResponse>(
    `/api/v1/workspaces/${workspaceId}/telemetry/ingest`,
    {
      method: "POST",
      json: { events },
    },
  );
  return data;
}

export async function fetchThreatDetections(
  workspaceId: string,
  params: {
    severity?: string;
    triage_status?: string;
    detection_source?: string;
    search?: string;
    page?: number;
    page_size?: number;
  } = {},
): Promise<ThreatDetectionListResponse> {
  const qs = new URLSearchParams();
  if (params.severity) qs.set("severity", params.severity);
  if (params.triage_status) qs.set("triage_status", params.triage_status);
  if (params.detection_source) qs.set("detection_source", params.detection_source);
  if (params.search) qs.set("search", params.search);
  if (params.page) qs.set("page", String(params.page));
  if (params.page_size) qs.set("page_size", String(params.page_size));
  const query = qs.toString();
  const { data } = await apiRequest<ThreatDetectionListResponse>(
    `/api/v1/workspaces/${workspaceId}/ml/detections${query ? `?${query}` : ""}`,
  );
  return data;
}

export async function fetchDetectionDetail(
  workspaceId: string,
  detectionId: string,
): Promise<ThreatDetectionDetail> {
  const { data } = await apiRequest<ThreatDetectionDetail>(
    `/api/v1/workspaces/${workspaceId}/ml/detections/${detectionId}`,
  );
  return data;
}

export async function updateDetectionTriage(
  workspaceId: string,
  detectionId: string,
  payload: {
    triage_status: DetectionTriageStatus;
    note?: string | null;
    assigned_to_user_id?: string | null;
  },
): Promise<ThreatDetectionDetail> {
  const { data } = await apiRequest<ThreatDetectionDetail>(
    `/api/v1/workspaces/${workspaceId}/ml/detections/${detectionId}/triage`,
    {
      method: "PATCH",
      json: payload,
    },
  );
  return data;
}
