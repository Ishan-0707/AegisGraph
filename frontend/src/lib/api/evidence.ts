import { apiDownloadBlob, apiRequest } from "./client";

export interface EvidenceCustodyEventItem {
  id: string;
  evidence_id: string;
  actor_email: string | null;
  action: string;
  sha256_observed: string | null;
  notes: string | null;
  ip_address: string | null;
  created_at: string;
}

export interface EvidenceRecordItem {
  id: string;
  workspace_id: string;
  investigation_id: string | null;
  uploaded_by_email: string | null;
  title: string;
  description: string | null;
  evidence_type: string;
  classification: string;
  source_ref_type: string | null;
  source_ref_id: string | null;
  original_filename: string | null;
  content_type: string | null;
  size_bytes: number | null;
  sha256_hash: string | null;
  integrity_status: string;
  metadata_json: Record<string, unknown>;
  collected_at: string;
  created_at: string;
}

export interface EvidenceDetailItem extends EvidenceRecordItem {
  custody_events: EvidenceCustodyEventItem[];
  integrity_disclaimer: string;
}

export async function fetchEvidenceList(
  workspaceId: string,
  params?: { investigation_id?: string; evidence_type?: string; limit?: number },
): Promise<{ items: EvidenceRecordItem[]; total: number }> {
  const qs = new URLSearchParams();
  if (params?.investigation_id) qs.set("investigation_id", params.investigation_id);
  if (params?.evidence_type) qs.set("evidence_type", params.evidence_type);
  if (params?.limit) qs.set("limit", String(params.limit));
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  const res = await apiRequest<{ items: EvidenceRecordItem[]; total: number }>(
    `/api/v1/workspaces/${workspaceId}/evidence${suffix}`,
  );
  return res.data;
}

export async function fetchEvidenceDetail(
  workspaceId: string,
  evidenceId: string,
): Promise<EvidenceDetailItem> {
  const res = await apiRequest<EvidenceDetailItem>(
    `/api/v1/workspaces/${workspaceId}/evidence/${evidenceId}`,
  );
  return res.data;
}

export async function uploadEvidenceFile(
  workspaceId: string,
  formData: FormData,
): Promise<EvidenceRecordItem> {
  const res = await apiRequest<EvidenceRecordItem>(
    `/api/v1/workspaces/${workspaceId}/evidence/upload`,
    { method: "POST", body: formData, timeoutMs: 25000 },
  );
  return res.data;
}

export async function verifyEvidenceIntegrity(
  workspaceId: string,
  evidenceId: string,
): Promise<{
  evidence_id: string;
  integrity_status: string;
  recorded_sha256: string | null;
  computed_sha256: string | null;
  matched: boolean;
  verified_at: string;
  disclaimer: string;
}> {
  const res = await apiRequest<{
    evidence_id: string;
    integrity_status: string;
    recorded_sha256: string | null;
    computed_sha256: string | null;
    matched: boolean;
    verified_at: string;
    disclaimer: string;
  }>(`/api/v1/workspaces/${workspaceId}/evidence/${evidenceId}/verify`, { method: "POST" });
  return res.data;
}

export async function downloadEvidenceArtifact(
  workspaceId: string,
  evidenceId: string,
): Promise<{ blob: Blob; filename: string }> {
  return apiDownloadBlob(`/api/v1/workspaces/${workspaceId}/evidence/${evidenceId}/download`);
}
