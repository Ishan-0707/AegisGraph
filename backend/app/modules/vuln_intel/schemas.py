"""Pydantic v2 schemas for Phase 4 Vulnerability Intelligence & Triage APIs."""

import uuid
from datetime import date, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

PriorityLevel = Literal["critical", "high", "medium", "low", "unrated"]
TriageStatus = Literal[
    "new",
    "acknowledged",
    "in_progress",
    "resolved",
    "accepted_risk",
    "false_positive",
]
EnrichmentStatus = Literal["pending", "enriched", "partial", "not_applicable", "unavailable"]
IntelProvider = Literal["all", "nvd", "kev", "epss", "attack"]
VulnSortField = Literal[
    "priority_score",
    "cvss_score",
    "epss_probability",
    "last_seen_at",
    "created_at",
]
SortDirection = Literal["asc", "desc"]


class CveCatalogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    cve_id: str
    description: str | None
    published_at: datetime | None
    last_modified_at: datetime | None
    cvss_v3_score: float | None
    cvss_v3_severity: str | None
    cvss_v3_vector: str | None
    cvss_source: str | None
    weakness_cwe_ids: list[str]
    affected_cpes: list[str]
    reference_urls: list[str]
    source_status: str
    fetched_at: datetime


class KevEntryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    cve_id: str
    vendor_project: str | None
    product: str | None
    vulnerability_name: str
    date_added: date | None
    short_description: str | None
    required_action: str | None
    due_date: date | None
    known_ransomware_campaign_use: str | None
    reference_urls: list[str]
    catalog_version: str | None
    fetched_at: datetime


class EpssObservationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    cve_id: str
    epss_probability: float
    epss_percentile: float
    score_date: date | None
    recorded_at: datetime


class EpssScoreOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    cve_id: str
    epss_probability: float
    epss_percentile: float
    score_date: date | None
    model_version: str | None
    fetched_at: datetime


class LinkedAttackTechniqueOut(BaseModel):
    technique_id: str
    name: str
    tactic_names: list[str]
    description: str | None
    reference_urls: list[str]
    mapping_source: str
    confidence_basis: str
    rationale: str


class VulnerabilityObservationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    security_finding_id: uuid.UUID
    scan_job_id: uuid.UUID
    scanner_execution_id: uuid.UUID
    source_scanner: str
    rule_id: str | None
    raw_severity: str
    evidence_json: dict[str, Any]
    raw_source_ref: dict[str, Any]
    observed_at: datetime


class VulnerabilityTriageEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    vulnerability_id: uuid.UUID
    actor_user_id: uuid.UUID | None
    actor_email: str | None = None
    event_type: str
    from_status: str | None
    to_status: str | None
    assigned_to_user_id: uuid.UUID | None
    assigned_to_email: str | None = None
    comment: str | None
    metadata_json: dict[str, Any]
    created_at: datetime


class LinkedAssetSummary(BaseModel):
    id: uuid.UUID
    name: str
    asset_type: str
    environment: str
    criticality: str


class VulnerabilityFindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    asset_id: uuid.UUID | None
    asset_name: str | None = None
    asset_criticality: str | None = None
    fingerprint: str
    title: str
    description: str | None
    primary_scanner: str
    rule_id: str | None
    scanner_severity: str
    file_path: str | None
    line_start: int | None
    package_name: str | None
    package_version: str | None
    fixed_version: str | None
    cve_ids: list[str]
    primary_cve_id: str | None
    cwe_ids: list[str]
    remediation: str | None
    enrichment_status: EnrichmentStatus
    cvss_score: float | None
    cvss_severity: str | None
    cvss_vector: str | None
    epss_probability: float | None
    epss_percentile: float | None
    epss_score_date: date | None
    is_kev: bool
    kev_date_added: date | None
    kev_due_date: date | None
    mitre_technique_ids: list[str]
    enrichment_sources: dict[str, Any]
    last_enriched_at: datetime | None
    priority_score: float
    priority_level: PriorityLevel
    priority_explanation: dict[str, Any]
    triage_status: TriageStatus
    assigned_to_user_id: uuid.UUID | None
    assigned_to_email: str | None = None
    remediation_notes: str | None
    accepted_risk_justification: str | None
    accepted_risk_expires_at: datetime | None
    triaged_at: datetime | None
    observation_count: int
    first_seen_at: datetime
    last_seen_at: datetime
    created_at: datetime
    updated_at: datetime


class VulnerabilityListResponse(BaseModel):
    items: list[VulnerabilityFindingOut]
    total: int
    page: int
    page_size: int


class VulnerabilityDetailResponse(BaseModel):
    vulnerability: VulnerabilityFindingOut
    asset: LinkedAssetSummary | None = None
    cve_catalog: CveCatalogOut | None = None
    kev_entry: KevEntryOut | None = None
    epss_score: EpssScoreOut | None = None
    epss_history: list[EpssObservationOut] = Field(default_factory=list)
    attack_techniques: list[LinkedAttackTechniqueOut] = Field(default_factory=list)
    observations: list[VulnerabilityObservationOut] = Field(default_factory=list)
    triage_history: list[VulnerabilityTriageEventOut] = Field(default_factory=list)


class IntelSyncRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID | None
    triggered_by: uuid.UUID | None
    provider: str
    status: str
    requested_cve_ids: list[str]
    records_updated: int
    provider_statuses: dict[str, Any]
    error_message: str | None
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime


class VulnerabilitySummaryResponse(BaseModel):
    total_vulnerabilities: int
    kev_count: int
    outstanding_triage_count: int
    by_priority: dict[str, int]
    by_severity: dict[str, int]
    by_triage_status: dict[str, int]
    by_enrichment_status: dict[str, int]
    epss_distribution: dict[str, int]
    latest_sync_run: IntelSyncRunOut | None = None


class TriageUpdateRequest(BaseModel):
    triage_status: TriageStatus
    comment: str | None = Field(default=None, max_length=2000)
    remediation_notes: str | None = Field(default=None, max_length=4000)
    accepted_risk_justification: str | None = Field(default=None, max_length=4000)
    accepted_risk_expires_at: datetime | None = None

    @model_validator(mode="after")
    def validate_risk_acceptance(self) -> "TriageUpdateRequest":
        if self.triage_status == "accepted_risk":
            just = (self.accepted_risk_justification or "").strip()
            if len(just) < 10:
                raise ValueError(
                    "Risk acceptance justification (at least 10 characters) is required."
                )
        return self


class AssignVulnerabilityRequest(BaseModel):
    assigned_to_user_id: uuid.UUID | None = None
    comment: str | None = Field(default=None, max_length=1000)


class AddTriageNoteRequest(BaseModel):
    comment: str = Field(min_length=2, max_length=3000)
    remediation_notes: str | None = Field(default=None, max_length=4000)


class IntelSyncRequest(BaseModel):
    provider: IntelProvider = "all"
    cve_ids: list[str] = Field(default_factory=list, max_length=100)
    force_refresh: bool = False
    execute_async: bool = False


class SyncDedupResponse(BaseModel):
    canonical_total: int
    newly_created: int
    recalculated: int


class CveIntelInspectorResponse(BaseModel):
    cve_id: str
    cve_catalog: CveCatalogOut | None = None
    kev_entry: KevEntryOut | None = None
    epss_score: EpssScoreOut | None = None
    epss_history: list[EpssObservationOut] = Field(default_factory=list)
