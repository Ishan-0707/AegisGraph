"""Pydantic v2 schemas for Phase 8 Threat Intel Correlation and AI Security Analyst."""

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

CorrelationStatus = Literal["active", "acknowledged", "mitigated", "dismissed"]
EvidenceClassification = Literal[
    "verified_intelligence",
    "inferred_association",
    "contextual_intelligence",
]
SeverityLevel = Literal["critical", "high", "medium", "low", "info"]


class CorrelationRunRequest(BaseModel):
    include_external_refresh: bool = False
    run_async: bool = False


class CorrelationSyncRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    triggered_by: uuid.UUID | None
    celery_task_id: str | None
    status: str
    include_external_refresh: bool
    correlations_created: int
    correlations_updated: int
    provider_statuses: dict[str, Any]
    stale_warnings: list[str]
    error_message: str | None
    started_at: datetime | None
    completed_at: datetime | None
    duration_ms: int | None
    created_at: datetime


class ThreatCorrelationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    correlation_fingerprint: str
    correlation_type: str
    title: str
    summary: str
    severity: str
    confidence: float
    evidence_classification: str
    status: str
    asset_id: uuid.UUID | None
    vulnerability_id: uuid.UUID | None
    detection_id: uuid.UUID | None
    attack_path_id: uuid.UUID | None
    cve_ids_json: list[str]
    mitre_technique_ids_json: list[str]
    threat_actors_json: list[dict[str, Any]]
    evidence_refs_json: list[dict[str, Any]]
    provenance_json: dict[str, Any]
    analyst_notes: str | None
    first_seen_at: datetime
    last_seen_at: datetime
    source_freshness_at: datetime
    created_at: datetime
    updated_at: datetime


class ThreatCorrelationListResponse(BaseModel):
    items: list[ThreatCorrelationOut]
    total: int
    page: int
    page_size: int


class ThreatCorrelationStatusUpdate(BaseModel):
    status: CorrelationStatus
    analyst_notes: str | None = Field(default=None, max_length=2000)


class ThreatIntelOverviewResponse(BaseModel):
    workspace_id: uuid.UUID
    total_correlations: int
    active_correlations: int
    verified_count: int
    inferred_count: int
    contextual_count: int
    critical_or_high_count: int
    kev_correlated_count: int
    unique_cves_count: int
    unique_mitre_techniques_count: int
    threat_context_catalog_count: int
    latest_sync_run: CorrelationSyncRunOut | None
    provider_freshness: dict[str, Any]
    top_correlations: list[ThreatCorrelationOut]


class ReindexKnowledgeRequest(BaseModel):
    run_async: bool = False


class ReindexKnowledgeResponse(BaseModel):
    workspace_id: uuid.UUID
    embedding_model: str
    documents_indexed: int
    chunks_removed: int
    sanitized_injection_count: int
    indexed_by_type: dict[str, int]
    status: str
    celery_task_id: str | None = None


class KnowledgeStatusResponse(BaseModel):
    workspace_id: uuid.UUID
    embedding_model: str
    total_indexed_chunks: int
    counts_by_type: dict[str, int]
    last_indexed_at: datetime | None
    llm_provider: str
    llm_model: str
    llm_configured: bool


class CreateAnalystSessionRequest(BaseModel):
    title: str = Field(default="Security Investigation", min_length=2, max_length=240)
    focus_entity_type: str | None = Field(default=None, max_length=32)
    focus_entity_id: str | None = Field(default=None, max_length=128)


class AnalystSessionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    created_by: uuid.UUID | None
    title: str
    focus_entity_type: str | None
    focus_entity_id: str | None
    summary_text: str | None
    status: str
    created_at: datetime
    updated_at: datetime


class AnalystCitation(BaseModel):
    citation_id: str
    source_type: str
    source_id: str
    title: str
    relevance_score: float
    is_verified_fact: bool
    snippet: str
    route_path: str | None = None
    injection_sanitized: bool = False


class AnalystMessageOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    session_id: uuid.UUID
    role: str
    content: str
    response_mode: str
    provider_name: str | None
    model_name: str | None
    citations_json: list[dict[str, Any]]
    grounding_summary_json: dict[str, Any]
    recommendations_json: list[dict[str, Any]]
    confidence: float | None
    latency_ms: int | None
    token_usage_json: dict[str, Any]
    created_at: datetime


class AnalystSessionDetailOut(AnalystSessionOut):
    messages: list[AnalystMessageOut]


class AskAnalystRequest(BaseModel):
    question: str = Field(min_length=3, max_length=2000)
    top_k: int | None = Field(default=None, ge=1, le=15)
    min_relevance: float | None = Field(default=None, ge=0.0, le=0.95)
    auto_reindex_if_empty: bool = True


class AnalystAskResponse(BaseModel):
    session: AnalystSessionOut
    user_message: AnalystMessageOut
    assistant_message: AnalystMessageOut
    retrieved_citations: list[AnalystCitation]
