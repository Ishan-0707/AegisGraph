"""Pydantic schemas for Phase 6A Attack Path Analysis & Risk Engine."""

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

ExposureType = Literal[
    "internet_facing",
    "exposed_service",
    "vulnerable_app",
    "kev_vulnerability",
    "high_priority_vuln",
    "network_edge",
    "manual",
]
SensitivityTier = Literal["tier_1", "tier_2", "tier_3"]
PathRiskLevel = Literal["critical", "high", "medium", "low"]
PathClassification = Literal["evidence_supported", "inferred_assisted", "incomplete_evidence"]
RemediationCategory = Literal["evidence_supported", "best_practice"]


class EntryPointOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    graph_node_id: uuid.UUID | None
    asset_id: uuid.UUID | None
    node_key: str
    display_name: str
    classification_source: str
    is_entry_point: bool
    exposure_type: str
    reason: str
    evidence_json: dict[str, Any]
    confidence: float
    classified_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime


class EntryPointUpsertRequest(BaseModel):
    is_entry_point: bool = True
    exposure_type: ExposureType = "manual"
    reason: str = Field(min_length=3, max_length=1000)
    confidence: float = Field(default=0.85, ge=0.0, le=1.0)


class CrownJewelOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    graph_node_id: uuid.UUID | None
    asset_id: uuid.UUID | None
    node_key: str
    display_name: str
    designation_source: str
    is_crown_jewel: bool
    sensitivity_tier: str
    business_impact_note: str
    evidence_json: dict[str, Any]
    designated_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime


class CrownJewelUpsertRequest(BaseModel):
    is_crown_jewel: bool = True
    sensitivity_tier: SensitivityTier = "tier_1"
    business_impact_note: str = Field(min_length=3, max_length=1000)


class AttackPathAnalyzeRequest(BaseModel):
    max_hops: int = Field(default=5, ge=1, le=6)
    max_paths_per_pair: int = Field(default=5, ge=1, le=10)
    include_inferred: bool = True
    auto_detect_entry_points: bool = True
    run_async: bool = False


class AttackPathAnalysisRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    triggered_by: uuid.UUID | None
    celery_task_id: str | None
    status: str
    methodology_version: str
    max_hops: int
    max_paths_per_pair: int
    include_inferred: bool
    entry_point_count: int
    crown_jewel_count: int
    candidate_path_count: int
    critical_path_count: int
    high_path_count: int
    chokepoint_count: int
    summary_json: dict[str, Any]
    error_message: str | None
    started_at: datetime | None
    completed_at: datetime | None
    duration_ms: int | None
    created_at: datetime


class AttackPathStepOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    step_order: int
    source_node_id: uuid.UUID
    target_node_id: uuid.UUID
    source_display_name: str
    source_entity_type: str
    target_display_name: str
    target_entity_type: str
    graph_edge_id: uuid.UUID | None
    relationship_type: str
    transition_type: str
    observed_status: str
    confidence: float
    step_weight: float
    vulnerability_id: uuid.UUID | None
    cve_id: str | None
    mitre_technique_ids: list[str]
    evidence_refs_json: list[dict[str, Any]]
    preconditions_json: list[str]
    limitations_json: list[str]
    explanation: str


class AttackPathSummaryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    analysis_run_id: uuid.UUID
    path_signature: str
    title: str
    entry_node_id: uuid.UUID
    target_node_id: uuid.UUID
    entry_display_name: str
    target_display_name: str
    hop_count: int
    overall_risk_score: float
    risk_level: str
    confidence_score: float
    evidence_coverage_pct: float
    path_classification: str
    contains_inferred_edges: bool
    has_missing_evidence: bool
    methodology_version: str
    score_breakdown_json: dict[str, Any]
    created_at: datetime


class AttackPathListResponse(BaseModel):
    analysis_run: AttackPathAnalysisRunOut | None
    items: list[AttackPathSummaryOut]
    total: int
    page: int
    page_size: int


class ChokepointOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    analysis_run_id: uuid.UUID
    graph_node_id: uuid.UUID
    node_display_name: str
    entity_type: str
    paths_through_count: int
    critical_paths_count: int
    high_risk_paths_count: int
    total_path_share_pct: float
    downstream_crown_jewels_count: int
    associated_vuln_count: int
    chokepoint_score: float
    reason: str
    remediation_impact_note: str
    mitigated_path_ids_json: list[str]
    created_at: datetime


class RemediationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    analysis_run_id: uuid.UUID
    attack_path_id: uuid.UUID | None
    chokepoint_id: uuid.UUID | None
    recommendation_category: str
    action_type: str
    title: str
    description: str
    target_node_id: uuid.UUID | None
    target_display_name: str | None
    vulnerability_id: uuid.UUID | None
    impacted_paths_count: int
    priority_rank: int
    evidence_refs_json: list[dict[str, Any]]
    non_destructive_note: str
    created_at: datetime


class AttackPathDetailOut(AttackPathSummaryOut):
    explanation_json: dict[str, Any]
    missing_information_json: list[str]
    evidence_summary_json: list[dict[str, Any]]
    remediation_summary_json: list[dict[str, Any]]
    steps: list[AttackPathStepOut]
    chokepoints: list[ChokepointOut]
    remediations: list[RemediationOut]


class AttackPathExplanationResponse(BaseModel):
    path_id: uuid.UUID
    title: str
    methodology_version: str
    path_classification: str
    confidence_score: float
    disclaimer: str
    explanation: dict[str, Any]
    missing_information: list[str]
    steps: list[AttackPathStepOut]


class AttackPathRiskBreakdownResponse(BaseModel):
    path_id: uuid.UUID
    title: str
    methodology_version: str
    overall_risk_score: float
    risk_level: str
    confidence_score: float
    evidence_coverage_pct: float
    score_disclaimer: str
    score_breakdown: dict[str, Any]
    missing_information: list[str]


class AttackPathDashboardResponse(BaseModel):
    latest_run: AttackPathAnalysisRunOut | None
    candidate_paths_count: int
    critical_paths_count: int
    high_paths_count: int
    medium_paths_count: int
    low_paths_count: int
    exposed_entry_points_count: int
    crown_jewels_count: int
    crown_jewels_at_risk_count: int
    chokepoints_count: int
    risk_distribution: dict[str, int]
    classification_distribution: dict[str, int]
    highest_risk_paths: list[AttackPathSummaryOut]
    top_chokepoints: list[ChokepointOut]
    top_remediations: list[RemediationOut]
    methodology_version: str
    score_disclaimer: str
