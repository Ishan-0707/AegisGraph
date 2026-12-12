"""Pydantic schemas for Investigation Management."""

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

InvestigationStatus = Literal["open", "in_progress", "contained", "resolved", "closed"]
InvestigationSeverity = Literal["critical", "high", "medium", "low", "info"]
InvestigationPriority = Literal["p1", "p2", "p3", "p4"]
LinkEntityType = Literal[
    "asset",
    "detection",
    "vulnerability",
    "attack_path",
    "correlation",
    "analyst_session",
    "simulation",
    "evidence",
]


class CreateInvestigationRequest(BaseModel):
    title: str = Field(min_length=3, max_length=240)
    description: str = Field(default="", max_length=4000)
    severity: InvestigationSeverity = "high"
    priority: InvestigationPriority = "p2"
    assigned_to_user_id: uuid.UUID | None = None
    analyst_session_id: uuid.UUID | None = None


class UpdateInvestigationRequest(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=240)
    description: str | None = Field(default=None, max_length=4000)
    severity: InvestigationSeverity | None = None
    priority: InvestigationPriority | None = None
    status: InvestigationStatus | None = None
    assigned_to_user_id: uuid.UUID | None = None
    conclusion: str | None = Field(default=None, max_length=4000)
    remediation_decision: str | None = Field(default=None, max_length=4000)


class LinkEntityRequest(BaseModel):
    entity_type: LinkEntityType
    entity_id: uuid.UUID


class AddInvestigationNoteRequest(BaseModel):
    note: str = Field(min_length=2, max_length=4000)


class InvestigationLinkOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    investigation_id: uuid.UUID
    entity_type: str
    entity_id: str
    display_label: str
    provenance_summary: str
    metadata_json: dict[str, Any]
    added_by: uuid.UUID | None
    created_at: datetime


class InvestigationActivityOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    investigation_id: uuid.UUID
    actor_user_id: uuid.UUID | None
    actor_email: str | None
    activity_type: str
    summary: str
    details_json: dict[str, Any]
    created_at: datetime


class InvestigationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    owner_user_id: uuid.UUID | None
    assigned_to_user_id: uuid.UUID | None
    analyst_session_id: uuid.UUID | None
    title: str
    description: str
    severity: str
    priority: str
    status: str
    conclusion: str | None
    remediation_decision: str | None
    closed_at: datetime | None
    created_at: datetime
    updated_at: datetime


class InvestigationDetailOut(InvestigationOut):
    links: list[InvestigationLinkOut] = Field(default_factory=list)
    activities: list[InvestigationActivityOut] = Field(default_factory=list)
    evidence_count: int = 0


class InvestigationListResponse(BaseModel):
    items: list[InvestigationOut]
    total: int
    limit: int
    offset: int


class InvestigationOverviewResponse(BaseModel):
    total: int
    by_status: dict[str, int]
    by_severity: dict[str, int]
    linkable_entities: dict[str, list[dict[str, Any]]]


class InvestigationAiSummaryResponse(BaseModel):
    investigation_id: uuid.UUID
    response_mode: str
    provider: str
    summary: str
    generated_at: datetime
