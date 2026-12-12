"""Pydantic schemas for Evidence Management & Chain-of-Custody."""

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

EvidenceType = Literal[
    "file_artifact",
    "scanner_output",
    "log_export",
    "config_snapshot",
    "entity_reference",
    "network_capture_meta",
    "analyst_export",
]

EvidenceClassification = Literal[
    "verified_observation",
    "supporting_artifact",
    "external_intelligence",
    "simulated_output",
]


class CreateReferenceEvidenceRequest(BaseModel):
    title: str = Field(min_length=3, max_length=240)
    description: str | None = Field(default=None, max_length=2000)
    evidence_type: EvidenceType = "entity_reference"
    classification: EvidenceClassification = "verified_observation"
    investigation_id: uuid.UUID | None = None
    source_ref_type: str = Field(min_length=2, max_length=48)
    source_ref_id: str = Field(min_length=1, max_length=64)
    metadata: dict[str, Any] = Field(default_factory=dict)


class EvidenceCustodyEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    evidence_id: uuid.UUID
    actor_user_id: uuid.UUID | None
    actor_email: str | None
    action: str
    sha256_observed: str | None
    notes: str | None
    ip_address: str | None
    created_at: datetime


class EvidenceRecordOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    investigation_id: uuid.UUID | None
    uploaded_by: uuid.UUID | None
    uploaded_by_email: str | None
    title: str
    description: str | None
    evidence_type: str
    classification: str
    source_ref_type: str | None
    source_ref_id: str | None
    original_filename: str | None
    content_type: str | None
    size_bytes: int | None
    sha256_hash: str | None
    integrity_status: str
    metadata_json: dict[str, Any]
    collected_at: datetime
    created_at: datetime
    updated_at: datetime


class EvidenceDetailOut(EvidenceRecordOut):
    custody_events: list[EvidenceCustodyEventOut] = Field(default_factory=list)
    integrity_disclaimer: str


class EvidenceListResponse(BaseModel):
    items: list[EvidenceRecordOut]
    total: int
    limit: int
    offset: int


class EvidenceVerifyResponse(BaseModel):
    evidence_id: uuid.UUID
    integrity_status: str
    recorded_sha256: str | None
    computed_sha256: str | None
    matched: bool
    verified_at: datetime
    disclaimer: str
