"""Pydantic schemas for the Evidence-Backed Security Reporting Engine."""

import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

ReportType = Literal[
    "workspace_posture",
    "vulnerability_remediation",
    "attack_path_exposure",
    "threat_detection_analytics",
    "threat_intel_correlation",
    "investigation_report",
    "simulation_comparison",
]
ReportFormat = Literal["json", "pdf", "markdown"]


class GenerateReportRequest(BaseModel):
    report_type: ReportType
    title: str | None = Field(default=None, min_length=3, max_length=240)
    report_format: ReportFormat = "pdf"
    scope_summary: str | None = Field(default=None, max_length=500)
    period_start: datetime | None = None
    period_end: datetime | None = None
    investigation_id: uuid.UUID | None = None
    simulation_id: uuid.UUID | None = None
    run_async: bool = False

    @field_validator("period_start", "period_end", mode="after")
    @classmethod
    def _normalize_period_utc(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


class GeneratedReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    created_by: uuid.UUID | None
    investigation_id: uuid.UUID | None
    simulation_id: uuid.UUID | None
    celery_task_id: str | None
    report_type: str
    title: str
    report_format: str
    scope_summary: str
    period_start: datetime | None
    period_end: datetime | None
    status: str
    content_json: dict[str, Any]
    sha256_hash: str | None
    methodology_note: str
    limitations_json: list[str]
    error_message: str | None
    generated_at: datetime | None
    created_at: datetime
    updated_at: datetime


class GeneratedReportListResponse(BaseModel):
    items: list[GeneratedReportOut]
    total: int
    limit: int
    offset: int


class ReportTemplateInfo(BaseModel):
    report_type: ReportType
    title: str
    audience: str
    description: str
    requires_investigation: bool = False
    requires_simulation: bool = False
