"""Pydantic schemas for security ingestion, scans, packages, and findings."""

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

ArtifactSourceType = Literal[
    "file_upload",
    "archive_upload",
    "sbom_upload",
    "scanner_report_upload",
    "repository",
]
ScannerName = Literal["semgrep", "osv-scanner", "trivy"]
ScanStatus = Literal[
    "queued",
    "running",
    "completed",
    "completed_with_errors",
    "failed",
    "cancelled",
]
ExecutionStatus = Literal[
    "queued",
    "running",
    "succeeded",
    "failed",
    "timed_out",
    "skipped",
    "cancelled",
]
FindingSeverity = Literal["critical", "high", "medium", "low", "info"]


class ScannerInfoOut(BaseModel):
    """Availability and version status of a single scanner binary."""

    name: ScannerName
    available: bool
    version: str | None = None
    binary_path: str | None = None
    capabilities: list[str]
    error: str | None = None


class ScannersStatusResponse(BaseModel):
    """Worker and scanner binary availability snapshot."""

    worker_online: bool
    checked_at: datetime | None = None
    source: Literal["worker_cache", "local_probe"]
    scanners: list[ScannerInfoOut]


class RepositoryRegisterRequest(BaseModel):
    """Register an authorized HTTPS repository target for ingestion."""

    repository_url: str = Field(min_length=12, max_length=500)
    git_ref: str | None = Field(default=None, max_length=120)
    asset_id: uuid.UUID | None = None

    @field_validator("repository_url")
    @classmethod
    def clean_url(cls, value: str) -> str:
        return value.strip()

    @field_validator("git_ref")
    @classmethod
    def clean_ref(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class IngestionArtifactOut(BaseModel):
    """Serialized ingestion artifact metadata (excludes internal filesystem storage_path)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    asset_id: uuid.UUID | None
    uploaded_by: uuid.UUID | None
    source_type: ArtifactSourceType
    original_filename: str | None
    repository_url: str | None
    git_ref: str | None
    content_type: str | None
    sha256: str | None
    size_bytes: int | None
    sbom_format: str | None
    validation_status: str
    validation_error: str | None
    metadata_json: dict[str, Any]
    created_at: datetime


class ScanCreateRequest(BaseModel):
    """Trigger an asynchronous scan job on an ingested artifact."""

    artifact_id: uuid.UUID
    asset_id: uuid.UUID | None = None
    scanners: list[ScannerName] = Field(min_length=1, max_length=3)

    @field_validator("scanners")
    @classmethod
    def deduplicate_scanners(cls, value: list[ScannerName]) -> list[ScannerName]:
        deduped: list[ScannerName] = []
        for s in value:
            if s not in deduped:
                deduped.append(s)
        return deduped


class ScannerExecutionOut(BaseModel):
    """Detailed execution telemetry for a single scanner within a scan job."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_job_id: uuid.UUID
    scanner_name: ScannerName
    scanner_version: str | None
    status: ExecutionStatus
    exit_code: int | None
    command_summary: str | None
    stdout_excerpt: str | None
    stderr_excerpt: str | None
    findings_count: int
    error_message: str | None
    duration_ms: int | None
    started_at: datetime | None
    completed_at: datetime | None


class ScanJobOut(BaseModel):
    """Scan job summary record."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    asset_id: uuid.UUID | None
    artifact_id: uuid.UUID | None
    created_by: uuid.UUID | None
    celery_task_id: str | None
    scanners_requested: list[str]
    status: ScanStatus
    total_findings: int
    error_message: str | None
    started_at: datetime | None
    completed_at: datetime | None
    duration_ms: int | None
    created_at: datetime
    updated_at: datetime


class ScanJobDetailOut(ScanJobOut):
    """Detailed scan job including per-scanner execution records and artifact info."""

    executions: list[ScannerExecutionOut] = Field(default_factory=list)
    artifact: IngestionArtifactOut | None = None


class ScanJobListResponse(BaseModel):
    """Paginated scan jobs list."""

    items: list[ScanJobOut]
    total: int
    page: int
    page_size: int


class AssetPackageOut(BaseModel):
    """Extracted SBOM or dependency package record."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    asset_id: uuid.UUID | None
    scan_job_id: uuid.UUID
    artifact_id: uuid.UUID | None
    name: str
    version: str | None
    ecosystem: str | None
    purl: str | None
    license: str | None
    source_format: str
    created_at: datetime


class AssetPackageListResponse(BaseModel):
    """Paginated packages list."""

    items: list[AssetPackageOut]
    total: int
    page: int
    page_size: int


class SecurityFindingOut(BaseModel):
    """Normalized Phase 3 security finding."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    scan_job_id: uuid.UUID
    scanner_execution_id: uuid.UUID
    asset_id: uuid.UUID | None
    artifact_id: uuid.UUID | None
    source_scanner: ScannerName
    rule_id: str | None
    title: str
    description: str | None
    severity: FindingSeverity
    file_path: str | None
    line_start: int | None
    line_end: int | None
    package_name: str | None
    package_version: str | None
    fixed_version: str | None
    cve_ids: list[str]
    cwe_ids: list[str]
    evidence_json: dict[str, Any]
    remediation: str | None
    raw_source_ref: dict[str, Any]
    fingerprint: str
    detected_at: datetime
    created_at: datetime


class FindingsSummary(BaseModel):
    """Workspace-scoped normalized findings counts."""

    total: int
    by_severity: dict[str, int]
    by_scanner: dict[str, int]


class SecurityFindingListResponse(BaseModel):
    """Paginated normalized findings list with workspace summary."""

    items: list[SecurityFindingOut]
    total: int
    page: int
    page_size: int
    summary: FindingsSummary
