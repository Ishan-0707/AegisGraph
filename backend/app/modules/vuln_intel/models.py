"""SQLAlchemy models for Threat Intelligence catalogs, canonical vulnerabilities, and triage."""

import uuid
from datetime import date, datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base

PRIORITY_LEVELS = ("critical", "high", "medium", "low", "unrated")
TRIAGE_STATUSES = (
    "new",
    "acknowledged",
    "in_progress",
    "resolved",
    "accepted_risk",
    "false_positive",
)
ENRICHMENT_STATUSES = ("pending", "enriched", "partial", "not_applicable", "unavailable")
TRIAGE_EVENT_TYPES = (
    "status_change",
    "assignment",
    "note",
    "remediation_update",
    "risk_acceptance",
)
INTEL_PROVIDERS = ("all", "nvd", "kev", "epss", "attack")
INTEL_SYNC_STATUSES = ("queued", "running", "completed", "partial", "failed")


class CveCatalog(Base):
    """Global NVD CVE 2.0 metadata cache and provenance snapshot."""

    __tablename__ = "cve_catalog"
    __table_args__ = (
        CheckConstraint(
            "source_status IN ('available', 'not_found', 'error')",
            name="ck_cve_catalog_source_status",
        ),
        Index("ix_cve_catalog_fetched_at", "fetched_at"),
    )

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_modified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    cvss_v3_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_v3_severity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    cvss_v3_vector: Mapped[str | None] = mapped_column(String(128), nullable=True)
    cvss_source: Mapped[str | None] = mapped_column(String(64), nullable=True)
    weakness_cwe_ids: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    affected_cpes: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    reference_urls: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    raw_payload: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    source_status: Mapped[str] = mapped_column(String(24), nullable=False, default="available")
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class KevEntry(Base):
    """Global CISA Known Exploited Vulnerabilities (KEV) catalog entry."""

    __tablename__ = "kev_entries"
    __table_args__ = (
        Index("ix_kev_entries_date_added", "date_added"),
        Index("ix_kev_entries_fetched_at", "fetched_at"),
    )

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    vendor_project: Mapped[str | None] = mapped_column(String(160), nullable=True)
    product: Mapped[str | None] = mapped_column(String(160), nullable=True)
    vulnerability_name: Mapped[str] = mapped_column(String(300), nullable=False)
    date_added: Mapped[date | None] = mapped_column(Date, nullable=True)
    short_description: Mapped[str | None] = mapped_column(Text, nullable=True)
    required_action: Mapped[str | None] = mapped_column(Text, nullable=True)
    due_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    known_ransomware_campaign_use: Mapped[str | None] = mapped_column(String(32), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    reference_urls: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    catalog_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class EpssScore(Base):
    """Latest FIRST EPSS probability and percentile score per CVE."""

    __tablename__ = "epss_scores"
    __table_args__ = (Index("ix_epss_scores_fetched_at", "fetched_at"),)

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    epss_probability: Mapped[float] = mapped_column(Float, nullable=False)
    epss_percentile: Mapped[float] = mapped_column(Float, nullable=False)
    score_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    model_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class EpssObservation(Base):
    """Historical FIRST EPSS observations preserving prior score dates."""

    __tablename__ = "epss_observations"
    __table_args__ = (
        UniqueConstraint("cve_id", "score_date", name="uq_epss_obs_cve_date"),
        Index("ix_epss_obs_cve", "cve_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False)
    epss_probability: Mapped[float] = mapped_column(Float, nullable=False)
    epss_percentile: Mapped[float] = mapped_column(Float, nullable=False)
    score_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class MitreTechnique(Base):
    """MITRE ATT&CK technique reference catalog."""

    __tablename__ = "mitre_techniques"
    __table_args__ = (
        CheckConstraint(
            "source IN ('mitre_stix', 'curated_baseline')",
            name="ck_mitre_techniques_source",
        ),
    )

    technique_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    tactic_names: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    reference_urls: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    platforms: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    is_subtechnique: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="curated_baseline")
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class IntelSyncRun(Base):
    """Observable background or manual threat-intelligence synchronization execution."""

    __tablename__ = "intel_sync_runs"
    __table_args__ = (
        CheckConstraint(
            "provider IN ('all', 'nvd', 'kev', 'epss', 'attack')",
            name="ck_intel_sync_runs_provider",
        ),
        CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'partial', 'failed')",
            name="ck_intel_sync_runs_status",
        ),
        Index("ix_intel_sync_runs_ws_created", "workspace_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )
    triggered_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    provider: Mapped[str] = mapped_column(String(24), nullable=False, default="all")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="queued")
    requested_cve_ids: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    records_updated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    provider_statuses: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class VulnerabilityFinding(Base):
    """Canonical deduplicated, enriched, and prioritized workspace vulnerability."""

    __tablename__ = "vulnerability_findings"
    __table_args__ = (
        UniqueConstraint("workspace_id", "fingerprint", name="uq_vuln_findings_ws_fingerprint"),
        CheckConstraint(
            "scanner_severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_vuln_findings_scanner_severity",
        ),
        CheckConstraint(
            "priority_level IN ('critical', 'high', 'medium', 'low', 'unrated')",
            name="ck_vuln_findings_priority_level",
        ),
        CheckConstraint(
            "triage_status IN ('new', 'acknowledged', 'in_progress', 'resolved', "
            "'accepted_risk', 'false_positive')",
            name="ck_vuln_findings_triage_status",
        ),
        CheckConstraint(
            "enrichment_status IN ('pending', 'enriched', 'partial', "
            "'not_applicable', 'unavailable')",
            name="ck_vuln_findings_enrichment_status",
        ),
        Index("ix_vuln_findings_ws_priority", "workspace_id", "priority_score"),
        Index("ix_vuln_findings_ws_level", "workspace_id", "priority_level"),
        Index("ix_vuln_findings_ws_triage", "workspace_id", "triage_status"),
        Index("ix_vuln_findings_ws_kev", "workspace_id", "is_kev"),
        Index("ix_vuln_findings_ws_cve", "workspace_id", "primary_cve_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("assets.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    primary_scanner: Mapped[str] = mapped_column(String(32), nullable=False)
    rule_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    scanner_severity: Mapped[str] = mapped_column(String(16), nullable=False)
    file_path: Mapped[str | None] = mapped_column(String(500), nullable=True)
    line_start: Mapped[int | None] = mapped_column(Integer, nullable=True)
    package_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    package_version: Mapped[str | None] = mapped_column(String(120), nullable=True)
    fixed_version: Mapped[str | None] = mapped_column(String(120), nullable=True)
    cve_ids: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    primary_cve_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cwe_ids: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    remediation: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Threat intel enrichment summary (raw values preserved separately from derived priority)
    enrichment_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="pending"
    )
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_severity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(128), nullable=True)
    epss_probability: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_score_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    is_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    kev_date_added: Mapped[date | None] = mapped_column(Date, nullable=True)
    kev_due_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    mitre_technique_ids: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    enrichment_sources: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    last_enriched_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Derived prioritization (explicitly distinct from CVSS/EPSS/KEV)
    priority_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    priority_level: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    priority_explanation: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)

    # Triage & lifecycle state
    triage_status: Mapped[str] = mapped_column(String(24), nullable=False, default="new")
    assigned_to_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )
    remediation_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    accepted_risk_justification: Mapped[str | None] = mapped_column(Text, nullable=True)
    accepted_risk_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    triaged_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    triaged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    observation_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class VulnerabilityObservation(Base):
    """Links individual Phase 3 scanner findings to canonical VulnerabilityFinding rows."""

    __tablename__ = "vulnerability_observations"
    __table_args__ = (
        UniqueConstraint("security_finding_id", name="uq_vuln_obs_sec_finding"),
        Index("ix_vuln_obs_vuln_id", "vulnerability_id"),
        Index("ix_vuln_obs_ws_scan", "workspace_id", "scan_job_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("vulnerability_findings.id", ondelete="CASCADE"),
        nullable=False,
    )
    security_finding_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("security_findings.id", ondelete="CASCADE"),
        nullable=False,
    )
    scan_job_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scan_jobs.id", ondelete="CASCADE"),
        nullable=False,
    )
    scanner_execution_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scanner_executions.id", ondelete="CASCADE"),
        nullable=False,
    )
    source_scanner: Mapped[str] = mapped_column(String(32), nullable=False)
    rule_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    raw_severity: Mapped[str] = mapped_column(String(16), nullable=False)
    evidence_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    raw_source_ref: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class VulnerabilityAttackTechnique(Base):
    """Defensible CWE/CVE-grounded MITRE ATT&CK technique association."""

    __tablename__ = "vulnerability_attack_techniques"
    __table_args__ = (
        UniqueConstraint("vulnerability_id", "technique_id", name="uq_vuln_attack_tech_link"),
        Index("ix_vuln_attack_ws_vuln", "workspace_id", "vulnerability_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("vulnerability_findings.id", ondelete="CASCADE"),
        nullable=False,
    )
    technique_id: Mapped[str] = mapped_column(
        String(32),
        ForeignKey("mitre_techniques.technique_id", ondelete="CASCADE"),
        nullable=False,
    )
    mapping_source: Mapped[str] = mapped_column(String(48), nullable=False)
    confidence_basis: Mapped[str] = mapped_column(String(64), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class VulnerabilityTriageEvent(Base):
    """Immutable triage lifecycle history, assignments, and investigation notes."""

    __tablename__ = "vulnerability_triage_events"
    __table_args__ = (
        CheckConstraint(
            "event_type IN ('status_change', 'assignment', 'note', "
            "'remediation_update', 'risk_acceptance')",
            name="ck_vuln_triage_events_type",
        ),
        Index("ix_vuln_triage_events_vuln_created", "vulnerability_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("vulnerability_findings.id", ondelete="CASCADE"),
        nullable=False,
    )
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    from_status: Mapped[str | None] = mapped_column(String(24), nullable=True)
    to_status: Mapped[str | None] = mapped_column(String(24), nullable=True)
    assigned_to_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    comment: Mapped[str | None] = mapped_column(Text, nullable=True)
    metadata_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
