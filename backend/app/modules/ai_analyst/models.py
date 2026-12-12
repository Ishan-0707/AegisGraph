"""SQLAlchemy models for Phase 8 Threat Intel Correlation, pgvector RAG, and AI Analyst."""

import uuid
from datetime import datetime

from pgvector.sqlalchemy import Vector
from sqlalchemy import (
    Boolean,
    CheckConstraint,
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

EMBEDDING_DIM = 384

CORRELATION_TYPES = (
    "kev_on_attack_path",
    "ml_anomaly_on_vulnerable_asset",
    "behavioral_burst_with_exposed_service",
    "chokepoint_multi_signal",
    "cve_to_attack_campaign_context",
)
EVIDENCE_CLASSIFICATIONS = (
    "verified_intelligence",
    "inferred_association",
    "contextual_intelligence",
)
CORRELATION_STATUSES = ("active", "acknowledged", "mitigated", "dismissed")
KNOWLEDGE_SOURCE_TYPES = (
    "asset",
    "vulnerability",
    "finding",
    "attack_path",
    "detection",
    "correlation",
    "mitre_technique",
)
ANALYST_ROLES = ("user", "assistant")
ANALYST_RESPONSE_MODES = ("llm", "extractive_fallback", "insufficient_evidence", "error")


class IntelThreatContext(Base):
    """Global MITRE ATT&CK STIX intrusion-set and campaign reference context per technique."""

    __tablename__ = "intel_threat_contexts"
    __table_args__ = (
        UniqueConstraint(
            "technique_id",
            "stix_object_type",
            "external_id",
            name="uq_intel_threat_ctx_tech_obj_ext",
        ),
        CheckConstraint(
            "stix_object_type IN ('intrusion_set', 'campaign')",
            name="ck_intel_threat_ctx_type",
        ),
        Index("ix_intel_threat_ctx_tech", "technique_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    technique_id: Mapped[str] = mapped_column(String(32), nullable=False)
    stix_object_type: Mapped[str] = mapped_column(String(24), nullable=False)
    external_id: Mapped[str] = mapped_column(String(48), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    reference_urls: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="mitre_stix")
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class CorrelationSyncRun(Base):
    """Observable execution history for workspace threat correlation and feed freshness checks."""

    __tablename__ = "correlation_sync_runs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'partial', 'failed')",
            name="ck_correlation_sync_runs_status",
        ),
        Index("ix_correlation_sync_ws_created", "workspace_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    triggered_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    celery_task_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="queued")
    include_external_refresh: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    correlations_created: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    correlations_updated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    provider_statuses: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    stale_warnings: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ThreatCorrelation(Base):
    """Deduplicated multi-signal correlation across vulns, KEV/EPSS/ATT&CK, ML, and attack paths."""

    __tablename__ = "threat_correlations"
    __table_args__ = (
        UniqueConstraint(
            "workspace_id", "correlation_fingerprint", name="uq_threat_correlations_ws_fp"
        ),
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_threat_correlations_severity",
        ),
        CheckConstraint(
            "confidence >= 0.0 AND confidence <= 1.0",
            name="ck_threat_correlations_conf",
        ),
        CheckConstraint(
            "evidence_classification IN ('verified_intelligence', "
            "'inferred_association', 'contextual_intelligence')",
            name="ck_threat_correlations_cls",
        ),
        CheckConstraint(
            "status IN ('active', 'acknowledged', 'mitigated', 'dismissed')",
            name="ck_threat_correlations_status",
        ),
        Index("ix_threat_correlations_ws_sev", "workspace_id", "severity", "confidence"),
        Index("ix_threat_correlations_ws_status", "workspace_id", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    correlation_fingerprint: Mapped[str] = mapped_column(String(128), nullable=False)
    correlation_type: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(320), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    evidence_classification: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="active")
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True
    )
    vulnerability_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("vulnerability_findings.id", ondelete="SET NULL"),
        nullable=True,
    )
    detection_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("threat_detections.id", ondelete="SET NULL"),
        nullable=True,
    )
    attack_path_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("attack_paths.id", ondelete="SET NULL"), nullable=True
    )
    cve_ids_json: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    mitre_technique_ids_json: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    threat_actors_json: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    evidence_refs_json: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    provenance_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    analyst_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    source_freshness_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class KnowledgeEmbedding(Base):
    """Workspace-scoped pgvector embeddings for grounded AI Security Analyst retrieval."""

    __tablename__ = "knowledge_embeddings"
    __table_args__ = (
        UniqueConstraint("workspace_id", "doc_fingerprint", name="uq_knowledge_embeddings_ws_fp"),
        CheckConstraint(
            "source_type IN ('asset', 'vulnerability', 'finding', 'attack_path', "
            "'detection', 'correlation', 'mitre_technique')",
            name="ck_knowledge_embeddings_source_type",
        ),
        Index("ix_knowledge_embeddings_ws_src", "workspace_id", "source_type"),
        Index("ix_knowledge_embeddings_ws_cit", "workspace_id", "citation_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    doc_fingerprint: Mapped[str] = mapped_column(String(128), nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    source_id: Mapped[str] = mapped_column(String(128), nullable=False)
    citation_id: Mapped[str] = mapped_column(String(48), nullable=False)
    chunk_index: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    title: Mapped[str] = mapped_column(String(320), nullable=False)
    chunk_text: Mapped[str] = mapped_column(Text, nullable=False)
    is_verified_fact: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    metadata_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    embedding: Mapped[list[float]] = mapped_column(Vector(EMBEDDING_DIM), nullable=False)
    indexed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class AnalystSession(Base):
    """Persistent workspace-scoped AI Security Analyst investigation thread."""

    __tablename__ = "analyst_sessions"
    __table_args__ = (
        CheckConstraint("status IN ('active', 'archived')", name="ck_analyst_sessions_status"),
        Index("ix_analyst_sessions_ws_updated", "workspace_id", "updated_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    focus_entity_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    focus_entity_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    summary_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class AnalystMessage(Base):
    """Persisted AI Security Analyst conversation message with citations & grounding audit."""

    __tablename__ = "analyst_messages"
    __table_args__ = (
        CheckConstraint("role IN ('user', 'assistant')", name="ck_analyst_messages_role"),
        CheckConstraint(
            "response_mode IN ('llm', 'extractive_fallback', 'insufficient_evidence', 'error')",
            name="ck_analyst_messages_mode",
        ),
        Index("ix_analyst_messages_session_created", "session_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    session_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("analyst_sessions.id", ondelete="CASCADE"),
        nullable=False,
    )
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    response_mode: Mapped[str] = mapped_column(
        String(24), nullable=False, default="extractive_fallback"
    )
    provider_name: Mapped[str | None] = mapped_column(String(48), nullable=True)
    model_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    citations_json: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    grounding_summary_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    recommendations_json: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    token_usage_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
