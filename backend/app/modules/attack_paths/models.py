"""SQLAlchemy models for Phase 6A Attack Path Analysis & Risk Engine."""

import uuid
from datetime import datetime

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

METHODOLOGY_VERSION = "ap-risk-v1.0"

EXPOSURE_TYPES = (
    "internet_facing",
    "exposed_service",
    "vulnerable_app",
    "kev_vulnerability",
    "high_priority_vuln",
    "network_edge",
    "manual",
)

CLASSIFICATION_SOURCES = ("auto_rule", "manual")
SENSITIVITY_TIERS = ("tier_1", "tier_2", "tier_3")
ANALYSIS_STATUSES = ("queued", "running", "completed", "failed")
PATH_RISK_LEVELS = ("critical", "high", "medium", "low")
PATH_CLASSIFICATIONS = ("evidence_supported", "inferred_assisted", "incomplete_evidence")
REMEDIATION_CATEGORIES = ("evidence_supported", "best_practice")
REMEDIATION_ACTION_TYPES = (
    "patch_dependency",
    "upgrade_package",
    "remove_exposure",
    "reduce_permissions",
    "restrict_access",
    "review_relationship",
    "improve_visibility",
)


class EntryPointClassification(Base):
    """Workspace-scoped attack-surface entry-point classification."""

    __tablename__ = "entry_point_classifications"
    __table_args__ = (
        UniqueConstraint("workspace_id", "node_key", name="uq_entry_points_ws_node_key"),
        CheckConstraint(
            "exposure_type IN ('internet_facing', 'exposed_service', 'vulnerable_app', "
            "'kev_vulnerability', 'high_priority_vuln', 'network_edge', 'manual')",
            name="ck_entry_points_exposure_type",
        ),
        CheckConstraint(
            "classification_source IN ('auto_rule', 'manual')",
            name="ck_entry_points_source",
        ),
        CheckConstraint(
            "confidence >= 0.0 AND confidence <= 1.0",
            name="ck_entry_points_confidence",
        ),
        Index("ix_entry_points_ws_active", "workspace_id", "is_entry_point"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    graph_node_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("graph_nodes.id", ondelete="SET NULL"),
        nullable=True,
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("assets.id", ondelete="CASCADE"),
        nullable=True,
    )
    node_key: Mapped[str] = mapped_column(String(255), nullable=False)
    display_name: Mapped[str] = mapped_column(String(300), nullable=False)
    classification_source: Mapped[str] = mapped_column(
        String(24), nullable=False, default="auto_rule"
    )
    is_entry_point: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    exposure_type: Mapped[str] = mapped_column(
        String(32), nullable=False, default="vulnerable_app"
    )
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.75)
    classified_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class CrownJewelDesignation(Base):
    """Explicit or policy-backed high-value target designation within a workspace."""

    __tablename__ = "crown_jewel_designations"
    __table_args__ = (
        UniqueConstraint("workspace_id", "node_key", name="uq_crown_jewels_ws_node_key"),
        CheckConstraint(
            "sensitivity_tier IN ('tier_1', 'tier_2', 'tier_3')",
            name="ck_crown_jewels_sensitivity_tier",
        ),
        CheckConstraint(
            "designation_source IN ('auto_rule', 'manual')",
            name="ck_crown_jewels_source",
        ),
        Index("ix_crown_jewels_ws_active", "workspace_id", "is_crown_jewel"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    graph_node_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("graph_nodes.id", ondelete="SET NULL"),
        nullable=True,
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("assets.id", ondelete="CASCADE"),
        nullable=True,
    )
    node_key: Mapped[str] = mapped_column(String(255), nullable=False)
    display_name: Mapped[str] = mapped_column(String(300), nullable=False)
    designation_source: Mapped[str] = mapped_column(String(24), nullable=False, default="manual")
    is_crown_jewel: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    sensitivity_tier: Mapped[str] = mapped_column(String(16), nullable=False, default="tier_1")
    business_impact_note: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    designated_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class AttackPathAnalysisRun(Base):
    """Execution snapshot and parameters for workspace attack-path analysis."""

    __tablename__ = "attack_path_analysis_runs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed')",
            name="ck_attack_path_runs_status",
        ),
        Index("ix_attack_path_runs_ws_created", "workspace_id", "created_at"),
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
    methodology_version: Mapped[str] = mapped_column(
        String(32), nullable=False, default=METHODOLOGY_VERSION
    )
    max_hops: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    max_paths_per_pair: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    include_inferred: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    entry_point_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    crown_jewel_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    candidate_path_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    critical_path_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    high_path_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    chokepoint_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    summary_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class AttackPath(Base):
    """Persisted candidate attack path with transparent derived risk scoring & provenance."""

    __tablename__ = "attack_paths"
    __table_args__ = (
        UniqueConstraint("analysis_run_id", "path_signature", name="uq_attack_paths_run_signature"),
        CheckConstraint(
            "risk_level IN ('critical', 'high', 'medium', 'low')",
            name="ck_attack_paths_risk_level",
        ),
        CheckConstraint(
            "path_classification IN ('evidence_supported', 'inferred_assisted', "
            "'incomplete_evidence')",
            name="ck_attack_paths_classification",
        ),
        CheckConstraint(
            "overall_risk_score >= 0.0 AND overall_risk_score <= 100.0",
            name="ck_attack_paths_score_range",
        ),
        Index(
            "ix_attack_paths_ws_run_score",
            "workspace_id",
            "analysis_run_id",
            "overall_risk_score",
        ),
        Index("ix_attack_paths_ws_risk", "workspace_id", "risk_level"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    analysis_run_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("attack_path_analysis_runs.id", ondelete="CASCADE"),
        nullable=False,
    )
    path_signature: Mapped[str] = mapped_column(String(128), nullable=False)
    title: Mapped[str] = mapped_column(String(320), nullable=False)
    entry_node_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("graph_nodes.id", ondelete="CASCADE"),
        nullable=False,
    )
    target_node_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("graph_nodes.id", ondelete="CASCADE"),
        nullable=False,
    )
    entry_display_name: Mapped[str] = mapped_column(String(300), nullable=False)
    target_display_name: Mapped[str] = mapped_column(String(300), nullable=False)
    hop_count: Mapped[int] = mapped_column(Integer, nullable=False)
    overall_risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False)
    evidence_coverage_pct: Mapped[float] = mapped_column(Float, nullable=False)
    path_classification: Mapped[str] = mapped_column(String(32), nullable=False)
    contains_inferred_edges: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    has_missing_evidence: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    methodology_version: Mapped[str] = mapped_column(
        String(32), nullable=False, default=METHODOLOGY_VERSION
    )
    score_breakdown_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    explanation_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    missing_information_json: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    evidence_summary_json: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    remediation_summary_json: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class AttackPathStep(Base):
    """Single directed hop transition within a discovered candidate attack path."""

    __tablename__ = "attack_path_steps"
    __table_args__ = (
        UniqueConstraint("attack_path_id", "step_order", name="uq_attack_path_steps_order"),
        CheckConstraint(
            "observed_status IN ('observed', 'inferred')",
            name="ck_attack_path_steps_observed_status",
        ),
        Index("ix_attack_path_steps_path", "attack_path_id", "step_order"),
        Index("ix_attack_path_steps_ws_vuln", "workspace_id", "vulnerability_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    attack_path_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("attack_paths.id", ondelete="CASCADE"),
        nullable=False,
    )
    step_order: Mapped[int] = mapped_column(Integer, nullable=False)
    source_node_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("graph_nodes.id", ondelete="CASCADE"),
        nullable=False,
    )
    target_node_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("graph_nodes.id", ondelete="CASCADE"),
        nullable=False,
    )
    source_display_name: Mapped[str] = mapped_column(String(300), nullable=False)
    source_entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_display_name: Mapped[str] = mapped_column(String(300), nullable=False)
    target_entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    graph_edge_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("graph_edges.id", ondelete="SET NULL"),
        nullable=True,
    )
    relationship_type: Mapped[str] = mapped_column(String(48), nullable=False)
    transition_type: Mapped[str] = mapped_column(String(48), nullable=False)
    observed_status: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    step_weight: Mapped[float] = mapped_column(Float, nullable=False)
    vulnerability_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("vulnerability_findings.id", ondelete="SET NULL"),
        nullable=True,
    )
    cve_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    mitre_technique_ids: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    evidence_refs_json: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    preconditions_json: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    limitations_json: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)


class AttackPathChokepoint(Base):
    """Shared node intersecting multiple candidate attack paths with disruption potential."""

    __tablename__ = "attack_path_chokepoints"
    __table_args__ = (
        UniqueConstraint(
            "analysis_run_id",
            "graph_node_id",
            name="uq_attack_chokepoints_run_node",
        ),
        Index("ix_attack_chokepoints_ws_run", "workspace_id", "analysis_run_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    analysis_run_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("attack_path_analysis_runs.id", ondelete="CASCADE"),
        nullable=False,
    )
    graph_node_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("graph_nodes.id", ondelete="CASCADE"),
        nullable=False,
    )
    node_display_name: Mapped[str] = mapped_column(String(300), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    paths_through_count: Mapped[int] = mapped_column(Integer, nullable=False)
    critical_paths_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    high_risk_paths_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_path_share_pct: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    downstream_crown_jewels_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0
    )
    associated_vuln_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    chokepoint_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    remediation_impact_note: Mapped[str] = mapped_column(Text, nullable=False)
    mitigated_path_ids_json: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class AttackPathRemediation(Base):
    """Non-destructive defensive remediation recommendation linked to path evidence."""

    __tablename__ = "attack_path_remediations"
    __table_args__ = (
        CheckConstraint(
            "recommendation_category IN ('evidence_supported', 'best_practice')",
            name="ck_attack_remediations_category",
        ),
        CheckConstraint(
            "action_type IN ('patch_dependency', 'upgrade_package', 'remove_exposure', "
            "'reduce_permissions', 'restrict_access', 'review_relationship', 'improve_visibility')",
            name="ck_attack_remediations_action_type",
        ),
        Index("ix_attack_remediations_ws_run", "workspace_id", "analysis_run_id"),
        Index("ix_attack_remediations_path", "attack_path_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    analysis_run_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("attack_path_analysis_runs.id", ondelete="CASCADE"),
        nullable=False,
    )
    attack_path_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("attack_paths.id", ondelete="CASCADE"),
        nullable=True,
    )
    chokepoint_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("attack_path_chokepoints.id", ondelete="CASCADE"),
        nullable=True,
    )
    recommendation_category: Mapped[str] = mapped_column(String(24), nullable=False)
    action_type: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(280), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    target_node_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("graph_nodes.id", ondelete="SET NULL"),
        nullable=True,
    )
    target_display_name: Mapped[str | None] = mapped_column(String(300), nullable=True)
    vulnerability_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("vulnerability_findings.id", ondelete="SET NULL"),
        nullable=True,
    )
    impacted_paths_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    priority_rank: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    evidence_refs_json: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    non_destructive_note: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        default="Advisory recommendation only — no automated changes are applied.",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
