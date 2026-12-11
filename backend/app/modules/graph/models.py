"""SQLAlchemy models for persistent workspace cybersecurity knowledge graphs."""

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

GRAPH_NODE_TYPES = (
    "workspace",
    "asset",
    "user",
    "identity",
    "network_address",
    "software_package",
    "vulnerability",
    "detection",
    "finding",
    "repository",
    "sensitive_resource",
)

GRAPH_EDGE_TYPES = (
    "HAS_ASSET",
    "RUNS_PACKAGE",
    "HAS_VULNERABILITY",
    "AFFECTED_BY",
    "CONNECTS_TO",
    "ASSOCIATED_WITH",
    "AUTHENTICATES_TO",
    "HAS_PERMISSION",
    "ACCESSES",
    "TRIGGERED",
    "OBSERVED_ON",
    "CONTAINS",
    "DEPENDS_ON",
)

EDGE_CLASSIFICATIONS = ("observed", "inferred")
GRAPH_SYNC_STATUSES = ("queued", "running", "completed", "failed")


class GraphNode(Base):
    """Persistent workspace-scoped cybersecurity graph node referencing canonical records."""

    __tablename__ = "graph_nodes"
    __table_args__ = (
        UniqueConstraint("workspace_id", "node_key", name="uq_graph_nodes_ws_key"),
        CheckConstraint(
            "entity_type IN ('workspace', 'asset', 'user', 'identity', 'network_address', "
            "'software_package', 'vulnerability', 'detection', 'finding', 'repository', "
            "'sensitive_resource')",
            name="ck_graph_nodes_entity_type",
        ),
        Index("ix_graph_nodes_ws_type", "workspace_id", "entity_type"),
        Index("ix_graph_nodes_ws_active", "workspace_id", "is_active"),
        Index("ix_graph_nodes_ws_source", "workspace_id", "source_table", "source_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    node_key: Mapped[str] = mapped_column(String(255), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    display_name: Mapped[str] = mapped_column(String(300), nullable=False)
    source_table: Mapped[str] = mapped_column(String(64), nullable=False)
    source_id: Mapped[str] = mapped_column(String(160), nullable=False)
    attributes_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    provenance_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class GraphEdge(Base):
    """Persistent typed directed relationship preserving provenance and evidence."""

    __tablename__ = "graph_edges"
    __table_args__ = (
        UniqueConstraint(
            "workspace_id",
            "source_node_id",
            "target_node_id",
            "relationship_type",
            name="uq_graph_edges_ws_src_tgt_rel",
        ),
        CheckConstraint(
            "relationship_type IN ('HAS_ASSET', 'RUNS_PACKAGE', 'HAS_VULNERABILITY', "
            "'AFFECTED_BY', 'CONNECTS_TO', 'ASSOCIATED_WITH', 'AUTHENTICATES_TO', "
            "'HAS_PERMISSION', 'ACCESSES', 'TRIGGERED', 'OBSERVED_ON', 'CONTAINS', "
            "'DEPENDS_ON')",
            name="ck_graph_edges_relationship_type",
        ),
        CheckConstraint(
            "classification IN ('observed', 'inferred')",
            name="ck_graph_edges_classification",
        ),
        CheckConstraint(
            "confidence IS NULL OR (confidence >= 0.0 AND confidence <= 1.0)",
            name="ck_graph_edges_confidence_range",
        ),
        Index("ix_graph_edges_ws_rel", "workspace_id", "relationship_type"),
        Index("ix_graph_edges_ws_active", "workspace_id", "is_active"),
        Index("ix_graph_edges_src", "source_node_id"),
        Index("ix_graph_edges_tgt", "target_node_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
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
    relationship_type: Mapped[str] = mapped_column(String(32), nullable=False)
    classification: Mapped[str] = mapped_column(String(16), nullable=False, default="observed")
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    provenance_source: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_ref: Mapped[str] = mapped_column(String(255), nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    first_observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class GraphSyncRun(Base):
    """Observable execution telemetry for workspace graph synchronization runs."""

    __tablename__ = "graph_sync_runs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed')",
            name="ck_graph_sync_runs_status",
        ),
        Index("ix_graph_sync_runs_ws_created", "workspace_id", "created_at"),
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
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="queued")
    nodes_upserted: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    edges_upserted: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    nodes_deactivated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    edges_deactivated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
