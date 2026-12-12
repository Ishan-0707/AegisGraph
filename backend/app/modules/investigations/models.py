"""SQLAlchemy models for Security Investigation Management and Linked Intelligence."""

import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base

INVESTIGATION_STATUSES = ("open", "in_progress", "contained", "resolved", "closed")
INVESTIGATION_SEVERITIES = ("critical", "high", "medium", "low", "info")
INVESTIGATION_PRIORITIES = ("p1", "p2", "p3", "p4")
LINKABLE_ENTITY_TYPES = (
    "asset",
    "detection",
    "vulnerability",
    "attack_path",
    "correlation",
    "analyst_session",
    "simulation",
    "evidence",
)


class Investigation(Base):
    """Workspace-scoped security investigation uniting detections, paths, intel, and simulations."""

    __tablename__ = "investigations"
    __table_args__ = (
        CheckConstraint(
            "status IN ('open', 'in_progress', 'contained', 'resolved', 'closed')",
            name="ck_investigations_status",
        ),
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_investigations_severity",
        ),
        CheckConstraint(
            "priority IN ('p1', 'p2', 'p3', 'p4')",
            name="ck_investigations_priority",
        ),
        Index("ix_investigations_ws_status", "workspace_id", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    assigned_to_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    analyst_session_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)

    title: Mapped[str] = mapped_column(String(240), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="high")
    priority: Mapped[str] = mapped_column(String(8), nullable=False, default="p2")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open")

    conclusion: Mapped[str | None] = mapped_column(Text, nullable=True)
    remediation_decision: Mapped[str | None] = mapped_column(Text, nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )


class InvestigationLink(Base):
    """Reference linking an investigation to an existing canonical record without duplication."""

    __tablename__ = "investigation_links"
    __table_args__ = (
        UniqueConstraint(
            "investigation_id",
            "entity_type",
            "entity_id",
            name="uq_inv_links_inv_type_entity",
        ),
        CheckConstraint(
            "entity_type IN ('asset', 'detection', 'vulnerability', 'attack_path', "
            "'correlation', 'analyst_session', 'simulation', 'evidence')",
            name="ck_inv_links_entity_type",
        ),
        Index("ix_inv_links_ws_inv", "workspace_id", "investigation_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("investigations.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    entity_id: Mapped[str] = mapped_column(String(64), nullable=False)
    display_label: Mapped[str] = mapped_column(String(240), nullable=False)
    provenance_summary: Mapped[str] = mapped_column(String(500), nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    added_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )


class InvestigationActivity(Base):
    """Immutable timeline events, notes, status updates, and AI summaries."""

    __tablename__ = "investigation_activities"
    __table_args__ = (Index("ix_inv_activity_inv_created", "investigation_id", "created_at"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("investigations.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    actor_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    activity_type: Mapped[str] = mapped_column(String(40), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    details_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
