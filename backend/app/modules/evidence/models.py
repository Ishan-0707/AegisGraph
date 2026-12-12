"""SQLAlchemy models for Evidence Management and Chain-of-Custody."""

import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    Uuid,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base

EVIDENCE_TYPES = (
    "file_artifact",
    "scanner_output",
    "log_export",
    "config_snapshot",
    "entity_reference",
    "network_capture_meta",
    "analyst_export",
)

EVIDENCE_CLASSIFICATIONS = (
    "verified_observation",
    "supporting_artifact",
    "external_intelligence",
    "simulated_output",
)

CUSTODY_ACTIONS = (
    "collected",
    "linked_to_investigation",
    "integrity_verified",
    "integrity_mismatch",
    "downloaded",
    "exported",
    "metadata_updated",
)


class EvidenceRecord(Base):
    """Workspace-scoped security evidence item with SHA-256 digest and provenance."""

    __tablename__ = "evidence_records"
    __table_args__ = (
        CheckConstraint(
            "evidence_type IN ('file_artifact', 'scanner_output', 'log_export', "
            "'config_snapshot', 'entity_reference', 'network_capture_meta', 'analyst_export')",
            name="ck_evidence_type",
        ),
        CheckConstraint(
            "classification IN ('verified_observation', 'supporting_artifact', "
            "'external_intelligence', 'simulated_output')",
            name="ck_evidence_classification",
        ),
        Index("ix_evidence_ws_created", "workspace_id", "created_at"),
        Index("ix_evidence_ws_investigation", "workspace_id", "investigation_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    investigation_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        nullable=True,
    )
    uploaded_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    uploaded_by_email: Mapped[str | None] = mapped_column(String(255), nullable=True)

    title: Mapped[str] = mapped_column(String(240), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence_type: Mapped[str] = mapped_column(String(40), nullable=False, default="file_artifact")
    classification: Mapped[str] = mapped_column(
        String(40), nullable=False, default="supporting_artifact"
    )
    source_ref_type: Mapped[str | None] = mapped_column(String(48), nullable=True)
    source_ref_id: Mapped[str | None] = mapped_column(String(64), nullable=True)

    original_filename: Mapped[str | None] = mapped_column(String(240), nullable=True)
    content_type: Mapped[str | None] = mapped_column(String(120), nullable=True)
    size_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    sha256_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    storage_rel_path: Mapped[str | None] = mapped_column(String(400), nullable=True)
    integrity_status: Mapped[str] = mapped_column(String(24), nullable=False, default="recorded")
    metadata_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)

    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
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


class EvidenceCustodyEvent(Base):
    """Immutable chain-of-custody and access event log for an EvidenceRecord."""

    __tablename__ = "evidence_custody_events"
    __table_args__ = (
        CheckConstraint(
            "action IN ('collected', 'linked_to_investigation', 'integrity_verified', "
            "'integrity_mismatch', 'downloaded', 'exported', 'metadata_updated')",
            name="ck_custody_action",
        ),
        Index("ix_custody_ev_created", "evidence_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    evidence_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("evidence_records.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    actor_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    action: Mapped[str] = mapped_column(String(40), nullable=False)
    sha256_observed: Mapped[str | None] = mapped_column(String(64), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
