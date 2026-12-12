"""SQLAlchemy models for workspace-scoped generated security reports."""

import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    Uuid,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base

REPORT_TYPES = (
    "workspace_posture",
    "vulnerability_remediation",
    "attack_path_exposure",
    "threat_detection_analytics",
    "threat_intel_correlation",
    "investigation_report",
    "simulation_comparison",
)

REPORT_FORMATS = ("json", "pdf", "markdown")
REPORT_STATUSES = ("queued", "running", "completed", "failed")


class GeneratedReport(Base):
    """Persisted workspace-scoped report built from live database records."""

    __tablename__ = "generated_reports"
    __table_args__ = (
        CheckConstraint(
            "report_type IN ('workspace_posture', 'vulnerability_remediation', "
            "'attack_path_exposure', 'threat_detection_analytics', "
            "'threat_intel_correlation', 'investigation_report', 'simulation_comparison')",
            name="ck_generated_reports_type",
        ),
        CheckConstraint(
            "report_format IN ('json', 'pdf', 'markdown')",
            name="ck_generated_reports_format",
        ),
        CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed')",
            name="ck_generated_reports_status",
        ),
        Index("ix_generated_reports_ws_created", "workspace_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    investigation_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    simulation_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    celery_task_id: Mapped[str | None] = mapped_column(String(120), nullable=True)

    report_type: Mapped[str] = mapped_column(String(48), nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    report_format: Mapped[str] = mapped_column(String(16), nullable=False, default="pdf")
    scope_summary: Mapped[str] = mapped_column(
        String(500), nullable=False, default="Full workspace"
    )
    period_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    period_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    status: Mapped[str] = mapped_column(String(24), nullable=False, default="queued")
    content_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    file_rel_path: Mapped[str | None] = mapped_column(String(400), nullable=True)
    sha256_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    methodology_note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    limitations_json: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    generated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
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
