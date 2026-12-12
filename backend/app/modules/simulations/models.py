"""SQLAlchemy models for non-destructive security posture simulations."""

import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Float,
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

SIMULATION_SCENARIO_TYPES = (
    "remediate_vulnerabilities",
    "isolate_asset",
    "restrict_network_connection",
    "remove_permission_edge",
    "apply_security_control",
    "reduce_asset_exposure",
    "composite",
)

SIMULATION_STATUSES = ("queued", "running", "completed", "failed")


class SimulationRun(Base):
    """Persisted workspace-scoped non-destructive attack-graph simulation."""

    __tablename__ = "simulation_runs"
    __table_args__ = (
        CheckConstraint(
            "scenario_type IN ('remediate_vulnerabilities', 'isolate_asset', "
            "'restrict_network_connection', 'remove_permission_edge', "
            "'apply_security_control', 'reduce_asset_exposure', 'composite')",
            name="ck_sim_runs_scenario_type",
        ),
        CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed')",
            name="ck_sim_runs_status",
        ),
        Index("ix_sim_runs_ws_created", "workspace_id", "created_at"),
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
    investigation_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        nullable=True,
        index=True,
    )
    celery_task_id: Mapped[str | None] = mapped_column(String(120), nullable=True)

    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    scenario_type: Mapped[str] = mapped_column(String(48), nullable=False)
    proposed_changes_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)

    status: Mapped[str] = mapped_column(String(24), nullable=False, default="queued")
    baseline_snapshot_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    simulated_result_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    delta_summary_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    assumptions_json: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    limitations_json: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)

    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    duration_ms: Mapped[float | None] = mapped_column(Float, nullable=True)

    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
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
