"""SQLAlchemy model for workspace-scoped cybersecurity asset inventory."""

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    Uuid,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base

ASSET_TYPES = (
    "server",
    "workstation",
    "cloud_resource",
    "application",
    "database",
    "network_device",
    "repository",
    "other",
)

ASSET_ENVIRONMENTS = (
    "production",
    "staging",
    "development",
    "testing",
    "sandbox",
    "other",
)

ASSET_CRITICALITIES = ("critical", "high", "medium", "low")


class Asset(Base):
    """Manually registered cybersecurity asset scoped strictly to a workspace."""

    __tablename__ = "assets"
    __table_args__ = (
        CheckConstraint(
            "asset_type IN ('server', 'workstation', 'cloud_resource', 'application', "
            "'database', 'network_device', 'repository', 'other')",
            name="ck_assets_type",
        ),
        CheckConstraint(
            "environment IN ('production', 'staging', 'development', 'testing', "
            "'sandbox', 'other')",
            name="ck_assets_environment",
        ),
        CheckConstraint(
            "criticality IN ('critical', 'high', 'medium', 'low')",
            name="ck_assets_criticality",
        ),
        Index("ix_assets_ws_type", "workspace_id", "asset_type"),
        Index("ix_assets_ws_env", "workspace_id", "environment"),
        Index("ix_assets_ws_criticality", "workspace_id", "criticality"),
        Index("ix_assets_ws_archived", "workspace_id", "is_archived"),
        Index(
            "uq_assets_ws_active_name",
            "workspace_id",
            text("lower(name)"),
            unique=True,
            postgresql_where=text("is_archived = false"),
        ),
        Index(
            "uq_assets_ws_active_hostname",
            "workspace_id",
            text("lower(hostname)"),
            unique=True,
            postgresql_where=text("hostname IS NOT NULL AND is_archived = false"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    asset_type: Mapped[str] = mapped_column(String(32), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    operating_system: Mapped[str | None] = mapped_column(String(120), nullable=True)
    environment: Mapped[str] = mapped_column(String(32), nullable=False, default="production")
    criticality: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    business_owner: Mapped[str | None] = mapped_column(String(120), nullable=True)
    tags: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    is_archived: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )
