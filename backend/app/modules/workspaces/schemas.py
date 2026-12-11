"""Pydantic schemas for workspace and membership management."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.modules.auth.rbac import WorkspaceRole


class WorkspaceCreate(BaseModel):
    """Create a new isolated security workspace."""

    name: str = Field(min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    set_as_default: bool = True

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Workspace name must be at least 2 characters.")
        return cleaned


class WorkspaceUpdate(BaseModel):
    """Update workspace metadata."""

    name: str | None = Field(default=None, min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    is_archived: bool | None = None

    @field_validator("name")
    @classmethod
    def clean_optional_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Workspace name must be at least 2 characters.")
        return cleaned


class WorkspaceOut(BaseModel):
    """Workspace representation including the caller's role and summary counts."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    slug: str
    description: str | None
    is_archived: bool
    archived_at: datetime | None
    created_by: uuid.UUID
    created_at: datetime
    updated_at: datetime
    my_role: WorkspaceRole
    is_default: bool
    member_count: int
    asset_count: int


class MemberAddRequest(BaseModel):
    """Add or invite an existing platform user to a workspace."""

    email: EmailStr
    role: WorkspaceRole = WorkspaceRole.ANALYST

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class MemberUpdateRoleRequest(BaseModel):
    """Change an existing workspace member's RBAC role."""

    role: WorkspaceRole


class MemberOut(BaseModel):
    """Serialized workspace membership record."""

    id: uuid.UUID
    workspace_id: uuid.UUID
    user_id: uuid.UUID
    email: str
    full_name: str
    role: WorkspaceRole
    created_at: datetime
    updated_at: datetime
