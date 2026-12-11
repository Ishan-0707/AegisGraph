"""Pydantic schemas for authentication and user profile endpoints."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.modules.auth.security import validate_password_policy


class RegisterRequest(BaseModel):
    """Payload for new user account registration."""

    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=10, max_length=128)
    workspace_name: str | None = Field(default=None, min_length=2, max_length=120)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()

    @field_validator("full_name")
    @classmethod
    def clean_full_name(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Full name must be at least 2 characters.")
        return cleaned

    @field_validator("password")
    @classmethod
    def check_password(cls, value: str) -> str:
        return validate_password_policy(value)


class LoginRequest(BaseModel):
    """Payload for email/password authentication."""

    email: EmailStr
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class RefreshRequest(BaseModel):
    """Optional JSON fallback when refresh cookie is not used."""

    refresh_token: str | None = None


class UserProfile(BaseModel):
    """Publicly safe authenticated user profile (never includes password_hash)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    full_name: str
    is_active: bool
    default_workspace_id: uuid.UUID | None
    created_at: datetime


class AuthSessionResponse(BaseModel):
    """Access token response paired with authenticated user profile."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int
    refresh_token: str | None = None
    user: UserProfile


class SetDefaultWorkspaceRequest(BaseModel):
    """Update the user's preferred default workspace."""

    workspace_id: uuid.UUID
