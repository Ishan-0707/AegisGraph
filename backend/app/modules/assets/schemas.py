"""Pydantic schemas for manual cybersecurity asset inventory."""

import ipaddress
import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

AssetType = Literal[
    "server",
    "workstation",
    "cloud_resource",
    "application",
    "database",
    "network_device",
    "repository",
    "other",
]

AssetEnvironment = Literal[
    "production",
    "staging",
    "development",
    "testing",
    "sandbox",
    "other",
]

AssetCriticality = Literal["critical", "high", "medium", "low"]


def _clean_optional_str(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    return cleaned or None


def _validate_ip(value: str | None) -> str | None:
    cleaned = _clean_optional_str(value)
    if cleaned is None:
        return None
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError as exc:
        raise ValueError("ip_address must be a valid IPv4 or IPv6 address.") from exc


def _clean_tags(tags: list[str]) -> list[str]:
    seen: set[str] = set()
    cleaned: list[str] = []
    for raw in tags:
        tag = raw.strip().lower()
        if tag and len(tag) <= 48 and tag not in seen:
            seen.add(tag)
            cleaned.append(tag)
    return cleaned[:25]


class AssetCreate(BaseModel):
    """Create a manually registered workspace asset."""

    name: str = Field(min_length=2, max_length=160)
    asset_type: AssetType
    description: str | None = Field(default=None, max_length=2000)
    hostname: str | None = Field(default=None, max_length=255)
    ip_address: str | None = Field(default=None, max_length=45)
    operating_system: str | None = Field(default=None, max_length=120)
    environment: AssetEnvironment = "production"
    criticality: AssetCriticality = "medium"
    business_owner: str | None = Field(default=None, max_length=120)
    tags: list[str] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Asset name must be at least 2 characters.")
        return cleaned

    @field_validator("description", "hostname", "operating_system", "business_owner")
    @classmethod
    def clean_text_fields(cls, value: str | None) -> str | None:
        return _clean_optional_str(value)

    @field_validator("ip_address")
    @classmethod
    def validate_ip_address(cls, value: str | None) -> str | None:
        return _validate_ip(value)

    @field_validator("tags")
    @classmethod
    def normalize_tags(cls, value: list[str]) -> list[str]:
        return _clean_tags(value)


class AssetUpdate(BaseModel):
    """Update fields on an existing workspace asset."""

    name: str | None = Field(default=None, min_length=2, max_length=160)
    asset_type: AssetType | None = None
    description: str | None = Field(default=None, max_length=2000)
    hostname: str | None = Field(default=None, max_length=255)
    ip_address: str | None = Field(default=None, max_length=45)
    operating_system: str | None = Field(default=None, max_length=120)
    environment: AssetEnvironment | None = None
    criticality: AssetCriticality | None = None
    business_owner: str | None = Field(default=None, max_length=120)
    tags: list[str] | None = None
    is_archived: bool | None = None

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Asset name must be at least 2 characters.")
        return cleaned

    @field_validator("description", "hostname", "operating_system", "business_owner")
    @classmethod
    def clean_text_fields(cls, value: str | None) -> str | None:
        return _clean_optional_str(value)

    @field_validator("ip_address")
    @classmethod
    def validate_ip_address(cls, value: str | None) -> str | None:
        return _validate_ip(value)

    @field_validator("tags")
    @classmethod
    def normalize_tags(cls, value: list[str] | None) -> list[str] | None:
        return _clean_tags(value) if value is not None else None


class AssetOut(BaseModel):
    """Serialized workspace asset."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    name: str
    asset_type: AssetType
    description: str | None
    hostname: str | None
    ip_address: str | None
    operating_system: str | None
    environment: AssetEnvironment
    criticality: AssetCriticality
    business_owner: str | None
    tags: list[str]
    is_archived: bool
    archived_at: datetime | None
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime


class AssetSummary(BaseModel):
    """Workspace-specific asset inventory breakdown."""

    workspace_id: uuid.UUID
    total_active: int
    total_archived: int
    by_category: dict[str, int]
    by_criticality: dict[str, int]
    by_environment: dict[str, int]


class AssetListResponse(BaseModel):
    """Paginated asset listing with workspace counts."""

    items: list[AssetOut]
    total: int
    page: int
    page_size: int
    summary: AssetSummary
