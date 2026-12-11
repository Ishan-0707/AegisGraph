"""Pydantic schemas for system health and runtime metadata."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel

ServiceStatus = Literal["healthy", "degraded", "unhealthy"]


class DatabaseHealth(BaseModel):
    """Live PostgreSQL and pgvector connectivity status."""

    status: ServiceStatus
    latency_ms: float | None = None
    pgvector_enabled: bool = False
    pgvector_version: str | None = None
    error: str | None = None


class RedisHealth(BaseModel):
    """Live Redis connectivity status."""

    status: ServiceStatus
    latency_ms: float | None = None
    error: str | None = None


class ServiceHealthMap(BaseModel):
    """Aggregated dependency health map."""

    database: DatabaseHealth
    redis: RedisHealth


class HealthResponse(BaseModel):
    """Response contract for /health and /api/v1/health."""

    status: ServiceStatus
    timestamp: datetime
    version: str
    environment: str
    services: ServiceHealthMap


class RuntimeInfo(BaseModel):
    """Backend runtime version metadata."""

    python_version: str
    fastapi_version: str
    sqlalchemy_version: str


class PlatformModuleInfo(BaseModel):
    """Honest implementation readiness entry for platform modules."""

    phase: int
    key: str
    name: str
    status: Literal["active", "not_implemented"]


class SystemInfoResponse(BaseModel):
    """Response contract for /api/v1/system/info."""

    name: str
    version: str
    environment: str
    api_version: str
    current_phase: int
    phase_name: str
    timestamp: datetime
    runtime: RuntimeInfo
    services: ServiceHealthMap
    modules: list[PlatformModuleInfo]
