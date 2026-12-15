"""Business logic for live system health and runtime information."""

import platform
from datetime import UTC, datetime

import fastapi
import sqlalchemy
from sqlalchemy import Engine

from app.core.config import Settings
from app.core.database import check_database_health
from app.core.redis_client import check_redis_health
from app.modules.system.schemas import (
    DatabaseHealth,
    HealthResponse,
    PlatformModuleInfo,
    RedisHealth,
    RuntimeInfo,
    ServiceHealthMap,
    ServiceStatus,
    SystemInfoResponse,
)

PLATFORM_MODULES: tuple[PlatformModuleInfo, ...] = (
    PlatformModuleInfo(
        phase=1,
        key="foundation",
        name="Project Foundation & Design System",
        status="active",
    ),
    PlatformModuleInfo(
        phase=2,
        key="auth_assets",
        name="Authentication, Workspaces & Asset Management",
        status="active",
    ),
    PlatformModuleInfo(
        phase=3,
        key="ingestion",
        name="Security Ingestion & Assessment Engine",
        status="active",
    ),
    PlatformModuleInfo(
        phase=4,
        key="vuln_intel",
        name="Vulnerability & Threat Intelligence",
        status="active",
    ),
    PlatformModuleInfo(
        phase=5,
        key="graph",
        name="Graph Infrastructure & Relationship Intelligence",
        status="active",
    ),
    PlatformModuleInfo(
        phase=6,
        key="attack_paths",
        name="Attack Path Analysis & Risk Engine",
        status="active",
    ),
    PlatformModuleInfo(
        phase=7,
        key="ml_detection",
        name="ML/DL Threat Detection & Behavioral Analytics",
        status="active",
    ),
    PlatformModuleInfo(
        phase=8,
        key="ai_analyst",
        name="Threat Intelligence Correlation & AI Security Analyst",
        status="active",
    ),
    PlatformModuleInfo(
        phase=9,
        key="investigations",
        name="Security Simulation, Investigations & Reporting",
        status="active",
    ),
    PlatformModuleInfo(
        phase=10,
        key="hardening",
        name="Integration, Hardening, Testing & Deployment",
        status="not_implemented",
    ),
)


def _compute_overall_status(db_status: str, redis_status: str) -> ServiceStatus:
    if db_status == "healthy" and redis_status == "healthy":
        return "healthy"
    if db_status == "unhealthy" and redis_status == "unhealthy":
        return "unhealthy"
    return "degraded"


def get_live_health(settings: Settings, engine: Engine) -> HealthResponse:
    """Probe PostgreSQL (+ pgvector) and Redis to build a live health report."""
    db_probe = check_database_health(engine)
    redis_probe = check_redis_health(settings.redis_url)

    db_error = db_probe.error
    redis_error = redis_probe.error
    if settings.app_env in ("staging", "production"):
        db_error = "Database health check failed" if db_probe.error else None
        redis_error = "Redis health check failed" if redis_probe.error else None

    services = ServiceHealthMap(
        database=DatabaseHealth(
            status=db_probe.status,  # type: ignore[arg-type]
            latency_ms=db_probe.latency_ms,
            pgvector_enabled=db_probe.pgvector_enabled,
            pgvector_version=db_probe.pgvector_version,
            error=db_error,
        ),
        redis=RedisHealth(
            status=redis_probe.status,  # type: ignore[arg-type]
            latency_ms=redis_probe.latency_ms,
            error=redis_error,
        ),
    )

    return HealthResponse(
        status=_compute_overall_status(db_probe.status, redis_probe.status),
        timestamp=datetime.now(UTC),
        version=settings.app_version,
        environment=settings.app_env,
        services=services,
    )


def get_system_info(settings: Settings, engine: Engine) -> SystemInfoResponse:
    """Return runtime metadata, live service connectivity, and module readiness."""
    health = get_live_health(settings, engine)
    return SystemInfoResponse(
        name=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        api_version="v1",
        current_phase=9,
        phase_name="Security Simulation, Investigations & Reporting",
        timestamp=health.timestamp,
        runtime=RuntimeInfo(
            python_version=platform.python_version(),
            fastapi_version=fastapi.__version__,
            sqlalchemy_version=sqlalchemy.__version__,
        ),
        services=health.services,
        modules=list(PLATFORM_MODULES),
    )
