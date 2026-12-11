"""Versioned system health and platform info endpoints."""

from fastapi import APIRouter, Request, status
from fastapi.responses import JSONResponse

from app.modules.system.schemas import HealthResponse, SystemInfoResponse
from app.modules.system.service import get_live_health, get_system_info

router = APIRouter(tags=["System"])


def health_json_response(payload: HealthResponse) -> JSONResponse:
    """Serialize HealthResponse with 200 if healthy or 503 when degraded/unhealthy."""
    http_status = (
        status.HTTP_200_OK
        if payload.status == "healthy"
        else status.HTTP_503_SERVICE_UNAVAILABLE
    )
    return JSONResponse(status_code=http_status, content=payload.model_dump(mode="json"))


@router.get(
    "/health",
    response_model=HealthResponse,
    responses={503: {"model": HealthResponse}},
    summary="Check live backend, PostgreSQL, pgvector, and Redis connectivity",
)
def api_health(request: Request) -> JSONResponse:
    """Report live dependency health under /api/v1/health."""
    payload = get_live_health(request.app.state.settings, request.app.state.db_engine)
    return health_json_response(payload)


@router.get(
    "/system/info",
    response_model=SystemInfoResponse,
    summary="Get runtime metadata, service health, and module readiness",
)
def system_info(request: Request) -> SystemInfoResponse:
    """Return AegisGraph runtime info and Phase 1 foundation status."""
    return get_system_info(request.app.state.settings, request.app.state.db_engine)
