"""FastAPI application entrypoint for AegisGraph."""

import logging
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.types import ASGIApp, Receive, Scope, Send

from app.api.v1.router import api_v1_router
from app.core.config import Settings, get_settings
from app.core.database import build_engine, build_session_factory
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging, request_id_ctx
from app.modules.system.router import health_json_response
from app.modules.system.schemas import HealthResponse
from app.modules.system.service import get_live_health

logger = logging.getLogger("aegisgraph.http")


class _HealthExemptTrustedHostMiddleware:
    """Enforce TrustedHostMiddleware on API routes while allowing local /health probes."""

    def __init__(self, app: ASGIApp, *, allowed_hosts: list[str]) -> None:
        self.app = app
        self.trusted_host = TrustedHostMiddleware(app, allowed_hosts=allowed_hosts)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") == "http" and scope.get("path") in (
            "/health",
            "/health/live",
            "/health/ready",
        ):
            await self.app(scope, receive, send)
            return
        await self.trusted_host(scope, receive, send)


def create_app(settings_override: Settings | None = None) -> FastAPI:
    """Build and configure the FastAPI modular monolith application."""
    settings = settings_override or get_settings()
    configure_logging(settings.log_level)

    engine = build_engine(settings.database_url, settings=settings)
    session_factory = build_session_factory(engine)

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        logger.info(
            "Starting %s v%s (%s)",
            settings.app_name,
            settings.app_version,
            settings.app_env,
        )
        if settings.app_env == "development" and (
            settings.demo_seed_enabled or settings.dev_auto_login_enabled
        ):
            from app.modules.auth.demo_seed import seed_demo_environment

            db = session_factory()
            try:
                seed_demo_environment(db, settings=settings)
            except Exception as exc:  # noqa: BLE001
                db.rollback()
                logger.warning("Local demo bootstrap skipped: %s", type(exc).__name__)
            finally:
                db.close()
        try:
            yield
        finally:
            engine.dispose()
            logger.info("Shutting down %s", settings.app_name)

    docs_enabled = settings.should_enable_api_docs
    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "AegisGraph AI-powered Cybersecurity Intelligence and Attack Path Analysis Platform."
        ),
        openapi_url=f"{settings.api_v1_prefix}/openapi.json" if docs_enabled else None,
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        lifespan=lifespan,
    )

    application.state.settings = settings
    application.state.db_engine = engine
    application.state.db_session_factory = session_factory

    if settings.trusted_hosts and "*" not in settings.trusted_hosts:
        application.add_middleware(
            _HealthExemptTrustedHostMiddleware,
            allowed_hosts=settings.trusted_hosts,
        )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "Accept",
            "Origin",
            "X-Request-ID",
            "Cache-Control",
        ],
    )

    @application.middleware("http")
    async def request_context_middleware(request: Request, call_next):
        req_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        token = request_id_ctx.set(req_id)
        started = time.perf_counter()
        try:
            response = await call_next(request)
        finally:
            duration_ms = round((time.perf_counter() - started) * 1000, 2)
            request_id_ctx.reset(token)
        response.headers["X-Request-ID"] = req_id
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=()",
        )
        if not (docs_enabled and request.url.path in ("/docs", "/redoc")):
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; frame-ancestors 'none'; object-src 'none'",
            )
        if settings.cookie_secure or settings.app_env in ("staging", "production"):
            response.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            )
        logger.info(
            "HTTP request processed",
            extra={
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "duration_ms": duration_ms,
            },
        )
        return response

    register_exception_handlers(application)

    @application.get(
        "/health/live",
        tags=["System"],
        summary="Process liveness probe (does not query external dependencies)",
    )
    def root_liveness() -> JSONResponse:
        return JSONResponse(
            status_code=200,
            content={
                "status": "alive",
                "version": settings.app_version,
                "environment": settings.app_env,
            },
        )

    @application.get(
        "/health",
        tags=["System"],
        response_model=HealthResponse,
        responses={503: {"model": HealthResponse}},
        summary="Root readiness probe reporting live PostgreSQL and Redis status",
    )
    @application.get(
        "/health/ready",
        tags=["System"],
        response_model=HealthResponse,
        responses={503: {"model": HealthResponse}},
        summary="Readiness probe alias reporting live PostgreSQL and Redis status",
    )
    def root_health(request: Request) -> JSONResponse:
        payload = get_live_health(request.app.state.settings, request.app.state.db_engine)
        return health_json_response(payload)

    application.include_router(api_v1_router, prefix=settings.api_v1_prefix)

    return application


app = create_app()
