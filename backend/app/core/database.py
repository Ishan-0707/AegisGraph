"""SQLAlchemy 2.x database engine, session management, and health diagnostics."""

import time
from collections.abc import Generator
from dataclasses import dataclass

from fastapi import Request
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


class Base(DeclarativeBase):
    """Shared SQLAlchemy declarative base for all domain models."""


@dataclass(frozen=True)
class DatabaseHealthResult:
    """Structured database & pgvector probe outcome."""

    status: str
    latency_ms: float | None
    pgvector_enabled: bool
    pgvector_version: str | None
    error: str | None = None


def build_engine(database_url: str) -> Engine:
    """Create a SQLAlchemy 2.x engine with short connection timeouts."""
    return create_engine(
        database_url,
        pool_pre_ping=True,
        connect_args={"connect_timeout": 2},
    )


def build_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Create a configured session factory bound to the given engine."""
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def get_db(request: Request) -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped SQLAlchemy session."""
    session_factory: sessionmaker[Session] = request.app.state.db_session_factory
    db = session_factory()
    try:
        yield db
    finally:
        db.close()


def check_database_health(engine: Engine) -> DatabaseHealthResult:
    """Execute live SQL connectivity and pgvector extension checks."""
    started = time.perf_counter()
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            ext_row = conn.execute(
                text("SELECT extversion FROM pg_extension WHERE extname = 'vector'")
            ).first()
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        if ext_row is None:
            return DatabaseHealthResult(
                status="degraded",
                latency_ms=latency_ms,
                pgvector_enabled=False,
                pgvector_version=None,
                error="pgvector extension is not installed",
            )
        return DatabaseHealthResult(
            status="healthy",
            latency_ms=latency_ms,
            pgvector_enabled=True,
            pgvector_version=str(ext_row[0]),
        )
    except Exception as exc:  # noqa: BLE001
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        return DatabaseHealthResult(
            status="unhealthy",
            latency_ms=latency_ms,
            pgvector_enabled=False,
            pgvector_version=None,
            error=str(exc),
        )
