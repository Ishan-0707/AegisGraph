"""SQLAlchemy 2.x database engine, session management, and health diagnostics."""

import time
from collections.abc import Generator, Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from fastapi import Request
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import NullPool

from app.core.config import Settings, get_settings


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


def build_engine(
    database_url: str,
    *,
    settings: Settings | None = None,
    statement_timeout_ms: int | None = None,
    use_null_pool: bool = False,
) -> Engine:
    """Create a SQLAlchemy 2.x engine with bounded pooling and statement timeouts."""
    resolved = settings or get_settings()
    timeout_ms = (
        statement_timeout_ms
        if statement_timeout_ms is not None
        else resolved.db_statement_timeout_ms
    )
    connect_args: dict[str, object] = {}
    if database_url.startswith("postgresql"):
        connect_args["connect_timeout"] = 2
        if timeout_ms > 0:
            connect_args["options"] = f"-c statement_timeout={int(timeout_ms)}"

    if use_null_pool:
        return create_engine(
            database_url,
            poolclass=NullPool,
            pool_pre_ping=True,
            connect_args=connect_args,
        )

    return create_engine(
        database_url,
        pool_pre_ping=True,
        pool_size=resolved.db_pool_size,
        max_overflow=resolved.db_max_overflow,
        pool_recycle=resolved.db_pool_recycle_seconds,
        pool_timeout=resolved.db_pool_timeout_seconds,
        connect_args=connect_args,
    )


def build_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Create a configured session factory bound to the given engine."""
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def get_db(request: Request) -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped SQLAlchemy session with safe rollback on error."""
    session_factory: sessionmaker[Session] = request.app.state.db_session_factory
    db = session_factory()
    try:
        yield db
    except BaseException:
        db.rollback()
        raise
    finally:
        db.close()


@contextmanager
def celery_db_session(settings: Settings | None = None) -> Iterator[Session]:
    """Yield an isolated Celery task SQLAlchemy session and always dispose its engine."""
    resolved = settings or get_settings()
    engine = build_engine(
        resolved.database_url,
        settings=resolved,
        statement_timeout_ms=resolved.worker_db_statement_timeout_ms,
        use_null_pool=True,
    )
    session_factory = build_session_factory(engine)
    db = session_factory()
    try:
        yield db
    except BaseException:
        db.rollback()
        raise
    finally:
        db.close()
        engine.dispose()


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
