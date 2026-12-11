"""Celery worker tasks for asynchronous threat-intelligence synchronization."""

import logging
import uuid

from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from app.core.celery_app import celery_app
from app.core.config import get_settings
from app.core.database import build_engine, build_session_factory
from app.modules.assets import models as _assets_models  # noqa: F401
from app.modules.audit import models as _audit_models  # noqa: F401
from app.modules.auth import models as _auth_models  # noqa: F401
from app.modules.ingestion import models as _ingestion_models  # noqa: F401
from app.modules.vuln_intel.enrichment import run_intel_sync_for_workspace
from app.modules.vuln_intel.models import IntelSyncRun
from app.modules.workspaces import models as _workspaces_models  # noqa: F401

logger = logging.getLogger("aegisgraph.worker.intel")


def execute_intel_sync_by_run_id(
    db,
    *,
    sync_run_id: uuid.UUID,
    force_refresh: bool = False,
) -> str:
    """Execute an IntelSyncRun synchronously inside a database session."""
    settings = get_settings()
    sync_run = db.scalar(select(IntelSyncRun).where(IntelSyncRun.id == sync_run_id))
    if sync_run is None:
        return "missing"

    completed = run_intel_sync_for_workspace(
        db,
        settings=settings,
        sync_run=sync_run,
        explicit_cve_ids=list(sync_run.requested_cve_ids or []),
        force_refresh=force_refresh,
    )
    return completed.status


@celery_app.task(bind=True, name="aegisgraph.run_intel_sync", max_retries=2, default_retry_delay=5)
def run_intel_sync_task(self, sync_run_id: str, force_refresh: bool = False) -> str:
    """Celery task entrypoint for workspace/catalog threat intelligence sync."""
    settings = get_settings()
    engine = build_engine(settings.database_url)
    session_factory = build_session_factory(engine)
    db = session_factory()
    try:
        return execute_intel_sync_by_run_id(
            db,
            sync_run_id=uuid.UUID(sync_run_id),
            force_refresh=force_refresh,
        )
    except OperationalError as exc:
        logger.warning("Transient DB error in intel sync %s, retrying: %s", sync_run_id, exc)
        raise self.retry(exc=exc) from exc
    finally:
        db.close()
        engine.dispose()
