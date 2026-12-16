"""Celery worker tasks for asynchronous threat-intelligence synchronization."""

import logging
import uuid
from datetime import UTC, datetime

from sqlalchemy import select

from app.core.celery_app import celery_app
from app.core.config import get_settings
from app.core.database import celery_db_session
from app.core.exceptions import AppError
from app.modules.assets import models as _assets_models  # noqa: F401
from app.modules.audit import models as _audit_models  # noqa: F401
from app.modules.audit.service import record_audit_event
from app.modules.auth import models as _auth_models  # noqa: F401
from app.modules.ingestion import models as _ingestion_models  # noqa: F401
from app.modules.ingestion.parsers import redact_secrets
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
    if sync_run.status == "completed":
        return "completed"

    completed = run_intel_sync_for_workspace(
        db,
        settings=settings,
        sync_run=sync_run,
        explicit_cve_ids=list(sync_run.requested_cve_ids or []),
        force_refresh=force_refresh,
    )
    return completed.status


@celery_app.task(bind=True, name="aegisgraph.run_intel_sync", max_retries=2, default_retry_delay=15)
def run_intel_sync_task(self, sync_run_id: str, force_refresh: bool = False) -> str:
    """Celery task entrypoint for workspace/catalog threat intelligence sync."""
    settings = get_settings()
    run_uuid = uuid.UUID(sync_run_id)
    with celery_db_session(settings) as db:
        try:
            return execute_intel_sync_by_run_id(
                db,
                sync_run_id=run_uuid,
                force_refresh=force_refresh,
            )
        except Exception as exc:  # noqa: BLE001
            is_permanent = isinstance(exc, (AppError, ValueError))
            retries_exhausted = int(self.request.retries) >= int(self.max_retries)
            db.rollback()
            if not is_permanent and not retries_exhausted:
                logger.warning(
                    "Transient error in intel sync %s, retrying: %s",
                    sync_run_id,
                    type(exc).__name__,
                )
                raise self.retry(
                    exc=exc, countdown=15 * (2**int(self.request.retries))
                ) from exc
            sync_run = db.scalar(select(IntelSyncRun).where(IntelSyncRun.id == run_uuid))
            if sync_run is not None and sync_run.status != "completed":
                sync_run.status = "failed"
                sync_run.error_message = redact_secrets(str(exc), max_len=500)
                sync_run.completed_at = datetime.now(UTC)
                record_audit_event(
                    db,
                    action="intel.sync.failed",
                    resource_type="intel_sync_run",
                    resource_id=str(sync_run.id),
                    outcome="failure",
                    workspace_id=sync_run.workspace_id,
                    actor_user_id=sync_run.triggered_by,
                    metadata={
                        "attempt": int(self.request.retries) + 1,
                        "permanent_failure": is_permanent,
                        "attempts_exhausted": retries_exhausted and not is_permanent,
                        "error": redact_secrets(str(exc), max_len=300),
                    },
                    commit=True,
                )
            raise
