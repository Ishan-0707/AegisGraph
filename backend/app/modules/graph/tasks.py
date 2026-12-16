"""Celery worker task for asynchronous workspace knowledge-graph synchronization."""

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
from app.modules.graph.models import GraphSyncRun
from app.modules.graph.sync import sync_workspace_graph
from app.modules.ingestion import models as _ingestion_models  # noqa: F401
from app.modules.ingestion.parsers import redact_secrets
from app.modules.vuln_intel import models as _vuln_intel_models  # noqa: F401
from app.modules.workspaces import models as _workspaces_models  # noqa: F401

logger = logging.getLogger("aegisgraph.worker.graph")


@celery_app.task(bind=True, name="aegisgraph.run_graph_sync", max_retries=2, default_retry_delay=15)
def run_graph_sync_task(self, sync_run_id: str) -> str:
    """Celery task entrypoint synchronizing a workspace knowledge graph."""
    settings = get_settings()
    run_uuid = uuid.UUID(sync_run_id)
    with celery_db_session(settings) as db:
        run = db.scalar(select(GraphSyncRun).where(GraphSyncRun.id == run_uuid))
        if run is None:
            return "missing"
        if run.status == "completed":
            return "completed"
        try:
            completed = sync_workspace_graph(
                db,
                workspace_id=run.workspace_id,
                triggered_by=run.triggered_by,
                sync_run=run,
                raise_on_error=True,
            )
            return completed.status
        except Exception as exc:  # noqa: BLE001
            is_permanent = isinstance(exc, (AppError, ValueError))
            retries_exhausted = int(self.request.retries) >= int(self.max_retries)
            db.rollback()
            if not is_permanent and not retries_exhausted:
                logger.warning(
                    "Transient error in graph sync %s, retrying: %s",
                    sync_run_id,
                    type(exc).__name__,
                )
                raise self.retry(
                    exc=exc, countdown=15 * (2**int(self.request.retries))
                ) from exc
            refreshed = db.scalar(select(GraphSyncRun).where(GraphSyncRun.id == run_uuid))
            target = refreshed or run
            if target.status != "completed":
                target.status = "failed"
                target.error_message = redact_secrets(str(exc), max_len=500)
                target.completed_at = datetime.now(UTC)
                record_audit_event(
                    db,
                    action="graph.sync.failed",
                    resource_type="graph_sync_run",
                    resource_id=str(target.id),
                    outcome="failure",
                    workspace_id=target.workspace_id,
                    actor_user_id=target.triggered_by,
                    metadata={
                        "attempt": int(self.request.retries) + 1,
                        "permanent_failure": is_permanent,
                        "attempts_exhausted": retries_exhausted and not is_permanent,
                        "error": redact_secrets(str(exc), max_len=300),
                    },
                    commit=True,
                )
            raise
