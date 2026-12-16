"""Celery background tasks for Phase 8 threat correlation and knowledge reindexing."""

import logging
import uuid
from datetime import UTC, datetime

from app.core.celery_app import celery_app
from app.core.config import get_settings
from app.core.database import celery_db_session
from app.core.exceptions import AppError
from app.modules.ai_analyst.correlator import execute_workspace_correlation
from app.modules.ai_analyst.models import CorrelationSyncRun
from app.modules.ai_analyst.retriever import reindex_workspace_knowledge
from app.modules.assets import models as _assets_models  # noqa: F401
from app.modules.attack_paths import models as _attack_paths_models  # noqa: F401
from app.modules.audit import models as _audit_models  # noqa: F401
from app.modules.audit.service import record_audit_event
from app.modules.auth import models as _auth_models  # noqa: F401
from app.modules.graph import models as _graph_models  # noqa: F401
from app.modules.ingestion import models as _ingestion_models  # noqa: F401
from app.modules.ingestion.parsers import redact_secrets
from app.modules.ml_detection import models as _ml_models  # noqa: F401
from app.modules.vuln_intel import models as _vuln_intel_models  # noqa: F401
from app.modules.workspaces import models as _workspaces_models  # noqa: F401

logger = logging.getLogger("aegisgraph.worker.ai_analyst")


@celery_app.task(name="aegisgraph.run_intel_correlation", bind=True, max_retries=2)
def run_intel_correlation_task(
    self,
    run_id: str,
    workspace_id: str,
    include_external_refresh: bool = False,
) -> dict[str, str]:
    """Execute workspace threat intelligence correlation asynchronously."""
    settings = get_settings()
    with celery_db_session(settings) as db:
        run = db.get(CorrelationSyncRun, uuid.UUID(run_id))
        if not run or str(run.workspace_id) != workspace_id:
            return {"status": "not_found", "run_id": run_id}
        if run.status in ("completed", "partial"):
            return {"status": run.status, "run_id": str(run.id)}
        try:
            completed = execute_workspace_correlation(
                db,
                run=run,
                include_external_refresh=include_external_refresh,
                raise_on_error=True,
            )
            return {"status": completed.status, "run_id": str(completed.id)}
        except Exception as exc:  # noqa: BLE001
            is_permanent = isinstance(exc, (AppError, ValueError))
            retries_exhausted = int(self.request.retries) >= int(self.max_retries)
            db.rollback()
            if is_permanent or retries_exhausted:
                refreshed = db.get(CorrelationSyncRun, uuid.UUID(run_id))
                target = refreshed or run
                target.status = "failed"
                target.error_message = redact_secrets(str(exc), max_len=500)
                target.completed_at = datetime.now(UTC)
                record_audit_event(
                    db,
                    action="intel.correlation.failed",
                    resource_type="correlation_sync_run",
                    resource_id=str(target.id),
                    outcome="failure",
                    workspace_id=target.workspace_id,
                    metadata={
                        "attempt": int(self.request.retries) + 1,
                        "max_retries": int(self.max_retries),
                        "permanent_failure": is_permanent,
                        "attempts_exhausted": retries_exhausted and not is_permanent,
                        "error": redact_secrets(str(exc), max_len=300),
                    },
                    commit=True,
                )
                raise
            logger.warning(
                "Transient error in correlation run %s (attempt %s): %s",
                run_id,
                int(self.request.retries) + 1,
                type(exc).__name__,
            )
            raise self.retry(exc=exc, countdown=30 * (2**int(self.request.retries))) from exc


@celery_app.task(name="aegisgraph.reindex_knowledge", bind=True, max_retries=2)
def reindex_knowledge_task(
    self,
    workspace_id: str,
    actor_user_id: str | None = None,
    actor_email: str | None = None,
    ip_address: str | None = None,
) -> dict[str, int | str]:
    """Rebuild pgvector embeddings for all workspace entities asynchronously."""
    settings = get_settings()
    ws_uuid = uuid.UUID(workspace_id)
    with celery_db_session(settings) as db:
        try:
            res = reindex_workspace_knowledge(db, workspace_id=ws_uuid)
            record_audit_event(
                db,
                action="analyst.knowledge.reindexed",
                resource_type="knowledge_embedding",
                resource_id=workspace_id,
                outcome="success",
                workspace_id=ws_uuid,
                actor_user_id=uuid.UUID(actor_user_id) if actor_user_id else None,
                actor_email=actor_email,
                metadata={
                    "documents_indexed": res["documents_indexed"],
                    "chunks_removed": res["chunks_removed"],
                    "sanitized_injection_count": res["sanitized_injection_count"],
                    "attempt": int(self.request.retries) + 1,
                },
                ip_address=ip_address,
                commit=True,
            )
            return {"status": "completed", "documents_indexed": int(res["documents_indexed"])}
        except Exception as exc:  # noqa: BLE001
            is_permanent = isinstance(exc, (AppError, ValueError))
            retries_exhausted = int(self.request.retries) >= int(self.max_retries)
            db.rollback()
            if not is_permanent and not retries_exhausted:
                raise self.retry(
                    exc=exc, countdown=30 * (2**int(self.request.retries))
                ) from exc
            record_audit_event(
                db,
                action="analyst.knowledge.reindex.failed",
                resource_type="knowledge_embedding",
                resource_id=workspace_id,
                outcome="failure",
                workspace_id=ws_uuid,
                actor_user_id=uuid.UUID(actor_user_id) if actor_user_id else None,
                actor_email=actor_email,
                metadata={
                    "error": redact_secrets(str(exc), max_len=300),
                    "attempt": int(self.request.retries) + 1,
                    "permanent_failure": is_permanent,
                    "attempts_exhausted": retries_exhausted and not is_permanent,
                },
                ip_address=ip_address,
                commit=True,
            )
            raise
