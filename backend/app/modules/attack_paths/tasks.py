"""Celery background task for bounded workspace attack-path analysis."""

import logging
import uuid
from datetime import UTC, datetime

from app.core.celery_app import celery_app
from app.core.config import get_settings
from app.core.database import celery_db_session
from app.core.exceptions import AppError
from app.modules.assets import models as _assets_models  # noqa: F401
from app.modules.attack_paths.models import AttackPathAnalysisRun
from app.modules.attack_paths.service import execute_attack_path_analysis
from app.modules.audit import models as _audit_models  # noqa: F401
from app.modules.audit.service import record_audit_event
from app.modules.auth import models as _auth_models  # noqa: F401
from app.modules.graph import models as _graph_models  # noqa: F401
from app.modules.ingestion import models as _ingestion_models  # noqa: F401
from app.modules.ingestion.parsers import redact_secrets
from app.modules.vuln_intel import models as _vuln_intel_models  # noqa: F401
from app.modules.workspaces import models as _workspaces_models  # noqa: F401

logger = logging.getLogger("aegisgraph.worker.attack_paths")


@celery_app.task(name="aegisgraph.run_attack_path_analysis", bind=True, max_retries=2)
def run_attack_path_analysis_task(
    self,
    run_id: str,
    workspace_id: str,
    auto_detect_entry_points: bool = True,
) -> dict[str, str]:
    """Execute persisted workspace attack-path discovery, scoring & chokepoint analysis."""
    settings = get_settings()
    with celery_db_session(settings) as db:
        run = db.get(AttackPathAnalysisRun, uuid.UUID(run_id))
        if not run or str(run.workspace_id) != workspace_id:
            return {"status": "not_found", "run_id": run_id}
        if run.status == "completed":
            return {"status": "completed", "run_id": str(run.id)}
        try:
            completed = execute_attack_path_analysis(
                db,
                run=run,
                auto_detect_entry_points=auto_detect_entry_points,
                raise_on_error=True,
            )
            return {"status": completed.status, "run_id": str(completed.id)}
        except Exception as exc:  # noqa: BLE001
            is_permanent = isinstance(exc, (AppError, ValueError))
            retries_exhausted = int(self.request.retries) >= int(self.max_retries)
            db.rollback()
            if is_permanent or retries_exhausted:
                refreshed = db.get(AttackPathAnalysisRun, uuid.UUID(run_id))
                target = refreshed or run
                target.status = "failed"
                target.error_message = redact_secrets(str(exc), max_len=500)
                target.completed_at = datetime.now(UTC)
                record_audit_event(
                    db,
                    action="attack_path.analysis.failed",
                    resource_type="attack_path_analysis_run",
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
                "Transient error in attack path analysis %s (attempt %s): %s",
                run_id,
                int(self.request.retries) + 1,
                type(exc).__name__,
            )
            raise self.retry(exc=exc, countdown=30 * (2**int(self.request.retries))) from exc
