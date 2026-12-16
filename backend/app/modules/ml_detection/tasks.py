"""Celery background tasks for ML/DL model training and threat detection."""

import logging
import uuid
from datetime import UTC, datetime

from app.core.celery_app import celery_app
from app.core.config import get_settings
from app.core.database import celery_db_session
from app.core.exceptions import AppError
from app.modules.assets import models as _assets_models  # noqa: F401
from app.modules.attack_paths import models as _attack_paths_models  # noqa: F401
from app.modules.audit import models as _audit_models  # noqa: F401
from app.modules.audit.service import record_audit_event
from app.modules.auth import models as _auth_models  # noqa: F401
from app.modules.graph import models as _graph_models  # noqa: F401
from app.modules.ingestion import models as _ingestion_models  # noqa: F401
from app.modules.ingestion.parsers import redact_secrets
from app.modules.ml_detection.models import MLTrainingRun
from app.modules.ml_detection.schemas import RunDetectionRequest
from app.modules.ml_detection.service import (
    execute_threat_detection,
    execute_training_run,
)
from app.modules.vuln_intel import models as _vuln_intel_models  # noqa: F401
from app.modules.workspaces import models as _workspaces_models  # noqa: F401

logger = logging.getLogger("aegisgraph.worker.ml")


@celery_app.task(name="aegisgraph.run_ml_training", bind=True, max_retries=2)
def run_ml_training_task(
    self,
    run_id: str,
    workspace_id: str,
    contamination: float = 0.12,
    epochs: int = 35,
) -> dict[str, str]:
    """Execute persisted ML/DL training and held-out evaluation asynchronously."""
    settings = get_settings()
    with celery_db_session(settings) as db:
        run = db.get(MLTrainingRun, uuid.UUID(run_id))
        if not run or str(run.workspace_id) != workspace_id:
            return {"status": "not_found", "run_id": run_id}
        if run.status in ("completed", "insufficient_data"):
            return {"status": run.status, "run_id": str(run.id)}
        try:
            completed = execute_training_run(
                db,
                run=run,
                contamination=contamination,
                epochs=epochs,
                raise_on_error=True,
            )
            return {"status": completed.status, "run_id": str(completed.id)}
        except Exception as exc:  # noqa: BLE001
            is_permanent = isinstance(exc, (AppError, ValueError))
            retries_exhausted = int(self.request.retries) >= int(self.max_retries)
            db.rollback()
            if is_permanent or retries_exhausted:
                refreshed = db.get(MLTrainingRun, uuid.UUID(run_id))
                target = refreshed or run
                target.status = "failed"
                target.error_message = redact_secrets(str(exc), max_len=500)
                target.completed_at = datetime.now(UTC)
                record_audit_event(
                    db,
                    action="ml.training.failed",
                    resource_type="ml_training_run",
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
                "Transient error in ML training %s (attempt %s): %s",
                run_id,
                int(self.request.retries) + 1,
                type(exc).__name__,
            )
            raise self.retry(exc=exc, countdown=30 * (2**int(self.request.retries))) from exc


@celery_app.task(name="aegisgraph.run_ml_detection", bind=True, max_retries=2)
def run_ml_detection_task(
    self,
    workspace_id: str,
    max_events: int = 250,
    anomaly_threshold: float = 0.62,
    probability_threshold: float = 0.55,
) -> dict[str, int | str]:
    """Run workspace ML/DL detection sweep asynchronously."""
    settings = get_settings()
    ws_uuid = uuid.UUID(workspace_id)
    with celery_db_session(settings) as db:
        try:
            req = RunDetectionRequest(
                max_events=max_events,
                anomaly_threshold=anomaly_threshold,
                probability_threshold=probability_threshold,
                run_async=False,
            )
            res = execute_threat_detection(
                db,
                workspace_id=ws_uuid,
                request=req,
            )
            return {
                "status": "completed",
                "events_scored": res.events_scored,
                "detections_created": res.detections_created,
                "detections_updated": res.detections_updated,
            }
        except Exception as exc:  # noqa: BLE001
            is_permanent = isinstance(exc, (AppError, ValueError))
            retries_exhausted = int(self.request.retries) >= int(self.max_retries)
            db.rollback()
            if is_permanent or retries_exhausted:
                record_audit_event(
                    db,
                    action="ml.detection.failed",
                    resource_type="threat_detection",
                    resource_id=workspace_id,
                    outcome="failure",
                    workspace_id=ws_uuid,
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
                "Transient error in ML detection %s (attempt %s): %s",
                workspace_id,
                int(self.request.retries) + 1,
                type(exc).__name__,
            )
            raise self.retry(exc=exc, countdown=30 * (2**int(self.request.retries))) from exc
