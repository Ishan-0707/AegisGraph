"""Celery background tasks for ML/DL model training and threat detection."""

import uuid

from app.core.celery_app import celery_app
from app.core.config import get_settings
from app.core.database import build_engine, build_session_factory
from app.modules.assets import models as _assets_models  # noqa: F401
from app.modules.attack_paths import models as _attack_paths_models  # noqa: F401
from app.modules.audit import models as _audit_models  # noqa: F401
from app.modules.auth import models as _auth_models  # noqa: F401
from app.modules.graph import models as _graph_models  # noqa: F401
from app.modules.ingestion import models as _ingestion_models  # noqa: F401
from app.modules.ml_detection.models import MLTrainingRun
from app.modules.ml_detection.schemas import RunDetectionRequest
from app.modules.ml_detection.service import (
    execute_threat_detection,
    execute_training_run,
)
from app.modules.vuln_intel import models as _vuln_intel_models  # noqa: F401
from app.modules.workspaces import models as _workspaces_models  # noqa: F401


@celery_app.task(name="aegisgraph.run_ml_training", bind=True)
def run_ml_training_task(
    _self,
    run_id: str,
    workspace_id: str,
    contamination: float = 0.12,
    epochs: int = 35,
) -> dict[str, str]:
    """Execute persisted ML/DL training and held-out evaluation asynchronously."""
    settings = get_settings()
    engine = build_engine(settings.database_url)
    session_factory = build_session_factory(engine)
    db = session_factory()
    try:
        run = db.get(MLTrainingRun, uuid.UUID(run_id))
        if not run or str(run.workspace_id) != workspace_id:
            return {"status": "not_found", "run_id": run_id}
        completed = execute_training_run(
            db,
            run=run,
            contamination=contamination,
            epochs=epochs,
        )
        return {"status": completed.status, "run_id": str(completed.id)}
    finally:
        db.close()


@celery_app.task(name="aegisgraph.run_ml_detection", bind=True)
def run_ml_detection_task(
    _self,
    workspace_id: str,
    max_events: int = 250,
    anomaly_threshold: float = 0.62,
    probability_threshold: float = 0.55,
) -> dict[str, int | str]:
    """Run workspace ML/DL detection sweep asynchronously."""
    settings = get_settings()
    engine = build_engine(settings.database_url)
    session_factory = build_session_factory(engine)
    db = session_factory()
    try:
        req = RunDetectionRequest(
            max_events=max_events,
            anomaly_threshold=anomaly_threshold,
            probability_threshold=probability_threshold,
            run_async=False,
        )
        res = execute_threat_detection(
            db,
            workspace_id=uuid.UUID(workspace_id),
            request=req,
        )
        return {
            "status": "completed",
            "events_scored": res.events_scored,
            "detections_created": res.detections_created,
            "detections_updated": res.detections_updated,
        }
    finally:
        db.close()
