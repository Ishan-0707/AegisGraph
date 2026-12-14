"""Celery tasks for asynchronous security posture simulation execution."""

import logging
import uuid

from sqlalchemy import select

from app.core.celery_app import celery_app
from app.core.config import get_settings
from app.core.database import build_engine, build_session_factory
from app.core.exceptions import AppError
from app.modules.assets import models as _assets_models  # noqa: F401
from app.modules.audit import models as _audit_models  # noqa: F401
from app.modules.audit.service import record_audit_event
from app.modules.auth import models as _auth_models  # noqa: F401
from app.modules.graph import models as _graph_models  # noqa: F401
from app.modules.simulations.models import SimulationRun
from app.modules.simulations.service import execute_simulation_run
from app.modules.vuln_intel import models as _vuln_intel_models  # noqa: F401
from app.modules.workspaces import models as _workspaces_models  # noqa: F401

logger = logging.getLogger(__name__)


@celery_app.task(
    name="aegisgraph.run_security_simulation",
    bind=True,
    max_retries=2,
)
def run_security_simulation_task(self, simulation_id: str) -> dict[str, str]:
    """Execute a persisted SimulationRun asynchronously on an isolated graph copy."""
    settings = get_settings()
    engine = build_engine(settings.database_url)
    session_factory = build_session_factory(engine)
    db = session_factory()
    try:
        run = db.scalar(select(SimulationRun).where(SimulationRun.id == uuid.UUID(simulation_id)))
        if run is None:
            return {"status": "not_found", "simulation_id": simulation_id}
        if run.status == "completed":
            return {"status": "completed", "simulation_id": simulation_id}
        try:
            execute_simulation_run(db, run=run, raise_on_error=True)
            db.commit()
        except Exception as exc:
            is_permanent = isinstance(exc, (AppError, ValueError))
            retries_exhausted = self.request.retries >= self.max_retries
            db.rollback()
            if is_permanent or retries_exhausted:
                refreshed = db.scalar(
                    select(SimulationRun).where(SimulationRun.id == uuid.UUID(simulation_id))
                )
                target = refreshed or run
                target.status = "failed"
                target.error_message = str(exc)[:1000]
                db.commit()
                record_audit_event(
                    db,
                    action="simulation.run.failed",
                    resource_type="simulation_run",
                    resource_id=str(target.id),
                    outcome="failure",
                    workspace_id=target.workspace_id,
                    metadata={
                        "attempt": self.request.retries + 1,
                        "max_retries": self.max_retries,
                        "permanent_failure": is_permanent,
                        "attempts_exhausted": retries_exhausted and not is_permanent,
                        "error": str(exc)[:500],
                    },
                    commit=True,
                )
                raise
            raise self.retry(exc=exc, countdown=30 * (2**self.request.retries)) from exc
        logger.info("Simulation %s completed with status=%s", simulation_id, run.status)
        return {"status": run.status, "simulation_id": simulation_id}
    finally:
        db.close()
        engine.dispose()
