"""Celery tasks for asynchronous security posture simulation execution."""

import logging
import uuid

from sqlalchemy import select

from app.core.celery_app import celery_app
from app.core.config import get_settings
from app.core.database import build_engine, build_session_factory
from app.modules.assets import models as _assets_models  # noqa: F401
from app.modules.audit import models as _audit_models  # noqa: F401
from app.modules.auth import models as _auth_models  # noqa: F401
from app.modules.graph import models as _graph_models  # noqa: F401
from app.modules.simulations.models import SimulationRun
from app.modules.simulations.service import execute_simulation_run
from app.modules.vuln_intel import models as _vuln_intel_models  # noqa: F401
from app.modules.workspaces import models as _workspaces_models  # noqa: F401

logger = logging.getLogger(__name__)


@celery_app.task(name="aegisgraph.run_security_simulation")
def run_security_simulation_task(simulation_id: str) -> dict[str, str]:
    """Execute a persisted SimulationRun asynchronously on an isolated graph copy."""
    settings = get_settings()
    engine = build_engine(settings.database_url)
    session_factory = build_session_factory(engine)
    db = session_factory()
    try:
        run = db.scalar(select(SimulationRun).where(SimulationRun.id == uuid.UUID(simulation_id)))
        if run is None:
            return {"status": "not_found", "simulation_id": simulation_id}
        execute_simulation_run(db, run=run)
        db.commit()
        logger.info("Simulation %s completed with status=%s", simulation_id, run.status)
        return {"status": run.status, "simulation_id": simulation_id}
    finally:
        db.close()
        engine.dispose()
