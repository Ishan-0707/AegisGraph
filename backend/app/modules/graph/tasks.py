"""Celery worker task for asynchronous workspace knowledge-graph synchronization."""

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
from app.modules.graph.models import GraphSyncRun
from app.modules.graph.sync import sync_workspace_graph
from app.modules.ingestion import models as _ingestion_models  # noqa: F401
from app.modules.vuln_intel import models as _vuln_intel_models  # noqa: F401
from app.modules.workspaces import models as _workspaces_models  # noqa: F401

logger = logging.getLogger("aegisgraph.worker.graph")


@celery_app.task(bind=True, name="aegisgraph.run_graph_sync", max_retries=2, default_retry_delay=5)
def run_graph_sync_task(self, sync_run_id: str) -> str:
    """Celery task entrypoint synchronizing a workspace knowledge graph."""
    settings = get_settings()
    engine = build_engine(settings.database_url)
    session_factory = build_session_factory(engine)
    db = session_factory()
    try:
        run = db.scalar(select(GraphSyncRun).where(GraphSyncRun.id == uuid.UUID(sync_run_id)))
        if run is None:
            return "missing"
        completed = sync_workspace_graph(
            db,
            workspace_id=run.workspace_id,
            triggered_by=run.triggered_by,
            sync_run=run,
        )
        return completed.status
    except OperationalError as exc:
        logger.warning("Transient DB error in graph sync %s, retrying: %s", sync_run_id, exc)
        raise self.retry(exc=exc) from exc
    finally:
        db.close()
        engine.dispose()
