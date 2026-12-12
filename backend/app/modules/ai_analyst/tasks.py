"""Celery background tasks for Phase 8 threat correlation and knowledge reindexing."""

import uuid

from app.core.celery_app import celery_app
from app.core.config import get_settings
from app.core.database import build_engine, build_session_factory
from app.modules.ai_analyst.correlator import execute_workspace_correlation
from app.modules.ai_analyst.models import CorrelationSyncRun
from app.modules.ai_analyst.retriever import reindex_workspace_knowledge
from app.modules.assets import models as _assets_models  # noqa: F401
from app.modules.attack_paths import models as _attack_paths_models  # noqa: F401
from app.modules.audit import models as _audit_models  # noqa: F401
from app.modules.auth import models as _auth_models  # noqa: F401
from app.modules.graph import models as _graph_models  # noqa: F401
from app.modules.ingestion import models as _ingestion_models  # noqa: F401
from app.modules.ml_detection import models as _ml_models  # noqa: F401
from app.modules.vuln_intel import models as _vuln_intel_models  # noqa: F401
from app.modules.workspaces import models as _workspaces_models  # noqa: F401


@celery_app.task(name="aegisgraph.run_intel_correlation", bind=True)
def run_intel_correlation_task(
    _self,
    run_id: str,
    workspace_id: str,
    include_external_refresh: bool = False,
) -> dict[str, str]:
    """Execute workspace threat intelligence correlation asynchronously."""
    settings = get_settings()
    engine = build_engine(settings.database_url)
    session_factory = build_session_factory(engine)
    db = session_factory()
    try:
        run = db.get(CorrelationSyncRun, uuid.UUID(run_id))
        if not run or str(run.workspace_id) != workspace_id:
            return {"status": "not_found", "run_id": run_id}
        completed = execute_workspace_correlation(
            db,
            run=run,
            include_external_refresh=include_external_refresh,
        )
        return {"status": completed.status, "run_id": str(completed.id)}
    finally:
        db.close()


@celery_app.task(name="aegisgraph.reindex_knowledge", bind=True)
def reindex_knowledge_task(_self, workspace_id: str) -> dict[str, int | str]:
    """Rebuild pgvector embeddings for all workspace entities asynchronously."""
    settings = get_settings()
    engine = build_engine(settings.database_url)
    session_factory = build_session_factory(engine)
    db = session_factory()
    try:
        res = reindex_workspace_knowledge(db, workspace_id=uuid.UUID(workspace_id))
        return {"status": "completed", "documents_indexed": int(res["documents_indexed"])}
    finally:
        db.close()
