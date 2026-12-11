"""Celery background task for bounded workspace attack-path analysis."""

import uuid

from app.core.celery_app import celery_app
from app.core.config import get_settings
from app.core.database import build_engine, build_session_factory
from app.modules.assets import models as _assets_models  # noqa: F401
from app.modules.attack_paths.models import AttackPathAnalysisRun
from app.modules.attack_paths.service import execute_attack_path_analysis
from app.modules.audit import models as _audit_models  # noqa: F401
from app.modules.auth import models as _auth_models  # noqa: F401
from app.modules.graph import models as _graph_models  # noqa: F401
from app.modules.ingestion import models as _ingestion_models  # noqa: F401
from app.modules.vuln_intel import models as _vuln_intel_models  # noqa: F401
from app.modules.workspaces import models as _workspaces_models  # noqa: F401


@celery_app.task(name="aegisgraph.run_attack_path_analysis", bind=True)
def run_attack_path_analysis_task(
    _self,
    run_id: str,
    workspace_id: str,
    auto_detect_entry_points: bool = True,
) -> dict[str, str]:
    """Execute persisted workspace attack-path discovery, scoring & chokepoint analysis."""
    settings = get_settings()
    engine = build_engine(settings.database_url)
    session_factory = build_session_factory(engine)
    db = session_factory()
    try:
        run = db.get(AttackPathAnalysisRun, uuid.UUID(run_id))
        if not run or str(run.workspace_id) != workspace_id:
            return {"status": "not_found", "run_id": run_id}
        completed = execute_attack_path_analysis(
            db,
            run=run,
            auto_detect_entry_points=auto_detect_entry_points,
        )
        return {"status": completed.status, "run_id": str(completed.id)}
    finally:
        db.close()
