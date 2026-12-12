"""Celery tasks for asynchronous security report generation."""

import logging
import uuid

from sqlalchemy import select

from app.core.celery_app import celery_app
from app.core.config import get_settings
from app.core.database import build_engine, build_session_factory
from app.modules.ai_analyst import models as _ai_analyst_models  # noqa: F401
from app.modules.assets import models as _assets_models  # noqa: F401
from app.modules.attack_paths import models as _attack_paths_models  # noqa: F401
from app.modules.audit import models as _audit_models  # noqa: F401
from app.modules.auth import models as _auth_models  # noqa: F401
from app.modules.evidence import models as _evidence_models  # noqa: F401
from app.modules.investigations import models as _investigations_models  # noqa: F401
from app.modules.ml_detection import models as _ml_detection_models  # noqa: F401
from app.modules.reports.models import GeneratedReport
from app.modules.reports.service import execute_report_generation
from app.modules.simulations import models as _simulations_models  # noqa: F401
from app.modules.vuln_intel import models as _vuln_intel_models  # noqa: F401
from app.modules.workspaces import models as _workspaces_models  # noqa: F401

logger = logging.getLogger(__name__)


@celery_app.task(name="aegisgraph.generate_security_report")
def generate_security_report_task(report_id: str) -> dict[str, str]:
    """Generate persisted report JSON/PDF/Markdown asynchronously inside Celery."""
    settings = get_settings()
    engine = build_engine(settings.database_url)
    session_factory = build_session_factory(engine)
    db = session_factory()
    try:
        report = db.scalar(
            select(GeneratedReport).where(GeneratedReport.id == uuid.UUID(report_id))
        )
        if report is None:
            return {"status": "not_found", "report_id": report_id}
        execute_report_generation(db, report=report, settings=settings)
        db.commit()
        logger.info("Report %s finished with status=%s", report_id, report.status)
        return {"status": report.status, "report_id": report_id}
    finally:
        db.close()
        engine.dispose()
