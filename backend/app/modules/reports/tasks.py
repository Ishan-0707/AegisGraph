"""Celery tasks for asynchronous security report generation."""

import logging
import uuid

from sqlalchemy import select

from app.core.celery_app import celery_app
from app.core.config import get_settings
from app.core.database import build_engine, build_session_factory
from app.core.exceptions import AppError
from app.modules.ai_analyst import models as _ai_analyst_models  # noqa: F401
from app.modules.assets import models as _assets_models  # noqa: F401
from app.modules.attack_paths import models as _attack_paths_models  # noqa: F401
from app.modules.audit import models as _audit_models  # noqa: F401
from app.modules.audit.service import record_audit_event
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


@celery_app.task(
    name="aegisgraph.generate_security_report",
    bind=True,
    max_retries=2,
)
def generate_security_report_task(self, report_id: str) -> dict[str, str]:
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
        if report.status == "completed" and report.file_rel_path:
            return {"status": "completed", "report_id": report_id}
        try:
            execute_report_generation(db, report=report, settings=settings, raise_on_error=True)
            db.commit()
        except Exception as exc:
            is_permanent = isinstance(exc, (AppError, ValueError))
            retries_exhausted = self.request.retries >= self.max_retries
            db.rollback()
            if is_permanent or retries_exhausted:
                refreshed = db.scalar(
                    select(GeneratedReport).where(GeneratedReport.id == uuid.UUID(report_id))
                )
                target = refreshed or report
                target.status = "failed"
                target.error_message = str(exc)[:1000]
                db.commit()
                record_audit_event(
                    db,
                    action="report.generation.failed",
                    resource_type="generated_report",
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
        logger.info("Report %s finished with status=%s", report_id, report.status)
        return {"status": report.status, "report_id": report_id}
    finally:
        db.close()
        engine.dispose()
