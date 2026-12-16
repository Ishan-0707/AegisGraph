"""Service layer for Evidence-Backed Security Reporting and Export."""

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.celery_app import celery_app
from app.core.config import Settings
from app.core.exceptions import AppError
from app.modules.audit.service import record_audit_event
from app.modules.auth.models import User
from app.modules.investigations.models import Investigation
from app.modules.reports.generator import REPORT_TEMPLATES, build_report_payload
from app.modules.reports.models import GeneratedReport
from app.modules.reports.pdf_renderer import (
    persist_report_artifact,
    render_report_markdown,
    render_report_pdf_bytes,
)
from app.modules.reports.schemas import (
    GeneratedReportListResponse,
    GeneratedReportOut,
    GenerateReportRequest,
    ReportTemplateInfo,
)
from app.modules.simulations.models import SimulationRun

DEFAULT_TITLES = {t.report_type: t.title for t in REPORT_TEMPLATES}


def execute_report_generation(
    db: Session,
    *,
    report: GeneratedReport,
    settings: Settings,
    raise_on_error: bool = False,
) -> GeneratedReport:
    """Build report payload from persisted DB data and persist output artifact."""
    if report.status == "completed" and report.file_rel_path:
        return report
    report.status = "running"
    db.flush()
    try:
        content, methodology, limitations = build_report_payload(db, report=report)
        rel_path, sha = persist_report_artifact(
            base_dir=settings.reports_storage_dir,
            workspace_id=str(report.workspace_id),
            report_id=str(report.id),
            report_format=report.report_format,
            content=content,
        )
        report.content_json = content
        report.methodology_note = methodology
        report.limitations_json = limitations
        report.file_rel_path = rel_path
        report.sha256_hash = sha
        report.status = "completed"
        report.generated_at = datetime.now(UTC)
        report.error_message = None
    except Exception as exc:  # noqa: BLE001
        if raise_on_error:
            raise
        report.status = "failed"
        report.error_message = str(exc)[:1000]
    db.flush()
    return report


def list_report_templates_service() -> list[ReportTemplateInfo]:
    return REPORT_TEMPLATES


def generate_report_service(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    actor: User,
    payload: GenerateReportRequest,
    settings: Settings,
    ip_address: str | None = None,
) -> GeneratedReportOut:
    if payload.period_start and payload.period_end and payload.period_end < payload.period_start:
        raise AppError(
            "Report period_end must be at or after period_start.",
            code="invalid_report_period",
            status_code=422,
        )
    if payload.report_type == "investigation_report" and payload.investigation_id is None:
        raise AppError(
            "Investigation report requires an investigation_id.",
            code="report_entity_required",
            status_code=422,
        )
    if payload.report_type == "simulation_comparison" and payload.simulation_id is None:
        raise AppError(
            "Simulation comparison report requires a simulation_id.",
            code="report_entity_required",
            status_code=422,
        )
    if payload.investigation_id:
        investigation = db.scalar(
            select(Investigation).where(
                Investigation.workspace_id == workspace_id,
                Investigation.id == payload.investigation_id,
            )
        )
        if investigation is None:
            raise AppError(
                "Referenced investigation was not found in this workspace.",
                code="cross_workspace_reference",
                status_code=404,
            )
    if payload.simulation_id:
        simulation = db.scalar(
            select(SimulationRun).where(
                SimulationRun.workspace_id == workspace_id,
                SimulationRun.id == payload.simulation_id,
            )
        )
        if simulation is None:
            raise AppError(
                "Referenced simulation was not found in this workspace.",
                code="cross_workspace_reference",
                status_code=404,
            )
        if payload.report_type == "simulation_comparison" and simulation.status != "completed":
            raise AppError(
                "Simulation comparison requires a completed simulation.",
                code="report_entity_not_ready",
                status_code=409,
            )
    title = (payload.title or DEFAULT_TITLES.get(payload.report_type, "Security Report")).strip()
    report = GeneratedReport(
        workspace_id=workspace_id,
        created_by=actor.id,
        investigation_id=payload.investigation_id,
        simulation_id=payload.simulation_id,
        report_type=payload.report_type,
        title=title,
        report_format=payload.report_format,
        scope_summary=(payload.scope_summary or "Full workspace").strip(),
        period_start=payload.period_start,
        period_end=payload.period_end,
        status="queued",
    )
    db.add(report)
    db.flush()

    if payload.run_async:
        try:
            task = celery_app.send_task(
                "aegisgraph.generate_security_report",
                args=[str(report.id)],
            )
            report.celery_task_id = str(task.id)
        except Exception:  # noqa: BLE001
            execute_report_generation(db, report=report, settings=settings)
    else:
        execute_report_generation(db, report=report, settings=settings)

    record_audit_event(
        db,
        action="report.generated",
        resource_type="generated_report",
        resource_id=str(report.id),
        outcome="success" if report.status != "failed" else "failure",
        workspace_id=workspace_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        ip_address=ip_address,
        metadata={
            "report_type": report.report_type,
            "report_format": report.report_format,
            "status": report.status,
            "run_async": payload.run_async,
        },
        commit=True,
    )
    db.refresh(report)
    return GeneratedReportOut.model_validate(report)


def list_reports_service(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    report_type: str | None = None,
    limit: int = 25,
    offset: int = 0,
) -> GeneratedReportListResponse:
    filters: list[Any] = [GeneratedReport.workspace_id == workspace_id]
    if report_type:
        filters.append(GeneratedReport.report_type == report_type)
    total = int(db.scalar(select(func.count(GeneratedReport.id)).where(*filters)) or 0)
    rows = list(
        db.scalars(
            select(GeneratedReport)
            .where(*filters)
            .order_by(GeneratedReport.created_at.desc())
            .limit(limit)
            .offset(offset)
        ).all()
    )
    return GeneratedReportListResponse(
        items=[GeneratedReportOut.model_validate(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


def get_report_detail_service(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    report_id: uuid.UUID,
) -> GeneratedReportOut:
    row = db.scalar(
        select(GeneratedReport).where(
            GeneratedReport.workspace_id == workspace_id,
            GeneratedReport.id == report_id,
        )
    )
    if row is None:
        raise AppError("Report not found in workspace.", code="report_not_found", status_code=404)
    return GeneratedReportOut.model_validate(row)


def prepare_report_download_stream_service(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    report_id: uuid.UUID,
    export_format: str | None,
    actor: User,
    settings: Settings,
    ip_address: str | None = None,
) -> tuple[Path | None, bytes | None, int, str, str]:
    """Authorize, audit export event, and prepare chunked stream or on-demand bytes."""
    row = db.scalar(
        select(GeneratedReport).where(
            GeneratedReport.workspace_id == workspace_id,
            GeneratedReport.id == report_id,
        )
    )
    if row is None:
        raise AppError("Report not found in workspace.", code="report_not_found", status_code=404)
    if row.status != "completed":
        raise AppError(
            "Report has not completed generation yet.", code="report_not_ready", status_code=409
        )

    fmt = export_format or row.report_format
    if fmt not in ("json", "pdf", "markdown"):
        raise AppError("Unsupported export format.", code="invalid_report_format", status_code=422)

    file_path: Path | None = None
    raw: bytes | None = None
    if fmt == row.report_format and row.file_rel_path:
        root = Path(settings.reports_storage_dir).resolve()
        candidate = (root / row.file_rel_path).resolve()
        if candidate.is_relative_to(root) and candidate.exists():
            file_path = candidate
            size_bytes = candidate.stat().st_size
        else:
            raw = _render_on_demand(row.content_json, fmt)
            size_bytes = len(raw)
    else:
        raw = _render_on_demand(row.content_json, fmt)
        size_bytes = len(raw)

    ext = "md" if fmt == "markdown" else fmt
    media = (
        "application/pdf"
        if fmt == "pdf"
        else ("text/markdown; charset=utf-8" if fmt == "markdown" else "application/json")
    )
    filename = f"aegisgraph_{row.report_type}_{str(row.id)[:8]}.{ext}"

    record_audit_event(
        db,
        action="report.exported",
        resource_type="generated_report",
        resource_id=str(row.id),
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        ip_address=ip_address,
        metadata={"export_format": fmt, "filename": filename, "size_bytes": size_bytes},
        commit=True,
    )
    return file_path, raw, size_bytes, filename, media


def export_report_bytes_service(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    report_id: uuid.UUID,
    export_format: str | None,
    actor: User,
    settings: Settings,
    ip_address: str | None = None,
) -> tuple[bytes, str, str]:
    file_path, raw, _, filename, media = prepare_report_download_stream_service(
        db,
        workspace_id=workspace_id,
        report_id=report_id,
        export_format=export_format,
        actor=actor,
        settings=settings,
        ip_address=ip_address,
    )
    if file_path is not None:
        return file_path.read_bytes(), filename, media
    assert raw is not None
    return raw, filename, media


def _render_on_demand(content: dict[str, Any], fmt: str) -> bytes:
    if fmt == "pdf":
        return render_report_pdf_bytes(content)
    if fmt == "markdown":
        return render_report_markdown(content).encode("utf-8")
    return json.dumps(content, indent=2, default=str).encode("utf-8")
