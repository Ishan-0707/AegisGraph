"""Workspace-scoped API endpoints for Security Reporting and Exports."""

import uuid

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.streaming import iter_file_chunks
from app.modules.auth.dependencies import (
    WorkspaceContext,
    get_client_ip,
    require_permission,
)
from app.modules.auth.rbac import Permission
from app.modules.reports.schemas import (
    GeneratedReportListResponse,
    GeneratedReportOut,
    GenerateReportRequest,
    ReportFormat,
    ReportTemplateInfo,
    ReportType,
)
from app.modules.reports.service import (
    generate_report_service,
    get_report_detail_service,
    list_report_templates_service,
    list_reports_service,
    prepare_report_download_stream_service,
)

router = APIRouter(
    prefix="/workspaces/{workspace_id}/reports",
    tags=["Security Reports"],
)


def _route_settings(request: Request) -> Settings:
    override = getattr(request.app.state, "settings", None)
    return override if isinstance(override, Settings) else get_settings()


@router.get(
    "/templates",
    response_model=list[ReportTemplateInfo],
    summary="List supported workspace security report templates",
)
def list_report_templates_route(
    workspace_id: uuid.UUID,
    ctx: WorkspaceContext = Depends(require_permission(Permission.REPORT_READ)),
) -> list[ReportTemplateInfo]:
    return list_report_templates_service()


@router.get(
    "",
    response_model=GeneratedReportListResponse,
    summary="List generated security reports in the workspace",
)
def list_reports_route(
    workspace_id: uuid.UUID,
    report_type: ReportType | None = Query(default=None),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.REPORT_READ)),
) -> GeneratedReportListResponse:
    return list_reports_service(
        db,
        workspace_id=ctx.workspace.id,
        report_type=report_type,
        limit=limit,
        offset=offset,
    )


@router.post(
    "",
    response_model=GeneratedReportOut,
    status_code=201,
    summary="Generate a new evidence-backed security report (PDF, JSON, or Markdown)",
)
def generate_report_route(
    workspace_id: uuid.UUID,
    payload: GenerateReportRequest,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.REPORT_GENERATE)),
) -> GeneratedReportOut:
    return generate_report_service(
        db,
        workspace_id=ctx.workspace.id,
        actor=ctx.user,
        payload=payload,
        settings=_route_settings(request),
        ip_address=get_client_ip(request),
    )


@router.get(
    "/{report_id}",
    response_model=GeneratedReportOut,
    summary="Get full structured report content, methodology, and provenance",
)
def get_report_detail_route(
    workspace_id: uuid.UUID,
    report_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.REPORT_READ)),
) -> GeneratedReportOut:
    return get_report_detail_service(
        db,
        workspace_id=ctx.workspace.id,
        report_id=report_id,
    )


@router.get(
    "/{report_id}/download",
    summary="Download generated report as PDF, JSON, or Markdown",
)
def download_report_route(
    workspace_id: uuid.UUID,
    report_id: uuid.UUID,
    request: Request,
    format: ReportFormat | None = Query(default=None),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.REPORT_READ)),
) -> Response:
    file_path, raw, size_bytes, filename, media_type = prepare_report_download_stream_service(
        db,
        workspace_id=ctx.workspace.id,
        report_id=report_id,
        export_format=format,
        actor=ctx.user,
        settings=_route_settings(request),
        ip_address=get_client_ip(request),
    )
    safe_name = filename.replace('"', "").replace("\n", "").replace("\r", "")
    headers = {
        "Content-Disposition": f'attachment; filename="{safe_name}"',
        "Content-Length": str(size_bytes),
        "X-Content-Type-Options": "nosniff",
    }
    if file_path is not None:
        return StreamingResponse(
            iter_file_chunks(file_path),
            media_type=media_type,
            headers=headers,
        )
    assert raw is not None
    return Response(
        content=raw,
        media_type=media_type,
        headers=headers,
    )
