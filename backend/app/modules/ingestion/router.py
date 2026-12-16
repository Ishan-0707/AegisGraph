"""Workspace-scoped HTTP routes for ingestion, scans, findings, and scanner status."""

import uuid

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile, status
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.rate_limit import enforce_rate_limit
from app.modules.auth.dependencies import (
    WorkspaceContext,
    get_client_ip,
    require_permission,
)
from app.modules.auth.rbac import Permission
from app.modules.ingestion.schemas import (
    ArtifactSourceType,
    AssetPackageListResponse,
    FindingSeverity,
    IngestionArtifactOut,
    RepositoryRegisterRequest,
    ScanCreateRequest,
    ScanJobDetailOut,
    ScanJobListResponse,
    ScannerName,
    ScannersStatusResponse,
    ScanStatus,
    SecurityFindingListResponse,
    SecurityFindingOut,
)
from app.modules.ingestion.service import (
    cancel_scan_job,
    check_worker_scanners,
    create_and_dispatch_scan,
    get_finding_detail,
    get_scan_detail,
    list_artifacts,
    list_findings,
    list_packages,
    list_scans,
    register_repository_artifact,
    upload_ingestion_artifact_from_temp,
)
from app.modules.ingestion.validators import (
    cleanup_temp_ingestion_file,
    stream_ingestion_to_temp,
)

router = APIRouter(prefix="/workspaces/{workspace_id}", tags=["Security Ingestion & Scans"])


def _route_settings(request: Request) -> Settings:
    override = getattr(getattr(request, "app", None), "state", None)
    candidate = getattr(override, "settings", None)
    return candidate if isinstance(candidate, Settings) else get_settings()


@router.get(
    "/scanners",
    response_model=ScannersStatusResponse,
    summary="Retrieve scanner binary availability and version metadata",
)
def get_scanners_status(
    workspace_id: uuid.UUID,
    request: Request,
    ctx: WorkspaceContext = Depends(require_permission(Permission.SCAN_READ)),
) -> ScannersStatusResponse:
    return check_worker_scanners(request.app.state.settings)


@router.post(
    "/artifacts/upload",
    response_model=IngestionArtifactOut,
    status_code=status.HTTP_201_CREATED,
    summary="Upload and validate a source file, archive, SBOM, or scanner report",
)
async def upload_artifact(
    workspace_id: uuid.UUID,
    request: Request,
    file: UploadFile = File(...),
    source_type: ArtifactSourceType | None = Form(default=None),
    asset_id: uuid.UUID | None = Form(default=None),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ARTIFACT_UPLOAD)),
    db: Session = Depends(get_db),
) -> IngestionArtifactOut:
    settings = _route_settings(request)
    await run_in_threadpool(
        enforce_rate_limit,
        settings,
        bucket="ingestion_upload",
        subject=f"{ctx.workspace.id}:{ctx.user.id}",
        limit=settings.mutation_rate_limit_per_minute,
        message="Upload rate limit exceeded. Please wait before submitting another artifact.",
    )
    streamed = None
    try:
        streamed = await stream_ingestion_to_temp(
            file,
            filename=file.filename,
            settings=settings,
        )
        return await run_in_threadpool(
            upload_ingestion_artifact_from_temp,
            db,
            workspace_id=ctx.workspace.id,
            actor=ctx.user,
            content_type=file.content_type,
            streamed=streamed,
            declared_source_type=source_type,
            asset_id=asset_id,
            settings=settings,
            ip_address=get_client_ip(request),
        )
    finally:
        if streamed is not None:
            cleanup_temp_ingestion_file(streamed.temp_path)
        await file.close()


@router.post(
    "/artifacts/repository",
    response_model=IngestionArtifactOut,
    status_code=status.HTTP_201_CREATED,
    summary="Register an authorized HTTPS repository for ingestion",
)
def register_repository(
    workspace_id: uuid.UUID,
    payload: RepositoryRegisterRequest,
    request: Request,
    ctx: WorkspaceContext = Depends(require_permission(Permission.ARTIFACT_UPLOAD)),
    db: Session = Depends(get_db),
) -> IngestionArtifactOut:
    settings = _route_settings(request)
    enforce_rate_limit(
        settings,
        bucket="ingestion_repo",
        subject=f"{ctx.workspace.id}:{ctx.user.id}",
        limit=settings.mutation_rate_limit_per_minute,
    )
    return register_repository_artifact(
        db,
        workspace_id=ctx.workspace.id,
        actor=ctx.user,
        payload=payload,
        settings=settings,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/artifacts",
    response_model=list[IngestionArtifactOut],
    summary="List workspace ingestion artifacts",
)
def get_artifacts(
    workspace_id: uuid.UUID,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    ctx: WorkspaceContext = Depends(require_permission(Permission.SCAN_READ)),
    db: Session = Depends(get_db),
) -> list[IngestionArtifactOut]:
    return list_artifacts(db, workspace_id=ctx.workspace.id, limit=limit, offset=offset)


@router.post(
    "/scans",
    response_model=ScanJobDetailOut,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Create and dispatch an asynchronous security scan job",
)
def create_scan(
    workspace_id: uuid.UUID,
    payload: ScanCreateRequest,
    request: Request,
    ctx: WorkspaceContext = Depends(require_permission(Permission.SCAN_CREATE)),
    db: Session = Depends(get_db),
) -> ScanJobDetailOut:
    settings = _route_settings(request)
    enforce_rate_limit(
        settings,
        bucket="ingestion_scan",
        subject=f"{ctx.workspace.id}:{ctx.user.id}",
        limit=settings.mutation_rate_limit_per_minute,
    )
    return create_and_dispatch_scan(
        db,
        workspace_id=ctx.workspace.id,
        actor=ctx.user,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/scans",
    response_model=ScanJobListResponse,
    summary="List security scan jobs in the workspace",
)
def get_scans(
    workspace_id: uuid.UUID,
    status_filter: ScanStatus | None = Query(default=None, alias="status"),
    asset_id: uuid.UUID | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    ctx: WorkspaceContext = Depends(require_permission(Permission.SCAN_READ)),
    db: Session = Depends(get_db),
) -> ScanJobListResponse:
    return list_scans(
        db,
        workspace_id=ctx.workspace.id,
        status_filter=status_filter,
        asset_id=asset_id,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/scans/{scan_id}",
    response_model=ScanJobDetailOut,
    summary="View scan job details and per-scanner execution status",
)
def get_scan(
    workspace_id: uuid.UUID,
    scan_id: uuid.UUID,
    ctx: WorkspaceContext = Depends(require_permission(Permission.SCAN_READ)),
    db: Session = Depends(get_db),
) -> ScanJobDetailOut:
    return get_scan_detail(db, workspace_id=ctx.workspace.id, scan_id=scan_id)


@router.post(
    "/scans/{scan_id}/cancel",
    response_model=ScanJobDetailOut,
    summary="Cancel an eligible queued or running scan job",
)
def cancel_scan(
    workspace_id: uuid.UUID,
    scan_id: uuid.UUID,
    request: Request,
    ctx: WorkspaceContext = Depends(require_permission(Permission.SCAN_CANCEL)),
    db: Session = Depends(get_db),
) -> ScanJobDetailOut:
    return cancel_scan_job(
        db,
        workspace_id=ctx.workspace.id,
        scan_id=scan_id,
        actor=ctx.user,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/findings",
    response_model=SecurityFindingListResponse,
    summary="List normalized security findings for the workspace",
)
def get_findings(
    workspace_id: uuid.UUID,
    q: str | None = Query(default=None, max_length=200),
    source_scanner: ScannerName | None = Query(default=None),
    severity: FindingSeverity | None = Query(default=None),
    scan_job_id: uuid.UUID | None = Query(default=None),
    asset_id: uuid.UUID | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    ctx: WorkspaceContext = Depends(require_permission(Permission.FINDING_READ)),
    db: Session = Depends(get_db),
) -> SecurityFindingListResponse:
    return list_findings(
        db,
        workspace_id=ctx.workspace.id,
        q=q,
        source_scanner=source_scanner,
        severity=severity,
        scan_job_id=scan_job_id,
        asset_id=asset_id,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/findings/{finding_id}",
    response_model=SecurityFindingOut,
    summary="View normalized security finding details and provenance",
)
def get_finding(
    workspace_id: uuid.UUID,
    finding_id: uuid.UUID,
    ctx: WorkspaceContext = Depends(require_permission(Permission.FINDING_READ)),
    db: Session = Depends(get_db),
) -> SecurityFindingOut:
    return get_finding_detail(db, workspace_id=ctx.workspace.id, finding_id=finding_id)


@router.get(
    "/packages",
    response_model=AssetPackageListResponse,
    summary="List SBOM and dependency packages extracted from ingestion",
)
def get_packages(
    workspace_id: uuid.UUID,
    scan_job_id: uuid.UUID | None = Query(default=None),
    q: str | None = Query(default=None, max_length=200),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    ctx: WorkspaceContext = Depends(require_permission(Permission.SCAN_READ)),
    db: Session = Depends(get_db),
) -> AssetPackageListResponse:
    return list_packages(
        db,
        workspace_id=ctx.workspace.id,
        scan_job_id=scan_job_id,
        q=q,
        page=page,
        page_size=page_size,
    )
