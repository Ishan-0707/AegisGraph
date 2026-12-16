"""Workspace-scoped API endpoints for Evidence Management & Chain-of-Custody."""

import asyncio
import uuid

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
)
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.exceptions import AppError
from app.core.streaming import iter_file_chunks
from app.modules.auth.dependencies import (
    WorkspaceContext,
    get_client_ip,
    require_permission,
)
from app.modules.auth.rbac import Permission
from app.modules.evidence.schemas import (
    CreateReferenceEvidenceRequest,
    EvidenceDetailOut,
    EvidenceListResponse,
    EvidenceRecordOut,
    EvidenceType,
    EvidenceVerifyResponse,
)
from app.modules.evidence.service import (
    create_reference_evidence_service,
    get_evidence_detail_service,
    list_evidence_service,
    prepare_evidence_download_stream_service,
    upload_evidence_file_service,
    verify_evidence_integrity_service,
)
from app.modules.evidence.storage import cleanup_temp_file, stream_evidence_to_temp

router = APIRouter(
    prefix="/workspaces/{workspace_id}/evidence",
    tags=["Evidence Management"],
)


def _route_settings(request: Request) -> Settings:
    override = getattr(request.app.state, "settings", None)
    return override if isinstance(override, Settings) else get_settings()


@router.get(
    "",
    response_model=EvidenceListResponse,
    summary="List evidence records in the workspace",
)
def list_evidence_route(
    workspace_id: uuid.UUID,
    investigation_id: uuid.UUID | None = Query(default=None),
    evidence_type: EvidenceType | None = Query(default=None),
    limit: int = Query(default=30, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.EVIDENCE_READ)),
) -> EvidenceListResponse:
    return list_evidence_service(
        db,
        workspace_id=ctx.workspace.id,
        investigation_id=investigation_id,
        evidence_type=evidence_type,
        limit=limit,
        offset=offset,
    )


@router.post(
    "/upload",
    response_model=EvidenceRecordOut,
    status_code=201,
    summary="Safely upload a file-backed evidence artifact with SHA-256 custody logging",
)
async def upload_evidence_route(
    workspace_id: uuid.UUID,
    request: Request,
    title: str = Form(min_length=3, max_length=240),
    description: str | None = Form(default=None),
    evidence_type: str = Form(default="file_artifact"),
    classification: str = Form(default="supporting_artifact"),
    investigation_id: uuid.UUID | None = Form(default=None),
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.EVIDENCE_MANAGE)),
) -> EvidenceRecordOut:
    settings = _route_settings(request)
    streamed = None
    try:
        streamed = await stream_evidence_to_temp(
            file,
            filename=file.filename,
            settings=settings,
        )
        return await run_in_threadpool(
            upload_evidence_file_service,
            db,
            workspace_id=ctx.workspace.id,
            actor=ctx.user,
            title=title,
            description=description,
            evidence_type=evidence_type,
            classification=classification,
            investigation_id=investigation_id,
            filename=file.filename,
            content_type=file.content_type,
            settings=settings,
            streamed=streamed,
            ip_address=get_client_ip(request),
        )
    except (AppError, HTTPException):
        raise
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Evidence upload was interrupted.") from exc
    finally:
        if streamed is not None:
            cleanup_temp_file(streamed.temp_path)
        await file.close()


@router.post(
    "/reference",
    response_model=EvidenceRecordOut,
    status_code=201,
    summary="Register canonical-entity-backed evidence without duplicating source records",
)
def create_reference_evidence_route(
    workspace_id: uuid.UUID,
    payload: CreateReferenceEvidenceRequest,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.EVIDENCE_MANAGE)),
) -> EvidenceRecordOut:
    return create_reference_evidence_service(
        db,
        workspace_id=ctx.workspace.id,
        actor=ctx.user,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/{evidence_id}",
    response_model=EvidenceDetailOut,
    summary="Get evidence details and chain-of-custody timeline",
)
def get_evidence_detail_route(
    workspace_id: uuid.UUID,
    evidence_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.EVIDENCE_READ)),
) -> EvidenceDetailOut:
    return get_evidence_detail_service(
        db,
        workspace_id=ctx.workspace.id,
        evidence_id=evidence_id,
    )


@router.post(
    "/{evidence_id}/verify",
    response_model=EvidenceVerifyResponse,
    summary="Recompute SHA-256 integrity hash and record custody verification event",
)
def verify_evidence_route(
    workspace_id: uuid.UUID,
    evidence_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.EVIDENCE_READ)),
) -> EvidenceVerifyResponse:
    return verify_evidence_integrity_service(
        db,
        workspace_id=ctx.workspace.id,
        evidence_id=evidence_id,
        actor=ctx.user,
        settings=_route_settings(request),
        ip_address=get_client_ip(request),
    )


@router.get(
    "/{evidence_id}/download",
    summary="Securely download evidence artifact and append custody access event",
)
def download_evidence_route(
    workspace_id: uuid.UUID,
    evidence_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.EVIDENCE_READ)),
) -> Response:
    file_path, payload_bytes, size_bytes, filename, content_type = (
        prepare_evidence_download_stream_service(
            db,
            workspace_id=ctx.workspace.id,
            evidence_id=evidence_id,
            actor=ctx.user,
            settings=_route_settings(request),
            ip_address=get_client_ip(request),
        )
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
            media_type=content_type,
            headers=headers,
        )
    assert payload_bytes is not None
    return Response(
        content=payload_bytes,
        media_type=content_type,
        headers=headers,
    )
