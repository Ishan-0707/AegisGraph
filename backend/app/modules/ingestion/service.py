"""Service layer for security ingestion, scan orchestration, and findings queries."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.celery_app import celery_app
from app.core.config import Settings
from app.core.exceptions import AppError
from app.modules.assets.models import Asset
from app.modules.audit.service import record_audit_event
from app.modules.auth.models import User
from app.modules.ingestion.models import (
    FINDING_SEVERITIES,
    SCANNER_NAMES,
    AssetPackage,
    IngestionArtifact,
    ScanJob,
    ScannerExecution,
    SecurityFinding,
)
from app.modules.ingestion.scanners import get_scanner_status
from app.modules.ingestion.schemas import (
    AssetPackageListResponse,
    AssetPackageOut,
    FindingsSummary,
    IngestionArtifactOut,
    RepositoryRegisterRequest,
    ScanCreateRequest,
    ScanJobDetailOut,
    ScanJobListResponse,
    ScanJobOut,
    ScannerExecutionOut,
    ScannersStatusResponse,
    SecurityFindingListResponse,
    SecurityFindingOut,
)
from app.modules.ingestion.validators import (
    StreamedIngestionTemp,
    cleanup_temp_ingestion_file,
    finalize_temp_ingestion_file,
    persist_validated_upload,
    validate_and_classify_temp_file,
    validate_and_classify_upload,
    validate_git_ref,
    validate_repository_url,
)


def _verify_asset_in_workspace(
    db: Session, *, workspace_id: uuid.UUID, asset_id: uuid.UUID | None
) -> None:
    if asset_id is None:
        return
    exists = db.scalar(
        select(Asset.id).where(Asset.id == asset_id, Asset.workspace_id == workspace_id)
    )
    if exists is None:
        raise AppError(
            "Referenced asset not found in workspace.",
            code="asset_not_found",
            status_code=404,
        )


def check_worker_scanners(settings: Settings) -> ScannersStatusResponse:
    """Inspect Celery worker reachability and return scanner availability/versions."""
    worker_online = False
    try:
        ping_resp = celery_app.control.inspect(timeout=1.0).ping()
        worker_online = bool(ping_resp)
    except Exception:  # noqa: BLE001
        worker_online = False
    return get_scanner_status(settings, worker_online=worker_online)


def upload_ingestion_artifact(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    actor: User,
    filename: str | None,
    content_type: str | None,
    raw_bytes: bytes,
    declared_source_type: str | None,
    asset_id: uuid.UUID | None,
    settings: Settings,
    ip_address: str | None = None,
) -> IngestionArtifactOut:
    """Validate, safely store, and record an uploaded security artifact."""
    _verify_asset_in_workspace(db, workspace_id=workspace_id, asset_id=asset_id)

    validated = validate_and_classify_upload(
        filename=filename,
        raw_bytes=raw_bytes,
        declared_source_type=declared_source_type,
        settings=settings,
    )

    artifact_id = uuid.uuid4()
    stored_path = persist_validated_upload(
        base_dir=settings.ingestion_storage_dir,
        workspace_id=str(workspace_id),
        artifact_id=str(artifact_id),
        safe_filename=validated.safe_filename,
        raw_bytes=raw_bytes,
    )

    artifact = IngestionArtifact(
        id=artifact_id,
        workspace_id=workspace_id,
        asset_id=asset_id,
        uploaded_by=actor.id,
        source_type=validated.source_type,
        original_filename=validated.safe_filename,
        content_type=(content_type or "application/octet-stream")[:120],
        sha256=validated.sha256,
        size_bytes=validated.size_bytes,
        storage_path=str(stored_path),
        sbom_format=validated.sbom_format,
        validation_status="validated",
        metadata_json=validated.metadata,
    )
    db.add(artifact)
    record_audit_event(
        db,
        action="ingestion.artifact_uploaded",
        resource_type="ingestion_artifact",
        resource_id=str(artifact.id),
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        metadata={
            "source_type": artifact.source_type,
            "filename": artifact.original_filename,
            "sha256": artifact.sha256,
            "size_bytes": artifact.size_bytes,
            "sbom_format": artifact.sbom_format,
        },
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(artifact)
    return IngestionArtifactOut.model_validate(artifact)


def upload_ingestion_artifact_from_temp(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    actor: User,
    content_type: str | None,
    streamed: StreamedIngestionTemp,
    declared_source_type: str | None,
    asset_id: uuid.UUID | None,
    settings: Settings,
    ip_address: str | None = None,
) -> IngestionArtifactOut:
    """Validate a disk-spooled ingestion file, promote atomically, and persist DB metadata."""
    _verify_asset_in_workspace(db, workspace_id=workspace_id, asset_id=asset_id)

    validated = validate_and_classify_temp_file(
        streamed=streamed,
        declared_source_type=declared_source_type,
        settings=settings,
    )

    artifact_id = uuid.uuid4()
    stored_path = finalize_temp_ingestion_file(
        temp_path=streamed.temp_path,
        base_dir=settings.ingestion_storage_dir,
        workspace_id=str(workspace_id),
        artifact_id=str(artifact_id),
        safe_filename=validated.safe_filename,
    )

    try:
        artifact = IngestionArtifact(
            id=artifact_id,
            workspace_id=workspace_id,
            asset_id=asset_id,
            uploaded_by=actor.id,
            source_type=validated.source_type,
            original_filename=validated.safe_filename,
            content_type=(content_type or "application/octet-stream")[:120],
            sha256=validated.sha256,
            size_bytes=validated.size_bytes,
            storage_path=str(stored_path),
            sbom_format=validated.sbom_format,
            validation_status="validated",
            metadata_json=validated.metadata,
        )
        db.add(artifact)
        record_audit_event(
            db,
            action="ingestion.artifact_uploaded",
            resource_type="ingestion_artifact",
            resource_id=str(artifact.id),
            outcome="success",
            workspace_id=workspace_id,
            actor_user_id=actor.id,
            actor_email=actor.email,
            metadata={
                "source_type": artifact.source_type,
                "filename": artifact.original_filename,
                "sha256": artifact.sha256,
                "size_bytes": artifact.size_bytes,
                "sbom_format": artifact.sbom_format,
            },
            ip_address=ip_address,
        )
        db.commit()
        db.refresh(artifact)
        return IngestionArtifactOut.model_validate(artifact)
    except BaseException:
        db.rollback()
        cleanup_temp_ingestion_file(stored_path)
        raise


def register_repository_artifact(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    actor: User,
    payload: RepositoryRegisterRequest,
    settings: Settings,
    ip_address: str | None = None,
) -> IngestionArtifactOut:
    """Validate and register an authorized HTTPS repository target."""
    _verify_asset_in_workspace(db, workspace_id=workspace_id, asset_id=payload.asset_id)
    validated_url = validate_repository_url(payload.repository_url, settings)
    validated_ref = validate_git_ref(payload.git_ref)

    artifact = IngestionArtifact(
        workspace_id=workspace_id,
        asset_id=payload.asset_id,
        uploaded_by=actor.id,
        source_type="repository",
        repository_url=validated_url,
        git_ref=validated_ref,
        validation_status="validated",
        metadata_json={"scheme": "https"},
    )
    db.add(artifact)
    db.flush()

    record_audit_event(
        db,
        action="ingestion.repository_registered",
        resource_type="ingestion_artifact",
        resource_id=str(artifact.id),
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        metadata={"repository_url": validated_url, "git_ref": validated_ref},
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(artifact)
    return IngestionArtifactOut.model_validate(artifact)


def list_artifacts(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    limit: int = 50,
    offset: int = 0,
) -> list[IngestionArtifactOut]:
    bounded_limit = max(1, min(limit, 200))
    bounded_offset = max(0, offset)
    rows = db.scalars(
        select(IngestionArtifact)
        .where(IngestionArtifact.workspace_id == workspace_id)
        .order_by(IngestionArtifact.created_at.desc(), IngestionArtifact.id.asc())
        .offset(bounded_offset)
        .limit(bounded_limit)
    ).all()
    return [IngestionArtifactOut.model_validate(row) for row in rows]


def create_and_dispatch_scan(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    actor: User,
    payload: ScanCreateRequest,
    ip_address: str | None = None,
) -> ScanJobDetailOut:
    """Create a ScanJob + ScannerExecutions and dispatch asynchronous Celery task."""
    artifact = db.scalar(
        select(IngestionArtifact).where(
            IngestionArtifact.id == payload.artifact_id,
            IngestionArtifact.workspace_id == workspace_id,
        )
    )
    if artifact is None or artifact.validation_status != "validated":
        raise AppError(
            "Ingestion artifact not found in workspace.",
            code="artifact_not_found",
            status_code=404,
        )

    effective_asset_id = payload.asset_id or artifact.asset_id
    _verify_asset_in_workspace(db, workspace_id=workspace_id, asset_id=effective_asset_id)

    job = ScanJob(
        workspace_id=workspace_id,
        asset_id=effective_asset_id,
        artifact_id=artifact.id,
        created_by=actor.id,
        scanners_requested=list(payload.scanners),
        status="queued",
    )
    db.add(job)
    db.flush()

    executions: list[ScannerExecution] = []
    for scanner_name in payload.scanners:
        ex = ScannerExecution(
            scan_job_id=job.id,
            workspace_id=workspace_id,
            scanner_name=scanner_name,
            status="queued",
        )
        db.add(ex)
        executions.append(ex)

    record_audit_event(
        db,
        action="scan.created",
        resource_type="scan_job",
        resource_id=str(job.id),
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        metadata={
            "artifact_id": str(artifact.id),
            "scanners": list(payload.scanners),
        },
        ip_address=ip_address,
    )
    db.commit()

    # Dispatch after commit so worker sees persisted rows
    try:
        async_result = celery_app.send_task("aegisgraph.run_scan_job", args=[str(job.id)])
        job.celery_task_id = async_result.id
        db.commit()
    except Exception as exc:  # noqa: BLE001
        job.status = "failed"
        job.error_message = f"Failed to enqueue scan task: {type(exc).__name__}"
        job.completed_at = datetime.now(UTC)
        db.commit()
        raise AppError(
            "Unable to enqueue scan task to background worker.",
            code="scan_dispatch_failed",
            status_code=503,
        ) from exc

    db.refresh(job)
    for ex in executions:
        db.refresh(ex)

    return ScanJobDetailOut(
        **ScanJobOut.model_validate(job).model_dump(),
        executions=[ScannerExecutionOut.model_validate(ex) for ex in executions],
        artifact=IngestionArtifactOut.model_validate(artifact),
    )


def list_scans(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    status_filter: str | None = None,
    asset_id: uuid.UUID | None = None,
    page: int = 1,
    page_size: int = 20,
) -> ScanJobListResponse:
    filters = [ScanJob.workspace_id == workspace_id]
    if status_filter:
        filters.append(ScanJob.status == status_filter)
    if asset_id:
        filters.append(ScanJob.asset_id == asset_id)

    total = db.scalar(select(func.count()).select_from(ScanJob).where(*filters)) or 0
    rows = db.scalars(
        select(ScanJob)
        .where(*filters)
        .order_by(ScanJob.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    return ScanJobListResponse(
        items=[ScanJobOut.model_validate(r) for r in rows],
        total=int(total),
        page=page,
        page_size=page_size,
    )


def get_scan_detail(
    db: Session, *, workspace_id: uuid.UUID, scan_id: uuid.UUID
) -> ScanJobDetailOut:
    job = db.scalar(
        select(ScanJob).where(ScanJob.id == scan_id, ScanJob.workspace_id == workspace_id)
    )
    if job is None:
        raise AppError("Scan job not found.", code="scan_not_found", status_code=404)

    executions = db.scalars(
        select(ScannerExecution)
        .where(ScannerExecution.scan_job_id == job.id)
        .order_by(ScannerExecution.scanner_name.asc())
    ).all()
    artifact = (
        db.scalar(select(IngestionArtifact).where(IngestionArtifact.id == job.artifact_id))
        if job.artifact_id
        else None
    )

    return ScanJobDetailOut(
        **ScanJobOut.model_validate(job).model_dump(),
        executions=[ScannerExecutionOut.model_validate(ex) for ex in executions],
        artifact=IngestionArtifactOut.model_validate(artifact) if artifact else None,
    )


def cancel_scan_job(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    scan_id: uuid.UUID,
    actor: User,
    ip_address: str | None = None,
) -> ScanJobDetailOut:
    job = db.scalar(
        select(ScanJob).where(ScanJob.id == scan_id, ScanJob.workspace_id == workspace_id)
    )
    if job is None:
        raise AppError("Scan job not found.", code="scan_not_found", status_code=404)

    if job.status not in ("queued", "running"):
        raise AppError(
            f"Scan in status '{job.status}' cannot be cancelled.",
            code="scan_not_cancellable",
            status_code=409,
        )

    now = datetime.now(UTC)
    job.status = "cancelled"
    job.completed_at = now
    if job.started_at:
        job.duration_ms = round((now - job.started_at).total_seconds() * 1000)

    executions = db.scalars(
        select(ScannerExecution).where(ScannerExecution.scan_job_id == job.id)
    ).all()
    for ex in executions:
        if ex.status in ("queued", "running"):
            ex.status = "cancelled"
            ex.completed_at = now

    if job.celery_task_id:
        try:
            celery_app.control.revoke(job.celery_task_id, terminate=True, signal="SIGTERM")
        except Exception:  # noqa: BLE001
            pass

    record_audit_event(
        db,
        action="scan.cancelled",
        resource_type="scan_job",
        resource_id=str(job.id),
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        ip_address=ip_address,
    )
    db.commit()
    return get_scan_detail(db, workspace_id=workspace_id, scan_id=job.id)


def list_findings(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    q: str | None = None,
    source_scanner: str | None = None,
    severity: str | None = None,
    scan_job_id: uuid.UUID | None = None,
    asset_id: uuid.UUID | None = None,
    page: int = 1,
    page_size: int = 25,
) -> SecurityFindingListResponse:
    filters = [SecurityFinding.workspace_id == workspace_id]
    if source_scanner:
        filters.append(SecurityFinding.source_scanner == source_scanner)
    if severity:
        filters.append(SecurityFinding.severity == severity)
    if scan_job_id:
        filters.append(SecurityFinding.scan_job_id == scan_job_id)
    if asset_id:
        filters.append(SecurityFinding.asset_id == asset_id)
    if q and q.strip():
        pattern = f"%{q.strip()}%"
        filters.append(
            or_(
                SecurityFinding.title.ilike(pattern),
                SecurityFinding.rule_id.ilike(pattern),
                SecurityFinding.file_path.ilike(pattern),
                SecurityFinding.package_name.ilike(pattern),
            )
        )

    total = db.scalar(select(func.count()).select_from(SecurityFinding).where(*filters)) or 0
    rows = db.scalars(
        select(SecurityFinding)
        .where(*filters)
        .order_by(SecurityFinding.detected_at.desc(), SecurityFinding.title.asc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    by_severity = {sev: 0 for sev in FINDING_SEVERITIES}
    for sev, cnt in db.execute(
        select(SecurityFinding.severity, func.count())
        .where(SecurityFinding.workspace_id == workspace_id)
        .group_by(SecurityFinding.severity)
    ).all():
        by_severity[str(sev)] = int(cnt)

    by_scanner = {sc: 0 for sc in SCANNER_NAMES}
    for sc, cnt in db.execute(
        select(SecurityFinding.source_scanner, func.count())
        .where(SecurityFinding.workspace_id == workspace_id)
        .group_by(SecurityFinding.source_scanner)
    ).all():
        by_scanner[str(sc)] = int(cnt)

    ws_total = sum(by_severity.values())

    return SecurityFindingListResponse(
        items=[SecurityFindingOut.model_validate(r) for r in rows],
        total=int(total),
        page=page,
        page_size=page_size,
        summary=FindingsSummary(
            total=ws_total,
            by_severity=by_severity,
            by_scanner=by_scanner,
        ),
    )


def get_finding_detail(
    db: Session, *, workspace_id: uuid.UUID, finding_id: uuid.UUID
) -> SecurityFindingOut:
    finding = db.scalar(
        select(SecurityFinding).where(
            SecurityFinding.id == finding_id,
            SecurityFinding.workspace_id == workspace_id,
        )
    )
    if finding is None:
        raise AppError("Security finding not found.", code="finding_not_found", status_code=404)
    return SecurityFindingOut.model_validate(finding)


def list_packages(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    scan_job_id: uuid.UUID | None = None,
    q: str | None = None,
    page: int = 1,
    page_size: int = 25,
) -> AssetPackageListResponse:
    filters = [AssetPackage.workspace_id == workspace_id]
    if scan_job_id:
        filters.append(AssetPackage.scan_job_id == scan_job_id)
    if q and q.strip():
        filters.append(AssetPackage.name.ilike(f"%{q.strip()}%"))

    total = db.scalar(select(func.count()).select_from(AssetPackage).where(*filters)) or 0
    rows = db.scalars(
        select(AssetPackage)
        .where(*filters)
        .order_by(AssetPackage.name.asc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    return AssetPackageListResponse(
        items=[AssetPackageOut.model_validate(r) for r in rows],
        total=int(total),
        page=page,
        page_size=page_size,
    )
