"""Service layer for Evidence Management, integrity verification, and chain-of-custody."""

import hashlib
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.exceptions import AppError
from app.core.streaming import iter_file_chunks
from app.modules.ai_analyst.models import AnalystSession, ThreatCorrelation
from app.modules.assets.models import Asset
from app.modules.attack_paths.models import AttackPath
from app.modules.audit.service import record_audit_event
from app.modules.auth.models import User
from app.modules.evidence.models import EvidenceCustodyEvent, EvidenceRecord
from app.modules.evidence.schemas import (
    CreateReferenceEvidenceRequest,
    EvidenceCustodyEventOut,
    EvidenceDetailOut,
    EvidenceListResponse,
    EvidenceRecordOut,
    EvidenceVerifyResponse,
)
from app.modules.evidence.storage import (
    EVIDENCE_INTEGRITY_DISCLAIMER,
    StreamedEvidenceTemp,
    cleanup_temp_file,
    compute_file_sha256,
    finalize_temp_evidence_file,
    persist_evidence_bytes,
    resolve_evidence_path,
    validate_evidence_file,
)
from app.modules.investigations.models import Investigation
from app.modules.ml_detection.models import ThreatDetection
from app.modules.simulations.models import SimulationRun
from app.modules.vuln_intel.models import VulnerabilityFinding

SUPPORTED_REFERENCE_TYPES = {
    "asset",
    "detection",
    "vulnerability",
    "attack_path",
    "correlation",
    "analyst_session",
    "simulation",
    "investigation",
    "evidence",
}


def _validate_evidence_associations(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    investigation_id: uuid.UUID | None,
) -> None:
    if investigation_id is None:
        return
    row = db.scalar(
        select(Investigation).where(
            Investigation.workspace_id == workspace_id,
            Investigation.id == investigation_id,
        )
    )
    if row is None:
        raise AppError(
            "Referenced investigation was not found in this workspace.",
            code="cross_workspace_reference",
            status_code=404,
        )


def _validate_canonical_reference(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    source_ref_type: str,
    source_ref_id: str,
) -> None:
    if source_ref_type not in SUPPORTED_REFERENCE_TYPES:
        raise AppError(
            f"Unsupported evidence source_ref_type '{source_ref_type}'.",
            code="invalid_evidence_reference_type",
            status_code=422,
        )
    try:
        entity_id = uuid.UUID(source_ref_id)
    except ValueError as exc:
        raise AppError(
            "source_ref_id must be a UUID.",
            code="invalid_evidence_reference",
            status_code=422,
        ) from exc

    model = {
        "asset": Asset,
        "detection": ThreatDetection,
        "vulnerability": VulnerabilityFinding,
        "attack_path": AttackPath,
        "correlation": ThreatCorrelation,
        "analyst_session": AnalystSession,
        "simulation": SimulationRun,
        "investigation": Investigation,
        "evidence": EvidenceRecord,
    }[source_ref_type]
    row = db.scalar(select(model).where(model.workspace_id == workspace_id, model.id == entity_id))
    if row is None:
        raise AppError(
            "Canonical evidence reference was not found in this workspace.",
            code="cross_workspace_reference",
            status_code=404,
        )


def _record_custody(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    evidence_id: uuid.UUID,
    actor: User | None,
    action: str,
    sha256_observed: str | None = None,
    notes: str | None = None,
    ip_address: str | None = None,
) -> EvidenceCustodyEvent:
    ev = EvidenceCustodyEvent(
        workspace_id=workspace_id,
        evidence_id=evidence_id,
        actor_user_id=actor.id if actor else None,
        actor_email=actor.email if actor else None,
        action=action,
        sha256_observed=sha256_observed,
        notes=notes,
        ip_address=ip_address,
    )
    db.add(ev)
    db.flush()
    return ev


def upload_evidence_file_service(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    actor: User,
    title: str,
    description: str | None,
    evidence_type: str,
    classification: str,
    investigation_id: uuid.UUID | None,
    filename: str | None,
    content_type: str | None,
    settings: Settings,
    raw_bytes: bytes | None = None,
    streamed: StreamedEvidenceTemp | None = None,
    ip_address: str | None = None,
) -> EvidenceRecordOut:
    """Validate, hash, safely store, and record a file-backed evidence artifact."""
    try:
        _validate_evidence_associations(
            db,
            workspace_id=workspace_id,
            investigation_id=investigation_id,
        )
        evidence_id = uuid.uuid4()
        if streamed is not None:
            safe_name = streamed.safe_filename
            sha256_hex = streamed.sha256_hex
            size_bytes = streamed.size_bytes
            rel_path = finalize_temp_evidence_file(
                temp_path=streamed.temp_path,
                base_dir=settings.evidence_storage_dir,
                workspace_id=workspace_id,
                evidence_id=evidence_id,
                safe_filename=safe_name,
            )
        elif raw_bytes is not None:
            safe_name, sha256_hex, size_bytes = validate_evidence_file(
                filename=filename, raw_bytes=raw_bytes, settings=settings
            )
            rel_path = persist_evidence_bytes(
                base_dir=settings.evidence_storage_dir,
                workspace_id=workspace_id,
                evidence_id=evidence_id,
                safe_filename=safe_name,
                raw_bytes=raw_bytes,
            )
        else:
            raise AppError(
                "Evidence upload payload is missing.",
                code="empty_evidence_upload",
                status_code=422,
            )
    except Exception:
        if streamed is not None:
            cleanup_temp_file(streamed.temp_path)
        raise

    try:
        record = EvidenceRecord(
            id=evidence_id,
            workspace_id=workspace_id,
            investigation_id=investigation_id,
            uploaded_by=actor.id,
            uploaded_by_email=actor.email,
            title=title.strip()[:240],
            description=description.strip() if description else None,
            evidence_type=evidence_type,
            classification=classification,
            source_ref_type="file_upload",
            source_ref_id=str(evidence_id),
            original_filename=safe_name,
            content_type=(content_type or "application/octet-stream")[:120],
            size_bytes=size_bytes,
            sha256_hash=sha256_hex,
            storage_rel_path=rel_path,
            integrity_status="verified",
            metadata_json={"original_filename": safe_name, "sha256": sha256_hex},
        )
        db.add(record)
        db.flush()

        _record_custody(
            db,
            workspace_id=workspace_id,
            evidence_id=record.id,
            actor=actor,
            action="collected",
            sha256_observed=sha256_hex,
            notes=f"Uploaded file '{safe_name}' ({size_bytes} bytes).",
            ip_address=ip_address,
        )
        if investigation_id:
            _record_custody(
                db,
                workspace_id=workspace_id,
                evidence_id=record.id,
                actor=actor,
                action="linked_to_investigation",
                sha256_observed=sha256_hex,
                notes=f"Attached to investigation {investigation_id}.",
                ip_address=ip_address,
            )

        record_audit_event(
            db,
            action="evidence.uploaded",
            resource_type="evidence_record",
            resource_id=str(record.id),
            outcome="success",
            workspace_id=workspace_id,
            actor_user_id=actor.id,
            actor_email=actor.email,
            ip_address=ip_address,
            metadata={"filename": safe_name, "sha256": sha256_hex, "size_bytes": size_bytes},
            commit=True,
        )
        db.refresh(record)
        return EvidenceRecordOut.model_validate(record)
    except Exception:
        db.rollback()
        try:
            dest_path = resolve_evidence_path(
                base_dir=settings.evidence_storage_dir,
                storage_rel_path=rel_path,
            )
            cleanup_temp_file(dest_path)
        except AppError:
            pass
        raise


def create_reference_evidence_service(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    actor: User,
    payload: CreateReferenceEvidenceRequest,
    ip_address: str | None = None,
) -> EvidenceRecordOut:
    """Create a canonical-entity-backed evidence record without duplicating source entities."""
    _validate_evidence_associations(
        db,
        workspace_id=workspace_id,
        investigation_id=payload.investigation_id,
    )
    _validate_canonical_reference(
        db,
        workspace_id=workspace_id,
        source_ref_type=payload.source_ref_type,
        source_ref_id=payload.source_ref_id,
    )
    digest_material = json.dumps(
        {
            "workspace_id": str(workspace_id),
            "source_ref_type": payload.source_ref_type,
            "source_ref_id": payload.source_ref_id,
            "title": payload.title.strip(),
            "metadata": payload.metadata,
        },
        sort_keys=True,
        default=str,
    )
    sha256_hex = hashlib.sha256(digest_material.encode("utf-8")).hexdigest()

    record = EvidenceRecord(
        workspace_id=workspace_id,
        investigation_id=payload.investigation_id,
        uploaded_by=actor.id,
        uploaded_by_email=actor.email,
        title=payload.title.strip(),
        description=payload.description.strip() if payload.description else None,
        evidence_type=payload.evidence_type,
        classification=payload.classification,
        source_ref_type=payload.source_ref_type,
        source_ref_id=payload.source_ref_id,
        sha256_hash=sha256_hex,
        integrity_status="verified",
        metadata_json={**payload.metadata, "canonical_digest_material": True},
    )
    db.add(record)
    db.flush()

    _record_custody(
        db,
        workspace_id=workspace_id,
        evidence_id=record.id,
        actor=actor,
        action="collected",
        sha256_observed=sha256_hex,
        notes=f"Recorded reference evidence for {payload.source_ref_type}:{payload.source_ref_id}.",
        ip_address=ip_address,
    )

    record_audit_event(
        db,
        action="evidence.reference.created",
        resource_type="evidence_record",
        resource_id=str(record.id),
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        ip_address=ip_address,
        metadata={
            "source_ref_type": payload.source_ref_type,
            "source_ref_id": payload.source_ref_id,
        },
        commit=True,
    )
    db.refresh(record)
    return EvidenceRecordOut.model_validate(record)


def list_evidence_service(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    investigation_id: uuid.UUID | None = None,
    evidence_type: str | None = None,
    limit: int = 30,
    offset: int = 0,
) -> EvidenceListResponse:
    filters: list[Any] = [EvidenceRecord.workspace_id == workspace_id]
    if investigation_id:
        filters.append(EvidenceRecord.investigation_id == investigation_id)
    if evidence_type:
        filters.append(EvidenceRecord.evidence_type == evidence_type)
    total = int(db.scalar(select(func.count(EvidenceRecord.id)).where(*filters)) or 0)
    rows = list(
        db.scalars(
            select(EvidenceRecord)
            .where(*filters)
            .order_by(EvidenceRecord.created_at.desc())
            .limit(limit)
            .offset(offset)
        ).all()
    )
    return EvidenceListResponse(
        items=[EvidenceRecordOut.model_validate(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


def get_evidence_detail_service(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    evidence_id: uuid.UUID,
) -> EvidenceDetailOut:
    record = db.scalar(
        select(EvidenceRecord).where(
            EvidenceRecord.workspace_id == workspace_id,
            EvidenceRecord.id == evidence_id,
        )
    )
    if record is None:
        raise AppError(
            "Evidence record not found in workspace.", code="evidence_not_found", status_code=404
        )
    events = list(
        db.scalars(
            select(EvidenceCustodyEvent)
            .where(
                EvidenceCustodyEvent.workspace_id == workspace_id,
                EvidenceCustodyEvent.evidence_id == evidence_id,
            )
            .order_by(EvidenceCustodyEvent.created_at.desc())
        ).all()
    )
    base = EvidenceRecordOut.model_validate(record).model_dump()
    base["custody_events"] = [EvidenceCustodyEventOut.model_validate(e) for e in events]
    base["integrity_disclaimer"] = EVIDENCE_INTEGRITY_DISCLAIMER
    return EvidenceDetailOut.model_validate(base)


def verify_evidence_integrity_service(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    evidence_id: uuid.UUID,
    actor: User,
    settings: Settings,
    ip_address: str | None = None,
) -> EvidenceVerifyResponse:
    record = db.scalar(
        select(EvidenceRecord).where(
            EvidenceRecord.workspace_id == workspace_id,
            EvidenceRecord.id == evidence_id,
        )
    )
    if record is None:
        raise AppError(
            "Evidence record not found in workspace.", code="evidence_not_found", status_code=404
        )

    computed: str | None = None
    matched = False
    if record.storage_rel_path:
        file_path = resolve_evidence_path(
            base_dir=settings.evidence_storage_dir,
            storage_rel_path=record.storage_rel_path,
        )
        if not file_path.exists():
            record.integrity_status = "missing_file"
            matched = False
        else:
            computed = compute_file_sha256(file_path)
            matched = bool(record.sha256_hash and computed == record.sha256_hash)
            record.integrity_status = "verified" if matched else "mismatch"
    else:
        # Reference-only evidence
        computed = record.sha256_hash
        matched = bool(record.sha256_hash)
        record.integrity_status = "verified" if matched else "recorded"

    _record_custody(
        db,
        workspace_id=workspace_id,
        evidence_id=record.id,
        actor=actor,
        action="integrity_verified" if matched else "integrity_mismatch",
        sha256_observed=computed,
        notes=f"Integrity status resolved as '{record.integrity_status}'.",
        ip_address=ip_address,
    )
    record_audit_event(
        db,
        action="evidence.integrity.checked",
        resource_type="evidence_record",
        resource_id=str(record.id),
        outcome="success" if matched else "failure",
        workspace_id=workspace_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        ip_address=ip_address,
        metadata={"matched": matched, "integrity_status": record.integrity_status},
        commit=True,
    )
    return EvidenceVerifyResponse(
        evidence_id=record.id,
        integrity_status=record.integrity_status,
        recorded_sha256=record.sha256_hash,
        computed_sha256=computed,
        matched=matched,
        verified_at=datetime.now(UTC),
        disclaimer=EVIDENCE_INTEGRITY_DISCLAIMER,
    )


def prepare_evidence_download_stream_service(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    evidence_id: uuid.UUID,
    actor: User,
    settings: Settings,
    ip_address: str | None = None,
) -> tuple[Path | None, bytes | None, int, str, str]:
    """Authorize, log custody download event, and prepare chunked stream or JSON bundle."""
    record = db.scalar(
        select(EvidenceRecord).where(
            EvidenceRecord.workspace_id == workspace_id,
            EvidenceRecord.id == evidence_id,
        )
    )
    if record is None:
        raise AppError(
            "Evidence record not found in workspace.", code="evidence_not_found", status_code=404
        )

    file_path: Path | None = None
    payload_bytes: bytes | None = None
    if record.storage_rel_path:
        path = resolve_evidence_path(
            base_dir=settings.evidence_storage_dir,
            storage_rel_path=record.storage_rel_path,
        )
        if not path.exists():
            raise AppError(
                "Stored evidence artifact is unavailable on disk.",
                code="evidence_file_missing",
                status_code=404,
            )
        hasher = hashlib.sha256()
        for chunk in iter_file_chunks(path):
            hasher.update(chunk)
        sha = hasher.hexdigest()
        size_bytes = path.stat().st_size
        file_path = path
        filename = record.original_filename or f"evidence_{record.id}.bin"
        content_type = record.content_type or "application/octet-stream"
    else:
        bundle = {
            "evidence_id": str(record.id),
            "workspace_id": str(record.workspace_id),
            "title": record.title,
            "evidence_type": record.evidence_type,
            "classification": record.classification,
            "source_ref_type": record.source_ref_type,
            "source_ref_id": record.source_ref_id,
            "sha256_hash": record.sha256_hash,
            "metadata": record.metadata_json,
            "collected_at": record.collected_at.isoformat() if record.collected_at else None,
            "disclaimer": EVIDENCE_INTEGRITY_DISCLAIMER,
        }
        payload_bytes = json.dumps(bundle, indent=2).encode("utf-8")
        sha = hashlib.sha256(payload_bytes).hexdigest()
        size_bytes = len(payload_bytes)
        filename = f"evidence_{record.id}.json"
        content_type = "application/json"

    _record_custody(
        db,
        workspace_id=workspace_id,
        evidence_id=record.id,
        actor=actor,
        action="downloaded",
        sha256_observed=sha,
        notes=f"Exported evidence payload ({filename}).",
        ip_address=ip_address,
    )
    record_audit_event(
        db,
        action="evidence.downloaded",
        resource_type="evidence_record",
        resource_id=str(record.id),
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        ip_address=ip_address,
        metadata={"filename": filename, "sha256": sha, "size_bytes": size_bytes},
        commit=True,
    )
    return file_path, payload_bytes, size_bytes, filename, content_type


def prepare_evidence_download_service(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    evidence_id: uuid.UUID,
    actor: User,
    settings: Settings,
    ip_address: str | None = None,
) -> tuple[bytes, str, str]:
    """Authorize, log custody download event, and return safe file bytes or JSON bundle."""
    file_path, payload_bytes, _, filename, content_type = prepare_evidence_download_stream_service(
        db,
        workspace_id=workspace_id,
        evidence_id=evidence_id,
        actor=actor,
        settings=settings,
        ip_address=ip_address,
    )
    if file_path is not None:
        return file_path.read_bytes(), filename, content_type
    assert payload_bytes is not None
    return payload_bytes, filename, content_type
