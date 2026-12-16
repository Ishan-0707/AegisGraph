"""Business logic for workspace vulnerability intelligence, prioritization, and triage."""

import re
import uuid
from datetime import UTC, datetime

from sqlalchemy import Float, cast, desc, func, or_, select
from sqlalchemy.orm import Session

from app.core.celery_app import celery_app
from app.core.config import Settings
from app.core.exceptions import AppError
from app.modules.assets.models import Asset
from app.modules.audit.service import record_audit_event
from app.modules.auth.models import User
from app.modules.vuln_intel.clients import AttackClient, EpssClient, KevClient, NvdClient
from app.modules.vuln_intel.dedup import sync_workspace_findings_to_canonical
from app.modules.vuln_intel.enrichment import (
    apply_enrichment_to_vulnerability,
    run_intel_sync_for_workspace,
)
from app.modules.vuln_intel.models import (
    CveCatalog,
    EpssObservation,
    EpssScore,
    IntelSyncRun,
    KevEntry,
    MitreTechnique,
    VulnerabilityAttackTechnique,
    VulnerabilityFinding,
    VulnerabilityObservation,
    VulnerabilityTriageEvent,
)
from app.modules.vuln_intel.prioritizer import compute_vulnerability_priority
from app.modules.vuln_intel.schemas import (
    AddTriageNoteRequest,
    AssignVulnerabilityRequest,
    CveCatalogOut,
    CveIntelInspectorResponse,
    EpssObservationOut,
    EpssScoreOut,
    IntelSyncRequest,
    IntelSyncRunOut,
    KevEntryOut,
    LinkedAssetSummary,
    LinkedAttackTechniqueOut,
    SyncDedupResponse,
    TriageUpdateRequest,
    VulnerabilityDetailResponse,
    VulnerabilityFindingOut,
    VulnerabilityListResponse,
    VulnerabilityObservationOut,
    VulnerabilitySummaryResponse,
    VulnerabilityTriageEventOut,
)
from app.modules.workspaces.models import WorkspaceMembership

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)

VALID_TRIAGE_TRANSITIONS: dict[str, set[str]] = {
    "new": {"acknowledged", "in_progress", "resolved", "accepted_risk", "false_positive"},
    "acknowledged": {"new", "in_progress", "resolved", "accepted_risk", "false_positive"},
    "in_progress": {"acknowledged", "resolved", "accepted_risk", "false_positive"},
    "resolved": {"new", "in_progress"},
    "accepted_risk": {"new", "in_progress", "resolved"},
    "false_positive": {"new", "acknowledged"},
}


def _enrich_vuln_out(
    db: Session,
    vuln: VulnerabilityFinding,
    asset_map: dict[uuid.UUID, Asset] | None = None,
    user_email_map: dict[uuid.UUID, str] | None = None,
) -> VulnerabilityFindingOut:
    asset: Asset | None = None
    if vuln.asset_id:
        if asset_map is not None and vuln.asset_id in asset_map:
            asset = asset_map[vuln.asset_id]
        else:
            asset = db.scalar(
                select(Asset).where(
                    Asset.id == vuln.asset_id,
                    Asset.workspace_id == vuln.workspace_id,
                )
            )

    assignee_email: str | None = None
    if vuln.assigned_to_user_id:
        if user_email_map is not None and vuln.assigned_to_user_id in user_email_map:
            assignee_email = user_email_map[vuln.assigned_to_user_id]
        else:
            assignee_email = db.scalar(
                select(User.email).where(User.id == vuln.assigned_to_user_id)
            )

    base = VulnerabilityFindingOut.model_validate(vuln).model_dump()
    base["asset_name"] = asset.name if asset else None
    base["asset_criticality"] = asset.criticality if asset else None
    base["assigned_to_email"] = assignee_email
    return VulnerabilityFindingOut(**base)


def _get_vuln_or_404(
    db: Session, *, workspace_id: uuid.UUID, vuln_id: uuid.UUID
) -> VulnerabilityFinding:
    vuln = db.scalar(
        select(VulnerabilityFinding).where(
            VulnerabilityFinding.id == vuln_id,
            VulnerabilityFinding.workspace_id == workspace_id,
        )
    )
    if vuln is None:
        raise AppError(
            "Vulnerability not found in workspace.",
            code="vulnerability_not_found",
            status_code=404,
        )
    return vuln


def get_vulnerability_summary(
    db: Session, *, workspace_id: uuid.UUID
) -> VulnerabilitySummaryResponse:
    """Compute workspace-scoped KPIs for the Vulnerability Intelligence Dashboard."""
    rows = db.execute(
        select(
            VulnerabilityFinding.priority_level,
            VulnerabilityFinding.scanner_severity,
            VulnerabilityFinding.triage_status,
            VulnerabilityFinding.enrichment_status,
            VulnerabilityFinding.is_kev,
            VulnerabilityFinding.epss_probability,
        ).where(VulnerabilityFinding.workspace_id == workspace_id)
    ).all()

    by_priority = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unrated": 0}
    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    by_triage = {
        "new": 0,
        "acknowledged": 0,
        "in_progress": 0,
        "resolved": 0,
        "accepted_risk": 0,
        "false_positive": 0,
    }
    by_enrichment = {
        "pending": 0,
        "enriched": 0,
        "partial": 0,
        "not_applicable": 0,
        "unavailable": 0,
    }
    epss_dist = {"high_ge_0_7": 0, "medium_0_3_to_0_7": 0, "low_lt_0_3": 0, "unavailable": 0}
    kev_count = 0
    outstanding = 0

    for (
        priority_level,
        scanner_severity,
        triage_status,
        enrichment_status,
        is_kev,
        epss_prob,
    ) in rows:
        by_priority[priority_level] = by_priority.get(priority_level, 0) + 1
        by_severity[scanner_severity] = by_severity.get(scanner_severity, 0) + 1
        by_triage[triage_status] = by_triage.get(triage_status, 0) + 1
        by_enrichment[enrichment_status] = by_enrichment.get(enrichment_status, 0) + 1
        if is_kev:
            kev_count += 1
        if triage_status in ("new", "acknowledged", "in_progress"):
            outstanding += 1

        if epss_prob is None:
            epss_dist["unavailable"] += 1
        elif epss_prob >= 0.7:
            epss_dist["high_ge_0_7"] += 1
        elif epss_prob >= 0.3:
            epss_dist["medium_0_3_to_0_7"] += 1
        else:
            epss_dist["low_lt_0_3"] += 1

    latest_sync = db.scalar(
        select(IntelSyncRun)
        .where(IntelSyncRun.workspace_id == workspace_id)
        .order_by(IntelSyncRun.created_at.desc())
        .limit(1)
    )

    return VulnerabilitySummaryResponse(
        total_vulnerabilities=len(rows),
        kev_count=kev_count,
        outstanding_triage_count=outstanding,
        by_priority=by_priority,
        by_severity=by_severity,
        by_triage_status=by_triage,
        by_enrichment_status=by_enrichment,
        epss_distribution=epss_dist,
        latest_sync_run=IntelSyncRunOut.model_validate(latest_sync) if latest_sync else None,
    )


def list_vulnerabilities(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    search: str | None = None,
    severity: str | None = None,
    priority_level: str | None = None,
    triage_status: str | None = None,
    enrichment_status: str | None = None,
    source_scanner: str | None = None,
    asset_id: uuid.UUID | None = None,
    assigned_to_user_id: uuid.UUID | None = None,
    is_kev: bool | None = None,
    min_epss: float | None = None,
    min_cvss: float | None = None,
    sort_by: str = "priority_score",
    sort_dir: str = "desc",
    page: int = 1,
    page_size: int = 20,
) -> VulnerabilityListResponse:
    """List paginated, multi-facet filtered workspace canonical vulnerabilities."""
    filters = [VulnerabilityFinding.workspace_id == workspace_id]
    if search:
        term = f"%{search.strip()}%"
        filters.append(
            or_(
                VulnerabilityFinding.title.ilike(term),
                VulnerabilityFinding.primary_cve_id.ilike(term),
                VulnerabilityFinding.package_name.ilike(term),
                VulnerabilityFinding.rule_id.ilike(term),
                VulnerabilityFinding.file_path.ilike(term),
            )
        )
    if severity:
        filters.append(VulnerabilityFinding.scanner_severity == severity)
    if priority_level:
        filters.append(VulnerabilityFinding.priority_level == priority_level)
    if triage_status:
        filters.append(VulnerabilityFinding.triage_status == triage_status)
    if enrichment_status:
        filters.append(VulnerabilityFinding.enrichment_status == enrichment_status)
    if source_scanner:
        filters.append(VulnerabilityFinding.primary_scanner == source_scanner)
    if asset_id is not None:
        filters.append(VulnerabilityFinding.asset_id == asset_id)
    if assigned_to_user_id is not None:
        filters.append(VulnerabilityFinding.assigned_to_user_id == assigned_to_user_id)
    if is_kev is not None:
        filters.append(VulnerabilityFinding.is_kev.is_(is_kev))
    if min_epss is not None:
        filters.append(
            VulnerabilityFinding.epss_probability.is_not(None)
            & (cast(VulnerabilityFinding.epss_probability, Float) >= min_epss)
        )
    if min_cvss is not None:
        filters.append(
            VulnerabilityFinding.cvss_score.is_not(None)
            & (cast(VulnerabilityFinding.cvss_score, Float) >= min_cvss)
        )

    sort_columns = {
        "priority_score": VulnerabilityFinding.priority_score,
        "cvss_score": VulnerabilityFinding.cvss_score,
        "epss_probability": VulnerabilityFinding.epss_probability,
        "last_seen_at": VulnerabilityFinding.last_seen_at,
        "created_at": VulnerabilityFinding.created_at,
    }
    col = sort_columns.get(sort_by, VulnerabilityFinding.priority_score)
    order_expr = desc(col).nulls_last() if sort_dir == "desc" else col.asc().nulls_last()

    total = (
        db.scalar(select(func.count()).select_from(VulnerabilityFinding).where(*filters)) or 0
    )
    rows = db.scalars(
        select(VulnerabilityFinding)
        .where(*filters)
        .order_by(order_expr, VulnerabilityFinding.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    asset_ids = {r.asset_id for r in rows if r.asset_id is not None}
    asset_map = (
        {
            a.id: a
            for a in db.scalars(
                select(Asset).where(Asset.id.in_(asset_ids), Asset.workspace_id == workspace_id)
            ).all()
        }
        if asset_ids
        else {}
    )
    user_ids = {r.assigned_to_user_id for r in rows if r.assigned_to_user_id is not None}
    user_email_map = (
        {u.id: u.email for u in db.scalars(select(User).where(User.id.in_(user_ids))).all()}
        if user_ids
        else {}
    )

    items = [
        _enrich_vuln_out(db, r, asset_map=asset_map, user_email_map=user_email_map)
        for r in rows
    ]
    return VulnerabilityListResponse(items=items, total=total, page=page, page_size=page_size)


def sync_workspace_dedup(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    actor: User,
    ip_address: str | None = None,
) -> SyncDedupResponse:
    """Backfill Phase 3 findings into canonical vulnerabilities & recalculate priorities."""
    canonical_list, newly_created = sync_workspace_findings_to_canonical(
        db, workspace_id=workspace_id
    )
    recalculated = 0
    for vuln in canonical_list:
        apply_enrichment_to_vulnerability(db, vuln)
        recalculated += 1

    record_audit_event(
        db,
        action="vuln.dedup_synced",
        resource_type="workspace",
        resource_id=str(workspace_id),
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        metadata={"canonical_total": len(canonical_list), "newly_created": newly_created},
        ip_address=ip_address,
    )
    db.commit()
    return SyncDedupResponse(
        canonical_total=len(canonical_list),
        newly_created=newly_created,
        recalculated=recalculated,
    )


def get_vulnerability_detail(
    db: Session, *, workspace_id: uuid.UUID, vuln_id: uuid.UUID
) -> VulnerabilityDetailResponse:
    """Return full canonical vulnerability detail including NVD/KEV/EPSS/ATT&CK & triage history."""
    vuln = _get_vuln_or_404(db, workspace_id=workspace_id, vuln_id=vuln_id)

    asset_row = (
        db.scalar(
            select(Asset).where(Asset.id == vuln.asset_id, Asset.workspace_id == workspace_id)
        )
        if vuln.asset_id
        else None
    )
    asset_summary = (
        LinkedAssetSummary(
            id=asset_row.id,
            name=asset_row.name,
            asset_type=asset_row.asset_type,
            environment=asset_row.environment,
            criticality=asset_row.criticality,
        )
        if asset_row
        else None
    )

    primary_cve = vuln.primary_cve_id or (vuln.cve_ids[0] if vuln.cve_ids else None)
    cve_row = (
        db.scalar(select(CveCatalog).where(CveCatalog.cve_id == primary_cve))
        if primary_cve
        else None
    )
    kev_row = (
        db.scalar(select(KevEntry).where(KevEntry.cve_id == primary_cve))
        if primary_cve
        else None
    )
    epss_row = (
        db.scalar(select(EpssScore).where(EpssScore.cve_id == primary_cve))
        if primary_cve
        else None
    )
    epss_history = (
        db.scalars(
            select(EpssObservation)
            .where(EpssObservation.cve_id == primary_cve)
            .order_by(EpssObservation.score_date.desc().nulls_last())
            .limit(15)
        ).all()
        if primary_cve
        else []
    )

    attack_rows = db.execute(
        select(VulnerabilityAttackTechnique, MitreTechnique)
        .join(
            MitreTechnique,
            VulnerabilityAttackTechnique.technique_id == MitreTechnique.technique_id,
        )
        .where(
            VulnerabilityAttackTechnique.vulnerability_id == vuln.id,
            VulnerabilityAttackTechnique.workspace_id == workspace_id,
        )
        .order_by(MitreTechnique.technique_id.asc())
    ).all()
    attack_out = [
        LinkedAttackTechniqueOut(
            technique_id=tech.technique_id,
            name=tech.name,
            tactic_names=list(tech.tactic_names or []),
            description=tech.description,
            reference_urls=list(tech.reference_urls or []),
            mapping_source=link.mapping_source,
            confidence_basis=link.confidence_basis,
            rationale=link.rationale,
        )
        for link, tech in attack_rows
    ]

    observations = db.scalars(
        select(VulnerabilityObservation)
        .where(
            VulnerabilityObservation.vulnerability_id == vuln.id,
            VulnerabilityObservation.workspace_id == workspace_id,
        )
        .order_by(VulnerabilityObservation.observed_at.desc())
    ).all()

    triage_events = list_triage_history(db, workspace_id=workspace_id, vuln_id=vuln.id)

    return VulnerabilityDetailResponse(
        vulnerability=_enrich_vuln_out(db, vuln),
        asset=asset_summary,
        cve_catalog=CveCatalogOut.model_validate(cve_row) if cve_row else None,
        kev_entry=KevEntryOut.model_validate(kev_row) if kev_row else None,
        epss_score=EpssScoreOut.model_validate(epss_row) if epss_row else None,
        epss_history=[EpssObservationOut.model_validate(o) for o in epss_history],
        attack_techniques=attack_out,
        observations=[VulnerabilityObservationOut.model_validate(o) for o in observations],
        triage_history=triage_events,
    )


def list_triage_history(
    db: Session, *, workspace_id: uuid.UUID, vuln_id: uuid.UUID
) -> list[VulnerabilityTriageEventOut]:
    """Return chronological triage history events with actor/assignee emails."""
    _get_vuln_or_404(db, workspace_id=workspace_id, vuln_id=vuln_id)
    events = db.scalars(
        select(VulnerabilityTriageEvent)
        .where(
            VulnerabilityTriageEvent.vulnerability_id == vuln_id,
            VulnerabilityTriageEvent.workspace_id == workspace_id,
        )
        .order_by(VulnerabilityTriageEvent.created_at.desc())
    ).all()

    user_ids = {
        uid
        for e in events
        for uid in (e.actor_user_id, e.assigned_to_user_id)
        if uid is not None
    }
    emails = (
        {u.id: u.email for u in db.scalars(select(User).where(User.id.in_(user_ids))).all()}
        if user_ids
        else {}
    )

    out: list[VulnerabilityTriageEventOut] = []
    for e in events:
        d = VulnerabilityTriageEventOut.model_validate(e).model_dump()
        d["actor_email"] = emails.get(e.actor_user_id) if e.actor_user_id else None
        d["assigned_to_email"] = (
            emails.get(e.assigned_to_user_id) if e.assigned_to_user_id else None
        )
        out.append(VulnerabilityTriageEventOut(**d))
    return out


def update_vulnerability_triage(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    vuln_id: uuid.UUID,
    payload: TriageUpdateRequest,
    actor: User,
    ip_address: str | None = None,
) -> VulnerabilityFindingOut:
    """Transition vulnerability triage status, validating workflow & risk acceptance."""
    vuln = _get_vuln_or_404(db, workspace_id=workspace_id, vuln_id=vuln_id)
    old_status = vuln.triage_status
    new_status = payload.triage_status

    if new_status != old_status:
        allowed = VALID_TRIAGE_TRANSITIONS.get(old_status, set())
        if new_status not in allowed:
            raise AppError(
                f"Cannot transition triage status directly from '{old_status}' to '{new_status}'.",
                code="invalid_triage_transition",
                status_code=422,
            )

    now = datetime.now(UTC)
    vuln.triage_status = new_status
    vuln.triaged_by_user_id = actor.id
    vuln.triaged_at = now
    if payload.remediation_notes is not None:
        vuln.remediation_notes = payload.remediation_notes.strip() or None

    if new_status == "accepted_risk":
        vuln.accepted_risk_justification = (payload.accepted_risk_justification or "").strip()
        vuln.accepted_risk_expires_at = payload.accepted_risk_expires_at
    elif new_status != old_status:
        vuln.accepted_risk_expires_at = None

    event_type = "risk_acceptance" if new_status == "accepted_risk" else "status_change"
    db.add(
        VulnerabilityTriageEvent(
            workspace_id=workspace_id,
            vulnerability_id=vuln.id,
            actor_user_id=actor.id,
            event_type=event_type,
            from_status=old_status,
            to_status=new_status,
            comment=(
                payload.accepted_risk_justification
                if new_status == "accepted_risk" and not payload.comment
                else payload.comment
            ),
            metadata_json={
                "remediation_notes_updated": payload.remediation_notes is not None,
                "expires_at": (
                    payload.accepted_risk_expires_at.isoformat()
                    if payload.accepted_risk_expires_at
                    else None
                ),
            },
        )
    )

    record_audit_event(
        db,
        action="vuln.triage_updated",
        resource_type="vulnerability_finding",
        resource_id=str(vuln.id),
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        metadata={
            "from_status": old_status,
            "to_status": new_status,
            "primary_cve_id": vuln.primary_cve_id,
        },
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(vuln)
    return _enrich_vuln_out(db, vuln)


def assign_vulnerability(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    vuln_id: uuid.UUID,
    payload: AssignVulnerabilityRequest,
    actor: User,
    ip_address: str | None = None,
) -> VulnerabilityFindingOut:
    """Assign or unassign a vulnerability strictly to a verified workspace member."""
    vuln = _get_vuln_or_404(db, workspace_id=workspace_id, vuln_id=vuln_id)

    assignee_email: str | None = None
    if payload.assigned_to_user_id is not None:
        member = db.scalar(
            select(WorkspaceMembership).where(
                WorkspaceMembership.workspace_id == workspace_id,
                WorkspaceMembership.user_id == payload.assigned_to_user_id,
            )
        )
        if member is None:
            raise AppError(
                "Assignee must be a member of the active workspace.",
                code="invalid_assignee",
                status_code=422,
            )
        assignee_email = db.scalar(
            select(User.email).where(User.id == payload.assigned_to_user_id)
        )

    vuln.assigned_to_user_id = payload.assigned_to_user_id
    db.add(
        VulnerabilityTriageEvent(
            workspace_id=workspace_id,
            vulnerability_id=vuln.id,
            actor_user_id=actor.id,
            event_type="assignment",
            assigned_to_user_id=payload.assigned_to_user_id,
            comment=payload.comment,
            metadata_json={"assigned_to_email": assignee_email},
        )
    )
    record_audit_event(
        db,
        action="vuln.assigned",
        resource_type="vulnerability_finding",
        resource_id=str(vuln.id),
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        metadata={"assigned_to_user_id": str(payload.assigned_to_user_id)},
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(vuln)
    return _enrich_vuln_out(db, vuln)


def add_vulnerability_note(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    vuln_id: uuid.UUID,
    payload: AddTriageNoteRequest,
    actor: User,
    ip_address: str | None = None,
) -> VulnerabilityTriageEventOut:
    """Record an analyst investigation note and optional remediation note update."""
    vuln = _get_vuln_or_404(db, workspace_id=workspace_id, vuln_id=vuln_id)
    if payload.remediation_notes is not None:
        vuln.remediation_notes = payload.remediation_notes.strip() or None

    event = VulnerabilityTriageEvent(
        workspace_id=workspace_id,
        vulnerability_id=vuln.id,
        actor_user_id=actor.id,
        event_type="note",
        comment=payload.comment.strip(),
        metadata_json={"remediation_notes_updated": payload.remediation_notes is not None},
    )
    db.add(event)
    record_audit_event(
        db,
        action="vuln.note_added",
        resource_type="vulnerability_finding",
        resource_id=str(vuln.id),
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        metadata={"event_type": "note"},
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(event)

    data = VulnerabilityTriageEventOut.model_validate(event).model_dump()
    data["actor_email"] = actor.email
    return VulnerabilityTriageEventOut(**data)


def trigger_intel_sync(
    db: Session,
    *,
    settings: Settings,
    workspace_id: uuid.UUID,
    actor: User,
    payload: IntelSyncRequest,
    ip_address: str | None = None,
    nvd_client: NvdClient | None = None,
    kev_client: KevClient | None = None,
    epss_client: EpssClient | None = None,
    attack_client: AttackClient | None = None,
) -> IntelSyncRunOut:
    """Launch synchronous or Celery-queued threat intelligence synchronization."""
    for raw_cve in payload.cve_ids:
        if not _CVE_RE.match(raw_cve.strip()):
            raise AppError(
                f"Invalid CVE identifier format: {raw_cve}",
                code="invalid_cve_id",
                status_code=422,
            )

    sync_run = IntelSyncRun(
        workspace_id=workspace_id,
        triggered_by=actor.id,
        provider=payload.provider,
        status="queued",
        requested_cve_ids=[c.strip().upper() for c in payload.cve_ids],
    )
    db.add(sync_run)
    record_audit_event(
        db,
        action="intel.sync_requested",
        resource_type="intel_sync_run",
        resource_id=str(sync_run.id) if sync_run.id else None,
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        metadata={
            "provider": payload.provider,
            "force_refresh": payload.force_refresh,
            "execute_async": payload.execute_async,
        },
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(sync_run)

    if payload.execute_async:
        try:
            celery_app.send_task(
                "aegisgraph.run_intel_sync",
                args=[str(sync_run.id), payload.force_refresh],
            )
            return IntelSyncRunOut.model_validate(sync_run)
        except Exception:  # noqa: BLE001
            # execute_async=True expects queued return; surface 503 if broker fails.
            sync_run.status = "failed"
            sync_run.error_message = "Failed to enqueue threat-intel sync task."
            sync_run.completed_at = datetime.now(UTC)
            db.commit()
            raise AppError(
                "Unable to enqueue threat-intel sync to background worker.",
                code="intel_sync_dispatch_failed",
                status_code=503,
            ) from None

    completed = run_intel_sync_for_workspace(
        db,
        settings=settings,
        sync_run=sync_run,
        explicit_cve_ids=[c.strip().upper() for c in payload.cve_ids] or None,
        force_refresh=payload.force_refresh,
        nvd_client=nvd_client,
        kev_client=kev_client,
        epss_client=epss_client,
        attack_client=attack_client,
    )
    return IntelSyncRunOut.model_validate(completed)


def enrich_single_vulnerability(
    db: Session,
    *,
    settings: Settings,
    workspace_id: uuid.UUID,
    vuln_id: uuid.UUID,
    actor: User,
    force_refresh: bool = True,
    ip_address: str | None = None,
    nvd_client: NvdClient | None = None,
    kev_client: KevClient | None = None,
    epss_client: EpssClient | None = None,
    attack_client: AttackClient | None = None,
) -> VulnerabilityDetailResponse:
    """Enrich or retry intelligence sync for a specific canonical vulnerability."""
    vuln = _get_vuln_or_404(db, workspace_id=workspace_id, vuln_id=vuln_id)
    cve_ids = list(vuln.cve_ids or [])

    if cve_ids:
        sync_run = IntelSyncRun(
            workspace_id=workspace_id,
            triggered_by=actor.id,
            provider="all",
            status="queued",
            requested_cve_ids=cve_ids,
        )
        db.add(sync_run)
        db.commit()
        run_intel_sync_for_workspace(
            db,
            settings=settings,
            sync_run=sync_run,
            explicit_cve_ids=cve_ids,
            force_refresh=force_refresh,
            nvd_client=nvd_client,
            kev_client=kev_client,
            epss_client=epss_client,
            attack_client=attack_client,
        )
    else:
        apply_enrichment_to_vulnerability(db, vuln)
        db.commit()

    record_audit_event(
        db,
        action="vuln.enriched",
        resource_type="vulnerability_finding",
        resource_id=str(vuln.id),
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        metadata={"cve_ids": cve_ids},
        ip_address=ip_address,
    )
    db.commit()
    return get_vulnerability_detail(db, workspace_id=workspace_id, vuln_id=vuln.id)


def list_intel_sync_runs(
    db: Session, *, workspace_id: uuid.UUID, limit: int = 15
) -> list[IntelSyncRunOut]:
    """List recent workspace-scoped threat-intel synchronization runs (never orphaned NULL rows)."""
    rows = db.scalars(
        select(IntelSyncRun)
        .where(IntelSyncRun.workspace_id == workspace_id)
        .order_by(IntelSyncRun.created_at.desc())
        .limit(limit)
    ).all()
    return [IntelSyncRunOut.model_validate(r) for r in rows]


def inspect_cve_intel(db: Session, *, cve_id: str) -> CveIntelInspectorResponse:
    """Return cached NVD, CISA KEV, and FIRST EPSS intelligence for a given CVE ID."""
    norm = cve_id.strip().upper()
    if not _CVE_RE.match(norm):
        raise AppError("Invalid CVE identifier format.", code="invalid_cve_id", status_code=422)

    cve_row = db.scalar(select(CveCatalog).where(CveCatalog.cve_id == norm))
    kev_row = db.scalar(select(KevEntry).where(KevEntry.cve_id == norm))
    epss_row = db.scalar(select(EpssScore).where(EpssScore.cve_id == norm))
    history = db.scalars(
        select(EpssObservation)
        .where(EpssObservation.cve_id == norm)
        .order_by(EpssObservation.score_date.desc().nulls_last())
        .limit(20)
    ).all()

    return CveIntelInspectorResponse(
        cve_id=norm,
        cve_catalog=CveCatalogOut.model_validate(cve_row) if cve_row else None,
        kev_entry=KevEntryOut.model_validate(kev_row) if kev_row else None,
        epss_score=EpssScoreOut.model_validate(epss_row) if epss_row else None,
        epss_history=[EpssObservationOut.model_validate(o) for o in history],
    )


def recalculate_asset_vulnerabilities(db: Session, *, asset: Asset) -> int:
    """Recalculate priorities for all vulnerabilities linked to a modified asset."""
    vulns = db.scalars(
        select(VulnerabilityFinding).where(
            VulnerabilityFinding.workspace_id == asset.workspace_id,
            VulnerabilityFinding.asset_id == asset.id,
        )
    ).all()
    for v in vulns:
        assessment = compute_vulnerability_priority(
            scanner_severity=v.scanner_severity,
            cvss_score=v.cvss_score,
            epss_probability=v.epss_probability,
            epss_percentile=v.epss_percentile,
            is_kev=v.is_kev,
            asset_criticality=asset.criticality,
            asset_environment=asset.environment,
            package_name=v.package_name,
            has_cve=bool(v.cve_ids),
            observation_count=v.observation_count,
            has_remediation=bool(v.fixed_version or v.remediation),
        )
        v.priority_score = assessment.priority_score
        v.priority_level = assessment.priority_level
        v.priority_explanation = assessment.priority_explanation
    return len(vulns)
