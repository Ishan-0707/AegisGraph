"""Workspace-isolated service layer for Phase 6A Attack Path Analysis & Risk Engine."""

import time
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.exceptions import AppError
from app.modules.assets.models import Asset
from app.modules.attack_paths.chokepoints import analyze_chokepoints, generate_remediations
from app.modules.attack_paths.models import (
    METHODOLOGY_VERSION,
    AttackPath,
    AttackPathAnalysisRun,
    AttackPathChokepoint,
    AttackPathRemediation,
    AttackPathStep,
    CrownJewelDesignation,
    EntryPointClassification,
)
from app.modules.attack_paths.pathfinder import (
    detect_workspace_entry_points,
    discover_candidate_attack_paths,
    sync_crown_jewel_node_links,
)
from app.modules.attack_paths.schemas import (
    AttackPathAnalysisRunOut,
    AttackPathAnalyzeRequest,
    AttackPathDashboardResponse,
    AttackPathDetailOut,
    AttackPathExplanationResponse,
    AttackPathListResponse,
    AttackPathRiskBreakdownResponse,
    AttackPathStepOut,
    AttackPathSummaryOut,
    ChokepointOut,
    CrownJewelOut,
    CrownJewelUpsertRequest,
    EntryPointOut,
    EntryPointUpsertRequest,
    RemediationOut,
)
from app.modules.attack_paths.scoring import SCORE_DISCLAIMER
from app.modules.audit.service import record_audit_event
from app.modules.auth.models import User
from app.modules.graph.models import GraphNode
from app.modules.graph.sync import sync_workspace_graph


def _resolve_node_or_asset(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    node_key: str,
) -> tuple[GraphNode | None, Asset | None, str]:
    node = db.scalar(
        select(GraphNode).where(
            GraphNode.workspace_id == workspace_id,
            GraphNode.node_key == node_key,
            GraphNode.is_active.is_(True),
        )
    )
    asset: Asset | None = None
    if node and node.source_table == "assets":
        try:
            asset = db.scalar(
                select(Asset).where(
                    Asset.id == uuid.UUID(node.source_id),
                    Asset.workspace_id == workspace_id,
                    Asset.is_archived.is_(False),
                )
            )
        except ValueError:
            asset = None
    elif node_key.startswith("asset:"):
        try:
            asset_uuid = uuid.UUID(node_key.split(":", 1)[1])
            asset = db.scalar(
                select(Asset).where(
                    Asset.id == asset_uuid,
                    Asset.workspace_id == workspace_id,
                    Asset.is_archived.is_(False),
                )
            )
        except ValueError:
            asset = None

    if not node and not asset:
        raise AppError(
            status_code=404,
            code="GRAPH_ENTITY_NOT_FOUND",
            message="Target node or asset not found in this workspace.",
        )

    display_name = node.display_name if node else (asset.name if asset else node_key)
    return node, asset, display_name


def list_entry_points(db: Session, *, workspace_id: uuid.UUID) -> list[EntryPointOut]:
    rows = db.scalars(
        select(EntryPointClassification)
        .where(EntryPointClassification.workspace_id == workspace_id)
        .order_by(
            EntryPointClassification.is_entry_point.desc(),
            EntryPointClassification.confidence.desc(),
            EntryPointClassification.display_name.asc(),
        )
    ).all()
    return [EntryPointOut.model_validate(r) for r in rows]


def detect_entry_points_service(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    actor: User,
    ip_address: str | None = None,
) -> list[EntryPointOut]:
    rows = detect_workspace_entry_points(db, workspace_id=workspace_id)
    record_audit_event(
        db,
        action="attack_path.entry_points_detected",
        resource_type="attack_path_entry_point",
        workspace_id=workspace_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        outcome="success",
        ip_address=ip_address,
        metadata={"detected_count": sum(1 for r in rows if r.is_entry_point)},
    )
    db.commit()
    return [EntryPointOut.model_validate(r) for r in rows]


def upsert_entry_point_service(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    node_key: str,
    payload: EntryPointUpsertRequest,
    actor: User,
    ip_address: str | None = None,
) -> EntryPointOut:
    node, asset, display_name = _resolve_node_or_asset(
        db, workspace_id=workspace_id, node_key=node_key
    )
    now = datetime.now(UTC)
    stmt = pg_insert(EntryPointClassification).values(
        id=uuid.uuid4(),
        workspace_id=workspace_id,
        graph_node_id=node.id if node else None,
        asset_id=asset.id if asset else None,
        node_key=node_key,
        display_name=display_name,
        classification_source="manual",
        is_entry_point=payload.is_entry_point,
        exposure_type=payload.exposure_type,
        reason=payload.reason.strip(),
        evidence_json={
            "manual_override": True,
            "actor_email": actor.email,
            "node_key": node_key,
        },
        confidence=payload.confidence,
        classified_by=actor.id,
        created_at=now,
        updated_at=now,
    )
    stmt = stmt.on_conflict_do_update(
        constraint="uq_entry_points_ws_node_key",
        set_={
            "graph_node_id": stmt.excluded.graph_node_id,
            "asset_id": stmt.excluded.asset_id,
            "display_name": stmt.excluded.display_name,
            "classification_source": "manual",
            "is_entry_point": payload.is_entry_point,
            "exposure_type": payload.exposure_type,
            "reason": payload.reason.strip(),
            "evidence_json": stmt.excluded.evidence_json,
            "confidence": payload.confidence,
            "classified_by": actor.id,
            "updated_at": now,
        },
    )
    db.execute(stmt)
    record_audit_event(
        db,
        action="attack_path.entry_point_updated",
        resource_type="attack_path_entry_point",
        resource_id=node_key,
        workspace_id=workspace_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        outcome="success",
        ip_address=ip_address,
        metadata={
            "is_entry_point": payload.is_entry_point,
            "exposure_type": payload.exposure_type,
        },
    )
    db.commit()
    row = db.scalar(
        select(EntryPointClassification).where(
            EntryPointClassification.workspace_id == workspace_id,
            EntryPointClassification.node_key == node_key,
        )
    )
    return EntryPointOut.model_validate(row)


def list_crown_jewels(db: Session, *, workspace_id: uuid.UUID) -> list[CrownJewelOut]:
    rows = db.scalars(
        select(CrownJewelDesignation)
        .where(CrownJewelDesignation.workspace_id == workspace_id)
        .order_by(
            CrownJewelDesignation.is_crown_jewel.desc(),
            CrownJewelDesignation.sensitivity_tier.asc(),
            CrownJewelDesignation.display_name.asc(),
        )
    ).all()
    return [CrownJewelOut.model_validate(r) for r in rows]


def upsert_crown_jewel_service(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    node_key: str,
    payload: CrownJewelUpsertRequest,
    actor: User,
    ip_address: str | None = None,
) -> CrownJewelOut:
    node, asset, display_name = _resolve_node_or_asset(
        db, workspace_id=workspace_id, node_key=node_key
    )
    now = datetime.now(UTC)
    stmt = pg_insert(CrownJewelDesignation).values(
        id=uuid.uuid4(),
        workspace_id=workspace_id,
        graph_node_id=node.id if node else None,
        asset_id=asset.id if asset else None,
        node_key=node_key,
        display_name=display_name,
        designation_source="manual",
        is_crown_jewel=payload.is_crown_jewel,
        sensitivity_tier=payload.sensitivity_tier,
        business_impact_note=payload.business_impact_note.strip(),
        evidence_json={"manual_designation": True, "actor_email": actor.email},
        designated_by=actor.id,
        created_at=now,
        updated_at=now,
    )
    stmt = stmt.on_conflict_do_update(
        constraint="uq_crown_jewels_ws_node_key",
        set_={
            "graph_node_id": stmt.excluded.graph_node_id,
            "asset_id": stmt.excluded.asset_id,
            "display_name": stmt.excluded.display_name,
            "designation_source": "manual",
            "is_crown_jewel": payload.is_crown_jewel,
            "sensitivity_tier": payload.sensitivity_tier,
            "business_impact_note": payload.business_impact_note.strip(),
            "evidence_json": stmt.excluded.evidence_json,
            "designated_by": actor.id,
            "updated_at": now,
        },
    )
    db.execute(stmt)
    record_audit_event(
        db,
        action="attack_path.crown_jewel_updated",
        resource_type="attack_path_crown_jewel",
        resource_id=node_key,
        workspace_id=workspace_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        outcome="success",
        ip_address=ip_address,
        metadata={
            "is_crown_jewel": payload.is_crown_jewel,
            "sensitivity_tier": payload.sensitivity_tier,
        },
    )
    db.commit()
    row = db.scalar(
        select(CrownJewelDesignation).where(
            CrownJewelDesignation.workspace_id == workspace_id,
            CrownJewelDesignation.node_key == node_key,
        )
    )
    return CrownJewelOut.model_validate(row)


def execute_attack_path_analysis(
    db: Session,
    *,
    run: AttackPathAnalysisRun,
    auto_detect_entry_points: bool = True,
    raise_on_error: bool = False,
) -> AttackPathAnalysisRun:
    """Run deterministic graph path discovery, scoring, chokepoints & remediation persistence."""
    if run.status == "completed":
        return run
    started_perf = time.perf_counter()
    run.status = "running"
    run.started_at = datetime.now(UTC)
    db.flush()

    try:
        active_node_count = db.scalars(
            select(GraphNode.id).where(
                GraphNode.workspace_id == run.workspace_id,
                GraphNode.is_active.is_(True),
            )
        ).first()
        if active_node_count is None:
            sync_workspace_graph(db, workspace_id=run.workspace_id, triggered_by=run.triggered_by)

        if auto_detect_entry_points:
            entry_points = detect_workspace_entry_points(db, workspace_id=run.workspace_id)
        else:
            entry_points = list(
                db.scalars(
                    select(EntryPointClassification).where(
                        EntryPointClassification.workspace_id == run.workspace_id
                    )
                ).all()
            )
        crown_jewels = sync_crown_jewel_node_links(db, workspace_id=run.workspace_id)

        active_entries = [e for e in entry_points if e.is_entry_point]
        active_jewels = [c for c in crown_jewels if c.is_crown_jewel]

        discovered_paths, node_by_id = discover_candidate_attack_paths(
            db,
            workspace_id=run.workspace_id,
            entry_points=active_entries,
            crown_jewels=active_jewels,
            max_hops=run.max_hops,
            max_paths_per_pair=run.max_paths_per_pair,
            include_inferred=run.include_inferred,
        )

        chokepoints = analyze_chokepoints(discovered_paths, node_by_id)
        remediations = generate_remediations(discovered_paths, chokepoints)

        # Persist candidate attack paths and steps
        path_id_by_sig: dict[str, uuid.UUID] = {}
        crit_count = 0
        high_count = 0

        rems_by_sig: dict[str, list[dict[str, Any]]] = {}
        for rem in remediations:
            if rem.path_signature:
                rems_by_sig.setdefault(rem.path_signature, []).append(
                    {
                        "category": rem.recommendation_category,
                        "action_type": rem.action_type,
                        "title": rem.title,
                    }
                )

        for dp in discovered_paths:
            sc = dp.scoring
            if sc["risk_level"] == "critical":
                crit_count += 1
            elif sc["risk_level"] == "high":
                high_count += 1

            path_row = AttackPath(
                workspace_id=run.workspace_id,
                analysis_run_id=run.id,
                path_signature=dp.path_signature,
                title=dp.title,
                entry_node_id=dp.entry_node.id,
                target_node_id=dp.target_node.id,
                entry_display_name=dp.entry_node.display_name,
                target_display_name=dp.target_node.display_name,
                hop_count=sc["hop_count"],
                overall_risk_score=sc["overall_risk_score"],
                risk_level=sc["risk_level"],
                confidence_score=sc["confidence_score"],
                evidence_coverage_pct=sc["evidence_coverage_pct"],
                path_classification=sc["path_classification"],
                contains_inferred_edges=sc["contains_inferred_edges"],
                has_missing_evidence=sc["has_missing_evidence"],
                methodology_version=METHODOLOGY_VERSION,
                score_breakdown_json=sc["score_breakdown"],
                explanation_json=sc["explanation"],
                missing_information_json=sc["missing_information"],
                evidence_summary_json=sc["evidence_summary"],
                remediation_summary_json=rems_by_sig.get(dp.path_signature, []),
            )
            db.add(path_row)
            db.flush()
            path_id_by_sig[dp.path_signature] = path_row.id

            for idx, tr in enumerate(dp.transitions, start=1):
                db.add(
                    AttackPathStep(
                        workspace_id=run.workspace_id,
                        attack_path_id=path_row.id,
                        step_order=idx,
                        source_node_id=uuid.UUID(tr.source_node_id),
                        target_node_id=uuid.UUID(tr.target_node_id),
                        source_display_name=tr.source_display_name,
                        source_entity_type=tr.source_entity_type,
                        target_display_name=tr.target_display_name,
                        target_entity_type=tr.target_entity_type,
                        graph_edge_id=uuid.UUID(tr.graph_edge_id) if tr.graph_edge_id else None,
                        relationship_type=tr.relationship_type,
                        transition_type=tr.transition_type,
                        observed_status=tr.observed_status,
                        confidence=tr.confidence,
                        step_weight=tr.step_weight,
                        vulnerability_id=uuid.UUID(tr.vulnerability_id)
                        if tr.vulnerability_id
                        else None,
                        cve_id=tr.cve_id,
                        mitre_technique_ids=tr.mitre_technique_ids,
                        evidence_refs_json=tr.evidence_refs,
                        preconditions_json=tr.preconditions,
                        limitations_json=tr.limitations,
                        explanation=tr.explanation,
                    )
                )

        cp_id_by_node: dict[uuid.UUID, uuid.UUID] = {}
        for cp in chokepoints:
            mitigated_ids = [
                str(path_id_by_sig[sig])
                for sig in cp.mitigated_path_signatures
                if sig in path_id_by_sig
            ]
            cp_row = AttackPathChokepoint(
                workspace_id=run.workspace_id,
                analysis_run_id=run.id,
                graph_node_id=cp.graph_node_id,
                node_display_name=cp.node_display_name,
                entity_type=cp.entity_type,
                paths_through_count=cp.paths_through_count,
                critical_paths_count=cp.critical_paths_count,
                high_risk_paths_count=cp.high_risk_paths_count,
                total_path_share_pct=cp.total_path_share_pct,
                downstream_crown_jewels_count=cp.downstream_crown_jewels_count,
                associated_vuln_count=cp.associated_vuln_count,
                chokepoint_score=cp.chokepoint_score,
                reason=cp.reason,
                remediation_impact_note=cp.remediation_impact_note,
                mitigated_path_ids_json=mitigated_ids,
            )
            db.add(cp_row)
            db.flush()
            cp_id_by_node[cp.graph_node_id] = cp_row.id

        for rem in remediations:
            db.add(
                AttackPathRemediation(
                    workspace_id=run.workspace_id,
                    analysis_run_id=run.id,
                    attack_path_id=path_id_by_sig.get(rem.path_signature)
                    if rem.path_signature
                    else None,
                    chokepoint_id=cp_id_by_node.get(rem.chokepoint_node_id)
                    if rem.chokepoint_node_id
                    else None,
                    recommendation_category=rem.recommendation_category,
                    action_type=rem.action_type,
                    title=rem.title,
                    description=rem.description,
                    target_node_id=rem.target_node_id,
                    target_display_name=rem.target_display_name,
                    vulnerability_id=rem.vulnerability_id,
                    impacted_paths_count=rem.impacted_paths_count,
                    priority_rank=rem.priority_rank,
                    evidence_refs_json=rem.evidence_refs,
                )
            )

        run.entry_point_count = len(active_entries)
        run.crown_jewel_count = len(active_jewels)
        run.candidate_path_count = len(discovered_paths)
        run.critical_path_count = crit_count
        run.high_path_count = high_count
        run.chokepoint_count = len(chokepoints)
        run.status = "completed"
        run.completed_at = datetime.now(UTC)
        run.duration_ms = round((time.perf_counter() - started_perf) * 1000)
        run.summary_json = {
            "methodology_version": METHODOLOGY_VERSION,
            "evidence_supported_paths": sum(
                1
                for p in discovered_paths
                if p.scoring["path_classification"] == "evidence_supported"
            ),
            "inferred_assisted_paths": sum(
                1
                for p in discovered_paths
                if p.scoring["path_classification"] == "inferred_assisted"
            ),
            "remediations_generated": len(remediations),
        }
        db.commit()
        db.refresh(run)
        return run
    except Exception as exc:  # noqa: BLE001
        if raise_on_error:
            raise
        db.rollback()
        run.status = "failed"
        run.error_message = str(exc)[:1000]
        run.completed_at = datetime.now(UTC)
        run.duration_ms = round((time.perf_counter() - started_perf) * 1000)
        db.add(run)
        db.commit()
        db.refresh(run)
        return run


def trigger_attack_path_analysis(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    actor: User,
    payload: AttackPathAnalyzeRequest,
    ip_address: str | None = None,
) -> AttackPathAnalysisRunOut:
    run = AttackPathAnalysisRun(
        workspace_id=workspace_id,
        triggered_by=actor.id,
        status="queued",
        methodology_version=METHODOLOGY_VERSION,
        max_hops=payload.max_hops,
        max_paths_per_pair=payload.max_paths_per_pair,
        include_inferred=payload.include_inferred,
    )
    db.add(run)
    db.flush()

    record_audit_event(
        db,
        action="attack_path.analysis_triggered",
        resource_type="attack_path_analysis_run",
        resource_id=str(run.id),
        workspace_id=workspace_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        outcome="success",
        ip_address=ip_address,
        metadata={
            "max_hops": payload.max_hops,
            "include_inferred": payload.include_inferred,
            "run_async": payload.run_async,
        },
    )
    db.commit()
    db.refresh(run)

    if payload.run_async:
        from app.modules.attack_paths.tasks import run_attack_path_analysis_task

        try:
            task = run_attack_path_analysis_task.delay(
                str(run.id),
                str(workspace_id),
                payload.auto_detect_entry_points,
            )
            run.celery_task_id = task.id
            db.commit()
            db.refresh(run)
            return AttackPathAnalysisRunOut.model_validate(run)
        except Exception as exc:  # noqa: BLE001
            run.status = "failed"
            run.error_message = f"Failed to enqueue attack-path analysis task: {type(exc).__name__}"
            run.completed_at = datetime.now(UTC)
            record_audit_event(
                db,
                action="attack_path.analysis_dispatch_failed",
                resource_type="attack_path_analysis_run",
                resource_id=str(run.id),
                workspace_id=workspace_id,
                actor_user_id=actor.id,
                actor_email=actor.email,
                outcome="failure",
                ip_address=ip_address,
                metadata={"error_type": type(exc).__name__},
            )
            db.commit()
            raise AppError(
                "Unable to enqueue attack-path analysis task to background worker.",
                code="attack_path_dispatch_failed",
                status_code=503,
            ) from exc

    completed = execute_attack_path_analysis(
        db,
        run=run,
        auto_detect_entry_points=payload.auto_detect_entry_points,
    )
    return AttackPathAnalysisRunOut.model_validate(completed)


def _latest_completed_run(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    analysis_run_id: uuid.UUID | None = None,
) -> AttackPathAnalysisRun | None:
    if analysis_run_id is not None:
        run = db.scalar(
            select(AttackPathAnalysisRun).where(
                AttackPathAnalysisRun.id == analysis_run_id,
                AttackPathAnalysisRun.workspace_id == workspace_id,
            )
        )
        if not run:
            raise AppError(
                status_code=404,
                code="ANALYSIS_RUN_NOT_FOUND",
                message="Attack-path analysis run not found in this workspace.",
            )
        return run

    return db.scalar(
        select(AttackPathAnalysisRun)
        .where(
            AttackPathAnalysisRun.workspace_id == workspace_id,
            AttackPathAnalysisRun.status == "completed",
        )
        .order_by(AttackPathAnalysisRun.created_at.desc())
        .limit(1)
    )


def list_analysis_runs(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    limit: int = 15,
) -> list[AttackPathAnalysisRunOut]:
    rows = db.scalars(
        select(AttackPathAnalysisRun)
        .where(AttackPathAnalysisRun.workspace_id == workspace_id)
        .order_by(AttackPathAnalysisRun.created_at.desc())
        .limit(limit)
    ).all()
    return [AttackPathAnalysisRunOut.model_validate(r) for r in rows]


def get_analysis_run_detail(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    run_id: uuid.UUID,
) -> AttackPathAnalysisRunOut:
    row = db.scalar(
        select(AttackPathAnalysisRun).where(
            AttackPathAnalysisRun.id == run_id,
            AttackPathAnalysisRun.workspace_id == workspace_id,
        )
    )
    if not row:
        raise AppError(
            status_code=404,
            code="ANALYSIS_RUN_NOT_FOUND",
            message="Attack-path analysis run not found in this workspace.",
        )
    return AttackPathAnalysisRunOut.model_validate(row)


def list_candidate_paths(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    analysis_run_id: uuid.UUID | None = None,
    risk_level: str | None = None,
    classification: str | None = None,
    min_score: float | None = None,
    chokepoint_node_id: uuid.UUID | None = None,
    search: str | None = None,
    page: int = 1,
    page_size: int = 25,
) -> AttackPathListResponse:
    run = _latest_completed_run(db, workspace_id=workspace_id, analysis_run_id=analysis_run_id)
    if not run:
        return AttackPathListResponse(
            analysis_run=None,
            items=[],
            total=0,
            page=page,
            page_size=page_size,
        )

    stmt = select(AttackPath).where(
        AttackPath.workspace_id == workspace_id,
        AttackPath.analysis_run_id == run.id,
    )
    if risk_level:
        stmt = stmt.where(AttackPath.risk_level == risk_level)
    if classification:
        stmt = stmt.where(AttackPath.path_classification == classification)
    if min_score is not None:
        stmt = stmt.where(AttackPath.overall_risk_score >= min_score)
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            AttackPath.title.ilike(pattern)
            | AttackPath.entry_display_name.ilike(pattern)
            | AttackPath.target_display_name.ilike(pattern)
        )
    if chokepoint_node_id:
        cp = db.scalar(
            select(AttackPathChokepoint).where(
                AttackPathChokepoint.analysis_run_id == run.id,
                AttackPathChokepoint.workspace_id == workspace_id,
                AttackPathChokepoint.graph_node_id == chokepoint_node_id,
            )
        )
        if cp and cp.mitigated_path_ids_json:
            allowed_ids = [uuid.UUID(pid) for pid in cp.mitigated_path_ids_json]
            stmt = stmt.where(AttackPath.id.in_(allowed_ids))
        else:
            stmt = stmt.where(AttackPath.id.in_([]))

    total = int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
    offset = (page - 1) * page_size
    page_items = list(
        db.scalars(
            stmt.order_by(
                AttackPath.overall_risk_score.desc(),
                AttackPath.hop_count.asc(),
                AttackPath.id.asc(),
            )
            .offset(offset)
            .limit(page_size)
        ).all()
    )

    return AttackPathListResponse(
        analysis_run=AttackPathAnalysisRunOut.model_validate(run),
        items=[AttackPathSummaryOut.model_validate(p) for p in page_items],
        total=total,
        page=page,
        page_size=page_size,
    )


def _get_path_or_404(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    path_id: uuid.UUID,
) -> AttackPath:
    row = db.scalar(
        select(AttackPath).where(
            AttackPath.id == path_id,
            AttackPath.workspace_id == workspace_id,
        )
    )
    if not row:
        raise AppError(
            status_code=404,
            code="ATTACK_PATH_NOT_FOUND",
            message="Attack path not found in this workspace.",
        )
    return row


def get_attack_path_detail(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    path_id: uuid.UUID,
) -> AttackPathDetailOut:
    path_row = _get_path_or_404(db, workspace_id=workspace_id, path_id=path_id)
    steps = db.scalars(
        select(AttackPathStep)
        .where(
            AttackPathStep.attack_path_id == path_row.id,
            AttackPathStep.workspace_id == workspace_id,
        )
        .order_by(AttackPathStep.step_order.asc())
    ).all()

    all_cps = db.scalars(
        select(AttackPathChokepoint)
        .where(
            AttackPathChokepoint.analysis_run_id == path_row.analysis_run_id,
            AttackPathChokepoint.workspace_id == workspace_id,
        )
        .order_by(AttackPathChokepoint.chokepoint_score.desc())
    ).all()
    path_id_str = str(path_row.id)
    intersecting_cps = [
        ChokepointOut.model_validate(c)
        for c in all_cps
        if path_id_str in (c.mitigated_path_ids_json or [])
    ]

    rems = db.scalars(
        select(AttackPathRemediation)
        .where(
            AttackPathRemediation.analysis_run_id == path_row.analysis_run_id,
            AttackPathRemediation.workspace_id == workspace_id,
            (AttackPathRemediation.attack_path_id == path_row.id)
            | (AttackPathRemediation.chokepoint_id.in_([c.id for c in intersecting_cps])),
        )
        .order_by(AttackPathRemediation.priority_rank.asc())
    ).all()

    base = AttackPathSummaryOut.model_validate(path_row).model_dump()
    return AttackPathDetailOut(
        **base,
        explanation_json=path_row.explanation_json,
        missing_information_json=path_row.missing_information_json,
        evidence_summary_json=path_row.evidence_summary_json,
        remediation_summary_json=path_row.remediation_summary_json,
        steps=[AttackPathStepOut.model_validate(s) for s in steps],
        chokepoints=intersecting_cps,
        remediations=[RemediationOut.model_validate(r) for r in rems],
    )


def get_attack_path_explanation(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    path_id: uuid.UUID,
) -> AttackPathExplanationResponse:
    path_row = _get_path_or_404(db, workspace_id=workspace_id, path_id=path_id)
    steps = db.scalars(
        select(AttackPathStep)
        .where(
            AttackPathStep.attack_path_id == path_row.id,
            AttackPathStep.workspace_id == workspace_id,
        )
        .order_by(AttackPathStep.step_order.asc())
    ).all()
    return AttackPathExplanationResponse(
        path_id=path_row.id,
        title=path_row.title,
        methodology_version=path_row.methodology_version,
        path_classification=path_row.path_classification,
        confidence_score=path_row.confidence_score,
        disclaimer=str(path_row.explanation_json.get("disclaimer", SCORE_DISCLAIMER)),
        explanation=path_row.explanation_json,
        missing_information=path_row.missing_information_json,
        steps=[AttackPathStepOut.model_validate(s) for s in steps],
    )


def get_attack_path_risk_breakdown(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    path_id: uuid.UUID,
) -> AttackPathRiskBreakdownResponse:
    path_row = _get_path_or_404(db, workspace_id=workspace_id, path_id=path_id)
    return AttackPathRiskBreakdownResponse(
        path_id=path_row.id,
        title=path_row.title,
        methodology_version=path_row.methodology_version,
        overall_risk_score=path_row.overall_risk_score,
        risk_level=path_row.risk_level,
        confidence_score=path_row.confidence_score,
        evidence_coverage_pct=path_row.evidence_coverage_pct,
        score_disclaimer=SCORE_DISCLAIMER,
        score_breakdown=path_row.score_breakdown_json,
        missing_information=path_row.missing_information_json,
    )


def list_chokepoints(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    analysis_run_id: uuid.UUID | None = None,
) -> list[ChokepointOut]:
    run = _latest_completed_run(db, workspace_id=workspace_id, analysis_run_id=analysis_run_id)
    if not run:
        return []
    rows = db.scalars(
        select(AttackPathChokepoint)
        .where(
            AttackPathChokepoint.workspace_id == workspace_id,
            AttackPathChokepoint.analysis_run_id == run.id,
        )
        .order_by(AttackPathChokepoint.chokepoint_score.desc())
    ).all()
    return [ChokepointOut.model_validate(r) for r in rows]


def list_remediations(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    analysis_run_id: uuid.UUID | None = None,
    category: str | None = None,
) -> list[RemediationOut]:
    run = _latest_completed_run(db, workspace_id=workspace_id, analysis_run_id=analysis_run_id)
    if not run:
        return []
    stmt = select(AttackPathRemediation).where(
        AttackPathRemediation.workspace_id == workspace_id,
        AttackPathRemediation.analysis_run_id == run.id,
    )
    if category:
        stmt = stmt.where(AttackPathRemediation.recommendation_category == category)
    rows = db.scalars(
        stmt.order_by(
            AttackPathRemediation.priority_rank.asc(),
            AttackPathRemediation.impacted_paths_count.desc(),
        )
    ).all()
    return [RemediationOut.model_validate(r) for r in rows]


def get_attack_path_dashboard(
    db: Session,
    *,
    workspace_id: uuid.UUID,
) -> AttackPathDashboardResponse:
    run = _latest_completed_run(db, workspace_id=workspace_id)
    entry_count = db.scalars(
        select(EntryPointClassification).where(
            EntryPointClassification.workspace_id == workspace_id,
            EntryPointClassification.is_entry_point.is_(True),
        )
    ).all()
    jewel_rows = db.scalars(
        select(CrownJewelDesignation).where(
            CrownJewelDesignation.workspace_id == workspace_id,
            CrownJewelDesignation.is_crown_jewel.is_(True),
        )
    ).all()

    if not run:
        return AttackPathDashboardResponse(
            latest_run=None,
            candidate_paths_count=0,
            critical_paths_count=0,
            high_paths_count=0,
            medium_paths_count=0,
            low_paths_count=0,
            exposed_entry_points_count=len(entry_count),
            crown_jewels_count=len(jewel_rows),
            crown_jewels_at_risk_count=0,
            chokepoints_count=0,
            risk_distribution={"critical": 0, "high": 0, "medium": 0, "low": 0},
            classification_distribution={
                "evidence_supported": 0,
                "inferred_assisted": 0,
                "incomplete_evidence": 0,
            },
            highest_risk_paths=[],
            top_chokepoints=[],
            top_remediations=[],
            methodology_version=METHODOLOGY_VERSION,
            score_disclaimer=SCORE_DISCLAIMER,
        )

    paths = list(
        db.scalars(
            select(AttackPath)
            .where(
                AttackPath.workspace_id == workspace_id,
                AttackPath.analysis_run_id == run.id,
            )
            .order_by(AttackPath.overall_risk_score.desc(), AttackPath.hop_count.asc())
        ).all()
    )
    cps = list(
        db.scalars(
            select(AttackPathChokepoint)
            .where(
                AttackPathChokepoint.workspace_id == workspace_id,
                AttackPathChokepoint.analysis_run_id == run.id,
            )
            .order_by(AttackPathChokepoint.chokepoint_score.desc())
        ).all()
    )
    rems = list(
        db.scalars(
            select(AttackPathRemediation)
            .where(
                AttackPathRemediation.workspace_id == workspace_id,
                AttackPathRemediation.analysis_run_id == run.id,
            )
            .order_by(
                AttackPathRemediation.priority_rank.asc(),
                AttackPathRemediation.impacted_paths_count.desc(),
            )
            .limit(8)
        ).all()
    )

    risk_dist = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    cls_dist = {
        "evidence_supported": 0,
        "inferred_assisted": 0,
        "incomplete_evidence": 0,
    }
    targets_hit: set[uuid.UUID] = set()
    for p in paths:
        risk_dist[p.risk_level] = risk_dist.get(p.risk_level, 0) + 1
        cls_dist[p.path_classification] = cls_dist.get(p.path_classification, 0) + 1
        targets_hit.add(p.target_node_id)

    return AttackPathDashboardResponse(
        latest_run=AttackPathAnalysisRunOut.model_validate(run),
        candidate_paths_count=len(paths),
        critical_paths_count=risk_dist["critical"],
        high_paths_count=risk_dist["high"],
        medium_paths_count=risk_dist["medium"],
        low_paths_count=risk_dist["low"],
        exposed_entry_points_count=len(entry_count),
        crown_jewels_count=len(jewel_rows),
        crown_jewels_at_risk_count=len(targets_hit),
        chokepoints_count=len(cps),
        risk_distribution=risk_dist,
        classification_distribution=cls_dist,
        highest_risk_paths=[AttackPathSummaryOut.model_validate(p) for p in paths[:6]],
        top_chokepoints=[ChokepointOut.model_validate(c) for c in cps[:6]],
        top_remediations=[RemediationOut.model_validate(r) for r in rems],
        methodology_version=METHODOLOGY_VERSION,
        score_disclaimer=SCORE_DISCLAIMER,
    )
