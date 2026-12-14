"""Service layer for non-destructive security posture simulations."""

import time
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.celery_app import celery_app
from app.core.exceptions import AppError
from app.modules.assets.models import Asset
from app.modules.attack_paths.models import CrownJewelDesignation, EntryPointClassification
from app.modules.audit.service import record_audit_event
from app.modules.graph.models import GraphEdge, GraphNode
from app.modules.investigations.models import Investigation
from app.modules.simulations.engine import run_isolated_simulation
from app.modules.simulations.models import SimulationRun
from app.modules.simulations.schemas import (
    CreateSimulationRequest,
    SimulationOptionsResponse,
    SimulationRunListResponse,
    SimulationRunOut,
)
from app.modules.vuln_intel.models import VulnerabilityFinding


def execute_simulation_run(
    db: Session, *, run: SimulationRun, raise_on_error: bool = False
) -> SimulationRun:
    """Run an isolated simulation synchronously or inside a Celery worker."""
    if run.status == "completed":
        return run
    started = time.perf_counter()
    run.status = "running"
    db.flush()

    try:
        result = run_isolated_simulation(
            db,
            workspace_id=run.workspace_id,
            scenario_type=run.scenario_type,
            proposed_changes=dict(run.proposed_changes_json or {}),
        )
        run.baseline_snapshot_json = result["baseline_snapshot"]
        run.simulated_result_json = result["simulated_result"]
        run.delta_summary_json = result["delta_summary"]
        run.assumptions_json = result["assumptions"]
        run.limitations_json = result["limitations"]
        run.status = "completed"
        run.completed_at = datetime.now(UTC)
        run.duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        run.error_message = None
    except Exception as exc:  # noqa: BLE001
        if raise_on_error:
            raise
        run.status = "failed"
        run.error_message = str(exc)[:1000]
        run.duration_ms = round((time.perf_counter() - started) * 1000.0, 2)

    db.flush()
    return run


def create_simulation_service(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    actor_email: str | None,
    payload: CreateSimulationRequest,
    ip_address: str | None = None,
) -> SimulationRunOut:
    """Persist and run (sync or Celery) a non-destructive what-if posture simulation."""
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
    run = SimulationRun(
        workspace_id=workspace_id,
        created_by=actor_user_id,
        investigation_id=payload.investigation_id,
        name=payload.name.strip(),
        description=payload.description.strip() if payload.description else None,
        scenario_type=payload.scenario_type,
        proposed_changes_json=payload.proposed_changes.model_dump(mode="json"),
        status="queued",
    )
    db.add(run)
    db.flush()

    if payload.run_async:
        try:
            task = celery_app.send_task(
                "aegisgraph.run_security_simulation",
                args=[str(run.id)],
            )
            run.celery_task_id = str(task.id)
        except Exception:  # noqa: BLE001
            execute_simulation_run(db, run=run)
    else:
        execute_simulation_run(db, run=run)

    record_audit_event(
        db,
        action="simulation.run.created",
        resource_type="simulation_run",
        resource_id=str(run.id),
        outcome="success" if run.status != "failed" else "failure",
        workspace_id=workspace_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        ip_address=ip_address,
        metadata={
            "scenario_type": run.scenario_type,
            "status": run.status,
            "run_async": payload.run_async,
        },
        commit=True,
    )
    db.refresh(run)
    return SimulationRunOut.model_validate(run)


def list_simulations_service(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    scenario_type: str | None = None,
    limit: int = 25,
    offset: int = 0,
) -> SimulationRunListResponse:
    filters = [SimulationRun.workspace_id == workspace_id]
    if scenario_type:
        filters.append(SimulationRun.scenario_type == scenario_type)
    total = int(db.scalar(select(func.count(SimulationRun.id)).where(*filters)) or 0)
    rows = list(
        db.scalars(
            select(SimulationRun)
            .where(*filters)
            .order_by(SimulationRun.created_at.desc())
            .limit(limit)
            .offset(offset)
        ).all()
    )
    return SimulationRunListResponse(
        items=[SimulationRunOut.model_validate(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


def get_simulation_service(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    simulation_id: uuid.UUID,
) -> SimulationRunOut:
    row = db.scalar(
        select(SimulationRun).where(
            SimulationRun.workspace_id == workspace_id,
            SimulationRun.id == simulation_id,
        )
    )
    if row is None:
        raise AppError(
            "Simulation run not found in workspace.", code="simulation_not_found", status_code=404
        )
    return SimulationRunOut.model_validate(row)


def rerun_simulation_service(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    simulation_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    actor_email: str | None,
    ip_address: str | None = None,
) -> SimulationRunOut:
    existing = db.scalar(
        select(SimulationRun).where(
            SimulationRun.workspace_id == workspace_id,
            SimulationRun.id == simulation_id,
        )
    )
    if existing is None:
        raise AppError(
            "Simulation run not found in workspace.", code="simulation_not_found", status_code=404
        )

    cloned = SimulationRun(
        workspace_id=workspace_id,
        created_by=actor_user_id,
        investigation_id=existing.investigation_id,
        name=f"{existing.name} (Re-run)",
        description=existing.description,
        scenario_type=existing.scenario_type,
        proposed_changes_json=dict(existing.proposed_changes_json or {}),
        status="queued",
    )
    db.add(cloned)
    db.flush()
    execute_simulation_run(db, run=cloned)

    record_audit_event(
        db,
        action="simulation.run.reexecuted",
        resource_type="simulation_run",
        resource_id=str(cloned.id),
        outcome="success" if cloned.status == "completed" else "failure",
        workspace_id=workspace_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        ip_address=ip_address,
        metadata={"source_simulation_id": str(existing.id), "status": cloned.status},
        commit=True,
    )
    db.refresh(cloned)
    return SimulationRunOut.model_validate(cloned)


def get_simulation_options_service(
    db: Session,
    *,
    workspace_id: uuid.UUID,
) -> SimulationOptionsResponse:
    """Provide real workspace assets, vulnerabilities, and graph edges for scenario building."""
    assets = list(
        db.scalars(
            select(Asset)
            .where(Asset.workspace_id == workspace_id, Asset.is_archived.is_(False))
            .order_by(Asset.name.asc())
            .limit(100)
        ).all()
    )
    vulns = list(
        db.scalars(
            select(VulnerabilityFinding)
            .where(VulnerabilityFinding.workspace_id == workspace_id)
            .order_by(VulnerabilityFinding.priority_score.desc())
            .limit(100)
        ).all()
    )
    nodes = list(
        db.scalars(
            select(GraphNode).where(
                GraphNode.workspace_id == workspace_id,
                GraphNode.is_active.is_(True),
            )
        ).all()
    )
    node_map = {str(n.id): n for n in nodes}
    edges = list(
        db.scalars(
            select(GraphEdge)
            .where(GraphEdge.workspace_id == workspace_id, GraphEdge.is_active.is_(True))
            .limit(150)
        ).all()
    )
    entries = list(
        db.scalars(
            select(EntryPointClassification).where(
                EntryPointClassification.workspace_id == workspace_id,
                EntryPointClassification.is_entry_point.is_(True),
            )
        ).all()
    )
    jewels = list(
        db.scalars(
            select(CrownJewelDesignation).where(
                CrownJewelDesignation.workspace_id == workspace_id,
                CrownJewelDesignation.is_crown_jewel.is_(True),
            )
        ).all()
    )

    restrictable_edges: list[dict[str, Any]] = []
    permission_edges: list[dict[str, Any]] = []
    for e in edges:
        src = node_map.get(str(e.source_node_id))
        tgt = node_map.get(str(e.target_node_id))
        if not src or not tgt or src.entity_type == "workspace" or tgt.entity_type == "workspace":
            continue
        item = {
            "id": str(e.id),
            "relationship_type": e.relationship_type,
            "source_name": src.display_name,
            "source_type": src.entity_type,
            "target_name": tgt.display_name,
            "target_type": tgt.entity_type,
            "classification": e.classification,
        }
        if e.relationship_type in ("HAS_PERMISSION", "AUTHENTICATES_TO", "ACCESSES"):
            permission_edges.append(item)
        else:
            restrictable_edges.append(item)

    return SimulationOptionsResponse(
        assets=[
            {
                "id": str(a.id),
                "name": a.name,
                "asset_type": a.asset_type,
                "criticality": a.criticality,
                "environment": a.environment,
                "tags": list(a.tags or []),
            }
            for a in assets
        ],
        vulnerabilities=[
            {
                "id": str(v.id),
                "title": v.title,
                "primary_cve_id": v.primary_cve_id,
                "priority_level": v.priority_level,
                "is_kev": bool(v.is_kev),
                "priority_score": v.priority_score,
                "triage_status": v.triage_status,
            }
            for v in vulns
        ],
        restrictable_edges=restrictable_edges[:80],
        permission_edges=permission_edges[:80],
        entry_points=[
            {
                "id": str(ep.id),
                "node_key": ep.node_key,
                "display_name": ep.display_name,
                "exposure_type": ep.exposure_type,
            }
            for ep in entries
        ],
        crown_jewels=[
            {
                "id": str(cj.id),
                "node_key": cj.node_key,
                "display_name": cj.display_name,
                "sensitivity_tier": cj.sensitivity_tier,
            }
            for cj in jewels
        ],
    )
