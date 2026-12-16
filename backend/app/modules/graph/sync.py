"""Idempotent synchronization of Phase 2-4 workspace records into graph nodes & edges."""

import hashlib
import time
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.modules.assets.models import Asset
from app.modules.auth.models import User
from app.modules.graph.models import GraphEdge, GraphNode, GraphSyncRun
from app.modules.ingestion.models import AssetPackage, IngestionArtifact, SecurityFinding
from app.modules.ml_detection.models import ThreatDetection
from app.modules.vuln_intel.models import VulnerabilityFinding, VulnerabilityObservation
from app.modules.workspaces.models import Workspace, WorkspaceMembership


def _asset_entity_type(asset: Asset) -> str:
    if asset.asset_type == "repository":
        return "repository"
    if asset.asset_type == "database" or "sensitive" in [
        str(t).lower() for t in (asset.tags or [])
    ]:
        return "sensitive_resource"
    return "asset"


def _package_key(name: str, version: str | None, ecosystem: str | None) -> str:
    raw = (
        f"{name.strip().lower()}|{(version or '').strip().lower()}|"
        f"{(ecosystem or '').strip().lower()}"
    )
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]
    return f"pkg:{digest}"


def _upsert_node(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    node_key: str,
    entity_type: str,
    display_name: str,
    source_table: str,
    source_id: str,
    attributes_json: dict[str, Any],
    provenance_json: dict[str, Any],
    now: datetime,
) -> uuid.UUID:
    stmt = (
        pg_insert(GraphNode)
        .values(
            id=uuid.uuid4(),
            workspace_id=workspace_id,
            node_key=node_key[:255],
            entity_type=entity_type,
            display_name=display_name[:300],
            source_table=source_table[:64],
            source_id=source_id[:160],
            attributes_json=attributes_json,
            provenance_json=provenance_json,
            is_active=True,
            created_at=now,
            updated_at=now,
        )
        .on_conflict_do_update(
            index_elements=["workspace_id", "node_key"],
            set_={
                "entity_type": entity_type,
                "display_name": display_name[:300],
                "source_table": source_table[:64],
                "source_id": source_id[:160],
                "attributes_json": attributes_json,
                "provenance_json": provenance_json,
                "is_active": True,
                "updated_at": now,
            },
        )
        .returning(GraphNode.id)
    )
    return db.execute(stmt).scalar_one()


def _upsert_edge(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    source_node_id: uuid.UUID,
    target_node_id: uuid.UUID,
    relationship_type: str,
    classification: str,
    confidence: float | None,
    provenance_source: str,
    evidence_ref: str,
    metadata_json: dict[str, Any],
    observed_at: datetime,
    now: datetime,
) -> uuid.UUID:
    stmt = (
        pg_insert(GraphEdge)
        .values(
            id=uuid.uuid4(),
            workspace_id=workspace_id,
            source_node_id=source_node_id,
            target_node_id=target_node_id,
            relationship_type=relationship_type,
            classification=classification,
            confidence=confidence,
            provenance_source=provenance_source[:64],
            evidence_ref=evidence_ref[:255],
            metadata_json=metadata_json,
            is_active=True,
            first_observed_at=observed_at,
            last_observed_at=observed_at,
            created_at=now,
            updated_at=now,
        )
        .on_conflict_do_update(
            constraint="uq_graph_edges_ws_src_tgt_rel",
            set_={
                "classification": classification,
                "confidence": confidence,
                "provenance_source": provenance_source[:64],
                "evidence_ref": evidence_ref[:255],
                "metadata_json": metadata_json,
                "is_active": True,
                "last_observed_at": func.greatest(GraphEdge.last_observed_at, observed_at),
                "updated_at": now,
            },
        )
        .returning(GraphEdge.id)
    )
    return db.execute(stmt).scalar_one()


def sync_workspace_graph(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    triggered_by: uuid.UUID | None = None,
    sync_run: GraphSyncRun | None = None,
    raise_on_error: bool = False,
) -> GraphSyncRun:
    """Materialize factual Phase 2-4 entities and relationships into graph tables."""
    started_perf = time.perf_counter()
    now = datetime.now(UTC)

    if sync_run is None:
        sync_run = GraphSyncRun(
            workspace_id=workspace_id,
            triggered_by=triggered_by,
            status="running",
            started_at=now,
        )
        db.add(sync_run)
    else:
        sync_run.status = "running"
        sync_run.started_at = now
    db.commit()

    node_ids_by_key: dict[str, uuid.UUID] = {}
    active_edge_ids: set[uuid.UUID] = set()

    def ensure_node(
        node_key: str,
        *,
        entity_type: str,
        display_name: str,
        source_table: str,
        source_id: str,
        attributes: dict[str, Any] | None = None,
        provenance: dict[str, Any] | None = None,
    ) -> uuid.UUID:
        nid = _upsert_node(
            db,
            workspace_id=workspace_id,
            node_key=node_key,
            entity_type=entity_type,
            display_name=display_name,
            source_table=source_table,
            source_id=source_id,
            attributes_json=attributes or {},
            provenance_json=provenance or {},
            now=now,
        )
        node_ids_by_key[node_key] = nid
        return nid

    def ensure_edge(
        source_id: uuid.UUID,
        target_id: uuid.UUID,
        *,
        relationship_type: str,
        classification: str = "observed",
        confidence: float | None = 1.0,
        provenance_source: str,
        evidence_ref: str,
        metadata: dict[str, Any] | None = None,
        observed_at: datetime | None = None,
    ) -> uuid.UUID:
        eid = _upsert_edge(
            db,
            workspace_id=workspace_id,
            source_node_id=source_id,
            target_node_id=target_id,
            relationship_type=relationship_type,
            classification=classification,
            confidence=confidence,
            provenance_source=provenance_source,
            evidence_ref=evidence_ref,
            metadata_json=metadata or {},
            observed_at=observed_at or now,
            now=now,
        )
        active_edge_ids.add(eid)
        return eid

    try:
        workspace = db.scalar(select(Workspace).where(Workspace.id == workspace_id))
        if workspace is None:
            raise ValueError(f"Workspace {workspace_id} does not exist.")

        # 1. Workspace root anchor
        ws_node_id = ensure_node(
            f"workspace:{workspace.id}",
            entity_type="workspace",
            display_name=workspace.name,
            source_table="workspaces",
            source_id=str(workspace.id),
            attributes={"slug": workspace.slug, "is_archived": workspace.is_archived},
            provenance={"source": "workspace_registry"},
        )

        # 2. Workspace members (User -> HAS_PERMISSION -> Workspace)
        member_rows = db.execute(
            select(WorkspaceMembership, User)
            .join(User, WorkspaceMembership.user_id == User.id)
            .where(WorkspaceMembership.workspace_id == workspace_id, User.is_active.is_(True))
        ).all()
        user_node_by_id: dict[uuid.UUID, uuid.UUID] = {}
        for membership, usr in member_rows:
            u_nid = ensure_node(
                f"user:{usr.id}",
                entity_type="user",
                display_name=usr.full_name or usr.email,
                source_table="users",
                source_id=str(usr.id),
                attributes={"email": usr.email, "role": membership.role},
                provenance={"membership_id": str(membership.id)},
            )
            user_node_by_id[usr.id] = u_nid
            ensure_edge(
                u_nid,
                ws_node_id,
                relationship_type="HAS_PERMISSION",
                classification="observed",
                confidence=1.0,
                provenance_source="workspace_rbac",
                evidence_ref=f"membership:{membership.id}",
                metadata={"role": membership.role},
                observed_at=membership.created_at,
            )

        # 3. Active workspace assets + factual IP network addresses + declared business owners
        assets = db.scalars(
            select(Asset).where(Asset.workspace_id == workspace_id, Asset.is_archived.is_(False))
        ).all()
        asset_node_by_id: dict[uuid.UUID, uuid.UUID] = {}
        for asset in assets:
            a_nid = ensure_node(
                f"asset:{asset.id}",
                entity_type=_asset_entity_type(asset),
                display_name=asset.name,
                source_table="assets",
                source_id=str(asset.id),
                attributes={
                    "asset_type": asset.asset_type,
                    "environment": asset.environment,
                    "criticality": asset.criticality,
                    "hostname": asset.hostname,
                    "ip_address": asset.ip_address,
                    "operating_system": asset.operating_system,
                },
                provenance={
                    "source": "asset_inventory",
                    "created_at": asset.created_at.isoformat(),
                },
            )
            asset_node_by_id[asset.id] = a_nid
            ensure_edge(
                ws_node_id,
                a_nid,
                relationship_type="HAS_ASSET",
                classification="observed",
                confidence=1.0,
                provenance_source="asset_inventory",
                evidence_ref=f"asset:{asset.id}",
                metadata={"environment": asset.environment, "criticality": asset.criticality},
                observed_at=asset.created_at,
            )

            if asset.ip_address:
                ip_nid = ensure_node(
                    f"net:{asset.ip_address}",
                    entity_type="network_address",
                    display_name=asset.ip_address,
                    source_table="assets",
                    source_id=str(asset.id),
                    attributes={"ip_address": asset.ip_address, "hostname": asset.hostname},
                    provenance={"source": "asset_inventory", "asset_id": str(asset.id)},
                )
                ensure_edge(
                    a_nid,
                    ip_nid,
                    relationship_type="ASSOCIATED_WITH",
                    classification="observed",
                    confidence=1.0,
                    provenance_source="asset_inventory",
                    evidence_ref=f"asset:{asset.id}",
                    metadata={"field": "ip_address"},
                    observed_at=asset.created_at,
                )

            if asset.business_owner and asset.business_owner.strip():
                owner_label = asset.business_owner.strip()
                owner_slug = hashlib.sha256(owner_label.lower().encode("utf-8")).hexdigest()[:16]
                id_nid = ensure_node(
                    f"identity:{owner_slug}",
                    entity_type="identity",
                    display_name=owner_label,
                    source_table="assets",
                    source_id=str(asset.id),
                    attributes={"identity_role": "business_owner"},
                    provenance={"source": "asset_inventory", "asset_id": str(asset.id)},
                )
                ensure_edge(
                    id_nid,
                    a_nid,
                    relationship_type="ASSOCIATED_WITH",
                    classification="observed",
                    confidence=1.0,
                    provenance_source="asset_inventory",
                    evidence_ref=f"asset:{asset.id}",
                    metadata={"relation": "business_owner"},
                    observed_at=asset.created_at,
                )

        # 4. Repository ingestion artifacts
        repo_artifacts = db.scalars(
            select(IngestionArtifact).where(
                IngestionArtifact.workspace_id == workspace_id,
                IngestionArtifact.source_type == "repository",
                IngestionArtifact.validation_status == "validated",
            )
        ).all()
        repo_node_by_artifact: dict[uuid.UUID, uuid.UUID] = {}
        for art in repo_artifacts:
            repo_url = (art.repository_url or "").strip()
            if not repo_url:
                continue
            r_hash = hashlib.sha256(repo_url.lower().encode("utf-8")).hexdigest()[:20]
            r_nid = ensure_node(
                f"repo:{r_hash}",
                entity_type="repository",
                display_name=repo_url.removeprefix("https://").removesuffix(".git"),
                source_table="ingestion_artifacts",
                source_id=str(art.id),
                attributes={"repository_url": repo_url, "git_ref": art.git_ref},
                provenance={"artifact_id": str(art.id)},
            )
            repo_node_by_artifact[art.id] = r_nid
            if art.asset_id and art.asset_id in asset_node_by_id:
                ensure_edge(
                    asset_node_by_id[art.asset_id],
                    r_nid,
                    relationship_type="ASSOCIATED_WITH",
                    classification="observed",
                    confidence=1.0,
                    provenance_source="ingestion_artifact",
                    evidence_ref=f"artifact:{art.id}",
                    observed_at=art.created_at,
                )
            else:
                ensure_edge(
                    ws_node_id,
                    r_nid,
                    relationship_type="CONTAINS",
                    classification="observed",
                    confidence=1.0,
                    provenance_source="ingestion_artifact",
                    evidence_ref=f"artifact:{art.id}",
                    observed_at=art.created_at,
                )
            if art.uploaded_by and art.uploaded_by in user_node_by_id:
                ensure_edge(
                    user_node_by_id[art.uploaded_by],
                    r_nid,
                    relationship_type="ASSOCIATED_WITH",
                    classification="observed",
                    confidence=1.0,
                    provenance_source="ingestion_artifact",
                    evidence_ref=f"artifact:{art.id}",
                    metadata={"role": "uploader"},
                    observed_at=art.created_at,
                )

        # 5. Software packages (SBOM & scanner-extracted AssetPackages)
        pkgs = db.scalars(
            select(AssetPackage).where(AssetPackage.workspace_id == workspace_id)
        ).all()
        pkg_node_by_key: dict[str, uuid.UUID] = {}
        pkg_nodes_by_name_ver: dict[tuple[str, str], list[tuple[uuid.UUID, uuid.UUID | None]]] = {}
        pkg_node_by_name_lower: dict[str, list[uuid.UUID]] = {}
        for pkg in pkgs:
            pkey = _package_key(pkg.name, pkg.version, pkg.ecosystem)
            p_nid = pkg_node_by_key.get(pkey)
            if p_nid is None:
                label = f"{pkg.name}@{pkg.version}" if pkg.version else pkg.name
                p_nid = ensure_node(
                    pkey,
                    entity_type="software_package",
                    display_name=label,
                    source_table="asset_packages",
                    source_id=str(pkg.id),
                    attributes={
                        "name": pkg.name,
                        "version": pkg.version,
                        "ecosystem": pkg.ecosystem,
                        "purl": pkg.purl,
                        "license": pkg.license,
                    },
                    provenance={
                        "source_format": pkg.source_format,
                        "scan_job_id": str(pkg.scan_job_id),
                    },
                )
                pkg_node_by_key[pkey] = p_nid
                pkg_node_by_name_lower.setdefault(pkg.name.strip().lower(), []).append(p_nid)
            nv_key = (pkg.name.strip().lower(), (pkg.version or "").strip().lower())
            pkg_nodes_by_name_ver.setdefault(nv_key, []).append((p_nid, pkg.asset_id))

            if pkg.asset_id and pkg.asset_id in asset_node_by_id:
                ensure_edge(
                    asset_node_by_id[pkg.asset_id],
                    p_nid,
                    relationship_type="RUNS_PACKAGE",
                    classification="observed",
                    confidence=1.0,
                    provenance_source=f"package:{pkg.source_format}",
                    evidence_ref=f"scan_job:{pkg.scan_job_id}",
                    observed_at=pkg.created_at,
                )
            elif pkg.artifact_id and pkg.artifact_id in repo_node_by_artifact:
                ensure_edge(
                    repo_node_by_artifact[pkg.artifact_id],
                    p_nid,
                    relationship_type="CONTAINS",
                    classification="observed",
                    confidence=1.0,
                    provenance_source=f"package:{pkg.source_format}",
                    evidence_ref=f"artifact:{pkg.artifact_id}",
                    observed_at=pkg.created_at,
                )

        # 6. Canonical vulnerabilities + package/asset/assignee edges
        vulns = db.scalars(
            select(VulnerabilityFinding).where(VulnerabilityFinding.workspace_id == workspace_id)
        ).all()
        vuln_node_by_id: dict[uuid.UUID, uuid.UUID] = {}
        for vuln in vulns:
            v_nid = ensure_node(
                f"vuln:{vuln.id}",
                entity_type="vulnerability",
                display_name=vuln.primary_cve_id or vuln.title[:120],
                source_table="vulnerability_findings",
                source_id=str(vuln.id),
                attributes={
                    "title": vuln.title,
                    "primary_cve_id": vuln.primary_cve_id,
                    "priority_level": vuln.priority_level,
                    "priority_score": vuln.priority_score,
                    "cvss_score": vuln.cvss_score,
                    "epss_probability": vuln.epss_probability,
                    "is_kev": vuln.is_kev,
                    "triage_status": vuln.triage_status,
                    "package_name": vuln.package_name,
                    "package_version": vuln.package_version,
                },
                provenance={
                    "primary_scanner": vuln.primary_scanner,
                    "fingerprint": vuln.fingerprint,
                },
            )
            vuln_node_by_id[vuln.id] = v_nid

            if vuln.asset_id and vuln.asset_id in asset_node_by_id:
                ensure_edge(
                    asset_node_by_id[vuln.asset_id],
                    v_nid,
                    relationship_type="HAS_VULNERABILITY",
                    classification="observed",
                    confidence=1.0,
                    provenance_source="canonical_vuln",
                    evidence_ref=f"vuln:{vuln.id}",
                    metadata={"priority_level": vuln.priority_level},
                    observed_at=vuln.last_seen_at,
                )

            if vuln.package_name:
                nv_key = (
                    vuln.package_name.strip().lower(),
                    (vuln.package_version or "").strip().lower(),
                )
                exact_pkey = _package_key(vuln.package_name, vuln.package_version, None)
                matched_p_nids: list[tuple[uuid.UUID, str, float]] = []
                for p_nid, pkg_asset_id in pkg_nodes_by_name_ver.get(nv_key, []):
                    if vuln.asset_id and pkg_asset_id == vuln.asset_id:
                        matched_p_nids.append((p_nid, "observed", 1.0))
                    else:
                        matched_p_nids.append((p_nid, "inferred", 0.9))
                if not matched_p_nids:
                    for p_nid in pkg_node_by_name_lower.get(vuln.package_name.strip().lower(), []):
                        matched_p_nids.append((p_nid, "inferred", 0.8))
                if not matched_p_nids:
                    # Package node directly substantiated by vulnerability record
                    p_nid = ensure_node(
                        exact_pkey,
                        entity_type="software_package",
                        display_name=(
                            f"{vuln.package_name}@{vuln.package_version}"
                            if vuln.package_version
                            else vuln.package_name
                        ),
                        source_table="vulnerability_findings",
                        source_id=str(vuln.id),
                        attributes={
                            "name": vuln.package_name,
                            "version": vuln.package_version,
                        },
                        provenance={"source": "scanner_finding"},
                    )
                    pkg_node_by_key[exact_pkey] = p_nid
                    matched_p_nids.append((p_nid, "observed", 1.0))
                    if vuln.asset_id and vuln.asset_id in asset_node_by_id:
                        ensure_edge(
                            asset_node_by_id[vuln.asset_id],
                            p_nid,
                            relationship_type="RUNS_PACKAGE",
                            classification="inferred",
                            confidence=0.85,
                            provenance_source="vuln_package_metadata",
                            evidence_ref=f"vuln:{vuln.id}",
                            observed_at=vuln.last_seen_at,
                        )

                for p_nid, cls, conf in matched_p_nids:
                    ensure_edge(
                        p_nid,
                        v_nid,
                        relationship_type="AFFECTED_BY",
                        classification=cls,
                        confidence=conf,
                        provenance_source="vuln_intel_mapping",
                        evidence_ref=f"vuln:{vuln.id}",
                        observed_at=vuln.last_seen_at,
                    )

            if vuln.assigned_to_user_id and vuln.assigned_to_user_id in user_node_by_id:
                ensure_edge(
                    user_node_by_id[vuln.assigned_to_user_id],
                    v_nid,
                    relationship_type="ASSOCIATED_WITH",
                    classification="observed",
                    confidence=1.0,
                    provenance_source="vuln_triage_assignment",
                    evidence_ref=f"vuln:{vuln.id}",
                    observed_at=vuln.updated_at,
                )

        # 7. Raw Phase 3 findings & observation evidence links
        obs_rows = db.execute(
            select(VulnerabilityObservation, SecurityFinding)
            .join(
                SecurityFinding,
                VulnerabilityObservation.security_finding_id == SecurityFinding.id,
            )
            .where(VulnerabilityObservation.workspace_id == workspace_id)
        ).all()
        for obs, sf in obs_rows:
            f_nid = ensure_node(
                f"finding:{sf.id}",
                entity_type="finding",
                display_name=f"{sf.source_scanner}: {sf.rule_id or sf.title[:80]}",
                source_table="security_findings",
                source_id=str(sf.id),
                attributes={
                    "source_scanner": sf.source_scanner,
                    "severity": sf.severity,
                    "rule_id": sf.rule_id,
                    "file_path": sf.file_path,
                    "line_start": sf.line_start,
                },
                provenance={"scan_job_id": str(sf.scan_job_id), "fingerprint": sf.fingerprint},
            )
            if obs.vulnerability_id in vuln_node_by_id:
                ensure_edge(
                    vuln_node_by_id[obs.vulnerability_id],
                    f_nid,
                    relationship_type="ASSOCIATED_WITH",
                    classification="observed",
                    confidence=1.0,
                    provenance_source="vulnerability_observation",
                    evidence_ref=f"observation:{obs.id}",
                    observed_at=obs.observed_at,
                )
            if sf.asset_id and sf.asset_id in asset_node_by_id:
                ensure_edge(
                    f_nid,
                    asset_node_by_id[sf.asset_id],
                    relationship_type="OBSERVED_ON",
                    classification="observed",
                    confidence=1.0,
                    provenance_source=f"scanner:{sf.source_scanner}",
                    evidence_ref=f"scan_job:{sf.scan_job_id}",
                    observed_at=sf.detected_at,
                )
            elif sf.artifact_id and sf.artifact_id in repo_node_by_artifact:
                ensure_edge(
                    f_nid,
                    repo_node_by_artifact[sf.artifact_id],
                    relationship_type="OBSERVED_ON",
                    classification="observed",
                    confidence=1.0,
                    provenance_source=f"scanner:{sf.source_scanner}",
                    evidence_ref=f"artifact:{sf.artifact_id}",
                    observed_at=sf.detected_at,
                )

        # 7b. Evidence-backed high-confidence ML threat detections linked to workspace assets
        detections = db.scalars(
            select(ThreatDetection).where(
                ThreatDetection.workspace_id == workspace_id,
                ThreatDetection.triage_status != "false_positive",
                ThreatDetection.asset_id.is_not(None),
                ThreatDetection.confidence >= 0.7,
                ThreatDetection.aegis_risk_score >= 50.0,
            )
        ).all()
        for det in detections:
            if det.asset_id not in asset_node_by_id:
                continue
            d_nid = ensure_node(
                node_key=f"detection:{det.id}",
                entity_type="detection",
                display_name=det.title[:160],
                source_table="threat_detections",
                source_id=str(det.id),
                attributes={
                    "severity": det.severity,
                    "signal_kind": det.signal_kind,
                    "anomaly_score": det.anomaly_score,
                    "calibrated_probability": det.calibrated_probability,
                    "aegis_risk_score": det.aegis_risk_score,
                    "is_synthetic_demo": det.is_synthetic_demo,
                },
                provenance={
                    "detection_source": det.detection_source,
                    "fingerprint": det.fingerprint,
                },
            )
            ensure_edge(
                d_nid,
                asset_node_by_id[det.asset_id],
                relationship_type="TRIGGERED",
                classification="inferred",
                confidence=round(float(det.confidence), 3),
                provenance_source=f"ml:{det.detection_source}",
                evidence_ref=f"threat_detection:{det.id}",
                observed_at=det.last_detected_at,
            )

        # 8. Reconcile deactivated/removed records cleanly (mark stale nodes/edges inactive)
        active_node_ids = set(node_ids_by_key.values())
        stale_nodes = db.scalars(
            select(GraphNode).where(
                GraphNode.workspace_id == workspace_id,
                GraphNode.is_active.is_(True),
            )
        ).all()
        deactivated_nodes = 0
        for node in stale_nodes:
            if node.id not in active_node_ids:
                node.is_active = False
                node.updated_at = now
                deactivated_nodes += 1

        stale_edges = db.scalars(
            select(GraphEdge).where(
                GraphEdge.workspace_id == workspace_id,
                GraphEdge.is_active.is_(True),
            )
        ).all()
        deactivated_edges = 0
        for edge in stale_edges:
            if (
                edge.id not in active_edge_ids
                or edge.source_node_id not in active_node_ids
                or edge.target_node_id not in active_node_ids
            ):
                edge.is_active = False
                edge.updated_at = now
                deactivated_edges += 1

        done_at = datetime.now(UTC)
        sync_run.status = "completed"
        sync_run.nodes_upserted = len(active_node_ids)
        sync_run.edges_upserted = len(active_edge_ids)
        sync_run.nodes_deactivated = deactivated_nodes
        sync_run.edges_deactivated = deactivated_edges
        sync_run.completed_at = done_at
        sync_run.duration_ms = round((time.perf_counter() - started_perf) * 1000)
        db.commit()
        db.refresh(sync_run)
        return sync_run
    except Exception as exc:  # noqa: BLE001
        if raise_on_error:
            raise
        db.rollback()
        failed_at = datetime.now(UTC)
        sync_run.status = "failed"
        sync_run.error_message = str(exc)[:1000]
        sync_run.completed_at = failed_at
        sync_run.duration_ms = round((time.perf_counter() - started_perf) * 1000)
        db.add(sync_run)
        db.commit()
        db.refresh(sync_run)
        return sync_run
