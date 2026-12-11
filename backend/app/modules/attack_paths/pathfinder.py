"""Entry-point identification and bounded NetworkX attack-path discovery."""

import hashlib
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import networkx as nx
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.modules.assets.models import Asset
from app.modules.attack_paths.models import CrownJewelDesignation, EntryPointClassification
from app.modules.attack_paths.scoring import (
    CandidateTransition,
    compute_transition_cost,
    score_candidate_path,
)
from app.modules.graph.models import GraphEdge, GraphNode
from app.modules.vuln_intel.models import VulnerabilityFinding

EXPOSURE_TAGS = frozenset(
    {
        "internet-facing",
        "internet_facing",
        "internet",
        "public",
        "external",
        "dmz",
        "ingress",
        "edge",
        "public-ingress",
    }
)

SENSITIVE_TAGS = frozenset(
    {
        "crown-jewel",
        "crown_jewel",
        "pii",
        "pci",
        "phi",
        "secrets",
        "secret",
        "critical-db",
        "sensitive",
    }
)

REVERSE_PIVOT_SOURCE_TYPES = frozenset(
    {
        "network_address",
        "identity",
        "user",
        "repository",
        "software_package",
        "vulnerability",
        "finding",
    }
)


@dataclass(slots=True)
class DiscoveredCandidatePath:
    """In-memory candidate attack path before PostgreSQL persistence."""

    path_signature: str
    title: str
    entry_node: GraphNode
    target_node: GraphNode
    transitions: list[CandidateTransition]
    scoring: dict[str, Any]


def detect_workspace_entry_points(
    db: Session,
    *,
    workspace_id: uuid.UUID,
) -> list[EntryPointClassification]:
    """Identify entry points deterministically from explicit tags & vulnerability signals.

    IMPORTANT: Never infers internet exposure from an IP address alone.
    """
    nodes = list(
        db.scalars(
            select(GraphNode).where(
                GraphNode.workspace_id == workspace_id,
                GraphNode.is_active.is_(True),
            )
        ).all()
    )
    node_by_source: dict[tuple[str, str], GraphNode] = {
        (n.source_table, n.source_id): n for n in nodes
    }
    node_by_key: dict[str, GraphNode] = {n.node_key: n for n in nodes}

    assets = list(
        db.scalars(
            select(Asset).where(
                Asset.workspace_id == workspace_id,
                Asset.is_archived.is_(False),
            )
        ).all()
    )
    vulns = list(
        db.scalars(
            select(VulnerabilityFinding).where(
                VulnerabilityFinding.workspace_id == workspace_id,
                VulnerabilityFinding.triage_status.notin_(["resolved", "false_positive"]),
            )
        ).all()
    )
    vulns_by_asset: dict[uuid.UUID, list[VulnerabilityFinding]] = {}
    for v in vulns:
        if v.asset_id:
            vulns_by_asset.setdefault(v.asset_id, []).append(v)

    existing_manual_keys = set(
        db.scalars(
            select(EntryPointClassification.node_key).where(
                EntryPointClassification.workspace_id == workspace_id,
                EntryPointClassification.classification_source == "manual",
            )
        ).all()
    )

    detected_keys: set[str] = set()
    now = datetime.now(UTC)

    for asset in assets:
        node_key = f"asset:{asset.id}"
        if node_key in existing_manual_keys:
            detected_keys.add(node_key)
            continue

        tags = {str(t).strip().lower() for t in (asset.tags or [])}
        asset_vulns = vulns_by_asset.get(asset.id, [])
        kev_vulns = [v for v in asset_vulns if v.is_kev]
        high_prio_vulns = [
            v
            for v in asset_vulns
            if v.priority_level in ("critical", "high") or (v.priority_score or 0.0) >= 55.0
        ]

        exposure_type: str | None = None
        confidence = 0.0
        reasons: list[str] = []
        evidence: dict[str, Any] = {
            "asset_id": str(asset.id),
            "matched_tags": sorted(tags & EXPOSURE_TAGS),
            "kev_cves": [v.primary_cve_id or v.title for v in kev_vulns[:10]],
            "high_priority_vuln_count": len(high_prio_vulns),
            "ip_address_note": (
                "IP address alone does not trigger exposure classification."
                if asset.ip_address
                else None
            ),
        }

        matched_exposure_tags = sorted(tags & EXPOSURE_TAGS)
        if matched_exposure_tags:
            exposure_type = "internet_facing"
            confidence = 0.92
            reasons.append(
                f"Explicit exposure tag(s) detected: {', '.join(matched_exposure_tags)}."
            )
        elif kev_vulns:
            exposure_type = "kev_vulnerability"
            confidence = 0.90
            reasons.append(
                f"Asset hosts {len(kev_vulns)} active CISA KEV vulnerability/vulnerabilities."
            )
        elif "exposed-service" in tags or "public-port" in tags:
            exposure_type = "exposed_service"
            confidence = 0.85
            reasons.append("Asset explicitly tagged as running an exposed service.")
        elif high_prio_vulns:
            exposure_type = "high_priority_vuln"
            confidence = 0.78
            reasons.append(
                f"Asset has {len(high_prio_vulns)} high/critical priority vulnerability finding(s)."
            )
        elif asset.asset_type == "application" and asset_vulns:
            exposure_type = "vulnerable_app"
            confidence = 0.70
            reasons.append(
                f"Application asset has {len(asset_vulns)} open vulnerability finding(s)."
            )

        if exposure_type is None:
            continue

        detected_keys.add(node_key)
        g_node = node_by_key.get(node_key) or node_by_source.get(("assets", str(asset.id)))
        stmt = pg_insert(EntryPointClassification).values(
            id=uuid.uuid4(),
            workspace_id=workspace_id,
            graph_node_id=g_node.id if g_node else None,
            asset_id=asset.id,
            node_key=node_key,
            display_name=asset.name,
            classification_source="auto_rule",
            is_entry_point=True,
            exposure_type=exposure_type,
            reason=" ".join(reasons),
            evidence_json={k: v for k, v in evidence.items() if v is not None},
            confidence=confidence,
            classified_by=None,
            created_at=now,
            updated_at=now,
        )
        stmt = stmt.on_conflict_do_update(
            constraint="uq_entry_points_ws_node_key",
            set_={
                "graph_node_id": stmt.excluded.graph_node_id,
                "asset_id": stmt.excluded.asset_id,
                "display_name": stmt.excluded.display_name,
                "is_entry_point": True,
                "exposure_type": stmt.excluded.exposure_type,
                "reason": stmt.excluded.reason,
                "evidence_json": stmt.excluded.evidence_json,
                "confidence": stmt.excluded.confidence,
                "updated_at": now,
            },
        )
        db.execute(stmt)

    # Clear stale auto_rule entry points whose qualifying condition disappeared
    stale_auto = db.scalars(
        select(EntryPointClassification).where(
            EntryPointClassification.workspace_id == workspace_id,
            EntryPointClassification.classification_source == "auto_rule",
            EntryPointClassification.is_entry_point.is_(True),
        )
    ).all()
    for row in stale_auto:
        if row.node_key not in detected_keys:
            row.is_entry_point = False
            row.updated_at = now

    db.flush()
    return list(
        db.scalars(
            select(EntryPointClassification)
            .where(EntryPointClassification.workspace_id == workspace_id)
            .order_by(
                EntryPointClassification.is_entry_point.desc(),
                EntryPointClassification.confidence.desc(),
                EntryPointClassification.display_name.asc(),
            )
        ).all()
    )


def sync_crown_jewel_node_links(
    db: Session,
    *,
    workspace_id: uuid.UUID,
) -> list[CrownJewelDesignation]:
    """Keep CrownJewelDesignation graph_node_id links synced without auto-marking prod assets.

    NOTE: Does NOT classify all production assets as crown jewels. Only refreshes links for
    explicitly designated targets and explicitly sensitive/crown-jewel-tagged databases/resources.
    """
    nodes = list(
        db.scalars(
            select(GraphNode).where(
                GraphNode.workspace_id == workspace_id,
                GraphNode.is_active.is_(True),
            )
        ).all()
    )
    node_by_key = {n.node_key: n for n in nodes}

    existing_rows = list(
        db.scalars(
            select(CrownJewelDesignation).where(
                CrownJewelDesignation.workspace_id == workspace_id
            )
        ).all()
    )
    existing_keys = {row.node_key for row in existing_rows}
    for row in existing_rows:
        if row.node_key in node_by_key:
            row.graph_node_id = node_by_key[row.node_key].id

    # Conservative policy helper ONLY for explicitly tagged crown-jewel / sensitive databases
    assets = list(
        db.scalars(
            select(Asset).where(
                Asset.workspace_id == workspace_id,
                Asset.is_archived.is_(False),
            )
        ).all()
    )
    now = datetime.now(UTC)
    for asset in assets:
        node_key = f"asset:{asset.id}"
        if node_key in existing_keys:
            continue
        tags = {str(t).strip().lower() for t in (asset.tags or [])}
        matched_tags = sorted(tags & SENSITIVE_TAGS)
        if not matched_tags:
            continue

        g_node = node_by_key.get(node_key)
        tier = "tier_1" if asset.criticality == "critical" else "tier_2"
        db.add(
            CrownJewelDesignation(
                workspace_id=workspace_id,
                graph_node_id=g_node.id if g_node else None,
                asset_id=asset.id,
                node_key=node_key,
                display_name=asset.name,
                designation_source="auto_rule",
                is_crown_jewel=True,
                sensitivity_tier=tier,
                business_impact_note=(
                    f"Matched explicit sensitivity tag(s): {', '.join(matched_tags)}."
                ),
                evidence_json={"matched_tags": matched_tags, "asset_id": str(asset.id)},
                created_at=now,
                updated_at=now,
            )
        )

    db.flush()
    return list(
        db.scalars(
            select(CrownJewelDesignation)
            .where(CrownJewelDesignation.workspace_id == workspace_id)
            .order_by(
                CrownJewelDesignation.is_crown_jewel.desc(),
                CrownJewelDesignation.sensitivity_tier.asc(),
                CrownJewelDesignation.display_name.asc(),
            )
        ).all()
    )


def _classify_transition_type(
    rel_type: str,
    src_type: str,
    tgt_type: str,
    reverse_pivot: bool,
) -> str:
    if tgt_type == "vulnerability" or src_type == "vulnerability":
        return "vulnerability_exploitation"
    if rel_type in ("RUNS_PACKAGE", "DEPENDS_ON", "CONTAINS"):
        return "package_dependency"
    if rel_type == "CONNECTS_TO" or src_type == "network_address" or tgt_type == "network_address":
        return "network_reachability"
    if rel_type in ("HAS_PERMISSION", "AUTHENTICATES_TO", "ACCESSES"):
        return "privilege_association"
    if reverse_pivot:
        return "shared_host_pivot"
    return "structural_containment"


def _add_best_transition(
    graph: nx.DiGraph,
    t: CandidateTransition,
) -> None:
    if t.source_node_id == t.target_node_id:
        return
    if graph.has_edge(t.source_node_id, t.target_node_id):
        existing: CandidateTransition = graph[t.source_node_id][t.target_node_id]["transition"]
        # Prefer observed over inferred, then lower traversal cost
        if (existing.observed_status == "observed" and t.observed_status == "inferred") or (
            existing.observed_status == t.observed_status and existing.step_weight <= t.step_weight
        ):
            return
    graph.add_edge(t.source_node_id, t.target_node_id, step_weight=t.step_weight, transition=t)


def discover_candidate_attack_paths(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    entry_points: list[EntryPointClassification],
    crown_jewels: list[CrownJewelDesignation],
    max_hops: int = 5,
    max_paths_per_pair: int = 5,
    include_inferred: bool = True,
    max_total_paths: int = 120,
) -> tuple[list[DiscoveredCandidatePath], dict[str, GraphNode]]:
    """Build bounded attack transition DiGraph and discover candidate paths to crown jewels."""
    nodes = list(
        db.scalars(
            select(GraphNode).where(
                GraphNode.workspace_id == workspace_id,
                GraphNode.is_active.is_(True),
            )
        ).all()
    )
    node_by_id: dict[str, GraphNode] = {str(n.id): n for n in nodes}
    node_by_key: dict[str, GraphNode] = {n.node_key: n for n in nodes}

    edges = list(
        db.scalars(
            select(GraphEdge).where(
                GraphEdge.workspace_id == workspace_id,
                GraphEdge.is_active.is_(True),
            )
        ).all()
    )

    vulns = list(
        db.scalars(
            select(VulnerabilityFinding).where(VulnerabilityFinding.workspace_id == workspace_id)
        ).all()
    )
    vulns_by_id: dict[str, VulnerabilityFinding] = {str(v.id): v for v in vulns}

    assets = list(
        db.scalars(
            select(Asset).where(Asset.workspace_id == workspace_id, Asset.is_archived.is_(False))
        ).all()
    )
    asset_crit_by_id: dict[str, str] = {str(a.id): a.criticality for a in assets}

    # Pre-index vulnerability context per asset/vuln node for transition enrichment
    transition_graph = nx.DiGraph()
    for n in nodes:
        if n.entity_type == "workspace":
            # Never allow workspace root node to become an artificial lateral shortcut
            continue
        transition_graph.add_node(str(n.id), entity_type=n.entity_type, display_name=n.display_name)

    for edge in edges:
        src = node_by_id.get(str(edge.source_node_id))
        tgt = node_by_id.get(str(edge.target_node_id))
        if not src or not tgt:
            continue
        if src.entity_type == "workspace" or tgt.entity_type == "workspace":
            continue
        if edge.classification == "inferred" and not include_inferred:
            continue

        # Resolve vulnerability enrichment if either endpoint is a canonical vulnerability
        v_obj: VulnerabilityFinding | None = None
        if tgt.entity_type == "vulnerability":
            v_obj = vulns_by_id.get(tgt.source_id)
        elif src.entity_type == "vulnerability":
            v_obj = vulns_by_id.get(src.source_id)

        conf = float(edge.confidence) if edge.confidence is not None else 0.85
        is_kev = bool(v_obj.is_kev) if v_obj else False
        cvss = v_obj.cvss_score if v_obj else None
        epss = v_obj.epss_probability if v_obj else None
        sev = v_obj.priority_level if v_obj else None
        cve_id = v_obj.primary_cve_id if v_obj else None
        mitre_ids = list(v_obj.mitre_technique_ids or []) if v_obj else []

        ev_refs = [{"source": edge.provenance_source, "ref": edge.evidence_ref}]
        if v_obj and v_obj.primary_cve_id:
            ev_refs.append({"source": "canonical_vuln", "ref": v_obj.primary_cve_id})

        preconditions: list[str] = []
        limitations: list[str] = []
        if v_obj:
            preconditions.append(
                f"Reachability and vulnerable condition for {v_obj.primary_cve_id or v_obj.title}."
            )
            if v_obj.triage_status in ("resolved", "false_positive"):
                limitations.append(
                    f"Vulnerability is currently triaged as '{v_obj.triage_status}'."
                )
        if edge.classification == "inferred":
            limitations.append(
                f"Relationship {edge.relationship_type} is inferred from {edge.provenance_source}."
            )

        cost = compute_transition_cost(
            observed_status=edge.classification,
            confidence=conf,
            is_kev=is_kev,
            cvss_score=cvss,
            epss_probability=epss,
            severity=sev,
            reverse_pivot=False,
        )
        t_type = _classify_transition_type(
            edge.relationship_type,
            src.entity_type,
            tgt.entity_type,
            reverse_pivot=False,
        )
        explanation = (
            f"{src.display_name} ({src.entity_type}) connects to {tgt.display_name} "
            f"({tgt.entity_type}) via {edge.relationship_type} ({edge.classification})."
        )
        _add_best_transition(
            transition_graph,
            CandidateTransition(
                source_node_id=str(src.id),
                target_node_id=str(tgt.id),
                source_display_name=src.display_name,
                source_entity_type=src.entity_type,
                target_display_name=tgt.display_name,
                target_entity_type=tgt.entity_type,
                graph_edge_id=str(edge.id),
                relationship_type=edge.relationship_type,
                transition_type=t_type,
                observed_status=edge.classification,
                confidence=round(conf, 3),
                step_weight=cost,
                vulnerability_id=str(v_obj.id) if v_obj else None,
                cve_id=cve_id,
                is_kev=is_kev,
                cvss_score=cvss,
                epss_probability=epss,
                vuln_severity=sev,
                mitre_technique_ids=mitre_ids,
                evidence_refs=ev_refs,
                preconditions=preconditions,
                limitations=limitations,
                explanation=explanation,
            ),
        )

        # Controlled reverse-pivot edge through factual shared infrastructure or findings
        pivot_sources = ("asset", "sensitive_resource", "repository", "finding", "vulnerability")
        if (
            include_inferred
            and src.entity_type in pivot_sources
            and tgt.entity_type in REVERSE_PIVOT_SOURCE_TYPES
        ):
            rev_conf = round(conf * 0.72, 3)
            rev_cost = compute_transition_cost(
                observed_status="inferred",
                confidence=rev_conf,
                is_kev=is_kev,
                cvss_score=cvss,
                epss_probability=epss,
                severity=sev,
                reverse_pivot=True,
            )
            rev_type = _classify_transition_type(
                edge.relationship_type,
                tgt.entity_type,
                src.entity_type,
                reverse_pivot=True,
            )
            rev_preconditions = [
                f"Shared dependency/exposure between {tgt.display_name} and {src.display_name}."
            ]
            rev_limitations = [
                f"Inferred pivot across {edge.relationship_type} "
                f"({tgt.entity_type} -> {src.entity_type}); "
                "network segmentation, firewalls, or IAM controls may block lateral movement."
            ]
            _add_best_transition(
                transition_graph,
                CandidateTransition(
                    source_node_id=str(tgt.id),
                    target_node_id=str(src.id),
                    source_display_name=tgt.display_name,
                    source_entity_type=tgt.entity_type,
                    target_display_name=src.display_name,
                    target_entity_type=src.entity_type,
                    graph_edge_id=str(edge.id),
                    relationship_type=edge.relationship_type,
                    transition_type=rev_type,
                    observed_status="inferred",
                    confidence=rev_conf,
                    step_weight=rev_cost,
                    vulnerability_id=str(v_obj.id) if v_obj else None,
                    cve_id=cve_id,
                    is_kev=is_kev,
                    cvss_score=cvss,
                    epss_probability=epss,
                    vuln_severity=sev,
                    mitre_technique_ids=mitre_ids,
                    evidence_refs=ev_refs,
                    preconditions=rev_preconditions,
                    limitations=rev_limitations,
                    explanation=(
                        f"Inferred shared-entity pivot from {tgt.display_name} "
                        f"({tgt.entity_type}) to {src.display_name} ({src.entity_type}) "
                        f"backed by {edge.relationship_type}."
                    ),
                ),
            )

    active_entries = [ep for ep in entry_points if ep.is_entry_point]
    active_jewels = [cj for cj in crown_jewels if cj.is_crown_jewel]

    discovered: dict[str, DiscoveredCandidatePath] = {}
    bounded_hops = max(1, min(6, max_hops))
    bounded_per_pair = max(1, min(10, max_paths_per_pair))

    for ep in active_entries:
        ep_node = node_by_key.get(ep.node_key)
        if not ep_node or str(ep_node.id) not in transition_graph:
            continue

        for cj in active_jewels:
            cj_node = node_by_key.get(cj.node_key)
            if not cj_node or str(cj_node.id) not in transition_graph:
                continue
            if ep_node.id == cj_node.id:
                continue

            pair_collected = 0
            try:
                path_iter = nx.shortest_simple_paths(
                    transition_graph,
                    source=str(ep_node.id),
                    target=str(cj_node.id),
                    weight="step_weight",
                )
            except (nx.NetworkXNoPath, nx.NodeNotFound):
                continue

            inspected = 0
            for raw_path in path_iter:
                inspected += 1
                if inspected > bounded_per_pair * 4:
                    break
                if len(raw_path) - 1 > bounded_hops:
                    continue

                transitions: list[CandidateTransition] = [
                    transition_graph[raw_path[idx]][raw_path[idx + 1]]["transition"]
                    for idx in range(len(raw_path) - 1)
                ]
                sig_parts = [
                    f"{node_by_id[nid].node_key}:{t.relationship_type}"
                    for nid, t in zip(raw_path, transitions, strict=False)
                ]
                sig_raw = "|".join([*sig_parts, cj_node.node_key])
                sig = hashlib.sha256(sig_raw.encode("utf-8")).hexdigest()[:48]
                if sig in discovered:
                    continue

                target_crit = asset_crit_by_id.get(cj_node.source_id)
                scoring_res = score_candidate_path(
                    entry_display_name=ep_node.display_name,
                    entry_exposure_type=ep.exposure_type,
                    entry_confidence=ep.confidence,
                    entry_reason=ep.reason,
                    entry_evidence=ep.evidence_json,
                    target_display_name=cj_node.display_name,
                    target_tier=cj.sensitivity_tier,
                    target_criticality=target_crit,
                    target_impact_note=cj.business_impact_note,
                    transitions=transitions,
                )
                hop_len = len(transitions)
                discovered[sig] = DiscoveredCandidatePath(
                    path_signature=sig,
                    title=f"{ep_node.display_name} -> {cj_node.display_name} ({hop_len} hops)",
                    entry_node=ep_node,
                    target_node=cj_node,
                    transitions=transitions,
                    scoring=scoring_res,
                )
                pair_collected += 1
                if pair_collected >= bounded_per_pair:
                    break

    ranked_paths = sorted(
        discovered.values(),
        key=lambda p: (
            -float(p.scoring["overall_risk_score"]),
            int(p.scoring["hop_count"]),
            p.title,
        ),
    )[:max_total_paths]

    return ranked_paths, node_by_id
