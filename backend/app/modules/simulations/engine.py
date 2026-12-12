"""Isolated in-memory security posture simulation engine.

CRITICAL INVARIANT:
Every simulation copies workspace nodes, edges, vulnerabilities, assets, entry points,
and crown jewels into plain in-memory dataclasses (`_Sim*`). It NEVER mutates ORM rows
or executes database UPDATE/DELETE statements against production security records.
"""

import copy
import hashlib
from dataclasses import dataclass, field
from typing import Any

import networkx as nx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.modules.assets.models import Asset
from app.modules.attack_paths.models import (
    CrownJewelDesignation,
    EntryPointClassification,
)
from app.modules.attack_paths.pathfinder import (
    EXPOSURE_TAGS,
    REVERSE_PIVOT_SOURCE_TYPES,
    _add_best_transition,
    _classify_transition_type,
)
from app.modules.attack_paths.scoring import (
    SCORE_DISCLAIMER,
    CandidateTransition,
    classify_risk_level,
    compute_transition_cost,
    score_candidate_path,
)
from app.modules.graph.models import GraphEdge, GraphNode
from app.modules.vuln_intel.models import VulnerabilityFinding

SIMULATION_DISCLAIMER = (
    "SIMULATED PROJECTION ONLY: Computed strictly against an isolated in-memory copy of the "
    "workspace attack graph. Production assets, vulnerabilities, permissions, and graph "
    "relationships were NOT modified."
)


@dataclass(slots=True)
class _SimNode:
    id: str
    node_key: str
    entity_type: str
    source_id: str
    display_name: str
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class _SimEdge:
    id: str
    source_node_id: str
    target_node_id: str
    relationship_type: str
    classification: str
    confidence: float
    provenance_source: str
    evidence_ref: str


@dataclass(slots=True)
class _SimVuln:
    id: str
    title: str
    primary_cve_id: str | None
    is_kev: bool
    cvss_score: float | None
    epss_probability: float | None
    priority_level: str
    triage_status: str
    asset_id: str | None


@dataclass(slots=True)
class _SimEntry:
    node_key: str
    display_name: str
    exposure_type: str
    confidence: float
    reason: str
    is_entry_point: bool
    evidence_json: dict[str, Any]


@dataclass(slots=True)
class _SimJewel:
    node_key: str
    display_name: str
    sensitivity_tier: str
    is_crown_jewel: bool
    business_impact_note: str


@dataclass(slots=True)
class WorkspaceGraphSnapshot:
    """Pure in-memory detached snapshot of workspace graph and security state."""

    nodes_by_id: dict[str, _SimNode]
    nodes_by_key: dict[str, _SimNode]
    edges: list[_SimEdge]
    vulns_by_id: dict[str, _SimVuln]
    asset_criticality: dict[str, str]
    asset_names: dict[str, str]
    entry_points: list[_SimEntry]
    crown_jewels: list[_SimJewel]


def load_detached_workspace_snapshot(db: Session, *, workspace_id: Any) -> WorkspaceGraphSnapshot:
    """Read live workspace records and detach them immediately into plain Python copies."""
    nodes_raw = list(
        db.scalars(
            select(GraphNode).where(
                GraphNode.workspace_id == workspace_id,
                GraphNode.is_active.is_(True),
            )
        ).all()
    )
    edges_raw = list(
        db.scalars(
            select(GraphEdge).where(
                GraphEdge.workspace_id == workspace_id,
                GraphEdge.is_active.is_(True),
            )
        ).all()
    )
    vulns_raw = list(
        db.scalars(
            select(VulnerabilityFinding).where(VulnerabilityFinding.workspace_id == workspace_id)
        ).all()
    )
    assets_raw = list(
        db.scalars(
            select(Asset).where(Asset.workspace_id == workspace_id, Asset.is_archived.is_(False))
        ).all()
    )
    entries_raw = list(
        db.scalars(
            select(EntryPointClassification).where(
                EntryPointClassification.workspace_id == workspace_id
            )
        ).all()
    )
    jewels_raw = list(
        db.scalars(
            select(CrownJewelDesignation).where(CrownJewelDesignation.workspace_id == workspace_id)
        ).all()
    )

    nodes_by_id = {
        str(n.id): _SimNode(
            id=str(n.id),
            node_key=n.node_key,
            entity_type=n.entity_type,
            source_id=n.source_id,
            display_name=n.display_name,
            attributes=dict(n.attributes_json or {}),
        )
        for n in nodes_raw
    }
    nodes_by_key = {n.node_key: n for n in nodes_by_id.values()}

    edges = [
        _SimEdge(
            id=str(e.id),
            source_node_id=str(e.source_node_id),
            target_node_id=str(e.target_node_id),
            relationship_type=e.relationship_type,
            classification=e.classification,
            confidence=float(e.confidence) if e.confidence is not None else 0.85,
            provenance_source=e.provenance_source,
            evidence_ref=e.evidence_ref,
        )
        for e in edges_raw
    ]

    vulns_by_id = {
        str(v.id): _SimVuln(
            id=str(v.id),
            title=v.title,
            primary_cve_id=v.primary_cve_id,
            is_kev=bool(v.is_kev),
            cvss_score=float(v.cvss_score) if v.cvss_score is not None else None,
            epss_probability=(
                float(v.epss_probability) if v.epss_probability is not None else None
            ),
            priority_level=v.priority_level,
            triage_status=v.triage_status,
            asset_id=str(v.asset_id) if v.asset_id else None,
        )
        for v in vulns_raw
    }

    asset_criticality = {str(a.id): a.criticality for a in assets_raw}
    asset_names = {str(a.id): a.name for a in assets_raw}

    entry_points = [
        _SimEntry(
            node_key=ep.node_key,
            display_name=ep.display_name,
            exposure_type=ep.exposure_type,
            confidence=float(ep.confidence),
            reason=ep.reason,
            is_entry_point=bool(ep.is_entry_point),
            evidence_json=dict(ep.evidence_json or {}),
        )
        for ep in entries_raw
    ]

    # Fallback entry detection if analysis wasn't explicitly run yet
    if not any(e.is_entry_point for e in entry_points):
        existing_keys = {e.node_key for e in entry_points}
        for a in assets_raw:
            nk = f"asset:{a.id}"
            if nk in existing_keys:
                continue
            tags = {str(t).strip().lower() for t in (a.tags or [])}
            if tags & EXPOSURE_TAGS:
                entry_points.append(
                    _SimEntry(
                        node_key=nk,
                        display_name=a.name,
                        exposure_type="internet_facing",
                        confidence=0.88,
                        reason="Exposure tag detected on isolated snapshot.",
                        is_entry_point=True,
                        evidence_json={"tags": sorted(tags & EXPOSURE_TAGS)},
                    )
                )

    crown_jewels = [
        _SimJewel(
            node_key=cj.node_key,
            display_name=cj.display_name,
            sensitivity_tier=cj.sensitivity_tier,
            is_crown_jewel=bool(cj.is_crown_jewel),
            business_impact_note=cj.business_impact_note,
        )
        for cj in jewels_raw
    ]

    return WorkspaceGraphSnapshot(
        nodes_by_id=nodes_by_id,
        nodes_by_key=nodes_by_key,
        edges=edges,
        vulns_by_id=vulns_by_id,
        asset_criticality=asset_criticality,
        asset_names=asset_names,
        entry_points=entry_points,
        crown_jewels=crown_jewels,
    )


def evaluate_snapshot_posture(
    snapshot: WorkspaceGraphSnapshot,
    *,
    max_hops: int = 5,
    include_inferred: bool = True,
    max_paths_per_pair: int = 5,
    max_total_paths: int = 120,
) -> dict[str, Any]:
    """Run deterministic path discovery, risk scoring, and chokepoint metrics in memory."""
    transition_graph = nx.DiGraph()
    for nid, node in snapshot.nodes_by_id.items():
        if node.entity_type == "workspace":
            continue
        transition_graph.add_node(nid, entity_type=node.entity_type, display_name=node.display_name)

    for edge in snapshot.edges:
        src = snapshot.nodes_by_id.get(edge.source_node_id)
        tgt = snapshot.nodes_by_id.get(edge.target_node_id)
        if not src or not tgt:
            continue
        if src.entity_type == "workspace" or tgt.entity_type == "workspace":
            continue
        if edge.classification == "inferred" and not include_inferred:
            continue

        v_obj: _SimVuln | None = None
        if tgt.entity_type == "vulnerability":
            v_obj = snapshot.vulns_by_id.get(tgt.source_id)
        elif src.entity_type == "vulnerability":
            v_obj = snapshot.vulns_by_id.get(src.source_id)

        conf = edge.confidence
        is_kev = v_obj.is_kev if v_obj else False
        cvss = v_obj.cvss_score if v_obj else None
        epss = v_obj.epss_probability if v_obj else None
        sev = v_obj.priority_level if v_obj else None
        cve_id = v_obj.primary_cve_id if v_obj else None

        ev_refs = [{"source": edge.provenance_source, "ref": edge.evidence_ref}]
        if v_obj and v_obj.primary_cve_id:
            ev_refs.append({"source": "canonical_vuln", "ref": v_obj.primary_cve_id})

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
            edge.relationship_type, src.entity_type, tgt.entity_type, reverse_pivot=False
        )
        _add_best_transition(
            transition_graph,
            CandidateTransition(
                source_node_id=src.id,
                target_node_id=tgt.id,
                source_display_name=src.display_name,
                source_entity_type=src.entity_type,
                target_display_name=tgt.display_name,
                target_entity_type=tgt.entity_type,
                graph_edge_id=edge.id,
                relationship_type=edge.relationship_type,
                transition_type=t_type,
                observed_status=edge.classification,
                confidence=round(conf, 3),
                step_weight=cost,
                vulnerability_id=v_obj.id if v_obj else None,
                cve_id=cve_id,
                is_kev=is_kev,
                cvss_score=cvss,
                epss_probability=epss,
                vuln_severity=sev,
                mitre_technique_ids=[],
                evidence_refs=ev_refs,
                preconditions=[],
                limitations=[],
                explanation=f"{src.display_name} -> {tgt.display_name} ({edge.relationship_type})",
            ),
        )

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
                edge.relationship_type, tgt.entity_type, src.entity_type, reverse_pivot=True
            )
            _add_best_transition(
                transition_graph,
                CandidateTransition(
                    source_node_id=tgt.id,
                    target_node_id=src.id,
                    source_display_name=tgt.display_name,
                    source_entity_type=tgt.entity_type,
                    target_display_name=src.display_name,
                    target_entity_type=src.entity_type,
                    graph_edge_id=edge.id,
                    relationship_type=edge.relationship_type,
                    transition_type=rev_type,
                    observed_status="inferred",
                    confidence=rev_conf,
                    step_weight=rev_cost,
                    vulnerability_id=v_obj.id if v_obj else None,
                    cve_id=cve_id,
                    is_kev=is_kev,
                    cvss_score=cvss,
                    epss_probability=epss,
                    vuln_severity=sev,
                    mitre_technique_ids=[],
                    evidence_refs=ev_refs,
                    preconditions=[],
                    limitations=[],
                    explanation=(
                        f"Pivot {tgt.display_name} -> {src.display_name} ({edge.relationship_type})"
                    ),
                ),
            )

    active_entries = [ep for ep in snapshot.entry_points if ep.is_entry_point]
    active_jewels = [cj for cj in snapshot.crown_jewels if cj.is_crown_jewel]

    discovered: dict[str, dict[str, Any]] = {}
    bounded_hops = max(1, min(6, max_hops))
    bounded_per_pair = max(1, min(10, max_paths_per_pair))

    for ep in active_entries:
        ep_node = snapshot.nodes_by_key.get(ep.node_key)
        if not ep_node or ep_node.id not in transition_graph:
            continue
        for cj in active_jewels:
            cj_node = snapshot.nodes_by_key.get(cj.node_key)
            if not cj_node or cj_node.id not in transition_graph or ep_node.id == cj_node.id:
                continue

            pair_collected = 0
            try:
                path_iter = nx.shortest_simple_paths(
                    transition_graph,
                    source=ep_node.id,
                    target=cj_node.id,
                    weight="step_weight",
                )
                inspected = 0
                for raw_path in path_iter:
                    inspected += 1
                    if inspected > bounded_per_pair * 4:
                        break
                    if len(raw_path) - 1 > bounded_hops:
                        continue

                    transitions = [
                        transition_graph[raw_path[idx]][raw_path[idx + 1]]["transition"]
                        for idx in range(len(raw_path) - 1)
                    ]
                    sig_parts = [
                        f"{snapshot.nodes_by_id[nid].node_key}:{t.relationship_type}"
                        for nid, t in zip(raw_path, transitions, strict=False)
                    ]
                    sig = hashlib.sha256(
                        "|".join([*sig_parts, cj_node.node_key]).encode("utf-8")
                    ).hexdigest()[:48]
                    if sig in discovered:
                        continue

                    target_crit = snapshot.asset_criticality.get(cj_node.source_id)
                    scoring = score_candidate_path(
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
                    discovered[sig] = {
                        "path_signature": sig,
                        "title": (
                            f"{ep_node.display_name} -> {cj_node.display_name} ({hop_len} hops)"
                        ),
                        "entry_node_id": ep_node.id,
                        "entry_display_name": ep_node.display_name,
                        "target_node_id": cj_node.id,
                        "target_display_name": cj_node.display_name,
                        "hop_count": hop_len,
                        "overall_risk_score": float(scoring["overall_risk_score"]),
                        "risk_level": str(scoring["risk_level"]),
                        "contains_inferred": bool(scoring["contains_inferred_edges"]),
                        "node_sequence": raw_path,
                        "node_labels": [snapshot.nodes_by_id[nid].display_name for nid in raw_path],
                        "cves": sorted({t.cve_id for t in transitions if t.cve_id}),
                    }
                    pair_collected += 1
                    if pair_collected >= bounded_per_pair:
                        break
            except (nx.NetworkXNoPath, nx.NodeNotFound):
                continue

    ranked = sorted(
        discovered.values(),
        key=lambda p: (-p["overall_risk_score"], p["hop_count"], p["title"]),
    )[:max_total_paths]

    # Chokepoint hit counts across modeled paths
    chokepoint_counts: dict[str, dict[str, Any]] = {}
    for p in ranked:
        for nid in set(p["node_sequence"]):
            node = snapshot.nodes_by_id.get(nid)
            if not node:
                continue
            item = chokepoint_counts.setdefault(
                nid,
                {
                    "node_id": nid,
                    "display_name": node.display_name,
                    "entity_type": node.entity_type,
                    "paths_through_count": 0,
                },
            )
            item["paths_through_count"] += 1

    chokepoints = sorted(
        (cp for cp in chokepoint_counts.values() if cp["paths_through_count"] >= 2),
        key=lambda cp: (-cp["paths_through_count"], cp["display_name"]),
    )[:15]

    severity_dist = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for p in ranked:
        lvl = p["risk_level"]
        if lvl in severity_dist:
            severity_dist[lvl] += 1

    max_score = round(max((p["overall_risk_score"] for p in ranked), default=0.0), 2)
    avg_score = round(
        (sum(p["overall_risk_score"] for p in ranked) / len(ranked)) if ranked else 0.0,
        2,
    )
    cumulative = round(sum(p["overall_risk_score"] for p in ranked), 2)
    exposed_jewels = sorted({p["target_display_name"] for p in ranked})

    return {
        "total_paths": len(ranked),
        "severity_distribution": severity_dist,
        "max_risk_score": max_score,
        "avg_risk_score": avg_score,
        "cumulative_risk_index": cumulative,
        "risk_classification": classify_risk_level(max_score) if ranked else "low",
        "active_entry_points": len(active_entries),
        "active_crown_jewels": len(active_jewels),
        "exposed_crown_jewels": exposed_jewels,
        "chokepoints": chokepoints,
        "paths": ranked,
        "node_count": len(snapshot.nodes_by_id),
        "edge_count": len(snapshot.edges),
    }


def apply_changes_to_snapshot(
    baseline: WorkspaceGraphSnapshot,
    *,
    scenario_type: str,
    changes: dict[str, Any],
) -> tuple[WorkspaceGraphSnapshot, list[str], list[str], list[str]]:
    """Apply scenario mutations to a deep copy of the baseline snapshot."""
    sim = copy.deepcopy(baseline)
    assumptions: list[str] = []
    limitations: list[str] = [
        SIMULATION_DISCLAIMER,
        SCORE_DISCLAIMER,
    ]
    affected_entities: list[str] = []

    vuln_ids = {str(v) for v in changes.get("vulnerability_ids", [])}
    cve_ids = {str(c).strip().upper() for c in changes.get("cve_ids", []) if str(c).strip()}
    isolate_asset_ids = {str(a) for a in changes.get("isolate_asset_ids", [])}
    remove_edge_ids = {str(e) for e in changes.get("remove_edge_ids", [])}
    perm_node_ids = {str(n) for n in changes.get("remove_permission_node_ids", [])}
    control_asset_ids = {str(a) for a in changes.get("control_target_asset_ids", [])}
    control_name = (changes.get("control_name") or "").strip()
    exposure_reductions = changes.get("exposure_reductions", [])

    # 1. Vulnerability remediation
    if vuln_ids or cve_ids:
        matched_vuln_ids: set[str] = set()
        for vid, v in sim.vulns_by_id.items():
            if vid in vuln_ids or (v.primary_cve_id and v.primary_cve_id.upper() in cve_ids):
                matched_vuln_ids.add(vid)
                affected_entities.append(v.primary_cve_id or v.title)
        removed_v_nodes = {
            nid
            for nid, n in sim.nodes_by_id.items()
            if n.entity_type == "vulnerability" and n.source_id in matched_vuln_ids
        }
        sim.edges = [
            e
            for e in sim.edges
            if e.source_node_id not in removed_v_nodes and e.target_node_id not in removed_v_nodes
        ]
        for nid in removed_v_nodes:
            sim.nodes_by_id.pop(nid, None)
        sim.nodes_by_key = {n.node_key: n for n in sim.nodes_by_id.values()}
        for ep in sim.entry_points:
            if ep.exposure_type in ("kev_vulnerability", "high_priority_vuln"):
                if (
                    str(ep.evidence_json.get("vuln_id")) in matched_vuln_ids
                    or ep.node_key not in sim.nodes_by_key
                ):
                    ep.is_entry_point = False
        assumptions.append(
            f"Assumes complete patching/verification of {len(matched_vuln_ids)} selected "
            "vulnerability finding(s) across affected assets and packages."
        )
        limitations.append(
            "Patching a specific CVE does not remove independent network reachability or "
            "unpatched co-located vulnerabilities on the same host."
        )

    # 2. Asset isolation
    if isolate_asset_ids:
        isolated_node_ids = {
            nid
            for nid, n in sim.nodes_by_id.items()
            if n.entity_type == "asset" and n.source_id in isolate_asset_ids
        }
        for aid in isolate_asset_ids:
            if aid in sim.asset_names:
                affected_entities.append(sim.asset_names[aid])
        sim.edges = [
            e
            for e in sim.edges
            if e.source_node_id not in isolated_node_ids
            and e.target_node_id not in isolated_node_ids
        ]
        for ep in sim.entry_points:
            if ep.node_key in {f"asset:{aid}" for aid in isolate_asset_ids}:
                ep.is_entry_point = False
        assumptions.append(
            f"Assumes network/host isolation blocks all inbound and outbound graph edges "
            f"for {len(isolated_node_ids)} target asset node(s)."
        )
        limitations.append(
            "Operational availability impact of isolating production assets is outside the scope "
            "of graph-path reduction calculations."
        )

    # 3. Network connection / explicit edge restriction
    if remove_edge_ids:
        before_c = len(sim.edges)
        sim.edges = [e for e in sim.edges if e.id not in remove_edge_ids]
        removed_c = before_c - len(sim.edges)
        affected_entities.append(f"{removed_c} restricted graph edge(s)")
        assumptions.append(
            f"Assumes ACL, firewall, or segmentation rule enforcement completely drops "
            f"{removed_c} modeled edge(s)."
        )
        limitations.append(
            "Alternate unmodeled routing paths or misconfigured egress rules cannot be ruled out "
            "from static graph edges alone."
        )

    # 4. Permission / access edge removal
    if perm_node_ids or scenario_type == "remove_permission_edge":
        priv_rels = {"HAS_PERMISSION", "AUTHENTICATES_TO", "ACCESSES"}
        before_p = len(sim.edges)
        if perm_node_ids:
            sim.edges = [
                e
                for e in sim.edges
                if not (
                    e.relationship_type in priv_rels
                    and (e.source_node_id in perm_node_ids or e.target_node_id in perm_node_ids)
                )
            ]
        elif not remove_edge_ids:
            sim.edges = [e for e in sim.edges if e.relationship_type not in priv_rels]
        removed_p = before_p - len(sim.edges)
        affected_entities.append(f"{removed_p} identity/privilege edge(s)")
        assumptions.append(
            f"Assumes least-privilege revocation removed {removed_p} identity/privilege edge(s)."
        )

    # 5. Defensive security control application (e.g., WAF / MFA / micro-segmentation)
    if control_name or control_asset_ids or scenario_type == "apply_security_control":
        label = control_name or "Compensating Security Control (WAF/MFA/Segmentation)"
        target_asset_node_ids = {
            nid
            for nid, n in sim.nodes_by_id.items()
            if n.entity_type == "asset"
            and (not control_asset_ids or n.source_id in control_asset_ids)
        }
        affected_entities.append(label)
        kept_edges: list[_SimEdge] = []
        for e in sim.edges:
            touches = (
                e.source_node_id in target_asset_node_ids
                or e.target_node_id in target_asset_node_ids
            )
            if touches and e.classification == "inferred":
                # Simulated micro-segmentation blocks speculative inferred lateral pivots
                continue
            if touches:
                e.confidence = max(0.25, round(e.confidence * 0.55, 3))
            kept_edges.append(e)
        sim.edges = kept_edges
        for ep in sim.entry_points:
            ep_node = sim.nodes_by_key.get(ep.node_key)
            if ep_node and ep_node.id in target_asset_node_ids:
                ep.confidence = max(0.2, round(ep.confidence * 0.45, 3))
        assumptions.append(
            f"Assumes '{label}' blocks inferred lateral pivots on covered assets and reduces "
            "exposed entry/edge reachability confidence by 45–55%."
        )
        limitations.append(
            "Compensating controls mitigate exploitability weight in the model but do not patch "
            "underlying CVE presence."
        )

    # 6. Exposure or asset criticality reduction
    if exposure_reductions:
        for item in exposure_reductions:
            aid = str(item.get("asset_id"))
            new_crit = item.get("new_criticality")
            rm_internet = bool(item.get("remove_internet_facing", True))
            if aid in sim.asset_criticality and new_crit:
                sim.asset_criticality[aid] = new_crit
            if aid in sim.asset_names:
                affected_entities.append(sim.asset_names[aid])
            if rm_internet:
                target_key = f"asset:{aid}"
                for ep in sim.entry_points:
                    if ep.node_key == target_key:
                        ep.is_entry_point = False
        assumptions.append(
            f"Assumes external exposure removal and/or criticality reclassification on "
            f"{len(exposure_reductions)} asset(s) holds under production routing."
        )

    if not assumptions:
        assumptions.append(
            "No matching entities modified; simulated graph equals baseline snapshot."
        )

    return sim, assumptions, limitations, affected_entities


def run_isolated_simulation(
    db: Session,
    *,
    workspace_id: Any,
    scenario_type: str,
    proposed_changes: dict[str, Any],
) -> dict[str, Any]:
    """Execute full baseline vs simulated comparison without mutating DB state."""
    max_hops = int(proposed_changes.get("max_hops") or 5)
    include_inferred = bool(proposed_changes.get("include_inferred", True))

    baseline_snap = load_detached_workspace_snapshot(db, workspace_id=workspace_id)
    baseline_eval = evaluate_snapshot_posture(
        baseline_snap,
        max_hops=max_hops,
        include_inferred=include_inferred,
    )

    sim_snap, assumptions, limitations, affected_entities = apply_changes_to_snapshot(
        baseline_snap,
        scenario_type=scenario_type,
        changes=proposed_changes,
    )
    sim_eval = evaluate_snapshot_posture(
        sim_snap,
        max_hops=max_hops,
        include_inferred=include_inferred,
    )

    base_by_sig = {p["path_signature"]: p for p in baseline_eval["paths"]}
    sim_by_sig = {p["path_signature"]: p for p in sim_eval["paths"]}

    eliminated = [
        {
            "path_signature": p["path_signature"],
            "title": p["title"],
            "risk_score_before": p["overall_risk_score"],
            "risk_level": p["risk_level"],
            "entry_display_name": p["entry_display_name"],
            "target_display_name": p["target_display_name"],
        }
        for sig, p in base_by_sig.items()
        if sig not in sim_by_sig
    ]
    newly_exposed = [
        {
            "path_signature": p["path_signature"],
            "title": p["title"],
            "risk_score_after": p["overall_risk_score"],
            "risk_level": p["risk_level"],
            "entry_display_name": p["entry_display_name"],
            "target_display_name": p["target_display_name"],
        }
        for sig, p in sim_by_sig.items()
        if sig not in base_by_sig
    ]
    reduced_risk = []
    residual_unchanged = []
    for sig, p_sim in sim_by_sig.items():
        if sig not in base_by_sig:
            continue
        p_base = base_by_sig[sig]
        delta = round(p_sim["overall_risk_score"] - p_base["overall_risk_score"], 2)
        if delta < 0:
            reduced_risk.append(
                {
                    "path_signature": sig,
                    "title": p_sim["title"],
                    "risk_score_before": p_base["overall_risk_score"],
                    "risk_score_after": p_sim["overall_risk_score"],
                    "delta": delta,
                    "risk_level_after": p_sim["risk_level"],
                }
            )
        else:
            residual_unchanged.append(
                {
                    "path_signature": sig,
                    "title": p_sim["title"],
                    "risk_score": p_sim["overall_risk_score"],
                    "risk_level": p_sim["risk_level"],
                }
            )

    base_cp_ids = {cp["node_id"]: cp for cp in baseline_eval["chokepoints"]}
    sim_cp_ids = {cp["node_id"]: cp for cp in sim_eval["chokepoints"]}
    chokepoints_resolved = [cp for nid, cp in base_cp_ids.items() if nid not in sim_cp_ids]

    cum_before = float(baseline_eval["cumulative_risk_index"])
    cum_after = float(sim_eval["cumulative_risk_index"])
    cum_delta = round(cum_after - cum_before, 2)
    reduction_pct = (
        round(((cum_before - cum_after) / cum_before) * 100.0, 2) if cum_before > 0 else 0.0
    )

    delta_summary = {
        "is_simulated": True,
        "disclaimer": SIMULATION_DISCLAIMER,
        "baseline_path_count": baseline_eval["total_paths"],
        "simulated_path_count": sim_eval["total_paths"],
        "paths_eliminated_count": len(eliminated),
        "paths_reduced_risk_count": len(reduced_risk),
        "newly_exposed_paths_count": len(newly_exposed),
        "residual_unchanged_count": len(residual_unchanged),
        "max_risk_before": baseline_eval["max_risk_score"],
        "max_risk_after": sim_eval["max_risk_score"],
        "avg_risk_before": baseline_eval["avg_risk_score"],
        "avg_risk_after": sim_eval["avg_risk_score"],
        "cumulative_risk_before": cum_before,
        "cumulative_risk_after": cum_after,
        "cumulative_risk_delta": cum_delta,
        "risk_reduction_pct": reduction_pct,
        "paths_eliminated": eliminated[:40],
        "paths_reduced_risk": reduced_risk[:40],
        "newly_exposed_paths": newly_exposed[:40],
        "residual_paths": residual_unchanged[:40],
        "chokepoints_resolved": chokepoints_resolved,
        "affected_entities": sorted(set(affected_entities)),
    }

    return {
        "baseline_snapshot": baseline_eval,
        "simulated_result": sim_eval,
        "delta_summary": delta_summary,
        "assumptions": assumptions,
        "limitations": limitations,
    }
