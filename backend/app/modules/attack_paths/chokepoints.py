"""Chokepoint prioritization and defensive remediation synthesis for attack paths."""

import uuid
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from app.modules.attack_paths.pathfinder import DiscoveredCandidatePath
from app.modules.graph.models import GraphNode


@dataclass(slots=True)
class ComputedChokepoint:
    """Intermediate or pivot node intersecting candidate attack paths."""

    graph_node_id: uuid.UUID
    node_display_name: str
    entity_type: str
    paths_through_count: int
    critical_paths_count: int
    high_risk_paths_count: int
    total_path_share_pct: float
    downstream_crown_jewels_count: int
    associated_vuln_count: int
    chokepoint_score: float
    reason: str
    remediation_impact_note: str
    mitigated_path_signatures: list[str]


@dataclass(slots=True)
class GeneratedRemediation:
    """Non-destructive advisory remediation tied to path evidence or best practices."""

    recommendation_category: str  # evidence_supported | best_practice
    action_type: str
    title: str
    description: str
    target_node_id: uuid.UUID | None
    target_display_name: str | None
    vulnerability_id: uuid.UUID | None
    impacted_paths_count: int
    priority_rank: int
    evidence_refs: list[dict[str, Any]]
    path_signature: str | None = None
    chokepoint_node_id: uuid.UUID | None = None


def analyze_chokepoints(
    paths: list[DiscoveredCandidatePath],
    node_by_id: dict[str, GraphNode],
) -> list[ComputedChokepoint]:
    """Identify high-leverage chokepoints across discovered candidate attack paths."""
    if not paths:
        return []

    total_paths = len(paths)
    path_sigs_by_node: dict[str, list[str]] = defaultdict(list)
    crit_count_by_node: dict[str, int] = defaultdict(int)
    high_count_by_node: dict[str, int] = defaultdict(int)
    targets_by_node: dict[str, set[str]] = defaultdict(set)
    vulns_by_node: dict[str, set[str]] = defaultdict(set)

    for p in paths:
        seen_in_path: set[str] = set()
        # Collect every node touched in the path transitions (intermediate + endpoints)
        node_seq: list[str] = [str(p.entry_node.id)]
        for t in p.transitions:
            node_seq.append(t.target_node_id)
            if t.vulnerability_id:
                vulns_by_node[t.source_node_id].add(t.vulnerability_id)
                vulns_by_node[t.target_node_id].add(t.vulnerability_id)

        for idx, nid in enumerate(node_seq):
            if nid in seen_in_path:
                continue
            seen_in_path.add(nid)
            # Only count intermediate hubs OR nodes appearing across >=2 paths
            if idx == 0 or idx == len(node_seq) - 1:
                # Endpoints are counted if they connect multiple paths as shared entry/target
                pass
            path_sigs_by_node[nid].append(p.path_signature)
            targets_by_node[nid].add(str(p.target_node.id))
            if p.scoring["risk_level"] == "critical":
                crit_count_by_node[nid] += 1
            elif p.scoring["risk_level"] == "high":
                high_count_by_node[nid] += 1

    chokepoints: list[ComputedChokepoint] = []
    for nid, sigs in path_sigs_by_node.items():
        node = node_by_id.get(nid)
        if not node:
            continue
        count = len(sigs)
        # Qualify nodes traversed by >=2 paths (or key pivot nodes when <=2 paths)
        is_intermediate_pivot = node.entity_type in (
            "vulnerability",
            "software_package",
            "network_address",
            "identity",
            "user",
            "asset",
        )
        qualifies_small = total_paths <= 2 and is_intermediate_pivot and len(vulns_by_node[nid]) > 0
        if count < 2 and not qualifies_small:
            continue

        share_pct = round((count / total_paths) * 100.0, 1)
        crit_c = crit_count_by_node[nid]
        high_c = high_count_by_node[nid]
        cj_c = len(targets_by_node[nid])
        vuln_c = len(vulns_by_node[nid])

        score = round(
            min(
                100.0,
                (share_pct * 0.45)
                + (min(30.0, crit_c * 12.0 + high_c * 6.0))
                + (min(15.0, cj_c * 5.0))
                + (min(10.0, vuln_c * 3.5)),
            ),
            2,
        )

        reason = (
            f"{node.display_name} ({node.entity_type}) appears along {count} of {total_paths} "
            f"candidate paths ({share_pct:.1f}% share), intersecting {crit_c} critical and "
            f"{high_c} high-risk path(s) toward {cj_c} crown jewel(s)."
        )
        impact_note = (
            f"Hardening or isolating {node.display_name} would disrupt {count} of {total_paths} "
            "modeled candidate paths; real-world attack prevention still requires defense-in-depth "
            "verification across alternate routes."
        )
        chokepoints.append(
            ComputedChokepoint(
                graph_node_id=node.id,
                node_display_name=node.display_name,
                entity_type=node.entity_type,
                paths_through_count=count,
                critical_paths_count=crit_c,
                high_risk_paths_count=high_c,
                total_path_share_pct=share_pct,
                downstream_crown_jewels_count=cj_c,
                associated_vuln_count=vuln_c,
                chokepoint_score=score,
                reason=reason,
                remediation_impact_note=impact_note,
                mitigated_path_signatures=sigs,
            )
        )

    chokepoints.sort(
        key=lambda c: (-c.chokepoint_score, -c.paths_through_count, c.node_display_name)
    )
    return chokepoints[:25]


def generate_remediations(
    paths: list[DiscoveredCandidatePath],
    chokepoints: list[ComputedChokepoint],
) -> list[GeneratedRemediation]:
    """Generate evidence-backed defensive remediations separated from general best practices."""
    remediations: list[GeneratedRemediation] = []
    seen_keys: set[tuple[str, str, str]] = set()
    cp_by_node = {str(cp.graph_node_id): cp for cp in chokepoints}

    for p in paths:
        sig = p.path_signature
        # 1. Evidence-supported vulnerability & package remediations
        for t in p.transitions:
            if t.vulnerability_id or t.cve_id:
                is_pkg_vuln = (
                    t.target_entity_type == "vulnerability"
                    or t.source_entity_type == "software_package"
                )
                action = "patch_dependency" if is_pkg_vuln else "upgrade_package"
                vuln_key = t.vulnerability_id or t.cve_id or t.target_node_id
                key = ("evidence_supported", action, vuln_key)
                cp = cp_by_node.get(t.target_node_id) or cp_by_node.get(t.source_node_id)
                impact_count = cp.paths_through_count if cp else 1
                if key not in seen_keys:
                    seen_keys.add(key)
                    cve_label = t.cve_id or t.target_display_name
                    kev_note = (
                        "Listed in CISA KEV; prioritize verification immediately."
                        if t.is_kev
                        else "Addresses vulnerability signal identified in scans."
                    )
                    remediations.append(
                        GeneratedRemediation(
                            recommendation_category="evidence_supported",
                            action_type=action,
                            title=(
                                f"Remediate {cve_label} on path to {p.target_node.display_name}"
                            ),
                            description=(
                                f"Patch or upgrade component associated with {cve_label} on "
                                f"{t.source_display_name} -> {t.target_display_name}. {kev_note}"
                            ),
                            target_node_id=uuid.UUID(t.target_node_id),
                            target_display_name=t.target_display_name,
                            vulnerability_id=(
                                uuid.UUID(t.vulnerability_id) if t.vulnerability_id else None
                            ),
                            impacted_paths_count=impact_count,
                            priority_rank=1 if t.is_kev else 10,
                            evidence_refs=t.evidence_refs,
                            path_signature=sig,
                            chokepoint_node_id=cp.graph_node_id if cp else None,
                        )
                    )

            # 2. Inferred relationship / privilege / missing-evidence advisories
            if t.observed_status == "inferred":
                pair_key = f"{t.source_node_id}->{t.target_node_id}"
                key = ("best_practice", "review_relationship", pair_key)
                if key not in seen_keys:
                    seen_keys.add(key)
                    remediations.append(
                        GeneratedRemediation(
                            recommendation_category="best_practice",
                            action_type="review_relationship",
                            title=(
                                f"Verify pivot: {t.source_display_name} -> "
                                f"{t.target_display_name}"
                            ),
                            description=(
                                f"Transition via {t.relationship_type} is inferred from shared "
                                "metadata rather than runtime traffic. Verify network "
                                "segmentation, firewall ACLs, or IAM scopes."
                            ),
                            target_node_id=uuid.UUID(t.target_node_id),
                            target_display_name=t.target_display_name,
                            vulnerability_id=None,
                            impacted_paths_count=1,
                            priority_rank=35,
                            evidence_refs=t.evidence_refs,
                            path_signature=sig,
                        )
                    )

        # 3. Entry exposure reduction (evidence_supported when entry tag/KEV exists)
        entry_key = ("evidence_supported", "remove_exposure", str(p.entry_node.id))
        if entry_key not in seen_keys:
            seen_keys.add(entry_key)
            cp = cp_by_node.get(str(p.entry_node.id))
            remediations.append(
                GeneratedRemediation(
                    recommendation_category="evidence_supported",
                    action_type="remove_exposure",
                    title=f"Restrict exposure on {p.entry_node.display_name}",
                    description=(
                        f"Review ingress controls, WAF/SG rules, and service bindings for "
                        f"{p.entry_node.display_name} reaching {p.target_node.display_name}."
                    ),
                    target_node_id=p.entry_node.id,
                    target_display_name=p.entry_node.display_name,
                    vulnerability_id=None,
                    impacted_paths_count=cp.paths_through_count if cp else 1,
                    priority_rank=15,
                    evidence_refs=[{"source": "entry_point", "ref": p.entry_node.node_key}],
                    path_signature=sig,
                    chokepoint_node_id=cp.graph_node_id if cp else None,
                )
            )

        # 4. Crown jewel access tightening
        cj_key = ("best_practice", "restrict_access", str(p.target_node.id))
        if cj_key not in seen_keys:
            seen_keys.add(cj_key)
            remediations.append(
                GeneratedRemediation(
                    recommendation_category="best_practice",
                    action_type="restrict_access",
                    title=f"Enforce least-privilege access for {p.target_node.display_name}",
                    description=(
                        f"Ensure {p.target_node.display_name} requires explicit MFA or service "
                        "identity authorization and isolated network policies."
                    ),
                    target_node_id=p.target_node.id,
                    target_display_name=p.target_node.display_name,
                    vulnerability_id=None,
                    impacted_paths_count=1,
                    priority_rank=28,
                    evidence_refs=[{"source": "crown_jewel", "ref": p.target_node.node_key}],
                    path_signature=sig,
                )
            )

        if p.scoring["has_missing_evidence"]:
            vis_key = ("best_practice", "improve_visibility", str(p.target_node.id))
            if vis_key not in seen_keys:
                seen_keys.add(vis_key)
                remediations.append(
                    GeneratedRemediation(
                        recommendation_category="best_practice",
                        action_type="improve_visibility",
                        title=f"Collect missing telemetry on path to {p.target_node.display_name}",
                        description=(
                            "Incomplete CVSS/EPSS or runtime network visibility detected. "
                            "Run SBOM/vulnerability scans and threat-intel sync to raise fidelity."
                        ),
                        target_node_id=p.target_node.id,
                        target_display_name=p.target_node.display_name,
                        vulnerability_id=None,
                        impacted_paths_count=1,
                        priority_rank=45,
                        evidence_refs=[],
                        path_signature=sig,
                    )
                )

    remediations.sort(key=lambda r: (r.priority_rank, -r.impacted_paths_count, r.title))
    return remediations[:40]
