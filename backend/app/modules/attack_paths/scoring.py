"""Deterministic, explainable transition weighting and attack-path risk scoring engine."""

from dataclasses import dataclass, field
from typing import Any

from app.modules.attack_paths.models import METHODOLOGY_VERSION

SCORE_DISCLAIMER = (
    "AegisGraph Candidate Attack Path Score (0-100, methodology ap-risk-v1.0) combines "
    "graph reachability, asset criticality, and vulnerability intelligence signals. It is NOT an "
    "official CVSS, EPSS, or CISA KEV score, and does NOT represent proof of active exploitation."
)

RISK_THRESHOLDS = {
    "critical": 75.0,
    "high": 55.0,
    "medium": 30.0,
}

ENTRY_EXPOSURE_POINTS = {
    "internet_facing": 15.0,
    "kev_vulnerability": 14.0,
    "exposed_service": 13.0,
    "high_priority_vuln": 11.0,
    "vulnerable_app": 10.0,
    "network_edge": 8.0,
    "manual": 9.0,
}

CROWN_JEWEL_TIER_POINTS = {
    "tier_1": 25.0,
    "tier_2": 18.0,
    "tier_3": 12.0,
}

ASSET_CRITICALITY_BONUS = {
    "critical": 4.0,
    "high": 3.0,
    "medium": 1.5,
    "low": 0.0,
}

SEVERITY_BASE_POINTS = {
    "critical": 10.0,
    "high": 7.5,
    "medium": 4.5,
    "low": 2.0,
    "info": 0.5,
}


@dataclass(slots=True)
class CandidateTransition:
    """Structured directed attack-graph transition derived from Phase 5 graph evidence."""

    source_node_id: str
    target_node_id: str
    source_display_name: str
    source_entity_type: str
    target_display_name: str
    target_entity_type: str
    graph_edge_id: str | None
    relationship_type: str
    transition_type: str
    observed_status: str  # observed | inferred
    confidence: float
    step_weight: float  # Dijkstra/cost weight (lower cost = higher exploitability/reachability)
    vulnerability_id: str | None = None
    cve_id: str | None = None
    is_kev: bool = False
    cvss_score: float | None = None
    epss_probability: float | None = None
    vuln_severity: str | None = None
    mitre_technique_ids: list[str] = field(default_factory=list)
    evidence_refs: list[dict[str, Any]] = field(default_factory=list)
    preconditions: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    explanation: str = ""


def classify_risk_level(score: float) -> str:
    """Map numeric 0-100 path risk score to documented severity tier."""
    if score >= RISK_THRESHOLDS["critical"]:
        return "critical"
    if score >= RISK_THRESHOLDS["high"]:
        return "high"
    if score >= RISK_THRESHOLDS["medium"]:
        return "medium"
    return "low"


def compute_transition_cost(
    *,
    observed_status: str,
    confidence: float,
    is_kev: bool = False,
    cvss_score: float | None = None,
    epss_probability: float | None = None,
    severity: str | None = None,
    reverse_pivot: bool = False,
) -> float:
    """Compute bounded traversal cost (lower cost = more attractive candidate step).

    Cost sits in [0.25, 10.0] so shortest-cost paths prioritize higher-signal,
    observed, KEV/EPSS-backed vulnerabilities while still discovering longer valid routes.
    """
    cost = 4.0
    if observed_status == "observed":
        cost -= 1.2
    else:
        cost += 1.5
    if reverse_pivot:
        cost += 0.8

    cost += (1.0 - max(0.0, min(1.0, confidence))) * 2.0

    if is_kev:
        cost -= 1.5
    if epss_probability is not None:
        cost -= min(1.0, max(0.0, epss_probability)) * 1.2
    if cvss_score is not None:
        cost -= (min(10.0, max(0.0, cvss_score)) / 10.0) * 1.0
    elif severity:
        sev_bonus = {"critical": 0.9, "high": 0.65, "medium": 0.35, "low": 0.1}.get(
            severity.lower(), 0.0
        )
        cost -= sev_bonus

    return round(max(0.25, min(10.0, cost)), 3)


def score_candidate_path(
    *,
    entry_display_name: str,
    entry_exposure_type: str,
    entry_confidence: float,
    entry_reason: str,
    entry_evidence: dict[str, Any],
    target_display_name: str,
    target_tier: str,
    target_criticality: str | None,
    target_impact_note: str,
    transitions: list[CandidateTransition],
) -> dict[str, Any]:
    """Deterministically score a candidate multi-hop path and build full explanation."""
    hop_count = len(transitions)
    if hop_count == 0:
        raise ValueError("Candidate path must contain at least one transition.")

    # 1. Vulnerability Exploitation Signal (0 - 35 pts)
    vuln_steps = [
        t
        for t in transitions
        if t.vulnerability_id or t.cve_id or t.vuln_severity or t.cvss_score is not None
    ]
    vuln_signal_pts = 0.0
    max_cvss_seen: float | None = None
    max_epss_seen: float | None = None
    has_kev = any(t.is_kev for t in transitions)
    vuln_cves: list[str] = []

    if vuln_steps:
        step_vuln_scores: list[float] = []
        for t in vuln_steps:
            if t.cve_id and t.cve_id not in vuln_cves:
                vuln_cves.append(t.cve_id)
            if t.cvss_score is not None:
                max_cvss_seen = max(max_cvss_seen or 0.0, float(t.cvss_score))
                base_part = (min(10.0, max(0.0, float(t.cvss_score))) / 10.0) * 10.0
            else:
                base_part = SEVERITY_BASE_POINTS.get((t.vuln_severity or "").lower(), 3.0)

            epss_part = 0.0
            if t.epss_probability is not None:
                max_epss_seen = max(max_epss_seen or 0.0, float(t.epss_probability))
                epss_part = min(1.0, max(0.0, float(t.epss_probability))) * 13.0

            kev_part = 12.0 if t.is_kev else 0.0
            step_vuln_scores.append(min(35.0, base_part + epss_part + kev_part))

        best_vuln = max(step_vuln_scores)
        avg_vuln = sum(step_vuln_scores) / len(step_vuln_scores)
        vuln_signal_pts = round(min(35.0, 0.75 * best_vuln + 0.25 * avg_vuln), 2)

    # 2. Target Crown-Jewel & Criticality Contribution (0 - 25 pts)
    tier_base = CROWN_JEWEL_TIER_POINTS.get(target_tier, 15.0)
    crit_bonus = ASSET_CRITICALITY_BONUS.get((target_criticality or "").lower(), 0.0)
    # Cap target asset block at 25.0
    target_pts = round(min(25.0, max(tier_base, min(25.0, tier_base * 0.85 + crit_bonus))), 2)

    # 3. Entry Exposure Contribution (0 - 15 pts)
    raw_entry_pts = ENTRY_EXPOSURE_POINTS.get(entry_exposure_type, 8.0)
    clamped_conf = max(0.0, min(1.0, entry_confidence))
    entry_pts = round(min(15.0, raw_entry_pts * (0.6 + 0.4 * clamped_conf)), 2)

    # 4. Relationship Confidence & Evidence Coverage (0 - 15 pts)
    observed_steps = sum(1 for t in transitions if t.observed_status == "observed")
    inferred_steps = hop_count - observed_steps
    contains_inferred = inferred_steps > 0
    avg_confidence = sum(t.confidence for t in transitions) / hop_count
    steps_with_refs = sum(1 for t in transitions if len(t.evidence_refs) > 0)
    evidence_coverage_pct = round((steps_with_refs / hop_count) * 100.0, 1)

    observed_ratio = observed_steps / hop_count
    confidence_evidence_pts = round(
        min(15.0, 15.0 * (0.55 * avg_confidence + 0.45 * observed_ratio)),
        2,
    )

    # 5. Path Conciseness / Friction (0 - 10 pts)
    if hop_count <= 2:
        conciseness_pts = 10.0
    elif hop_count == 3:
        conciseness_pts = 8.0
    elif hop_count == 4:
        conciseness_pts = 6.0
    elif hop_count == 5:
        conciseness_pts = 4.5
    else:
        conciseness_pts = 3.0

    overall_score = round(
        min(
            100.0,
            max(
                0.0,
                vuln_signal_pts
                + target_pts
                + entry_pts
                + confidence_evidence_pts
                + conciseness_pts,
            ),
        ),
        2,
    )
    risk_level = classify_risk_level(overall_score)

    # Surface missing evidence explicitly instead of hiding gaps
    missing_information: list[str] = []
    if not vuln_steps:
        missing_information.append(
            "No CVE or scanner vulnerability directly attached to traversed transitions; "
            "path relies on structural or identity reachability."
        )
    if any(t.vulnerability_id and t.epss_probability is None for t in vuln_steps):
        missing_information.append(
            "FIRST EPSS probability missing for one or more vulnerabilities on this path."
        )
    if any(t.vulnerability_id and t.cvss_score is None for t in vuln_steps):
        missing_information.append(
            "NVD CVSS base score unavailable for one or more vulnerabilities; "
            "scanner severity fallback used."
        )
    if contains_inferred:
        missing_information.append(
            f"{inferred_steps} of {hop_count} transition(s) are inferred "
            "(shared entity or reverse pivot); network firewall rules, ACLs, "
            "or runtime IAM enforcement could prevent exploitation."
        )
    if evidence_coverage_pct < 100.0:
        missing_information.append(
            f"Only {evidence_coverage_pct:.0f}% of hops carry direct provenance references."
        )

    if contains_inferred:
        path_classification = "inferred_assisted"
    elif evidence_coverage_pct < 60.0 or len(missing_information) >= 3:
        path_classification = "incomplete_evidence"
    else:
        path_classification = "evidence_supported"

    has_missing_evidence = len(missing_information) > 0

    all_evidence_refs: list[dict[str, Any]] = []
    seen_ev_keys: set[str] = set()
    for t in transitions:
        for ref in t.evidence_refs:
            rkey = f"{ref.get('source', '')}:{ref.get('ref', '')}"
            if rkey not in seen_ev_keys:
                seen_ev_keys.add(rkey)
                all_evidence_refs.append(ref)

    all_mitre: list[str] = []
    for t in transitions:
        for tid in t.mitre_technique_ids:
            if tid not in all_mitre:
                all_mitre.append(tid)

    intermediate_nodes = [
        {
            "node_id": t.target_node_id,
            "display_name": t.target_display_name,
            "entity_type": t.target_entity_type,
        }
        for t in transitions[:-1]
    ]

    score_breakdown = {
        "methodology_version": METHODOLOGY_VERSION,
        "overall_risk_score": overall_score,
        "risk_level": risk_level,
        "components": {
            "vulnerability_exploitation": {
                "score": vuln_signal_pts,
                "max": 35.0,
                "has_kev": has_kev,
                "max_cvss_seen": max_cvss_seen,
                "max_epss_seen": max_epss_seen,
                "cve_ids": vuln_cves,
            },
            "crown_jewel_impact": {
                "score": target_pts,
                "max": 25.0,
                "sensitivity_tier": target_tier,
                "asset_criticality": target_criticality,
            },
            "entry_exposure": {
                "score": entry_pts,
                "max": 15.0,
                "exposure_type": entry_exposure_type,
                "entry_confidence": round(entry_confidence, 3),
            },
            "relationship_confidence_evidence": {
                "score": confidence_evidence_pts,
                "max": 15.0,
                "observed_steps": observed_steps,
                "inferred_steps": inferred_steps,
                "avg_confidence": round(avg_confidence, 3),
                "evidence_coverage_pct": evidence_coverage_pct,
            },
            "path_conciseness": {
                "score": conciseness_pts,
                "max": 10.0,
                "hop_count": hop_count,
            },
        },
        "score_disclaimer": SCORE_DISCLAIMER,
    }

    narrative = (
        f"Candidate route starts at {entry_display_name} ({entry_exposure_type}; {entry_reason}) "
        f"and reaches crown jewel {target_display_name} ({target_tier}) in {hop_count} hop(s). "
        + (
            f"Involves vulnerability signal(s) {', '.join(vuln_cves)}. "
            if vuln_cves
            else "No explicit CVE attached directly to traversed edges. "
        )
        + (
            "Includes inferred pivot assumptions requiring segmentation/IAM verification."
            if contains_inferred
            else "All traversed relationships are directly observed in workspace inventory/scans."
        )
    )

    explanation = {
        "methodology_version": METHODOLOGY_VERSION,
        "narrative": narrative,
        "entry_point": {
            "display_name": entry_display_name,
            "exposure_type": entry_exposure_type,
            "reason": entry_reason,
            "confidence": round(entry_confidence, 3),
            "evidence": entry_evidence,
        },
        "intermediate_entities": intermediate_nodes,
        "crown_jewel": {
            "display_name": target_display_name,
            "sensitivity_tier": target_tier,
            "business_impact_note": target_impact_note,
        },
        "mitre_technique_ids": all_mitre,
        "cve_ids": vuln_cves,
        "observed_steps": observed_steps,
        "inferred_steps": inferred_steps,
        "confidence_score": round(avg_confidence, 3),
        "evidence_coverage_pct": evidence_coverage_pct,
        "uncertainty_summary": missing_information,
        "disclaimer": (
            "Analytical candidate attack path derived from knowledge-graph evidence. "
            "Not a confirmed exploitation event."
        ),
    }

    return {
        "hop_count": hop_count,
        "overall_risk_score": overall_score,
        "risk_level": risk_level,
        "confidence_score": round(avg_confidence, 3),
        "evidence_coverage_pct": evidence_coverage_pct,
        "path_classification": path_classification,
        "contains_inferred_edges": contains_inferred,
        "has_missing_evidence": has_missing_evidence,
        "score_breakdown": score_breakdown,
        "explanation": explanation,
        "missing_information": missing_information,
        "evidence_summary": all_evidence_refs,
    }
