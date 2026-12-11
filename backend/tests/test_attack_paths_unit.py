"""Unit tests for Phase 6A attack-path scoring, confidence, missing evidence & ORM."""

from app.core.celery_app import celery_app
from app.core.database import Base
from app.modules.attack_paths.scoring import (
    METHODOLOGY_VERSION,
    SCORE_DISCLAIMER,
    CandidateTransition,
    classify_risk_level,
    compute_transition_cost,
    score_candidate_path,
)


def test_risk_thresholds_and_transition_cost_determinism() -> None:
    assert classify_risk_level(75.0) == "critical"
    assert classify_risk_level(74.99) == "high"
    assert classify_risk_level(55.0) == "high"
    assert classify_risk_level(54.99) == "medium"
    assert classify_risk_level(30.0) == "medium"
    assert classify_risk_level(29.99) == "low"

    kev_cost = compute_transition_cost(
        observed_status="observed",
        confidence=1.0,
        is_kev=True,
        cvss_score=9.8,
        epss_probability=0.95,
    )
    inferred_cost = compute_transition_cost(
        observed_status="inferred",
        confidence=0.6,
        is_kev=False,
        reverse_pivot=True,
    )
    assert kev_cost < inferred_cost
    assert 0.25 <= kev_cost <= 10.0
    assert 0.25 <= inferred_cost <= 10.0


def test_score_candidate_path_distinguishes_observed_vs_missing_evidence() -> None:
    strong_res = score_candidate_path(
        entry_display_name="public-api-gateway",
        entry_exposure_type="internet_facing",
        entry_confidence=0.92,
        entry_reason="Tagged internet-facing and hosts CISA KEV vulnerability.",
        entry_evidence={"matched_tags": ["internet-facing"]},
        target_display_name="core-ledger-db",
        target_tier="tier_1",
        target_criticality="critical",
        target_impact_note="Primary transactional ledger.",
        transitions=[
            CandidateTransition(
                source_node_id="n1",
                target_node_id="n2",
                source_display_name="public-api-gateway",
                source_entity_type="asset",
                target_display_name="CVE-2021-44228",
                target_entity_type="vulnerability",
                graph_edge_id="e1",
                relationship_type="HAS_VULNERABILITY",
                transition_type="vulnerability_exploitation",
                observed_status="observed",
                confidence=1.0,
                step_weight=0.5,
                vulnerability_id="v1",
                cve_id="CVE-2021-44228",
                is_kev=True,
                cvss_score=10.0,
                epss_probability=0.97,
                vuln_severity="critical",
                mitre_technique_ids=["T1190"],
                evidence_refs=[{"source": "trivy", "ref": "scan:1"}],
            ),
            CandidateTransition(
                source_node_id="n2",
                target_node_id="n3",
                source_display_name="CVE-2021-44228",
                source_entity_type="vulnerability",
                target_display_name="core-ledger-db",
                target_entity_type="sensitive_resource",
                graph_edge_id="e2",
                relationship_type="ACCESSES",
                transition_type="privilege_association",
                observed_status="observed",
                confidence=1.0,
                step_weight=1.8,
                evidence_refs=[{"source": "asset_inventory", "ref": "asset:3"}],
            ),
        ],
    )
    assert strong_res["risk_level"] == "critical"
    assert strong_res["overall_risk_score"] >= 75.0
    assert strong_res["path_classification"] == "evidence_supported"
    assert strong_res["score_breakdown"]["methodology_version"] == METHODOLOGY_VERSION
    assert strong_res["score_breakdown"]["score_disclaimer"] == SCORE_DISCLAIMER
    assert strong_res["has_missing_evidence"] is False

    inferred_sparse_res = score_candidate_path(
        entry_display_name="dev-app",
        entry_exposure_type="vulnerable_app",
        entry_confidence=0.7,
        entry_reason="Open medium vuln.",
        entry_evidence={},
        target_display_name="staging-cache",
        target_tier="tier_3",
        target_criticality="low",
        target_impact_note="Cache tier.",
        transitions=[
            CandidateTransition(
                source_node_id="a1",
                target_node_id="a2",
                source_display_name="dev-app",
                source_entity_type="asset",
                target_display_name="shared-ip",
                target_entity_type="network_address",
                graph_edge_id="e3",
                relationship_type="ASSOCIATED_WITH",
                transition_type="network_reachability",
                observed_status="inferred",
                confidence=0.6,
                step_weight=5.0,
                evidence_refs=[],
            )
        ],
    )
    assert inferred_sparse_res["path_classification"] == "inferred_assisted"
    assert inferred_sparse_res["has_missing_evidence"] is True
    assert len(inferred_sparse_res["missing_information"]) >= 2
    assert inferred_sparse_res["overall_risk_score"] < strong_res["overall_risk_score"]


def test_attack_paths_worker_registers_orm_and_celery_task() -> None:
    expected_tables = {
        "entry_point_classifications",
        "crown_jewel_designations",
        "attack_path_analysis_runs",
        "attack_paths",
        "attack_path_steps",
        "attack_path_chokepoints",
        "attack_path_remediations",
    }
    assert expected_tables.issubset(set(Base.metadata.tables.keys()))
    assert "aegisgraph.run_attack_path_analysis" in celery_app.tasks
