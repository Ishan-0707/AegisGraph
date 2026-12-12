"""Unit tests for Phase 9 Simulations, Evidence Management, and PDF/JSON Reporting."""

import copy
import uuid
from pathlib import Path

import pytest

from app.core.celery_app import celery_app
from app.core.config import Settings
from app.core.exceptions import AppError
from app.modules.evidence.storage import (
    EVIDENCE_INTEGRITY_DISCLAIMER,
    persist_evidence_bytes,
    resolve_evidence_path,
    validate_evidence_file,
)
from app.modules.reports.pdf_renderer import render_report_markdown, render_report_pdf_bytes
from app.modules.simulations.engine import (
    WorkspaceGraphSnapshot,
    _SimEdge,
    _SimEntry,
    _SimJewel,
    _SimNode,
    _SimVuln,
    apply_changes_to_snapshot,
    evaluate_snapshot_posture,
)


def _sample_snapshot() -> WorkspaceGraphSnapshot:
    gw_id = str(uuid.uuid4())
    pkg_id = str(uuid.uuid4())
    vuln_id = str(uuid.uuid4())
    vuln_src = str(uuid.uuid4())
    db_id = str(uuid.uuid4())
    gw_src = str(uuid.uuid4())
    db_src = str(uuid.uuid4())
    user_id = str(uuid.uuid4())

    nodes = {
        gw_id: _SimNode(gw_id, f"asset:{gw_src}", "asset", gw_src, "edge-gateway"),
        pkg_id: _SimNode(pkg_id, "pkg:log4j-core", "software_package", "pkg1", "log4j-core"),
        vuln_id: _SimNode(
            vuln_id, "cve:CVE-2021-44228", "vulnerability", vuln_src, "CVE-2021-44228"
        ),
        db_id: _SimNode(db_id, f"asset:{db_src}", "asset", db_src, "customer-db"),
        user_id: _SimNode(user_id, "user:svc-admin", "identity", "u1", "svc-admin"),
    }
    edges = [
        _SimEdge(
            str(uuid.uuid4()), gw_id, pkg_id, "RUNS_PACKAGE", "observed", 0.95, "trivy", "sbom"
        ),
        _SimEdge(
            str(uuid.uuid4()), pkg_id, vuln_id, "HAS_VULNERABILITY", "observed", 0.95, "nvd", "cve"
        ),
        _SimEdge(
            str(uuid.uuid4()), vuln_id, db_id, "CONNECTS_TO", "inferred", 0.8, "network", "net1"
        ),
        _SimEdge(
            str(uuid.uuid4()), gw_id, user_id, "AUTHENTICATES_TO", "observed", 0.9, "iam", "iam1"
        ),
        _SimEdge(
            str(uuid.uuid4()), user_id, db_id, "HAS_PERMISSION", "observed", 0.9, "iam", "iam2"
        ),
    ]
    vulns = {
        vuln_src: _SimVuln(
            id=vuln_src,
            title="Log4Shell RCE",
            primary_cve_id="CVE-2021-44228",
            is_kev=True,
            cvss_score=10.0,
            epss_probability=0.97,
            priority_level="critical",
            triage_status="new",
            asset_id=gw_src,
        )
    }
    entries = [
        _SimEntry(
            node_key=f"asset:{gw_src}",
            display_name="edge-gateway",
            exposure_type="internet_facing",
            confidence=0.95,
            reason="Public ingress gateway",
            is_entry_point=True,
            evidence_json={"asset_id": gw_src},
        )
    ]
    jewels = [
        _SimJewel(
            node_key=f"asset:{db_src}",
            display_name="customer-db",
            sensitivity_tier="tier_1",
            is_crown_jewel=True,
            business_impact_note="Primary customer database",
        )
    ]
    return WorkspaceGraphSnapshot(
        nodes_by_id=nodes,
        nodes_by_key={n.node_key: n for n in nodes.values()},
        edges=edges,
        vulns_by_id=vulns,
        asset_criticality={gw_src: "high", db_src: "critical"},
        asset_names={gw_src: "edge-gateway", db_src: "customer-db"},
        entry_points=entries,
        crown_jewels=jewels,
    )


def test_simulation_remediate_cve_and_isolate_preserve_baseline() -> None:
    baseline = _sample_snapshot()
    baseline_copy_before = copy.deepcopy(baseline)
    base_eval = evaluate_snapshot_posture(baseline, max_hops=5, include_inferred=True)
    assert base_eval["total_paths"] >= 2

    # 1. Patch CVE-2021-44228: eliminates CVE path, preserves IAM path!
    sim_vuln, assumptions, limitations, affected = apply_changes_to_snapshot(
        baseline,
        scenario_type="remediate_vulnerabilities",
        changes={"cve_ids": ["CVE-2021-44228"]},
    )
    sim_eval = evaluate_snapshot_posture(sim_vuln, max_hops=5, include_inferred=True)
    assert sim_eval["total_paths"] < base_eval["total_paths"]
    assert "CVE-2021-44228" in affected
    assert len(assumptions) >= 1 and len(limitations) >= 2

    # 2. Remove permission edges -> combined with CVE leaves 0 paths
    sim_perm, _, _, _ = apply_changes_to_snapshot(
        sim_vuln,
        scenario_type="remove_permission_edge",
        changes={},
    )
    perm_eval = evaluate_snapshot_posture(sim_perm, max_hops=5, include_inferred=True)
    assert perm_eval["total_paths"] == 0

    # Baseline snapshot must be completely unaltered
    assert len(baseline.edges) == len(baseline_copy_before.edges)
    assert len(baseline.nodes_by_id) == len(baseline_copy_before.nodes_by_id)


def test_evidence_validation_blocks_executables_and_traversal(tmp_path: Path) -> None:
    settings = Settings(app_env="test", evidence_storage_dir=str(tmp_path))

    for bad_name in ("payload.exe", "run.ps1", "exploit.sh"):
        with pytest.raises(AppError) as exc:
            validate_evidence_file(filename=bad_name, raw_bytes=b"hello", settings=settings)
        assert exc.value.code == "executable_evidence_blocked"

    with pytest.raises(AppError) as exc_elf:
        validate_evidence_file(
            filename="disguised.txt",
            raw_bytes=b"\x7fELF\x02\x01\x01\x00",
            settings=settings,
        )
    assert exc_elf.value.code == "executable_evidence_blocked"

    safe_name, sha, sz = validate_evidence_file(
        filename="../../weird path/audit.json",
        raw_bytes=b'{"finding": "ok"}',
        settings=settings,
    )
    assert safe_name == "audit.json"
    assert len(sha) == 64 and sz == 17

    ws_id = uuid.uuid4()
    ev_id = uuid.uuid4()
    rel = persist_evidence_bytes(
        base_dir=str(tmp_path),
        workspace_id=ws_id,
        evidence_id=ev_id,
        safe_filename=safe_name,
        raw_bytes=b'{"finding": "ok"}',
    )
    resolved = resolve_evidence_path(base_dir=str(tmp_path), storage_rel_path=rel)
    assert resolved.exists()

    with pytest.raises(AppError):
        resolve_evidence_path(base_dir=str(tmp_path), storage_rel_path="../../etc/passwd")

    assert "no third-party legal forensic certification is claimed" in EVIDENCE_INTEGRITY_DISCLAIMER


def test_pdf_and_markdown_renderers_produce_valid_output() -> None:
    sample_content = {
        "metadata": {
            "report_id": str(uuid.uuid4()),
            "report_type": "workspace_posture",
            "title": "Workspace Security Posture Report",
            "workspace_id": str(uuid.uuid4()),
            "workspace_name": "Demo Workspace",
            "generated_at": "2026-12-13T00:00:00Z",
            "scope_summary": "Full workspace",
        },
        "executive_summary": "Verified 2 assets and 1 KEV vulnerability.",
        "verified_facts": {"active_assets": 2, "kev_count": 1},
        "inferred_signals": {"ml_detections": 1},
        "simulated_results": {"latest": "Projected -50% risk"},
        "recommendations": ["Patch CVE-2021-44228"],
        "provenance_sources": ["PostgreSQL Asset Inventory", "CISA KEV"],
        "methodology_and_limitations": {
            "methodology": "Live workspace queries",
            "limitations": ["Point-in-time snapshot"],
        },
    }
    pdf_bytes = render_report_pdf_bytes(sample_content)
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 800

    md = render_report_markdown(sample_content)
    assert "# Workspace Security Posture Report" in md
    assert "Patch CVE-2021-44228" in md


def test_phase9_celery_tasks_registered() -> None:
    celery_app.loader.import_default_modules()
    assert "aegisgraph.run_security_simulation" in celery_app.tasks
    assert "aegisgraph.generate_security_report" in celery_app.tasks
