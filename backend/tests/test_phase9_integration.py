"""End-to-end Postgres integration tests for Phase 9 Simulations, Investigations & Reports."""

import hashlib
import os
import uuid
from collections.abc import Generator
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text

from app.core.config import Settings
from app.core.database import build_engine, build_session_factory
from app.main import create_app
from app.modules.ai_analyst.models import ThreatCorrelation
from app.modules.assets.models import Asset
from app.modules.attack_paths.models import (
    AttackPath,
    AttackPathAnalysisRun,
    CrownJewelDesignation,
)
from app.modules.attack_paths.service import execute_attack_path_analysis
from app.modules.evidence.models import EvidenceRecord
from app.modules.graph.models import GraphEdge, GraphNode
from app.modules.graph.sync import sync_workspace_graph
from app.modules.ingestion.models import (
    IngestionArtifact,
    ScanJob,
    ScannerExecution,
    SecurityFinding,
)
from app.modules.investigations.models import Investigation
from app.modules.ml_detection.models import ThreatDetection
from app.modules.simulations.models import SimulationRun
from app.modules.vuln_intel.dedup import upsert_canonical_from_security_finding
from app.modules.vuln_intel.models import VulnerabilityFinding

RUN_INFRA_TESTS = os.getenv("RUN_INFRA_TESTS", "0") == "1"
pytestmark = pytest.mark.skipif(
    not RUN_INFRA_TESTS,
    reason="Set RUN_INFRA_TESTS=1 to run live PostgreSQL Phase 9 integration tests.",
)


def _live_settings(tmp_path: Path) -> Settings:
    return Settings(
        app_env="test",
        log_level="WARNING",
        database_url=os.getenv(
            "DATABASE_URL",
            "postgresql+psycopg://aegisgraph:change_me_local_dev_only@localhost:5434/aegisgraph",
        ),
        redis_url=os.getenv("REDIS_URL", "redis://localhost:6379/0"),
        evidence_storage_dir=str(tmp_path / "evidence"),
        reports_storage_dir=str(tmp_path / "reports"),
        openrouter_api_key=None,
        llm_api_key=None,
    )


@pytest.fixture
def client(tmp_path: Path) -> Generator[TestClient, None, None]:
    settings = _live_settings(tmp_path)
    engine = build_engine(settings.database_url)
    with engine.begin() as conn:
        conn.execute(
            text(
                "TRUNCATE TABLE generated_reports, evidence_custody_events, evidence_records, "
                "investigation_activities, investigation_links, investigations, simulation_runs, "
                "attack_path_remediations, attack_path_chokepoints, attack_path_steps, "
                "attack_paths, attack_path_analysis_runs, crown_jewel_designations, "
                "entry_point_classifications, graph_edges, graph_nodes, graph_sync_runs CASCADE"
            )
        )
    app = create_app(settings_override=settings)
    with TestClient(app) as tc:
        yield tc


def _auth_headers(client: TestClient, email: str, full_name: str) -> dict[str, str]:
    pwd = "Phase9Secure!2026"
    client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": pwd, "full_name": full_name},
    )
    login = client.post("/api/v1/auth/login", json={"email": email, "password": pwd})
    assert login.status_code == 200
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_phase9_simulations_investigations_evidence_reports_e2e(
    client: TestClient,
    tmp_path: Path,
) -> None:
    owner_email = f"p9-owner-{uuid.uuid4().hex[:8]}@example.com"
    analyst_email = f"p9-analyst-{uuid.uuid4().hex[:8]}@example.com"
    viewer_email = f"p9-viewer-{uuid.uuid4().hex[:8]}@example.com"
    outsider_email = f"p9-outsider-{uuid.uuid4().hex[:8]}@example.com"

    owner_h = _auth_headers(client, owner_email, "Phase9 Owner")
    analyst_h = _auth_headers(client, analyst_email, "Phase9 Analyst")
    viewer_h = _auth_headers(client, viewer_email, "Phase9 Viewer")
    outsider_h = _auth_headers(client, outsider_email, "Phase9 Outsider")

    ws_a_id = client.post(
        "/api/v1/workspaces",
        headers=owner_h,
        json={"name": f"Phase9 WS Alpha {uuid.uuid4().hex[:6]}"},
    ).json()["id"]
    ws_b_id = client.post(
        "/api/v1/workspaces",
        headers=outsider_h,
        json={"name": f"Phase9 WS Beta {uuid.uuid4().hex[:6]}"},
    ).json()["id"]

    assert (
        client.post(
            f"/api/v1/workspaces/{ws_a_id}/members",
            headers=owner_h,
            json={"email": analyst_email, "role": "analyst"},
        ).status_code
        == 201
    )
    assert (
        client.post(
            f"/api/v1/workspaces/{ws_a_id}/members",
            headers=owner_h,
            json={"email": viewer_email, "role": "viewer"},
        ).status_code
        == 201
    )

    gw = client.post(
        f"/api/v1/workspaces/{ws_a_id}/assets",
        headers=owner_h,
        json={
            "name": "p9-edge-gateway",
            "asset_type": "cloud_resource",
            "hostname": "gw.p9.local",
            "environment": "production",
            "criticality": "high",
            "tags": ["internet-facing", "dmz"],
        },
    ).json()
    db_asset = client.post(
        f"/api/v1/workspaces/{ws_a_id}/assets",
        headers=owner_h,
        json={
            "name": "p9-crown-ledger-db",
            "asset_type": "database",
            "hostname": "db.p9.local",
            "environment": "production",
            "criticality": "critical",
            "tags": ["crown-jewel", "pii"],
        },
    ).json()

    # Seed finding -> canonical KEV vuln -> graph -> attack path -> shared edge to crown jewel
    settings = _live_settings(tmp_path)
    session_factory = build_session_factory(build_engine(settings.database_url))
    with session_factory() as db:
        ws_uuid = uuid.UUID(ws_a_id)
        gw_uuid = uuid.UUID(gw["id"])
        db_uuid = uuid.UUID(db_asset["id"])

        artifact = IngestionArtifact(
            workspace_id=ws_uuid,
            asset_id=gw_uuid,
            source_type="sbom_upload",
            original_filename="p9.cdx.json",
            content_type="application/json",
            size_bytes=512,
            sha256=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
            sbom_format="cyclonedx",
            validation_status="validated",
        )
        db.add(artifact)
        db.flush()

        scan = ScanJob(
            workspace_id=ws_uuid,
            artifact_id=artifact.id,
            asset_id=gw_uuid,
            scanners_requested=["trivy"],
            status="completed",
        )
        db.add(scan)
        db.flush()

        exec_row = ScannerExecution(
            scan_job_id=scan.id,
            workspace_id=ws_uuid,
            scanner_name="trivy",
            scanner_version="0.77.0",
            status="succeeded",
            findings_count=1,
        )
        db.add(exec_row)
        db.flush()

        sf = SecurityFinding(
            workspace_id=ws_uuid,
            scan_job_id=scan.id,
            scanner_execution_id=exec_row.id,
            artifact_id=artifact.id,
            asset_id=gw_uuid,
            source_scanner="trivy",
            rule_id="CVE-2021-44228",
            title="Log4j RCE on Gateway",
            description="Seeded Log4Shell finding",
            severity="critical",
            package_name="log4j-core",
            package_version="2.14.1",
            cve_ids=["CVE-2021-44228"],
            cwe_ids=["CWE-917"],
            fingerprint=f"p9-fp-{uuid.uuid4().hex}",
        )
        db.add(sf)
        db.flush()
        vuln, _ = upsert_canonical_from_security_finding(db, finding=sf)
        vuln.cvss_score = 10.0
        vuln.epss_probability = 0.97
        vuln.is_kev = True
        vuln.priority_level = "critical"
        vuln.priority_score = 94.0
        db.flush()

        sync_workspace_graph(db, workspace_id=ws_uuid)
        vuln_node = db.scalar(
            select(GraphNode).where(
                GraphNode.workspace_id == ws_uuid,
                GraphNode.entity_type == "vulnerability",
                GraphNode.source_id == str(vuln.id),
            )
        )
        db_node = db.scalar(
            select(GraphNode).where(
                GraphNode.workspace_id == ws_uuid,
                GraphNode.node_key == f"asset:{db_uuid}",
            )
        )
        assert vuln_node is not None and db_node is not None
        db.add(
            GraphEdge(
                workspace_id=ws_uuid,
                source_node_id=vuln_node.id,
                target_node_id=db_node.id,
                relationship_type="CONNECTS_TO",
                classification="observed",
                confidence=0.9,
                provenance_source="phase9_test",
                evidence_ref="net:gw-to-db",
                metadata_json={},
            )
        )
        db.flush()
        db.add(
            CrownJewelDesignation(
                workspace_id=ws_uuid,
                graph_node_id=db_node.id,
                asset_id=db_uuid,
                node_key=db_node.node_key,
                display_name=db_asset["name"],
                designation_source="manual",
                is_crown_jewel=True,
                sensitivity_tier="tier_1",
                business_impact_note="Primary ledger",
                evidence_json={},
            )
        )
        ap_run = AttackPathAnalysisRun(workspace_id=ws_uuid, status="queued", max_hops=5)
        db.add(ap_run)
        db.flush()
        execute_attack_path_analysis(db, run=ap_run)
        db.commit()

        baseline_node_ct = int(
            db.scalar(select(func.count(GraphNode.id)).where(GraphNode.workspace_id == ws_uuid))
            or 0
        )
        baseline_edge_ct = int(
            db.scalar(select(func.count(GraphEdge.id)).where(GraphEdge.workspace_id == ws_uuid))
            or 0
        )
        baseline_asset_ct = int(
            db.scalar(select(func.count(Asset.id)).where(Asset.workspace_id == ws_uuid)) or 0
        )
        vuln_id_str = str(vuln.id)

    # 1. Simulation options + non-destructive execution
    opts = client.get(f"/api/v1/workspaces/{ws_a_id}/simulations/options", headers=owner_h)
    assert opts.status_code == 200
    assert len(opts.json()["assets"]) >= 2

    # Viewer cannot run simulation (RBAC 403), can read
    assert (
        client.post(
            f"/api/v1/workspaces/{ws_a_id}/simulations",
            headers=viewer_h,
            json={
                "name": "Denied Viewer Sim",
                "scenario_type": "remediate_vulnerabilities",
                "proposed_changes": {"cve_ids": ["CVE-2021-44228"]},
            },
        ).status_code
        == 403
    )

    sim_resp = client.post(
        f"/api/v1/workspaces/{ws_a_id}/simulations",
        headers=owner_h,
        json={
            "name": "Patch Log4Shell What-If",
            "scenario_type": "remediate_vulnerabilities",
            "proposed_changes": {"cve_ids": ["CVE-2021-44228"], "max_hops": 5},
        },
    )
    assert sim_resp.status_code == 201
    sim_data = sim_resp.json()
    assert sim_data["status"] == "completed"
    assert sim_data["delta_summary_json"]["is_simulated"] is True
    assert sim_data["delta_summary_json"]["baseline_path_count"] >= 1
    assert sim_data["delta_summary_json"]["paths_eliminated_count"] >= 1
    assert sim_data["delta_summary_json"]["risk_reduction_pct"] > 0

    # Assert production DB tables were NOT modified by simulation
    with session_factory() as db:
        ws_uuid = uuid.UUID(ws_a_id)
        assert (
            int(
                db.scalar(select(func.count(GraphNode.id)).where(GraphNode.workspace_id == ws_uuid))
                or 0
            )
            == baseline_node_ct
        )
        assert (
            int(
                db.scalar(select(func.count(GraphEdge.id)).where(GraphEdge.workspace_id == ws_uuid))
                or 0
            )
            == baseline_edge_ct
        )
        assert (
            int(db.scalar(select(func.count(Asset.id)).where(Asset.workspace_id == ws_uuid)) or 0)
            == baseline_asset_ct
        )

    # 2. Investigations CRUD, linking, AI summary, and cross-workspace block
    inv_resp = client.post(
        f"/api/v1/workspaces/{ws_a_id}/investigations",
        headers=owner_h,
        json={
            "title": "INC-P9: Log4Shell Gateway Exposure",
            "description": "Investigating KEV vulnerability and modeled exposure.",
            "severity": "critical",
            "priority": "p1",
        },
    )
    assert inv_resp.status_code == 201
    inv_id = inv_resp.json()["id"]

    for etype, eid in [
        ("asset", gw["id"]),
        ("vulnerability", vuln_id_str),
        ("simulation", sim_data["id"]),
    ]:
        lnk_r = client.post(
            f"/api/v1/workspaces/{ws_a_id}/investigations/{inv_id}/links",
            headers=owner_h,
            json={"entity_type": etype, "entity_id": eid},
        )
        assert lnk_r.status_code == 201

    assert (
        client.post(
            f"/api/v1/workspaces/{ws_a_id}/investigations/{inv_id}/notes",
            headers=owner_h,
            json={"note": "Confirmed vulnerable dependency via Trivy SBOM artifact."},
        ).status_code
        == 201
    )

    # Authorization on AI summary: Viewer (403), cross-workspace outsider (404), Analyst (200)
    viewer_ai = client.post(
        f"/api/v1/workspaces/{ws_a_id}/investigations/{inv_id}/ai-summary",
        headers=viewer_h,
    )
    assert viewer_ai.status_code == 403

    outsider_ai = client.post(
        f"/api/v1/workspaces/{ws_a_id}/investigations/{inv_id}/ai-summary",
        headers=outsider_h,
    )
    assert outsider_ai.status_code == 404

    analyst_ai = client.post(
        f"/api/v1/workspaces/{ws_a_id}/investigations/{inv_id}/ai-summary",
        headers=analyst_h,
    )
    assert analyst_ai.status_code == 200
    assert "Verified & Observed Evidence" in analyst_ai.json()["summary"]

    ai_sum = client.post(
        f"/api/v1/workspaces/{ws_a_id}/investigations/{inv_id}/ai-summary",
        headers=owner_h,
    )
    assert ai_sum.status_code == 200
    assert "Verified & Observed Evidence" in ai_sum.json()["summary"]

    upd_inv = client.patch(
        f"/api/v1/workspaces/{ws_a_id}/investigations/{inv_id}",
        headers=owner_h,
        json={"status": "contained", "remediation_decision": "Deploy log4j-core 2.17.1 patch."},
    )
    assert upd_inv.status_code == 200
    assert upd_inv.json()["status"] == "contained"

    # Cross-workspace outsider blocked (403/404)
    assert client.get(
        f"/api/v1/workspaces/{ws_a_id}/investigations/{inv_id}", headers=outsider_h
    ).status_code in (403, 404)
    assert (
        client.get(
            f"/api/v1/workspaces/{ws_b_id}/investigations/{inv_id}", headers=outsider_h
        ).status_code
        == 404
    )

    # 3. Evidence Management: block executable, allow JSON, verify SHA-256 & custody trail
    bad_ev = client.post(
        f"/api/v1/workspaces/{ws_a_id}/evidence/upload",
        headers=owner_h,
        data={"title": "Malicious EXE"},
        files={"file": ("malware.exe", b"MZ\x90\x00test", "application/octet-stream")},
    )
    assert bad_ev.status_code == 422

    ev_bytes = b'{"host":"p9-edge-gateway","port":443,"cve":"CVE-2021-44228"}'
    good_ev = client.post(
        f"/api/v1/workspaces/{ws_a_id}/evidence/upload",
        headers=owner_h,
        data={
            "title": "Gateway Probe Snapshot",
            "evidence_type": "config_snapshot",
            "classification": "verified_observation",
            "investigation_id": inv_id,
        },
        files={"file": ("probe.json", ev_bytes, "application/json")},
    )
    assert good_ev.status_code == 201
    ev_id = good_ev.json()["id"]
    assert good_ev.json()["sha256_hash"] == hashlib.sha256(ev_bytes).hexdigest()

    ver_ev = client.post(f"/api/v1/workspaces/{ws_a_id}/evidence/{ev_id}/verify", headers=owner_h)
    assert ver_ev.status_code == 200
    assert ver_ev.json()["matched"] is True

    dl_ev = client.get(f"/api/v1/workspaces/{ws_a_id}/evidence/{ev_id}/download", headers=owner_h)
    assert dl_ev.status_code == 200
    assert dl_ev.content == ev_bytes
    assert dl_ev.headers.get("x-content-type-options") == "nosniff"

    det_ev = client.get(f"/api/v1/workspaces/{ws_a_id}/evidence/{ev_id}", headers=owner_h)
    actions = [e["action"] for e in det_ev.json()["custody_events"]]
    assert "collected" in actions
    assert "integrity_verified" in actions
    assert "downloaded" in actions

    # Cross-workspace association and report-template guards
    ws_b_inv = client.post(
        f"/api/v1/workspaces/{ws_b_id}/investigations",
        headers=outsider_h,
        json={
            "title": "Cross-Workspace Investigation",
            "description": "Should not be usable in Workspace A.",
        },
    ).json()["id"]
    cross_sim = client.post(
        f"/api/v1/workspaces/{ws_a_id}/simulations",
        headers=owner_h,
        json={
            "name": "Cross-Workspace Guard",
            "scenario_type": "isolate_asset",
            "investigation_id": ws_b_inv,
            "proposed_changes": {"isolate_asset_ids": []},
        },
    )
    assert cross_sim.status_code == 404

    missing_inv_report = client.post(
        f"/api/v1/workspaces/{ws_a_id}/reports",
        headers=owner_h,
        json={"report_type": "investigation_report", "report_format": "json"},
    )
    assert missing_inv_report.status_code == 422

    cross_inv_report = client.post(
        f"/api/v1/workspaces/{ws_a_id}/reports",
        headers=owner_h,
        json={
            "report_type": "investigation_report",
            "report_format": "json",
            "investigation_id": ws_b_inv,
        },
    )
    assert cross_inv_report.status_code == 404

    cross_evidence = client.post(
        f"/api/v1/workspaces/{ws_a_id}/evidence/upload",
        headers=owner_h,
        data={
            "title": "Cross Workspace Evidence",
            "investigation_id": ws_b_inv,
        },
        files={"file": ("probe.json", b"{}", "application/json")},
    )
    assert cross_evidence.status_code == 404

    invalid_reference = client.post(
        f"/api/v1/workspaces/{ws_a_id}/evidence/reference",
        headers=owner_h,
        json={
            "title": "Invalid Canonical Reference",
            "source_ref_type": "unsupported_type",
            "source_ref_id": str(uuid.uuid4()),
        },
    )
    assert invalid_reference.status_code == 422

    # 4. Reporting Engine across all 7 report types + PDF/JSON downloads
    for rtype in (
        "workspace_posture",
        "vulnerability_remediation",
        "attack_path_exposure",
        "threat_detection_analytics",
        "threat_intel_correlation",
        "investigation_report",
        "simulation_comparison",
    ):
        rep = client.post(
            f"/api/v1/workspaces/{ws_a_id}/reports",
            headers=owner_h,
            json={
                "report_type": rtype,
                "report_format": "pdf",
                "investigation_id": inv_id if rtype == "investigation_report" else None,
                "simulation_id": sim_data["id"] if rtype == "simulation_comparison" else None,
            },
        )
        assert rep.status_code == 201, rep.text
        rep_id = rep.json()["id"]
        assert rep.json()["status"] == "completed"
        pdf_dl = client.get(
            f"/api/v1/workspaces/{ws_a_id}/reports/{rep_id}/download?format=pdf",
            headers=viewer_h,
        )
        assert pdf_dl.status_code == 200
        assert pdf_dl.content.startswith(b"%PDF-")

        json_dl = client.get(
            f"/api/v1/workspaces/{ws_a_id}/reports/{rep_id}/download?format=json",
            headers=viewer_h,
        )
        assert json_dl.status_code == 200
        assert json_dl.json()["metadata"]["report_type"] == rtype

    # Viewer cannot generate a report
    assert (
        client.post(
            f"/api/v1/workspaces/{ws_a_id}/reports",
            headers=viewer_h,
            json={"report_type": "workspace_posture", "report_format": "json"},
        ).status_code
        == 403
    )


def test_evidence_upload_size_limit_and_partial_cleanup_integration(tmp_path: Path) -> None:
    """Verify HTTP 413 size enforcement, disk cleanup, and zero orphaned DB records on failure."""
    settings = Settings(
        app_env="test",
        log_level="WARNING",
        database_url=os.getenv(
            "DATABASE_URL",
            "postgresql+psycopg://aegisgraph:change_me_local_dev_only@localhost:5434/aegisgraph",
        ),
        redis_url=os.getenv("REDIS_URL", "redis://localhost:6379/0"),
        evidence_storage_dir=str(tmp_path / "evidence"),
        reports_storage_dir=str(tmp_path / "reports"),
        max_evidence_upload_bytes=1024,
    )
    app = create_app(settings_override=settings)
    with TestClient(app) as tc:
        owner_email = f"ev-stream-{uuid.uuid4().hex[:8]}@example.com"
        owner_h = _auth_headers(tc, owner_email, "Stream Owner")
        ws_id = tc.post(
            "/api/v1/workspaces",
            headers=owner_h,
            json={"name": f"Stream WS {uuid.uuid4().hex[:6]}"},
        ).json()["id"]

        # Below configured 1024-byte limit succeeds
        ok_bytes = b'{"ok":true}'
        ok_resp = tc.post(
            f"/api/v1/workspaces/{ws_id}/evidence/upload",
            headers=owner_h,
            data={"title": "Within Limit JSON"},
            files={"file": ("within.json", ok_bytes, "application/json")},
        )
        assert ok_resp.status_code == 201
        assert ok_resp.json()["sha256_hash"] == hashlib.sha256(ok_bytes).hexdigest()

        # Above 1024-byte limit fails mid-stream with 413 and leaves zero partial files or DB rows
        too_big = b"x" * 2048
        big_resp = tc.post(
            f"/api/v1/workspaces/{ws_id}/evidence/upload",
            headers=owner_h,
            data={"title": "Oversized Payload"},
            files={"file": ("oversized.log", too_big, "text/plain")},
        )
        assert big_resp.status_code == 413

        # Post-streaming association error (404 missing investigation) cleans up .tmp staging file
        missing_inv_resp = tc.post(
            f"/api/v1/workspaces/{ws_id}/evidence/upload",
            headers=owner_h,
            data={"title": "Missing Inv Cleanup", "investigation_id": str(uuid.uuid4())},
            files={"file": ("cleanup.log", ok_bytes, "text/plain")},
        )
        assert missing_inv_resp.status_code == 404

        tmp_staging = tmp_path / "evidence" / ".tmp"
        assert list(tmp_staging.glob("*")) == []
        ws_files = list((tmp_path / "evidence" / ws_id).glob("*"))
        assert len(ws_files) == 1  # Strictly only the single valid upload persisted on disk

        session_factory = build_session_factory(build_engine(settings.database_url))
        with session_factory() as db:
            ev_count = int(
                db.scalar(
                    select(func.count(EvidenceRecord.id)).where(
                        EvidenceRecord.workspace_id == uuid.UUID(ws_id)
                    )
                )
                or 0
            )
            assert ev_count == 1  # Strictly only the valid upload persisted


def test_report_period_boundaries_across_all_supported_sections(
    client: TestClient,
    tmp_path: Path,
) -> None:
    """Verify exact inclusive start/end boundaries, out-of-range exclusion, and TZ equivalence."""
    owner_email = f"p9-period-{uuid.uuid4().hex[:8]}@example.com"
    owner_h = _auth_headers(client, owner_email, "Period Owner")
    ws_id = client.post(
        "/api/v1/workspaces",
        headers=owner_h,
        json={"name": f"Period WS {uuid.uuid4().hex[:6]}"},
    ).json()["id"]
    ws_uuid = uuid.UUID(ws_id)

    t_start = datetime(2026, 12, 10, 10, 0, 0, tzinfo=UTC)
    t_mid = datetime(2026, 12, 10, 12, 0, 0, tzinfo=UTC)
    t_end = datetime(2026, 12, 10, 18, 0, 0, tzinfo=UTC)
    t_before = t_start - timedelta(seconds=1)
    t_after = t_end + timedelta(seconds=1)

    settings = _live_settings(tmp_path)
    session_factory = build_session_factory(build_engine(settings.database_url))

    with session_factory() as db:
        gw = Asset(
            workspace_id=ws_uuid,
            name="period-gw",
            asset_type="application",
            environment="production",
            criticality="high",
            tags=[],
        )
        db.add(gw)
        db.flush()

        n1 = GraphNode(
            workspace_id=ws_uuid,
            node_key=f"asset:{gw.id}",
            entity_type="asset",
            display_name="period-gw",
            source_table="assets",
            source_id=str(gw.id),
            attributes_json={},
            provenance_json={},
        )
        db.add(n1)
        db.flush()

        ap_run = AttackPathAnalysisRun(workspace_id=ws_uuid, status="completed", max_hops=4)
        db.add(ap_run)
        db.flush()

        # Seed 5 records across all 6 period-filtered tables: before, @start, mid, @end, after
        labels_and_times = [
            ("before", t_before),
            ("at_start", t_start),
            ("mid", t_mid),
            ("at_end", t_end),
            ("after", t_after),
        ]
        for tag, ts in labels_and_times:
            db.add(
                VulnerabilityFinding(
                    workspace_id=ws_uuid,
                    asset_id=gw.id,
                    fingerprint=f"fp-{tag}-{uuid.uuid4().hex[:6]}",
                    primary_scanner="trivy",
                    title=f"Vuln {tag}",
                    primary_cve_id=f"CVE-2026-000{labels_and_times.index((tag, ts)) + 1}",
                    scanner_severity="high",
                    priority_level="high",
                    priority_score=75.0,
                    created_at=ts,
                )
            )
            db.add(
                ThreatDetection(
                    workspace_id=ws_uuid,
                    asset_id=gw.id,
                    fingerprint=f"det-{tag}-{uuid.uuid4().hex[:6]}",
                    detection_source="isolation_forest",
                    signal_kind="unsupervised_anomaly",
                    title=f"Det {tag}",
                    description="Period test detection",
                    severity="high",
                    anomaly_score=0.88,
                    confidence=0.9,
                    aegis_risk_score=70.0,
                    evidence_json={},
                    feature_attributions_json=[],
                    correlated_cves_json=[],
                    created_at=ts,
                )
            )
            db.add(
                ThreatCorrelation(
                    workspace_id=ws_uuid,
                    correlation_fingerprint=f"corr-{tag}-{uuid.uuid4().hex[:6]}",
                    correlation_type="kev_exposure",
                    title=f"Corr {tag}",
                    summary="Period test correlation",
                    severity="high",
                    confidence=0.85,
                    evidence_classification="verified_intelligence",
                    status="active",
                    cve_ids_json=[],
                    mitre_technique_ids_json=[],
                    threat_actors_json=[],
                    evidence_refs_json=[],
                    provenance_json={},
                    created_at=ts,
                )
            )
            db.add(
                AttackPath(
                    workspace_id=ws_uuid,
                    analysis_run_id=ap_run.id,
                    path_signature=f"sig-{tag}-{uuid.uuid4().hex[:6]}",
                    title=f"Path {tag}",
                    entry_node_id=n1.id,
                    target_node_id=n1.id,
                    entry_display_name="period-gw",
                    target_display_name="period-gw",
                    hop_count=2,
                    overall_risk_score=78.0,
                    risk_level="high",
                    confidence_score=0.9,
                    evidence_coverage_pct=85.0,
                    path_classification="evidence_supported",
                    created_at=ts,
                )
            )
            db.add(
                Investigation(
                    workspace_id=ws_uuid,
                    title=f"Inv {tag}",
                    description="Period test investigation",
                    severity="high",
                    priority="p2",
                    status="open",
                    created_at=ts,
                )
            )
            db.add(
                SimulationRun(
                    workspace_id=ws_uuid,
                    name=f"Sim {tag}",
                    scenario_type="isolate_asset",
                    proposed_changes_json={},
                    status="completed",
                    delta_summary_json={"risk_reduction_pct": 10.0},
                    created_at=ts,
                )
            )
        db.commit()

    # Invalid period (end < start) returns 422
    bad_period = client.post(
        f"/api/v1/workspaces/{ws_id}/reports",
        headers=owner_h,
        json={
            "report_type": "workspace_posture",
            "report_format": "json",
            "period_start": t_end.isoformat(),
            "period_end": t_start.isoformat(),
        },
    )
    assert bad_period.status_code == 422

    # 1. Exact UTC boundaries include at_start, mid, at_end (count == 3) and exclude before/after
    rep_utc = client.post(
        f"/api/v1/workspaces/{ws_id}/reports",
        headers=owner_h,
        json={
            "report_type": "workspace_posture",
            "report_format": "json",
            "period_start": t_start.isoformat(),
            "period_end": t_end.isoformat(),
        },
    )
    assert rep_utc.status_code == 201, rep_utc.text
    c_utc = rep_utc.json()["content_json"]
    assert c_utc["verified_facts"]["summary_metrics"]["vulnerabilities_total"] == 3
    assert c_utc["verified_facts"]["summary_metrics"]["open_investigations"] == 3
    assert c_utc["inferred_signals"]["attack_paths_count"] == 3
    assert c_utc["inferred_signals"]["ml_detections_count"] == 3
    assert c_utc["simulated_results"]["latest_simulation"]["name"] == "Sim at_end"

    # Also verify threat_intel_correlation report respects the same exact boundaries (count == 3)
    rep_corr = client.post(
        f"/api/v1/workspaces/{ws_id}/reports",
        headers=owner_h,
        json={
            "report_type": "threat_intel_correlation",
            "report_format": "json",
            "period_start": t_start.isoformat(),
            "period_end": t_end.isoformat(),
        },
    )
    assert rep_corr.status_code == 201
    verified_corrs = rep_corr.json()["content_json"]["verified_facts"]["verified_correlations"]
    corr_titles = {r["title"] for r in verified_corrs}
    assert corr_titles == {"Corr at_start", "Corr mid", "Corr at_end"}

    # 2. Equivalent +05:30 timezone-offset bounds produce identical results
    ist = timezone(timedelta(hours=5, minutes=30))
    rep_offset = client.post(
        f"/api/v1/workspaces/{ws_id}/reports",
        headers=owner_h,
        json={
            "report_type": "workspace_posture",
            "report_format": "json",
            "period_start": t_start.astimezone(ist).isoformat(),
            "period_end": t_end.astimezone(ist).isoformat(),
        },
    )
    assert rep_offset.status_code == 201
    c_off = rep_offset.json()["content_json"]
    assert c_off["verified_facts"]["summary_metrics"]["vulnerabilities_total"] == 3
    assert c_off["verified_facts"]["summary_metrics"]["open_investigations"] == 3
    assert c_off["inferred_signals"]["attack_paths_count"] == 3
    assert c_off["inferred_signals"]["ml_detections_count"] == 3

    # 3. Omitted period bounds include all 5 records across every section
    rep_all = client.post(
        f"/api/v1/workspaces/{ws_id}/reports",
        headers=owner_h,
        json={"report_type": "workspace_posture", "report_format": "json"},
    )
    assert rep_all.status_code == 201
    c_all = rep_all.json()["content_json"]
    assert c_all["verified_facts"]["summary_metrics"]["vulnerabilities_total"] == 5
    assert c_all["verified_facts"]["summary_metrics"]["open_investigations"] == 5
    assert c_all["inferred_signals"]["attack_paths_count"] == 5
    assert c_all["inferred_signals"]["ml_detections_count"] == 5
    assert c_all["simulated_results"]["latest_simulation"]["name"] == "Sim after"
