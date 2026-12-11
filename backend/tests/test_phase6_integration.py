"""End-to-end integration tests for Phase 6A Attack Path Analysis & Risk Engine."""

import os
import uuid
from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.core.config import Settings
from app.core.database import build_engine, build_session_factory
from app.main import create_app
from app.modules.attack_paths.tasks import run_attack_path_analysis_task  # noqa: F401
from app.modules.graph.models import GraphEdge, GraphNode
from app.modules.graph.sync import sync_workspace_graph
from app.modules.ingestion.models import (
    AssetPackage,
    IngestionArtifact,
    ScanJob,
    ScannerExecution,
    SecurityFinding,
)
from app.modules.vuln_intel.dedup import upsert_canonical_from_security_finding
from app.modules.workspaces.models import WorkspaceMembership

RUN_INFRA_TESTS = os.getenv("RUN_INFRA_TESTS", "0") == "1"
pytestmark = pytest.mark.skipif(
    not RUN_INFRA_TESTS,
    reason="Set RUN_INFRA_TESTS=1 to run live PostgreSQL Phase 6 integration tests.",
)


def _live_settings() -> Settings:
    return Settings(
        app_env="test",
        log_level="WARNING",
        database_url=os.getenv(
            "DATABASE_URL",
            "postgresql+psycopg://aegisgraph:change_me_local_dev_only@localhost:5434/aegisgraph",
        ),
        redis_url=os.getenv("REDIS_URL", "redis://localhost:6379/0"),
    )


@pytest.fixture
def client() -> Generator[TestClient, None, None]:
    settings = _live_settings()
    engine = build_engine(settings.database_url)
    with engine.begin() as conn:
        conn.execute(
            text(
                "TRUNCATE TABLE attack_path_remediations, attack_path_chokepoints, "
                "attack_path_steps, attack_paths, attack_path_analysis_runs, "
                "crown_jewel_designations, entry_point_classifications, "
                "graph_edges, graph_nodes, graph_sync_runs CASCADE"
            )
        )
    app = create_app(settings_override=settings)
    with TestClient(app) as tc:
        yield tc


def _auth_headers(client: TestClient, email: str, full_name: str) -> dict[str, str]:
    pwd = "Phase6AttackPath!2026"
    client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": pwd, "full_name": full_name},
    )
    login = client.post("/api/v1/auth/login", json={"email": email, "password": pwd})
    assert login.status_code == 200
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_attack_path_discovery_scoring_chokepoints_remediation_rbac_and_isolation(
    client: TestClient,
) -> None:
    owner_email = f"p6-owner-{uuid.uuid4().hex[:8]}@example.com"
    viewer_email = f"p6-viewer-{uuid.uuid4().hex[:8]}@example.com"
    outsider_email = f"p6-outsider-{uuid.uuid4().hex[:8]}@example.com"

    owner_headers = _auth_headers(client, owner_email, "Phase6 Owner")
    viewer_headers = _auth_headers(client, viewer_email, "Phase6 Viewer")
    outsider_headers = _auth_headers(client, outsider_email, "Phase6 Outsider")

    ws_resp = client.post(
        "/api/v1/workspaces",
        headers=owner_headers,
        json={"name": f"Phase6 Workspace {uuid.uuid4().hex[:6]}"},
    )
    assert ws_resp.status_code == 201
    ws_id = ws_resp.json()["id"]

    ws_other = client.post(
        "/api/v1/workspaces",
        headers=outsider_headers,
        json={"name": f"Phase6 Isolated {uuid.uuid4().hex[:6]}"},
    )
    assert ws_other.status_code == 201
    ws_other_id = ws_other.json()["id"]

    add_viewer = client.post(
        f"/api/v1/workspaces/{ws_id}/members",
        headers=owner_headers,
        json={"email": viewer_email, "role": "viewer"},
    )
    assert add_viewer.status_code == 201

    # 1. Create assets:
    # - gateway: explicitly tagged internet-facing
    # - ip_only_prod: prod server with IP, NO tags/vulns (not entry point or crown jewel)
    # - crown_db: database explicitly designated crown jewel via API
    gateway = client.post(
        f"/api/v1/workspaces/{ws_id}/assets",
        headers=owner_headers,
        json={
            "name": "public-edge-api",
            "asset_type": "application",
            "hostname": "api.edge.internal",
            "ip_address": "203.0.113.10",
            "environment": "production",
            "criticality": "high",
            "tags": ["internet-facing", "ingress"],
        },
    ).json()

    ip_only_prod = client.post(
        f"/api/v1/workspaces/{ws_id}/assets",
        headers=owner_headers,
        json={
            "name": "internal-billing-worker",
            "asset_type": "server",
            "ip_address": "10.20.30.40",
            "environment": "production",
            "criticality": "medium",
            "tags": ["internal"],
        },
    ).json()

    crown_db = client.post(
        f"/api/v1/workspaces/{ws_id}/assets",
        headers=owner_headers,
        json={
            "name": "core-customer-postgres",
            "asset_type": "database",
            "ip_address": "10.20.99.5",
            "environment": "production",
            "criticality": "critical",
            "tags": ["postgres"],
        },
    ).json()

    # 2. Seed shared package + KEV CVE linking gateway -> pkg -> CVE -> crown_db
    settings = _live_settings()
    engine = build_engine(settings.database_url)
    session_factory = build_session_factory(engine)
    db = session_factory()
    try:
        ws_uuid = uuid.UUID(ws_id)
        gw_uuid = uuid.UUID(gateway["id"])
        db_uuid = uuid.UUID(crown_db["id"])
        owner_uid = db.query(WorkspaceMembership).filter_by(workspace_id=ws_uuid).first().user_id

        art = IngestionArtifact(
            workspace_id=ws_uuid,
            asset_id=gw_uuid,
            uploaded_by=owner_uid,
            source_type="sbom_upload",
            original_filename="bom.json",
            size_bytes=512,
            sha256=uuid.uuid4().hex + uuid.uuid4().hex,
            validation_status="validated",
        )
        db.add(art)
        db.flush()

        scan = ScanJob(
            workspace_id=ws_uuid,
            asset_id=gw_uuid,
            artifact_id=art.id,
            created_by=owner_uid,
            scanners_requested=["trivy"],
            status="completed",
            total_findings=2,
        )
        db.add(scan)
        db.flush()

        exe = ScannerExecution(
            scan_job_id=scan.id,
            workspace_id=ws_uuid,
            scanner_name="trivy",
            scanner_version="0.77.0",
            status="succeeded",
            findings_count=2,
        )
        db.add(exe)
        db.flush()

        db.add(
            AssetPackage(
                workspace_id=ws_uuid,
                asset_id=gw_uuid,
                scan_job_id=scan.id,
                artifact_id=art.id,
                name="log4j-core",
                version="2.14.1",
                ecosystem="maven",
                source_format="cyclonedx",
            )
        )
        db.add(
            AssetPackage(
                workspace_id=ws_uuid,
                asset_id=db_uuid,
                scan_job_id=scan.id,
                artifact_id=art.id,
                name="log4j-core",
                version="2.14.1",
                ecosystem="maven",
                source_format="cyclonedx",
            )
        )

        sf_gw = SecurityFinding(
            workspace_id=ws_uuid,
            asset_id=gw_uuid,
            artifact_id=art.id,
            scan_job_id=scan.id,
            scanner_execution_id=exe.id,
            source_scanner="trivy",
            rule_id="CVE-2021-44228",
            title="Log4Shell RCE",
            severity="critical",
            package_name="log4j-core",
            package_version="2.14.1",
            cve_ids=["CVE-2021-44228"],
            cwe_ids=["CWE-917"],
            fingerprint=f"p6-gw-{uuid.uuid4().hex[:12]}",
        )
        sf_db = SecurityFinding(
            workspace_id=ws_uuid,
            asset_id=db_uuid,
            artifact_id=art.id,
            scan_job_id=scan.id,
            scanner_execution_id=exe.id,
            source_scanner="trivy",
            rule_id="CVE-2021-44228",
            title="Log4Shell RCE on DB exporter",
            severity="critical",
            package_name="log4j-core",
            package_version="2.14.1",
            cve_ids=["CVE-2021-44228"],
            cwe_ids=["CWE-917"],
            fingerprint=f"p6-db-{uuid.uuid4().hex[:12]}",
        )
        db.add_all([sf_gw, sf_db])
        db.flush()

        v_gw, _ = upsert_canonical_from_security_finding(db, finding=sf_gw)
        v_db, _ = upsert_canonical_from_security_finding(db, finding=sf_db)
        for v in (v_gw, v_db):
            v.is_kev = True
            v.cvss_score = 10.0
            v.epss_probability = 0.97
            v.priority_score = 94.0
            v.priority_level = "critical"
            v.mitre_technique_ids = ["T1190"]
        db.commit()

        # Sync graph + add observed ACCESSES edge so >=2 distinct paths exist
        sync_workspace_graph(db, workspace_id=ws_uuid, triggered_by=owner_uid)
        gw_key = f"asset:{gw_uuid}"
        db_key = f"asset:{db_uuid}"
        gw_node = db.query(GraphNode).filter_by(workspace_id=ws_uuid, node_key=gw_key).one()
        db_node = db.query(GraphNode).filter_by(workspace_id=ws_uuid, node_key=db_key).one()
        db.add(
            GraphEdge(
                workspace_id=ws_uuid,
                source_node_id=gw_node.id,
                target_node_id=db_node.id,
                relationship_type="ACCESSES",
                classification="observed",
                confidence=0.95,
                provenance_source="service_account_acl",
                evidence_ref="acl:gateway-to-db",
            )
        )
        db.commit()
    finally:
        db.close()

    # 3. Auto-detect entry points -> gateway detected, ip_only_prod NOT detected by IP alone
    detect_resp = client.post(
        f"/api/v1/workspaces/{ws_id}/attack-paths/entry-points/detect",
        headers=owner_headers,
    )
    assert detect_resp.status_code == 200
    eps = detect_resp.json()
    ep_keys = {e["node_key"] for e in eps if e["is_entry_point"]}
    assert f"asset:{gateway['id']}" in ep_keys
    assert f"asset:{ip_only_prod['id']}" not in ep_keys

    # 4. Crown jewels: prod-only server is NOT auto-classified as crown jewel
    cj_list_before = client.get(
        f"/api/v1/workspaces/{ws_id}/attack-paths/crown-jewels",
        headers=viewer_headers,
    )
    assert cj_list_before.status_code == 200
    assert f"asset:{ip_only_prod['id']}" not in {
        c["node_key"] for c in cj_list_before.json() if c["is_crown_jewel"]
    }

    # Viewer cannot designate crown jewel (RBAC)
    viewer_cj_attempt = client.put(
        f"/api/v1/workspaces/{ws_id}/attack-paths/crown-jewels/asset:{crown_db['id']}",
        headers=viewer_headers,
        json={
            "is_crown_jewel": True,
            "sensitivity_tier": "tier_1",
            "business_impact_note": "Unauthorized change.",
        },
    )
    assert viewer_cj_attempt.status_code == 403

    # Owner designates core-customer-postgres as tier_1 crown jewel
    cj_resp = client.put(
        f"/api/v1/workspaces/{ws_id}/attack-paths/crown-jewels/asset:{crown_db['id']}",
        headers=owner_headers,
        json={
            "is_crown_jewel": True,
            "sensitivity_tier": "tier_1",
            "business_impact_note": "Primary PII and financial transaction store.",
        },
    )
    assert cj_resp.status_code == 200
    assert cj_resp.json()["is_crown_jewel"] is True

    # 5. Viewer cannot run analysis; Owner runs bounded analysis
    assert (
        client.post(
            f"/api/v1/workspaces/{ws_id}/attack-paths/analyze",
            headers=viewer_headers,
            json={"max_hops": 5},
        ).status_code
        == 403
    )

    analyze_resp = client.post(
        f"/api/v1/workspaces/{ws_id}/attack-paths/analyze",
        headers=owner_headers,
        json={"max_hops": 5, "max_paths_per_pair": 5, "include_inferred": True},
    )
    assert analyze_resp.status_code == 200
    run_data = analyze_resp.json()
    assert run_data["status"] == "completed"
    assert run_data["candidate_path_count"] >= 2

    # 6. Dashboard, path listing, detail, explanation, risk breakdown, chokepoints & remediations
    dash = client.get(
        f"/api/v1/workspaces/{ws_id}/attack-paths/dashboard",
        headers=viewer_headers,
    )
    assert dash.status_code == 200
    dash_json = dash.json()
    assert dash_json["candidate_paths_count"] >= 2
    assert dash_json["exposed_entry_points_count"] >= 1
    assert dash_json["crown_jewels_count"] == 1
    assert dash_json["crown_jewels_at_risk_count"] == 1
    assert "CVSS" in dash_json["score_disclaimer"]

    paths_resp = client.get(
        f"/api/v1/workspaces/{ws_id}/attack-paths",
        headers=viewer_headers,
    )
    assert paths_resp.status_code == 200
    items = paths_resp.json()["items"]
    assert len(items) >= 2
    top_path_id = items[0]["id"]

    scores = [p["overall_risk_score"] for p in items]
    assert scores == sorted(scores, reverse=True)

    detail = client.get(
        f"/api/v1/workspaces/{ws_id}/attack-paths/{top_path_id}",
        headers=viewer_headers,
    )
    assert detail.status_code == 200
    d_json = detail.json()
    assert len(d_json["steps"]) >= 1
    assert "narrative" in d_json["explanation_json"]

    expl = client.get(
        f"/api/v1/workspaces/{ws_id}/attack-paths/{top_path_id}/explanation",
        headers=viewer_headers,
    )
    assert expl.status_code == 200
    assert expl.json()["disclaimer"]

    rb = client.get(
        f"/api/v1/workspaces/{ws_id}/attack-paths/{top_path_id}/risk-breakdown",
        headers=viewer_headers,
    )
    assert rb.status_code == 200
    assert rb.json()["methodology_version"] == "ap-risk-v1.0"
    assert "vulnerability_exploitation" in rb.json()["score_breakdown"]["components"]

    chokepoints = client.get(
        f"/api/v1/workspaces/{ws_id}/attack-paths/chokepoints",
        headers=viewer_headers,
    )
    assert chokepoints.status_code == 200
    assert len(chokepoints.json()) >= 1

    rems = client.get(
        f"/api/v1/workspaces/{ws_id}/attack-paths/remediations",
        headers=viewer_headers,
    )
    assert rems.status_code == 200
    rem_categories = {r["recommendation_category"] for r in rems.json()}
    assert "evidence_supported" in rem_categories

    # 7. Cross-workspace tenant isolation -> non-enumerating 404
    assert (
        client.get(
            f"/api/v1/workspaces/{ws_other_id}/attack-paths/{top_path_id}",
            headers=outsider_headers,
        ).status_code
        == 404
    )
    assert (
        client.get(
            f"/api/v1/workspaces/{ws_id}/attack-paths",
            headers=outsider_headers,
        ).status_code
        == 404
    )
