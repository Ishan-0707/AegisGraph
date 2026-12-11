"""Phase 5 integration tests: graph persistence, sync idempotency, analytics, RBAC & isolation."""

import json
import os
import shutil
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.core.config import Settings
from app.core.database import build_engine, build_session_factory
from app.main import create_app
from app.modules.ingestion.tasks import execute_scan_job_sync

RUN_INFRA_TESTS = os.getenv("RUN_INFRA_TESTS", "0") == "1"
pytestmark = pytest.mark.skipif(
    not RUN_INFRA_TESTS,
    reason="Set RUN_INFRA_TESTS=1 to run live PostgreSQL Phase 5 integration tests.",
)


def _live_settings(storage_dir: str | None = None) -> Settings:
    return Settings(
        app_env="test",
        log_level="WARNING",
        database_url=os.getenv(
            "DATABASE_URL",
            "postgresql+psycopg://aegisgraph:change_me_local_dev_only@localhost:5434/aegisgraph",
        ),
        redis_url=os.getenv("REDIS_URL", "redis://localhost:6379/0"),
        ingestion_storage_dir=storage_dir or "/var/lib/aegisgraph/ingestion",
    )


@pytest.fixture
def client(tmp_path: Path) -> TestClient:
    settings = _live_settings(str(tmp_path / "ingestion"))
    engine = build_engine(settings.database_url)
    with engine.begin() as conn:
        conn.execute(
            text(
                "TRUNCATE TABLE graph_edges, graph_nodes, graph_sync_runs, "
                "vulnerability_triage_events, vulnerability_attack_techniques, "
                "vulnerability_observations, vulnerability_findings, intel_sync_runs, "
                "epss_observations, epss_scores, kev_entries, cve_catalog, mitre_techniques, "
                "security_findings, asset_packages, scanner_executions, scan_jobs, "
                "ingestion_artifacts, audit_logs, assets, workspace_memberships, "
                "refresh_tokens, workspaces, users RESTART IDENTITY CASCADE"
            )
        )
    engine.dispose()

    application = create_app(settings_override=settings)
    with TestClient(application) as tc:
        yield tc

    shutil.rmtree(tmp_path / "ingestion", ignore_errors=True)


def test_graph_sync_persistence_idempotency_archival_analytics_and_isolation(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    # Register Owner, Viewer, and Outsider
    owner_res = client.post(
        "/api/v1/auth/register",
        json={
            "email": "graph-owner@sec.io",
            "full_name": "Graph Owner",
            "password": "StrongPass#2026",
        },
    )
    assert owner_res.status_code == 201
    owner_headers = {"Authorization": f"Bearer {owner_res.json()['access_token']}"}
    ws_id = owner_res.json()["user"]["default_workspace_id"]

    viewer_res = client.post(
        "/api/v1/auth/register",
        json={
            "email": "graph-viewer@sec.io",
            "full_name": "Graph Viewer",
            "password": "StrongPass#2026",
        },
    )
    viewer_headers = {"Authorization": f"Bearer {viewer_res.json()['access_token']}"}

    outsider_res = client.post(
        "/api/v1/auth/register",
        json={
            "email": "graph-outsider@sec.io",
            "full_name": "Graph Outsider",
            "password": "StrongPass#2026",
        },
    )
    outsider_headers = {"Authorization": f"Bearer {outsider_res.json()['access_token']}"}

    assert (
        client.post(
            f"/api/v1/workspaces/{ws_id}/members",
            headers=owner_headers,
            json={"email": "graph-viewer@sec.io", "role": "viewer"},
        ).status_code
        == 201
    )

    # Empty graph overview before sync returns safe zero state
    empty_ov = client.get(f"/api/v1/workspaces/{ws_id}/graph/overview", headers=viewer_headers)
    assert empty_ov.status_code == 200
    assert empty_ov.json()["total_nodes"] == 0

    # Asset 1 with IP & owner; Asset 2 without IP/owner (must not fabricate entities)
    asset_api = client.post(
        f"/api/v1/workspaces/{ws_id}/assets",
        headers=owner_headers,
        json={
            "name": "edge-gateway",
            "asset_type": "application",
            "environment": "production",
            "criticality": "critical",
            "ip_address": "10.20.30.40",
            "business_owner": "Platform Security",
        },
    ).json()
    asset_db = client.post(
        f"/api/v1/workspaces/{ws_id}/assets",
        headers=owner_headers,
        json={
            "name": "billing-db",
            "asset_type": "database",
            "environment": "production",
            "criticality": "high",
        },
    ).json()

    # Ingest Trivy report producing AssetPackage + SecurityFinding + VulnerabilityFinding
    trivy_report = {
        "SchemaVersion": 2,
        "Results": [
            {
                "Target": "pom.xml",
                "Type": "pom",
                "Packages": [{"Name": "log4j-core", "Version": "2.14.1"}],
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2021-44228",
                        "PkgName": "log4j-core",
                        "InstalledVersion": "2.14.1",
                        "FixedVersion": "2.17.1",
                        "Severity": "CRITICAL",
                        "Title": "Apache Log4j2 RCE",
                    }
                ],
            }
        ],
    }
    monkeypatch.setattr(
        "app.modules.ingestion.service.celery_app.send_task",
        lambda *_a, **_kw: type("Task", (), {"id": "mock-graph-task"})(),
    )
    up = client.post(
        f"/api/v1/workspaces/{ws_id}/artifacts/upload",
        headers=owner_headers,
        data={"source_type": "scanner_report_upload", "asset_id": asset_api["id"]},
        files={"file": ("trivy.json", json.dumps(trivy_report).encode(), "application/json")},
    ).json()
    scan = client.post(
        f"/api/v1/workspaces/{ws_id}/scans",
        headers=owner_headers,
        json={"artifact_id": up["id"], "scanners": ["trivy"]},
    ).json()

    settings = _live_settings(str(tmp_path / "ingestion"))
    engine = build_engine(settings.database_url)
    sf = build_session_factory(engine)
    db = sf()
    try:
        assert (
            execute_scan_job_sync(db, scan_job_id=uuid.UUID(scan["id"]), settings=settings)
            == "completed"
        )
    finally:
        db.close()
        engine.dispose()

    # Viewer blocked from triggering sync (403)
    assert (
        client.post(f"/api/v1/workspaces/{ws_id}/graph/sync", headers=viewer_headers).status_code
        == 403
    )

    # Trigger graph sync as Owner
    sync1 = client.post(f"/api/v1/workspaces/{ws_id}/graph/sync", headers=owner_headers)
    assert sync1.status_code == 200
    s1_body = sync1.json()
    assert s1_body["status"] == "completed"
    assert s1_body["nodes_upserted"] >= 8
    assert s1_body["edges_upserted"] >= 8

    # Re-sync idempotently produces exact same node/edge counts and zero duplicates
    sync2 = client.post(f"/api/v1/workspaces/{ws_id}/graph/sync", headers=owner_headers)
    assert sync2.status_code == 200
    s2_body = sync2.json()
    assert s2_body["nodes_upserted"] == s1_body["nodes_upserted"]
    assert s2_body["edges_upserted"] == s1_body["edges_upserted"]

    # Check overview & factual entity counts (exactly 1 network_address & 1 identity from asset_api)
    ov = client.get(f"/api/v1/workspaces/{ws_id}/graph/overview", headers=viewer_headers).json()
    assert ov["by_entity_type"]["network_address"] == 1
    assert ov["by_entity_type"]["identity"] == 1
    assert ov["by_entity_type"]["sensitive_resource"] == 1
    assert ov["by_entity_type"]["software_package"] == 1
    assert ov["by_entity_type"]["vulnerability"] == 1

    # Visualization + Entity relationship lookup
    vis_resp = client.get(
        f"/api/v1/workspaces/{ws_id}/graph/visualization",
        headers=viewer_headers,
    )
    vis = vis_resp.json()
    assert len(vis["nodes"]) == ov["total_nodes"]

    rel_lookup = client.get(
        f"/api/v1/workspaces/{ws_id}/graph/entities/asset/{asset_api['id']}/relationships",
        headers=viewer_headers,
    )
    assert rel_lookup.status_code == 200
    api_node_id = rel_lookup.json()["nodes"][0]["id"]
    rel_types = {item["edge"]["relationship_type"] for item in rel_lookup.json()["edges"]}
    assert {"HAS_ASSET", "RUNS_PACKAGE", "HAS_VULNERABILITY", "ASSOCIATED_WITH"}.issubset(rel_types)

    # Node detail + neighborhood + blast radius + bounds validation
    nd = client.get(
        f"/api/v1/workspaces/{ws_id}/graph/nodes/{api_node_id}", headers=viewer_headers
    )
    assert nd.status_code == 200
    assert nd.json()["total_degree"] >= 5

    nb = client.get(
        f"/api/v1/workspaces/{ws_id}/graph/nodes/{api_node_id}/neighborhood?depth=2&limit=50",
        headers=viewer_headers,
    )
    assert nb.status_code == 200
    assert len(nb.json()["nodes"]) >= 4

    assert (
        client.get(
            f"/api/v1/workspaces/{ws_id}/graph/nodes/{api_node_id}/neighborhood?depth=9",
            headers=viewer_headers,
        ).status_code
        == 422
    )

    blast = client.get(
        f"/api/v1/workspaces/{ws_id}/graph/nodes/{api_node_id}/blast-radius?max_hops=3",
        headers=viewer_headers,
    )
    assert blast.status_code == 200
    assert blast.json()["total_reachable_nodes"] >= 4

    # Edge listing & detail provenance verification
    edges_res = client.get(
        f"/api/v1/workspaces/{ws_id}/graph/edges?relationship_type=RUNS_PACKAGE",
        headers=viewer_headers,
    ).json()
    assert edges_res["total"] >= 1
    edge_id = edges_res["items"][0]["id"]
    ed_det = client.get(
        f"/api/v1/workspaces/{ws_id}/graph/edges/{edge_id}", headers=viewer_headers
    )
    assert ed_det.status_code == 200
    assert ed_det.json()["edge"]["evidence_ref"].startswith("scan_job:")

    # Centrality & connected components analytics
    cent = client.get(
        f"/api/v1/workspaces/{ws_id}/graph/analytics/centrality", headers=viewer_headers
    )
    assert cent.status_code == 200
    assert len(cent.json()["items"]) == ov["total_nodes"]

    comps = client.get(
        f"/api/v1/workspaces/{ws_id}/graph/analytics/components", headers=viewer_headers
    )
    assert comps.status_code == 200
    assert comps.json()["total_components"] >= 1

    # Archive asset_db and verify next sync cleanly deactivates the stale node & edge
    assert (
        client.delete(
            f"/api/v1/workspaces/{ws_id}/assets/{asset_db['id']}", headers=owner_headers
        ).status_code
        == 204
    )
    sync3 = client.post(f"/api/v1/workspaces/{ws_id}/graph/sync", headers=owner_headers).json()
    assert sync3["nodes_deactivated"] >= 1
    assert sync3["edges_deactivated"] >= 1

    # Cross-workspace outsider blocked with 404
    assert (
        client.get(
            f"/api/v1/workspaces/{ws_id}/graph/overview", headers=outsider_headers
        ).status_code
        == 404
    )
    assert (
        client.get(
            f"/api/v1/workspaces/{ws_id}/graph/nodes/{api_node_id}", headers=outsider_headers
        ).status_code
        == 404
    )
