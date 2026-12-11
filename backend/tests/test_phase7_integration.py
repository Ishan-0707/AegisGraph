"""End-to-end PostgreSQL integration tests for Phase 7 ML/DL Threat Detection & Analytics."""

import hashlib
import io
import os
import uuid
from collections.abc import Generator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from app.core.config import Settings
from app.core.database import build_engine, build_session_factory
from app.main import create_app
from app.modules.attack_paths.models import AttackPathAnalysisRun, CrownJewelDesignation
from app.modules.attack_paths.service import execute_attack_path_analysis
from app.modules.audit.models import AuditLog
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
    reason="Set RUN_INFRA_TESTS=1 to run live PostgreSQL Phase 7 integration tests.",
)


def _live_settings(ml_dir: str) -> Settings:
    return Settings(
        app_env="test",
        log_level="WARNING",
        database_url=os.getenv(
            "DATABASE_URL",
            "postgresql+psycopg://aegisgraph:change_me_local_dev_only@localhost:5434/aegisgraph",
        ),
        redis_url=os.getenv("REDIS_URL", "redis://localhost:6379/0"),
        ml_storage_dir=ml_dir,
    )


@pytest.fixture
def client(tmp_path) -> Generator[TestClient, None, None]:
    settings = _live_settings(str(tmp_path / "ml_models"))
    engine = build_engine(settings.database_url)
    with engine.begin() as conn:
        conn.execute(
            text(
                "TRUNCATE TABLE detection_triage_events, threat_detections, "
                "ml_model_versions, ml_training_runs, security_events, "
                "attack_path_remediations, attack_path_chokepoints, "
                "attack_path_steps, attack_paths, attack_path_analysis_runs, "
                "crown_jewel_designations, entry_point_classifications, "
                "graph_edges, graph_nodes, graph_sync_runs CASCADE"
            )
        )
    app = create_app(settings_override=settings)
    with TestClient(app) as tc:
        yield tc


def _auth_headers(client: TestClient, email: str, full_name: str) -> dict[str, str]:
    pwd = "Phase7ThreatML!2026"
    client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": pwd, "full_name": full_name},
    )
    login = client.post("/api/v1/auth/login", json={"email": email, "password": pwd})
    assert login.status_code == 200
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_phase7_end_to_end_pipeline_rbac_isolation_and_correlation(
    client: TestClient,
    tmp_path,
) -> None:
    owner_email = f"p7-owner-{uuid.uuid4().hex[:8]}@example.com"
    viewer_email = f"p7-viewer-{uuid.uuid4().hex[:8]}@example.com"
    outsider_email = f"p7-outsider-{uuid.uuid4().hex[:8]}@example.com"

    owner_headers = _auth_headers(client, owner_email, "Phase7 Owner")
    viewer_headers = _auth_headers(client, viewer_email, "Phase7 Viewer")
    outsider_headers = _auth_headers(client, outsider_email, "Phase7 Outsider")

    ws_resp = client.post(
        "/api/v1/workspaces",
        headers=owner_headers,
        json={"name": f"Phase7 ML Workspace {uuid.uuid4().hex[:6]}"},
    )
    assert ws_resp.status_code == 201
    ws_id = ws_resp.json()["id"]

    ws_other = client.post(
        "/api/v1/workspaces",
        headers=outsider_headers,
        json={"name": f"Phase7 Isolated {uuid.uuid4().hex[:6]}"},
    )
    assert ws_other.status_code == 201
    ws_other_id = ws_other.json()["id"]

    # Add viewer member cleanly
    add_viewer = client.post(
        f"/api/v1/workspaces/{ws_id}/members",
        headers=owner_headers,
        json={"email": viewer_email, "role": "viewer"},
    )
    assert add_viewer.status_code == 201

    # 1. Create asset + KEV vulnerability + attack path so evidence correlation is testable
    asset_resp = client.post(
        f"/api/v1/workspaces/{ws_id}/assets",
        headers=owner_headers,
        json={
            "name": "edge-auth-proxy",
            "asset_type": "application",
            "hostname": "edge-auth.internal",
            "environment": "production",
            "criticality": "critical",
            "tags": ["internet-facing"],
        },
    )
    assert asset_resp.status_code == 201
    asset_id = uuid.UUID(asset_resp.json()["id"])

    db_asset_resp = client.post(
        f"/api/v1/workspaces/{ws_id}/assets",
        headers=owner_headers,
        json={
            "name": "vault-ledger-db",
            "asset_type": "database",
            "hostname": "vault-db.internal",
            "environment": "production",
            "criticality": "critical",
            "tags": ["sensitive"],
        },
    )
    assert db_asset_resp.status_code == 201
    db_asset_id = uuid.UUID(db_asset_resp.json()["id"])

    settings = _live_settings(str(tmp_path / "ml_models"))
    engine = build_engine(settings.database_url)
    session_factory = build_session_factory(engine)
    with session_factory() as db:
        ws_uuid = uuid.UUID(ws_id)
        owner_id = db.scalar(
            select(WorkspaceMembership.user_id).where(
                WorkspaceMembership.workspace_id == ws_uuid,
                WorkspaceMembership.role == "owner",
            )
        )
        art = IngestionArtifact(
            workspace_id=ws_uuid,
            asset_id=asset_id,
            uploaded_by=owner_id,
            source_type="sbom_upload",
            original_filename="edge-sbom.json",
            content_type="application/json",
            size_bytes=512,
            sha256=hashlib.sha256(b"edge-sbom-p7").hexdigest(),
            sbom_format="cyclonedx",
            validation_status="validated",
        )
        db.add(art)
        db.flush()
        sj = ScanJob(
            workspace_id=ws_uuid,
            artifact_id=art.id,
            asset_id=asset_id,
            created_by=owner_id,
            status="completed",
            scanners_requested=["trivy"],
        )
        db.add(sj)
        db.flush()
        se = ScannerExecution(
            scan_job_id=sj.id,
            workspace_id=ws_uuid,
            scanner_name="trivy",
            scanner_version="0.77.0",
            status="succeeded",
        )
        db.add(se)
        db.flush()
        pkg = AssetPackage(
            workspace_id=ws_uuid,
            asset_id=asset_id,
            scan_job_id=sj.id,
            artifact_id=art.id,
            name="openssl-proxy",
            version="1.1.1",
            ecosystem="deb",
            source_format="cyclonedx",
        )
        db.add(pkg)
        db.flush()
        sf = SecurityFinding(
            workspace_id=ws_uuid,
            scan_job_id=sj.id,
            scanner_execution_id=se.id,
            artifact_id=art.id,
            asset_id=asset_id,
            source_scanner="trivy",
            rule_id="CVE-2026-9999",
            title="Critical Proxy RCE",
            description="Test KEV vulnerability for correlation",
            severity="critical",
            package_name="openssl-proxy",
            package_version="1.1.1",
            cve_ids=["CVE-2026-9999"],
            fingerprint=f"p7-sf-{uuid.uuid4().hex}",
        )
        db.add(sf)
        db.flush()
        vuln, _ = upsert_canonical_from_security_finding(db, finding=sf)
        vuln.is_kev = True
        vuln.priority_score = 92.0
        vuln.priority_level = "critical"
        db.commit()

        sync_workspace_graph(db, workspace_id=ws_uuid, triggered_by=owner_id)
        src_n = db.scalar(
            select(GraphNode).where(
                GraphNode.workspace_id == ws_uuid, GraphNode.node_key == f"asset:{asset_id}"
            )
        )
        tgt_n = db.scalar(
            select(GraphNode).where(
                GraphNode.workspace_id == ws_uuid, GraphNode.node_key == f"asset:{db_asset_id}"
            )
        )
        assert src_n and tgt_n
        db.add(
            GraphEdge(
                workspace_id=ws_uuid,
                source_node_id=src_n.id,
                target_node_id=tgt_n.id,
                relationship_type="ACCESSES",
                classification="observed",
                confidence=0.9,
                provenance_source="test_fixture",
                evidence_ref="acl:proxy-to-db",
            )
        )
        db.add(
            CrownJewelDesignation(
                workspace_id=ws_uuid,
                graph_node_id=tgt_n.id,
                asset_id=db_asset_id,
                node_key=f"asset:{db_asset_id}",
                display_name="vault-ledger-db",
                designation_source="manual",
                is_crown_jewel=True,
                sensitivity_tier="tier_1",
                business_impact_note="Primary vault financial ledger database.",
            )
        )
        db.flush()
        ap_run = AttackPathAnalysisRun(
            workspace_id=ws_uuid,
            triggered_by=owner_id,
            status="queued",
            max_hops=4,
            max_paths_per_pair=5,
            include_inferred=True,
        )
        db.add(ap_run)
        db.flush()
        execute_attack_path_analysis(db, run=ap_run, auto_detect_entry_points=True)

    # 2. Verify honest insufficient_data state on sparse workspace
    sparse_train = client.post(
        f"/api/v1/workspaces/{ws_other_id}/ml/train",
        headers=outsider_headers,
        json={"model_family": "all", "run_async": False},
    )
    assert sparse_train.status_code == 200
    assert sparse_train.json()["status"] == "insufficient_data"

    sparse_analytics = client.get(
        f"/api/v1/workspaces/{ws_other_id}/ml/analytics",
        headers=outsider_headers,
    )
    assert sparse_analytics.status_code == 200
    assert sparse_analytics.json()["insufficient_data"] is True

    # 3. Sync real audit logs + ingest chronological labelled batch + CSV upload
    sync_resp = client.post(
        f"/api/v1/workspaces/{ws_id}/telemetry/sync-audit",
        headers=owner_headers,
    )
    assert sync_resp.status_code == 200
    assert sync_resp.json()["ingested_count"] >= 1

    base_ts = datetime(2026, 12, 2, 10, 0, tzinfo=UTC)
    events_payload = []
    for i in range(24):
        events_payload.append(
            {
                "event_source": "api",
                "event_type": "api.read.ok",
                "actor_identifier": f"svc-normal-{i % 3}",
                "source_ip": f"10.1.0.{10 + (i % 4)}",
                "target_resource": "/api/health",
                "action": "read",
                "outcome": "success",
                "severity_hint": "info",
                "is_synthetic": True,
                "label": 0,
                "event_timestamp": (base_ts + timedelta(days=i // 4, hours=i % 4)).isoformat(),
                "raw_payload": {"password": "should_be_redacted"},
            }
        )
    burst_days = [0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5]
    for i in range(12):
        events_payload.append(
            {
                "event_source": "auth",
                "event_type": "auth.credential_stuffing",
                "actor_identifier": "threat-actor-01",
                "source_ip": f"198.51.100.{50 + (i % 4)}",
                "target_resource": "edge-auth-proxy",
                "asset_id": str(asset_id),
                "action": "login.attempt",
                "outcome": "failure",
                "severity_hint": "critical",
                "is_synthetic": True,
                "label": 1,
                "event_timestamp": (
                    datetime(2026, 12, 2, 2, 15, tzinfo=UTC)
                    + timedelta(days=burst_days[i], minutes=i * 3)
                ).isoformat(),
            }
        )

    ingest_resp = client.post(
        f"/api/v1/workspaces/{ws_id}/telemetry/ingest",
        headers=owner_headers,
        json={"events": events_payload},
    )
    assert ingest_resp.status_code == 200
    assert ingest_resp.json()["ingested_count"] == 36

    # Re-ingest identical batch -> deterministic deduplication
    dedup_resp = client.post(
        f"/api/v1/workspaces/{ws_id}/telemetry/ingest",
        headers=owner_headers,
        json={"events": events_payload[:5]},
    )
    assert dedup_resp.status_code == 200
    assert dedup_resp.json()["ingested_count"] == 0
    assert dedup_resp.json()["deduplicated_count"] == 5

    # CSV upload test
    csv_buf = io.BytesIO(
        b"event_source,event_type,actor_identifier,action,outcome,severity_hint,is_synthetic\n"
        b"api,api.csv_test,svc-csv,ping,success,info,true\n"
    )
    csv_resp = client.post(
        f"/api/v1/workspaces/{ws_id}/telemetry/ingest-csv",
        headers=owner_headers,
        files={"file": ("telemetry.csv", csv_buf, "text/csv")},
    )
    assert csv_resp.status_code == 200
    assert csv_resp.json()["ingested_count"] == 1

    # 4. Train all 3 models & inspect evaluation metrics (artifact_filename never leaked!)
    train_resp = client.post(
        f"/api/v1/workspaces/{ws_id}/ml/train",
        headers=owner_headers,
        json={"model_family": "all", "contamination": 0.22, "epochs": 20, "run_async": False},
    )
    assert train_resp.status_code == 200
    assert train_resp.json()["status"] == "completed"

    models_resp = client.get(f"/api/v1/workspaces/{ws_id}/ml/models", headers=owner_headers)
    assert models_resp.status_code == 200
    models = models_resp.json()
    families = {m["model_family"] for m in models}
    assert families == {"isolation_forest", "pytorch_autoencoder", "hist_gradient_boosting"}
    for m in models:
        assert "artifact_filename" not in m
        assert "metrics_json" in m

    # 5. Run threat detection & verify deduplication + evidence correlation
    det_run = client.post(
        f"/api/v1/workspaces/{ws_id}/ml/detect",
        headers=owner_headers,
        json={
            "max_events": 100,
            "anomaly_threshold": 0.50,
            "probability_threshold": 0.50,
            "run_async": False,
        },
    )
    assert det_run.status_code == 200
    assert det_run.json()["detections_created"] >= 1

    det_run_repeat = client.post(
        f"/api/v1/workspaces/{ws_id}/ml/detect",
        headers=owner_headers,
        json={
            "max_events": 100,
            "anomaly_threshold": 0.50,
            "probability_threshold": 0.50,
            "run_async": False,
        },
    )
    assert det_run_repeat.status_code == 200
    assert det_run_repeat.json()["detections_created"] == 0
    assert det_run_repeat.json()["detections_updated"] >= 1

    list_dets = client.get(f"/api/v1/workspaces/{ws_id}/ml/detections", headers=owner_headers)
    assert list_dets.status_code == 200
    items = list_dets.json()["items"]
    assert len(items) >= 1
    target_det = items[0]
    assert target_det["asset_id"] == str(asset_id)
    assert target_det["vulnerability_id"] is not None
    assert "CVE-2026-9999" in target_det["correlated_cves_json"]
    assert target_det["attack_path_id"] is not None
    assert len(target_det["feature_attributions_json"]) >= 1

    # 6. Triage update + immutable history + AuditLog
    triage_resp = client.patch(
        f"/api/v1/workspaces/{ws_id}/ml/detections/{target_det['id']}/triage",
        headers=owner_headers,
        json={"triage_status": "investigating", "note": "Verified burst against edge-auth-proxy"},
    )
    assert triage_resp.status_code == 200
    triage_detail = triage_resp.json()
    assert triage_detail["triage_status"] == "investigating"
    assert len(triage_detail["triage_history"]) == 1

    # 7. Behavioral analytics & Graph sync check
    analytics_resp = client.get(f"/api/v1/workspaces/{ws_id}/ml/analytics", headers=owner_headers)
    assert analytics_resp.status_code == 200
    analytics = analytics_resp.json()
    assert analytics["insufficient_data"] is False
    assert len(analytics["hourly_distribution"]) == 24
    assert analytics["total_detections_count"] >= 1

    with session_factory() as db:
        sync_res = sync_workspace_graph(db, workspace_id=uuid.UUID(ws_id))
        assert sync_res.status == "completed", sync_res.error_message
        det_node = db.scalar(
            select(GraphNode).where(
                GraphNode.workspace_id == uuid.UUID(ws_id),
                GraphNode.entity_type == "detection",
                GraphNode.is_active.is_(True),
            )
        )
        assert det_node is not None
        trig_edge = db.scalar(
            select(GraphEdge).where(
                GraphEdge.workspace_id == uuid.UUID(ws_id),
                GraphEdge.relationship_type == "TRIGGERED",
                GraphEdge.is_active.is_(True),
            )
        )
        assert trig_edge is not None
        assert trig_edge.classification == "inferred"
        audit_triage = db.scalar(
            select(AuditLog).where(
                AuditLog.workspace_id == uuid.UUID(ws_id),
                AuditLog.action == "ml.detection.triaged",
            )
        )
        assert audit_triage is not None

    # 8. RBAC + cross-workspace isolation
    assert (
        client.get(f"/api/v1/workspaces/{ws_id}/ml/models", headers=viewer_headers).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/workspaces/{ws_id}/ml/train",
            headers=viewer_headers,
            json={"model_family": "all"},
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/v1/workspaces/{ws_id}/ml/detections/{target_det['id']}/triage",
            headers=viewer_headers,
            json={"triage_status": "resolved"},
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/api/v1/workspaces/{ws_id}/ml/models", headers=outsider_headers
        ).status_code
        == 404
    )
    assert (
        client.get(
            f"/api/v1/workspaces/{ws_id}/ml/detections/{target_det['id']}",
            headers=outsider_headers,
        ).status_code
        == 404
    )
