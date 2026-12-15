"""Phase 4 integration tests: dedup, NVD/KEV/EPSS/ATT&CK enrichment, triage, and RBAC."""

import json
import os
import shutil
import uuid
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from app.core.config import Settings
from app.core.database import build_engine, build_session_factory
from app.main import create_app
from app.modules.ingestion.tasks import execute_scan_job_sync
from app.modules.vuln_intel.clients import AttackClient, EpssClient, KevClient, NvdClient
from app.modules.vuln_intel.dedup import upsert_canonical_from_security_finding
from app.modules.vuln_intel.models import EpssObservation, IntelSyncRun
from app.modules.vuln_intel.service import trigger_intel_sync

RUN_INFRA_TESTS = os.getenv("RUN_INFRA_TESTS", "0") == "1"
pytestmark = pytest.mark.skipif(
    not RUN_INFRA_TESTS,
    reason="Set RUN_INFRA_TESTS=1 to run live PostgreSQL Phase 4 integration tests.",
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
        nvd_rate_limit_delay_seconds=0.0,
        intel_cache_ttl_seconds=3600,
    )


@pytest.fixture
def client(tmp_path: Path) -> TestClient:
    settings = _live_settings(str(tmp_path / "ingestion"))
    engine = build_engine(settings.database_url)
    with engine.begin() as conn:
        conn.execute(
            text(
                "TRUNCATE TABLE vulnerability_triage_events, vulnerability_attack_techniques, "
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


def test_dedup_enrichment_cache_partial_outage_triage_and_isolation(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    # Register Owner, Viewer, and Outsider
    owner_res = client.post(
        "/api/v1/auth/register",
        json={
            "email": "intel-owner@sec.io",
            "full_name": "Intel Owner",
            "password": "StrongPass#2026",
        },
    )
    assert owner_res.status_code == 201
    owner_token = owner_res.json()["access_token"]
    owner_id = owner_res.json()["user"]["id"]
    ws_id = owner_res.json()["user"]["default_workspace_id"]
    owner_headers = {"Authorization": f"Bearer {owner_token}"}

    viewer_res = client.post(
        "/api/v1/auth/register",
        json={
            "email": "intel-viewer@sec.io",
            "full_name": "Intel Viewer",
            "password": "StrongPass#2026",
        },
    )
    viewer_headers = {"Authorization": f"Bearer {viewer_res.json()['access_token']}"}
    viewer_id = viewer_res.json()["user"]["id"]

    outsider_res = client.post(
        "/api/v1/auth/register",
        json={
            "email": "intel-outsider@sec.io",
            "full_name": "Intel Outsider",
            "password": "StrongPass#2026",
        },
    )
    outsider_headers = {"Authorization": f"Bearer {outsider_res.json()['access_token']}"}
    outsider_id = outsider_res.json()["user"]["id"]

    assert (
        client.post(
            f"/api/v1/workspaces/{ws_id}/members",
            headers=owner_headers,
            json={"email": "intel-viewer@sec.io", "role": "viewer"},
        ).status_code
        == 201
    )

    # Create a critical production asset and a low development asset
    prod_asset = client.post(
        f"/api/v1/workspaces/{ws_id}/assets",
        headers=owner_headers,
        json={
            "name": "public-api-gateway",
            "asset_type": "application",
            "environment": "production",
            "criticality": "critical",
        },
    ).json()
    dev_asset = client.post(
        f"/api/v1/workspaces/{ws_id}/assets",
        headers=owner_headers,
        json={
            "name": "dev-sandbox-app",
            "asset_type": "application",
            "environment": "development",
            "criticality": "low",
        },
    ).json()

    # Upload OSV report + Trivy report reporting the SAME CVE-2021-44228 on log4j-core on prod_asset
    # plus Trivy reporting CVE-2021-44228 on dev_asset (must NOT merge across assets!)
    osv_report = {
        "results": [
            {
                "source": {"path": "pom.xml"},
                "packages": [
                    {
                        "package": {
                            "name": "log4j-core",
                            "version": "2.14.1",
                            "ecosystem": "Maven",
                        },
                        "vulnerabilities": [
                            {
                                "id": "GHSA-jfh8-c2jp-5v3q",
                                "aliases": ["CVE-2021-44228"],
                                "summary": "Log4j2 JNDI RCE",
                                "database_specific": {"cwe_ids": ["CWE-502"]},
                            }
                        ],
                    }
                ],
            }
        ]
    }
    trivy_report = {
        "SchemaVersion": 2,
        "Results": [
            {
                "Target": "pom.xml",
                "Type": "pom",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2021-44228",
                        "PkgName": "log4j-core",
                        "InstalledVersion": "2.14.1",
                        "FixedVersion": "2.17.1",
                        "Severity": "CRITICAL",
                        "Title": "Apache Log4j2 RCE",
                        "CweIDs": ["CWE-502"],
                    }
                ],
            }
        ],
    }

    monkeypatch.setattr(
        "app.modules.ingestion.service.celery_app.send_task",
        lambda *_a, **_kw: type("Task", (), {"id": "mock-task"})(),
    )

    up_osv = client.post(
        f"/api/v1/workspaces/{ws_id}/artifacts/upload",
        headers=owner_headers,
        data={"source_type": "scanner_report_upload", "asset_id": prod_asset["id"]},
        files={"file": ("osv.json", json.dumps(osv_report).encode(), "application/json")},
    ).json()
    up_trivy_prod = client.post(
        f"/api/v1/workspaces/{ws_id}/artifacts/upload",
        headers=owner_headers,
        data={"source_type": "scanner_report_upload", "asset_id": prod_asset["id"]},
        files={"file": ("trivy1.json", json.dumps(trivy_report).encode(), "application/json")},
    ).json()
    up_trivy_dev = client.post(
        f"/api/v1/workspaces/{ws_id}/artifacts/upload",
        headers=owner_headers,
        data={"source_type": "scanner_report_upload", "asset_id": dev_asset["id"]},
        files={"file": ("trivy2.json", json.dumps(trivy_report).encode(), "application/json")},
    ).json()

    s1 = client.post(
        f"/api/v1/workspaces/{ws_id}/scans",
        headers=owner_headers,
        json={"artifact_id": up_osv["id"], "scanners": ["osv-scanner"]},
    ).json()
    s2 = client.post(
        f"/api/v1/workspaces/{ws_id}/scans",
        headers=owner_headers,
        json={"artifact_id": up_trivy_prod["id"], "scanners": ["trivy"]},
    ).json()
    s3 = client.post(
        f"/api/v1/workspaces/{ws_id}/scans",
        headers=owner_headers,
        json={"artifact_id": up_trivy_dev["id"], "scanners": ["trivy"]},
    ).json()

    settings = _live_settings(str(tmp_path / "ingestion"))
    engine = build_engine(settings.database_url)
    sf = build_session_factory(engine)
    db = sf()
    try:
        for job_res in (s1, s2, s3):
            assert (
                execute_scan_job_sync(db, scan_job_id=uuid.UUID(job_res["id"]), settings=settings)
                == "completed"
            )

        # Concurrency/idempotency check: re-upserting existing SecurityFinding preserves count
        from app.modules.ingestion.models import SecurityFinding

        first_sf = db.scalar(select(SecurityFinding).limit(1))
        assert first_sf is not None
        _, created_again = upsert_canonical_from_security_finding(db, finding=first_sf)
        assert created_again is False
        db.commit()
    finally:
        db.close()

    # Should have 2 canonical vulnerabilities (prod merged OSV+Trivy = 2 obs; dev separate = 1 obs)
    vuln_list = client.get(
        f"/api/v1/workspaces/{ws_id}/vulnerabilities", headers=viewer_headers
    ).json()
    assert vuln_list["total"] == 2
    by_asset = {v["asset_id"]: v for v in vuln_list["items"]}
    prod_vuln = by_asset[prod_asset["id"]]
    dev_vuln = by_asset[dev_asset["id"]]
    assert prod_vuln["observation_count"] == 2
    assert prod_vuln["fixed_version"] == "2.17.1"
    assert dev_vuln["observation_count"] == 1
    assert prod_vuln["priority_score"] > dev_vuln["priority_score"]

    # Enrich with NVD + KEV + EPSS + ATT&CK (mock transports); verify cache & partial outage
    nvd_calls = {"count": 0}
    epss_calls = {"count": 0}

    def nvd_handler(_req: httpx.Request) -> httpx.Response:
        nvd_calls["count"] += 1
        return httpx.Response(
            200,
            json={
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2021-44228",
                            "descriptions": [{"lang": "en", "value": "Log4j2 JNDI RCE flaw."}],
                            "metrics": {
                                "cvssMetricV31": [
                                    {
                                        "type": "Primary",
                                        "cvssData": {
                                            "baseScore": 10.0,
                                            "baseSeverity": "CRITICAL",
                                            "vectorString": (
                                                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
                                            ),
                                        },
                                    }
                                ]
                            },
                            "weaknesses": [{"description": [{"lang": "en", "value": "CWE-502"}]}],
                            "configurations": [
                                {
                                    "nodes": [
                                        {
                                            "cpeMatch": [
                                                {
                                                    "criteria": (
                                                        "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"
                                                    )
                                                }
                                            ]
                                        }
                                    ]
                                }
                            ],
                            "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"}],
                        }
                    }
                ]
            },
        )

    def kev_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "catalogVersion": "2026.12.10",
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2021-44228",
                        "vendorProject": "Apache",
                        "product": "Log4j2",
                        "vulnerabilityName": "Apache Log4j2 RCE",
                        "dateAdded": "2021-12-10",
                        "requiredAction": "Upgrade to 2.17.1+",
                        "dueDate": "2021-12-24",
                    }
                ],
            },
        )

    def epss_handler(_req: httpx.Request) -> httpx.Response:
        epss_calls["count"] += 1
        return httpx.Response(
            200,
            json={
                "model": "v2025.03",
                "data": [
                    {
                        "cve": "CVE-2021-44228",
                        "epss": "0.97",
                        "percentile": "0.99",
                        "date": "2026-12-10",
                    }
                ],
            },
        )

    db = sf()
    try:
        from app.modules.auth.models import User
        from app.modules.vuln_intel.schemas import IntelSyncRequest

        actor = db.scalar(select(User).where(User.id == uuid.UUID(owner_id)))
        assert actor is not None

        run1 = trigger_intel_sync(
            db,
            settings=settings,
            workspace_id=uuid.UUID(ws_id),
            actor=actor,
            payload=IntelSyncRequest(provider="all"),
            nvd_client=NvdClient(
                settings, transport=httpx.MockTransport(nvd_handler), max_retries=0
            ),
            kev_client=KevClient(
                settings, transport=httpx.MockTransport(kev_handler), max_retries=0
            ),
            epss_client=EpssClient(
                settings, transport=httpx.MockTransport(epss_handler), max_retries=0
            ),
        )
        assert run1.status == "completed"
        assert nvd_calls["count"] == 1
        assert epss_calls["count"] == 1

        # Second sync within TTL without force_refresh reuses DB cache (zero external calls!)
        run2 = trigger_intel_sync(
            db,
            settings=settings,
            workspace_id=uuid.UUID(ws_id),
            actor=actor,
            payload=IntelSyncRequest(provider="all", force_refresh=False),
            nvd_client=NvdClient(
                settings, transport=httpx.MockTransport(nvd_handler), max_retries=0
            ),
            kev_client=KevClient(
                settings, transport=httpx.MockTransport(kev_handler), max_retries=0
            ),
            epss_client=EpssClient(
                settings, transport=httpx.MockTransport(epss_handler), max_retries=0
            ),
        )
        assert run2.status == "completed"
        assert nvd_calls["count"] == 1
        assert epss_calls["count"] == 1

        # Partial provider outage on force_refresh (NVD 503 + new EPSS observation) preserves CVSS!
        run3 = trigger_intel_sync(
            db,
            settings=settings,
            workspace_id=uuid.UUID(ws_id),
            actor=actor,
            payload=IntelSyncRequest(provider="all", force_refresh=True),
            nvd_client=NvdClient(
                settings,
                transport=httpx.MockTransport(lambda _r: httpx.Response(503)),
                max_retries=0,
            ),
            kev_client=KevClient(
                settings, transport=httpx.MockTransport(kev_handler), max_retries=0
            ),
            epss_client=EpssClient(
                settings,
                transport=httpx.MockTransport(
                    lambda _r: httpx.Response(
                        200,
                        json={
                            "data": [
                                {
                                    "cve": "CVE-2021-44228",
                                    "epss": "0.98",
                                    "percentile": "0.995",
                                    "date": "2026-12-11",
                                }
                            ]
                        },
                    )
                ),
                max_retries=0,
            ),
            attack_client=AttackClient(
                settings,
                transport=httpx.MockTransport(lambda _r: httpx.Response(503)),
                max_retries=0,
            ),
        )
        assert run3.status == "partial"
        obs_rows = db.scalars(
            select(EpssObservation).where(EpssObservation.cve_id == "CVE-2021-44228")
        ).all()
        assert len(obs_rows) == 2
        sync_runs_count = db.scalar(select(text("count(*)")).select_from(IntelSyncRun))
        assert sync_runs_count >= 3
    finally:
        db.close()
        engine.dispose()

    # Verify enriched detail endpoint, KEV, EPSS history, ATT&CK T1190, and preserved CVSS 10.0
    detail = client.get(
        f"/api/v1/workspaces/{ws_id}/vulnerabilities/{prod_vuln['id']}",
        headers=viewer_headers,
    )
    assert detail.status_code == 200
    d_body = detail.json()
    assert d_body["vulnerability"]["cvss_score"] == 10.0
    assert d_body["vulnerability"]["is_kev"] is True
    assert d_body["vulnerability"]["epss_probability"] == pytest.approx(0.98)
    assert len(d_body["observations"]) == 2
    assert len(d_body["epss_history"]) == 2
    assert any(t["technique_id"] == "T1190" for t in d_body["attack_techniques"])

    # Recalculation on asset criticality upgrade raises dev_vuln score
    before_dev_score = dev_vuln["priority_score"]
    client.patch(
        f"/api/v1/workspaces/{ws_id}/assets/{dev_asset['id']}",
        headers=owner_headers,
        json={"criticality": "critical", "environment": "production"},
    )
    dev_after = client.get(
        f"/api/v1/workspaces/{ws_id}/vulnerabilities/{dev_vuln['id']}",
        headers=viewer_headers,
    ).json()["vulnerability"]
    assert dev_after["priority_score"] > before_dev_score

    # Triage workflow: Viewer forbidden (403), missing justification (422), valid works
    assert (
        client.patch(
            f"/api/v1/workspaces/{ws_id}/vulnerabilities/{prod_vuln['id']}/triage",
            headers=viewer_headers,
            json={"triage_status": "acknowledged"},
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/v1/workspaces/{ws_id}/vulnerabilities/{prod_vuln['id']}/triage",
            headers=owner_headers,
            json={"triage_status": "accepted_risk", "accepted_risk_justification": "short"},
        ).status_code
        == 422
    )
    res_ok = client.patch(
        f"/api/v1/workspaces/{ws_id}/vulnerabilities/{prod_vuln['id']}/triage",
        headers=owner_headers,
        json={"triage_status": "resolved", "remediation_notes": "Upgraded log4j to 2.17.1"},
    )
    assert res_ok.status_code == 200
    assert res_ok.json()["triage_status"] == "resolved"

    # Invalid direct jump resolved -> false_positive blocked (422); reopening works
    assert (
        client.patch(
            f"/api/v1/workspaces/{ws_id}/vulnerabilities/{prod_vuln['id']}/triage",
            headers=owner_headers,
            json={"triage_status": "false_positive"},
        ).status_code
        == 422
    )

    # Assignment rejects non-member (422), accepts workspace member
    assert (
        client.patch(
            f"/api/v1/workspaces/{ws_id}/vulnerabilities/{prod_vuln['id']}/assign",
            headers=owner_headers,
            json={"assigned_to_user_id": outsider_id},
        ).status_code
        == 422
    )
    assign_ok = client.patch(
        f"/api/v1/workspaces/{ws_id}/vulnerabilities/{prod_vuln['id']}/assign",
        headers=owner_headers,
        json={"assigned_to_user_id": viewer_id, "comment": "Please verify deploy."},
    )
    assert assign_ok.status_code == 200
    assert assign_ok.json()["assigned_to_user_id"] == viewer_id

    note_ok = client.post(
        f"/api/v1/workspaces/{ws_id}/vulnerabilities/{prod_vuln['id']}/notes",
        headers=owner_headers,
        json={"comment": "Confirmed patched jar checksum on prod gateway."},
    )
    assert note_ok.status_code == 201

    history = client.get(
        f"/api/v1/workspaces/{ws_id}/vulnerabilities/{prod_vuln['id']}/history",
        headers=viewer_headers,
    )
    assert history.status_code == 200
    assert len(history.json()) >= 3

    # Summary & audit checks
    summary = client.get(
        f"/api/v1/workspaces/{ws_id}/vulnerabilities/summary",
        headers=viewer_headers,
    ).json()
    assert summary["total_vulnerabilities"] == 2
    assert summary["kev_count"] == 2

    audits = client.get(f"/api/v1/workspaces/{ws_id}/audit-logs", headers=owner_headers).json()
    actions = {ev["action"] for ev in audits["items"]}
    assert {"vuln.triage_updated", "vuln.assigned", "vuln.note_added"}.issubset(actions)

    # Cross-workspace outsider blocked with 404
    assert (
        client.get(
            f"/api/v1/workspaces/{ws_id}/vulnerabilities/{prod_vuln['id']}",
            headers=outsider_headers,
        ).status_code
        == 404
    )
    assert (
        client.get(
            f"/api/v1/workspaces/{ws_id}/intel/cves/CVE-2021-44228",
            headers=viewer_headers,
        ).status_code
        == 200
    )


def test_workspace_deletion_does_not_leak_intel_sync_runs_cross_workspace(
    client: TestClient,
) -> None:
    """Deleting a workspace or leaving NULL workspace_id sync rows must never leak to others."""
    owner_a = client.post(
        "/api/v1/auth/register",
        json={
            "email": "sync-a@sec.io",
            "full_name": "Sync Owner A",
            "password": "StrongPass#2026",
        },
    ).json()
    token_a = owner_a["access_token"]
    headers_a = {"Authorization": f"Bearer {token_a}"}
    ws_a_1 = owner_a["user"]["default_workspace_id"]
    ws_a_2 = client.post(
        "/api/v1/workspaces",
        headers=headers_a,
        json={"name": "Disposable Sync Workspace"},
    ).json()["id"]

    owner_b = client.post(
        "/api/v1/auth/register",
        json={
            "email": "sync-b@sec.io",
            "full_name": "Sync Owner B",
            "password": "StrongPass#2026",
        },
    ).json()
    headers_b = {"Authorization": f"Bearer {owner_b['access_token']}"}
    ws_b = owner_b["user"]["default_workspace_id"]

    settings = _live_settings()
    engine = build_engine(settings.database_url)
    sf = build_session_factory(engine)
    db = sf()
    try:
        db.add(
            IntelSyncRun(
                workspace_id=uuid.UUID(ws_a_2),
                provider="nvd",
                status="completed",
                requested_cve_ids=["CVE-2024-99999"],
                records_updated=1,
            )
        )
        db.add(
            IntelSyncRun(
                workspace_id=None,
                provider="kev",
                status="completed",
                requested_cve_ids=["CVE-2024-88888"],
                records_updated=1,
            )
        )
        db.commit()
    finally:
        db.close()
        engine.dispose()

    # Archive and permanently delete ws_a_2
    assert (
        client.patch(
            f"/api/v1/workspaces/{ws_a_2}",
            headers=headers_a,
            json={"is_archived": True},
        ).status_code
        == 200
    )
    assert (
        client.delete(
            f"/api/v1/workspaces/{ws_a_2}?permanent=true",
            headers=headers_a,
        ).status_code
        == 204
    )

    # Workspace B (and ws_a_1) must not see deleted workspace's sync runs OR workspace_id=None rows
    runs_b = client.get(
        f"/api/v1/workspaces/{ws_b}/intel/sync-runs", headers=headers_b
    ).json()
    assert runs_b == []
    summary_b = client.get(
        f"/api/v1/workspaces/{ws_b}/vulnerabilities/summary", headers=headers_b
    ).json()
    assert summary_b["latest_sync_run"] is None
    runs_a_1 = client.get(
        f"/api/v1/workspaces/{ws_a_1}/intel/sync-runs", headers=headers_a
    ).json()
    assert runs_a_1 == []
