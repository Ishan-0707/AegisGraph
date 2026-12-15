"""Phase 3 integration tests: live scanners, ingestion APIs, Celery task, and RBAC."""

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
from app.modules.ingestion.scanners import probe_scanner_binary, run_semgrep, run_trivy
from app.modules.ingestion.tasks import execute_scan_job_sync

RUN_INFRA_TESTS = os.getenv("RUN_INFRA_TESTS", "0") == "1"
pytestmark = pytest.mark.skipif(
    not RUN_INFRA_TESTS,
    reason="Set RUN_INFRA_TESTS=1 to run live PostgreSQL/worker Phase 3 integration tests.",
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
                "TRUNCATE TABLE security_findings, asset_packages, scanner_executions, "
                "scan_jobs, ingestion_artifacts, audit_logs, assets, workspace_memberships, "
                "refresh_tokens, workspaces, users RESTART IDENTITY CASCADE"
            )
        )
    engine.dispose()

    application = create_app(settings_override=settings)
    with TestClient(application) as tc:
        yield tc

    cleanup_engine = build_engine(settings.database_url)
    with cleanup_engine.begin() as conn:
        conn.execute(
            text(
                "TRUNCATE TABLE security_findings, asset_packages, scanner_executions, "
                "scan_jobs, ingestion_artifacts, audit_logs, assets, workspace_memberships, "
                "refresh_tokens, workspaces, users RESTART IDENTITY CASCADE"
            )
        )
    cleanup_engine.dispose()


def test_real_scanner_binaries_execute_when_installed(tmp_path: Path) -> None:
    """When executed inside the worker container, run real Semgrep and Trivy binaries."""
    if not shutil.which("semgrep") or not shutil.which("trivy"):
        pytest.skip("Scanner binaries are installed in the worker container image.")

    settings = _live_settings()
    semgrep_probe = probe_scanner_binary("semgrep")
    osv_probe = probe_scanner_binary("osv-scanner")
    trivy_probe = probe_scanner_binary("trivy")
    assert semgrep_probe.available and semgrep_probe.version
    assert osv_probe.available and osv_probe.version
    assert trivy_probe.available and trivy_probe.version

    # Execute real Semgrep binary against deliberately vulnerable sample file
    vuln_py = tmp_path / "vuln_sample.py"
    vuln_py.write_text(
        "import subprocess, yaml\n"
        "def run_cmd(user_in):\n"
        "    subprocess.run(user_in, shell=True)\n"
        "    return yaml.load(user_in)\n",
        encoding="utf-8",
    )
    sg_out = run_semgrep(tmp_path, settings=settings)
    assert sg_out.status == "succeeded", sg_out.error_message
    assert sg_out.parsed_json is not None
    rule_ids = {r.get("check_id") for r in sg_out.parsed_json.get("results", [])}
    assert any("subprocess-shell-true" in (rid or "") for rid in rule_ids)
    assert any("unsafe-yaml-load" in (rid or "") for rid in rule_ids)

    # Execute real Trivy binary against a CycloneDX SBOM file
    sbom_path = tmp_path / "sample.cdx.json"
    sbom_path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "version": 1,
                "components": [
                    {
                        "type": "library",
                        "name": "requests",
                        "version": "2.31.0",
                        "purl": "pkg:pypi/requests@2.31.0",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    trivy_out = run_trivy(sbom_path, is_sbom=True, settings=settings)
    assert trivy_out.status == "succeeded", trivy_out.error_message
    assert trivy_out.parsed_json is not None


def test_ingestion_scan_lifecycle_findings_rbac_and_isolation(
    client: TestClient, monkeypatch, tmp_path: Path
) -> None:
    # Register owner, viewer, and outsider
    owner_res = client.post(
        "/api/v1/auth/register",
        json={
            "email": "scan-owner@sec.io",
            "full_name": "Scan Owner",
            "password": "StrongPass#2026",
        },
    )
    assert owner_res.status_code == 201
    owner_headers = {"Authorization": f"Bearer {owner_res.json()['access_token']}"}
    ws_id = owner_res.json()["user"]["default_workspace_id"]

    viewer_res = client.post(
        "/api/v1/auth/register",
        json={
            "email": "scan-viewer@sec.io",
            "full_name": "Scan Viewer",
            "password": "StrongPass#2026",
        },
    )
    viewer_headers = {"Authorization": f"Bearer {viewer_res.json()['access_token']}"}

    outsider_res = client.post(
        "/api/v1/auth/register",
        json={
            "email": "scan-outsider@sec.io",
            "full_name": "Outsider",
            "password": "StrongPass#2026",
        },
    )
    outsider_headers = {"Authorization": f"Bearer {outsider_res.json()['access_token']}"}

    assert (
        client.post(
            f"/api/v1/workspaces/{ws_id}/members",
            headers=owner_headers,
            json={"email": "scan-viewer@sec.io", "role": "viewer"},
        ).status_code
        == 201
    )

    # Check scanners endpoint
    scanners_res = client.get(f"/api/v1/workspaces/{ws_id}/scanners", headers=owner_headers)
    assert scanners_res.status_code == 200
    assert len(scanners_res.json()["scanners"]) == 3

    # Viewer blocked from uploading/registering/creating scans
    assert (
        client.post(
            f"/api/v1/workspaces/{ws_id}/artifacts/repository",
            headers=viewer_headers,
            json={"repository_url": "https://github.com/Ishan-0707/AgesisGraph.git"},
        ).status_code
        == 403
    )

    # Invalid executable upload rejected
    bad_upload = client.post(
        f"/api/v1/workspaces/{ws_id}/artifacts/upload",
        headers=owner_headers,
        files={"file": ("malware.exe", b"MZ\x90\x00\x03\x00", "application/octet-stream")},
    )
    assert bad_upload.status_code == 422

    # Upload a pre-generated Trivy report JSON and normalize via synchronous worker execution
    trivy_report = {
        "SchemaVersion": 2,
        "Results": [
            {
                "Target": "requirements.txt",
                "Type": "pip",
                "Packages": [{"Name": "django", "Version": "3.2.0"}],
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2023-36053",
                        "PkgName": "django",
                        "InstalledVersion": "3.2.0",
                        "FixedVersion": "3.2.20",
                        "Severity": "HIGH",
                        "Title": "ReDoS in EmailValidator",
                        "CweIDs": ["CWE-1333"],
                    }
                ],
            }
        ],
    }
    upload_res = client.post(
        f"/api/v1/workspaces/{ws_id}/artifacts/upload",
        headers=owner_headers,
        data={"source_type": "scanner_report_upload"},
        files={
            "file": (
                "trivy-report.json",
                json.dumps(trivy_report).encode("utf-8"),
                "application/json",
            )
        },
    )
    assert upload_res.status_code == 201, upload_res.text
    artifact_id = upload_res.json()["id"]

    # Mock Celery send_task to return deterministic task id so we can test cancel + worker execution
    class DummyTask:
        id = "celery-test-task-1"

    monkeypatch.setattr(
        "app.modules.ingestion.service.celery_app.send_task",
        lambda *_args, **_kwargs: DummyTask(),
    )

    # Create scan 1 and cancel while queued
    scan1 = client.post(
        f"/api/v1/workspaces/{ws_id}/scans",
        headers=owner_headers,
        json={"artifact_id": artifact_id, "scanners": ["trivy"]},
    )
    assert scan1.status_code == 202
    scan1_id = scan1.json()["id"]
    cancel_viewer_res = client.post(
        f"/api/v1/workspaces/{ws_id}/scans/{scan1_id}/cancel",
        headers=viewer_headers,
    )
    assert cancel_viewer_res.status_code == 403
    cancelled = client.post(
        f"/api/v1/workspaces/{ws_id}/scans/{scan1_id}/cancel",
        headers=owner_headers,
    )
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"

    # Create scan 2 and execute worker task logic synchronously
    scan2 = client.post(
        f"/api/v1/workspaces/{ws_id}/scans",
        headers=owner_headers,
        json={"artifact_id": artifact_id, "scanners": ["trivy"]},
    )
    assert scan2.status_code == 202
    scan2_id = scan2.json()["id"]

    settings = _live_settings(str(tmp_path / "ingestion"))
    engine = build_engine(settings.database_url)
    session_factory = build_session_factory(engine)
    db = session_factory()
    try:
        final_status = execute_scan_job_sync(
            db, scan_job_id=uuid.UUID(scan2_id), settings=settings
        )
        assert final_status == "completed"
    finally:
        db.close()
        engine.dispose()

    # Cannot cancel completed scan
    cancel_done_res = client.post(
        f"/api/v1/workspaces/{ws_id}/scans/{scan2_id}/cancel",
        headers=owner_headers,
    )
    assert cancel_done_res.status_code == 409

    # Verify normalized findings & extracted packages
    findings_res = client.get(
        f"/api/v1/workspaces/{ws_id}/findings?scan_job_id={scan2_id}",
        headers=viewer_headers,
    )
    assert findings_res.status_code == 200
    f_body = findings_res.json()
    assert f_body["total"] == 1
    assert f_body["summary"]["by_scanner"]["trivy"] == 1
    finding_id = f_body["items"][0]["id"]
    assert f_body["items"][0]["cve_ids"] == ["CVE-2023-36053"]

    detail_res = client.get(
        f"/api/v1/workspaces/{ws_id}/findings/{finding_id}", headers=viewer_headers
    )
    assert detail_res.status_code == 200
    assert detail_res.json()["fixed_version"] == "3.2.20"

    pkgs_res = client.get(
        f"/api/v1/workspaces/{ws_id}/packages?scan_job_id={scan2_id}", headers=viewer_headers
    )
    assert pkgs_res.status_code == 200
    assert pkgs_res.json()["items"][0]["name"] == "django"

    # Cross-workspace isolation returns 404 for outsider
    outsider_scans_res = client.get(
        f"/api/v1/workspaces/{ws_id}/scans",
        headers=outsider_headers,
    )
    assert outsider_scans_res.status_code == 404
    assert (
        client.get(
            f"/api/v1/workspaces/{ws_id}/findings/{finding_id}", headers=outsider_headers
        ).status_code
        == 404
    )

    # Oversized streamed ingestion upload returns 413 and leaves zero .tmp files or DB rows
    tmp_dir = tmp_path / "ingestion" / ".tmp"
    small_settings = _live_settings(str(tmp_path / "ingestion"))
    small_settings.max_ingestion_upload_bytes = 1024
    small_app = create_app(settings_override=small_settings)
    with TestClient(small_app) as sc:
        over_res = sc.post(
            f"/api/v1/workspaces/{ws_id}/artifacts/upload",
            headers=owner_headers,
            files={"file": ("oversized.py", b"x" * 2048, "text/plain")},
        )
        assert over_res.status_code == 413
    if tmp_dir.exists():
        assert list(tmp_dir.glob("*")) == []
    artifacts_after = client.get(
        f"/api/v1/workspaces/{ws_id}/artifacts", headers=owner_headers
    ).json()
    assert not any(a["original_filename"] == "oversized.py" for a in artifacts_after)
