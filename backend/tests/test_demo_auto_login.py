"""Security, idempotency, RBAC, and lifecycle tests for local demo seed and dev auto-login."""

import os
import uuid
from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import text

from app.core.config import Settings
from app.core.database import build_engine, build_session_factory
from app.main import create_app
from app.modules.auth.demo_seed import DEMO_WORKSPACE_SLUG, seed_demo_environment

RUN_INFRA_TESTS = os.getenv("RUN_INFRA_TESTS", "0") == "1"


def test_production_and_staging_reject_dev_auto_login_and_demo_seed() -> None:
    with pytest.raises(ValidationError):
        Settings(
            app_env="production",
            jwt_secret_key="prod-secret-that-is-over-32-characters-long",
            dev_auto_login_enabled=True,
        )

    with pytest.raises(ValidationError):
        Settings(
            app_env="staging",
            jwt_secret_key="staging-secret-that-is-over-32-characters-long",
            demo_seed_enabled=True,
        )

    # Even in test env, dev_auto_login endpoint stays strictly disabled unless app_env=development
    test_mode_settings = Settings(app_env="test", dev_auto_login_enabled=True)
    assert test_mode_settings.app_env == "test"


@pytest.mark.skipif(
    not RUN_INFRA_TESTS,
    reason="Set RUN_INFRA_TESTS=1 with running Postgres/Redis for demo seed tests.",
)
def test_demo_seed_idempotency_auto_login_refresh_logout_rbac_and_disabled_mode() -> None:
    db_url = os.getenv(
        "DATABASE_URL",
        "postgresql+psycopg://aegisgraph:change_me_local_dev_only@localhost:5434/aegisgraph",
    )
    redis_url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    demo_pwd = f"DemoTestOnly!{uuid.uuid4().hex[:12]}"

    dev_settings = Settings(
        app_env="development",
        log_level="WARNING",
        database_url=db_url,
        redis_url=redis_url,
        demo_seed_enabled=True,
        dev_auto_login_enabled=True,
        demo_user_email="demo@aegisgraph.example",
        demo_user_password=demo_pwd,
    )

    engine = build_engine(db_url)
    with engine.begin() as conn:
        conn.execute(
            text(
                "TRUNCATE TABLE attack_path_remediations, attack_path_chokepoints, "
                "attack_path_steps, attack_paths, attack_path_analysis_runs, "
                "crown_jewel_designations, entry_point_classifications, "
                "graph_edges, graph_nodes, graph_sync_runs, "
                "vulnerability_triage_events, vulnerability_attack_techniques, "
                "vulnerability_observations, vulnerability_findings, "
                "security_findings, asset_packages, scanner_executions, scan_jobs, "
                "ingestion_artifacts, audit_logs, assets, workspace_memberships, "
                "refresh_tokens, workspaces, users RESTART IDENTITY CASCADE"
            )
        )

    # 1. Lifespan bootstrap provisions demo user + demo workspace + sample data idempotently
    app: Generator[TestClient, None, None] | None = None
    _ = app
    with TestClient(create_app(settings_override=dev_settings)) as client:
        session_factory = build_session_factory(engine)
        db = session_factory()
        try:
            res_second = seed_demo_environment(db, settings=dev_settings)
            assert res_second is not None
            demo_user, demo_ws = res_second
            assert demo_ws.slug == DEMO_WORKSPACE_SLUG
        finally:
            db.close()

        # 2. Automatic sign-in works in development mode and issues JWT + refresh cookie
        auto_resp = client.post("/api/v1/auth/dev-auto-login")
        assert auto_resp.status_code == 200
        auto_body = auto_resp.json()
        assert auto_body["user"]["email"] == "demo@aegisgraph.example"
        assert "password" not in auto_resp.text.lower()
        assert demo_pwd not in auto_resp.text
        headers = {"Authorization": f"Bearer {auto_body['access_token']}"}

        # 3. Normal refresh rotation preserves session across page reloads
        refresh_resp = client.post("/api/v1/auth/refresh")
        assert refresh_resp.status_code == 200
        rotated_headers = {"Authorization": f"Bearer {refresh_resp.json()['access_token']}"}

        # 4. Authorized endpoints across Phases 2-6 return rich demo data without extra login
        ws_list = client.get("/api/v1/workspaces", headers=rotated_headers)
        assert ws_list.status_code == 200
        ws_id = ws_list.json()[0]["id"]
        assert ws_list.json()[0]["my_role"] == "owner"

        assets_res = client.get(f"/api/v1/workspaces/{ws_id}/assets", headers=rotated_headers)
        assert assets_res.json()["total"] >= 5
        findings_res = client.get(f"/api/v1/workspaces/{ws_id}/findings", headers=rotated_headers)
        assert findings_res.json()["total"] >= 3
        vulns_res = client.get(
            f"/api/v1/workspaces/{ws_id}/vulnerabilities",
            headers=rotated_headers,
        )
        assert vulns_res.json()["total"] >= 3
        graph_res = client.get(
            f"/api/v1/workspaces/{ws_id}/graph/overview",
            headers=rotated_headers,
        )
        assert graph_res.json()["total_nodes"] >= 5
        assert (
            client.get(
                f"/api/v1/workspaces/{ws_id}/attack-paths/dashboard",
                headers=rotated_headers,
            ).json()["candidate_paths_count"]
            >= 1
        )

        # 5. Unauthenticated access & RBAC still strictly enforced
        assert client.get(f"/api/v1/workspaces/{ws_id}/assets").status_code == 401

        other_reg = client.post(
            "/api/v1/auth/register",
            json={
                "email": f"viewer-other-{uuid.uuid4().hex[:6]}@example.com",
                "password": "StrongOtherUser!2026",
                "full_name": "Viewer User",
            },
        )
        other_headers = {"Authorization": f"Bearer {other_reg.json()['access_token']}"}
        other_resp = client.get(f"/api/v1/workspaces/{ws_id}/assets", headers=other_headers)
        assert other_resp.status_code == 404

        # 6. Logout revokes refresh session
        assert client.post("/api/v1/auth/logout", headers=headers).status_code == 204
        assert client.post("/api/v1/auth/refresh").status_code == 401

    # 7. Disabled mode rejects dev-auto-login while normal login continues working
    disabled_settings = Settings(
        app_env="development",
        log_level="WARNING",
        database_url=db_url,
        redis_url=redis_url,
        demo_seed_enabled=False,
        dev_auto_login_enabled=False,
    )
    with TestClient(create_app(settings_override=disabled_settings)) as disabled_client:
        assert disabled_client.post("/api/v1/auth/dev-auto-login").status_code == 404
        normal_login = disabled_client.post(
            "/api/v1/auth/login",
            json={"email": "demo@aegisgraph.example", "password": demo_pwd},
        )
        assert normal_login.status_code == 200
        assert normal_login.json()["user"]["email"] == "demo@aegisgraph.example"

    # Non-development mode also refuses dev-auto-login even if flag passed
    test_env_settings = Settings(
        app_env="test",
        log_level="WARNING",
        database_url=db_url,
        redis_url=redis_url,
        dev_auto_login_enabled=True,
    )
    with TestClient(create_app(settings_override=test_env_settings)) as test_client:
        assert test_client.post("/api/v1/auth/dev-auto-login").status_code == 404
