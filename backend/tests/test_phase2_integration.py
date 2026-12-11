"""End-to-end PostgreSQL integration tests for Phase 2 auth, RBAC, assets, and audit logs."""

import os
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.core.config import Settings
from app.core.database import build_engine
from app.main import create_app

RUN_INFRA_TESTS = os.getenv("RUN_INFRA_TESTS", "0") == "1"
pytestmark = pytest.mark.skipif(
    not RUN_INFRA_TESTS,
    reason="Set RUN_INFRA_TESTS=1 to run live PostgreSQL Phase 2 integration tests.",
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
def client() -> TestClient:
    settings = _live_settings()
    engine = build_engine(settings.database_url)
    with engine.begin() as conn:
        conn.execute(
            text(
                "TRUNCATE TABLE audit_logs, assets, workspace_memberships, "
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
                "TRUNCATE TABLE audit_logs, assets, workspace_memberships, "
                "refresh_tokens, workspaces, users RESTART IDENTITY CASCADE"
            )
        )
    cleanup_engine.dispose()


def _register_and_auth(
    client: TestClient, *, email: str, full_name: str, password: str = "StrongPass#2026"
) -> tuple[dict[str, str], dict]:
    res = client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": full_name, "password": password},
    )
    assert res.status_code == 201, res.text
    body = res.json()
    assert "password_hash" not in body["user"]
    headers = {"Authorization": f"Bearer {body['access_token']}"}
    return headers, body


def test_auth_register_login_refresh_rotation_and_logout(client: TestClient) -> None:
    headers, reg_body = _register_and_auth(
        client, email="owner@aegis.io", full_name="Alex Owner"
    )
    assert reg_body["user"]["default_workspace_id"] is not None
    assert "aegisgraph_refresh_token" in client.cookies

    me = client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["email"] == "owner@aegis.io"

    # Unauthenticated request rejected
    assert client.get("/api/v1/auth/me").status_code == 401

    # Expired access token rejected
    expired = jwt.encode(
        {
            "sub": reg_body["user"]["id"],
            "type": "access",
            "jti": "expired-jti",
            "iat": int((datetime.now(UTC) - timedelta(hours=2)).timestamp()),
            "exp": int((datetime.now(UTC) - timedelta(hours=1)).timestamp()),
        },
        _live_settings().jwt_secret_key,
        algorithm="HS256",
    )
    assert (
        client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired}"}).status_code
        == 401
    )

    # Duplicate email rejected
    dup = client.post(
        "/api/v1/auth/register",
        json={"email": "owner@aegis.io", "full_name": "Dup", "password": "StrongPass#2026"},
    )
    assert dup.status_code == 409

    # Invalid password login rejected + audited
    bad_login = client.post(
        "/api/v1/auth/login",
        json={"email": "owner@aegis.io", "password": "WrongPassword1!"},
    )
    assert bad_login.status_code == 401

    # Valid login + refresh rotation
    login_res = client.post(
        "/api/v1/auth/login",
        json={"email": "owner@aegis.io", "password": "StrongPass#2026"},
    )
    assert login_res.status_code == 200
    old_refresh = client.cookies.get("aegisgraph_refresh_token")
    assert old_refresh

    refresh_res = client.post("/api/v1/auth/refresh")
    assert refresh_res.status_code == 200
    new_refresh = client.cookies.get("aegisgraph_refresh_token")
    assert new_refresh and new_refresh != old_refresh

    # Reusing rotated refresh token is rejected and revokes the active session family
    reuse_res = client.post("/api/v1/auth/refresh", json={"refresh_token": old_refresh})
    assert reuse_res.status_code == 401
    revoked_new = client.post("/api/v1/auth/refresh", json={"refresh_token": new_refresh})
    assert revoked_new.status_code == 401

    # Re-login and test logout revocation
    client.post(
        "/api/v1/auth/login",
        json={"email": "owner@aegis.io", "password": "StrongPass#2026"},
    )
    logout_res = client.post("/api/v1/auth/logout", headers=headers)
    assert logout_res.status_code == 204
    assert client.post("/api/v1/auth/refresh").status_code == 401


def test_workspace_rbac_isolation_and_last_owner_protection(client: TestClient) -> None:
    owner_headers, owner_reg = _register_and_auth(
        client, email="owner@sec.io", full_name="Owner User"
    )
    admin_headers, _ = _register_and_auth(client, email="admin@sec.io", full_name="Admin User")
    analyst_headers, _ = _register_and_auth(
        client, email="analyst@sec.io", full_name="Analyst User"
    )
    viewer_headers, _ = _register_and_auth(client, email="viewer@sec.io", full_name="Viewer User")
    outsider_headers, _ = _register_and_auth(
        client, email="outsider@sec.io", full_name="Outsider User"
    )

    ws_id = owner_reg["user"]["default_workspace_id"]

    # Create a second workspace and verify default workspace switching
    ws2_res = client.post(
        "/api/v1/workspaces",
        headers=owner_headers,
        json={"name": "Staging Lab", "set_as_default": False},
    )
    assert ws2_res.status_code == 201
    ws2_id = ws2_res.json()["id"]
    switch_res = client.patch(
        "/api/v1/auth/me/default-workspace",
        headers=owner_headers,
        json={"workspace_id": ws2_id},
    )
    assert switch_res.status_code == 200
    assert switch_res.json()["default_workspace_id"] == ws2_id

    # Cannot archive only active workspace for outsider
    outsider_ws_id = client.get("/api/v1/workspaces", headers=outsider_headers).json()[0]["id"]
    assert (
        client.delete(f"/api/v1/workspaces/{outsider_ws_id}", headers=outsider_headers).status_code
        == 409
    )

    # Add Admin, Analyst, Viewer to ws_id
    m_admin = client.post(
        f"/api/v1/workspaces/{ws_id}/members",
        headers=owner_headers,
        json={"email": "admin@sec.io", "role": "admin"},
    )
    assert m_admin.status_code == 201
    m_analyst = client.post(
        f"/api/v1/workspaces/{ws_id}/members",
        headers=admin_headers,
        json={"email": "analyst@sec.io", "role": "analyst"},
    )
    assert m_analyst.status_code == 201
    m_viewer = client.post(
        f"/api/v1/workspaces/{ws_id}/members",
        headers=admin_headers,
        json={"email": "viewer@sec.io", "role": "viewer"},
    )
    assert m_viewer.status_code == 201

    # Admin cannot add an Owner or delete workspace
    assert (
        client.post(
            f"/api/v1/workspaces/{ws_id}/members",
            headers=admin_headers,
            json={"email": "outsider@sec.io", "role": "owner"},
        ).status_code
        == 403
    )
    assert client.delete(f"/api/v1/workspaces/{ws_id}", headers=admin_headers).status_code == 403

    # Last-owner protection (cannot demote or remove last owner)
    members = client.get(f"/api/v1/workspaces/{ws_id}/members", headers=owner_headers).json()
    owner_member_id = next(m["id"] for m in members if m["role"] == "owner")
    assert (
        client.patch(
            f"/api/v1/workspaces/{ws_id}/members/{owner_member_id}",
            headers=owner_headers,
            json={"role": "admin"},
        ).status_code
        == 409
    )
    assert (
        client.delete(
            f"/api/v1/workspaces/{ws_id}/members/{owner_member_id}",
            headers=owner_headers,
        ).status_code
        == 409
    )

    # Cross-workspace outsider gets 404 (no tenant enumeration)
    assert client.get(f"/api/v1/workspaces/{ws_id}", headers=outsider_headers).status_code == 404
    assert (
        client.get(f"/api/v1/workspaces/{ws_id}/assets", headers=outsider_headers).status_code
        == 404
    )

    # Viewer is read-only; Analyst can manage assets but not workspace/members/audit
    assert (
        client.post(
            f"/api/v1/workspaces/{ws_id}/assets",
            headers=viewer_headers,
            json={"name": "blocked-box", "asset_type": "server"},
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/v1/workspaces/{ws_id}",
            headers=analyst_headers,
            json={"name": "Nope"},
        ).status_code
        == 403
    )
    assert (
        client.get(f"/api/v1/workspaces/{ws_id}/audit-logs", headers=analyst_headers).status_code
        == 403
    )
    assert (
        client.get(f"/api/v1/workspaces/{ws_id}/audit-logs", headers=viewer_headers).status_code
        == 403
    )


def test_asset_crud_filtering_pagination_isolation_and_audit(client: TestClient) -> None:
    owner_headers, owner_reg = _register_and_auth(
        client, email="assets-owner@sec.io", full_name="Asset Owner"
    )
    other_headers, other_reg = _register_and_auth(
        client, email="other-owner@sec.io", full_name="Other Owner"
    )

    ws_id = owner_reg["user"]["default_workspace_id"]
    other_ws_id = other_reg["user"]["default_workspace_id"]

    # Create multiple assets across categories & criticalities
    a1 = client.post(
        f"/api/v1/workspaces/{ws_id}/assets",
        headers=owner_headers,
        json={
            "name": "core-auth-api",
            "asset_type": "application",
            "hostname": "auth-api.prod.internal",
            "ip_address": "10.0.1.15",
            "environment": "production",
            "criticality": "critical",
            "business_owner": "Identity Platform",
            "tags": ["Internet-Facing", "JWT"],
        },
    )
    assert a1.status_code == 201
    asset1_id = a1.json()["id"]
    assert a1.json()["tags"] == ["internet-facing", "jwt"]

    # Duplicate active name or hostname rejected in same workspace
    assert (
        client.post(
            f"/api/v1/workspaces/{ws_id}/assets",
            headers=owner_headers,
            json={"name": "CORE-AUTH-API", "asset_type": "application"},
        ).status_code
        == 409
    )
    assert (
        client.post(
            f"/api/v1/workspaces/{ws_id}/assets",
            headers=owner_headers,
            json={
                "name": "another-name",
                "asset_type": "server",
                "hostname": "AUTH-API.PROD.INTERNAL",
            },
        ).status_code
        == 409
    )

    # Same asset name allowed in a different workspace (tenant isolation)
    assert (
        client.post(
            f"/api/v1/workspaces/{other_ws_id}/assets",
            headers=other_headers,
            json={"name": "core-auth-api", "asset_type": "application"},
        ).status_code
        == 201
    )

    # Cross-workspace asset detail/update/delete denied with 404
    assert (
        client.get(
            f"/api/v1/workspaces/{other_ws_id}/assets/{asset1_id}", headers=other_headers
        ).status_code
        == 404
    )

    # Invalid IP rejected
    assert (
        client.post(
            f"/api/v1/workspaces/{ws_id}/assets",
            headers=owner_headers,
            json={"name": "bad-ip-host", "asset_type": "server", "ip_address": "999.999.1.1"},
        ).status_code
        == 422
    )

    # Add 2 more assets for search/filter/pagination
    for idx, (cat, env, crit) in enumerate(
        [("database", "production", "high"), ("repository", "development", "low")], start=2
    ):
        res = client.post(
            f"/api/v1/workspaces/{ws_id}/assets",
            headers=owner_headers,
            json={
                "name": f"asset-{idx}-{cat}",
                "asset_type": cat,
                "environment": env,
                "criticality": crit,
            },
        )
        assert res.status_code == 201

    # Filter & paginate
    filtered = client.get(
        f"/api/v1/workspaces/{ws_id}/assets?criticality=critical&page=1&page_size=2",
        headers=owner_headers,
    )
    assert filtered.status_code == 200
    f_body = filtered.json()
    assert f_body["total"] == 1
    assert f_body["items"][0]["id"] == asset1_id
    assert f_body["summary"]["total_active"] == 3
    assert f_body["summary"]["by_category"]["application"] == 1
    assert f_body["summary"]["by_category"]["database"] == 1

    # Update + archive + permanent delete
    patched = client.patch(
        f"/api/v1/workspaces/{ws_id}/assets/{asset1_id}",
        headers=owner_headers,
        json={"operating_system": "Ubuntu 24.04 LTS"},
    )
    assert patched.status_code == 200
    assert patched.json()["operating_system"] == "Ubuntu 24.04 LTS"

    archived = client.delete(
        f"/api/v1/workspaces/{ws_id}/assets/{asset1_id}", headers=owner_headers
    )
    assert archived.status_code == 204
    assert (
        client.delete(
            f"/api/v1/workspaces/{ws_id}/assets/{asset1_id}?permanent=true", headers=owner_headers
        ).status_code
        == 204
    )

    # Verify audit trail recorded operations and exposed zero secrets
    audit_res = client.get(
        f"/api/v1/workspaces/{ws_id}/audit-logs?page_size=50", headers=owner_headers
    )
    assert audit_res.status_code == 200
    actions = {item["action"] for item in audit_res.json()["items"]}
    expected_actions = {
        "auth.register.success",
        "asset.created",
        "asset.updated",
        "asset.archived",
        "asset.deleted",
    }
    assert expected_actions.issubset(actions)
    raw_audit_text = audit_res.text.lower()
    assert "strongpass#2026" not in raw_audit_text
    assert "password_hash" not in raw_audit_text
