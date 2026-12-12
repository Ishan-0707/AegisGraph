"""Unit tests for workspace RBAC permissions and audit metadata sanitization."""

from app.modules.audit.service import sanitize_audit_metadata
from app.modules.auth.rbac import (
    Permission,
    WorkspaceRole,
    can_manage_target_role,
    has_permission,
)


def test_rbac_permission_matrix() -> None:
    for perm in Permission:
        assert has_permission(WorkspaceRole.OWNER, perm) is True

    assert has_permission(WorkspaceRole.ADMIN, Permission.MEMBER_MANAGE) is True
    assert has_permission(WorkspaceRole.ADMIN, Permission.AUDIT_READ) is True
    assert has_permission(WorkspaceRole.ADMIN, Permission.WORKSPACE_DELETE_OR_ARCHIVE) is False

    assert has_permission(WorkspaceRole.ANALYST, Permission.ASSET_WRITE) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.ASSET_DELETE) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.SCAN_CREATE) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.ARTIFACT_UPLOAD) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.VULN_TRIAGE) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.INTEL_SYNC) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.GRAPH_READ) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.GRAPH_SYNC) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.ATTACK_PATH_READ) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.ATTACK_PATH_MANAGE) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.TELEMETRY_READ) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.TELEMETRY_INGEST) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.ML_READ) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.ML_OPERATE) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.INTEL_CORRELATE_READ) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.INTEL_CORRELATE_MANAGE) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.ANALYST_READ) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.ANALYST_ASK) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.SIMULATION_READ) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.SIMULATION_RUN) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.INVESTIGATION_READ) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.INVESTIGATION_MANAGE) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.EVIDENCE_READ) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.EVIDENCE_MANAGE) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.REPORT_READ) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.REPORT_GENERATE) is True
    assert has_permission(WorkspaceRole.ANALYST, Permission.MEMBER_MANAGE) is False
    assert has_permission(WorkspaceRole.ANALYST, Permission.AUDIT_READ) is False

    assert has_permission(WorkspaceRole.VIEWER, Permission.ASSET_READ) is True
    assert has_permission(WorkspaceRole.VIEWER, Permission.SCAN_READ) is True
    assert has_permission(WorkspaceRole.VIEWER, Permission.FINDING_READ) is True
    assert has_permission(WorkspaceRole.VIEWER, Permission.VULN_READ) is True
    assert has_permission(WorkspaceRole.VIEWER, Permission.GRAPH_READ) is True
    assert has_permission(WorkspaceRole.VIEWER, Permission.ATTACK_PATH_READ) is True
    assert has_permission(WorkspaceRole.VIEWER, Permission.TELEMETRY_READ) is True
    assert has_permission(WorkspaceRole.VIEWER, Permission.ML_READ) is True
    assert has_permission(WorkspaceRole.VIEWER, Permission.INTEL_CORRELATE_READ) is True
    assert has_permission(WorkspaceRole.VIEWER, Permission.ANALYST_READ) is True
    assert has_permission(WorkspaceRole.VIEWER, Permission.SIMULATION_READ) is True
    assert has_permission(WorkspaceRole.VIEWER, Permission.INVESTIGATION_READ) is True
    assert has_permission(WorkspaceRole.VIEWER, Permission.EVIDENCE_READ) is True
    assert has_permission(WorkspaceRole.VIEWER, Permission.REPORT_READ) is True
    assert has_permission(WorkspaceRole.VIEWER, Permission.SIMULATION_RUN) is False
    assert has_permission(WorkspaceRole.VIEWER, Permission.INVESTIGATION_MANAGE) is False
    assert has_permission(WorkspaceRole.VIEWER, Permission.EVIDENCE_MANAGE) is False
    assert has_permission(WorkspaceRole.VIEWER, Permission.REPORT_GENERATE) is False
    assert has_permission(WorkspaceRole.VIEWER, Permission.INTEL_CORRELATE_MANAGE) is False
    assert has_permission(WorkspaceRole.VIEWER, Permission.ANALYST_ASK) is False
    assert has_permission(WorkspaceRole.VIEWER, Permission.TELEMETRY_INGEST) is False
    assert has_permission(WorkspaceRole.VIEWER, Permission.ML_OPERATE) is False
    assert has_permission(WorkspaceRole.VIEWER, Permission.ATTACK_PATH_MANAGE) is False
    assert has_permission(WorkspaceRole.VIEWER, Permission.GRAPH_SYNC) is False
    assert has_permission(WorkspaceRole.VIEWER, Permission.VULN_TRIAGE) is False
    assert has_permission(WorkspaceRole.VIEWER, Permission.INTEL_SYNC) is False
    assert has_permission(WorkspaceRole.VIEWER, Permission.SCAN_CREATE) is False
    assert has_permission(WorkspaceRole.VIEWER, Permission.ARTIFACT_UPLOAD) is False
    assert has_permission(WorkspaceRole.VIEWER, Permission.ASSET_WRITE) is False
    assert has_permission(WorkspaceRole.VIEWER, Permission.AUDIT_READ) is False


def test_role_management_hierarchy() -> None:
    assert can_manage_target_role(WorkspaceRole.OWNER, WorkspaceRole.OWNER) is True
    assert can_manage_target_role(WorkspaceRole.ADMIN, WorkspaceRole.OWNER) is False
    assert can_manage_target_role(WorkspaceRole.ADMIN, WorkspaceRole.ANALYST) is True
    assert can_manage_target_role(WorkspaceRole.ANALYST, WorkspaceRole.VIEWER) is False


def test_audit_metadata_sanitizer_redacts_secrets() -> None:
    raw = {
        "name": "prod-db",
        "password": "SuperSecretPassword1!",
        "nested": {
            "access_token": "jwt.token.here",
            "apiKey": "sk-1234",
            "safe_field": "kept",
        },
        "items": [{"secret_value": "hidden", "label": "ok"}],
    }
    cleaned = sanitize_audit_metadata(raw)
    assert cleaned["name"] == "prod-db"
    assert cleaned["password"] == "[REDACTED]"
    assert cleaned["nested"]["access_token"] == "[REDACTED]"
    assert cleaned["nested"]["apiKey"] == "[REDACTED]"
    assert cleaned["nested"]["safe_field"] == "kept"
    assert cleaned["items"][0]["secret_value"] == "[REDACTED]"
    assert cleaned["items"][0]["label"] == "ok"
