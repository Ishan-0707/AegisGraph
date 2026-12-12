"""Centralized workspace Role-Based Access Control (RBAC) policy."""

from enum import StrEnum


class WorkspaceRole(StrEnum):
    """Workspace membership roles ordered from highest to lowest privilege."""

    OWNER = "owner"
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


class Permission(StrEnum):
    """Granular workspace permissions enforced on backend routes."""

    WORKSPACE_READ = "workspace:read"
    WORKSPACE_UPDATE = "workspace:update"
    WORKSPACE_DELETE_OR_ARCHIVE = "workspace:delete_or_archive"

    MEMBER_READ = "member:read"
    MEMBER_MANAGE = "member:manage"

    ASSET_READ = "asset:read"
    ASSET_WRITE = "asset:write"
    ASSET_DELETE = "asset:delete"

    SCAN_READ = "scan:read"
    SCAN_CREATE = "scan:create"
    SCAN_CANCEL = "scan:cancel"
    ARTIFACT_UPLOAD = "artifact:upload"
    FINDING_READ = "finding:read"

    VULN_READ = "vuln:read"
    VULN_TRIAGE = "vuln:triage"
    INTEL_SYNC = "intel:sync"

    GRAPH_READ = "graph:read"
    GRAPH_SYNC = "graph:sync"

    ATTACK_PATH_READ = "attack_path:read"
    ATTACK_PATH_MANAGE = "attack_path:manage"

    TELEMETRY_READ = "telemetry:read"
    TELEMETRY_INGEST = "telemetry:ingest"
    ML_READ = "ml:read"
    ML_OPERATE = "ml:operate"

    INTEL_CORRELATE_READ = "intel_correlate:read"
    INTEL_CORRELATE_MANAGE = "intel_correlate:manage"
    ANALYST_READ = "analyst:read"
    ANALYST_ASK = "analyst:ask"

    SIMULATION_READ = "simulation:read"
    SIMULATION_RUN = "simulation:run"
    INVESTIGATION_READ = "investigation:read"
    INVESTIGATION_MANAGE = "investigation:manage"
    EVIDENCE_READ = "evidence:read"
    EVIDENCE_MANAGE = "evidence:manage"
    REPORT_READ = "report:read"
    REPORT_GENERATE = "report:generate"

    AUDIT_READ = "audit:read"


ROLE_PERMISSIONS: dict[WorkspaceRole, frozenset[Permission]] = {
    WorkspaceRole.OWNER: frozenset(Permission),
    WorkspaceRole.ADMIN: frozenset(
        {
            Permission.WORKSPACE_READ,
            Permission.WORKSPACE_UPDATE,
            Permission.MEMBER_READ,
            Permission.MEMBER_MANAGE,
            Permission.ASSET_READ,
            Permission.ASSET_WRITE,
            Permission.ASSET_DELETE,
            Permission.SCAN_READ,
            Permission.SCAN_CREATE,
            Permission.SCAN_CANCEL,
            Permission.ARTIFACT_UPLOAD,
            Permission.FINDING_READ,
            Permission.VULN_READ,
            Permission.VULN_TRIAGE,
            Permission.INTEL_SYNC,
            Permission.GRAPH_READ,
            Permission.GRAPH_SYNC,
            Permission.ATTACK_PATH_READ,
            Permission.ATTACK_PATH_MANAGE,
            Permission.TELEMETRY_READ,
            Permission.TELEMETRY_INGEST,
            Permission.ML_READ,
            Permission.ML_OPERATE,
            Permission.INTEL_CORRELATE_READ,
            Permission.INTEL_CORRELATE_MANAGE,
            Permission.ANALYST_READ,
            Permission.ANALYST_ASK,
            Permission.SIMULATION_READ,
            Permission.SIMULATION_RUN,
            Permission.INVESTIGATION_READ,
            Permission.INVESTIGATION_MANAGE,
            Permission.EVIDENCE_READ,
            Permission.EVIDENCE_MANAGE,
            Permission.REPORT_READ,
            Permission.REPORT_GENERATE,
            Permission.AUDIT_READ,
        }
    ),
    WorkspaceRole.ANALYST: frozenset(
        {
            Permission.WORKSPACE_READ,
            Permission.MEMBER_READ,
            Permission.ASSET_READ,
            Permission.ASSET_WRITE,
            Permission.ASSET_DELETE,
            Permission.SCAN_READ,
            Permission.SCAN_CREATE,
            Permission.SCAN_CANCEL,
            Permission.ARTIFACT_UPLOAD,
            Permission.FINDING_READ,
            Permission.VULN_READ,
            Permission.VULN_TRIAGE,
            Permission.INTEL_SYNC,
            Permission.GRAPH_READ,
            Permission.GRAPH_SYNC,
            Permission.ATTACK_PATH_READ,
            Permission.ATTACK_PATH_MANAGE,
            Permission.TELEMETRY_READ,
            Permission.TELEMETRY_INGEST,
            Permission.ML_READ,
            Permission.ML_OPERATE,
            Permission.INTEL_CORRELATE_READ,
            Permission.INTEL_CORRELATE_MANAGE,
            Permission.ANALYST_READ,
            Permission.ANALYST_ASK,
            Permission.SIMULATION_READ,
            Permission.SIMULATION_RUN,
            Permission.INVESTIGATION_READ,
            Permission.INVESTIGATION_MANAGE,
            Permission.EVIDENCE_READ,
            Permission.EVIDENCE_MANAGE,
            Permission.REPORT_READ,
            Permission.REPORT_GENERATE,
        }
    ),
    WorkspaceRole.VIEWER: frozenset(
        {
            Permission.WORKSPACE_READ,
            Permission.MEMBER_READ,
            Permission.ASSET_READ,
            Permission.SCAN_READ,
            Permission.FINDING_READ,
            Permission.VULN_READ,
            Permission.GRAPH_READ,
            Permission.ATTACK_PATH_READ,
            Permission.TELEMETRY_READ,
            Permission.ML_READ,
            Permission.INTEL_CORRELATE_READ,
            Permission.ANALYST_READ,
            Permission.SIMULATION_READ,
            Permission.INVESTIGATION_READ,
            Permission.EVIDENCE_READ,
            Permission.REPORT_READ,
        }
    ),
}


def has_permission(role: str | WorkspaceRole, permission: Permission) -> bool:
    """Return True if the given role grants the requested permission."""
    try:
        parsed = role if isinstance(role, WorkspaceRole) else WorkspaceRole(role)
    except ValueError:
        return False
    return permission in ROLE_PERMISSIONS[parsed]


def can_manage_target_role(actor_role: WorkspaceRole, target_role: WorkspaceRole) -> bool:
    """Enforce privilege hierarchy: only owners may assign, modify, or remove owners."""
    if actor_role == WorkspaceRole.OWNER:
        return True
    if actor_role == WorkspaceRole.ADMIN:
        return target_role != WorkspaceRole.OWNER
    return False
