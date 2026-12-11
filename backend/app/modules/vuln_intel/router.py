"""Workspace-scoped HTTP routes for vulnerability intelligence, enrichment, and triage."""

import uuid

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.modules.auth.dependencies import (
    WorkspaceContext,
    get_client_ip,
    require_permission,
)
from app.modules.auth.rbac import Permission
from app.modules.vuln_intel.schemas import (
    AddTriageNoteRequest,
    AssignVulnerabilityRequest,
    CveIntelInspectorResponse,
    EnrichmentStatus,
    IntelSyncRequest,
    IntelSyncRunOut,
    PriorityLevel,
    SortDirection,
    SyncDedupResponse,
    TriageStatus,
    TriageUpdateRequest,
    VulnerabilityDetailResponse,
    VulnerabilityFindingOut,
    VulnerabilityListResponse,
    VulnerabilitySummaryResponse,
    VulnerabilityTriageEventOut,
    VulnSortField,
)
from app.modules.vuln_intel.service import (
    add_vulnerability_note,
    assign_vulnerability,
    enrich_single_vulnerability,
    get_vulnerability_detail,
    get_vulnerability_summary,
    inspect_cve_intel,
    list_intel_sync_runs,
    list_triage_history,
    list_vulnerabilities,
    sync_workspace_dedup,
    trigger_intel_sync,
    update_vulnerability_triage,
)

router = APIRouter(
    prefix="/workspaces/{workspace_id}",
    tags=["Vulnerability & Threat Intelligence"],
)


@router.get(
    "/vulnerabilities/summary",
    response_model=VulnerabilitySummaryResponse,
    summary="Get workspace vulnerability intelligence dashboard statistics",
)
def get_summary(
    workspace_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.VULN_READ)),
) -> VulnerabilitySummaryResponse:
    return get_vulnerability_summary(db, workspace_id=ctx.workspace.id)


@router.get(
    "/vulnerabilities",
    response_model=VulnerabilityListResponse,
    summary="List deduplicated and prioritized workspace vulnerabilities",
)
def get_vulnerabilities(
    workspace_id: uuid.UUID,
    search: str | None = Query(default=None, max_length=120),
    severity: str | None = Query(default=None, pattern="^(critical|high|medium|low|info)$"),
    priority_level: PriorityLevel | None = Query(default=None),
    triage_status: TriageStatus | None = Query(default=None),
    enrichment_status: EnrichmentStatus | None = Query(default=None),
    source_scanner: str | None = Query(default=None, pattern="^(semgrep|osv-scanner|trivy)$"),
    asset_id: uuid.UUID | None = Query(default=None),
    assigned_to_user_id: uuid.UUID | None = Query(default=None),
    is_kev: bool | None = Query(default=None),
    min_epss: float | None = Query(default=None, ge=0.0, le=1.0),
    min_cvss: float | None = Query(default=None, ge=0.0, le=10.0),
    sort_by: VulnSortField = Query(default="priority_score"),
    sort_dir: SortDirection = Query(default="desc"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.VULN_READ)),
) -> VulnerabilityListResponse:
    return list_vulnerabilities(
        db,
        workspace_id=ctx.workspace.id,
        search=search,
        severity=severity,
        priority_level=priority_level,
        triage_status=triage_status,
        enrichment_status=enrichment_status,
        source_scanner=source_scanner,
        asset_id=asset_id,
        assigned_to_user_id=assigned_to_user_id,
        is_kev=is_kev,
        min_epss=min_epss,
        min_cvss=min_cvss,
        sort_by=sort_by,
        sort_dir=sort_dir,
        page=page,
        page_size=page_size,
    )


@router.post(
    "/vulnerabilities/sync",
    response_model=SyncDedupResponse,
    summary="Deduplicate Phase 3 scan findings into canonical vulnerabilities and recalculate",
)
def sync_findings_to_vulns(
    workspace_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.VULN_TRIAGE)),
) -> SyncDedupResponse:
    return sync_workspace_dedup(
        db,
        workspace_id=ctx.workspace.id,
        actor=ctx.user,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/vulnerabilities/{vuln_id}",
    response_model=VulnerabilityDetailResponse,
    summary="Retrieve full vulnerability intelligence, provenance, observations, and history",
)
def get_vulnerability(
    workspace_id: uuid.UUID,
    vuln_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.VULN_READ)),
) -> VulnerabilityDetailResponse:
    return get_vulnerability_detail(db, workspace_id=ctx.workspace.id, vuln_id=vuln_id)


@router.patch(
    "/vulnerabilities/{vuln_id}/triage",
    response_model=VulnerabilityFindingOut,
    summary="Update vulnerability triage status and risk acceptance justification",
)
def triage_vulnerability(
    workspace_id: uuid.UUID,
    vuln_id: uuid.UUID,
    payload: TriageUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.VULN_TRIAGE)),
) -> VulnerabilityFindingOut:
    return update_vulnerability_triage(
        db,
        workspace_id=ctx.workspace.id,
        vuln_id=vuln_id,
        payload=payload,
        actor=ctx.user,
        ip_address=get_client_ip(request),
    )


@router.patch(
    "/vulnerabilities/{vuln_id}/assign",
    response_model=VulnerabilityFindingOut,
    summary="Assign or unassign a canonical vulnerability to a workspace member",
)
def assign_vulnerability_route(
    workspace_id: uuid.UUID,
    vuln_id: uuid.UUID,
    payload: AssignVulnerabilityRequest,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.VULN_TRIAGE)),
) -> VulnerabilityFindingOut:
    return assign_vulnerability(
        db,
        workspace_id=ctx.workspace.id,
        vuln_id=vuln_id,
        payload=payload,
        actor=ctx.user,
        ip_address=get_client_ip(request),
    )


@router.post(
    "/vulnerabilities/{vuln_id}/notes",
    response_model=VulnerabilityTriageEventOut,
    status_code=status.HTTP_201_CREATED,
    summary="Add an investigation note or remediation guidance note",
)
def add_note_route(
    workspace_id: uuid.UUID,
    vuln_id: uuid.UUID,
    payload: AddTriageNoteRequest,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.VULN_TRIAGE)),
) -> VulnerabilityTriageEventOut:
    return add_vulnerability_note(
        db,
        workspace_id=ctx.workspace.id,
        vuln_id=vuln_id,
        payload=payload,
        actor=ctx.user,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/vulnerabilities/{vuln_id}/history",
    response_model=list[VulnerabilityTriageEventOut],
    summary="Retrieve vulnerability triage status, assignment, and note history",
)
def get_history_route(
    workspace_id: uuid.UUID,
    vuln_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.VULN_READ)),
) -> list[VulnerabilityTriageEventOut]:
    return list_triage_history(db, workspace_id=ctx.workspace.id, vuln_id=vuln_id)


@router.post(
    "/vulnerabilities/{vuln_id}/enrich",
    response_model=VulnerabilityDetailResponse,
    summary="Enrich or retry threat intelligence lookup for a single vulnerability",
)
def enrich_vulnerability_route(
    workspace_id: uuid.UUID,
    vuln_id: uuid.UUID,
    request: Request,
    force_refresh: bool = Query(default=True),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.INTEL_SYNC)),
) -> VulnerabilityDetailResponse:
    return enrich_single_vulnerability(
        db,
        settings=request.app.state.settings,
        workspace_id=ctx.workspace.id,
        vuln_id=vuln_id,
        actor=ctx.user,
        force_refresh=force_refresh,
        ip_address=get_client_ip(request),
    )


@router.post(
    "/intel/sync",
    response_model=IntelSyncRunOut,
    summary="Synchronize NVD, CISA KEV, FIRST EPSS, and MITRE ATT&CK intelligence",
)
def sync_intel_route(
    workspace_id: uuid.UUID,
    payload: IntelSyncRequest,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.INTEL_SYNC)),
) -> IntelSyncRunOut:
    return trigger_intel_sync(
        db,
        settings=request.app.state.settings,
        workspace_id=ctx.workspace.id,
        actor=ctx.user,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/intel/sync-runs",
    response_model=list[IntelSyncRunOut],
    summary="List recent threat-intelligence synchronization runs",
)
def list_sync_runs_route(
    workspace_id: uuid.UUID,
    limit: int = Query(default=15, ge=1, le=50),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.VULN_READ)),
) -> list[IntelSyncRunOut]:
    return list_intel_sync_runs(db, workspace_id=ctx.workspace.id, limit=limit)


@router.get(
    "/intel/cves/{cve_id}",
    response_model=CveIntelInspectorResponse,
    summary="Inspect cached NVD, KEV, and EPSS intelligence for a CVE identifier",
)
def inspect_cve_route(
    workspace_id: uuid.UUID,
    cve_id: str,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.VULN_READ)),
) -> CveIntelInspectorResponse:
    return inspect_cve_intel(db, cve_id=cve_id)
