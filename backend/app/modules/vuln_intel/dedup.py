"""Deterministic finding deduplication and observation merging."""

import hashlib
import uuid
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.modules.assets.models import Asset
from app.modules.ingestion.models import SecurityFinding
from app.modules.vuln_intel.clients.attack import map_cwes_to_attack
from app.modules.vuln_intel.models import (
    CveCatalog,
    EpssScore,
    KevEntry,
    VulnerabilityFinding,
    VulnerabilityObservation,
)
from app.modules.vuln_intel.prioritizer import compute_vulnerability_priority

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def compute_canonical_fingerprint(
    *,
    asset_id: uuid.UUID | None,
    source_scanner: str,
    rule_id: str | None,
    file_path: str | None,
    line_start: int | None,
    package_name: str | None,
    package_version: str | None,
    cve_ids: list[str],
) -> str:
    """Compute stable SHA-256 identity key scoped within a workspace.

    Rules:
    - Package findings group by asset + package name + version + file target + normalized
      CVE/rule key so OSV-Scanner and Trivy detecting the same CVE on the same artifact merge
      cleanly while distinct packages, versions, files, or assets remain separate.
    - Code/IaC findings (without a package) group by asset + scanner + rule + file + line.
    """
    asset_key = str(asset_id) if asset_id else "unassigned"
    norm_cves = sorted({str(c).strip().upper() for c in cve_ids if str(c).strip()})
    primary_cve = norm_cves[0] if norm_cves else ""
    pkg_name = (package_name or "").strip().lower()
    pkg_ver = (package_version or "").strip().lower()
    norm_file = (file_path or "").strip().lower()
    norm_rule = (rule_id or "").strip().lower()

    if pkg_name:
        vuln_key = primary_cve or norm_rule
        raw_identity = "|".join(["pkg", asset_key, pkg_name, pkg_ver, norm_file, vuln_key])
    else:
        raw_identity = "|".join(
            [
                "code",
                asset_key,
                source_scanner.strip().lower(),
                norm_rule,
                norm_file,
                str(line_start or 0),
            ]
        )
    return hashlib.sha256(raw_identity.encode("utf-8")).hexdigest()


def _max_severity(sev_a: str, sev_b: str) -> str:
    return sev_a if _SEVERITY_RANK.get(sev_a, 0) >= _SEVERITY_RANK.get(sev_b, 0) else sev_b


def upsert_canonical_from_security_finding(
    db: Session,
    *,
    finding: SecurityFinding,
    asset_cache: dict[uuid.UUID, Asset] | None = None,
) -> tuple[VulnerabilityFinding, bool]:
    """Deterministically deduplicate a SecurityFinding into a canonical VulnerabilityFinding.

    Safe under concurrent execution via PostgreSQL ON CONFLICT DO UPDATE and unique
    observation linking on security_finding_id.
    Returns (canonical_vulnerability, is_newly_created).
    """
    norm_cves = sorted({str(c).strip().upper() for c in (finding.cve_ids or []) if str(c).strip()})
    norm_cwes = sorted({str(c).strip().upper() for c in (finding.cwe_ids or []) if str(c).strip()})
    primary_cve = norm_cves[0] if norm_cves else None

    fingerprint = compute_canonical_fingerprint(
        asset_id=finding.asset_id,
        source_scanner=finding.source_scanner,
        rule_id=finding.rule_id,
        file_path=finding.file_path,
        line_start=finding.line_start,
        package_name=finding.package_name,
        package_version=finding.package_version,
        cve_ids=norm_cves,
    )

    asset: Asset | None = None
    if finding.asset_id:
        if asset_cache is not None and finding.asset_id in asset_cache:
            asset = asset_cache[finding.asset_id]
        else:
            asset = db.scalar(
                select(Asset).where(
                    Asset.id == finding.asset_id,
                    Asset.workspace_id == finding.workspace_id,
                )
            )
            if asset is not None and asset_cache is not None:
                asset_cache[finding.asset_id] = asset

    # Pull any already-cached global intel synchronously so new findings immediately benefit
    cve_row = (
        db.scalar(select(CveCatalog).where(CveCatalog.cve_id == primary_cve))
        if primary_cve
        else None
    )
    kev_row = (
        db.scalar(select(KevEntry).where(KevEntry.cve_id == primary_cve))
        if primary_cve
        else None
    )
    epss_row = (
        db.scalar(select(EpssScore).where(EpssScore.cve_id == primary_cve))
        if primary_cve
        else None
    )
    merged_cwes = sorted(
        set(norm_cwes) | set(cve_row.weakness_cwe_ids if cve_row else [])
    )
    attack_candidates = map_cwes_to_attack(merged_cwes)

    has_remediation = bool(finding.fixed_version or finding.remediation)
    assessment = compute_vulnerability_priority(
        scanner_severity=finding.severity,
        cvss_score=cve_row.cvss_v3_score if cve_row else None,
        epss_probability=epss_row.epss_probability if epss_row else None,
        epss_percentile=epss_row.epss_percentile if epss_row else None,
        is_kev=(kev_row is not None),
        asset_criticality=asset.criticality if asset else None,
        asset_environment=asset.environment if asset else None,
        package_name=finding.package_name,
        has_cve=bool(norm_cves),
        observation_count=1,
        has_remediation=has_remediation,
    )

    if cve_row is not None and epss_row is not None:
        enrichment_status = "enriched"
    elif cve_row is not None or epss_row is not None or kev_row is not None or attack_candidates:
        enrichment_status = "partial"
    elif primary_cve or merged_cwes:
        enrichment_status = "pending"
    else:
        enrichment_status = "not_applicable"

    now = datetime.now(UTC)
    existing = db.scalar(
        select(VulnerabilityFinding).where(
            VulnerabilityFinding.workspace_id == finding.workspace_id,
            VulnerabilityFinding.fingerprint == fingerprint,
        )
    )
    created = existing is None

    stmt = (
        pg_insert(VulnerabilityFinding)
        .values(
            id=uuid.uuid4(),
            workspace_id=finding.workspace_id,
            asset_id=finding.asset_id,
            fingerprint=fingerprint,
            title=finding.title[:300],
            description=finding.description,
            primary_scanner=finding.source_scanner,
            rule_id=finding.rule_id,
            scanner_severity=finding.severity,
            file_path=finding.file_path,
            line_start=finding.line_start,
            package_name=finding.package_name,
            package_version=finding.package_version,
            fixed_version=finding.fixed_version,
            cve_ids=norm_cves,
            primary_cve_id=primary_cve,
            cwe_ids=merged_cwes,
            remediation=finding.remediation,
            enrichment_status=enrichment_status,
            cvss_score=cve_row.cvss_v3_score if cve_row else None,
            cvss_severity=cve_row.cvss_v3_severity if cve_row else None,
            cvss_vector=cve_row.cvss_v3_vector if cve_row else None,
            epss_probability=epss_row.epss_probability if epss_row else None,
            epss_percentile=epss_row.epss_percentile if epss_row else None,
            epss_score_date=epss_row.score_date if epss_row else None,
            is_kev=(kev_row is not None),
            kev_date_added=kev_row.date_added if kev_row else None,
            kev_due_date=kev_row.due_date if kev_row else None,
            mitre_technique_ids=[c.technique_id for c in attack_candidates],
            enrichment_sources={},
            last_enriched_at=now if enrichment_status in ("enriched", "partial") else None,
            priority_score=assessment.priority_score,
            priority_level=assessment.priority_level,
            priority_explanation=assessment.priority_explanation,
            triage_status="new",
            observation_count=1,
            first_seen_at=finding.detected_at or now,
            last_seen_at=finding.detected_at or now,
        )
        .on_conflict_do_update(
            index_elements=["workspace_id", "fingerprint"],
            set_={
                "last_seen_at": func.greatest(
                    VulnerabilityFinding.last_seen_at,
                    finding.detected_at or now,
                ),
                "updated_at": now,
            },
        )
        .returning(VulnerabilityFinding.id)
    )
    vuln_id = db.execute(stmt).scalar_one()
    canonical = db.scalar(
        select(VulnerabilityFinding).where(VulnerabilityFinding.id == vuln_id)
    )
    assert canonical is not None

    # Record observation idempotently so concurrent workers never duplicate observations
    obs_stmt = (
        pg_insert(VulnerabilityObservation)
        .values(
            id=uuid.uuid4(),
            workspace_id=finding.workspace_id,
            vulnerability_id=canonical.id,
            security_finding_id=finding.id,
            scan_job_id=finding.scan_job_id,
            scanner_execution_id=finding.scanner_execution_id,
            source_scanner=finding.source_scanner,
            rule_id=finding.rule_id,
            raw_severity=finding.severity,
            evidence_json=finding.evidence_json or {},
            raw_source_ref=finding.raw_source_ref or {},
            observed_at=finding.detected_at or now,
        )
        .on_conflict_do_nothing(index_elements=["security_finding_id"])
    )
    db.execute(obs_stmt)

    # Merge any newly observed CVEs, CWEs, severity, and remediation onto canonical finding
    merged_all_cves = sorted(set(canonical.cve_ids or []) | set(norm_cves))
    merged_all_cwes = sorted(set(canonical.cwe_ids or []) | set(merged_cwes))
    canonical.cve_ids = merged_all_cves
    if not canonical.primary_cve_id and merged_all_cves:
        canonical.primary_cve_id = merged_all_cves[0]
    canonical.cwe_ids = merged_all_cwes
    canonical.scanner_severity = _max_severity(canonical.scanner_severity, finding.severity)
    if not canonical.fixed_version and finding.fixed_version:
        canonical.fixed_version = finding.fixed_version
    if not canonical.remediation and finding.remediation:
        canonical.remediation = finding.remediation

    obs_count = (
        db.scalar(
            select(func.count())
            .select_from(VulnerabilityObservation)
            .where(VulnerabilityObservation.vulnerability_id == canonical.id)
        )
        or 1
    )
    canonical.observation_count = obs_count

    recalc = compute_vulnerability_priority(
        scanner_severity=canonical.scanner_severity,
        cvss_score=canonical.cvss_score,
        epss_probability=canonical.epss_probability,
        epss_percentile=canonical.epss_percentile,
        is_kev=canonical.is_kev,
        asset_criticality=asset.criticality if asset else None,
        asset_environment=asset.environment if asset else None,
        package_name=canonical.package_name,
        has_cve=bool(canonical.cve_ids),
        observation_count=obs_count,
        has_remediation=bool(canonical.fixed_version or canonical.remediation),
    )
    canonical.priority_score = recalc.priority_score
    canonical.priority_level = recalc.priority_level
    canonical.priority_explanation = recalc.priority_explanation
    db.flush()

    return canonical, created


def sync_workspace_findings_to_canonical(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    scan_job_id: uuid.UUID | None = None,
) -> tuple[list[VulnerabilityFinding], int]:
    """Deduplicate Phase 3 SecurityFindings for a workspace (or scan job) into canonical vulns."""
    filters = [SecurityFinding.workspace_id == workspace_id]
    if scan_job_id is not None:
        filters.append(SecurityFinding.scan_job_id == scan_job_id)

    sec_findings = db.scalars(
        select(SecurityFinding).where(*filters).order_by(SecurityFinding.detected_at.asc())
    ).all()

    asset_ids = {sf.asset_id for sf in sec_findings if sf.asset_id is not None}
    asset_cache: dict[uuid.UUID, Asset] = {}
    if asset_ids:
        loaded_assets = db.scalars(
            select(Asset).where(
                Asset.workspace_id == workspace_id,
                Asset.id.in_(asset_ids),
            )
        ).all()
        asset_cache = {asset.id: asset for asset in loaded_assets}
    vulns_by_id: dict[uuid.UUID, VulnerabilityFinding] = {}
    created_count = 0

    for sf in sec_findings:
        vuln, was_created = upsert_canonical_from_security_finding(
            db,
            finding=sf,
            asset_cache=asset_cache,
        )
        vulns_by_id[vuln.id] = vuln
        if was_created:
            created_count += 1

    return list(vulns_by_id.values()), created_count
