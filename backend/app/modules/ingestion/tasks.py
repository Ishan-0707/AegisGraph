"""Celery worker tasks for asynchronous security ingestion and scanning."""

import json
import logging
import shutil
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from app.core.celery_app import celery_app
from app.core.config import get_settings
from app.core.database import celery_db_session
from app.core.exceptions import AppError
from app.modules.assets import models as _assets_models  # noqa: F401
from app.modules.audit import models as _audit_models  # noqa: F401
from app.modules.audit.service import record_audit_event
from app.modules.auth import models as _auth_models  # noqa: F401
from app.modules.ingestion.models import (
    AssetPackage,
    IngestionArtifact,
    ScanJob,
    ScannerExecution,
    SecurityFinding,
)
from app.modules.ingestion.parsers import (
    NormalizedFinding,
    NormalizedPackage,
    parse_osv_output,
    parse_sbom_packages,
    parse_semgrep_output,
    parse_trivy_output,
    redact_secrets,
)
from app.modules.ingestion.scanners import (
    ScannerRunOutput,
    clone_repository_safe,
    run_osv_scanner,
    run_semgrep,
    run_trivy,
)
from app.modules.ingestion.validators import safe_extract_archive
from app.modules.vuln_intel import models as _vuln_intel_models  # noqa: F401
from app.modules.workspaces import models as _workspaces_models  # noqa: F401

logger = logging.getLogger("aegisgraph.worker")


def _persist_findings_and_packages(
    db,
    *,
    job: ScanJob,
    execution: ScannerExecution,
    findings: list[NormalizedFinding],
    packages: list[NormalizedPackage],
) -> int:
    for pkg in packages:
        db.add(
            AssetPackage(
                workspace_id=job.workspace_id,
                asset_id=job.asset_id,
                scan_job_id=job.id,
                artifact_id=job.artifact_id,
                name=pkg.name,
                version=pkg.version,
                ecosystem=pkg.ecosystem,
                purl=pkg.purl,
                license=pkg.license,
                source_format=pkg.source_format,
            )
        )

    for f in findings:
        db.add(
            SecurityFinding(
                workspace_id=job.workspace_id,
                scan_job_id=job.id,
                scanner_execution_id=execution.id,
                asset_id=job.asset_id,
                artifact_id=job.artifact_id,
                source_scanner=f.source_scanner,
                rule_id=f.rule_id,
                title=f.title,
                description=f.description,
                severity=f.severity,
                file_path=f.file_path,
                line_start=f.line_start,
                line_end=f.line_end,
                package_name=f.package_name,
                package_version=f.package_version,
                fixed_version=f.fixed_version,
                cve_ids=f.cve_ids,
                cwe_ids=f.cwe_ids,
                evidence_json=f.evidence_json,
                remediation=f.remediation,
                raw_source_ref=f.raw_source_ref,
                fingerprint=f.fingerprint,
            )
        )
    return len(findings)


def _prepare_target(artifact: IngestionArtifact, work_dir: Path, settings) -> tuple[Path, bool]:
    """Prepare isolated temporary directory/file target for scanners."""
    if artifact.source_type == "repository":
        if not artifact.repository_url:
            raise ValueError("Repository artifact has no repository_url.")
        repo_dir = work_dir / "repo"
        clone_repository_safe(
            repository_url=artifact.repository_url,
            git_ref=artifact.git_ref,
            dest_dir=repo_dir,
            settings=settings,
        )
        return repo_dir, False

    if not artifact.storage_path:
        raise ValueError("Artifact has no stored file path.")
    stored = Path(artifact.storage_path)
    if not stored.exists():
        raise FileNotFoundError("Stored artifact file could not be found on worker storage.")

    if artifact.source_type == "archive_upload":
        extract_dir = work_dir / "extracted"
        return safe_extract_archive(stored, extract_dir, settings), False

    if artifact.source_type == "sbom_upload":
        sbom_copy = work_dir / stored.name
        shutil.copy2(stored, sbom_copy)
        return sbom_copy, True

    # Single file or scanner report upload copied safely into temp workspace
    target_dir = work_dir / "files"
    target_dir.mkdir(parents=True, exist_ok=True)
    file_copy = target_dir / stored.name
    shutil.copy2(stored, file_copy)
    return (file_copy if artifact.source_type == "scanner_report_upload" else target_dir), False


def _run_report_normalization(
    scanner_name: str,
    report_path: Path,
) -> tuple[ScannerRunOutput, list[NormalizedFinding], list[NormalizedPackage]]:
    try:
        raw = json.loads(report_path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return (
            ScannerRunOutput(
                scanner_name=scanner_name,
                scanner_version="uploaded-report",
                status="failed",
                exit_code=None,
                command_summary="ingest uploaded scanner report",
                stdout_excerpt=None,
                stderr_excerpt=str(exc),
                parsed_json=None,
                duration_ms=0,
                error_message=f"Could not parse uploaded report JSON: {exc}",
            ),
            [],
            [],
        )

    if scanner_name == "semgrep" and (
        isinstance(raw.get("results"), list) or isinstance(raw.get("runs"), list)
    ):
        findings = parse_semgrep_output(raw)
        return (
            ScannerRunOutput(
                scanner_name="semgrep",
                scanner_version="uploaded-report",
                status="succeeded",
                exit_code=0,
                command_summary="normalize uploaded Semgrep report",
                stdout_excerpt=None,
                stderr_excerpt=None,
                parsed_json=raw,
                duration_ms=1,
            ),
            findings,
            [],
        )
    if scanner_name == "osv-scanner" and isinstance(raw.get("results"), list):
        findings, pkgs = parse_osv_output(raw)
        return (
            ScannerRunOutput(
                scanner_name="osv-scanner",
                scanner_version="uploaded-report",
                status="succeeded",
                exit_code=0,
                command_summary="normalize uploaded OSV-Scanner report",
                stdout_excerpt=None,
                stderr_excerpt=None,
                parsed_json=raw,
                duration_ms=1,
            ),
            findings,
            pkgs,
        )
    if scanner_name == "trivy" and isinstance(raw.get("Results"), list):
        findings, pkgs = parse_trivy_output(raw)
        return (
            ScannerRunOutput(
                scanner_name="trivy",
                scanner_version="uploaded-report",
                status="succeeded",
                exit_code=0,
                command_summary="normalize uploaded Trivy report",
                stdout_excerpt=None,
                stderr_excerpt=None,
                parsed_json=raw,
                duration_ms=1,
            ),
            findings,
            pkgs,
        )

    return (
        ScannerRunOutput(
            scanner_name=scanner_name,
            scanner_version="uploaded-report",
            status="skipped",
            exit_code=None,
            command_summary=f"skipped {scanner_name} (report format mismatch)",
            stdout_excerpt=None,
            stderr_excerpt=None,
            parsed_json=None,
            duration_ms=0,
            error_message=f"Uploaded report does not match {scanner_name} JSON schema.",
        ),
        [],
        [],
    )


def execute_scan_job_sync(
    db, *, scan_job_id: uuid.UUID, settings: Any, raise_on_error: bool = False
) -> str:
    """Execute all requested scanners for a ScanJob synchronously inside a DB session."""
    job = db.scalar(select(ScanJob).where(ScanJob.id == scan_job_id))
    if job is None:
        return "missing"
    if job.status in ("cancelled", "completed", "completed_with_errors"):
        return job.status

    artifact = (
        db.scalar(select(IngestionArtifact).where(IngestionArtifact.id == job.artifact_id))
        if job.artifact_id
        else None
    )
    if artifact is None:
        job.status = "failed"
        job.error_message = "Associated ingestion artifact not found."
        job.completed_at = datetime.now(UTC)
        db.commit()
        return "failed"

    started = datetime.now(UTC)
    job.status = "running"
    job.started_at = started
    db.commit()

    executions = db.scalars(
        select(ScannerExecution)
        .where(ScannerExecution.scan_job_id == job.id)
        .order_by(ScannerExecution.scanner_name.asc())
    ).all()
    exec_by_name = {ex.scanner_name: ex for ex in executions}

    total_findings = 0
    succeeded_count = 0
    failed_count = 0
    cancelled = False

    try:
        with tempfile.TemporaryDirectory(prefix="aegisgraph-scan-") as tmp:
            work_dir = Path(tmp)
            target_path, is_sbom = _prepare_target(artifact, work_dir, settings)

            # Extract packages directly if artifact is CycloneDX or SPDX SBOM (idempotent on retry)
            if is_sbom and artifact.sbom_format:
                already_has_sbom_pkgs = (
                    db.scalar(
                        select(AssetPackage.id)
                        .where(
                            AssetPackage.scan_job_id == job.id,
                            AssetPackage.source_format == artifact.sbom_format,
                        )
                        .limit(1)
                    )
                    is not None
                )
                if not already_has_sbom_pkgs:
                    sbom_json = json.loads(target_path.read_text(encoding="utf-8"))
                    sbom_pkgs = parse_sbom_packages(sbom_json, artifact.sbom_format)
                    for pkg in sbom_pkgs:
                        db.add(
                            AssetPackage(
                                workspace_id=job.workspace_id,
                                asset_id=job.asset_id,
                                scan_job_id=job.id,
                                artifact_id=job.artifact_id,
                                name=pkg.name,
                                version=pkg.version,
                                ecosystem=pkg.ecosystem,
                                purl=pkg.purl,
                                license=pkg.license,
                                source_format=pkg.source_format,
                            )
                        )
                    db.flush()

            for scanner_name in job.scanners_requested:
                db.refresh(job)
                if job.status == "cancelled":
                    cancelled = True
                    break

                ex = exec_by_name.get(scanner_name)
                if ex is None:
                    continue
                if ex.status == "succeeded":
                    succeeded_count += 1
                    total_findings += int(ex.findings_count or 0)
                    continue
                if ex.status in ("skipped", "cancelled"):
                    continue
                ex.status = "running"
                ex.started_at = datetime.now(UTC)
                db.commit()

                findings: list[NormalizedFinding] = []
                packages: list[NormalizedPackage] = []

                if artifact.source_type == "scanner_report_upload":
                    run_out, findings, packages = _run_report_normalization(
                        scanner_name, target_path
                    )
                elif scanner_name == "semgrep":
                    if is_sbom:
                        run_out = ScannerRunOutput(
                            scanner_name="semgrep",
                            scanner_version=None,
                            status="skipped",
                            exit_code=None,
                            command_summary="semgrep skipped for SBOM artifact",
                            stdout_excerpt=None,
                            stderr_excerpt=None,
                            parsed_json=None,
                            duration_ms=0,
                            error_message="Semgrep applies to source code/archives, not SBOMs.",
                        )
                    else:
                        run_out = run_semgrep(target_path, settings=settings)
                        if run_out.parsed_json:
                            findings = parse_semgrep_output(run_out.parsed_json)
                elif scanner_name == "osv-scanner":
                    run_out = run_osv_scanner(target_path, is_sbom=is_sbom, settings=settings)
                    if run_out.parsed_json:
                        findings, packages = parse_osv_output(run_out.parsed_json)
                elif scanner_name == "trivy":
                    run_out = run_trivy(target_path, is_sbom=is_sbom, settings=settings)
                    if run_out.parsed_json:
                        findings, packages = parse_trivy_output(run_out.parsed_json)
                else:
                    continue

                ex.scanner_version = run_out.scanner_version
                ex.status = run_out.status
                ex.exit_code = run_out.exit_code
                ex.command_summary = run_out.command_summary
                ex.stdout_excerpt = run_out.stdout_excerpt
                ex.stderr_excerpt = run_out.stderr_excerpt
                ex.duration_ms = run_out.duration_ms
                ex.error_message = run_out.error_message
                ex.raw_output_json = run_out.parsed_json
                ex.completed_at = datetime.now(UTC)

                if run_out.status == "succeeded":
                    succeeded_count += 1
                    persisted_cnt = _persist_findings_and_packages(
                        db,
                        job=job,
                        execution=ex,
                        findings=findings,
                        packages=packages,
                    )
                    ex.findings_count = persisted_cnt
                    total_findings += persisted_cnt
                elif run_out.status in ("failed", "timed_out"):
                    failed_count += 1

                db.commit()

    except Exception as exc:  # noqa: BLE001
        if raise_on_error:
            raise
        logger.exception("Scan job %s failed during preparation or execution", scan_job_id)
        job.status = "failed"
        job.error_message = redact_secrets(str(exc), max_len=1000)
        job.completed_at = datetime.now(UTC)
        job.duration_ms = round((job.completed_at - started).total_seconds() * 1000)
        for ex in executions:
            if ex.status in ("queued", "running"):
                ex.status = "failed"
                ex.error_message = job.error_message
                ex.completed_at = job.completed_at
        record_audit_event(
            db,
            action="scan.failed",
            resource_type="scan_job",
            resource_id=str(job.id),
            outcome="failure",
            workspace_id=job.workspace_id,
            actor_user_id=job.created_by,
            metadata={"error": job.error_message},
        )
        db.commit()
        return "failed"

    completed_at = datetime.now(UTC)
    if cancelled or job.status == "cancelled":
        job.status = "cancelled"
        for ex in executions:
            if ex.status in ("queued", "running"):
                ex.status = "cancelled"
                ex.completed_at = completed_at
    elif failed_count == 0 and succeeded_count > 0:
        job.status = "completed"
    elif succeeded_count > 0 and failed_count > 0:
        job.status = "completed_with_errors"
    elif failed_count > 0:
        job.status = "failed"
        job.error_message = "All requested scanners failed or timed out."
    else:
        job.status = "completed"

    job.total_findings = total_findings
    job.completed_at = completed_at
    job.duration_ms = round((completed_at - started).total_seconds() * 1000)

    record_audit_event(
        db,
        action=f"scan.{job.status}",
        resource_type="scan_job",
        resource_id=str(job.id),
        outcome="success" if job.status in ("completed", "completed_with_errors") else "failure",
        workspace_id=job.workspace_id,
        actor_user_id=job.created_by,
        metadata={
            "scanners": job.scanners_requested,
            "total_findings": total_findings,
            "duration_ms": job.duration_ms,
        },
    )
    db.commit()

    # Phase 4 canonical deduplication & async enrichment dispatch (non-blocking if offline)
    if job.status in ("completed", "completed_with_errors") and total_findings > 0:
        try:
            from app.modules.vuln_intel.dedup import sync_workspace_findings_to_canonical
            from app.modules.vuln_intel.models import IntelSyncRun

            canon_list, _ = sync_workspace_findings_to_canonical(
                db, workspace_id=job.workspace_id, scan_job_id=job.id
            )
            cves_to_enrich = sorted(
                {
                    c
                    for v in canon_list
                    for c in (v.cve_ids or [])
                    if isinstance(c, str) and c.upper().startswith("CVE-")
                }
            )
            db.commit()
            if cves_to_enrich and settings.app_env != "test":
                sync_run = IntelSyncRun(
                    workspace_id=job.workspace_id,
                    triggered_by=job.created_by,
                    provider="all",
                    status="queued",
                    requested_cve_ids=cves_to_enrich[: settings.intel_sync_max_cves_per_run],
                )
                db.add(sync_run)
                db.commit()
                celery_app.send_task("aegisgraph.run_intel_sync", args=[str(sync_run.id), False])
        except Exception:  # noqa: BLE001
            logger.warning("Post-scan canonical dedup/enrichment deferred for job %s", scan_job_id)

    return job.status


@celery_app.task(bind=True, name="aegisgraph.run_scan_job", max_retries=2, default_retry_delay=15)
def run_scan_job(self, scan_job_id: str) -> str:
    """Celery task entrypoint executing a workspace ScanJob."""
    settings = get_settings()
    job_uuid = uuid.UUID(scan_job_id)
    with celery_db_session(settings) as db:
        try:
            return execute_scan_job_sync(
                db, scan_job_id=job_uuid, settings=settings, raise_on_error=True
            )
        except Exception as exc:  # noqa: BLE001
            is_permanent = isinstance(exc, (AppError, ValueError))
            retries_exhausted = int(self.request.retries) >= int(self.max_retries)
            db.rollback()
            if isinstance(exc, OperationalError) and not retries_exhausted:
                logger.warning(
                    "Transient database error on scan %s, retrying: %s",
                    scan_job_id,
                    type(exc).__name__,
                )
                raise self.retry(
                    exc=exc, countdown=15 * (2**int(self.request.retries))
                ) from exc
            if not is_permanent and not retries_exhausted:
                raise self.retry(
                    exc=exc, countdown=15 * (2**int(self.request.retries))
                ) from exc
            job = db.scalar(select(ScanJob).where(ScanJob.id == job_uuid))
            if job is not None and job.status not in (
                "completed",
                "completed_with_errors",
                "cancelled",
            ):
                job.status = "failed"
                job.error_message = redact_secrets(str(exc), max_len=500)
                job.completed_at = datetime.now(UTC)
                record_audit_event(
                    db,
                    action="scan.failed",
                    resource_type="scan_job",
                    resource_id=str(job.id),
                    outcome="failure",
                    workspace_id=job.workspace_id,
                    actor_user_id=job.created_by,
                    metadata={
                        "attempt": int(self.request.retries) + 1,
                        "permanent_failure": is_permanent,
                        "attempts_exhausted": retries_exhausted and not is_permanent,
                        "error": redact_secrets(str(exc), max_len=300),
                    },
                    commit=True,
                )
            raise
