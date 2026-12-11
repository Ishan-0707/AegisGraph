"""Resilient threat-intelligence enrichment orchestration (NVD, KEV, EPSS, ATT&CK)."""

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.modules.assets.models import Asset
from app.modules.vuln_intel.clients import (
    BASELINE_ATTACK_TECHNIQUES,
    AttackClient,
    EpssClient,
    KevClient,
    NvdClient,
    ProviderClientError,
    map_cwes_to_attack,
)
from app.modules.vuln_intel.models import (
    CveCatalog,
    EpssObservation,
    EpssScore,
    IntelSyncRun,
    KevEntry,
    MitreTechnique,
    VulnerabilityAttackTechnique,
    VulnerabilityFinding,
)
from app.modules.vuln_intel.prioritizer import compute_vulnerability_priority


def _is_fresh(fetched_at: datetime | None, ttl_seconds: int, force_refresh: bool) -> bool:
    if force_refresh or fetched_at is None:
        return False
    aware = fetched_at if fetched_at.tzinfo is not None else fetched_at.replace(tzinfo=UTC)
    return (datetime.now(UTC) - aware) < timedelta(seconds=ttl_seconds)


def ensure_baseline_attack_techniques(db: Session) -> None:
    """Seed baseline MITRE ATT&CK metadata so CWE mappings remain resilient offline."""
    now = datetime.now(UTC)
    for tech in BASELINE_ATTACK_TECHNIQUES.values():
        stmt = (
            pg_insert(MitreTechnique)
            .values(
                technique_id=tech.technique_id,
                name=tech.name,
                tactic_names=tech.tactic_names,
                description=tech.description,
                reference_urls=tech.reference_urls,
                platforms=tech.platforms,
                is_subtechnique=tech.is_subtechnique,
                source="curated_baseline",
                fetched_at=now,
            )
            .on_conflict_do_nothing(index_elements=["technique_id"])
        )
        db.execute(stmt)
    db.flush()


async def _gather_external_intel(
    *,
    settings: Settings,
    cve_ids_for_nvd: list[str],
    cve_ids_for_epss: list[str],
    should_fetch_kev: bool,
    should_fetch_attack: bool,
    nvd_client: NvdClient,
    kev_client: KevClient,
    epss_client: EpssClient,
    attack_client: AttackClient,
) -> dict[str, Any]:
    """Fetch stale/requested providers concurrently while isolating individual failures."""
    results: dict[str, Any] = {
        "nvd": None,
        "nvd_error": None,
        "kev": None,
        "kev_error": None,
        "epss": None,
        "epss_error": None,
        "attack": None,
        "attack_error": None,
    }

    async def _run_nvd() -> None:
        if not cve_ids_for_nvd:
            results["nvd"] = []
            return
        try:
            results["nvd"] = await nvd_client.fetch_cves_batch(cve_ids_for_nvd)
        except ProviderClientError as exc:
            results["nvd_error"] = exc.message
        except Exception as exc:  # noqa: BLE001
            results["nvd_error"] = f"NVD unexpected error: {exc}"

    async def _run_kev() -> None:
        if not should_fetch_kev:
            return
        try:
            results["kev"] = await kev_client.fetch_catalog()
        except ProviderClientError as exc:
            results["kev_error"] = exc.message
        except Exception as exc:  # noqa: BLE001
            results["kev_error"] = f"CISA KEV unexpected error: {exc}"

    async def _run_epss() -> None:
        if not cve_ids_for_epss:
            results["epss"] = {}
            return
        try:
            results["epss"] = await epss_client.fetch_scores(cve_ids_for_epss)
        except ProviderClientError as exc:
            results["epss_error"] = exc.message
        except Exception as exc:  # noqa: BLE001
            results["epss_error"] = f"FIRST EPSS unexpected error: {exc}"

    async def _run_attack() -> None:
        if not should_fetch_attack:
            return
        try:
            results["attack"] = await attack_client.fetch_stix_techniques()
        except ProviderClientError as exc:
            results["attack_error"] = exc.message
        except Exception as exc:  # noqa: BLE001
            results["attack_error"] = f"MITRE ATT&CK STIX unexpected error: {exc}"

    await asyncio.gather(_run_nvd(), _run_kev(), _run_epss(), _run_attack())
    return results


def apply_enrichment_to_vulnerability(
    db: Session,
    vuln: VulnerabilityFinding,
    *,
    asset: Asset | None = None,
    provider_diagnostics: dict[str, Any] | None = None,
) -> None:
    """Apply persisted NVD/KEV/EPSS/ATT&CK intelligence and recalculate priority."""
    ensure_baseline_attack_techniques(db)

    if asset is None and vuln.asset_id:
        asset = db.scalar(
            select(Asset).where(
                Asset.id == vuln.asset_id,
                Asset.workspace_id == vuln.workspace_id,
            )
        )

    primary_cve = vuln.primary_cve_id or (vuln.cve_ids[0] if vuln.cve_ids else None)
    cve_row = (
        db.scalar(
            select(CveCatalog)
            .where(CveCatalog.cve_id == primary_cve)
            .execution_options(populate_existing=True)
        )
        if primary_cve
        else None
    )
    kev_row = (
        db.scalar(
            select(KevEntry)
            .where(KevEntry.cve_id == primary_cve)
            .execution_options(populate_existing=True)
        )
        if primary_cve
        else None
    )
    epss_row = (
        db.scalar(
            select(EpssScore)
            .where(EpssScore.cve_id == primary_cve)
            .execution_options(populate_existing=True)
        )
        if primary_cve
        else None
    )

    sources_meta = dict(vuln.enrichment_sources or {})
    now = datetime.now(UTC)

    # NVD catalog merge (preserve previously enriched values if provider errored)
    if cve_row is not None and cve_row.source_status == "available":
        if cve_row.cvss_v3_score is not None:
            vuln.cvss_score = cve_row.cvss_v3_score
            vuln.cvss_severity = cve_row.cvss_v3_severity
            vuln.cvss_vector = cve_row.cvss_v3_vector
        if cve_row.weakness_cwe_ids:
            vuln.cwe_ids = sorted(set(vuln.cwe_ids or []) | set(cve_row.weakness_cwe_ids))
        sources_meta["nvd"] = {
            "status": "available",
            "fetched_at": cve_row.fetched_at.isoformat(),
            "cvss_source": cve_row.cvss_source,
        }
    elif cve_row is not None and cve_row.source_status == "not_found":
        sources_meta["nvd"] = {
            "status": "not_found",
            "fetched_at": cve_row.fetched_at.isoformat(),
        }
    elif provider_diagnostics and "nvd" in provider_diagnostics:
        sources_meta["nvd"] = provider_diagnostics["nvd"]

    # CISA KEV merge
    if kev_row is not None:
        vuln.is_kev = True
        vuln.kev_date_added = kev_row.date_added
        vuln.kev_due_date = kev_row.due_date
        sources_meta["kev"] = {
            "status": "listed",
            "fetched_at": kev_row.fetched_at.isoformat(),
            "catalog_version": kev_row.catalog_version,
        }
    else:
        latest_kev_fetch = db.scalar(select(func.max(KevEntry.fetched_at)))
        if latest_kev_fetch is not None:
            vuln.is_kev = False
            vuln.kev_date_added = None
            vuln.kev_due_date = None
            sources_meta["kev"] = {
                "status": "not_listed",
                "checked_at": latest_kev_fetch.isoformat(),
            }
        elif provider_diagnostics and "kev" in provider_diagnostics:
            sources_meta["kev"] = provider_diagnostics["kev"]

    # FIRST EPSS merge
    if epss_row is not None:
        vuln.epss_probability = epss_row.epss_probability
        vuln.epss_percentile = epss_row.epss_percentile
        vuln.epss_score_date = epss_row.score_date
        sources_meta["epss"] = {
            "status": "available",
            "score_date": epss_row.score_date.isoformat() if epss_row.score_date else None,
            "fetched_at": epss_row.fetched_at.isoformat(),
        }
    elif provider_diagnostics and "epss" in provider_diagnostics:
        sources_meta["epss"] = provider_diagnostics["epss"]

    # MITRE ATT&CK defensible CWE crosswalk
    attack_candidates = map_cwes_to_attack(list(vuln.cwe_ids or []))
    for cand in attack_candidates:
        stmt = (
            pg_insert(VulnerabilityAttackTechnique)
            .values(
                id=uuid.uuid4(),
                workspace_id=vuln.workspace_id,
                vulnerability_id=vuln.id,
                technique_id=cand.technique_id,
                mapping_source=cand.mapping_source,
                confidence_basis=cand.confidence_basis,
                rationale=cand.rationale,
            )
            .on_conflict_do_nothing(constraint="uq_vuln_attack_tech_link")
        )
        db.execute(stmt)

    mapped_ids = sorted(
        {c.technique_id for c in attack_candidates} | set(vuln.mitre_technique_ids or [])
    )
    vuln.mitre_technique_ids = mapped_ids
    if mapped_ids:
        sources_meta["attack"] = {
            "status": "mapped",
            "techniques_count": len(mapped_ids),
            "checked_at": now.isoformat(),
        }

    # Determine overall enrichment status cleanly
    if not primary_cve and not (vuln.cwe_ids or []):
        vuln.enrichment_status = "not_applicable"
    elif not primary_cve:
        vuln.enrichment_status = "enriched" if mapped_ids else "not_applicable"
    else:
        has_any = any(
            [
                cve_row is not None and cve_row.source_status in ("available", "not_found"),
                epss_row is not None,
                kev_row is not None,
                bool(mapped_ids),
            ]
        )
        nvd_ready = cve_row is not None and cve_row.source_status in ("available", "not_found")
        epss_ready = epss_row is not None
        if nvd_ready and epss_ready:
            vuln.enrichment_status = "enriched"
        elif has_any:
            vuln.enrichment_status = "partial"
        else:
            has_err = bool(
                provider_diagnostics
                and any(
                    v.get("status") == "unavailable"
                    for v in provider_diagnostics.values()
                    if isinstance(v, dict)
                )
            )
            vuln.enrichment_status = "unavailable" if has_err else "pending"

    vuln.enrichment_sources = sources_meta
    if vuln.enrichment_status in ("enriched", "partial"):
        vuln.last_enriched_at = now

    assessment = compute_vulnerability_priority(
        scanner_severity=vuln.scanner_severity,
        cvss_score=vuln.cvss_score,
        epss_probability=vuln.epss_probability,
        epss_percentile=vuln.epss_percentile,
        is_kev=vuln.is_kev,
        asset_criticality=asset.criticality if asset else None,
        asset_environment=asset.environment if asset else None,
        package_name=vuln.package_name,
        has_cve=bool(vuln.cve_ids),
        observation_count=vuln.observation_count,
        has_remediation=bool(vuln.fixed_version or vuln.remediation),
    )
    vuln.priority_score = assessment.priority_score
    vuln.priority_level = assessment.priority_level
    vuln.priority_explanation = assessment.priority_explanation
    vuln.updated_at = now
    db.flush()


def run_intel_sync_for_workspace(
    db: Session,
    *,
    settings: Settings,
    sync_run: IntelSyncRun,
    explicit_cve_ids: list[str] | None = None,
    force_refresh: bool = False,
    nvd_client: NvdClient | None = None,
    kev_client: KevClient | None = None,
    epss_client: EpssClient | None = None,
    attack_client: AttackClient | None = None,
) -> IntelSyncRun:
    """Execute resilient multi-provider enrichment and apply to workspace vulnerabilities."""
    now = datetime.now(UTC)
    sync_run.status = "running"
    sync_run.started_at = now
    db.commit()

    ensure_baseline_attack_techniques(db)

    requested_provider = sync_run.provider or "all"
    want_nvd = requested_provider in ("all", "nvd")
    want_kev = requested_provider in ("all", "kev")
    want_epss = requested_provider in ("all", "epss")
    want_attack = requested_provider in ("all", "attack")

    # Collect target CVEs from explicit list + workspace findings
    ws_vulns: list[VulnerabilityFinding] = []
    if sync_run.workspace_id:
        ws_vulns = list(
            db.scalars(
                select(VulnerabilityFinding).where(
                    VulnerabilityFinding.workspace_id == sync_run.workspace_id
                )
            ).all()
        )

    cve_set: set[str] = {
        c.strip().upper()
        for c in (explicit_cve_ids or [])
        if isinstance(c, str) and c.strip().upper().startswith("CVE-")
    }
    for v in ws_vulns:
        for c in v.cve_ids or []:
            if isinstance(c, str) and c.strip().upper().startswith("CVE-"):
                cve_set.add(c.strip().upper())

    target_cves = sorted(cve_set)[: settings.intel_sync_max_cves_per_run]
    sync_run.requested_cve_ids = target_cves

    # Determine stale vs cached entries to minimize redundant external HTTP traffic
    ttl = settings.intel_cache_ttl_seconds
    nvd_stale: list[str] = []
    if want_nvd and target_cves:
        cached_nvd = {
            row.cve_id: row
            for row in db.scalars(
                select(CveCatalog).where(CveCatalog.cve_id.in_(target_cves))
            ).all()
        }
        for cve_id in target_cves:
            row = cached_nvd.get(cve_id)
            if row is None or not _is_fresh(row.fetched_at, ttl, force_refresh):
                nvd_stale.append(cve_id)

    epss_stale: list[str] = []
    if want_epss and target_cves:
        cached_epss = {
            row.cve_id: row
            for row in db.scalars(select(EpssScore).where(EpssScore.cve_id.in_(target_cves))).all()
        }
        for cve_id in target_cves:
            row = cached_epss.get(cve_id)
            if row is None or not _is_fresh(row.fetched_at, ttl, force_refresh):
                epss_stale.append(cve_id)

    kev_latest = db.scalar(select(func.max(KevEntry.fetched_at))) if want_kev else None
    should_fetch_kev = want_kev and not _is_fresh(kev_latest, ttl, force_refresh)

    attack_latest = (
        db.scalar(
            select(func.max(MitreTechnique.fetched_at)).where(
                MitreTechnique.source == "mitre_stix"
            )
        )
        if want_attack
        else None
    )
    should_fetch_attack = want_attack and (
        force_refresh or (attack_latest is not None and not _is_fresh(attack_latest, ttl, False))
    )
    if requested_provider == "attack":
        should_fetch_attack = True

    fetched = asyncio.run(
        _gather_external_intel(
            settings=settings,
            cve_ids_for_nvd=nvd_stale,
            cve_ids_for_epss=epss_stale,
            should_fetch_kev=should_fetch_kev,
            should_fetch_attack=should_fetch_attack,
            nvd_client=nvd_client or NvdClient(settings),
            kev_client=kev_client or KevClient(settings),
            epss_client=epss_client or EpssClient(settings),
            attack_client=attack_client or AttackClient(settings),
        )
    )

    provider_statuses: dict[str, Any] = {}
    records_updated = 0
    errors_present = False
    success_present = False
    done_at = datetime.now(UTC)

    # Persist NVD results
    if want_nvd:
        if fetched["nvd_error"]:
            errors_present = True
            provider_statuses["nvd"] = {"status": "unavailable", "error": fetched["nvd_error"]}
        else:
            nvd_recs = fetched["nvd"] or []
            for rec in nvd_recs:
                stmt = (
                    pg_insert(CveCatalog)
                    .values(
                        cve_id=rec.cve_id,
                        description=rec.description,
                        published_at=rec.published_at,
                        last_modified_at=rec.last_modified_at,
                        cvss_v3_score=rec.cvss_v3_score,
                        cvss_v3_severity=rec.cvss_v3_severity,
                        cvss_v3_vector=rec.cvss_v3_vector,
                        cvss_source=rec.cvss_source,
                        weakness_cwe_ids=rec.weakness_cwe_ids,
                        affected_cpes=rec.affected_cpes,
                        reference_urls=rec.reference_urls,
                        raw_payload=rec.raw_payload,
                        source_status=rec.source_status,
                        error_message=rec.error_message,
                        fetched_at=done_at,
                    )
                    .on_conflict_do_update(
                        index_elements=["cve_id"],
                        set_={
                            "description": rec.description,
                            "published_at": rec.published_at,
                            "last_modified_at": rec.last_modified_at,
                            "cvss_v3_score": rec.cvss_v3_score,
                            "cvss_v3_severity": rec.cvss_v3_severity,
                            "cvss_v3_vector": rec.cvss_v3_vector,
                            "cvss_source": rec.cvss_source,
                            "weakness_cwe_ids": rec.weakness_cwe_ids,
                            "affected_cpes": rec.affected_cpes,
                            "reference_urls": rec.reference_urls,
                            "raw_payload": rec.raw_payload,
                            "source_status": rec.source_status,
                            "error_message": rec.error_message,
                            "fetched_at": done_at,
                        },
                    )
                )
                db.execute(stmt)
                records_updated += 1
            success_present = True
            provider_statuses["nvd"] = {
                "status": "ok",
                "fetched": len(nvd_recs),
                "cached": len(target_cves) - len(nvd_stale),
                "checked_at": done_at.isoformat(),
            }

    # Persist KEV results
    if want_kev:
        if fetched["kev_error"]:
            errors_present = True
            provider_statuses["kev"] = {"status": "unavailable", "error": fetched["kev_error"]}
        elif should_fetch_kev and fetched["kev"] is not None:
            kev_cat = fetched["kev"]
            # Store all KEV entries in batches cleanly
            entries = list(kev_cat.entries.values())
            for start in range(0, len(entries), 300):
                chunk = entries[start : start + 300]
                rows = [
                    {
                        "cve_id": e.cve_id,
                        "vendor_project": e.vendor_project,
                        "product": e.product,
                        "vulnerability_name": e.vulnerability_name,
                        "date_added": e.date_added,
                        "short_description": e.short_description,
                        "required_action": e.required_action,
                        "due_date": e.due_date,
                        "known_ransomware_campaign_use": e.known_ransomware_campaign_use,
                        "notes": e.notes,
                        "reference_urls": e.reference_urls,
                        "catalog_version": kev_cat.catalog_version,
                        "fetched_at": done_at,
                    }
                    for e in chunk
                ]
                stmt = pg_insert(KevEntry).values(rows)
                stmt = stmt.on_conflict_do_update(
                    index_elements=["cve_id"],
                    set_={
                        "vendor_project": stmt.excluded.vendor_project,
                        "product": stmt.excluded.product,
                        "vulnerability_name": stmt.excluded.vulnerability_name,
                        "date_added": stmt.excluded.date_added,
                        "short_description": stmt.excluded.short_description,
                        "required_action": stmt.excluded.required_action,
                        "due_date": stmt.excluded.due_date,
                        "known_ransomware_campaign_use": (
                            stmt.excluded.known_ransomware_campaign_use
                        ),
                        "notes": stmt.excluded.notes,
                        "reference_urls": stmt.excluded.reference_urls,
                        "catalog_version": stmt.excluded.catalog_version,
                        "fetched_at": stmt.excluded.fetched_at,
                    },
                )
                db.execute(stmt)
            records_updated += len(entries)
            success_present = True
            provider_statuses["kev"] = {
                "status": "ok",
                "catalog_version": kev_cat.catalog_version,
                "entries": len(entries),
                "cached": False,
                "checked_at": done_at.isoformat(),
            }
        else:
            success_present = True
            provider_statuses["kev"] = {
                "status": "ok",
                "cached": True,
                "checked_at": kev_latest.isoformat() if kev_latest else done_at.isoformat(),
            }

    # Persist EPSS results + historical score observations
    if want_epss:
        if fetched["epss_error"]:
            errors_present = True
            provider_statuses["epss"] = {"status": "unavailable", "error": fetched["epss_error"]}
        else:
            epss_map = fetched["epss"] or {}
            for rec in epss_map.values():
                stmt = (
                    pg_insert(EpssScore)
                    .values(
                        cve_id=rec.cve_id,
                        epss_probability=rec.epss_probability,
                        epss_percentile=rec.epss_percentile,
                        score_date=rec.score_date,
                        model_version=rec.model_version,
                        fetched_at=done_at,
                    )
                    .on_conflict_do_update(
                        index_elements=["cve_id"],
                        set_={
                            "epss_probability": rec.epss_probability,
                            "epss_percentile": rec.epss_percentile,
                            "score_date": rec.score_date,
                            "model_version": rec.model_version,
                            "fetched_at": done_at,
                        },
                    )
                )
                db.execute(stmt)
                if rec.score_date is not None:
                    obs_stmt = (
                        pg_insert(EpssObservation)
                        .values(
                            id=uuid.uuid4(),
                            cve_id=rec.cve_id,
                            epss_probability=rec.epss_probability,
                            epss_percentile=rec.epss_percentile,
                            score_date=rec.score_date,
                            recorded_at=done_at,
                        )
                        .on_conflict_do_nothing(constraint="uq_epss_obs_cve_date")
                    )
                    db.execute(obs_stmt)
                records_updated += 1
            success_present = True
            provider_statuses["epss"] = {
                "status": "ok",
                "fetched": len(epss_map),
                "cached": len(target_cves) - len(epss_stale),
                "checked_at": done_at.isoformat(),
            }

    # Persist ATT&CK STIX updates (baseline already seeded)
    if want_attack:
        if fetched["attack_error"]:
            errors_present = True
            provider_statuses["attack"] = {
                "status": "baseline_fallback",
                "error": fetched["attack_error"],
            }
        elif fetched["attack"] is not None:
            tech_map = fetched["attack"]
            for tech in tech_map.values():
                stmt = (
                    pg_insert(MitreTechnique)
                    .values(
                        technique_id=tech.technique_id,
                        name=tech.name,
                        tactic_names=tech.tactic_names,
                        description=tech.description,
                        reference_urls=tech.reference_urls,
                        platforms=tech.platforms,
                        is_subtechnique=tech.is_subtechnique,
                        source=tech.source,
                        fetched_at=done_at,
                    )
                    .on_conflict_do_update(
                        index_elements=["technique_id"],
                        set_={
                            "name": tech.name,
                            "tactic_names": tech.tactic_names,
                            "description": tech.description,
                            "reference_urls": tech.reference_urls,
                            "platforms": tech.platforms,
                            "is_subtechnique": tech.is_subtechnique,
                            "source": tech.source,
                            "fetched_at": done_at,
                        },
                    )
                )
                db.execute(stmt)
                records_updated += 1
            success_present = True
            provider_statuses["attack"] = {
                "status": "ok",
                "source": "mitre_stix",
                "techniques": len(tech_map),
                "checked_at": done_at.isoformat(),
            }
        else:
            success_present = True
            provider_statuses["attack"] = {
                "status": "ok",
                "source": "curated_baseline",
                "techniques": len(BASELINE_ATTACK_TECHNIQUES),
                "checked_at": done_at.isoformat(),
            }

    # Re-apply enriched intel across all workspace vulnerabilities
    asset_cache: dict[uuid.UUID, Asset] = {}
    for vuln in ws_vulns:
        if explicit_cve_ids and vuln.primary_cve_id not in set(target_cves):
            continue
        if vuln.asset_id and vuln.asset_id not in asset_cache:
            a = db.scalar(
                select(Asset).where(
                    Asset.id == vuln.asset_id,
                    Asset.workspace_id == vuln.workspace_id,
                )
            )
            if a is not None:
                asset_cache[vuln.asset_id] = a
        apply_enrichment_to_vulnerability(
            db,
            vuln,
            asset=asset_cache.get(vuln.asset_id) if vuln.asset_id else None,
            provider_diagnostics=provider_statuses,
        )

    sync_run.records_updated = records_updated
    sync_run.provider_statuses = provider_statuses
    sync_run.completed_at = datetime.now(UTC)
    if errors_present and success_present:
        sync_run.status = "partial"
    elif errors_present and not success_present:
        sync_run.status = "failed"
        sync_run.error_message = "All requested threat-intelligence providers failed."
    else:
        sync_run.status = "completed"
    db.commit()
    db.refresh(sync_run)
    return sync_run
