"""Threat intelligence correlation engine combining NVD/KEV/EPSS/ATT&CK, ML, and attack paths."""

import asyncio
import hashlib
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.modules.ai_analyst.models import (
    CorrelationSyncRun,
    IntelThreatContext,
    ThreatCorrelation,
)
from app.modules.assets.models import Asset
from app.modules.attack_paths.models import (
    AttackPath,
    AttackPathAnalysisRun,
    AttackPathChokepoint,
    AttackPathStep,
    EntryPointClassification,
)
from app.modules.graph.models import GraphNode
from app.modules.ml_detection.models import SecurityEvent, ThreatDetection
from app.modules.vuln_intel.clients.base import AsyncIntelHttpClient, ProviderClientError
from app.modules.vuln_intel.enrichment import run_intel_sync_for_workspace
from app.modules.vuln_intel.models import (
    CveCatalog,
    EpssScore,
    IntelSyncRun,
    KevEntry,
    MitreTechnique,
    VulnerabilityFinding,
)


async def fetch_stix_threat_contexts(
    settings: Settings,
    *,
    technique_ids: set[str],
    transport: httpx.AsyncBaseTransport | None = None,
) -> list[dict[str, Any]]:
    """Extract STIX intrusion-set/campaign context strictly linked to requested ATT&CK IDs."""
    if not technique_ids:
        return []
    client = AsyncIntelHttpClient(
        provider="attack_stix",
        timeout_seconds=float(max(settings.intel_http_timeout_seconds, 30)),
        max_retries=1,
        transport=transport,
    )
    _, payload = await client.get_json(settings.mitre_attack_stix_url)
    if not isinstance(payload, dict) or not isinstance(payload.get("objects"), list):
        raise ProviderClientError(
            provider="attack_stix",
            message="MITRE ATT&CK STIX bundle missing 'objects' list.",
            retryable=False,
        )

    objects = payload["objects"]
    attack_id_by_stix_id: dict[str, str] = {}
    threat_actors_by_stix_id: dict[str, dict[str, Any]] = {}

    for obj in objects:
        if not isinstance(obj, dict) or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        otype = obj.get("type")
        oid = obj.get("id")
        if not isinstance(oid, str):
            continue
        if otype == "attack-pattern":
            for ref in obj.get("external_references") or []:
                if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack":
                    ext = str(ref.get("external_id") or "").upper()
                    if ext in technique_ids:
                        attack_id_by_stix_id[oid] = ext
                        break
        elif otype in ("intrusion-set", "campaign"):
            ext_id = oid
            urls: list[str] = []
            for ref in obj.get("external_references") or []:
                if not isinstance(ref, dict):
                    continue
                if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                    ext_id = str(ref["external_id"]).upper()
                url = str(ref.get("url") or "").strip()
                if url.startswith(("https://", "http://")) and url not in urls:
                    urls.append(url[:500])
            threat_actors_by_stix_id[oid] = {
                "stix_object_type": "intrusion_set" if otype == "intrusion-set" else "campaign",
                "external_id": ext_id[:48],
                "name": str(obj.get("name") or ext_id)[:200],
                "description": str(obj.get("description") or "")[:800] or None,
                "reference_urls": urls[:6],
            }

    contexts: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        if obj.get("type") != "relationship" or obj.get("relationship_type") != "uses":
            continue
        src = str(obj.get("source_ref") or "")
        tgt = str(obj.get("target_ref") or "")
        tech_id = attack_id_by_stix_id.get(tgt)
        actor = threat_actors_by_stix_id.get(src)
        if not tech_id or not actor:
            continue
        key = (tech_id, actor["stix_object_type"], actor["external_id"])
        if key in seen_keys:
            continue
        seen_keys.add(key)
        contexts.append({"technique_id": tech_id, **actor})
    return contexts


def compute_intel_freshness(
    db: Session,
    *,
    ttl_seconds: int,
) -> tuple[dict[str, Any], list[str], datetime]:
    """Inspect freshness timestamps across NVD, KEV, EPSS, and ATT&CK catalogs."""
    now = datetime.now(UTC)
    cutoff = now - timedelta(seconds=ttl_seconds)
    warnings: list[str] = []
    statuses: dict[str, Any] = {}
    oldest_fresh: datetime | None = None

    checks = [
        (
            "nvd",
            db.scalar(select(func.max(CveCatalog.fetched_at))),
            db.scalar(select(func.count(CveCatalog.cve_id))),
        ),
        (
            "kev",
            db.scalar(select(func.max(KevEntry.fetched_at))),
            db.scalar(select(func.count(KevEntry.cve_id))),
        ),
        (
            "epss",
            db.scalar(select(func.max(EpssScore.fetched_at))),
            db.scalar(select(func.count(EpssScore.cve_id))),
        ),
        (
            "attack",
            db.scalar(select(func.max(MitreTechnique.fetched_at))),
            db.scalar(select(func.count(MitreTechnique.technique_id))),
        ),
    ]
    for name, latest, count in checks:
        cnt = int(count or 0)
        if latest is None or cnt == 0:
            statuses[name] = {"status": "empty", "records": cnt, "fetched_at": None}
            warnings.append(f"{name.upper()} catalog has no cached records yet.")
            continue
        aware = latest if latest.tzinfo is not None else latest.replace(tzinfo=UTC)
        is_stale = aware < cutoff
        statuses[name] = {
            "status": "stale" if is_stale else "fresh",
            "records": cnt,
            "fetched_at": aware.isoformat(),
        }
        if is_stale:
            warnings.append(f"{name.upper()} catalog exceeds configured cache TTL.")
        if oldest_fresh is None or aware < oldest_fresh:
            oldest_fresh = aware

    return statuses, warnings, (oldest_fresh or now)


def _correl_fingerprint(workspace_id: uuid.UUID, correlation_type: str, key: str) -> str:
    raw = f"{workspace_id}|{correlation_type}|{key}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:64]


def _severity_from_conf_and_sev(base_sev: str, confidence: float, boost: bool = False) -> str:
    if base_sev == "critical" or (boost and confidence >= 0.85):
        return "critical"
    if base_sev == "high" or confidence >= 0.72:
        return "high"
    if base_sev == "medium" or confidence >= 0.5:
        return "medium"
    return "low"


def execute_workspace_correlation(
    db: Session,
    *,
    run: CorrelationSyncRun,
    include_external_refresh: bool = False,
    stix_transport: httpx.AsyncBaseTransport | None = None,
    raise_on_error: bool = False,
) -> CorrelationSyncRun:
    """Correlate external threat intel catalogs with workspace vulns, ML, and attack paths."""
    settings = get_settings()
    started_perf = time.perf_counter()
    now = datetime.now(UTC)
    run.status = "running"
    run.started_at = now
    db.commit()

    ws_id = run.workspace_id
    provider_statuses: dict[str, Any] = {}
    stale_warnings: list[str] = []
    partial_outage = False

    try:
        vulns = list(
            db.scalars(
                select(VulnerabilityFinding).where(VulnerabilityFinding.workspace_id == ws_id)
            ).all()
        )
        assets = {
            a.id: a
            for a in db.scalars(select(Asset).where(Asset.workspace_id == ws_id)).all()
        }
        detections = list(
            db.scalars(
                select(ThreatDetection).where(
                    ThreatDetection.workspace_id == ws_id,
                    ThreatDetection.triage_status != "false_positive",
                )
            ).all()
        )
        events = list(
            db.scalars(select(SecurityEvent).where(SecurityEvent.workspace_id == ws_id)).all()
        )
        entry_points = {
            ep.asset_id: ep
            for ep in db.scalars(
                select(EntryPointClassification).where(
                    EntryPointClassification.workspace_id == ws_id,
                    EntryPointClassification.is_entry_point.is_(True),
                    EntryPointClassification.asset_id.is_not(None),
                )
            ).all()
            if ep.asset_id is not None
        }

        if include_external_refresh:
            intel_run = IntelSyncRun(
                workspace_id=ws_id,
                triggered_by=run.triggered_by,
                provider="all",
                status="queued",
            )
            db.add(intel_run)
            db.flush()
            completed_intel = run_intel_sync_for_workspace(
                db,
                settings=settings,
                sync_run=intel_run,
            )
            provider_statuses.update(completed_intel.provider_statuses or {})
            if completed_intel.status in ("partial", "failed"):
                partial_outage = True
                stale_warnings.append(
                    "One or more external intelligence feeds failed during refresh; using cached "
                    "records where available."
                )

            tech_ids = {
                t
                for v in vulns
                for t in (v.mitre_technique_ids or [])
                if isinstance(t, str) and t.strip()
            }
            if tech_ids:
                try:
                    contexts = asyncio.run(
                        fetch_stix_threat_contexts(
                            settings,
                            technique_ids=tech_ids,
                            transport=stix_transport,
                        )
                    )
                    for ctx in contexts:
                        stmt = (
                            pg_insert(IntelThreatContext)
                            .values(id=uuid.uuid4(), fetched_at=now, **ctx)
                            .on_conflict_do_update(
                                constraint="uq_intel_threat_ctx_tech_obj_ext",
                                set_={
                                    "name": ctx["name"],
                                    "description": ctx["description"],
                                    "reference_urls": ctx["reference_urls"],
                                    "fetched_at": now,
                                },
                            )
                        )
                        db.execute(stmt)
                    provider_statuses["attack_stix_context"] = {
                        "status": "ok",
                        "contexts_synced": len(contexts),
                    }
                    db.flush()
                except ProviderClientError as exc:
                    partial_outage = True
                    provider_statuses["attack_stix_context"] = {
                        "status": "unavailable",
                        "error": exc.message,
                    }
                    stale_warnings.append(
                        f"ATT&CK STIX threat-context refresh unavailable: {exc.message}"
                    )
                except Exception as exc:  # noqa: BLE001
                    partial_outage = True
                    provider_statuses["attack_stix_context"] = {
                        "status": "unavailable",
                        "error": str(exc)[:200],
                    }

        cat_statuses, cat_warnings, freshness_ts = compute_intel_freshness(
            db, ttl_seconds=settings.intel_cache_ttl_seconds
        )
        for k, v in cat_statuses.items():
            provider_statuses.setdefault(k, v)
        stale_warnings.extend(w for w in cat_warnings if w not in stale_warnings)

        # Load latest completed attack paths, steps, chokepoints
        latest_ap_run = db.scalar(
            select(AttackPathAnalysisRun)
            .where(
                AttackPathAnalysisRun.workspace_id == ws_id,
                AttackPathAnalysisRun.status == "completed",
            )
            .order_by(AttackPathAnalysisRun.completed_at.desc())
        )
        paths: list[AttackPath] = []
        path_steps_by_path: dict[uuid.UUID, list[AttackPathStep]] = {}
        chokepoints: list[AttackPathChokepoint] = []
        node_to_asset: dict[uuid.UUID, uuid.UUID] = {}
        if latest_ap_run is not None:
            paths = list(
                db.scalars(
                    select(AttackPath).where(AttackPath.analysis_run_id == latest_ap_run.id)
                ).all()
            )
            if paths:
                steps = list(
                    db.scalars(
                        select(AttackPathStep).where(
                            AttackPathStep.workspace_id == ws_id,
                            AttackPathStep.attack_path_id.in_([p.id for p in paths]),
                        )
                    ).all()
                )
                for st in steps:
                    path_steps_by_path.setdefault(st.attack_path_id, []).append(st)
            chokepoints = list(
                db.scalars(
                    select(AttackPathChokepoint).where(
                        AttackPathChokepoint.analysis_run_id == latest_ap_run.id
                    )
                ).all()
            )
            node_to_asset = {
                gn.id: uuid.UUID(gn.node_key.split("asset:", 1)[1])
                for gn in db.scalars(
                    select(GraphNode).where(
                        GraphNode.workspace_id == ws_id,
                        GraphNode.entity_type == "asset",
                        GraphNode.is_active.is_(True),
                    )
                ).all()
                if gn.node_key.startswith("asset:")
            }

        kev_map = {
            row.cve_id: row
            for row in db.scalars(
                select(KevEntry).where(
                    KevEntry.cve_id.in_([v.primary_cve_id for v in vulns if v.primary_cve_id])
                )
            ).all()
        }
        epss_map = {
            row.cve_id: row
            for row in db.scalars(
                select(EpssScore).where(
                    EpssScore.cve_id.in_([v.primary_cve_id for v in vulns if v.primary_cve_id])
                )
            ).all()
        }
        threat_ctx_by_tech: dict[str, list[IntelThreatContext]] = {}
        all_techs = sorted({t for v in vulns for t in (v.mitre_technique_ids or [])})
        if all_techs:
            for ctx in db.scalars(
                select(IntelThreatContext).where(IntelThreatContext.technique_id.in_(all_techs))
            ).all():
                threat_ctx_by_tech.setdefault(ctx.technique_id, []).append(ctx)

        vulns_by_id = {v.id: v for v in vulns}
        vulns_by_asset: dict[uuid.UUID, list[VulnerabilityFinding]] = {}
        for v in vulns:
            if v.asset_id and v.triage_status not in ("resolved", "false_positive"):
                vulns_by_asset.setdefault(v.asset_id, []).append(v)

        existing = {
            c.correlation_fingerprint: c
            for c in db.scalars(
                select(ThreatCorrelation).where(ThreatCorrelation.workspace_id == ws_id)
            ).all()
        }
        created = 0
        updated = 0

        def _upsert_correlation(
            *,
            correlation_type: str,
            key: str,
            title: str,
            summary: str,
            severity: str,
            confidence: float,
            evidence_classification: str,
            asset_id: uuid.UUID | None = None,
            vulnerability_id: uuid.UUID | None = None,
            detection_id: uuid.UUID | None = None,
            attack_path_id: uuid.UUID | None = None,
            cve_ids: list[str] | None = None,
            mitre_ids: list[str] | None = None,
            threat_actors: list[dict[str, Any]] | None = None,
            evidence_refs: list[dict[str, Any]] | None = None,
            provenance: dict[str, Any] | None = None,
        ) -> None:
            nonlocal created, updated
            fp = _correl_fingerprint(ws_id, correlation_type, key)
            conf_clamped = round(min(0.99, max(0.05, confidence)), 3)
            rec = existing.get(fp)
            if rec is not None:
                rec.title = title[:320]
                rec.summary = summary
                rec.severity = severity
                rec.confidence = conf_clamped
                rec.evidence_classification = evidence_classification
                rec.asset_id = asset_id
                rec.vulnerability_id = vulnerability_id
                rec.detection_id = detection_id
                rec.attack_path_id = attack_path_id
                rec.cve_ids_json = sorted(set(cve_ids or []))
                rec.mitre_technique_ids_json = sorted(set(mitre_ids or []))
                rec.threat_actors_json = threat_actors or []
                rec.evidence_refs_json = evidence_refs or []
                rec.provenance_json = provenance or {}
                rec.last_seen_at = now
                rec.source_freshness_at = freshness_ts
                updated += 1
            else:
                obj = ThreatCorrelation(
                    workspace_id=ws_id,
                    correlation_fingerprint=fp,
                    correlation_type=correlation_type,
                    title=title[:320],
                    summary=summary,
                    severity=severity,
                    confidence=conf_clamped,
                    evidence_classification=evidence_classification,
                    status="active",
                    asset_id=asset_id,
                    vulnerability_id=vulnerability_id,
                    detection_id=detection_id,
                    attack_path_id=attack_path_id,
                    cve_ids_json=sorted(set(cve_ids or [])),
                    mitre_technique_ids_json=sorted(set(mitre_ids or [])),
                    threat_actors_json=threat_actors or [],
                    evidence_refs_json=evidence_refs or [],
                    provenance_json=provenance or {},
                    first_seen_at=now,
                    last_seen_at=now,
                    source_freshness_at=freshness_ts,
                )
                db.add(obj)
                existing[fp] = obj
                created += 1

        # 1. CISA KEV / High-EPSS Vulnerabilities lying directly on Candidate Attack Paths
        seen_ap_vulns: set[tuple[uuid.UUID, uuid.UUID]] = set()
        for ap in paths:
            steps = path_steps_by_path.get(ap.id, [])
            for st in steps:
                cand_vulns: list[VulnerabilityFinding] = []
                if st.vulnerability_id and st.vulnerability_id in vulns_by_id:
                    cand_vulns.append(vulns_by_id[st.vulnerability_id])
                for gn_id in (st.source_node_id, st.target_node_id):
                    aid = node_to_asset.get(gn_id)
                    if aid:
                        cand_vulns.extend(vulns_by_asset.get(aid, []))

                for v in cand_vulns:
                    if (ap.id, v.id) in seen_ap_vulns:
                        continue
                    seen_ap_vulns.add((ap.id, v.id))
                    if not v.is_kev and float(v.epss_probability or 0.0) < 0.5:
                        continue
                    kev_rec = kev_map.get(v.primary_cve_id or "")
                    epss_rec = epss_map.get(v.primary_cve_id or "")
                    epss_val = float(
                        v.epss_probability or (epss_rec.epss_probability if epss_rec else 0.0)
                    )
                    conf = 0.72 + (0.18 if v.is_kev else 0.08) + min(0.09, epss_val * 0.1)
                    if ap.path_classification == "evidence_supported" and v.is_kev:
                        ev_cls = "verified_intelligence"
                    else:
                        ev_cls = "inferred_association"
                    cve_label = v.primary_cve_id or v.title[:48]
                    due_note = (
                        f" CISA KEV required remediation due date: {kev_rec.due_date}."
                        if kev_rec and kev_rec.due_date
                        else ""
                    )
                    _upsert_correlation(
                        correlation_type="kev_on_attack_path",
                        key=f"{ap.path_signature}:{v.id}",
                        title=f"Exploitable {cve_label} along attack path '{ap.title}'",
                        summary=(
                            f"Vulnerability {cve_label} ({v.priority_level}, KEV={v.is_kev}, "
                            f"EPSS={epss_val:.3f}) affects hop {st.step_order} "
                            f"({st.source_display_name} -> {st.target_display_name}) toward "
                            f"crown jewel '{ap.target_display_name}'.{due_note}"
                        ),
                        severity=_severity_from_conf_and_sev(
                            "critical" if v.is_kev else "high", conf, v.is_kev
                        ),
                        confidence=conf,
                        evidence_classification=ev_cls,
                        asset_id=v.asset_id,
                        vulnerability_id=v.id,
                        attack_path_id=ap.id,
                        cve_ids=[v.primary_cve_id] if v.primary_cve_id else [],
                        mitre_ids=list(v.mitre_technique_ids or []),
                        evidence_refs=[
                            {
                                "type": "attack_path",
                                "id": str(ap.id),
                                "score": ap.overall_risk_score,
                            },
                            {"type": "vulnerability", "id": str(v.id), "is_kev": v.is_kev},
                        ],
                        provenance={
                            "sources": [
                                "attack_paths",
                                "vuln_intel",
                                "cisa_kev" if v.is_kev else "first_epss",
                            ],
                            "path_classification": ap.path_classification,
                        },
                    )

        # 2. Phase 7 ML/DL Detections coinciding with vulnerable assets
        for det in detections:
            if not det.asset_id:
                continue
            asset = assets.get(det.asset_id)
            open_vulns = sorted(
                vulns_by_asset.get(det.asset_id, []),
                key=lambda x: float(x.priority_score or 0.0),
                reverse=True,
            )
            if not open_vulns:
                continue
            top_v = open_vulns[0]
            has_kev = any(x.is_kev for x in open_vulns)
            if float(top_v.priority_score or 0.0) < 40.0 and not has_kev:
                continue
            conf = 0.45 + 0.30 * float(det.confidence) + (0.18 if has_kev else 0.08)
            _upsert_correlation(
                correlation_type="ml_anomaly_on_vulnerable_asset",
                key=f"{det.id}:{top_v.id}",
                title=(
                    f"ML/DL anomaly ({det.detection_source}) on vulnerable asset "
                    f"'{asset.name if asset else det.asset_id}'"
                ),
                summary=(
                    f"Statistical detection signal ({det.signal_kind.replace('_', ' ')}, "
                    f"risk {det.aegis_risk_score:.1f}/100) targets asset "
                    f"'{asset.name if asset else det.asset_id}', which carries unmitigated "
                    f"vulnerability {top_v.primary_cve_id or top_v.title}. Correlation is an "
                    "inferred multi-signal priority cue, not proof of active exploitation."
                ),
                severity=_severity_from_conf_and_sev(det.severity, conf, has_kev),
                confidence=conf,
                evidence_classification="inferred_association",
                asset_id=det.asset_id,
                vulnerability_id=top_v.id,
                detection_id=det.id,
                attack_path_id=det.attack_path_id,
                cve_ids=[x.primary_cve_id for x in open_vulns[:3] if x.primary_cve_id],
                mitre_ids=list(top_v.mitre_technique_ids or []),
                evidence_refs=[
                    {
                        "type": "ml_detection",
                        "id": str(det.id),
                        "synthetic_demo": det.is_synthetic_demo,
                    },
                    {
                        "type": "vulnerability",
                        "id": str(top_v.id),
                        "priority_score": top_v.priority_score,
                    },
                ],
                provenance={
                    "sources": ["ml_detection", "vuln_intel"],
                    "is_synthetic_demo": det.is_synthetic_demo,
                },
            )

        # 3. Exposed Entry-Point Asset + High-Failure Auth/Network Burst
        for ep_asset_id, ep in entry_points.items():
            asset = assets.get(ep_asset_id)
            ep_failures = [
                e for e in events
                if e.asset_id == ep_asset_id and e.outcome in ("failure", "denied", "blocked")
            ]
            ep_dets = [d for d in detections if d.asset_id == ep_asset_id]
            if len(ep_failures) < 3 and not ep_dets:
                continue
            conf = min(0.92, 0.55 + 0.04 * len(ep_failures) + (0.15 if ep_dets else 0.0))
            _upsert_correlation(
                correlation_type="behavioral_burst_with_exposed_service",
                key=f"{ep.node_key}",
                title=f"Failure burst & exposure on entry point '{ep.display_name}'",
                summary=(
                    f"Observed {len(ep_failures)} failed/denied telemetry events on exposed "
                    f"entry point '{ep.display_name}' ({ep.exposure_type}), paired with "
                    f"{len(ep_dets)} ML detection(s)."
                ),
                severity=_severity_from_conf_and_sev("high" if ep_dets else "medium", conf),
                confidence=conf,
                evidence_classification="inferred_association",
                asset_id=ep_asset_id,
                detection_id=ep_dets[0].id if ep_dets else None,
                evidence_refs=[
                    {"type": "entry_point", "id": str(ep.id), "exposure_type": ep.exposure_type},
                    {"type": "telemetry_count", "failed_events": len(ep_failures)},
                ],
                provenance={
                    "sources": ["attack_paths_entry_point", "telemetry"],
                    "asset_name": asset.name if asset else ep.display_name,
                },
            )

        # 4. Chokepoint Bottleneck + High Vulnerability/Detection Concentration
        for cp in chokepoints:
            if cp.paths_through_count < 1 or cp.chokepoint_score < 40.0:
                continue
            cp_asset_id = node_to_asset.get(cp.graph_node_id)
            cp_vulns = vulns_by_asset.get(cp_asset_id, []) if cp_asset_id else []
            cp_dets = [d for d in detections if cp_asset_id and d.asset_id == cp_asset_id]
            if not cp_vulns and not cp_dets:
                continue
            has_kev = any(v.is_kev for v in cp_vulns)
            conf = min(0.95, 0.62 + (0.18 if has_kev else 0.05) + (0.12 if cp_dets else 0.0))
            _upsert_correlation(
                correlation_type="chokepoint_multi_signal",
                key=f"{cp.graph_node_id}",
                title=f"Critical chokepoint '{cp.node_display_name}' concentrates multi-path risk",
                summary=(
                    f"Node '{cp.node_display_name}' intersects {cp.paths_through_count} "
                    f"candidate attack path(s) ({cp.downstream_crown_jewels_count} crown jewel(s)) "
                    f"alongside {len(cp_vulns)} open vulnerability finding(s) and "
                    f"{len(cp_dets)} ML detection(s)."
                ),
                severity=_severity_from_conf_and_sev(
                    "critical" if has_kev else "high", conf, has_kev
                ),
                confidence=conf,
                evidence_classification=(
                    "verified_intelligence" if has_kev else "inferred_association"
                ),
                asset_id=cp_asset_id,
                vulnerability_id=cp_vulns[0].id if cp_vulns else None,
                detection_id=cp_dets[0].id if cp_dets else None,
                cve_ids=[v.primary_cve_id for v in cp_vulns[:3] if v.primary_cve_id],
                evidence_refs=[
                    {"type": "chokepoint", "id": str(cp.id), "score": cp.chokepoint_score},
                ],
                provenance={"sources": ["attack_paths_chokepoint", "vuln_intel", "ml_detection"]},
            )

        # 5. Reliable MITRE ATT&CK STIX Campaign / Intrusion-Set Context (contextual only)
        for v in vulns:
            if not v.mitre_technique_ids:
                continue
            matched_actors: list[dict[str, Any]] = []
            for tid in v.mitre_technique_ids:
                for ctx in threat_ctx_by_tech.get(tid, []):
                    matched_actors.append(
                        {
                            "technique_id": tid,
                            "type": ctx.stix_object_type,
                            "external_id": ctx.external_id,
                            "name": ctx.name,
                            "reference_urls": ctx.reference_urls,
                            "attribution_disclaimer": (
                                "Reference STIX association to ATT&CK technique; does NOT prove "
                                "this threat group targeted your organization."
                            ),
                        }
                    )
            if not matched_actors:
                continue
            _upsert_correlation(
                correlation_type="cve_to_attack_campaign_context",
                key=f"{v.id}",
                title=f"ATT&CK threat-group context for {v.primary_cve_id or v.title[:60]}",
                summary=(
                    f"Mapped technique(s) {', '.join(v.mitre_technique_ids)} have documented "
                    f"MITRE STIX usage by {len(matched_actors)} reference campaign/group "
                    "record(s). Provided strictly as contextual threat intelligence rather than "
                    "confirmed attribution."
                ),
                severity="medium" if v.priority_level in ("critical", "high") else "low",
                confidence=0.65,
                evidence_classification="contextual_intelligence",
                asset_id=v.asset_id,
                vulnerability_id=v.id,
                cve_ids=[v.primary_cve_id] if v.primary_cve_id else [],
                mitre_ids=list(v.mitre_technique_ids),
                threat_actors=matched_actors[:8],
                evidence_refs=[{"type": "mitre_stix", "techniques": list(v.mitre_technique_ids)}],
                provenance={"sources": ["mitre_stix", "vuln_intel"]},
            )

        run.correlations_created = created
        run.correlations_updated = updated
        run.provider_statuses = provider_statuses
        run.stale_warnings = stale_warnings
        run.status = "partial" if partial_outage else "completed"
        run.completed_at = datetime.now(UTC)
        run.duration_ms = round((time.perf_counter() - started_perf) * 1000)
        db.commit()
        db.refresh(run)
        return run
    except Exception as exc:  # noqa: BLE001
        if raise_on_error:
            raise
        db.rollback()
        run.status = "failed"
        run.error_message = str(exc)[:1000]
        run.completed_at = datetime.now(UTC)
        run.duration_ms = round((time.perf_counter() - started_perf) * 1000)
        db.add(run)
        db.commit()
        db.refresh(run)
        return run
