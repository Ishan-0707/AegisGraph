"""Live database query builders assembling structured evidence-backed reports."""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.modules.ai_analyst.models import ThreatCorrelation
from app.modules.assets.models import Asset
from app.modules.attack_paths.models import (
    AttackPath,
    AttackPathChokepoint,
    AttackPathRemediation,
    CrownJewelDesignation,
    EntryPointClassification,
)
from app.modules.evidence.models import EvidenceRecord
from app.modules.investigations.models import (
    Investigation,
    InvestigationActivity,
    InvestigationLink,
)
from app.modules.ml_detection.models import MLModelVersion, ThreatDetection
from app.modules.reports.models import GeneratedReport
from app.modules.reports.schemas import ReportTemplateInfo
from app.modules.simulations.models import SimulationRun
from app.modules.vuln_intel.models import VulnerabilityFinding
from app.modules.workspaces.models import Workspace

REPORT_TEMPLATES: list[ReportTemplateInfo] = [
    ReportTemplateInfo(
        report_type="workspace_posture",
        title="Workspace Security Posture Report",
        audience="Executive & Security Leadership",
        description=(
            "Unified workspace risk overview across assets, KEV/CVSS exposure, "
            "attack paths, ML alerts, and active investigations."
        ),
    ),
    ReportTemplateInfo(
        report_type="vulnerability_remediation",
        title="Vulnerability and Remediation Report",
        audience="AppSec & Patch Engineering",
        description=(
            "Prioritized CVE/CWE exposure, CISA KEV flags, FIRST EPSS probabilities, "
            "and triage backlog from canonical findings."
        ),
    ),
    ReportTemplateInfo(
        report_type="attack_path_exposure",
        title="Attack Path and Exposure Report",
        audience="Offensive/Defensive Architecture",
        description=(
            "Entry points, crown jewels, candidate multi-hop exploit chains, "
            "shared chokepoints, and evidence coverage."
        ),
    ),
    ReportTemplateInfo(
        report_type="threat_detection_analytics",
        title="Threat Detection and Behavioral Analytics Report",
        audience="SOC & Threat Hunting",
        description=(
            "ML/DL anomaly detections, active Scikit-learn/PyTorch model metrics, "
            "and behavioral risk distributions."
        ),
    ),
    ReportTemplateInfo(
        report_type="threat_intel_correlation",
        title="Threat Intelligence Correlation Report",
        audience="CTI & Threat Intelligence",
        description=(
            "Cross-signal correlations tying NVD, KEV, EPSS, and MITRE ATT&CK "
            "techniques to internal assets and alerts."
        ),
    ),
    ReportTemplateInfo(
        report_type="investigation_report",
        title="Investigation Case Report",
        audience="Incident Response & Audit",
        description=(
            "Evidence-backed incident record, linked intelligence, "
            "chain-of-custody hashes, timeline notes, and conclusions."
        ),
        requires_investigation=True,
    ),
    ReportTemplateInfo(
        report_type="simulation_comparison",
        title="Security Simulation Comparison Report",
        audience="Risk Engineering & Change Control",
        description=(
            "Counterfactual baseline vs simulated posture deltas, "
            "eliminated attack paths, and residual risk analysis."
        ),
        requires_simulation=True,
    ),
]


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


def _normalize_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _period_filters(
    column: Any,
    period_start: datetime | None,
    period_end: datetime | None,
) -> list[Any]:
    """Build inclusive UTC timestamp filter clauses [period_start, period_end] on created_at."""
    clauses: list[Any] = []
    start_utc = _normalize_utc(period_start)
    end_utc = _normalize_utc(period_end)
    if start_utc is not None:
        clauses.append(column >= start_utc)
    if end_utc is not None:
        clauses.append(column <= end_utc)
    return clauses


def build_report_payload(
    db: Session, *, report: GeneratedReport
) -> tuple[dict[str, Any], str, list[str]]:
    """Assemble verified, inferred, and simulated sections from persisted DB records."""
    ws = db.scalar(select(Workspace).where(Workspace.id == report.workspace_id))
    ws_name = ws.name if ws else str(report.workspace_id)
    now_iso = datetime.now(UTC).isoformat()

    methodology = (
        "All facts, counts, vulnerabilities, detections, graph relationships, and simulations are "
        "queried live from AegisGraph's workspace-isolated PostgreSQL tables. Verified facts "
        "reflect observed inventory, scanner, NVD/KEV/EPSS, and SHA-256 evidence records; "
        "inferred signals identify ML anomalies or modeled relationships; simulated outcomes "
        "represent counterfactual what-if projections on detached graph copies. When supplied, "
        "reporting period bounds [period_start, period_end] (inclusive, UTC-normalized) filter "
        "records by created_at across vulnerabilities, attack paths, detections, correlations, "
        "investigations, and simulations."
    )
    limitations = [
        "Enrichment reflects the latest synced NVD, CISA KEV, FIRST EPSS, and ATT&CK snapshots.",
        "Candidate paths model graph reachability and are not proof of active exploitation.",
        "ML/DL anomalies reflect statistical or synthetic baselines requiring analyst triage.",
        "What-if simulations do not modify production assets or guarantee risk elimination.",
    ]

    rtype = report.report_type
    asset_count = 0
    vulns: list[VulnerabilityFinding] = []
    paths: list[AttackPath] = []
    chokepoints: list[AttackPathChokepoint] = []
    remediations: list[AttackPathRemediation] = []
    detections: list[ThreatDetection] = []
    models: list[MLModelVersion] = []
    correlations: list[ThreatCorrelation] = []
    simulations: list[SimulationRun] = []
    investigations: list[Investigation] = []

    if rtype in ("workspace_posture", "vulnerability_remediation"):
        asset_count = int(
            db.scalar(
                select(func.count())
                .select_from(Asset)
                .where(
                    Asset.workspace_id == report.workspace_id,
                    Asset.is_archived.is_(False),
                )
            )
            or 0
        )
        vulns = list(
            db.scalars(
                select(VulnerabilityFinding)
                .where(
                    VulnerabilityFinding.workspace_id == report.workspace_id,
                    *_period_filters(
                        VulnerabilityFinding.created_at,
                        report.period_start,
                        report.period_end,
                    ),
                )
                .order_by(VulnerabilityFinding.priority_score.desc())
            ).all()
        )

    if rtype in ("workspace_posture", "attack_path_exposure"):
        paths = list(
            db.scalars(
                select(AttackPath)
                .where(
                    AttackPath.workspace_id == report.workspace_id,
                    *_period_filters(
                        AttackPath.created_at, report.period_start, report.period_end
                    ),
                )
                .order_by(AttackPath.overall_risk_score.desc())
            ).all()
        )
        remediations = list(
            db.scalars(
                select(AttackPathRemediation)
                .where(
                    AttackPathRemediation.workspace_id == report.workspace_id,
                    *_period_filters(
                        AttackPathRemediation.created_at,
                        report.period_start,
                        report.period_end,
                    ),
                )
                .order_by(AttackPathRemediation.priority_rank.asc())
                .limit(12)
            ).all()
        )

    if rtype == "attack_path_exposure":
        chokepoints = list(
            db.scalars(
                select(AttackPathChokepoint)
                .where(
                    AttackPathChokepoint.workspace_id == report.workspace_id,
                    *_period_filters(
                        AttackPathChokepoint.created_at,
                        report.period_start,
                        report.period_end,
                    ),
                )
                .order_by(AttackPathChokepoint.chokepoint_score.desc())
                .limit(10)
            ).all()
        )

    if rtype in ("workspace_posture", "threat_detection_analytics"):
        detections = list(
            db.scalars(
                select(ThreatDetection)
                .where(
                    ThreatDetection.workspace_id == report.workspace_id,
                    *_period_filters(
                        ThreatDetection.created_at,
                        report.period_start,
                        report.period_end,
                    ),
                )
                .order_by(ThreatDetection.aegis_risk_score.desc())
            ).all()
        )

    if rtype == "threat_detection_analytics":
        models = list(
            db.scalars(
                select(MLModelVersion).where(
                    MLModelVersion.workspace_id == report.workspace_id,
                    MLModelVersion.is_active.is_(True),
                )
            ).all()
        )

    if rtype == "threat_intel_correlation":
        correlations = list(
            db.scalars(
                select(ThreatCorrelation)
                .where(
                    ThreatCorrelation.workspace_id == report.workspace_id,
                    *_period_filters(
                        ThreatCorrelation.created_at,
                        report.period_start,
                        report.period_end,
                    ),
                )
                .order_by(ThreatCorrelation.confidence.desc())
            ).all()
        )

    if rtype == "workspace_posture" or (
        rtype == "simulation_comparison" and report.simulation_id is None
    ):
        sim_stmt = (
            select(SimulationRun)
            .where(
                SimulationRun.workspace_id == report.workspace_id,
                SimulationRun.status == "completed",
                *_period_filters(
                    SimulationRun.created_at, report.period_start, report.period_end
                ),
            )
            .order_by(SimulationRun.created_at.desc())
        )
        if rtype == "workspace_posture":
            sim_stmt = sim_stmt.limit(1)
        simulations = list(db.scalars(sim_stmt).all())

    if rtype == "workspace_posture" or (
        rtype == "investigation_report" and report.investigation_id is None
    ):
        investigations = list(
            db.scalars(
                select(Investigation)
                .where(
                    Investigation.workspace_id == report.workspace_id,
                    *_period_filters(
                        Investigation.created_at,
                        report.period_start,
                        report.period_end,
                    ),
                )
                .order_by(Investigation.updated_at.desc())
            ).all()
        )

    kev_count = sum(1 for v in vulns if v.is_kev)
    critical_vulns = [v for v in vulns if v.priority_level == "critical"]
    high_vulns = [v for v in vulns if v.priority_level == "high"]

    verified_facts: dict[str, Any] = {}
    inferred_signals: dict[str, Any] = {}
    simulated_results: dict[str, Any] = {}
    recommendations: list[str] = []
    provenance_sources = sorted(
        {
            "PostgreSQL Asset Inventory",
            *(str(v.primary_scanner) for v in vulns if v.primary_scanner),
            *(["CISA KEV"] if kev_count else []),
            *(["FIRST EPSS"] if any(v.epss_probability is not None for v in vulns) else []),
            *(["NetworkX Attack Graph"] if paths else []),
            *(["Scikit-learn / PyTorch Behavioral ML"] if detections else []),
        }
    )

    exec_summary = ""

    if rtype == "workspace_posture":
        exec_summary = (
            f"Workspace '{ws_name}' tracks {asset_count} active asset(s), {len(vulns)} "
            f"canonical vulnerability finding(s) ({kev_count} KEV), {len(paths)} attack path(s), "
            f"{len(detections)} ML detection(s), and {len(investigations)} investigation(s)."
        )
        verified_facts = {
            "summary_metrics": {
                "active_assets": asset_count,
                "vulnerabilities_total": len(vulns),
                "critical_vulnerabilities": len(critical_vulns),
                "high_vulnerabilities": len(high_vulns),
                "kev_vulnerabilities": kev_count,
                "open_investigations": sum(
                    1 for i in investigations if i.status in ("open", "in_progress")
                ),
            },
            "top_vulnerabilities": [
                {
                    "cve": v.primary_cve_id or "N/A",
                    "title": v.title,
                    "priority_level": v.priority_level,
                    "priority_score": v.priority_score,
                    "cvss_score": v.cvss_score,
                    "is_kev": bool(v.is_kev),
                    "triage_status": v.triage_status,
                }
                for v in vulns[:10]
            ],
        }
        inferred_signals = {
            "attack_paths_count": len(paths),
            "top_attack_paths": [
                {
                    "title": p.title,
                    "risk_level": p.risk_level,
                    "overall_risk_score": p.overall_risk_score,
                    "classification": p.path_classification,
                }
                for p in paths[:8]
            ],
            "ml_detections_count": len(detections),
            "top_detections": [
                {
                    "title": d.title,
                    "severity": d.severity,
                    "risk_score": d.aegis_risk_score,
                    "status": d.triage_status,
                }
                for d in detections[:6]
            ],
        }
        if simulations:
            latest_sim = simulations[0]
            simulated_results = {
                "latest_simulation": {
                    "name": latest_sim.name,
                    "scenario_type": latest_sim.scenario_type,
                    "delta_summary": latest_sim.delta_summary_json,
                }
            }
        recommendations = [r.title for r in remediations[:5]] or [
            "Prioritize remediation of CISA KEV CVEs on high-criticality or exposed assets.",
            "Triage open ML/DL detections and attach evidence into workspace investigations.",
        ]

    elif rtype == "vulnerability_remediation":
        exec_summary = (
            f"Evaluated {len(vulns)} canonical vulnerabilities across {asset_count} asset(s): "
            f"{len(critical_vulns)} critical, {len(high_vulns)} high, {kev_count} CISA KEV."
        )
        triage_breakdown: dict[str, int] = {}
        for v in vulns:
            triage_breakdown[v.triage_status] = triage_breakdown.get(v.triage_status, 0) + 1
        verified_facts = {
            "summary_metrics": {
                "total_vulnerabilities": len(vulns),
                "kev_count": kev_count,
                "triage_breakdown": triage_breakdown,
            },
            "vulnerability_rows": [
                {
                    "cve": v.primary_cve_id or "No CVE",
                    "title": v.title,
                    "package": v.package_name,
                    "version": v.package_version,
                    "cvss_score": v.cvss_score,
                    "epss_probability": v.epss_probability,
                    "is_kev": bool(v.is_kev),
                    "priority_level": v.priority_level,
                    "priority_score": v.priority_score,
                    "triage_status": v.triage_status,
                }
                for v in vulns[:25]
            ],
        }
        recommendations = [
            f"Patch {v.primary_cve_id or v.title[:50]} ({v.package_name or 'host'}) "
            f"[{v.priority_level.upper()}]."
            for v in vulns[:6]
        ]

    elif rtype == "attack_path_exposure":
        entries = list(
            db.scalars(
                select(EntryPointClassification).where(
                    EntryPointClassification.workspace_id == report.workspace_id,
                    EntryPointClassification.is_entry_point.is_(True),
                )
            ).all()
        )
        jewels = list(
            db.scalars(
                select(CrownJewelDesignation).where(
                    CrownJewelDesignation.workspace_id == report.workspace_id,
                    CrownJewelDesignation.is_crown_jewel.is_(True),
                )
            ).all()
        )
        exec_summary = (
            f"Modeled {len(paths)} candidate attack path(s) from {len(entries)} entry point(s) "
            f"to {len(jewels)} crown jewel(s), with {len(chokepoints)} chokepoint(s)."
        )
        verified_facts = {
            "entry_points": [
                {
                    "name": e.display_name,
                    "exposure_type": e.exposure_type,
                    "confidence": e.confidence,
                }
                for e in entries
            ],
            "crown_jewels": [
                {
                    "name": j.display_name,
                    "tier": j.sensitivity_tier,
                    "impact_note": j.business_impact_note,
                }
                for j in jewels
            ],
        }
        inferred_signals = {
            "candidate_paths": [
                {
                    "title": p.title,
                    "hop_count": p.hop_count,
                    "overall_risk_score": p.overall_risk_score,
                    "risk_level": p.risk_level,
                    "classification": p.path_classification,
                    "contains_inferred": p.contains_inferred_edges,
                }
                for p in paths[:20]
            ],
            "chokepoints": [
                {
                    "name": c.node_display_name,
                    "entity_type": c.entity_type,
                    "paths_through_count": c.paths_through_count,
                    "chokepoint_score": c.chokepoint_score,
                    "reason": c.reason,
                }
                for c in chokepoints
            ],
        }
        recommendations = [f"[{r.recommendation_category}] {r.title}" for r in remediations]

    elif rtype == "threat_detection_analytics":
        synthetic_ct = sum(1 for d in detections if d.is_synthetic_demo)
        exec_summary = (
            f"Recorded {len(detections)} behavioral/anomaly detection(s) backed by {len(models)} "
            f"active ML/DL model version(s)."
        )
        verified_facts = {
            "active_models": [
                {
                    "model_family": m.model_family,
                    "framework": m.framework,
                    "version": m.version_tag,
                    "scoring_kind": m.scoring_kind,
                    "metrics": m.metrics_json,
                }
                for m in models
            ],
        }
        inferred_signals = {
            "detections_summary": {"total": len(detections), "synthetic_tagged": synthetic_ct},
            "detections": [
                {
                    "title": d.title,
                    "severity": d.severity,
                    "risk_score": d.aegis_risk_score,
                    "anomaly_score": d.anomaly_score,
                    "status": d.triage_status,
                    "description": d.description,
                }
                for d in detections[:20]
            ],
        }
        recommendations = [
            "Investigate high/critical ML bursts alongside auth/network logs before closure.",
            "Periodically retrain ML/DL models as organic workspace telemetry accumulates.",
        ]

    elif rtype == "threat_intel_correlation":
        exec_summary = (
            f"Correlated {len(correlations)} cross-signal record(s) tying NVD, KEV, EPSS, and "
            "MITRE ATT&CK intelligence to internal assets, vulnerabilities, and attack paths."
        )
        verified_corrs = [
            c for c in correlations if c.evidence_classification == "verified_intelligence"
        ]
        inferred_corrs = [
            c for c in correlations if c.evidence_classification != "verified_intelligence"
        ]
        verified_facts = {
            "verified_correlations": [
                {
                    "title": c.title,
                    "correlation_type": c.correlation_type,
                    "severity": c.severity,
                    "confidence": c.confidence,
                    "cve_ids": c.cve_ids_json,
                    "mitre_technique_ids": c.mitre_technique_ids_json,
                }
                for c in verified_corrs[:20]
            ]
        }
        inferred_signals = {
            "inferred_and_contextual_correlations": [
                {
                    "title": c.title,
                    "correlation_type": c.correlation_type,
                    "classification": c.evidence_classification,
                    "confidence": c.confidence,
                    "mitre_technique_ids": c.mitre_technique_ids_json,
                }
                for c in inferred_corrs[:20]
            ]
        }
        recommendations = [
            "Validate inferred ATT&CK associations against host/SIEM telemetry before escalation."
        ]

    elif rtype == "investigation_report":
        inv = None
        if report.investigation_id:
            inv = db.scalar(
                select(Investigation).where(
                    Investigation.workspace_id == report.workspace_id,
                    Investigation.id == report.investigation_id,
                )
            )
        elif investigations:
            inv = investigations[0]
        if inv is None:
            exec_summary = "No matching investigation record found in workspace."
        else:
            links = list(
                db.scalars(
                    select(InvestigationLink).where(InvestigationLink.investigation_id == inv.id)
                ).all()
            )
            ev_rows = list(
                db.scalars(
                    select(EvidenceRecord).where(
                        EvidenceRecord.workspace_id == report.workspace_id,
                        EvidenceRecord.investigation_id == inv.id,
                    )
                ).all()
            )
            acts = list(
                db.scalars(
                    select(InvestigationActivity)
                    .where(InvestigationActivity.investigation_id == inv.id)
                    .order_by(InvestigationActivity.created_at.desc())
                    .limit(20)
                ).all()
            )
            exec_summary = (
                f"Investigation '{inv.title}' (Status: {inv.status}, Severity: "
                f"{inv.severity.upper()}, Priority: {inv.priority.upper()}) includes {len(links)} "
                f"linked record(s), {len(ev_rows)} evidence item(s), and {len(acts)} events."
            )
            verified_facts = {
                "investigation": {
                    "id": str(inv.id),
                    "title": inv.title,
                    "description": inv.description,
                    "status": inv.status,
                    "severity": inv.severity,
                    "priority": inv.priority,
                    "conclusion": inv.conclusion,
                    "remediation_decision": inv.remediation_decision,
                },
                "linked_records": [
                    {
                        "entity_type": lnk.entity_type,
                        "entity_id": lnk.entity_id,
                        "label": lnk.display_label,
                        "provenance": lnk.provenance_summary,
                    }
                    for lnk in links
                    if lnk.entity_type != "simulation"
                ],
                "evidence_artifacts": [
                    {
                        "title": e.title,
                        "type": e.evidence_type,
                        "sha256_hash": e.sha256_hash,
                        "integrity_status": e.integrity_status,
                        "collected_at": _iso(e.collected_at),
                    }
                    for e in ev_rows
                ],
                "timeline": [
                    {
                        "activity_type": a.activity_type,
                        "actor": a.actor_email,
                        "summary": a.summary,
                        "created_at": _iso(a.created_at),
                    }
                    for a in acts
                ],
            }
            sim_links = [lnk for lnk in links if lnk.entity_type == "simulation"]
            if sim_links:
                simulated_results = {
                    "linked_simulations": [
                        {"label": lnk.display_label, "provenance": lnk.provenance_summary}
                        for lnk in sim_links
                    ]
                }
            recommendations = (
                [inv.remediation_decision]
                if inv.remediation_decision
                else ["Complete evidence verification and remediation sign-off before closure."]
            )

    elif rtype == "simulation_comparison":
        sim = None
        if report.simulation_id:
            sim = db.scalar(
                select(SimulationRun).where(
                    SimulationRun.workspace_id == report.workspace_id,
                    SimulationRun.id == report.simulation_id,
                )
            )
        elif simulations:
            sim = simulations[0]
        if sim is None:
            exec_summary = "No completed simulation runs found in workspace."
        else:
            delta = sim.delta_summary_json or {}
            elim = delta.get("paths_eliminated_count", 0)
            base_ct = delta.get("baseline_path_count", 0)
            red_pct = delta.get("risk_reduction_pct", 0)
            exec_summary = (
                f"Simulation '{sim.name}' ({sim.scenario_type}) projects eliminating {elim} of "
                f"{base_ct} attack path(s) ({red_pct}% cumulative risk reduction)."
            )
            verified_facts = {
                "baseline_snapshot": {
                    "total_paths": (sim.baseline_snapshot_json or {}).get("total_paths", 0),
                    "max_risk_score": (sim.baseline_snapshot_json or {}).get("max_risk_score", 0),
                    "cumulative_risk_index": (sim.baseline_snapshot_json or {}).get(
                        "cumulative_risk_index", 0
                    ),
                }
            }
            simulated_results = {
                "simulation_name": sim.name,
                "scenario_type": sim.scenario_type,
                "proposed_changes": sim.proposed_changes_json,
                "delta_summary": delta,
                "assumptions": sim.assumptions_json,
                "limitations": sim.limitations_json,
            }
            targets = ", ".join(delta.get("affected_entities", ["target scope"]))
            recommendations = [
                f"Validate change-control feasibility for simulated action on: {targets}."
            ]

    payload: dict[str, Any] = {
        "metadata": {
            "report_id": str(report.id),
            "report_type": rtype,
            "title": report.title,
            "workspace_id": str(report.workspace_id),
            "workspace_name": ws_name,
            "generated_at": now_iso,
            "scope_summary": report.scope_summary,
            "reporting_period": {
                "start": _iso(report.period_start),
                "end": _iso(report.period_end),
            },
        },
        "executive_summary": exec_summary,
        "verified_facts": verified_facts,
        "inferred_signals": inferred_signals,
        "simulated_results": simulated_results,
        "recommendations": recommendations,
        "provenance_sources": provenance_sources,
        "methodology_and_limitations": {
            "methodology": methodology,
            "limitations": limitations,
        },
    }
    return payload, methodology, limitations
