"""Strictly development-only idempotent demo user and workspace data bootstrap."""

import hashlib
import logging
import secrets
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.modules.ai_analyst.correlator import execute_workspace_correlation
from app.modules.ai_analyst.models import (
    CorrelationSyncRun,
    KnowledgeEmbedding,
    ThreatCorrelation,
)
from app.modules.ai_analyst.retriever import reindex_workspace_knowledge
from app.modules.assets.models import Asset
from app.modules.attack_paths.models import (
    AttackPath,
    AttackPathAnalysisRun,
    CrownJewelDesignation,
)
from app.modules.attack_paths.service import execute_attack_path_analysis
from app.modules.audit.service import record_audit_event
from app.modules.auth.models import User
from app.modules.auth.rbac import WorkspaceRole
from app.modules.auth.security import hash_password
from app.modules.evidence.models import EvidenceCustodyEvent, EvidenceRecord
from app.modules.graph.models import GraphEdge, GraphNode
from app.modules.graph.sync import sync_workspace_graph
from app.modules.ingestion.models import (
    AssetPackage,
    IngestionArtifact,
    ScanJob,
    ScannerExecution,
    SecurityFinding,
)
from app.modules.investigations.models import (
    Investigation,
    InvestigationActivity,
    InvestigationLink,
)
from app.modules.ml_detection.models import (
    MLModelVersion,
    MLTrainingRun,
    SecurityEvent,
    ThreatDetection,
)
from app.modules.ml_detection.schemas import (
    RunDetectionRequest,
    SecurityEventIn,
    TelemetryIngestRequest,
)
from app.modules.ml_detection.service import (
    execute_threat_detection,
    execute_training_run,
    ingest_telemetry_events,
)
from app.modules.reports.models import GeneratedReport
from app.modules.reports.service import execute_report_generation
from app.modules.simulations.models import SimulationRun
from app.modules.simulations.service import execute_simulation_run
from app.modules.vuln_intel.dedup import upsert_canonical_from_security_finding
from app.modules.vuln_intel.models import VulnerabilityFinding
from app.modules.workspaces.models import Workspace, WorkspaceMembership

logger = logging.getLogger("aegisgraph.auth.demo_seed")

DEMO_WORKSPACE_SLUG = "aegisgraph-demo"


def is_dev_auto_login_active(settings: Settings) -> bool:
    """Return True only when both APP_ENV=development and DEV_AUTO_LOGIN_ENABLED=true."""
    return settings.app_env == "development" and settings.dev_auto_login_enabled is True


def seed_demo_environment(db: Session, *, settings: Settings) -> tuple[User, Workspace] | None:
    """Idempotently provision the dedicated demo user, owner workspace, and sample data.

    Runs strictly in development mode when DEMO_SEED_ENABLED or DEV_AUTO_LOGIN_ENABLED is true.
    Never logs or exposes demo passwords.
    """
    if settings.app_env != "development":
        return None
    if not (settings.demo_seed_enabled or settings.dev_auto_login_enabled):
        return None

    # Serialize concurrent multi-worker startups cleanly in PostgreSQL
    if db.bind and db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(7064109)"))

    demo_email = settings.demo_user_email.strip().lower()
    user = db.scalar(select(User).where(User.email == demo_email))
    if user is None:
        raw_pwd = settings.demo_user_password or f"DemoOnly!{secrets.token_urlsafe(16)}"
        user = User(
            email=demo_email,
            full_name=settings.demo_user_full_name,
            password_hash=hash_password(raw_pwd),
            is_active=True,
        )
        db.add(user)
        db.flush()

    workspace = db.scalar(select(Workspace).where(Workspace.slug == DEMO_WORKSPACE_SLUG))
    if workspace is None:
        workspace = Workspace(
            name=settings.demo_workspace_name,
            slug=DEMO_WORKSPACE_SLUG,
            description=(
                "[SEEDED DEMO WORKSPACE] Self-contained realistic dataset for local "
                "development; clearly separated from real scan observations."
            ),
            created_by=user.id,
        )
        db.add(workspace)
        db.flush()

    membership = db.scalar(
        select(WorkspaceMembership).where(
            WorkspaceMembership.workspace_id == workspace.id,
            WorkspaceMembership.user_id == user.id,
        )
    )
    if membership is None:
        db.add(
            WorkspaceMembership(
                workspace_id=workspace.id,
                user_id=user.id,
                role=WorkspaceRole.OWNER.value,
            )
        )
        db.flush()
    elif membership.role != WorkspaceRole.OWNER.value:
        membership.role = WorkspaceRole.OWNER.value
        db.flush()

    if user.default_workspace_id is None:
        user.default_workspace_id = workspace.id
        db.flush()

    # Check if seeded demo intelligence is already populated (strictly idempotent)
    existing_run = db.scalar(
        select(AttackPathAnalysisRun).where(
            AttackPathAnalysisRun.workspace_id == workspace.id,
            AttackPathAnalysisRun.status == "completed",
        )
    )
    existing_assets = list(
        db.scalars(
            select(Asset).where(
                Asset.workspace_id == workspace.id,
                Asset.is_archived.is_(False),
            )
        ).all()
    )
    if existing_run is not None and len(existing_assets) >= 4:
        db.commit()
        return user, workspace

    by_name = {a.name: a for a in existing_assets}
    asset_specs = [
        {
            "name": "demo-public-gateway",
            "asset_type": "application",
            "description": "[SEEDED DEMO] Internet-facing API gateway proxying auth traffic.",
            "hostname": "api-gw.demo.local",
            "ip_address": "198.51.100.12",
            "operating_system": "Debian 12",
            "environment": "production",
            "criticality": "high",
            "business_owner": "Platform Edge Team (Demo)",
            "tags": ["demo-seed", "internet-facing", "ingress"],
        },
        {
            "name": "demo-auth-service",
            "asset_type": "application",
            "description": "[SEEDED DEMO] Internal OAuth token service.",
            "hostname": "auth.demo.local",
            "ip_address": "10.42.10.18",
            "operating_system": "Alpine Linux 3.20",
            "environment": "production",
            "criticality": "high",
            "business_owner": "Identity Engineering (Demo)",
            "tags": ["demo-seed", "oauth", "internal"],
        },
        {
            "name": "demo-telemetry-worker",
            "asset_type": "server",
            "description": "[SEEDED DEMO] Internal batch processor without public exposure.",
            "hostname": "worker-01.demo.local",
            "ip_address": "10.42.20.30",
            "operating_system": "Ubuntu 24.04",
            "environment": "production",
            "criticality": "medium",
            "business_owner": "Data Infra (Demo)",
            "tags": ["demo-seed", "internal-worker"],
        },
        {
            "name": "demo-customer-ledger-db",
            "asset_type": "database",
            "description": "[SEEDED DEMO] Primary customer account and ledger database.",
            "hostname": "ledger-db.demo.local",
            "ip_address": "10.42.99.10",
            "operating_system": "PostgreSQL 16",
            "environment": "production",
            "criticality": "critical",
            "business_owner": "Core Ledger Team (Demo)",
            "tags": ["demo-seed", "crown-jewel", "pii", "postgres"],
        },
        {
            "name": "demo-staging-repo",
            "asset_type": "repository",
            "description": "[SEEDED DEMO] Application source repository for billing API.",
            "hostname": "github.com/demo-org/billing-api",
            "environment": "staging",
            "criticality": "low",
            "business_owner": "AppSec (Demo)",
            "tags": ["demo-seed", "repo"],
        },
    ]

    for spec in asset_specs:
        if spec["name"] not in by_name:
            asset = Asset(
                workspace_id=workspace.id,
                created_by=user.id,
                **spec,
            )
            db.add(asset)
            db.flush()
            by_name[spec["name"]] = asset

    gw = by_name["demo-public-gateway"]
    auth_svc = by_name["demo-auth-service"]
    ledger_db = by_name["demo-customer-ledger-db"]

    # Seed realistic ingestion artifact + scan job + packages + findings if not yet present
    existing_art = db.scalar(
        select(IngestionArtifact).where(
            IngestionArtifact.workspace_id == workspace.id,
            IngestionArtifact.original_filename == "demo-bom.cdx.json",
        )
    )
    if existing_art is None:
        now = datetime.now(UTC)
        art = IngestionArtifact(
            workspace_id=workspace.id,
            asset_id=gw.id,
            uploaded_by=user.id,
            source_type="sbom_upload",
            original_filename="demo-bom.cdx.json",
            content_type="application/json",
            size_bytes=2048,
            sha256=hashlib.sha256(b"aegisgraph-demo-bom-v1").hexdigest(),
            sbom_format="cyclonedx",
            validation_status="validated",
            metadata_json={"demo_seeded": True, "origin": "bootstrap_seed"},
        )
        db.add(art)
        db.flush()

        scan = ScanJob(
            workspace_id=workspace.id,
            asset_id=gw.id,
            artifact_id=art.id,
            created_by=user.id,
            scanners_requested=["trivy", "osv-scanner", "semgrep"],
            status="completed",
            total_findings=3,
            started_at=now,
            completed_at=now,
            duration_ms=420,
        )
        db.add(scan)
        db.flush()

        exe_trivy = ScannerExecution(
            scan_job_id=scan.id,
            workspace_id=workspace.id,
            scanner_name="trivy",
            scanner_version="0.77.0",
            status="succeeded",
            findings_count=2,
            duration_ms=260,
            started_at=now,
            completed_at=now,
        )
        exe_semgrep = ScannerExecution(
            scan_job_id=scan.id,
            workspace_id=workspace.id,
            scanner_name="semgrep",
            scanner_version="1.189.0",
            status="succeeded",
            findings_count=1,
            duration_ms=160,
            started_at=now,
            completed_at=now,
        )
        db.add_all([exe_trivy, exe_semgrep])
        db.flush()

        db.add_all(
            [
                AssetPackage(
                    workspace_id=workspace.id,
                    asset_id=gw.id,
                    scan_job_id=scan.id,
                    artifact_id=art.id,
                    name="log4j-core",
                    version="2.14.1",
                    ecosystem="maven",
                    purl="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                    license="Apache-2.0",
                    source_format="cyclonedx",
                ),
                AssetPackage(
                    workspace_id=workspace.id,
                    asset_id=auth_svc.id,
                    scan_job_id=scan.id,
                    artifact_id=art.id,
                    name="log4j-core",
                    version="2.14.1",
                    ecosystem="maven",
                    purl="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                    license="Apache-2.0",
                    source_format="cyclonedx",
                ),
                AssetPackage(
                    workspace_id=workspace.id,
                    asset_id=ledger_db.id,
                    scan_job_id=scan.id,
                    artifact_id=art.id,
                    name="openssl",
                    version="1.1.1k",
                    ecosystem="deb",
                    purl="pkg:deb/debian/openssl@1.1.1k",
                    license="OpenSSL",
                    source_format="cyclonedx",
                ),
            ]
        )

        sf_log4j = SecurityFinding(
            workspace_id=workspace.id,
            scan_job_id=scan.id,
            scanner_execution_id=exe_trivy.id,
            asset_id=gw.id,
            artifact_id=art.id,
            source_scanner="trivy",
            rule_id="CVE-2021-44228",
            title="[DEMO] Apache Log4j2 JNDI Remote Code Execution",
            description="Seeded demonstration vulnerability representing Log4Shell on the gateway.",
            severity="critical",
            package_name="log4j-core",
            package_version="2.14.1",
            fixed_version="2.17.1",
            cve_ids=["CVE-2021-44228"],
            cwe_ids=["CWE-917"],
            evidence_json={"demo_seeded": True, "artifact": "demo-bom.cdx.json"},
            remediation="Upgrade log4j-core to 2.17.1 or later.",
            raw_source_ref={"demo_seeded": True, "scanner": "trivy"},
            fingerprint="demo-seed-fp-cve-2021-44228-gw",
        )
        sf_openssl = SecurityFinding(
            workspace_id=workspace.id,
            scan_job_id=scan.id,
            scanner_execution_id=exe_trivy.id,
            asset_id=ledger_db.id,
            artifact_id=art.id,
            source_scanner="trivy",
            rule_id="CVE-2022-0778",
            title="[DEMO] OpenSSL Infinite Loop DoS in BN_mod_sqrt()",
            description="Seeded demonstration TLS library vulnerability on database exporter.",
            severity="high",
            package_name="openssl",
            package_version="1.1.1k",
            fixed_version="1.1.1n",
            cve_ids=["CVE-2022-0778"],
            cwe_ids=["CWE-835"],
            evidence_json={"demo_seeded": True, "artifact": "demo-bom.cdx.json"},
            remediation="Upgrade openssl package to 1.1.1n or patched OS release.",
            raw_source_ref={"demo_seeded": True, "scanner": "trivy"},
            fingerprint="demo-seed-fp-cve-2022-0778-db",
        )
        sf_code = SecurityFinding(
            workspace_id=workspace.id,
            scan_job_id=scan.id,
            scanner_execution_id=exe_semgrep.id,
            asset_id=auth_svc.id,
            artifact_id=art.id,
            source_scanner="semgrep",
            rule_id="python.jwt.insecure-token-check",
            title="[DEMO] Permissive service-token audience validation",
            description="Seeded SAST code observation on internal auth service.",
            severity="medium",
            file_path="src/auth/token_verifier.py",
            line_start=42,
            line_end=48,
            cwe_ids=["CWE-287"],
            evidence_json={"demo_seeded": True, "snippet": "verify_aud=False"},
            remediation="Enforce explicit audience claim checks on service tokens.",
            raw_source_ref={"demo_seeded": True, "scanner": "semgrep"},
            fingerprint="demo-seed-fp-semgrep-auth-svc",
        )
        db.add_all([sf_log4j, sf_openssl, sf_code])
        db.flush()

        v1, _ = upsert_canonical_from_security_finding(db, finding=sf_log4j)
        v1.is_kev = True
        v1.cvss_score = 10.0
        v1.cvss_severity = "CRITICAL"
        v1.epss_probability = 0.971
        v1.epss_percentile = 0.999
        v1.priority_score = 94.5
        v1.priority_level = "critical"
        v1.enrichment_status = "enriched"
        v1.mitre_technique_ids = ["T1190"]
        v1.enrichment_sources = {"demo_seeded": True}

        v2, _ = upsert_canonical_from_security_finding(db, finding=sf_openssl)
        v2.cvss_score = 7.5
        v2.cvss_severity = "HIGH"
        v2.epss_probability = 0.62
        v2.epss_percentile = 0.94
        v2.priority_score = 71.0
        v2.priority_level = "high"
        v2.enrichment_status = "enriched"
        v2.mitre_technique_ids = ["T1499"]
        v2.enrichment_sources = {"demo_seeded": True}

        v3, _ = upsert_canonical_from_security_finding(db, finding=sf_code)
        v3.priority_score = 48.0
        v3.priority_level = "medium"
        v3.enrichment_status = "partial"
        v3.mitre_technique_ids = ["T1550"]
        v3.enrichment_sources = {"demo_seeded": True}
        db.commit()

    # Sync Phase 5 graph & ensure realistic multi-hop service links + Crown Jewel + Attack Path run
    sync_workspace_graph(db, workspace_id=workspace.id, triggered_by=user.id)
    gw_node = db.scalar(
        select(GraphNode).where(
            GraphNode.workspace_id == workspace.id, GraphNode.node_key == f"asset:{gw.id}"
        )
    )
    auth_node = db.scalar(
        select(GraphNode).where(
            GraphNode.workspace_id == workspace.id, GraphNode.node_key == f"asset:{auth_svc.id}"
        )
    )
    db_node = db.scalar(
        select(GraphNode).where(
            GraphNode.workspace_id == workspace.id, GraphNode.node_key == f"asset:{ledger_db.id}"
        )
    )
    if gw_node and auth_node and db_node:
        for src_n, tgt_n, rel, ev_ref in (
            (gw_node, auth_node, "CONNECTS_TO", "demo-seed:ingress-proxy-01"),
            (auth_node, db_node, "ACCESSES", "demo-seed:service-acl-01"),
        ):
            existing_edge = db.scalar(
                select(GraphEdge).where(
                    GraphEdge.workspace_id == workspace.id,
                    GraphEdge.source_node_id == src_n.id,
                    GraphEdge.target_node_id == tgt_n.id,
                    GraphEdge.relationship_type == rel,
                )
            )
            if existing_edge is None:
                db.add(
                    GraphEdge(
                        workspace_id=workspace.id,
                        source_node_id=src_n.id,
                        target_node_id=tgt_n.id,
                        relationship_type=rel,
                        classification="observed",
                        confidence=0.95,
                        provenance_source="demo_seed_topology",
                        evidence_ref=ev_ref,
                        metadata_json={"demo_seeded": True},
                    )
                )
            else:
                existing_edge.is_active = True
        db.flush()

    existing_cj = db.scalar(
        select(CrownJewelDesignation).where(
            CrownJewelDesignation.workspace_id == workspace.id,
            CrownJewelDesignation.node_key == f"asset:{ledger_db.id}",
        )
    )
    if existing_cj is None and db_node is not None:
        db.add(
            CrownJewelDesignation(
                workspace_id=workspace.id,
                graph_node_id=db_node.id,
                asset_id=ledger_db.id,
                node_key=f"asset:{ledger_db.id}",
                display_name=ledger_db.name,
                designation_source="manual",
                is_crown_jewel=True,
                sensitivity_tier="tier_1",
                business_impact_note=(
                    "[SEEDED DEMO] Primary customer account and financial ledger database."
                ),
                evidence_json={"demo_seeded": True},
                designated_by=user.id,
            )
        )
        db.flush()

    run = AttackPathAnalysisRun(
        workspace_id=workspace.id,
        triggered_by=user.id,
        status="queued",
        max_hops=5,
        max_paths_per_pair=5,
        include_inferred=True,
    )
    db.add(run)
    db.flush()
    execute_attack_path_analysis(db, run=run, auto_detect_entry_points=True)

    # Seed explicitly labeled synthetic demo telemetry, train ML/DL baseline & score detections
    existing_ml_events = int(
        db.scalar(
            select(func.count(SecurityEvent.id)).where(SecurityEvent.workspace_id == workspace.id)
        )
        or 0
    )
    if existing_ml_events == 0:
        base_ts = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
        syn_events: list[SecurityEventIn] = []
        # 24 normal daytime baseline events distributed across 6 days (09:00-16:00 UTC)
        for idx in range(24):
            actor = ["svc-checkout", "alice.ops@demo.example", "bob.sre@demo.example"][idx % 3]
            asset_choice = [gw.id, auth_svc.id, ledger_db.id][idx % 3]
            day_offset = idx // 4
            hour_offset = idx % 4
            syn_events.append(
                SecurityEventIn(
                    event_source="auth" if idx % 2 == 0 else "api",
                    event_type="auth.login.succeeded" if idx % 2 == 0 else "api.token.verified",
                    actor_identifier=actor,
                    source_ip=f"10.10.2.{10 + (idx % 4)}",
                    target_resource=f"service/{['gateway', 'auth', 'ledger'][idx % 3]}",
                    asset_id=asset_choice,
                    action="auth.session.create" if idx % 2 == 0 else "api.read",
                    outcome="success",
                    severity_hint="info",
                    is_synthetic=True,
                    label=0,
                    event_timestamp=base_ts
                    + timedelta(days=day_offset, hours=hour_offset, minutes=(idx * 7) % 45),
                    raw_payload={"demo_seeded": True, "cohort": "baseline"},
                )
            )
        # 12 off-hours anomalous bursts distributed across Days 2, 3, 5, and 6 (02:00 UTC)
        burst_days = [1, 1, 1, 2, 2, 2, 4, 4, 4, 5, 5, 5]
        for idx in range(12):
            is_priv_burst = idx >= 7
            ev_type = "net.lateral_scan" if is_priv_burst else "auth.credential_stuffing"
            tgt_res = "db/ledger-prod" if is_priv_burst else "service/internal-auth"
            syn_events.append(
                SecurityEventIn(
                    event_source="network" if is_priv_burst else "auth",
                    event_type=ev_type,
                    actor_identifier="svc-untrusted-ext",
                    source_ip=f"198.51.100.{40 + (idx % 5)}",
                    target_resource=tgt_res,
                    asset_id=gw.id if idx < 4 else auth_svc.id,
                    action="auth.login.attempt" if not is_priv_burst else "net.port.probe",
                    outcome="failure" if idx % 5 != 4 else "denied",
                    severity_hint="critical" if is_priv_burst else "high",
                    is_synthetic=True,
                    label=1,
                    event_timestamp=datetime(2026, 12, 1, 2, 5, tzinfo=UTC)
                    + timedelta(days=burst_days[idx], minutes=(idx % 3) * 4),
                    raw_payload={"demo_seeded": True, "cohort": "synthetic_anomaly"},
                )
            )
        ingest_telemetry_events(
            db,
            workspace_id=workspace.id,
            actor_user_id=user.id,
            actor_email=user.email,
            payload=TelemetryIngestRequest(events=syn_events),
            provenance_source="demo_seed_synthetic",
        )

    active_ml_count = int(
        db.scalar(
            select(func.count(MLModelVersion.id)).where(
                MLModelVersion.workspace_id == workspace.id,
                MLModelVersion.is_active.is_(True),
            )
        )
        or 0
    )
    if active_ml_count == 0:
        ml_run = MLTrainingRun(
            workspace_id=workspace.id,
            triggered_by=user.id,
            model_family="all",
            status="queued",
        )
        db.add(ml_run)
        db.flush()
        execute_training_run(db, run=ml_run, contamination=0.22, epochs=25)
        execute_threat_detection(
            db,
            workspace_id=workspace.id,
            request=RunDetectionRequest(
                max_events=100,
                anomaly_threshold=0.52,
                probability_threshold=0.52,
                run_async=False,
            ),
        )
        sync_workspace_graph(db, workspace_id=workspace.id, triggered_by=user.id)
        if gw_node and auth_node and db_node:
            for src_n, tgt_n, rel in (
                (gw_node, auth_node, "CONNECTS_TO"),
                (auth_node, db_node, "ACCESSES"),
            ):
                topo_edge = db.scalar(
                    select(GraphEdge).where(
                        GraphEdge.workspace_id == workspace.id,
                        GraphEdge.source_node_id == src_n.id,
                        GraphEdge.target_node_id == tgt_n.id,
                        GraphEdge.relationship_type == rel,
                    )
                )
                if topo_edge is not None:
                    topo_edge.is_active = True
            db.flush()

    # Seed Phase 8 correlations and pgvector knowledge index idempotently
    existing_correls = int(
        db.scalar(
            select(func.count(ThreatCorrelation.id)).where(
                ThreatCorrelation.workspace_id == workspace.id
            )
        )
        or 0
    )
    if existing_correls == 0:
        correl_run = CorrelationSyncRun(
            workspace_id=workspace.id,
            triggered_by=user.id,
            status="queued",
            include_external_refresh=False,
        )
        db.add(correl_run)
        db.flush()
        execute_workspace_correlation(db, run=correl_run, include_external_refresh=False)

    existing_chunks = int(
        db.scalar(
            select(func.count(KnowledgeEmbedding.id)).where(
                KnowledgeEmbedding.workspace_id == workspace.id
            )
        )
        or 0
    )
    if existing_chunks == 0:
        reindex_workspace_knowledge(db, workspace_id=workspace.id)

    # Seed Phase 9 simulation, investigation, evidence, and workspace posture report idempotently
    seeded_sim = db.scalar(
        select(SimulationRun)
        .where(SimulationRun.workspace_id == workspace.id)
        .order_by(SimulationRun.created_at.desc())
    )
    if seeded_sim is None:
        seeded_sim = SimulationRun(
            workspace_id=workspace.id,
            created_by=user.id,
            name="Counterfactual: Isolate Lateral Pivot Asset (demo-auth-service)",
            description=(
                "Demo simulation evaluating attack-path elimination when isolating "
                "demo-auth-service along ingress-to-ledger routes."
            ),
            scenario_type="isolate_asset",
            proposed_changes_json={
                "isolate_asset_ids": [str(auth_svc.id)],
                "max_hops": 5,
                "include_inferred": True,
            },
            status="queued",
        )
        db.add(seeded_sim)
        db.flush()
        execute_simulation_run(db, run=seeded_sim)

    existing_invs = int(
        db.scalar(
            select(func.count(Investigation.id)).where(Investigation.workspace_id == workspace.id)
        )
        or 0
    )
    if existing_invs == 0:
        inv = Investigation(
            workspace_id=workspace.id,
            owner_user_id=user.id,
            assigned_to_user_id=user.id,
            title="INC-DEMO-01: Log4Shell Exposure & Synthetic Auth Anomaly Correlation",
            description=(
                "Seeded demonstration investigation unifying KEV vulnerability CVE-2021-44228, "
                "crown-jewel attack paths, synthetic ML anomalies, and remediation simulation."
            ),
            severity="critical",
            priority="p1",
            status="in_progress",
            remediation_decision="Upgrade log4j-core >= 2.17.1 and restrict lateral DB egress.",
        )
        db.add(inv)
        db.flush()

        db.add(
            InvestigationActivity(
                workspace_id=workspace.id,
                investigation_id=inv.id,
                actor_user_id=user.id,
                actor_email=user.email,
                activity_type="created",
                summary=(
                    "Seeded demonstration investigation opened from correlated KEV & ML signals."
                ),
                details_json={"demo_seeded": True},
            )
        )

        # Link vulnerability, top attack path, detection, simulation, and evidence
        vuln_row = db.scalar(
            select(VulnerabilityFinding).where(
                VulnerabilityFinding.workspace_id == workspace.id,
                VulnerabilityFinding.primary_cve_id == "CVE-2021-44228",
            )
        )
        if vuln_row:
            db.add(
                InvestigationLink(
                    workspace_id=workspace.id,
                    investigation_id=inv.id,
                    entity_type="vulnerability",
                    entity_id=str(vuln_row.id),
                    display_label=f"CVE-2021-44228: {vuln_row.title[:140]}",
                    provenance_summary="Canonical KEV vulnerability from Trivy/OSV seed scan.",
                    metadata_json={"route": f"/vulnerabilities/{vuln_row.id}", "demo_seeded": True},
                    added_by=user.id,
                )
            )
        top_path = db.scalar(
            select(AttackPath)
            .where(AttackPath.workspace_id == workspace.id)
            .order_by(AttackPath.overall_risk_score.desc())
        )
        if top_path:
            db.add(
                InvestigationLink(
                    workspace_id=workspace.id,
                    investigation_id=inv.id,
                    entity_type="attack_path",
                    entity_id=str(top_path.id),
                    display_label=top_path.title[:200],
                    provenance_summary=(
                        f"Attack path risk {top_path.overall_risk_score} "
                        f"({top_path.risk_level})."
                    ),
                    metadata_json={"route": f"/attack-paths/{top_path.id}", "demo_seeded": True},
                    added_by=user.id,
                )
            )
        top_det = db.scalar(
            select(ThreatDetection)
            .where(ThreatDetection.workspace_id == workspace.id)
            .order_by(ThreatDetection.aegis_risk_score.desc())
        )
        if top_det:
            db.add(
                InvestigationLink(
                    workspace_id=workspace.id,
                    investigation_id=inv.id,
                    entity_type="detection",
                    entity_id=str(top_det.id),
                    display_label=top_det.title[:200],
                    provenance_summary="Synthetic ML behavioral anomaly detection.",
                    metadata_json={"route": f"/ml-analytics/{top_det.id}", "demo_seeded": True},
                    added_by=user.id,
                )
            )
        db.add(
            InvestigationLink(
                workspace_id=workspace.id,
                investigation_id=inv.id,
                entity_type="simulation",
                entity_id=str(seeded_sim.id),
                display_label=seeded_sim.name[:200],
                provenance_summary="Simulated counterfactual CVE remediation comparison.",
                metadata_json={"route": "/simulations", "is_simulated": True, "demo_seeded": True},
                added_by=user.id,
            )
        )

        ev_digest = hashlib.sha256(
            f"demo-evidence:{workspace.id}:CVE-2021-44228".encode()
        ).hexdigest()
        ev = EvidenceRecord(
            workspace_id=workspace.id,
            investigation_id=inv.id,
            uploaded_by=user.id,
            uploaded_by_email=user.email,
            title="Demo Seed Reference: Edge Gateway SBOM & KEV Attestation",
            description=(
                "Reference evidence linking seeded KEV observation without duplicating records."
            ),
            evidence_type="entity_reference",
            classification="verified_observation",
            source_ref_type="asset",
            source_ref_id=str(gw.id),
            sha256_hash=ev_digest,
            integrity_status="verified",
            metadata_json={"demo_seeded": True, "cve": "CVE-2021-44228"},
        )
        db.add(ev)
        db.flush()
        db.add(
            EvidenceCustodyEvent(
                workspace_id=workspace.id,
                evidence_id=ev.id,
                actor_user_id=user.id,
                actor_email=user.email,
                action="collected",
                sha256_observed=ev_digest,
                notes="Seeded demonstration evidence item recorded during demo bootstrap.",
            )
        )

    existing_reports = int(
        db.scalar(
            select(func.count(GeneratedReport.id)).where(
                GeneratedReport.workspace_id == workspace.id
            )
        )
        or 0
    )
    if existing_reports == 0:
        rep = GeneratedReport(
            workspace_id=workspace.id,
            created_by=user.id,
            report_type="workspace_posture",
            title="Demo Workspace Executive Security Posture Report",
            report_format="pdf",
            scope_summary="Seeded demonstration workspace full scope",
            status="queued",
        )
        db.add(rep)
        db.flush()
        execute_report_generation(db, report=rep, settings=settings)

    record_audit_event(
        db,
        action="demo.environment.seeded",
        resource_type="workspace",
        resource_id=str(workspace.id),
        outcome="success",
        workspace_id=workspace.id,
        actor_user_id=user.id,
        actor_email=user.email,
        metadata={"demo_seeded": True, "slug": DEMO_WORKSPACE_SLUG},
        commit=True,
    )
    logger.info("Provisioned idempotent local demo workspace %s", DEMO_WORKSPACE_SLUG)
    return user, workspace
