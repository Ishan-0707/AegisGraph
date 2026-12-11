"""Add threat intelligence catalogs, canonical findings, prioritization, and triage tables.

Revision ID: 0004_vuln_threat_intel
Revises: 0003_security_ingestion_scans
Create Date: 2026-12-12
"""

import hashlib
import json
import uuid
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004_vuln_threat_intel"
down_revision: str | Sequence[str] | None = "0003_security_ingestion_scans"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _backfill_existing_findings(conn: sa.Connection) -> None:
    """Deterministically group any existing Phase 3 security_findings during upgrade."""
    rows = conn.execute(
        sa.text(
            "SELECT id, workspace_id, scan_job_id, scanner_execution_id, asset_id, "
            "source_scanner, rule_id, title, description, severity, file_path, line_start, "
            "package_name, package_version, fixed_version, cve_ids, cwe_ids, evidence_json, "
            "remediation, raw_source_ref, detected_at "
            "FROM security_findings ORDER BY detected_at ASC"
        )
    ).mappings()

    seen_vulns: dict[tuple[str, str], str] = {}
    for row in rows:
        ws_id = str(row["workspace_id"])
        asset_key = str(row["asset_id"]) if row["asset_id"] else "unassigned"
        cves = sorted({str(c).upper() for c in (row["cve_ids"] or []) if str(c).strip()})
        primary_cve = cves[0] if cves else None
        pkg_name = (row["package_name"] or "").strip().lower()
        pkg_ver = (row["package_version"] or "").strip().lower()
        file_path = (row["file_path"] or "").strip().lower()
        rule_id = (row["rule_id"] or "").strip().lower()
        if pkg_name:
            key_str = "|".join(
                ["pkg", asset_key, pkg_name, pkg_ver, file_path, primary_cve or rule_id]
            )
        else:
            key_str = "|".join(
                [
                    "code",
                    asset_key,
                    str(row["source_scanner"]),
                    rule_id,
                    file_path,
                    str(row["line_start"] or 0),
                ]
            )
        fp = hashlib.sha256(key_str.encode("utf-8")).hexdigest()

        if (ws_id, fp) not in seen_vulns:
            vuln_id = str(uuid.uuid4())
            seen_vulns[(ws_id, fp)] = vuln_id
            sev_map = {"critical": 30.0, "high": 22.0, "medium": 13.0, "low": 6.0, "info": 2.0}
            base_pts = sev_map.get(str(row["severity"]), 13.0)
            score = round(base_pts + 3.0 + 2.0, 2)
            level = "medium" if score >= 25.0 else ("unrated" if row["severity"] == "info" else "low")
            enrichment_status = "pending" if (primary_cve or row["cwe_ids"]) else "not_applicable"
            explanation = {
                "formula_version": "v1",
                "missing_signals": ["cvss_unavailable_using_scanner_severity", "epss_unavailable"],
                "signals": {
                    "base_severity": base_pts,
                    "epss": 0.0,
                    "kev": 0.0,
                    "asset_context": 3.0,
                    "evidence_remediation": 2.0,
                },
            }
            conn.execute(
                sa.text(
                    "INSERT INTO vulnerability_findings ("
                    "id, workspace_id, asset_id, fingerprint, title, description, "
                    "primary_scanner, rule_id, scanner_severity, file_path, line_start, "
                    "package_name, package_version, fixed_version, cve_ids, primary_cve_id, "
                    "cwe_ids, remediation, enrichment_status, is_kev, mitre_technique_ids, "
                    "enrichment_sources, priority_score, priority_level, priority_explanation, "
                    "triage_status, observation_count, first_seen_at, last_seen_at"
                    ") VALUES ("
                    ":id, :workspace_id, :asset_id, :fingerprint, :title, :description, "
                    ":primary_scanner, :rule_id, :scanner_severity, :file_path, :line_start, "
                    ":package_name, :package_version, :fixed_version, CAST(:cve_ids AS jsonb), "
                    ":primary_cve_id, CAST(:cwe_ids AS jsonb), :remediation, :enrichment_status, "
                    "false, CAST('[]' AS jsonb), CAST('{}' AS jsonb), :priority_score, "
                    ":priority_level, CAST(:priority_explanation AS jsonb), 'new', 1, "
                    ":detected_at, :detected_at"
                    ")"
                ),
                {
                    "id": vuln_id,
                    "workspace_id": row["workspace_id"],
                    "asset_id": row["asset_id"],
                    "fingerprint": fp,
                    "title": row["title"],
                    "description": row["description"],
                    "primary_scanner": row["source_scanner"],
                    "rule_id": row["rule_id"],
                    "scanner_severity": row["severity"],
                    "file_path": row["file_path"],
                    "line_start": row["line_start"],
                    "package_name": row["package_name"],
                    "package_version": row["package_version"],
                    "fixed_version": row["fixed_version"],
                    "cve_ids": json.dumps(cves),
                    "primary_cve_id": primary_cve,
                    "cwe_ids": json.dumps(row["cwe_ids"] or []),
                    "remediation": row["remediation"],
                    "enrichment_status": enrichment_status,
                    "priority_score": score,
                    "priority_level": level,
                    "priority_explanation": json.dumps(explanation),
                    "detected_at": row["detected_at"],
                },
            )
        else:
            vuln_id = seen_vulns[(ws_id, fp)]
            conn.execute(
                sa.text(
                    "UPDATE vulnerability_findings "
                    "SET observation_count = observation_count + 1, "
                    "last_seen_at = GREATEST(last_seen_at, :detected_at) "
                    "WHERE id = :vuln_id"
                ),
                {"vuln_id": vuln_id, "detected_at": row["detected_at"]},
            )

        conn.execute(
            sa.text(
                "INSERT INTO vulnerability_observations ("
                "id, workspace_id, vulnerability_id, security_finding_id, scan_job_id, "
                "scanner_execution_id, source_scanner, rule_id, raw_severity, "
                "evidence_json, raw_source_ref, observed_at"
                ") VALUES ("
                ":id, :workspace_id, :vulnerability_id, :security_finding_id, :scan_job_id, "
                ":scanner_execution_id, :source_scanner, :rule_id, :raw_severity, "
                "CAST(:evidence_json AS jsonb), CAST(:raw_source_ref AS jsonb), :observed_at"
                ")"
            ),
            {
                "id": str(uuid.uuid4()),
                "workspace_id": row["workspace_id"],
                "vulnerability_id": vuln_id,
                "security_finding_id": row["id"],
                "scan_job_id": row["scan_job_id"],
                "scanner_execution_id": row["scanner_execution_id"],
                "source_scanner": row["source_scanner"],
                "rule_id": row["rule_id"],
                "raw_severity": row["severity"],
                "evidence_json": json.dumps(row["evidence_json"] or {}),
                "raw_source_ref": json.dumps(row["raw_source_ref"] or {}),
                "observed_at": row["detected_at"],
            },
        )


def upgrade() -> None:
    op.create_table(
        "cve_catalog",
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_modified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cvss_v3_score", sa.Float(), nullable=True),
        sa.Column("cvss_v3_severity", sa.String(length=16), nullable=True),
        sa.Column("cvss_v3_vector", sa.String(length=128), nullable=True),
        sa.Column("cvss_source", sa.String(length=64), nullable=True),
        sa.Column("weakness_cwe_ids", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("affected_cpes", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("reference_urls", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("raw_payload", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("source_status", sa.String(length=24), nullable=False, server_default="available"),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column(
            "fetched_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "source_status IN ('available', 'not_found', 'error')",
            name="ck_cve_catalog_source_status",
        ),
        sa.PrimaryKeyConstraint("cve_id"),
    )
    op.create_index("ix_cve_catalog_fetched_at", "cve_catalog", ["fetched_at"], unique=False)

    op.create_table(
        "kev_entries",
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("vendor_project", sa.String(length=160), nullable=True),
        sa.Column("product", sa.String(length=160), nullable=True),
        sa.Column("vulnerability_name", sa.String(length=300), nullable=False),
        sa.Column("date_added", sa.Date(), nullable=True),
        sa.Column("short_description", sa.Text(), nullable=True),
        sa.Column("required_action", sa.Text(), nullable=True),
        sa.Column("due_date", sa.Date(), nullable=True),
        sa.Column("known_ransomware_campaign_use", sa.String(length=32), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("reference_urls", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("catalog_version", sa.String(length=64), nullable=True),
        sa.Column(
            "fetched_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("cve_id"),
    )
    op.create_index("ix_kev_entries_date_added", "kev_entries", ["date_added"], unique=False)
    op.create_index("ix_kev_entries_fetched_at", "kev_entries", ["fetched_at"], unique=False)

    op.create_table(
        "epss_scores",
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("epss_probability", sa.Float(), nullable=False),
        sa.Column("epss_percentile", sa.Float(), nullable=False),
        sa.Column("score_date", sa.Date(), nullable=True),
        sa.Column("model_version", sa.String(length=64), nullable=True),
        sa.Column(
            "fetched_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("cve_id"),
    )
    op.create_index("ix_epss_scores_fetched_at", "epss_scores", ["fetched_at"], unique=False)

    op.create_table(
        "epss_observations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("epss_probability", sa.Float(), nullable=False),
        sa.Column("epss_percentile", sa.Float(), nullable=False),
        sa.Column("score_date", sa.Date(), nullable=True),
        sa.Column(
            "recorded_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("cve_id", "score_date", name="uq_epss_obs_cve_date"),
    )
    op.create_index("ix_epss_obs_cve", "epss_observations", ["cve_id"], unique=False)

    op.create_table(
        "mitre_techniques",
        sa.Column("technique_id", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("tactic_names", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("reference_urls", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("platforms", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("is_subtechnique", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("source", sa.String(length=32), nullable=False, server_default="curated_baseline"),
        sa.Column(
            "fetched_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "source IN ('mitre_stix', 'curated_baseline')",
            name="ck_mitre_techniques_source",
        ),
        sa.PrimaryKeyConstraint("technique_id"),
    )

    op.create_table(
        "intel_sync_runs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=True),
        sa.Column("triggered_by", sa.Uuid(), nullable=True),
        sa.Column("provider", sa.String(length=24), nullable=False, server_default="all"),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="queued"),
        sa.Column("requested_cve_ids", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("records_updated", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("provider_statuses", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "provider IN ('all', 'nvd', 'kev', 'epss', 'attack')",
            name="ck_intel_sync_runs_provider",
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'partial', 'failed')",
            name="ck_intel_sync_runs_status",
        ),
        sa.ForeignKeyConstraint(["triggered_by"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_intel_sync_runs_ws_created", "intel_sync_runs", ["workspace_id", "created_at"])

    op.create_table(
        "vulnerability_findings",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=True),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("primary_scanner", sa.String(length=32), nullable=False),
        sa.Column("rule_id", sa.String(length=255), nullable=True),
        sa.Column("scanner_severity", sa.String(length=16), nullable=False),
        sa.Column("file_path", sa.String(length=500), nullable=True),
        sa.Column("line_start", sa.Integer(), nullable=True),
        sa.Column("package_name", sa.String(length=255), nullable=True),
        sa.Column("package_version", sa.String(length=120), nullable=True),
        sa.Column("fixed_version", sa.String(length=120), nullable=True),
        sa.Column("cve_ids", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("primary_cve_id", sa.String(length=32), nullable=True),
        sa.Column("cwe_ids", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=True),
        sa.Column("enrichment_status", sa.String(length=24), nullable=False, server_default="pending"),
        sa.Column("cvss_score", sa.Float(), nullable=True),
        sa.Column("cvss_severity", sa.String(length=16), nullable=True),
        sa.Column("cvss_vector", sa.String(length=128), nullable=True),
        sa.Column("epss_probability", sa.Float(), nullable=True),
        sa.Column("epss_percentile", sa.Float(), nullable=True),
        sa.Column("epss_score_date", sa.Date(), nullable=True),
        sa.Column("is_kev", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("kev_date_added", sa.Date(), nullable=True),
        sa.Column("kev_due_date", sa.Date(), nullable=True),
        sa.Column("mitre_technique_ids", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("enrichment_sources", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("last_enriched_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("priority_score", sa.Float(), nullable=False, server_default="0"),
        sa.Column("priority_level", sa.String(length=16), nullable=False, server_default="medium"),
        sa.Column("priority_explanation", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("triage_status", sa.String(length=24), nullable=False, server_default="new"),
        sa.Column("assigned_to_user_id", sa.Uuid(), nullable=True),
        sa.Column("remediation_notes", sa.Text(), nullable=True),
        sa.Column("accepted_risk_justification", sa.Text(), nullable=True),
        sa.Column("accepted_risk_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("triaged_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("triaged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("observation_count", sa.Integer(), nullable=False, server_default="1"),
        sa.Column(
            "first_seen_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "last_seen_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "scanner_severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_vuln_findings_scanner_severity",
        ),
        sa.CheckConstraint(
            "priority_level IN ('critical', 'high', 'medium', 'low', 'unrated')",
            name="ck_vuln_findings_priority_level",
        ),
        sa.CheckConstraint(
            "triage_status IN ('new', 'acknowledged', 'in_progress', 'resolved', "
            "'accepted_risk', 'false_positive')",
            name="ck_vuln_findings_triage_status",
        ),
        sa.CheckConstraint(
            "enrichment_status IN ('pending', 'enriched', 'partial', "
            "'not_applicable', 'unavailable')",
            name="ck_vuln_findings_enrichment_status",
        ),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["assigned_to_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["triaged_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("workspace_id", "fingerprint", name="uq_vuln_findings_ws_fingerprint"),
    )
    op.create_index("ix_vuln_findings_ws_priority", "vulnerability_findings", ["workspace_id", "priority_score"])
    op.create_index("ix_vuln_findings_ws_level", "vulnerability_findings", ["workspace_id", "priority_level"])
    op.create_index("ix_vuln_findings_ws_triage", "vulnerability_findings", ["workspace_id", "triage_status"])
    op.create_index("ix_vuln_findings_ws_kev", "vulnerability_findings", ["workspace_id", "is_kev"])
    op.create_index("ix_vuln_findings_ws_cve", "vulnerability_findings", ["workspace_id", "primary_cve_id"])
    op.create_index("ix_vuln_findings_asset", "vulnerability_findings", ["asset_id"])
    op.create_index("ix_vuln_findings_assignee", "vulnerability_findings", ["assigned_to_user_id"])

    op.create_table(
        "vulnerability_observations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("vulnerability_id", sa.Uuid(), nullable=False),
        sa.Column("security_finding_id", sa.Uuid(), nullable=False),
        sa.Column("scan_job_id", sa.Uuid(), nullable=False),
        sa.Column("scanner_execution_id", sa.Uuid(), nullable=False),
        sa.Column("source_scanner", sa.String(length=32), nullable=False),
        sa.Column("rule_id", sa.String(length=255), nullable=True),
        sa.Column("raw_severity", sa.String(length=16), nullable=False),
        sa.Column("evidence_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("raw_source_ref", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "observed_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["scan_job_id"], ["scan_jobs.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["scanner_execution_id"], ["scanner_executions.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["security_finding_id"], ["security_findings.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"], ["vulnerability_findings.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("security_finding_id", name="uq_vuln_obs_sec_finding"),
    )
    op.create_index("ix_vuln_obs_vuln_id", "vulnerability_observations", ["vulnerability_id"])
    op.create_index(
        "ix_vuln_obs_ws_scan", "vulnerability_observations", ["workspace_id", "scan_job_id"]
    )

    op.create_table(
        "vulnerability_attack_techniques",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("vulnerability_id", sa.Uuid(), nullable=False),
        sa.Column("technique_id", sa.String(length=32), nullable=False),
        sa.Column("mapping_source", sa.String(length=48), nullable=False),
        sa.Column("confidence_basis", sa.String(length=64), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["technique_id"], ["mitre_techniques.technique_id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"], ["vulnerability_findings.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("vulnerability_id", "technique_id", name="uq_vuln_attack_tech_link"),
    )
    op.create_index(
        "ix_vuln_attack_ws_vuln",
        "vulnerability_attack_techniques",
        ["workspace_id", "vulnerability_id"],
    )

    op.create_table(
        "vulnerability_triage_events",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("vulnerability_id", sa.Uuid(), nullable=False),
        sa.Column("actor_user_id", sa.Uuid(), nullable=True),
        sa.Column("event_type", sa.String(length=32), nullable=False),
        sa.Column("from_status", sa.String(length=24), nullable=True),
        sa.Column("to_status", sa.String(length=24), nullable=True),
        sa.Column("assigned_to_user_id", sa.Uuid(), nullable=True),
        sa.Column("comment", sa.Text(), nullable=True),
        sa.Column("metadata_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "event_type IN ('status_change', 'assignment', 'note', "
            "'remediation_update', 'risk_acceptance')",
            name="ck_vuln_triage_events_type",
        ),
        sa.ForeignKeyConstraint(["actor_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["assigned_to_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"], ["vulnerability_findings.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_vuln_triage_events_vuln_created",
        "vulnerability_triage_events",
        ["vulnerability_id", "created_at"],
    )

    _backfill_existing_findings(op.get_bind())


def downgrade() -> None:
    op.drop_index("ix_vuln_triage_events_vuln_created", table_name="vulnerability_triage_events")
    op.drop_table("vulnerability_triage_events")

    op.drop_index("ix_vuln_attack_ws_vuln", table_name="vulnerability_attack_techniques")
    op.drop_table("vulnerability_attack_techniques")

    op.drop_index("ix_vuln_obs_ws_scan", table_name="vulnerability_observations")
    op.drop_index("ix_vuln_obs_vuln_id", table_name="vulnerability_observations")
    op.drop_table("vulnerability_observations")

    op.drop_index("ix_vuln_findings_assignee", table_name="vulnerability_findings")
    op.drop_index("ix_vuln_findings_asset", table_name="vulnerability_findings")
    op.drop_index("ix_vuln_findings_ws_cve", table_name="vulnerability_findings")
    op.drop_index("ix_vuln_findings_ws_kev", table_name="vulnerability_findings")
    op.drop_index("ix_vuln_findings_ws_triage", table_name="vulnerability_findings")
    op.drop_index("ix_vuln_findings_ws_level", table_name="vulnerability_findings")
    op.drop_index("ix_vuln_findings_ws_priority", table_name="vulnerability_findings")
    op.drop_table("vulnerability_findings")

    op.drop_index("ix_intel_sync_runs_ws_created", table_name="intel_sync_runs")
    op.drop_table("intel_sync_runs")

    op.drop_table("mitre_techniques")

    op.drop_index("ix_epss_obs_cve", table_name="epss_observations")
    op.drop_table("epss_observations")

    op.drop_index("ix_epss_scores_fetched_at", table_name="epss_scores")
    op.drop_table("epss_scores")

    op.drop_index("ix_kev_entries_fetched_at", table_name="kev_entries")
    op.drop_index("ix_kev_entries_date_added", table_name="kev_entries")
    op.drop_table("kev_entries")

    op.drop_index("ix_cve_catalog_fetched_at", table_name="cve_catalog")
    op.drop_table("cve_catalog")
