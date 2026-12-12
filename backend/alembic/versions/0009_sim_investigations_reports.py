"""Add Phase 9 security simulations, investigations, evidence, and generated reports tables.

Revision ID: 0009_sim_investigations_reports
Revises: 0008_intel_correl_ai_analyst
Create Date: 2026-12-13
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0009_sim_investigations_reports"
down_revision: str | Sequence[str] | None = "0008_intel_correl_ai_analyst"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "simulation_runs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("investigation_id", sa.Uuid(), nullable=True),
        sa.Column("celery_task_id", sa.String(length=120), nullable=True),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("scenario_type", sa.String(length=48), nullable=False),
        sa.Column(
            "proposed_changes_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column(
            "baseline_snapshot_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "simulated_result_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "delta_summary_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "assumptions_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "limitations_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("duration_ms", sa.Float(), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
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
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="SET NULL"),
        sa.CheckConstraint(
            "scenario_type IN ('remediate_vulnerabilities', 'isolate_asset', "
            "'restrict_network_connection', 'remove_permission_edge', "
            "'apply_security_control', 'reduce_asset_exposure', 'composite')",
            name="ck_sim_runs_scenario_type",
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed')",
            name="ck_sim_runs_status",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_sim_runs_workspace_id", "simulation_runs", ["workspace_id"])
    op.create_index("ix_sim_runs_investigation_id", "simulation_runs", ["investigation_id"])
    op.create_index(
        "ix_sim_runs_ws_created", "simulation_runs", ["workspace_id", "created_at"]
    )

    op.create_table(
        "investigations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("owner_user_id", sa.Uuid(), nullable=True),
        sa.Column("assigned_to_user_id", sa.Uuid(), nullable=True),
        sa.Column("analyst_session_id", sa.Uuid(), nullable=True),
        sa.Column("title", sa.String(length=240), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("priority", sa.String(length=8), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("conclusion", sa.Text(), nullable=True),
        sa.Column("remediation_decision", sa.Text(), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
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
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["owner_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["assigned_to_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.CheckConstraint(
            "status IN ('open', 'in_progress', 'contained', 'resolved', 'closed')",
            name="ck_investigations_status",
        ),
        sa.CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_investigations_severity",
        ),
        sa.CheckConstraint(
            "priority IN ('p1', 'p2', 'p3', 'p4')",
            name="ck_investigations_priority",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_investigations_workspace_id", "investigations", ["workspace_id"])
    op.create_index("ix_investigations_ws_status", "investigations", ["workspace_id", "status"])

    op.create_table(
        "investigation_links",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("investigation_id", sa.Uuid(), nullable=False),
        sa.Column("entity_type", sa.String(length=32), nullable=False),
        sa.Column("entity_id", sa.String(length=64), nullable=False),
        sa.Column("display_label", sa.String(length=240), nullable=False),
        sa.Column("provenance_summary", sa.String(length=500), nullable=False),
        sa.Column(
            "metadata_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("added_by", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["investigation_id"], ["investigations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["added_by"], ["users.id"], ondelete="SET NULL"),
        sa.UniqueConstraint(
            "investigation_id",
            "entity_type",
            "entity_id",
            name="uq_inv_links_inv_type_entity",
        ),
        sa.CheckConstraint(
            "entity_type IN ('asset', 'detection', 'vulnerability', 'attack_path', "
            "'correlation', 'analyst_session', 'simulation', 'evidence')",
            name="ck_inv_links_entity_type",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_inv_links_ws_inv", "investigation_links", ["workspace_id", "investigation_id"])

    op.create_table(
        "investigation_activities",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("investigation_id", sa.Uuid(), nullable=False),
        sa.Column("actor_user_id", sa.Uuid(), nullable=True),
        sa.Column("actor_email", sa.String(length=255), nullable=True),
        sa.Column("activity_type", sa.String(length=40), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column(
            "details_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["investigation_id"], ["investigations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["actor_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_inv_activity_inv_created",
        "investigation_activities",
        ["investigation_id", "created_at"],
    )

    op.create_table(
        "evidence_records",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("investigation_id", sa.Uuid(), nullable=True),
        sa.Column("uploaded_by", sa.Uuid(), nullable=True),
        sa.Column("uploaded_by_email", sa.String(length=255), nullable=True),
        sa.Column("title", sa.String(length=240), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("evidence_type", sa.String(length=40), nullable=False),
        sa.Column("classification", sa.String(length=40), nullable=False),
        sa.Column("source_ref_type", sa.String(length=48), nullable=True),
        sa.Column("source_ref_id", sa.String(length=64), nullable=True),
        sa.Column("original_filename", sa.String(length=240), nullable=True),
        sa.Column("content_type", sa.String(length=120), nullable=True),
        sa.Column("size_bytes", sa.Integer(), nullable=True),
        sa.Column("sha256_hash", sa.String(length=64), nullable=True),
        sa.Column("storage_rel_path", sa.String(length=400), nullable=True),
        sa.Column("integrity_status", sa.String(length=24), nullable=False),
        sa.Column(
            "metadata_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "collected_at",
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
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["uploaded_by"], ["users.id"], ondelete="SET NULL"),
        sa.CheckConstraint(
            "evidence_type IN ('file_artifact', 'scanner_output', 'log_export', "
            "'config_snapshot', 'entity_reference', 'network_capture_meta', 'analyst_export')",
            name="ck_evidence_type",
        ),
        sa.CheckConstraint(
            "classification IN ('verified_observation', 'supporting_artifact', "
            "'external_intelligence', 'simulated_output')",
            name="ck_evidence_classification",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_evidence_ws_created", "evidence_records", ["workspace_id", "created_at"])
    op.create_index(
        "ix_evidence_ws_investigation", "evidence_records", ["workspace_id", "investigation_id"]
    )
    op.create_index("ix_evidence_sha256_hash", "evidence_records", ["sha256_hash"])

    op.create_table(
        "evidence_custody_events",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_id", sa.Uuid(), nullable=False),
        sa.Column("actor_user_id", sa.Uuid(), nullable=True),
        sa.Column("actor_email", sa.String(length=255), nullable=True),
        sa.Column("action", sa.String(length=40), nullable=False),
        sa.Column("sha256_observed", sa.String(length=64), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["evidence_id"], ["evidence_records.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["actor_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.CheckConstraint(
            "action IN ('collected', 'linked_to_investigation', 'integrity_verified', "
            "'integrity_mismatch', 'downloaded', 'exported', 'metadata_updated')",
            name="ck_custody_action",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_custody_ev_created", "evidence_custody_events", ["evidence_id", "created_at"]
    )

    op.create_table(
        "generated_reports",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("investigation_id", sa.Uuid(), nullable=True),
        sa.Column("simulation_id", sa.Uuid(), nullable=True),
        sa.Column("celery_task_id", sa.String(length=120), nullable=True),
        sa.Column("report_type", sa.String(length=48), nullable=False),
        sa.Column("title", sa.String(length=240), nullable=False),
        sa.Column("report_format", sa.String(length=16), nullable=False),
        sa.Column("scope_summary", sa.String(length=500), nullable=False),
        sa.Column("period_start", sa.DateTime(timezone=True), nullable=True),
        sa.Column("period_end", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column(
            "content_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("file_rel_path", sa.String(length=400), nullable=True),
        sa.Column("sha256_hash", sa.String(length=64), nullable=True),
        sa.Column("methodology_note", sa.Text(), nullable=False),
        sa.Column(
            "limitations_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("generated_at", sa.DateTime(timezone=True), nullable=True),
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
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="SET NULL"),
        sa.CheckConstraint(
            "report_type IN ('workspace_posture', 'vulnerability_remediation', "
            "'attack_path_exposure', 'threat_detection_analytics', "
            "'threat_intel_correlation', 'investigation_report', 'simulation_comparison')",
            name="ck_generated_reports_type",
        ),
        sa.CheckConstraint(
            "report_format IN ('json', 'pdf', 'markdown')",
            name="ck_generated_reports_format",
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed')",
            name="ck_generated_reports_status",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_generated_reports_ws_created", "generated_reports", ["workspace_id", "created_at"]
    )


def downgrade() -> None:
    op.drop_index("ix_generated_reports_ws_created", table_name="generated_reports")
    op.drop_table("generated_reports")

    op.drop_index("ix_custody_ev_created", table_name="evidence_custody_events")
    op.drop_table("evidence_custody_events")

    op.drop_index("ix_evidence_sha256_hash", table_name="evidence_records")
    op.drop_index("ix_evidence_ws_investigation", table_name="evidence_records")
    op.drop_index("ix_evidence_ws_created", table_name="evidence_records")
    op.drop_table("evidence_records")

    op.drop_index("ix_inv_activity_inv_created", table_name="investigation_activities")
    op.drop_table("investigation_activities")

    op.drop_index("ix_inv_links_ws_inv", table_name="investigation_links")
    op.drop_table("investigation_links")

    op.drop_index("ix_investigations_ws_status", table_name="investigations")
    op.drop_index("ix_investigations_workspace_id", table_name="investigations")
    op.drop_table("investigations")

    op.drop_index("ix_sim_runs_ws_created", table_name="simulation_runs")
    op.drop_index("ix_sim_runs_investigation_id", table_name="simulation_runs")
    op.drop_index("ix_sim_runs_workspace_id", table_name="simulation_runs")
    op.drop_table("simulation_runs")
