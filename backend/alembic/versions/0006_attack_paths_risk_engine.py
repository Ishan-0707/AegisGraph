"""Add Phase 6A attack-path analysis, entry points, crown jewels, chokepoints, and remediations.

Revision ID: 0006_attack_paths_risk_engine
Revises: 0005_graph_infrastructure
Create Date: 2026-12-12
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006_attack_paths_risk_engine"
down_revision: str | Sequence[str] | None = "0005_graph_infrastructure"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "entry_point_classifications",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("graph_node_id", sa.Uuid(), nullable=True),
        sa.Column("asset_id", sa.Uuid(), nullable=True),
        sa.Column("node_key", sa.String(length=255), nullable=False),
        sa.Column("display_name", sa.String(length=300), nullable=False),
        sa.Column(
            "classification_source",
            sa.String(length=24),
            nullable=False,
            server_default="auto_rule",
        ),
        sa.Column(
            "is_entry_point",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "exposure_type",
            sa.String(length=32),
            nullable=False,
            server_default="vulnerable_app",
        ),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("evidence_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False, server_default=sa.text("0.75")),
        sa.Column("classified_by", sa.Uuid(), nullable=True),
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
            "exposure_type IN ('internet_facing', 'exposed_service', 'vulnerable_app', "
            "'kev_vulnerability', 'high_priority_vuln', 'network_edge', 'manual')",
            name="ck_entry_points_exposure_type",
        ),
        sa.CheckConstraint(
            "classification_source IN ('auto_rule', 'manual')",
            name="ck_entry_points_source",
        ),
        sa.CheckConstraint(
            "confidence >= 0.0 AND confidence <= 1.0",
            name="ck_entry_points_confidence",
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["graph_node_id"], ["graph_nodes.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["classified_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("workspace_id", "node_key", name="uq_entry_points_ws_node_key"),
    )
    op.create_index(
        "ix_entry_points_workspace_id",
        "entry_point_classifications",
        ["workspace_id"],
    )
    op.create_index(
        "ix_entry_points_ws_active",
        "entry_point_classifications",
        ["workspace_id", "is_entry_point"],
    )

    op.create_table(
        "crown_jewel_designations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("graph_node_id", sa.Uuid(), nullable=True),
        sa.Column("asset_id", sa.Uuid(), nullable=True),
        sa.Column("node_key", sa.String(length=255), nullable=False),
        sa.Column("display_name", sa.String(length=300), nullable=False),
        sa.Column(
            "designation_source",
            sa.String(length=24),
            nullable=False,
            server_default="manual",
        ),
        sa.Column(
            "is_crown_jewel",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "sensitivity_tier",
            sa.String(length=16),
            nullable=False,
            server_default="tier_1",
        ),
        sa.Column("business_impact_note", sa.Text(), nullable=False),
        sa.Column("evidence_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("designated_by", sa.Uuid(), nullable=True),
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
            "sensitivity_tier IN ('tier_1', 'tier_2', 'tier_3')",
            name="ck_crown_jewels_sensitivity_tier",
        ),
        sa.CheckConstraint(
            "designation_source IN ('auto_rule', 'manual')",
            name="ck_crown_jewels_source",
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["graph_node_id"], ["graph_nodes.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["designated_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("workspace_id", "node_key", name="uq_crown_jewels_ws_node_key"),
    )
    op.create_index(
        "ix_crown_jewels_workspace_id",
        "crown_jewel_designations",
        ["workspace_id"],
    )
    op.create_index(
        "ix_crown_jewels_ws_active",
        "crown_jewel_designations",
        ["workspace_id", "is_crown_jewel"],
    )

    op.create_table(
        "attack_path_analysis_runs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("triggered_by", sa.Uuid(), nullable=True),
        sa.Column("celery_task_id", sa.String(length=128), nullable=True),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="queued"),
        sa.Column(
            "methodology_version",
            sa.String(length=32),
            nullable=False,
            server_default="ap-risk-v1.0",
        ),
        sa.Column("max_hops", sa.Integer(), nullable=False, server_default=sa.text("5")),
        sa.Column(
            "max_paths_per_pair",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("5"),
        ),
        sa.Column(
            "include_inferred",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "entry_point_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "crown_jewel_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "candidate_path_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "critical_path_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "high_path_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "chokepoint_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("summary_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed')",
            name="ck_attack_path_runs_status",
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["triggered_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_attack_path_runs_workspace_id",
        "attack_path_analysis_runs",
        ["workspace_id"],
    )
    op.create_index(
        "ix_attack_path_runs_ws_created",
        "attack_path_analysis_runs",
        ["workspace_id", "created_at"],
    )

    op.create_table(
        "attack_paths",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("analysis_run_id", sa.Uuid(), nullable=False),
        sa.Column("path_signature", sa.String(length=128), nullable=False),
        sa.Column("title", sa.String(length=320), nullable=False),
        sa.Column("entry_node_id", sa.Uuid(), nullable=False),
        sa.Column("target_node_id", sa.Uuid(), nullable=False),
        sa.Column("entry_display_name", sa.String(length=300), nullable=False),
        sa.Column("target_display_name", sa.String(length=300), nullable=False),
        sa.Column("hop_count", sa.Integer(), nullable=False),
        sa.Column("overall_risk_score", sa.Float(), nullable=False),
        sa.Column("risk_level", sa.String(length=16), nullable=False),
        sa.Column("confidence_score", sa.Float(), nullable=False),
        sa.Column("evidence_coverage_pct", sa.Float(), nullable=False),
        sa.Column("path_classification", sa.String(length=32), nullable=False),
        sa.Column(
            "contains_inferred_edges",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "has_missing_evidence",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "methodology_version",
            sa.String(length=32),
            nullable=False,
            server_default="ap-risk-v1.0",
        ),
        sa.Column("score_breakdown_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("explanation_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "missing_information_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "evidence_summary_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "remediation_summary_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "risk_level IN ('critical', 'high', 'medium', 'low')",
            name="ck_attack_paths_risk_level",
        ),
        sa.CheckConstraint(
            "path_classification IN ('evidence_supported', 'inferred_assisted', "
            "'incomplete_evidence')",
            name="ck_attack_paths_classification",
        ),
        sa.CheckConstraint(
            "overall_risk_score >= 0.0 AND overall_risk_score <= 100.0",
            name="ck_attack_paths_score_range",
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["analysis_run_id"],
            ["attack_path_analysis_runs.id"],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(["entry_node_id"], ["graph_nodes.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["target_node_id"], ["graph_nodes.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("analysis_run_id", "path_signature", name="uq_attack_paths_run_signature"),
    )
    op.create_index("ix_attack_paths_workspace_id", "attack_paths", ["workspace_id"])
    op.create_index(
        "ix_attack_paths_ws_run_score",
        "attack_paths",
        ["workspace_id", "analysis_run_id", "overall_risk_score"],
    )
    op.create_index("ix_attack_paths_ws_risk", "attack_paths", ["workspace_id", "risk_level"])

    op.create_table(
        "attack_path_steps",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("attack_path_id", sa.Uuid(), nullable=False),
        sa.Column("step_order", sa.Integer(), nullable=False),
        sa.Column("source_node_id", sa.Uuid(), nullable=False),
        sa.Column("target_node_id", sa.Uuid(), nullable=False),
        sa.Column("source_display_name", sa.String(length=300), nullable=False),
        sa.Column("source_entity_type", sa.String(length=32), nullable=False),
        sa.Column("target_display_name", sa.String(length=300), nullable=False),
        sa.Column("target_entity_type", sa.String(length=32), nullable=False),
        sa.Column("graph_edge_id", sa.Uuid(), nullable=True),
        sa.Column("relationship_type", sa.String(length=48), nullable=False),
        sa.Column("transition_type", sa.String(length=48), nullable=False),
        sa.Column("observed_status", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("step_weight", sa.Float(), nullable=False),
        sa.Column("vulnerability_id", sa.Uuid(), nullable=True),
        sa.Column("cve_id", sa.String(length=32), nullable=True),
        sa.Column("mitre_technique_ids", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("evidence_refs_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("preconditions_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("limitations_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("explanation", sa.Text(), nullable=False),
        sa.CheckConstraint(
            "observed_status IN ('observed', 'inferred')",
            name="ck_attack_path_steps_observed_status",
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["attack_path_id"], ["attack_paths.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["source_node_id"], ["graph_nodes.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["target_node_id"], ["graph_nodes.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["graph_edge_id"], ["graph_edges.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"],
            ["vulnerability_findings.id"],
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("attack_path_id", "step_order", name="uq_attack_path_steps_order"),
    )
    op.create_index("ix_attack_path_steps_workspace_id", "attack_path_steps", ["workspace_id"])
    op.create_index(
        "ix_attack_path_steps_path",
        "attack_path_steps",
        ["attack_path_id", "step_order"],
    )
    op.create_index(
        "ix_attack_path_steps_ws_vuln",
        "attack_path_steps",
        ["workspace_id", "vulnerability_id"],
    )

    op.create_table(
        "attack_path_chokepoints",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("analysis_run_id", sa.Uuid(), nullable=False),
        sa.Column("graph_node_id", sa.Uuid(), nullable=False),
        sa.Column("node_display_name", sa.String(length=300), nullable=False),
        sa.Column("entity_type", sa.String(length=32), nullable=False),
        sa.Column("paths_through_count", sa.Integer(), nullable=False),
        sa.Column(
            "critical_paths_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "high_risk_paths_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "total_path_share_pct",
            sa.Float(),
            nullable=False,
            server_default=sa.text("0.0"),
        ),
        sa.Column(
            "downstream_crown_jewels_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "associated_vuln_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("chokepoint_score", sa.Float(), nullable=False, server_default=sa.text("0.0")),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("remediation_impact_note", sa.Text(), nullable=False),
        sa.Column(
            "mitigated_path_ids_json",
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
        sa.ForeignKeyConstraint(
            ["analysis_run_id"],
            ["attack_path_analysis_runs.id"],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(["graph_node_id"], ["graph_nodes.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "analysis_run_id",
            "graph_node_id",
            name="uq_attack_chokepoints_run_node",
        ),
    )
    op.create_index(
        "ix_attack_chokepoints_workspace_id",
        "attack_path_chokepoints",
        ["workspace_id"],
    )
    op.create_index(
        "ix_attack_chokepoints_ws_run",
        "attack_path_chokepoints",
        ["workspace_id", "analysis_run_id"],
    )

    op.create_table(
        "attack_path_remediations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("analysis_run_id", sa.Uuid(), nullable=False),
        sa.Column("attack_path_id", sa.Uuid(), nullable=True),
        sa.Column("chokepoint_id", sa.Uuid(), nullable=True),
        sa.Column("recommendation_category", sa.String(length=24), nullable=False),
        sa.Column("action_type", sa.String(length=32), nullable=False),
        sa.Column("title", sa.String(length=280), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("target_node_id", sa.Uuid(), nullable=True),
        sa.Column("target_display_name", sa.String(length=300), nullable=True),
        sa.Column("vulnerability_id", sa.Uuid(), nullable=True),
        sa.Column(
            "impacted_paths_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1"),
        ),
        sa.Column("priority_rank", sa.Integer(), nullable=False, server_default=sa.text("50")),
        sa.Column("evidence_refs_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "non_destructive_note",
            sa.String(length=255),
            nullable=False,
            server_default="Advisory recommendation only — no automated changes are applied.",
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "recommendation_category IN ('evidence_supported', 'best_practice')",
            name="ck_attack_remediations_category",
        ),
        sa.CheckConstraint(
            "action_type IN ('patch_dependency', 'upgrade_package', 'remove_exposure', "
            "'reduce_permissions', 'restrict_access', 'review_relationship', "
            "'improve_visibility')",
            name="ck_attack_remediations_action_type",
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["analysis_run_id"],
            ["attack_path_analysis_runs.id"],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(["attack_path_id"], ["attack_paths.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["chokepoint_id"],
            ["attack_path_chokepoints.id"],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(["target_node_id"], ["graph_nodes.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"],
            ["vulnerability_findings.id"],
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_attack_remediations_workspace_id",
        "attack_path_remediations",
        ["workspace_id"],
    )
    op.create_index(
        "ix_attack_remediations_ws_run",
        "attack_path_remediations",
        ["workspace_id", "analysis_run_id"],
    )
    op.create_index(
        "ix_attack_remediations_path",
        "attack_path_remediations",
        ["attack_path_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_attack_remediations_path", table_name="attack_path_remediations")
    op.drop_index("ix_attack_remediations_ws_run", table_name="attack_path_remediations")
    op.drop_index("ix_attack_remediations_workspace_id", table_name="attack_path_remediations")
    op.drop_table("attack_path_remediations")

    op.drop_index("ix_attack_chokepoints_ws_run", table_name="attack_path_chokepoints")
    op.drop_index("ix_attack_chokepoints_workspace_id", table_name="attack_path_chokepoints")
    op.drop_table("attack_path_chokepoints")

    op.drop_index("ix_attack_path_steps_ws_vuln", table_name="attack_path_steps")
    op.drop_index("ix_attack_path_steps_path", table_name="attack_path_steps")
    op.drop_index("ix_attack_path_steps_workspace_id", table_name="attack_path_steps")
    op.drop_table("attack_path_steps")

    op.drop_index("ix_attack_paths_ws_risk", table_name="attack_paths")
    op.drop_index("ix_attack_paths_ws_run_score", table_name="attack_paths")
    op.drop_index("ix_attack_paths_workspace_id", table_name="attack_paths")
    op.drop_table("attack_paths")

    op.drop_index("ix_attack_path_runs_ws_created", table_name="attack_path_analysis_runs")
    op.drop_index("ix_attack_path_runs_workspace_id", table_name="attack_path_analysis_runs")
    op.drop_table("attack_path_analysis_runs")

    op.drop_index("ix_crown_jewels_ws_active", table_name="crown_jewel_designations")
    op.drop_index("ix_crown_jewels_workspace_id", table_name="crown_jewel_designations")
    op.drop_table("crown_jewel_designations")

    op.drop_index("ix_entry_points_ws_active", table_name="entry_point_classifications")
    op.drop_index("ix_entry_points_workspace_id", table_name="entry_point_classifications")
    op.drop_table("entry_point_classifications")
