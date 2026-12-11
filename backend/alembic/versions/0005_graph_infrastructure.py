"""Add persistent workspace cybersecurity knowledge graph tables.

Revision ID: 0005_graph_infrastructure
Revises: 0004_vuln_threat_intel
Create Date: 2026-12-12
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005_graph_infrastructure"
down_revision: str | Sequence[str] | None = "0004_vuln_threat_intel"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "graph_nodes",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("node_key", sa.String(length=255), nullable=False),
        sa.Column("entity_type", sa.String(length=32), nullable=False),
        sa.Column("display_name", sa.String(length=300), nullable=False),
        sa.Column("source_table", sa.String(length=64), nullable=False),
        sa.Column("source_id", sa.String(length=160), nullable=False),
        sa.Column("attributes_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("provenance_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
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
            "entity_type IN ('workspace', 'asset', 'user', 'identity', 'network_address', "
            "'software_package', 'vulnerability', 'detection', 'finding', 'repository', "
            "'sensitive_resource')",
            name="ck_graph_nodes_entity_type",
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("workspace_id", "node_key", name="uq_graph_nodes_ws_key"),
    )
    op.create_index("ix_graph_nodes_workspace_id", "graph_nodes", ["workspace_id"])
    op.create_index("ix_graph_nodes_ws_type", "graph_nodes", ["workspace_id", "entity_type"])
    op.create_index("ix_graph_nodes_ws_active", "graph_nodes", ["workspace_id", "is_active"])
    op.create_index(
        "ix_graph_nodes_ws_source",
        "graph_nodes",
        ["workspace_id", "source_table", "source_id"],
    )

    op.create_table(
        "graph_edges",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("source_node_id", sa.Uuid(), nullable=False),
        sa.Column("target_node_id", sa.Uuid(), nullable=False),
        sa.Column("relationship_type", sa.String(length=32), nullable=False),
        sa.Column(
            "classification",
            sa.String(length=16),
            nullable=False,
            server_default="observed",
        ),
        sa.Column("confidence", sa.Float(), nullable=True),
        sa.Column("provenance_source", sa.String(length=64), nullable=False),
        sa.Column("evidence_ref", sa.String(length=255), nullable=False),
        sa.Column("metadata_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "first_observed_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "last_observed_at",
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
            "relationship_type IN ('HAS_ASSET', 'RUNS_PACKAGE', 'HAS_VULNERABILITY', "
            "'AFFECTED_BY', 'CONNECTS_TO', 'ASSOCIATED_WITH', 'AUTHENTICATES_TO', "
            "'HAS_PERMISSION', 'ACCESSES', 'TRIGGERED', 'OBSERVED_ON', 'CONTAINS', "
            "'DEPENDS_ON')",
            name="ck_graph_edges_relationship_type",
        ),
        sa.CheckConstraint(
            "classification IN ('observed', 'inferred')",
            name="ck_graph_edges_classification",
        ),
        sa.CheckConstraint(
            "confidence IS NULL OR (confidence >= 0.0 AND confidence <= 1.0)",
            name="ck_graph_edges_confidence_range",
        ),
        sa.ForeignKeyConstraint(["source_node_id"], ["graph_nodes.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["target_node_id"], ["graph_nodes.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "workspace_id",
            "source_node_id",
            "target_node_id",
            "relationship_type",
            name="uq_graph_edges_ws_src_tgt_rel",
        ),
    )
    op.create_index("ix_graph_edges_workspace_id", "graph_edges", ["workspace_id"])
    op.create_index("ix_graph_edges_ws_rel", "graph_edges", ["workspace_id", "relationship_type"])
    op.create_index("ix_graph_edges_ws_active", "graph_edges", ["workspace_id", "is_active"])
    op.create_index("ix_graph_edges_src", "graph_edges", ["source_node_id"])
    op.create_index("ix_graph_edges_tgt", "graph_edges", ["target_node_id"])

    op.create_table(
        "graph_sync_runs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("triggered_by", sa.Uuid(), nullable=True),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="queued"),
        sa.Column("nodes_upserted", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("edges_upserted", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("nodes_deactivated", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("edges_deactivated", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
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
            "status IN ('queued', 'running', 'completed', 'failed')",
            name="ck_graph_sync_runs_status",
        ),
        sa.ForeignKeyConstraint(["triggered_by"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_graph_sync_runs_workspace_id", "graph_sync_runs", ["workspace_id"])
    op.create_index(
        "ix_graph_sync_runs_ws_created", "graph_sync_runs", ["workspace_id", "created_at"]
    )


def downgrade() -> None:
    op.drop_index("ix_graph_sync_runs_ws_created", table_name="graph_sync_runs")
    op.drop_index("ix_graph_sync_runs_workspace_id", table_name="graph_sync_runs")
    op.drop_table("graph_sync_runs")

    op.drop_index("ix_graph_edges_tgt", table_name="graph_edges")
    op.drop_index("ix_graph_edges_src", table_name="graph_edges")
    op.drop_index("ix_graph_edges_ws_active", table_name="graph_edges")
    op.drop_index("ix_graph_edges_ws_rel", table_name="graph_edges")
    op.drop_index("ix_graph_edges_workspace_id", table_name="graph_edges")
    op.drop_table("graph_edges")

    op.drop_index("ix_graph_nodes_ws_source", table_name="graph_nodes")
    op.drop_index("ix_graph_nodes_ws_active", table_name="graph_nodes")
    op.drop_index("ix_graph_nodes_ws_type", table_name="graph_nodes")
    op.drop_index("ix_graph_nodes_workspace_id", table_name="graph_nodes")
    op.drop_table("graph_nodes")
