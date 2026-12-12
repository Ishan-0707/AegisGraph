"""Add Phase 8 threat intel correlation, pgvector knowledge embeddings, and AI analyst tables.

Revision ID: 0008_intel_correlation_ai_analyst
Revises: 0007_ml_threat_detection
Create Date: 2026-12-12
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from pgvector.sqlalchemy import Vector
from sqlalchemy.dialects import postgresql

revision: str = "0008_intel_correl_ai_analyst"
down_revision: str | Sequence[str] | None = "0007_ml_threat_detection"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "intel_threat_contexts",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("technique_id", sa.String(length=32), nullable=False),
        sa.Column("stix_object_type", sa.String(length=24), nullable=False),
        sa.Column("external_id", sa.String(length=48), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "reference_urls",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column(
            "fetched_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "stix_object_type IN ('intrusion_set', 'campaign')",
            name="ck_intel_threat_ctx_type",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "technique_id",
            "stix_object_type",
            "external_id",
            name="uq_intel_threat_ctx_tech_obj_ext",
        ),
    )
    op.create_index(
        "ix_intel_threat_ctx_tech", "intel_threat_contexts", ["technique_id"], unique=False
    )

    op.create_table(
        "correlation_sync_runs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("triggered_by", sa.Uuid(), nullable=True),
        sa.Column("celery_task_id", sa.String(length=128), nullable=True),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("include_external_refresh", sa.Boolean(), nullable=False),
        sa.Column("correlations_created", sa.Integer(), nullable=False),
        sa.Column("correlations_updated", sa.Integer(), nullable=False),
        sa.Column(
            "provider_statuses",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "stale_warnings",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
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
            "status IN ('queued', 'running', 'completed', 'partial', 'failed')",
            name="ck_correlation_sync_runs_status",
        ),
        sa.ForeignKeyConstraint(["triggered_by"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_correlation_sync_runs_workspace_id",
        "correlation_sync_runs",
        ["workspace_id"],
        unique=False,
    )
    op.create_index(
        "ix_correlation_sync_ws_created",
        "correlation_sync_runs",
        ["workspace_id", "created_at"],
        unique=False,
    )

    op.create_table(
        "threat_correlations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("correlation_fingerprint", sa.String(length=128), nullable=False),
        sa.Column("correlation_type", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=320), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("evidence_classification", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=True),
        sa.Column("vulnerability_id", sa.Uuid(), nullable=True),
        sa.Column("detection_id", sa.Uuid(), nullable=True),
        sa.Column("attack_path_id", sa.Uuid(), nullable=True),
        sa.Column("cve_ids_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "mitre_technique_ids_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("threat_actors_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("evidence_refs_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("provenance_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("analyst_notes", sa.Text(), nullable=True),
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
            "source_freshness_at",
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
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_threat_correlations_severity",
        ),
        sa.CheckConstraint(
            "confidence >= 0.0 AND confidence <= 1.0",
            name="ck_threat_correlations_conf",
        ),
        sa.CheckConstraint(
            "evidence_classification IN ('verified_intelligence', "
            "'inferred_association', 'contextual_intelligence')",
            name="ck_threat_correlations_cls",
        ),
        sa.CheckConstraint(
            "status IN ('active', 'acknowledged', 'mitigated', 'dismissed')",
            name="ck_threat_correlations_status",
        ),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["attack_path_id"], ["attack_paths.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["detection_id"], ["threat_detections.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"], ["vulnerability_findings.id"], ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "workspace_id", "correlation_fingerprint", name="uq_threat_correlations_ws_fp"
        ),
    )
    op.create_index(
        "ix_threat_correlations_workspace_id",
        "threat_correlations",
        ["workspace_id"],
        unique=False,
    )
    op.create_index(
        "ix_threat_correlations_ws_sev",
        "threat_correlations",
        ["workspace_id", "severity", "confidence"],
        unique=False,
    )
    op.create_index(
        "ix_threat_correlations_ws_status",
        "threat_correlations",
        ["workspace_id", "status"],
        unique=False,
    )

    op.create_table(
        "knowledge_embeddings",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("doc_fingerprint", sa.String(length=128), nullable=False),
        sa.Column("source_type", sa.String(length=32), nullable=False),
        sa.Column("source_id", sa.String(length=128), nullable=False),
        sa.Column("citation_id", sa.String(length=48), nullable=False),
        sa.Column("chunk_index", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(length=320), nullable=False),
        sa.Column("chunk_text", sa.Text(), nullable=False),
        sa.Column("is_verified_fact", sa.Boolean(), nullable=False),
        sa.Column("metadata_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("embedding", Vector(384), nullable=False),
        sa.Column(
            "indexed_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "source_type IN ('asset', 'vulnerability', 'finding', 'attack_path', "
            "'detection', 'correlation', 'mitre_technique')",
            name="ck_knowledge_embeddings_source_type",
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "workspace_id", "doc_fingerprint", name="uq_knowledge_embeddings_ws_fp"
        ),
    )
    op.create_index(
        "ix_knowledge_embeddings_workspace_id",
        "knowledge_embeddings",
        ["workspace_id"],
        unique=False,
    )
    op.create_index(
        "ix_knowledge_embeddings_ws_src",
        "knowledge_embeddings",
        ["workspace_id", "source_type"],
        unique=False,
    )
    op.create_index(
        "ix_knowledge_embeddings_ws_cit",
        "knowledge_embeddings",
        ["workspace_id", "citation_id"],
        unique=False,
    )
    op.execute(
        "CREATE INDEX ix_knowledge_embeddings_vec ON knowledge_embeddings "
        "USING hnsw (embedding vector_cosine_ops)"
    )

    op.create_table(
        "analyst_sessions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("title", sa.String(length=240), nullable=False),
        sa.Column("focus_entity_type", sa.String(length=32), nullable=True),
        sa.Column("focus_entity_id", sa.String(length=128), nullable=True),
        sa.Column("summary_text", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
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
        sa.CheckConstraint("status IN ('active', 'archived')", name="ck_analyst_sessions_status"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_analyst_sessions_workspace_id", "analyst_sessions", ["workspace_id"], unique=False
    )
    op.create_index(
        "ix_analyst_sessions_ws_updated",
        "analyst_sessions",
        ["workspace_id", "updated_at"],
        unique=False,
    )

    op.create_table(
        "analyst_messages",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("session_id", sa.Uuid(), nullable=False),
        sa.Column("role", sa.String(length=16), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("response_mode", sa.String(length=24), nullable=False),
        sa.Column("provider_name", sa.String(length=48), nullable=True),
        sa.Column("model_name", sa.String(length=120), nullable=True),
        sa.Column("citations_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "grounding_summary_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False
        ),
        sa.Column("recommendations_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=True),
        sa.Column("latency_ms", sa.Integer(), nullable=True),
        sa.Column("token_usage_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("role IN ('user', 'assistant')", name="ck_analyst_messages_role"),
        sa.CheckConstraint(
            "response_mode IN ('llm', 'extractive_fallback', 'insufficient_evidence', 'error')",
            name="ck_analyst_messages_mode",
        ),
        sa.ForeignKeyConstraint(["session_id"], ["analyst_sessions.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_analyst_messages_workspace_id", "analyst_messages", ["workspace_id"], unique=False
    )
    op.create_index(
        "ix_analyst_messages_session_created",
        "analyst_messages",
        ["session_id", "created_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_analyst_messages_session_created", table_name="analyst_messages")
    op.drop_index("ix_analyst_messages_workspace_id", table_name="analyst_messages")
    op.drop_table("analyst_messages")
    op.drop_index("ix_analyst_sessions_ws_updated", table_name="analyst_sessions")
    op.drop_index("ix_analyst_sessions_workspace_id", table_name="analyst_sessions")
    op.drop_table("analyst_sessions")
    op.execute("DROP INDEX IF EXISTS ix_knowledge_embeddings_vec")
    op.drop_index("ix_knowledge_embeddings_ws_cit", table_name="knowledge_embeddings")
    op.drop_index("ix_knowledge_embeddings_ws_src", table_name="knowledge_embeddings")
    op.drop_index("ix_knowledge_embeddings_workspace_id", table_name="knowledge_embeddings")
    op.drop_table("knowledge_embeddings")
    op.drop_index("ix_threat_correlations_ws_status", table_name="threat_correlations")
    op.drop_index("ix_threat_correlations_ws_sev", table_name="threat_correlations")
    op.drop_index("ix_threat_correlations_workspace_id", table_name="threat_correlations")
    op.drop_table("threat_correlations")
    op.drop_index("ix_correlation_sync_ws_created", table_name="correlation_sync_runs")
    op.drop_index("ix_correlation_sync_runs_workspace_id", table_name="correlation_sync_runs")
    op.drop_table("correlation_sync_runs")
    op.drop_index("ix_intel_threat_ctx_tech", table_name="intel_threat_contexts")
    op.drop_table("intel_threat_contexts")
