"""Add Phase 7 telemetry, ML/DL models, threat detections, and triage audit tables.

Revision ID: 0007_ml_threat_detection
Revises: 0006_attack_paths_risk_engine
Create Date: 2026-12-12
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0007_ml_threat_detection"
down_revision: str | Sequence[str] | None = "0006_attack_paths_risk_engine"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "security_events",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=True),
        sa.Column("uploaded_by", sa.Uuid(), nullable=True),
        sa.Column("event_fingerprint", sa.String(length=128), nullable=False),
        sa.Column("event_source", sa.String(length=32), nullable=False, server_default="other"),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("actor_identifier", sa.String(length=200), nullable=True),
        sa.Column("source_ip", sa.String(length=64), nullable=True),
        sa.Column("target_resource", sa.String(length=255), nullable=True),
        sa.Column("action", sa.String(length=120), nullable=False),
        sa.Column("outcome", sa.String(length=24), nullable=False, server_default="unknown"),
        sa.Column("severity_hint", sa.String(length=16), nullable=False, server_default="info"),
        sa.Column(
            "is_synthetic",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("label", sa.Integer(), nullable=True),
        sa.Column(
            "event_timestamp",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("provenance_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("raw_payload_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "event_source IN ('auth', 'api', 'network', 'process', 'container', "
            "'audit', 'synthetic_demo', 'other')",
            name="ck_security_events_source",
        ),
        sa.CheckConstraint(
            "outcome IN ('success', 'failure', 'denied', 'blocked', 'unknown')",
            name="ck_security_events_outcome",
        ),
        sa.CheckConstraint(
            "severity_hint IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_security_events_severity",
        ),
        sa.CheckConstraint("label IS NULL OR label IN (0, 1)", name="ck_security_events_label"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["uploaded_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("workspace_id", "event_fingerprint", name="uq_security_events_ws_fp"),
    )
    op.create_index("ix_security_events_workspace_id", "security_events", ["workspace_id"])
    op.create_index(
        "ix_security_events_ws_ts",
        "security_events",
        ["workspace_id", "event_timestamp"],
    )
    op.create_index(
        "ix_security_events_ws_actor",
        "security_events",
        ["workspace_id", "actor_identifier"],
    )
    op.create_index(
        "ix_security_events_ws_asset",
        "security_events",
        ["workspace_id", "asset_id"],
    )

    op.create_table(
        "ml_training_runs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("triggered_by", sa.Uuid(), nullable=True),
        sa.Column("celery_task_id", sa.String(length=128), nullable=True),
        sa.Column("model_family", sa.String(length=48), nullable=False, server_default="all"),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="queued"),
        sa.Column(
            "total_events_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("train_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("val_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("test_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("labelled_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("dataset_summary_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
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
            "status IN ('queued', 'running', 'completed', 'insufficient_data', 'failed')",
            name="ck_ml_training_runs_status",
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["triggered_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ml_training_runs_workspace_id", "ml_training_runs", ["workspace_id"])
    op.create_index(
        "ix_ml_training_runs_ws_created",
        "ml_training_runs",
        ["workspace_id", "created_at"],
    )

    op.create_table(
        "ml_model_versions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("training_run_id", sa.Uuid(), nullable=True),
        sa.Column("model_name", sa.String(length=120), nullable=False),
        sa.Column("model_family", sa.String(length=48), nullable=False),
        sa.Column("version_tag", sa.String(length=64), nullable=False),
        sa.Column("framework", sa.String(length=32), nullable=False),
        sa.Column("scoring_kind", sa.String(length=32), nullable=False),
        sa.Column(
            "feature_schema_version",
            sa.String(length=32),
            nullable=False,
            server_default="ml-feat-v1.0",
        ),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "is_synthetic_baseline",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("hyperparameters_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("metrics_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("artifact_filename", sa.String(length=255), nullable=False),
        sa.Column(
            "training_samples_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "trained_at",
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
        sa.CheckConstraint(
            "model_family IN ('isolation_forest', 'hist_gradient_boosting', "
            "'pytorch_autoencoder')",
            name="ck_ml_models_family",
        ),
        sa.CheckConstraint(
            "framework IN ('scikit-learn', 'pytorch')",
            name="ck_ml_models_framework",
        ),
        sa.CheckConstraint(
            "scoring_kind IN ('unsupervised_anomaly', 'calibrated_probability')",
            name="ck_ml_models_scoring_kind",
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["training_run_id"], ["ml_training_runs.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ml_model_versions_workspace_id", "ml_model_versions", ["workspace_id"])
    op.create_index(
        "ix_ml_models_ws_family_active",
        "ml_model_versions",
        ["workspace_id", "model_family", "is_active"],
    )

    op.create_table(
        "threat_detections",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("fingerprint", sa.String(length=128), nullable=False),
        sa.Column("model_version_id", sa.Uuid(), nullable=True),
        sa.Column("asset_id", sa.Uuid(), nullable=True),
        sa.Column("vulnerability_id", sa.Uuid(), nullable=True),
        sa.Column("attack_path_id", sa.Uuid(), nullable=True),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("detection_source", sa.String(length=48), nullable=False),
        sa.Column("signal_kind", sa.String(length=32), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("anomaly_score", sa.Float(), nullable=False),
        sa.Column("calibrated_probability", sa.Float(), nullable=True),
        sa.Column("aegis_risk_score", sa.Float(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("triage_status", sa.String(length=24), nullable=False, server_default="new"),
        sa.Column("assigned_to_user_id", sa.Uuid(), nullable=True),
        sa.Column("investigation_notes", sa.Text(), nullable=True),
        sa.Column(
            "feature_attributions_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("evidence_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("correlated_cves_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "is_synthetic_demo",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "occurrence_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1"),
        ),
        sa.Column(
            "first_detected_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "last_detected_at",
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
            name="ck_threat_detections_severity",
        ),
        sa.CheckConstraint(
            "triage_status IN ('new', 'acknowledged', 'investigating', 'resolved', "
            "'false_positive')",
            name="ck_threat_detections_triage_status",
        ),
        sa.CheckConstraint(
            "signal_kind IN ('unsupervised_anomaly', 'calibrated_probability', "
            "'behavioral_threshold')",
            name="ck_threat_detections_signal_kind",
        ),
        sa.CheckConstraint(
            "anomaly_score >= 0.0 AND anomaly_score <= 1.0",
            name="ck_threat_detections_anomaly_range",
        ),
        sa.CheckConstraint(
            "calibrated_probability IS NULL OR "
            "(calibrated_probability >= 0.0 AND calibrated_probability <= 1.0)",
            name="ck_threat_detections_prob_range",
        ),
        sa.CheckConstraint(
            "aegis_risk_score >= 0.0 AND aegis_risk_score <= 100.0",
            name="ck_threat_detections_risk_range",
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["model_version_id"], ["ml_model_versions.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"],
            ["vulnerability_findings.id"],
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(["attack_path_id"], ["attack_paths.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["assigned_to_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("workspace_id", "fingerprint", name="uq_threat_detections_ws_fp"),
    )
    op.create_index("ix_threat_detections_workspace_id", "threat_detections", ["workspace_id"])
    op.create_index(
        "ix_threat_detections_ws_sev_triage",
        "threat_detections",
        ["workspace_id", "severity", "triage_status"],
    )
    op.create_index(
        "ix_threat_detections_ws_asset",
        "threat_detections",
        ["workspace_id", "asset_id"],
    )
    op.create_index(
        "ix_threat_detections_ws_last",
        "threat_detections",
        ["workspace_id", "last_detected_at"],
    )

    op.create_table(
        "detection_triage_events",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("detection_id", sa.Uuid(), nullable=False),
        sa.Column("actor_user_id", sa.Uuid(), nullable=True),
        sa.Column("from_status", sa.String(length=24), nullable=True),
        sa.Column("to_status", sa.String(length=24), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["detection_id"], ["threat_detections.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["actor_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_detection_triage_events_workspace_id",
        "detection_triage_events",
        ["workspace_id"],
    )
    op.create_index(
        "ix_detection_triage_ws_det",
        "detection_triage_events",
        ["workspace_id", "detection_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_detection_triage_ws_det", table_name="detection_triage_events")
    op.drop_index("ix_detection_triage_events_workspace_id", table_name="detection_triage_events")
    op.drop_table("detection_triage_events")

    op.drop_index("ix_threat_detections_ws_last", table_name="threat_detections")
    op.drop_index("ix_threat_detections_ws_asset", table_name="threat_detections")
    op.drop_index("ix_threat_detections_ws_sev_triage", table_name="threat_detections")
    op.drop_index("ix_threat_detections_workspace_id", table_name="threat_detections")
    op.drop_table("threat_detections")

    op.drop_index("ix_ml_models_ws_family_active", table_name="ml_model_versions")
    op.drop_index("ix_ml_model_versions_workspace_id", table_name="ml_model_versions")
    op.drop_table("ml_model_versions")

    op.drop_index("ix_ml_training_runs_ws_created", table_name="ml_training_runs")
    op.drop_index("ix_ml_training_runs_workspace_id", table_name="ml_training_runs")
    op.drop_table("ml_training_runs")

    op.drop_index("ix_security_events_ws_asset", table_name="security_events")
    op.drop_index("ix_security_events_ws_actor", table_name="security_events")
    op.drop_index("ix_security_events_ws_ts", table_name="security_events")
    op.drop_index("ix_security_events_workspace_id", table_name="security_events")
    op.drop_table("security_events")
