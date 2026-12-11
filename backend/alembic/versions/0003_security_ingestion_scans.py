"""Add ingestion artifacts, scan jobs, scanner executions, packages, and findings.

Revision ID: 0003_security_ingestion_scans
Revises: 0002_auth_workspaces_assets
Create Date: 2026-12-11
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003_security_ingestion_scans"
down_revision: str | Sequence[str] | None = "0002_auth_workspaces_assets"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "ingestion_artifacts",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=True),
        sa.Column("uploaded_by", sa.Uuid(), nullable=True),
        sa.Column("source_type", sa.String(length=32), nullable=False),
        sa.Column("original_filename", sa.String(length=255), nullable=True),
        sa.Column("repository_url", sa.String(length=500), nullable=True),
        sa.Column("git_ref", sa.String(length=120), nullable=True),
        sa.Column("content_type", sa.String(length=120), nullable=True),
        sa.Column("sha256", sa.String(length=64), nullable=True),
        sa.Column("size_bytes", sa.BigInteger(), nullable=True),
        sa.Column("storage_path", sa.String(length=500), nullable=True),
        sa.Column("sbom_format", sa.String(length=32), nullable=True),
        sa.Column(
            "validation_status", sa.String(length=24), nullable=False, server_default="validated"
        ),
        sa.Column("validation_error", sa.Text(), nullable=True),
        sa.Column("metadata_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "source_type IN ('file_upload', 'archive_upload', 'sbom_upload', "
            "'scanner_report_upload', 'repository')",
            name="ck_ingestion_artifacts_source_type",
        ),
        sa.CheckConstraint(
            "validation_status IN ('validated', 'failed')",
            name="ck_ingestion_artifacts_validation_status",
        ),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["uploaded_by"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ingestion_artifacts_asset_id", "ingestion_artifacts", ["asset_id"])
    op.create_index("ix_ingestion_artifacts_sha256", "ingestion_artifacts", ["sha256"])
    op.create_index("ix_ingestion_artifacts_workspace_id", "ingestion_artifacts", ["workspace_id"])
    op.create_index(
        "ix_ingestion_artifacts_ws_created",
        "ingestion_artifacts",
        ["workspace_id", "created_at"],
    )

    op.create_table(
        "scan_jobs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=True),
        sa.Column("artifact_id", sa.Uuid(), nullable=True),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("celery_task_id", sa.String(length=100), nullable=True),
        sa.Column("scanners_requested", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="queued"),
        sa.Column("total_findings", sa.Integer(), nullable=False, server_default=sa.text("0")),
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
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'completed_with_errors', "
            "'failed', 'cancelled')",
            name="ck_scan_jobs_status",
        ),
        sa.ForeignKeyConstraint(["artifact_id"], ["ingestion_artifacts.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_scan_jobs_artifact_id", "scan_jobs", ["artifact_id"])
    op.create_index("ix_scan_jobs_asset_id", "scan_jobs", ["asset_id"])
    op.create_index("ix_scan_jobs_celery_task_id", "scan_jobs", ["celery_task_id"])
    op.create_index("ix_scan_jobs_workspace_id", "scan_jobs", ["workspace_id"])
    op.create_index("ix_scan_jobs_ws_created", "scan_jobs", ["workspace_id", "created_at"])
    op.create_index("ix_scan_jobs_ws_status", "scan_jobs", ["workspace_id", "status"])

    op.create_table(
        "scanner_executions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("scan_job_id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("scanner_name", sa.String(length=32), nullable=False),
        sa.Column("scanner_version", sa.String(length=64), nullable=True),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="queued"),
        sa.Column("exit_code", sa.Integer(), nullable=True),
        sa.Column("command_summary", sa.String(length=255), nullable=True),
        sa.Column("stdout_excerpt", sa.Text(), nullable=True),
        sa.Column("stderr_excerpt", sa.Text(), nullable=True),
        sa.Column("findings_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("raw_output_json", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "scanner_name IN ('semgrep', 'osv-scanner', 'trivy')",
            name="ck_scanner_executions_name",
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'succeeded', 'failed', "
            "'timed_out', 'skipped', 'cancelled')",
            name="ck_scanner_executions_status",
        ),
        sa.ForeignKeyConstraint(["scan_job_id"], ["scan_jobs.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_scanner_executions_job", "scanner_executions", ["scan_job_id", "scanner_name"])
    op.create_index("ix_scanner_executions_scan_job_id", "scanner_executions", ["scan_job_id"])
    op.create_index("ix_scanner_executions_workspace_id", "scanner_executions", ["workspace_id"])

    op.create_table(
        "asset_packages",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=True),
        sa.Column("scan_job_id", sa.Uuid(), nullable=False),
        sa.Column("artifact_id", sa.Uuid(), nullable=True),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("version", sa.String(length=120), nullable=True),
        sa.Column("ecosystem", sa.String(length=64), nullable=True),
        sa.Column("purl", sa.String(length=500), nullable=True),
        sa.Column("license", sa.String(length=120), nullable=True),
        sa.Column("source_format", sa.String(length=32), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["artifact_id"], ["ingestion_artifacts.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["scan_job_id"], ["scan_jobs.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_asset_packages_asset_id", "asset_packages", ["asset_id"])
    op.create_index("ix_asset_packages_scan_job_id", "asset_packages", ["scan_job_id"])
    op.create_index("ix_asset_packages_workspace_id", "asset_packages", ["workspace_id"])
    op.create_index("ix_asset_packages_ws_name", "asset_packages", ["workspace_id", "name"])
    op.create_index("ix_asset_packages_ws_scan", "asset_packages", ["workspace_id", "scan_job_id"])

    op.create_table(
        "security_findings",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("scan_job_id", sa.Uuid(), nullable=False),
        sa.Column("scanner_execution_id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=True),
        sa.Column("artifact_id", sa.Uuid(), nullable=True),
        sa.Column("source_scanner", sa.String(length=32), nullable=False),
        sa.Column("rule_id", sa.String(length=255), nullable=True),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("file_path", sa.String(length=500), nullable=True),
        sa.Column("line_start", sa.Integer(), nullable=True),
        sa.Column("line_end", sa.Integer(), nullable=True),
        sa.Column("package_name", sa.String(length=255), nullable=True),
        sa.Column("package_version", sa.String(length=120), nullable=True),
        sa.Column("fixed_version", sa.String(length=120), nullable=True),
        sa.Column("cve_ids", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("cwe_ids", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("evidence_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=True),
        sa.Column("raw_source_ref", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column(
            "detected_at",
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
            "source_scanner IN ('semgrep', 'osv-scanner', 'trivy')",
            name="ck_security_findings_scanner",
        ),
        sa.CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_security_findings_severity",
        ),
        sa.ForeignKeyConstraint(["artifact_id"], ["ingestion_artifacts.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["scan_job_id"], ["scan_jobs.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["scanner_execution_id"], ["scanner_executions.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_security_findings_asset_id", "security_findings", ["asset_id"])
    op.create_index("ix_security_findings_fingerprint", "security_findings", ["fingerprint"])
    op.create_index("ix_security_findings_scan_job_id", "security_findings", ["scan_job_id"])
    op.create_index(
        "ix_security_findings_scanner_execution_id",
        "security_findings",
        ["scanner_execution_id"],
    )
    op.create_index("ix_security_findings_workspace_id", "security_findings", ["workspace_id"])
    op.create_index(
        "ix_security_findings_ws_scan", "security_findings", ["workspace_id", "scan_job_id"]
    )
    op.create_index(
        "ix_security_findings_ws_scanner",
        "security_findings",
        ["workspace_id", "source_scanner"],
    )
    op.create_index(
        "ix_security_findings_ws_severity", "security_findings", ["workspace_id", "severity"]
    )


def downgrade() -> None:
    op.drop_index("ix_security_findings_ws_severity", table_name="security_findings")
    op.drop_index("ix_security_findings_ws_scanner", table_name="security_findings")
    op.drop_index("ix_security_findings_ws_scan", table_name="security_findings")
    op.drop_index("ix_security_findings_workspace_id", table_name="security_findings")
    op.drop_index("ix_security_findings_scanner_execution_id", table_name="security_findings")
    op.drop_index("ix_security_findings_scan_job_id", table_name="security_findings")
    op.drop_index("ix_security_findings_fingerprint", table_name="security_findings")
    op.drop_index("ix_security_findings_asset_id", table_name="security_findings")
    op.drop_table("security_findings")

    op.drop_index("ix_asset_packages_ws_scan", table_name="asset_packages")
    op.drop_index("ix_asset_packages_ws_name", table_name="asset_packages")
    op.drop_index("ix_asset_packages_workspace_id", table_name="asset_packages")
    op.drop_index("ix_asset_packages_scan_job_id", table_name="asset_packages")
    op.drop_index("ix_asset_packages_asset_id", table_name="asset_packages")
    op.drop_table("asset_packages")

    op.drop_index("ix_scanner_executions_workspace_id", table_name="scanner_executions")
    op.drop_index("ix_scanner_executions_scan_job_id", table_name="scanner_executions")
    op.drop_index("ix_scanner_executions_job", table_name="scanner_executions")
    op.drop_table("scanner_executions")

    op.drop_index("ix_scan_jobs_ws_status", table_name="scan_jobs")
    op.drop_index("ix_scan_jobs_ws_created", table_name="scan_jobs")
    op.drop_index("ix_scan_jobs_workspace_id", table_name="scan_jobs")
    op.drop_index("ix_scan_jobs_celery_task_id", table_name="scan_jobs")
    op.drop_index("ix_scan_jobs_asset_id", table_name="scan_jobs")
    op.drop_index("ix_scan_jobs_artifact_id", table_name="scan_jobs")
    op.drop_table("scan_jobs")

    op.drop_index("ix_ingestion_artifacts_ws_created", table_name="ingestion_artifacts")
    op.drop_index("ix_ingestion_artifacts_workspace_id", table_name="ingestion_artifacts")
    op.drop_index("ix_ingestion_artifacts_sha256", table_name="ingestion_artifacts")
    op.drop_index("ix_ingestion_artifacts_asset_id", table_name="ingestion_artifacts")
    op.drop_table("ingestion_artifacts")
