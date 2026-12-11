# Database & Migrations

## Engine & Extensions

- **PostgreSQL 16** using image `pgvector/pgvector:pg16`
- **SQLAlchemy 2.x** with **`psycopg` v3** driver (`postgresql+psycopg://`)
- **`pgvector` extension** initialized via both `infrastructure/postgres/init/01-pgvector.sql` and Alembic revision `0001_initial_foundation`.

## Schema Scope

- **Phase 1 (`0001_initial_foundation`):** `pgvector` extension + `system_metadata` table.
- **Phase 2 (`0002_auth_workspaces_assets`):**
  - `users` (`id`, `email`, `full_name`, `password_hash`, `is_active`, `default_workspace_id`)
  - `refresh_tokens` (`id`, `user_id`, `token_hash` SHA-256, `expires_at`, `revoked_at`)
  - `workspaces` (`id`, `name`, `slug`, `description`, `is_archived`, `archived_at`, `created_by`)
  - `workspace_memberships` (`id`, `workspace_id`, `user_id`, `role` in `owner|admin|analyst|viewer`)
  - `assets` (`id`, `workspace_id`, `name`, `asset_type`, `hostname`, `ip_address`, `operating_system`, `environment`, `criticality`, `business_owner`, `tags` JSONB, `is_archived`, plus partial unique indexes preventing duplicate active names/hostnames per workspace)
  - `audit_logs` (`id`, `workspace_id`, `actor_user_id`, `actor_email`, `action`, `resource_type`, `resource_id`, `outcome`, `metadata_json` JSONB, `request_id`, `ip_address`)
- **Phase 3 (`0003_security_ingestion_scans`):**
  - `ingestion_artifacts` (`id`, `workspace_id`, `asset_id`, `uploaded_by`, `source_type`, `original_filename`, `content_type`, `size_bytes`, `sha256`, `storage_path`, `repository_url`, `git_ref`, `sbom_format`, `validation_status`, `metadata_json` JSONB)
  - `scan_jobs` (`id`, `workspace_id`, `asset_id`, `artifact_id`, `created_by`, `celery_task_id`, `scanners_requested` JSONB, `status`, `error_message`, `total_findings`, `started_at`, `completed_at`, `duration_ms`)
  - `scanner_executions` (`id`, `scan_job_id`, `workspace_id`, `scanner_name`, `scanner_version`, `status`, `exit_code`, `command_summary`, `stdout_excerpt`, `stderr_excerpt`, `findings_count`, `duration_ms`, `error_message`)
  - `asset_packages` (`id`, `workspace_id`, `asset_id`, `scan_job_id`, `artifact_id`, `name`, `version`, `ecosystem`, `purl`, `license`, `source_format`)
  - `security_findings` (`id`, `workspace_id`, `asset_id`, `scan_job_id`, `scanner_execution_id`, `source_scanner`, `rule_id`, `title`, `description`, `severity`, `status`, `file_path`, `line_start`, `line_end`, `package_name`, `package_version`, `fixed_version`, `cve_ids` JSONB, `cwe_ids` JSONB, `evidence_json` JSONB, `remediation`, `raw_source_ref` JSONB, `fingerprint`, `detected_at`)

Future-phase domain tables (NVD/KEV/EPSS/ATT&CK enrichment, graph nodes/edges, ML features, RAG embeddings, investigations) remain deferred to Phases 4–9.

## Persistent Volumes

Docker Compose persists data across container restarts using named volumes:
- `aegisgraph_postgres_data` -> `/var/lib/postgresql/data`
- `aegisgraph_redis_data` -> `/data`
- `aegisgraph_ingestion_data` -> `/var/lib/aegisgraph/ingestion` (shared between `backend` and `worker`)
- `aegisgraph_trivy_cache` -> `/root/.cache/trivy`

## Alembic Migration Commands

Run inside the backend container (or local backend directory with `DATABASE_URL` configured):

```bash
# Apply all migrations
docker compose exec backend alembic upgrade head

# Check current migration revision
docker compose exec backend alembic current

# Downgrade back to base (verified in Phase 1 tests)
docker compose exec backend alembic downgrade base

# Re-apply head
docker compose exec backend alembic upgrade head
```
